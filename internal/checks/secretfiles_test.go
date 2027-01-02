package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	secretMarker = "MARKER-hunter2"
	realEnv      = "# app\nAPP_KEY=" + secretMarker + "\nDB_PASSWORD=" + secretMarker + "\n"
	htmlPage     = "<!doctype html><html>\nA=1\nB=2\n[core] CREATE TABLE</html>"
)

// site is a web server on loopback that remembers what it was asked.
type site struct {
	*httptest.Server
	mu    sync.Mutex
	asked []string // host + path
	sni   []string
}

func startSite(t *testing.T, withTLS bool, handler http.HandlerFunc) *site {
	t.Helper()
	s := &site{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.asked = append(s.asked, r.Host+r.URL.Path)
		if r.TLS != nil {
			s.sni = append(s.sni, r.TLS.ServerName)
		}
		s.mu.Unlock()
		handler(w, r)
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if withTLS {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

func (s *site) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
}

func (s *site) port() string {
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return port
}

// files answers 404 to every path that is not in the map.
func files(content map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, ok := content[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
		}
		io.WriteString(w, body)
	}
}

func always(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

// testCheck fails the test on every connection that would leave this machine.
func testCheck(t *testing.T, root string) secretCheck {
	return secretCheck{
		root:  root,
		local: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil },
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if target, err := netip.ParseAddrPort(address); err != nil || !target.Addr().IsLoopback() {
				t.Errorf("connection to %q", address)
				return nil, errors.New("not allowed")
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		randomPath:  func() string { return "/random" },
		requestTime: 5 * time.Second,
		server:      assess.Server{NetworkRead: true},
	}
}

func scanConfig(t *testing.T, servers string) Result {
	t.Helper()
	return scanWith(t, testCheck(t, writeNginx(t, map[string]string{"nginx.conf": "http {" + servers + "}"})))
}

func scanWith(t *testing.T, check secretCheck) Result {
	t.Helper()
	result, err := check.check().Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func subjects(result Result) string {
	list := []string{}
	for _, f := range result.Findings {
		list = append(list, f.Subject+" "+strings.Join(f.Reasons, ","))
	}
	return strings.Join(list, "\n")
}

func notes(result Result) string {
	list := []string{}
	for _, note := range result.Notes {
		text := note.Code
		for _, key := range []string{"domain", "count", "file", "name"} {
			if value, ok := note.Params[key]; ok {
				text += " " + value
			}
		}
		list = append(list, text)
	}
	return strings.Join(list, "\n")
}

func covers(result Result, domain string) bool {
	return result.Covers(finding(KindSecretFile, model.Red, domain+"/.env"))
}

func expect(t *testing.T, result Result, wantSubjects, wantNotes string) {
	t.Helper()
	sorted := func(lines string) string { // the order of the sites changes every day
		list := strings.Split(lines, "\n")
		slices.Sort(list)
		return strings.Join(list, "\n")
	}
	if got := subjects(result); sorted(got) != sorted(wantSubjects) {
		t.Errorf("findings\n%s\nwant\n%s", got, wantSubjects)
	}
	if got := notes(result); sorted(got) != sorted(wantNotes) {
		t.Errorf("notes\n%s\nwant\n%s", got, wantNotes)
	}
}

func TestSecretShapes(t *testing.T) {
	sha := strings.Repeat("0a", 20)
	for _, test := range []struct {
		path, body string
		want       bool
	}{
		{"/.env", "A=1\r\nexport B_2 = \"x\"\r\n", true},
		{"/.env", "\ufeffA=1\nB=2\nC=3", true},
		{"/.env", "A=1\n", false},
		{"/.env", "a = 1\n", false},
		{"/.env", "DATABASE_URL=postgres://u:p@db/app", true},
		{"/.env", "# main\nexport APP_KEY='x'\n", true},
		{"/.env", "APP_KEY=\n", false},
		{"/.env", "A=\nB=\n", false},
		{"/.env", htmlPage, false},
		{"/.env", `{"a": "b=c"}`, false},
		{"/.env.local", "A=1\nB=2", true},
		{"/.git/HEAD", "ref: refs/heads/main\n", true},
		{"/.git/HEAD", sha + "\n", true},
		{"/.git/HEAD", sha + "0", false},
		{"/.git/HEAD", "not found", false},
		{"/.git/config", "[core]\n\tbare = false", true},
		{"/.git/config", htmlPage, false},
		{"/backup.zip", "PK\x03\x04", true},
		{"/backup.zip", htmlPage, false},
		{"/backup.sql", "-- MySQL dump 10.13", true},
		{"/dump.sql", "--\n-- PostgreSQL database dump\n--", true},
		{"/dump.sql", "x;\ninsert into a values (1)", true},
		{"/dump.sql", "PGDMP\x01", true},
		{"/dump.sql", htmlPage, false},
		{"/dump.sql", "not found", false},
	} {
		i := slices.IndexFunc(secretFiles, func(f secretFile) bool { return f.path == test.path })
		if got := secretFiles[i].looksOK([]byte(test.body)); got != test.want {
			t.Errorf("%s %q: %v", test.path, test.body, got)
		}
	}
}

func TestSecretFilesFound(t *testing.T) {
	bad := startSite(t, true, files(map[string]string{
		"/.env": realEnv, "/.git/HEAD": "ref: refs/heads/main\n", "/.git/config": "[core]\n",
		"/backup.zip": "PK\x03\x04" + strings.Repeat("x", 1<<20), "/dump.sql": "-- MySQL dump 10.13\n",
	}))
	result := scanConfig(t, "server { server_name Shop.example.com; listen "+bad.port()+" ssl; }")
	expect(t, result, `shop.example.com/.env secret_env
shop.example.com/.git/HEAD secret_git
shop.example.com/.git/config secret_git
shop.example.com/backup.zip secret_backup
shop.example.com/dump.sql secret_backup`, "")
	for _, f := range result.Findings {
		if f.Severity != model.Red || f.Kind != KindSecretFile {
			t.Errorf("%+v", f)
		}
	}
	want := []string{"shop.example.com/random"}
	for _, file := range secretFiles {
		want = append(want, "shop.example.com"+file.path)
	}
	if !slices.Equal(bad.requests(), want) {
		t.Errorf("asked %v", bad.requests())
	}
	if slices.ContainsFunc(bad.sni, func(name string) bool { return name != "shop.example.com" }) {
		t.Errorf("SNI %v", bad.sni)
	}
	if !covers(result, "shop.example.com") || !covers(result, "gone.example.com") {
		t.Error("a domain that was checked or is gone must be covered")
	}
}

func TestSecretFilesNotFound(t *testing.T) {
	redirect := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			io.WriteString(w, realEnv)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}
	for name, handler := range map[string]http.HandlerFunc{
		"200 to all, HTML": always(200, htmlPage),
		"200 to all, env":  always(200, realEnv),
		"200 to all, zip":  always(200, "PK"),
		"env as HTML":      files(map[string]string{"/.env": htmlPage}),
		"env with 403":     always(403, realEnv),
		"redirect":         redirect,
		"only .env is 403": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.env" {
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, realEnv)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := startSite(t, false, handler)
			result := scanConfig(t, "server { server_name a.com; listen "+s.port()+"; }")
			expect(t, result, "", "")
			if len(s.requests()) != 9 || slices.Contains(s.requests(), "a.com/login") {
				t.Errorf("asked %v", s.requests())
			}
		})
	}
	// Everything looks like .env, but the zip is a real one.
	s := startSite(t, false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/backup.zip" {
			io.WriteString(w, "PK\x03\x04")
			return
		}
		io.WriteString(w, realEnv)
	})
	expect(t, scanConfig(t, "server { server_name a.com; listen "+s.port()+"; }"), "a.com/backup.zip secret_backup", "")
}

func TestSecretFilesNoAnswer(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"application is down": always(502, ""),
		"too many requests":   always(429, ""),
		"HTTP to HTTPS port":  always(400, ""),
		"slow": func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		},
		"slow body": func(w http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				if _, err := io.WriteString(w, "A=1\n"); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				time.Sleep(10 * time.Millisecond)
			}
		},
		"huge header": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Big", strings.Repeat("x", 1<<20))
		},
		"compressed": func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept-Encoding") != "identity" {
				t.Errorf("Accept-Encoding %q", r.Header.Get("Accept-Encoding"))
			}
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, "\x1f\x8b")
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := startSite(t, false, handler)
			check := testCheck(t, writeNginx(t, map[string]string{
				"nginx.conf": "http { server { server_name a.com; listen " + s.port() + "; } }"}))
			if strings.HasPrefix(name, "slow") {
				check.requestTime = 200 * time.Millisecond
			}
			start := time.Now()
			result := scanWith(t, check)
			expect(t, result, "", "secret_no_answer a.com")
			if covers(result, "a.com") || !covers(result, "b.com") {
				t.Error("wrong Covers")
			}
			if len(s.requests()) > 1 || time.Since(start) > 3*time.Second {
				t.Errorf("asked %v in %v", s.requests(), time.Since(start))
			}
		})
	}
	// One path without an answer: what was found stays, but nothing is closed.
	s := startSite(t, false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/HEAD" {
			w.WriteHeader(503)
			return
		}
		files(map[string]string{"/.env": realEnv})(w, r)
	})
	result := scanConfig(t, "server { server_name a.com; listen "+s.port()+"; }")
	expect(t, result, "a.com/.env secret_env", "secret_no_answer a.com")
	if covers(result, "a.com") {
		t.Error("covered")
	}
}

func TestSecretFilesHTTPAndHTTPS(t *testing.T) {
	clean := files(nil)
	toHTTPS := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.Path, http.StatusMovedPermanently)
	}
	for name, test := range map[string]struct {
		http                http.HandlerFunc
		oneBlock            bool
		findings, notes     string
		httpAsked, tlsAsked int
	}{
		"redirect":        {http: toHTTPS, httpAsked: 1, tlsAsked: 9},
		"same block":      {http: clean, oneBlock: true, httpAsked: 0, tlsAsked: 9},
		"different":       {http: clean, notes: "secret_partly_checked a.com", httpAsked: 1, tlsAsked: 9},
		"different, open": {http: files(map[string]string{"/.env": realEnv}), findings: "a.com/.env secret_env", notes: "secret_partly_checked a.com", httpAsked: 1, tlsAsked: 9},
	} {
		t.Run(name, func(t *testing.T) {
			plain, secure := startSite(t, false, test.http), startSite(t, true, clean)
			format := "server { server_name a.com; listen %s; } server { server_name a.com; listen %s ssl; }"
			if test.oneBlock {
				format = "server { server_name a.com; listen %s; listen %s ssl; }"
			}
			result := scanConfig(t, fmt.Sprintf(format, plain.port(), secure.port()))
			expect(t, result, test.findings, test.notes)
			if len(plain.requests()) != test.httpAsked || len(secure.requests()) != test.tlsAsked {
				t.Errorf("asked %v and %v", plain.requests(), secure.requests())
			}
			if covers(result, "a.com") != (test.notes == "") {
				t.Error("wrong Covers")
			}
		})
	}
}

// Another user of the server can add the name of a site to a block of his own.
func TestSecretSiteOrder(t *testing.T) {
	site := func(port uint16, tls bool) secretSite {
		return secretSite{netip.AddrPortFrom(netip.IPv6Loopback(), port), tls, false, false}
	}
	domain := secretDomain{}
	for _, s := range []secretSite{site(8080, false), site(8443, true), site(80, false), site(443, true), site(443, true)} {
		domain.addSite(s)
	}
	if want := []secretSite{site(443, true), site(80, false), site(8443, true), site(8080, false)}; !slices.Equal(domain.sites, want) {
		t.Errorf("got %v", domain.sites)
	}
}

// A redirect on the usual port must not use up the requests of the real site.
func TestSecretFilesRedirectFirst(t *testing.T) {
	plain := startSite(t, false, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.Path, http.StatusMovedPermanently)
	})
	secure := startSite(t, true, files(map[string]string{"/dump.sql": "INSERT INTO a VALUES (1)"}))
	result := Result{}
	scan := secretScan{secretCheck: testCheck(t, t.TempDir()), result: &result, unchecked: map[string]bool{}}
	address := func(s *site) netip.AddrPort { return netip.MustParseAddrPort("127.0.0.1:" + s.port()) }
	scan.askDomain(t.Context(), &secretDomain{name: "a.com", sites: []secretSite{{address(plain), false, false, false}, {address(secure), true, false, false}}})
	expect(t, result, "a.com/dump.sql secret_backup", "")
	if len(plain.requests())+len(secure.requests()) > 10 {
		t.Errorf("asked %v and %v", plain.requests(), secure.requests())
	}
}

func TestSecretFilesNames(t *testing.T) {
	s := startSite(t, false, files(map[string]string{"/.env": realEnv}))
	port := s.port()
	for name, test := range map[string]struct {
		config, findings, notes string
	}{
		"default server": {config: `server { listen P; server_name _; }`, findings: "0.0.0.0:P/.env secret_env"},
		"empty name":     {config: `server { listen P; server_name ""; }`, findings: "0.0.0.0:P/.env secret_env"},
		"no name":        {config: `server { listen P; }`, findings: "0.0.0.0:P/.env secret_env"},
		"wildcard as default, asked once": {config: `server { listen P; listen 127.0.0.1:P; server_name *.a.com ~^b; }`,
			findings: "0.0.0.0:P/.env secret_env"},
		"wildcard behind another": {config: `server { listen P; server_name a.com; } server { listen P; server_name *.b.com; }`,
			findings: "a.com/.env secret_env", notes: "secret_no_answer *.b.com"},
		"default_server wins": {config: `server { listen P; server_name _; } server { listen P default_server; server_name a.com; }`,
			findings: "a.com/.env secret_env"},
		"leading dot": {config: `server { listen P; server_name .a.com; }`, findings: "a.com/.env secret_env"},
		"hostile": {config: "server { listen P; server_name ok.com \"x\r\nHost: evil.com\" 'a/b' 'a@b' '<b>' 'a:1' '" + strings.Repeat("a", 300) + "'; }",
			findings: "ok.com/.env secret_env"},
		"only hostile": {config: "server { listen P default_server; server_name ok.com; } server { listen P; server_name \"x\r\n\u202e\x1b[1mevil\"; }",
			findings: "ok.com/.env secret_env", notes: "secret_no_answer x[1mevil"},
		"closes":      {config: `server { listen P; server_name _; return 444; }`},
		"rejects TLS": {config: `server { listen P ssl; server_name _; ssl_reject_handshake on; }`},
	} {
		t.Run(name, func(t *testing.T) {
			s.mu.Lock()
			s.asked = nil
			s.mu.Unlock()
			result := scanConfig(t, strings.ReplaceAll(strings.ReplaceAll(test.config, "listen P", "listen "+port), ":P", ":"+port))
			expect(t, result, strings.ReplaceAll(test.findings, ":P", ":"+port), test.notes)
			if len(s.requests()) > 9 {
				t.Errorf("asked %v", s.requests())
			}
			for _, asked := range s.requests() {
				if strings.Contains(asked, "evil") {
					t.Errorf("asked %q", asked)
				}
			}
		})
	}
}

func TestSecretFilesOnlyLocalAddresses(t *testing.T) {
	// testCheck fails when something is dialed that is not loopback.
	result := scanConfig(t, `server { server_name a.com; listen 203.0.113.5:80; }
		server { listen 203.0.113.6:81; } server { server_name b.com; listen unix:/run/b.sock; }`)
	expect(t, result, "", "secret_no_answer a.com\nsecret_no_answer 203.0.113.6:81\nsecret_no_answer b.com")
	if covers(result, "a.com") {
		t.Error("covered")
	}

	dialed := []string{}
	check := testCheck(t, "/")
	check.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		return nil, errors.New("closed")
	}
	scan := secretScan{secretCheck: check, local: []netip.Addr{netip.MustParseAddr("10.0.0.5")}}
	for _, address := range []string{"203.0.113.5:80", "0.0.0.0:80", "10.0.0.6:80", "10.0.0.5:80", "127.0.0.1:80", "[::1]:80"} {
		scan.ask(t.Context(), secretSite{target: netip.MustParseAddrPort(address)}, "a.com", "/")
	}
	if want := []string{"10.0.0.5:80", "127.0.0.1:80", "[::1]:80"}; !slices.Equal(dialed, want) {
		t.Errorf("dialed %v", dialed)
	}
}

func TestSecretTargetAvoidsExactListen(t *testing.T) {
	root := writeNginx(t, map[string]string{"nginx.conf": `http { server { listen 80; listen [::]:80; }
		server { listen 127.0.0.1:80; } }`})
	scan := secretScan{config: readNginx(root), local: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.5")}}
	for listen, want := range map[string]string{"0.0.0.0:80": "10.0.0.5:80", "[::]:80": "[::1]:80", "0.0.0.0:81": "10.0.0.5:81"} {
		if got, ok := scan.target(netip.MustParseAddrPort(listen)); !ok || got.String() != want {
			t.Errorf("%s: %s", listen, got)
		}
	}
}

func TestSecretFilesProxyIsIgnored(t *testing.T) {
	proxy := startSite(t, false, always(200, realEnv))
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	s := startSite(t, false, files(nil))
	expect(t, scanConfig(t, "server { server_name a.com; listen "+s.port()+"; }"), "", "")
	if len(proxy.requests()) > 0 {
		t.Errorf("proxy was asked %v", proxy.requests())
	}
}

// rawServer sends the same bytes to everybody, before it reads anything.
func rawServer(t *testing.T, answer string) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.WriteString(conn, answer)
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String()
}

func TestSecretContentIsNowhere(t *testing.T) {
	var logged bytes.Buffer
	oldLogger, oldOutput, oldFlags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() { slog.SetDefault(oldLogger); log.SetOutput(oldOutput); log.SetFlags(oldFlags) })
	// This also catches what the standard library prints with package log.
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))

	open := startSite(t, false, files(map[string]string{"/.env": realEnv, "/dump.sql": "INSERT INTO a VALUES ('" + secretMarker + "')"}))
	config := "server { server_name open.com; listen " + open.port() + "; }"
	for i, answer := range []string{
		secretMarker + "\r\n\r\n",
		"HTTP/1.1 " + secretMarker + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\n" + secretMarker + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: " + secretMarker + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: " + secretMarker + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + secretMarker + "\r\n",
	} {
		address := rawServer(t, answer)
		config += fmt.Sprintf("server { server_name raw%d.com; listen %s; }", i, address)
		config += fmt.Sprintf("server { server_name tls%d.com; listen %s ssl; }", i, rawServer(t, answer))
	}
	check := testCheck(t, writeNginx(t, map[string]string{"nginx.conf": "http {" + config + "}"}))
	report, err := Run(t.Context(), []Check{check.check()})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 2 || len(report.Notes) != 12 {
		t.Errorf("%d findings, %d notes", len(report.Findings), len(report.Notes))
	}
	written, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"report": string(written), "log": logged.String()} {
		if strings.Contains(text, "hunter2") {
			t.Errorf("the content is in the %s: %s", name, text)
		}
	}
}

func TestSecretFilesTooMany(t *testing.T) {
	s := startSite(t, false, files(nil))
	config := ""
	for i := range maxSecretDomains + 2 {
		config += fmt.Sprintf("server { server_name d%d.com; listen %s; }", i, s.port())
	}
	result := scanConfig(t, config)
	expect(t, result, "", "nginx_too_many 2")
	covered := 0 // which ones is different every day
	for i := range maxSecretDomains + 2 {
		if covers(result, fmt.Sprintf("d%d.com", i)) {
			covered++
		}
	}
	if covered != maxSecretDomains {
		t.Errorf("%d domains are covered", covered)
	}
}

func TestSecretFilesUnreadableConfig(t *testing.T) {
	s := startSite(t, false, files(map[string]string{"/.env": realEnv}))
	result := scanConfig(t, "include missing.conf; server { server_name a.com; listen "+s.port()+"; }")
	expect(t, result, "a.com/.env secret_env", "nginx_unreadable /etc/nginx/missing.conf")
	if covers(result, "a.com") || covers(result, "gone.com") {
		t.Error("nothing is covered when a part of the configuration is unknown")
	}
}

func TestSecretFilesOtherServers(t *testing.T) {
	for name, test := range map[string]struct {
		files  []string
		notes  string
		covers bool
	}{
		"nothing":          {covers: true},
		"apache":           {files: []string{"etc/apache2/apache2.conf"}, covers: true},
		"redhat apache":    {files: []string{"etc/httpd/conf/httpd.conf"}, covers: true},
		"apache elsewhere": {files: []string{"usr/sbin/httpd"}, notes: "apache_unreadable /etc/apache2/apache2.conf"},
		"only a folder":    {files: []string{"etc/apache2/conf-available/x.conf"}, covers: true},
		"empty caddyfile":  {files: []string{"etc/caddy/Caddyfile"}, covers: true},
		"caddy elsewhere":  {files: []string{"usr/bin/caddy"}, notes: "caddy_unreadable /etc/caddy/Caddyfile"},
		"caddy with json":  {files: []string{"etc/caddy/Caddyfile", "etc/caddy/caddy.json"}, notes: "caddy_unreadable /etc/caddy/caddy.json"},
		"nginx elsewhere":  {files: []string{"usr/local/nginx/conf/nginx.conf"}, notes: "nginx_unreadable /etc/nginx/nginx.conf"},
		"all three broken": {files: []string{"usr/sbin/nginx", "usr/sbin/httpd", "usr/bin/caddy"},
			notes: "nginx_unreadable /etc/nginx/nginx.conf\napache_unreadable /etc/apache2/apache2.conf\ncaddy_unreadable /etc/caddy/Caddyfile"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for _, file := range test.files {
				path := filepath.Join(root, file)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			result := scanWith(t, testCheck(t, root))
			expect(t, result, "", test.notes)
			if covers(result, "a.com") != test.covers {
				t.Error("wrong Covers")
			}
		})
	}
}

// A site can move into a container, and its file is still open there.
func TestSecretFilesMovedToContainer(t *testing.T) {
	version := map[string]string{"NGINX_VERSION": "1.27"}
	for _, test := range []struct {
		server assess.Server
		notes  string
		covers bool
	}{
		{assess.Server{NetworkRead: true, Containers: []model.Container{{Name: "web", State: "running", Versions: version}}}, "secret_other_server Nginx (web)", false},
		{assess.Server{NetworkRead: true, Containers: []model.Container{{Name: "old", State: "exited", Versions: version}, {Name: "db", State: "running"}}}, "", true},
		{assess.Server{NetworkRead: true, Containers: []model.Container{{Name: "proxy", State: "running", Image: "docker.io/library/caddy:2"}}}, "secret_other_server proxy", false},
		{assess.Server{NetworkRead: true, Containers: []model.Container{{Name: "app", State: "running", Image: "me/app", Ports: []model.PublishedPort{{Proto: "tcp", HostPort: 443}}}}}, "secret_other_server app", false},
		{assess.Server{}, "", false}, // the containers are not known
	} {
		check := testCheck(t, t.TempDir())
		check.server = test.server
		result := scanWith(t, check)
		expect(t, result, "", test.notes)
		if covers(result, "a.com") != test.covers {
			t.Errorf("%+v: wrong Covers", test.server)
		}
	}
}

func TestSecretFilesInside(t *testing.T) {
	s := startSite(t, false, files(map[string]string{"/.env": realEnv}))
	result := scanConfig(t, "server { server_name a.com; listen 127.0.0.1:"+s.port()+"; }")
	expect(t, result, "a.com/.env secret_env,secret_inside", "")
}

func TestSecretFilesCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	check := testCheck(t, writeNginx(t, map[string]string{"nginx.conf": "http { server {} }"}))
	if _, err := check.run(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("error %v", err)
	}
}
