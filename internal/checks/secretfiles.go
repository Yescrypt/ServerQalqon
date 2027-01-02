package checks

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	maxSecretDomains = 200
	secretBodySize   = 4 << 10
	secretHeaderSize = 64 << 10
	// Less than checkTime: when that one ends, all results are thrown away.
	secretTotalTime  = 5 * time.Minute
	secretDomainTime = 15 * time.Second
)

// Reason codes of open secret files.
const (
	ReasonSecretEnv    = "secret_env"
	ReasonSecretGit    = "secret_git"
	ReasonSecretBackup = "secret_backup"
	ReasonSecretInside = "secret_inside" // still red: a proxy may bring visitors there
	// Yellow: the web server lets in only some addresses, and we are one.
	ReasonSecretLimited = "secret_limited"
)

// secretFile is one path that must not be public. The path alone proves
// nothing, many sites answer 200 to everything, so the content must look right.
type secretFile struct {
	path    string
	reason  string
	looksOK func(body []byte) bool
}

var secretFiles = []secretFile{
	{"/.env", ReasonSecretEnv, looksLikeEnv},
	{"/.env.backup", ReasonSecretEnv, looksLikeEnv},
	{"/.env.local", ReasonSecretEnv, looksLikeEnv},
	{"/.git/HEAD", ReasonSecretGit, looksLikeGitHead},
	{"/.git/config", ReasonSecretGit, looksLikeGitConfig},
	{"/backup.zip", ReasonSecretBackup, looksLikeZip},
	{"/backup.sql", ReasonSecretBackup, looksLikeSQL},
	{"/dump.sql", ReasonSecretBackup, looksLikeSQL},
}

var (
	envLine     = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_.]*[ \t]*=[ \t]*[^\s]`)
	envOnlyLine = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]*[A-Z0-9][ \t]*=[ \t]*[^\s]`)
	gitHead     = regexp.MustCompile(`^(?:ref: refs/|[0-9a-f]{40}\s*$)`)
	sqlText     = regexp.MustCompile(`(?im)create table|insert into|^-- .*\bdump\b|\APGDMP`)
	domainRegex = regexp.MustCompile(`^[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*$`)
)

func looksLikeHTML(body []byte) bool {
	return bytes.HasPrefix(bytes.TrimLeft(body, "\ufeff \t\r\n"), []byte("<"))
}

// looksLikeEnv wants two settings. One is enough when its name is written the
// way secrets are, as in a file with nothing but DATABASE_URL.
func looksLikeEnv(body []byte) bool {
	return !looksLikeHTML(body) && (len(envLine.FindAllIndex(body, 2)) == 2 || envOnlyLine.Match(body))
}

func looksLikeGitHead(body []byte) bool { return gitHead.Match(body) }

func looksLikeGitConfig(body []byte) bool {
	return !looksLikeHTML(body) && bytes.Contains(body, []byte("[core]"))
}

func looksLikeZip(body []byte) bool { return bytes.HasPrefix(body, []byte("PK")) }

func looksLikeSQL(body []byte) bool { return !looksLikeHTML(body) && sqlText.Match(body) }

// secretCheck has the parts that tests replace.
type secretCheck struct {
	root        string
	local       func() ([]netip.Addr, error) // addresses of this server
	dial        func(ctx context.Context, network, address string) (net.Conn, error)
	randomPath  func() string
	requestTime time.Duration
	server      assess.Server // containers, which can have sites too
}

// SecretFiles asks Nginx, Apache and Caddy of this server for files that nobody should get,
// such as /.env. All requests stay on this server. What the files contain is
// looked at once and then forgotten: it is in no finding, note, log or error.
func SecretFiles(server assess.Server) Check { return newSecretCheck(server).check() }

func newSecretCheck(server assess.Server) secretCheck {
	return secretCheck{
		root:        "/",
		local:       interfaceAddresses,
		dial:        (&net.Dialer{}).DialContext,
		randomPath:  func() string { return "/serverqalqon-test-" + strings.ToLower(rand.Text()) },
		requestTime: 5 * time.Second,
		server:      server,
	}
}

func (c secretCheck) check() Check {
	return Check{Name: "secret_files", Kinds: []string{KindSecretFile}, Run: c.run}
}

func interfaceAddresses() ([]netip.Addr, error) {
	networks, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	addresses := []netip.Addr{}
	for _, network := range networks {
		if prefix, err := netip.ParsePrefix(network.String()); err == nil {
			addresses = append(addresses, prefix.Addr().Unmap())
		}
	}
	return addresses, nil
}

func (c secretCheck) run(ctx context.Context) (Result, error) {
	result := Result{Notes: c.otherServers()}
	// A site that is not here any more may have moved to another web server,
	// which we cannot ask. Then its file may still be open.
	moved := len(result.Notes) > 0 || !c.server.NetworkRead
	config, problems, installed := c.webServers()
	if !installed {
		result.Covers = func(model.Finding) bool { return !moved }
		return result, nil
	}
	local, err := c.local()
	if err != nil {
		return Result{}, err
	}
	result.Notes = append(result.Notes, problems...)
	scan := secretScan{secretCheck: c, local: local, config: config, result: &result, unchecked: map[string]bool{}}
	scan.all(ctx)
	complete := config.problem == "" && config.dropped == 0
	result.Covers = func(f model.Finding) bool {
		domain, _, _ := strings.Cut(f.Subject, "/")
		known := slices.ContainsFunc(scan.domains, func(d *secretDomain) bool { return d.name == domain })
		return complete && !scan.unchecked[domain] && (known || !moved)
	}
	return result, ctx.Err()
}

// webServer is one that we can read. The files tell that it is installed. The
// main file is looked for and not the folder: Debian packages such as
// javascript-common make /etc/apache2 without any Apache.
type webServer struct {
	note  string // when its configuration was not understood completely
	files []string
	read  func(root string) nginxConfig
}

var readableServers = []webServer{
	{"nginx_unreadable", []string{"etc/nginx/nginx.conf", "usr/sbin/nginx", "usr/local/nginx", "usr/local/openresty"}, readNginx},
	{"apache_unreadable", []string{apacheDebian, apacheRedHat, "usr/sbin/apache2", "usr/sbin/httpd"}, readApache},
	{"caddy_unreadable", []string{caddyFile, caddyJSON, "usr/bin/caddy", "usr/local/bin/caddy"}, readCaddy},
}

// webServers puts the sites of all web servers of this server into one list.
// Where two claim an address, only one of them can have it: the first is taken.
func (c secretCheck) webServers() (all nginxConfig, problems []assess.Note, installed bool) {
	all.defaults = map[netip.AddrPort]*nginxServer{}
	for _, web := range readableServers {
		if !c.hasAny(web.files...) {
			continue
		}
		installed = true
		config := web.read(c.root)
		all.servers = append(all.servers, config.servers...)
		all.dropped += config.dropped
		for address, server := range config.defaults {
			if all.defaults[address] == nil {
				all.defaults[address] = server
			}
		}
		if config.problem != "" {
			all.problem = config.problem
			problems = append(problems, assess.Note{Code: web.note,
				Params: map[string]string{"file": model.CleanName(config.problem)}})
		}
	}
	return all, problems, installed
}

// otherServers names the web servers whose sites this check does not know.
func (c secretCheck) otherServers() []assess.Note {
	notes := []assess.Note{}
	add := func(name string) {
		notes = append(notes, assess.Note{Code: "secret_other_server", Params: map[string]string{"name": name}})
	}
	for _, container := range c.server.Containers {
		switch {
		case container.State != "running":
		case container.Versions["NGINX_VERSION"] != "":
			add("Nginx (" + container.Name + ")")
		case servesWeb(container):
			add(container.Name)
		}
	}
	return notes
}

// servesWeb: a container on the ports of the web, or with the image of a web
// server, because one in the network of the server itself publishes nothing.
func servesWeb(container model.Container) bool {
	name, _, _ := strings.Cut(container.Image[strings.LastIndexByte(container.Image, '/')+1:], ":")
	return slices.Contains([]string{"nginx", "httpd", "caddy", "traefik", "haproxy", "openresty"}, name) ||
		slices.ContainsFunc(container.Ports, func(p model.PublishedPort) bool {
			return p.Proto == "tcp" && (p.HostPort == 80 || p.HostPort == 443)
		})
}

// hasAny is true also when we may not look: "not installed" must be certain.
func (c secretCheck) hasAny(paths ...string) bool {
	return slices.ContainsFunc(paths, func(path string) bool {
		_, err := os.Stat(filepath.Join(c.root, path))
		return !isMissing(err)
	})
}

// secretSite is one server block, at the address where we ask it.
type secretSite struct {
	target netip.AddrPort
	tls    bool
	inside bool // it listens only for this server or a private network
	// limited: the web server lets in only some addresses.
	limited bool
}

// secretDomain is one name with all server blocks that have it.
type secretDomain struct {
	name  string // safe for a header and a message, see plainDomain
	sites []secretSite
	// It has an address with TLS that cannot be reached from here.
	hiddenTLS bool
}

// secretScan is the state of one run.
type secretScan struct {
	secretCheck
	local     []netip.Addr
	config    nginxConfig
	domains   []*secretDomain
	result    *Result
	unchecked map[string]bool // by domain
}

func (s *secretScan) all(ctx context.Context) {
	limited, cancel := context.WithTimeout(ctx, secretTotalTime)
	defer cancel()
	s.findDomains()
	// Another order every day: slow or countless sites of one owner must not
	// always take the time of the same other sites.
	day := uint64(time.Now().Unix() / (24 * 60 * 60))
	mathrand.New(mathrand.NewPCG(day, 0)).Shuffle(len(s.domains), func(i, j int) {
		s.domains[i], s.domains[j] = s.domains[j], s.domains[i]
	})
	tooMany := s.config.dropped
	for i, domain := range s.domains {
		if i >= maxSecretDomains || limited.Err() != nil {
			tooMany++
			s.unchecked[domain.name] = true
			continue
		}
		s.askDomain(limited, domain)
	}
	if tooMany > 0 {
		s.result.Notes = append(s.result.Notes, assess.Note{Code: "nginx_too_many",
			Params: map[string]string{"count": strconv.Itoa(tooMany)}})
	}
}

func (s *secretScan) note(code, domain string) {
	s.unchecked[domain] = true
	s.result.Notes = append(s.result.Notes, assess.Note{Code: code, Params: map[string]string{"domain": domain}})
}

// plainDomain accepts only the characters of host names, because the name is
// put into a header, TLS and a message. ".example.com" includes example.com.
func plainDomain(name string) (string, bool) {
	name = strings.ToLower(strings.TrimPrefix(name, "."))
	return name, name != "_" && len(name) <= 253 && domainRegex.MatchString(name)
}

func (s *secretScan) findDomains() {
	byName := map[string]*secretDomain{}
	add := func(names []string, server *nginxServer, listens []nginxListen) {
		if server.refuses(listens) {
			return
		}
		site, reachable := s.bestSite(server, listens)
		for _, name := range names {
			// A domain without any site stays in the list, to be reported.
			if byName[name] == nil {
				byName[name] = &secretDomain{name: name}
				s.domains = append(s.domains, byName[name])
			}
			if reachable {
				byName[name].addSite(site)
			}
			if slices.ContainsFunc(listens, func(l nginxListen) bool { return l.tls }) && !(reachable && site.tls) {
				byName[name].hiddenTLS = true
			}
		}
	}
	for _, server := range s.config.servers {
		names := plainDomains(server.names)
		add(names, server, server.listens)
		if len(names) > 0 || server.closes {
			continue
		}
		if name, listens := s.nameless(server); len(listens) > 0 {
			add([]string{name}, server, listens)
		} else if name != "_" || len(server.listens) == 0 {
			// Nobody comes to "_" by accident when another server is the default.
			s.note("secret_no_answer", name)
		}
	}
}

func plainDomains(names []string) []string {
	plain := []string{}
	for _, name := range names {
		if domain, ok := plainDomain(name); ok {
			plain = append(plain, domain)
		}
	}
	slices.Sort(plain)
	return slices.Compact(plain)
}

// refuses tells that a server block gives no file to anybody on these addresses.
func (s *nginxServer) refuses(listens []nginxListen) bool {
	onlyTLS := len(listens) > 0 && !slices.ContainsFunc(listens, func(l nginxListen) bool { return !l.tls })
	return s.closes || s.rejectTLS && onlyTLS
}

// nameless handles a block that has only names such as "_", "*.example.com" or
// a regular expression. We do not invent a name for it. When it is the default
// server of an address, it answers to unknown names, so it is asked by that
// address. Otherwise we cannot be sure to reach it: there are no listens then.
func (s *secretScan) nameless(server *nginxServer) (name string, defaults []nginxListen) {
	for _, listen := range server.listens {
		if s.config.defaults[listen.address] == server {
			defaults = append(defaults, listen)
		}
	}
	if len(defaults) > 0 {
		// As it is listened on: our own address could change or tell too much.
		return defaults[0].address.String(), defaults
	}
	if len(server.names) > 0 && server.names[0] != "" {
		return model.CleanName(server.names[0]), nil
	}
	return "_", nil
}

func (d *secretDomain) addSite(site secretSite) {
	if slices.Contains(d.sites, site) {
		return
	}
	d.sites = append(d.sites, site)
	slices.SortStableFunc(d.sites, func(a, b secretSite) int { return a.order() - b.order() })
}

// order puts first what visitors get. Any user of a shared server can add a
// block with the name of another site on a strange port, and that must not take
// the requests away from the real site.
func (s secretSite) order() int {
	switch {
	case s.tls && s.target.Port() == 443:
		return 0
	case !s.tls && s.target.Port() == 80:
		return 1
	case s.tls:
		return 2
	}
	return 3
}

// bestSite takes one address of a server block, HTTPS if there is one: the same
// block gives the same files on all its addresses.
func (s *secretScan) bestSite(server *nginxServer, listens []nginxListen) (best secretSite, found bool) {
	inside := !slices.ContainsFunc(listens, func(l nginxListen) bool { return scopeOf(l.address.Addr().String()) == ScopePublic })
	for _, listen := range listens {
		if listen.tls && server.rejectTLS {
			continue
		}
		target, ok := s.target(listen.address)
		if ok && (!found || listen.tls && !best.tls) {
			best, found = secretSite{target, listen.tls, inside, server.limited}, true
		}
	}
	return best, found
}

// target tells where to connect for a listen address. For "all addresses" it is
// not loopback if possible: a site that is closed with "allow 127.0.0.1; deny
// all" would look open. When another block listens exactly on the address,
// Nginx gives it all those connections, so that one is no use either.
func (s *secretScan) target(listen netip.AddrPort) (netip.AddrPort, bool) {
	if !listen.Addr().IsUnspecified() {
		return listen, s.isLocal(listen.Addr())
	}
	addresses := slices.DeleteFunc(slices.Clone(s.local), func(a netip.Addr) bool { return a.IsLoopback() || a.IsLinkLocalUnicast() })
	addresses = append(addresses, netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback())
	for _, address := range addresses {
		target := netip.AddrPortFrom(address, listen.Port())
		if address.Is4() == listen.Addr().Is4() && s.config.defaults[target] == nil {
			return target, true
		}
	}
	return netip.AddrPort{}, false
}

func (s *secretScan) isLocal(address netip.Addr) bool {
	return address.IsLoopback() || slices.Contains(s.local, address)
}

// askDomain sends at most 10 requests, one after another. The first site gets 9
// of them: a random path and all files. If it only sends visitors to HTTPS, the
// next one gets them, and there is no request left for a third one.
// The last one goes to the other server block of this name, asking for the most
// important file. If that is no redirect to HTTPS, the block may give other
// files, for which no requests are left, and a note says so.
func (s *secretScan) askDomain(ctx context.Context, domain *secretDomain) {
	ctx, cancel := context.WithTimeout(ctx, secretDomainTime)
	defer cancel()
	if len(domain.sites) == 0 {
		s.note("secret_no_answer", domain.name)
		return
	}
	// A path that cannot exist shows what the site answers to everything.
	random, ok := s.ask(ctx, domain.sites[0], domain.name, s.randomPath())
	if !ok {
		s.note("secret_no_answer", domain.name)
		return
	}
	sites, moved := domain.sites, random.toHTTPS && len(domain.sites) > 1 && !domain.sites[0].tls
	if moved {
		sites = sites[1:]
		if random, ok = s.ask(ctx, sites[0], domain.name, s.randomPath()); !ok {
			s.note("secret_no_answer", domain.name)
			return
		}
	}
	found := map[string]bool{}
	limited := sites[0].limited
	allAnswered := true
	for _, file := range secretFiles {
		answer, ok := s.ask(ctx, sites[0], domain.name, file.path)
		allAnswered = allAnswered && ok
		found[file.path] = answer.has(file) && !random.has(file)
	}
	if !allAnswered {
		s.note("secret_no_answer", domain.name)
	}
	if others := sites[1:]; len(others) > 0 && moved {
		s.note("secret_partly_checked", domain.name)
	} else if len(others) > 0 {
		answer, _ := s.ask(ctx, others[0], domain.name, secretFiles[0].path)
		found[secretFiles[0].path] = found[secretFiles[0].path] || answer.has(secretFiles[0])
		// The other block may give what the first one keeps for some.
		limited = limited && (others[0].limited || answer.toHTTPS)
		if !answer.toHTTPS || len(others) > 1 {
			s.note("secret_partly_checked", domain.name)
		}
	}
	for _, file := range secretFiles {
		if found[file.path] {
			f := finding(KindSecretFile, model.Red, domain.name+file.path, file.reason)
			if limited {
				f.Severity = model.Yellow
				f.Reasons = append(f.Reasons, ReasonSecretLimited)
			} else if !slices.ContainsFunc(domain.sites, func(site secretSite) bool { return !site.inside }) {
				f.Reasons = append(f.Reasons, ReasonSecretInside)
			}
			s.result.Findings = append(s.result.Findings, f)
		}
	}
}

// secretAnswer lives only until its shape was checked.
type secretAnswer struct {
	status  int
	body    []byte // the first 4 KB
	toHTTPS bool   // a redirect to HTTPS
}

func (a secretAnswer) has(file secretFile) bool {
	return a.status == http.StatusOK && file.looksOK(a.body)
}

// ask sends one request. It returns false and no error on purpose: errors of
// net/http can quote what the server sent, and that can be a password.
//
// http.Client is not used for the same reason: its transport logs the bytes of
// a server that talks too early. Without it there are also no redirects, no
// proxy, no DNS and no shared connections that would have to be turned off.
func (s *secretScan) ask(ctx context.Context, site secretSite, host, path string) (secretAnswer, bool) {
	ctx, cancel := context.WithTimeout(ctx, s.requestTime)
	defer cancel()
	conn, err := s.connect(ctx, site, host)
	if err != nil {
		return secretAnswer{}, false
	}
	defer conn.Close()
	// Closing stops a read that waits, also when bytes come one by one.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+path, nil)
	if err != nil {
		return secretAnswer{}, false
	}
	request.Close = true
	request.Header.Set("User-Agent", "ServerQalqon")
	request.Header.Set("Accept-Encoding", "identity") // compressed text has no shape
	if err := request.Write(conn); err != nil {
		return secretAnswer{}, false
	}
	return readSecretAnswer(conn, request)
}

// connect is the only place that opens a connection. It takes an address and
// never a name, and refuses every address that is not of this server.
func (s *secretScan) connect(ctx context.Context, site secretSite, host string) (net.Conn, error) {
	if !s.isLocal(site.target.Addr()) {
		return nil, errors.New("not an address of this server")
	}
	conn, err := s.dial(ctx, "tcp", site.target.String())
	if err != nil || !site.tls {
		return conn, err
	}
	// The certificate is not verified: we talk to our own server, often under
	// a name it has no valid certificate for, and we send nothing secret.
	config := &tls.Config{InsecureSkipVerify: true}
	if _, err := netip.ParseAddrPort(host); err != nil { // an address is not allowed in SNI
		config.ServerName = host
	}
	secure := tls.Client(conn, config)
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return secure, nil
}

func readSecretAnswer(conn io.Reader, request *http.Request) (secretAnswer, bool) {
	limited := io.LimitReader(conn, secretHeaderSize+2*secretBodySize) // twice: chunks need space
	response, err := http.ReadResponse(bufio.NewReader(limited), request)
	if err != nil {
		return secretAnswer{}, false
	}
	// Body.Close is not called: it would read the rest of a large backup.
	body, err := io.ReadAll(io.LimitReader(response.Body, secretBodySize))
	if err != nil || !saysSomething(response) {
		return secretAnswer{}, false
	}
	isRedirect := response.StatusCode >= 300 && response.StatusCode < 400
	return secretAnswer{status: response.StatusCode, body: body,
		toHTTPS: isRedirect && strings.HasPrefix(response.Header.Get("Location"), "https://")}, true
}

// saysSomething is false for answers that do not tell whether the file is
// there: the application is down, we ask too fast, or the text is compressed.
// They must not close an older finding.
func saysSomething(response *http.Response) bool {
	switch code := response.StatusCode; {
	case code < 200, code >= 500, code == http.StatusBadRequest, code == http.StatusRequestTimeout,
		code == http.StatusMisdirectedRequest, code == http.StatusTooManyRequests:
		return false
	case code == http.StatusOK:
		encoding := response.Header.Get("Content-Encoding")
		return encoding == "" || strings.EqualFold(encoding, "identity")
	}
	return true
}
