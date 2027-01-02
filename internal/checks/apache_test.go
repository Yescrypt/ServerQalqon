package checks

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// writeFiles makes a root folder with these files.
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func testdata(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// described lists every server as "names listen listen", "+tls" after those with TLS.
func described(config nginxConfig) string {
	lines := []string{}
	for _, server := range config.servers {
		line := strings.Join(server.names, ",")
		for _, listen := range server.listens {
			line += " " + listen.address.String()
			if listen.tls {
				line += "+tls"
			}
		}
		if server.closes {
			line += " closes"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// expiring gives every name a certificate that is nearly over.
func expiring(t *testing.T, left time.Duration) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		c := certificateFor(t, hello.ServerName, left, 90*testDay)
		return &c, nil
	}
}

func TestApacheDebianDefaults(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"etc/apache2/apache2.conf":                   testdata(t, "apache/apache2.conf"),
		"etc/apache2/ports.conf":                     testdata(t, "apache/ports.conf"),
		"etc/apache2/sites-enabled/000-default.conf": testdata(t, "apache/000-default.conf"),
		"etc/apache2/mods-enabled/x.load":            "LoadModule x /usr/lib/x.so\n",
	})
	config := readApache(root)
	if config.problem != "" || described(config) != " 0.0.0.0:80" || config.servers[0].limited {
		t.Errorf("%q %q", config.problem, described(config))
	}
	if err := os.WriteFile(filepath.Join(root, "etc/apache2/sites-enabled/ssl.conf"), []byte(testdata(t, "apache/default-ssl.conf")), 0o644); err != nil {
		t.Fatal(err)
	}
	config = readApache(root)
	if config.problem != "" || described(config) != " 0.0.0.0:80\n 0.0.0.0:443+tls" {
		t.Errorf("%q %q", config.problem, described(config))
	}
}

func TestApacheSyntax(t *testing.T) {
	config := readApache(writeFiles(t, map[string]string{
		"etc/httpd/conf/httpd.conf": `ServerRoot "/etc/httpd"
# a comment that goes on \
Listen 9999
listen 80
LISTEN 443 https
Listen [::]:8080
Define domain example.com
ServerName main.test
Include conf.d
IncludeOptional nothing/*.conf
IncludeOptional nothing.conf
<Directory "/var/www">
	ServerName ignored.test
</Directory>
`,
		"etc/httpd/conf.d/a.conf": `<VirtualHost *:443 [::1]:8080>
  ServerName https://${domain}:443
  ServerAlias www.${domain} \
      *.${domain}
  <IfModule mod_ssl.c>
    SSLEngine On
  </IfModule>
  ErrorLog ${APACHE_LOG_DIR}/x
</VirtualHost>
<virtualhost _default_:80>
</virtualhost>
<VirtualHost 10.0.0.5>
  ServerName 'ip.test'
</VirtualHost>
`}))
	want := "example.com,www.example.com,*.example.com 0.0.0.0:443+tls [::1]:8080+tls\n" +
		"main.test 0.0.0.0:80\n" +
		"ip.test 10.0.0.5:80 10.0.0.5:443\n" +
		"main.test [::]:8080"
	if config.problem != "" || described(config) != want {
		t.Errorf("%q\n%s", config.problem, described(config))
	}
}

func TestApacheNotUnderstood(t *testing.T) {
	double := "Define a xxxxxxxxxxxxxxxx\n" + strings.Repeat("Define a ${a}${a}\n", 60)
	for name, text := range map[string]string{
		"variable":        "Listen 80\n<VirtualHost *:80>\nServerName ${HOST}\n</VirtualHost>",
		"include loop":    "Include apache2.conf",
		"missing include": "Include no.conf",
		"not closed":      "Listen 80\n<VirtualHost *:80>",
		"wrong end":       "</VirtualHost>",
		"quote":           `ServerName "a`,
		"host name":       "Listen 80\n<VirtualHost a.test:80>\n</VirtualHost>",
		"macro":           "<Macro x $a>\n</Macro>",
		"use":             "Use site a.test",
		"no listen":       "<VirtualHost *:80>\n</VirtualHost>",
		"binary":          "\x00<\x01",
		"growing":         double,
		"too deep":        strings.Repeat("<IfModule x>\n", 1000),
		"too large":       strings.Repeat("#", maxNginxFileSize+1),
	} {
		if readApache(writeFiles(t, map[string]string{"etc/apache2/apache2.conf": text})).problem == "" {
			t.Errorf("%s: no problem", name)
		}
	}
	many := "Listen 80\n" + strings.Repeat("<VirtualHost *:80>\n</VirtualHost>\n", maxNginxServers+3)
	if got := readApache(writeFiles(t, map[string]string{"etc/apache2/apache2.conf": many})); got.dropped != 3 {
		t.Errorf("dropped %d", got.dropped)
	}
	// A folder that links to itself twice must not be walked for ever.
	root := writeFiles(t, map[string]string{"etc/apache2/apache2.conf": "Include d", "etc/apache2/d/x": ""})
	for _, link := range []string{"a", "b"} {
		if err := os.Symlink(".", filepath.Join(root, "etc/apache2/d", link)); err != nil {
			t.Fatal(err)
		}
	}
	if readApache(root).problem == "" {
		t.Error("link loop: no problem")
	}
}

func TestCaddyDefault(t *testing.T) {
	config := readCaddy(writeFiles(t, map[string]string{"etc/caddy/Caddyfile": testdata(t, "caddy/Caddyfile")}))
	if config.problem != "" || described(config) != " 0.0.0.0:80" {
		t.Errorf("%q %q", config.problem, described(config))
	}
}

func TestCaddySyntax(t *testing.T) {
	config := readCaddy(writeFiles(t, map[string]string{
		"etc/caddy/Caddyfile": `{
	email a@b.test
	servers {
		trusted_proxies static private_ranges
	}
}
(common) {
	respond "{" # a quoted bracket
	respond <<END
	} }
	END 200
}
import sites/*.caddy
import none/*
a.test, www.a.test,
*.a.test {
	import common
	reverse_proxy {$UPSTREAM} {
		header_up Host {host}
	}
}
http://b.test https://c.test:8443 {
	bind 127.0.0.1 [::1]
}
localhost:2000 :3000 {
	tls internal
}
:81 {
	abort
}
`,
		"etc/caddy/sites/d.caddy": "d.test {\n\timport common\n}\n"}))
	want := "d.test 0.0.0.0:443+tls 0.0.0.0:80\n" +
		"a.test 0.0.0.0:443+tls 0.0.0.0:80\n" +
		"www.a.test 0.0.0.0:443+tls 0.0.0.0:80\n" +
		"*.a.test 0.0.0.0:443+tls 0.0.0.0:80\n" +
		"b.test 127.0.0.1:80 [::1]:80\n" +
		"c.test 127.0.0.1:8443+tls [::1]:8443+tls\n" +
		"localhost 0.0.0.0:2000+tls\n" +
		" 0.0.0.0:3000\n" +
		" 0.0.0.0:81 closes"
	if config.problem != "" || described(config) != want {
		t.Errorf("%q\n%s", config.problem, described(config))
	}
}

func TestCaddyOptionsAndOneSite(t *testing.T) {
	for text, want := range map[string]string{
		"a.test\n\nfile_server\n":                                    "a.test 0.0.0.0:443+tls 0.0.0.0:80",
		"{\n http_port 8080\n https_port 8443\n}\na.test {\n}":       "a.test 0.0.0.0:8443+tls 0.0.0.0:8080",
		"{\n auto_https off\n default_bind 10.0.0.1\n}\na.test {\n}": "a.test 10.0.0.1:443+tls",
	} {
		config := readCaddy(writeFiles(t, map[string]string{"etc/caddy/Caddyfile": text}))
		if config.problem != "" || described(config) != want {
			t.Errorf("%q: %q %q", text, config.problem, described(config))
		}
	}
}

func TestCaddyNotUnderstood(t *testing.T) {
	grow := ""
	for i := range 40 {
		grow += fmt.Sprintf("(s%d) {\n import s%d\n import s%d\n}\n", i+1, i, i)
	}
	for name, text := range map[string]string{
		"variable address": "{$DOMAIN} {\n}",
		"variable import":  "import {$FILE}",
		"not closed":       "a.test {",
		"closed too often": "a.test {\n}\n}\nb.test {\n}",
		"quote":            `a.test "`,
		"heredoc":          "a.test {\n respond <<A\n}",
		"missing import":   "import no.caddy",
		"self import":      "import Caddyfile",
		"snippet loop":     "(a) {\n import a\n}\nimport a",
		"snippets double":  "(s0) {\n}\n" + grow + "import s40",
		"bind name":        "a.test {\n bind example.com\n}",
		"scheme":           "ws://a.test {\n}",
		"port":             "a.test:http {\n}",
		"stray line":       "a.test {\n}\nfile_server",
		"too large":        strings.Repeat("#", maxNginxFileSize+1),
	} {
		start := time.Now()
		if readCaddy(writeFiles(t, map[string]string{"etc/caddy/Caddyfile": text})).problem == "" {
			t.Errorf("%s: no problem", name)
		}
		if time.Since(start) > 5*time.Second {
			t.Errorf("%s: too slow", name)
		}
	}
}

func TestSitesOfSeveralWebServers(t *testing.T) {
	apache := startSite(t, false, files(map[string]string{"/.env": realEnv}))
	caddy := startSite(t, true, files(map[string]string{"/.git/HEAD": "ref: refs/heads/main\n"}))
	nginx := startSite(t, false, files(map[string]string{"/dump.sql": "PGDMP"}))
	root := writeFiles(t, map[string]string{
		"etc/nginx/nginx.conf": "http { server { listen " + nginx.port() + "; server_name n.test; } }",
		"etc/apache2/apache2.conf": "Listen 127.0.0.1:" + apache.port() + "\n<VirtualHost *:" + apache.port() +
			">\nServerName a.test\n</VirtualHost>",
		"etc/caddy/Caddyfile": "https://c.test:" + caddy.port() + " {\n}",
	})
	result := scanWith(t, testCheck(t, root))
	expect(t, result, "a.test/.env secret_env,secret_inside\nc.test/.git/HEAD secret_git\nn.test/dump.sql secret_backup", "")
	for _, name := range []string{"a.test", "c.test", "n.test", "gone.test"} {
		if !covers(result, name) {
			t.Errorf("%s was checked", name)
		}
	}

	caddy.TLS.Certificates = nil
	caddy.TLS.GetCertificate = expiring(t, testDay)
	result, err := testCheck(t, root).certificates(time.Now).Run(t.Context())
	if err != nil || len(result.Findings) != 1 || result.Findings[0].Subject != "c.test" {
		t.Fatalf("%+v %v", result.Findings, err)
	}

	// A broken configuration of one must not close findings of any.
	if err := os.WriteFile(filepath.Join(root, "etc/caddy/Caddyfile"), []byte("{$X} {\n}"), 0o644); err != nil {
		t.Fatal(err)
	}
	result = scanWith(t, testCheck(t, root))
	if !slices.Contains(strings.Split(notes(result), "\n"), "caddy_unreadable /etc/caddy/Caddyfile") || covers(result, "c.test") {
		t.Errorf("%s", notes(result))
	}
}
