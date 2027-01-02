package checks

import (
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func limitedOnes(config nginxConfig) []bool {
	limited := []bool{}
	for _, server := range config.servers {
		limited = append(limited, server.limited)
	}
	return limited
}

func TestNginxAccess(t *testing.T) {
	const closed = "allow 10.0.0.0/8; deny all;"
	for text, want := range map[string]bool{
		"server { " + closed + " }":                  true,
		closed + " server { }":                       true,
		"server { } " + closed:                       true,
		"server { location / { " + closed + " } }":   true,
		"server { location / { include in.conf; } }": true,
		"server { " + closed + " location /a { } }":  true,
		"server { location / { " + closed + ` } location ~ \.php$ { } location /img/ { } }`: true,
		"server { satisfy any; auth_basic x; " + closed + " }":                              true,
		"server { }":                                                          false,
		"server { allow 10.0.0.1; }":                                          false,
		"server { deny 10.0.0.1; }":                                           false,
		"server { allow all; deny all; }":                                     false,
		"server { allow 0.0.0.0/0; deny all; }":                               false,
		closed + " server { allow all; }":                                     false,
		"server { " + closed + " location /.env { allow all; } }":             false,
		"server { " + closed + ` location ~ /\. { allow all; } }`:             false,
		"server { " + closed + " location /a { location / { allow all; } } }": false,
		"server { location / { " + closed + " } location = /.env { } }":       false,
		"server { location /app/ { " + closed + " } }":                        false,
		"server { satisfy any; auth_request /x; " + closed + " }":             false,
		"server { " + closed + " location / { include no.conf; } }":           false,
	} {
		config := readNginx(writeNginx(t, map[string]string{"nginx.conf": "http { " + text + " }", "in.conf": closed}))
		if config.problem != "" || config.servers[0].limited != want {
			t.Errorf("%s: %v %q", text, limitedOnes(config), config.problem)
		}
	}
}

func TestApacheAccess(t *testing.T) {
	for text, want := range map[string]bool{
		"<Location />\nRequire ip 10.0.0.0/8\n</Location>":                                               true,
		"<Location />\nRequire local\n</Location>":                                                       true,
		"<Directory /srv/app>\nRequire ip 10.0.0.0/8\nRequire valid-user\n</Directory>":                  true,
		"<Directory /srv>\n<RequireAny>\nRequire local\nRequire all denied\n</RequireAny>\n</Directory>": true,
		"": false,
		"<Location />\nRequire all granted\n</Location>":                                                                false,
		"<Location />\nRequire ip 10.0.0.1\nRequire all granted\n</Location>":                                           false,
		"<Location />\nRequire not ip 10.0.0.1\n</Location>":                                                            false,
		"<Directory />\nRequire all denied\n</Directory>":                                                               false, // the file came from elsewhere
		"ProxyPass / http://127.0.0.1:3000/\n<Directory />\nRequire local\n</Directory>":                                false,
		"RewriteRule ^/(.*)$ http://127.0.0.1:3000/$1 [P,L]\n<Directory />\nRequire local\n</Directory>":                false,
		"<Location />\nProxyPass http://127.0.0.1:3000/\n</Location>\n<Directory />\nRequire local\n</Directory>":       false,
		"ProxyPass / http://127.0.0.1:3000/\n<Location />\nRequire local\n</Location>":                                  true,
		"Alias /icons/ /usr/share/icons/\nProxyPass /api http://127.0.0.1/\n<Directory />\nRequire local\n</Directory>": true,
		"<Location /app>\nRequire local\n</Location>":                                                                   false,
		"<Directory /other>\nRequire local\n</Directory>":                                                               false,
		"<Directory /srv>\nRequire local\n</Directory>\n<Directory /srv/app>\nRequire all granted\n</Directory>":        false,
		"<Directory /srv/app>\nRequire local\n</Directory>\n<Files .env>\nRequire all granted\n</Files>":                false,
		"<Location />\nRequire local\n</Location>\n<Location /.env>\nRequire all granted\n</Location>":                  false,
		"<Location />\n<RequireAll>\nRequire local\n</RequireAll>\n</Location>":                                         false,
		"<Location />\n<If true>\nRequire local\n</If>\n</Location>":                                                    false,
		"<Location />\n<Limit POST>\nRequire local\n</Limit>\n</Location>":                                              false,
		"<Location />\nOrder deny,allow\nDeny from all\n</Location>":                                                    false,
	} {
		config := readApache(writeFiles(t, map[string]string{"etc/apache2/apache2.conf": "Listen 80\n<VirtualHost *:80>\nDocumentRoot /srv/app/\n" + text + "\n</VirtualHost>"}))
		if config.problem != "" || config.servers[0].limited != want {
			t.Errorf("%q: %v %q", text, limitedOnes(config), config.problem)
		}
	}
}

func TestCaddyAccess(t *testing.T) {
	for text, want := range map[string]bool{
		"@out not remote_ip private_ranges\nrespond @out 403\nfile_server":             true,
		"@out {\n not client_ip 10.0.0.0/8\n}\nabort @out\nfile_server":                true,
		"@in remote_ip 10.0.0.0/8\nhandle @in {\n file_server\n}\nhandle {\n abort\n}": true,
		"@in remote_ip 10.0.0.0/8\nhandle @in {\n file_server\n}\nrespond \"no\" 403":  true,
		"file_server": false,
		"@out not remote_ip 10.0.0.0/8\nrespond @out 200":                      false,
		"@out not remote_ip 0.0.0.0/0\nabort @out":                             false,
		"@in remote_ip 10.0.0.0/8\nabort @in":                                  false,
		"@out not remote_ip 10.0.0.0/8\nabort @out\nhandle {\n file_server\n}": false,
		"@in remote_ip 10.0.0.0/8\nhandle @in {\n file_server\n}\nfile_server": false,
		"@out {\n not remote_ip 10.0.0.0/8\n path /admin\n}\nabort @out":       false,
		"respond /admin 403": false,
	} {
		config := readCaddy(writeFiles(t, map[string]string{"etc/caddy/Caddyfile": "a.test {\n" + text + "\n}"}))
		if config.problem != "" || config.servers[0].limited != want {
			t.Errorf("%q: %v %q", text, limitedOnes(config), config.problem)
		}
	}
}

func TestSecretFilesLimited(t *testing.T) {
	s := startSite(t, false, files(map[string]string{"/.env": realEnv}))
	listen := "listen " + s.port() + "; "
	result := scanConfig(t, "server { "+listen+"server_name a.test; allow 127.0.0.0/8; deny all; }")
	expect(t, result, "a.test/.env secret_env,secret_limited", "")
	if result.Findings[0].Severity != model.Yellow {
		t.Error("still red")
	}
}
