// This file reads the Caddyfile into the same server list that the Nginx reader
// builds: one server per site address. It knows only what tells names,
// addresses and TLS. A JSON configuration is not read, and we say so.

package checks

import (
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	caddyFile = "/etc/caddy/Caddyfile"
	caddyJSON = "/etc/caddy/caddy.json"
	// Snippets that import each other could go on for ever.
	maxCaddyTokens = 200_000
)

var caddyMarker = regexp.MustCompile(`^<<([A-Za-z0-9_-]+)\r?\n`)

type caddyToken struct {
	text   string
	quoted bool // a quoted "{" opens no block
	first  bool // the first on its line
}

func (t caddyToken) is(text string) bool { return !t.quoted && t.text == text }

// caddyReader uses the Nginx reader for files, limits and the problem.
type caddyReader struct {
	nginxReader
	snippets map[string][]caddyToken
	tokens   []caddyToken // the whole configuration, imports put in
	seen     int

	httpPort, httpsPort uint16
	defaultBind         []string
	redirects           bool // automatic HTTPS also listens on the HTTP port
}

func readCaddy(root string) nginxConfig {
	r := caddyReader{nginxReader: nginxReader{root: root, open: map[string]bool{}},
		snippets: map[string][]caddyToken{}, httpPort: 80, httpsPort: 443, redirects: true}
	// Caddy may run with a JSON file, or with what came over its admin API.
	if r.exists(caddyJSON) {
		r.fail(caddyJSON)
	}
	r.readFile(caddyFile, 0)
	if !r.parse() {
		r.fail(caddyFile)
	}
	r.finish()
	return r.config
}

func (r *caddyReader) readFile(path string, depth int) {
	content, ok := r.load(path)
	if !ok {
		return
	}
	tokens, ok := caddyTokens(content)
	if !ok {
		r.fail(path)
		return
	}
	r.open[path] = true
	defer delete(r.open, path)
	if !r.splice(path, tokens, depth) {
		r.fail(path)
	}
}

// splice appends tokens, with the content of snippets and files in the place of
// "import". It is false when the text cannot be understood.
func (r *caddyReader) splice(file string, tokens []caddyToken, depth int) bool {
	if depth > maxNginxDepth {
		return false
	}
	level := 0
	for i := 0; i < len(tokens); i++ {
		if r.seen++; r.seen > maxCaddyTokens {
			return false
		}
		t := tokens[i]
		switch {
		case t.is("{"):
			level++
		case t.is("}"):
			level--
		case level == 0 && t.first && isSnippet(tokens, i):
			end := caddyClosing(tokens, i+1)
			if end < 0 {
				return false
			}
			r.snippets[strings.Trim(t.text, "()")] = tokens[i+2 : end]
			i = end
			continue
		case t.first && t.is("import"):
			last := i
			for last+1 < len(tokens) && !tokens[last+1].first && !tokens[last+1].is("{") {
				last++
			}
			if last == i || !r.imported(file, tokens[i+1].text, depth) {
				return false
			}
			// A block given to the snippet has only directives for it.
			if last+1 < len(tokens) && tokens[last+1].is("{") && !tokens[last+1].first {
				if last = caddyClosing(tokens, last+1); last < 0 {
					return false
				}
			}
			i = last
			continue
		}
		r.tokens = append(r.tokens, t)
	}
	return true
}

func isSnippet(tokens []caddyToken, i int) bool {
	name := tokens[i].text
	return strings.HasPrefix(name, "(") && strings.HasSuffix(name, ")") && i+1 < len(tokens) && tokens[i+1].is("{")
}

func (r *caddyReader) imported(file, pattern string, depth int) bool {
	if snippet, ok := r.snippets[pattern]; ok {
		return r.splice(file, snippet, depth+1)
	}
	if strings.Contains(pattern, "{") {
		return false // a variable
	}
	if !strings.HasPrefix(pattern, "/") {
		pattern = filepath.Dir(file) + "/" + pattern
	}
	r.path = file
	for _, path := range r.expand(pattern) {
		r.readFile(path, depth+1)
	}
	return true
}

// caddyTokens cuts the text like Caddy does.
func caddyTokens(text string) ([]caddyToken, bool) {
	tokens := []caddyToken{}
	first := true
	for i := 0; i < len(text); {
		rest := text[i:]
		switch c := text[i]; {
		case c == '\n':
			first = true
			i++
		case isNginxSpace(c):
			i++
		case strings.HasPrefix(rest, "\\\n"): // the line goes on
			i += 2
		case c == '#':
			if end := strings.IndexByte(rest, '\n'); end >= 0 {
				i += end
			} else {
				i = len(text)
			}
		case c == '"' || c == '`':
			end := i + 1
			for end < len(text) && text[end] != c {
				if c == '"' && text[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(text) {
				return nil, false
			}
			tokens = append(tokens, caddyToken{strings.ReplaceAll(text[i+1:end], `\"`, `"`), true, first})
			first, i = false, end+1
		case caddyMarker.MatchString(rest):
			length, ok := heredocLength(rest)
			if !ok {
				return nil, false
			}
			tokens = append(tokens, caddyToken{"", true, first})
			first, i = false, i+length
		default:
			end := i
			for end < len(text) && !isNginxSpace(text[end]) {
				end++
			}
			tokens = append(tokens, caddyToken{text[i:end], false, first})
			first, i = false, end
		}
	}
	return tokens, true
}

// heredocLength finds the line that starts with the marker of "<<MARKER".
func heredocLength(text string) (int, bool) {
	found := caddyMarker.FindStringSubmatch(text)
	for i := len(found[0]); i < len(text); {
		line, _, _ := strings.Cut(text[i:], "\n")
		word := strings.TrimLeft(line, " \t")
		if fields := strings.Fields(word); len(fields) > 0 && fields[0] == found[1] {
			return i + len(line) - len(word) + len(found[1]), true
		}
		i += len(line) + 1
	}
	return 0, false
}

// caddyClosing gives the "}" of the "{" at open, or -1.
func caddyClosing(tokens []caddyToken, open int) int {
	level := 0
	for i := open; i < len(tokens); i++ {
		if tokens[i].is("{") {
			level++
		} else if tokens[i].is("}") {
			if level--; level == 0 {
				return i
			}
		}
	}
	return -1
}

// parse reads the global options and then the site blocks.
func (r *caddyReader) parse() bool {
	tokens := r.tokens
	if len(tokens) > 0 && tokens[0].is("{") {
		end := caddyClosing(tokens, 0)
		if end < 0 || !r.options(tokens[1:end]) {
			return false
		}
		tokens = tokens[end+1:]
	}
	for sites := 0; len(tokens) > 0; sites++ {
		addresses, used := caddyAddresses(tokens)
		tokens = tokens[used:]
		body := tokens
		if len(tokens) > 0 && tokens[0].is("{") {
			end := caddyClosing(tokens, 0)
			if end < 0 {
				return false
			}
			body, tokens = tokens[1:end], tokens[end+1:]
		} else if sites == 0 {
			tokens = nil // the only site may be written without braces
		} else {
			return false
		}
		if len(addresses) == 0 {
			return false
		}
		// Named routes look like sites and are none.
		if !strings.HasPrefix(addresses[0], "&(") {
			r.site(addresses, body)
		}
	}
	return true
}

// caddyAddresses are on one line, or go on after a comma.
func caddyAddresses(tokens []caddyToken) (addresses []string, used int) {
	comma := false
	for used < len(tokens) && !tokens[used].is("{") && (used == 0 || !tokens[used].first || comma) {
		text := tokens[used].text
		comma = strings.HasSuffix(text, ",")
		addresses = append(addresses, strings.FieldsFunc(text, func(c rune) bool { return c == ',' })...)
		used++
	}
	return addresses, used
}

// directives calls do for each line of a block, not of the blocks inside.
func directives(body []caddyToken, do func(name string, args []string)) {
	for i := 0; i < len(body); i++ {
		if body[i].is("{") {
			if end := caddyClosing(body, i); end >= 0 {
				i = end
			}
			continue
		}
		if !body[i].first || body[i].is("}") {
			continue
		}
		args := []string{}
		for j := i + 1; j < len(body) && !body[j].first && !body[j].is("{"); j++ {
			args = append(args, body[j].text)
		}
		do(body[i].text, args)
	}
}

func (r *caddyReader) options(body []caddyToken) bool {
	ok := true
	directives(body, func(name string, args []string) {
		if len(args) == 0 {
			return
		}
		switch name {
		case "http_port", "https_port":
			port, err := strconv.ParseUint(args[0], 10, 16)
			ok = ok && err == nil && port > 0
			if name == "http_port" {
				r.httpPort = uint16(port)
			} else {
				r.httpsPort = uint16(port)
			}
		case "default_bind":
			r.defaultBind = args
		case "auto_https":
			r.redirects = !slices.Contains(args, "off") && !slices.Contains(args, "disable_redirects")
		}
	})
	return ok
}

func (r *caddyReader) site(addresses []string, body []caddyToken) {
	bind := r.defaultBind
	abort, other := false, false
	directives(body, func(name string, args []string) {
		switch {
		case name == "bind":
			bind = args
		case name == "abort" && len(args) == 0:
			abort = true
		case name != "tls" && name != "log":
			other = true
		}
	})
	ips := r.bindAddresses(bind)
	limited := caddyLimits(body)
	for _, address := range addresses {
		if r.entries += 1 + len(ips); r.entries > maxNginxEntries {
			r.fail(caddyFile)
			return
		}
		if len(r.config.servers) >= maxNginxServers {
			r.config.dropped++
			continue
		}
		server, err := r.server(address, ips)
		if err != nil {
			r.fail(caddyFile)
			continue
		}
		server.closes = abort && !other
		server.limited = limited
		r.config.servers = append(r.config.servers, server)
	}
}

// bindAddresses gives all addresses when there is no "bind".
func (r *caddyReader) bindAddresses(hosts []string) []netip.Addr {
	if len(hosts) == 0 {
		return []netip.Addr{netip.IPv4Unspecified()}
	}
	ips := []netip.Addr{}
	for _, host := range hosts {
		network, address, found := strings.Cut(host, "/")
		if !found {
			network, address = "tcp", host
		}
		// We speak neither to unix sockets nor to UDP.
		if strings.HasPrefix(network, "unix") || strings.HasPrefix(network, "udp") || strings.HasPrefix(network, "fd") {
			continue
		}
		if address == "localhost" {
			address = "127.0.0.1"
		}
		ip, err := netip.ParseAddr(strings.Trim(address, "[]"))
		if err != nil {
			r.fail(caddyFile)
			continue
		}
		ips = append(ips, ip.Unmap())
	}
	return ips
}

// server reads "[scheme://]host[:port]". A host name means HTTPS, unless the
// scheme or the port says HTTP.
func (r *caddyReader) server(address string, ips []netip.Addr) (*nginxServer, error) {
	scheme, rest, found := strings.Cut(address, "://")
	if !found {
		scheme, rest = "", address
	}
	rest, _, _ = strings.Cut(rest, "/")
	// A "{" is a variable that only Caddy knows.
	if strings.ContainsAny(rest, "{}()") || scheme != "" && scheme != "http" && scheme != "https" {
		return nil, errNginxSyntax
	}
	host, portText, err := net.SplitHostPort(rest)
	if err != nil {
		host, portText = strings.Trim(rest, "[]"), ""
	}
	port := r.httpsPort
	if scheme == "http" {
		port = r.httpPort
	}
	if portText != "" {
		number, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || number == 0 {
			return nil, errNginxSyntax
		}
		port = uint16(number)
	}
	secure := scheme == "https" || scheme == "" && port != r.httpPort && (port == r.httpsPort || host != "")
	server := &nginxServer{hasListen: true}
	if host != "" {
		server.names = []string{host}
	}
	for _, ip := range ips {
		// The site without a host name answers to unknown names.
		server.listens = append(server.listens, nginxListen{address: netip.AddrPortFrom(ip, port), tls: secure, isDefault: host == ""})
		if secure && host != "" && port == r.httpsPort && r.redirects {
			server.listens = append(server.listens, nginxListen{address: netip.AddrPortFrom(ip, r.httpPort)})
		}
	}
	return server, nil
}

// caddyLine is one directive with its block.
type caddyLine struct {
	name  string
	args  []string
	block []caddyToken
}

func caddyLines(body []caddyToken) []caddyLine {
	lines := []caddyLine{}
	for i := 0; i < len(body); i++ {
		switch {
		case body[i].is("{"):
			if end := caddyClosing(body, i); end >= 0 {
				if len(lines) > 0 {
					lines[len(lines)-1].block = body[i+1 : end]
				}
				i = end
			}
		case body[i].first:
			lines = append(lines, caddyLine{name: body[i].text})
		case len(lines) > 0:
			lines[len(lines)-1].args = append(lines[len(lines)-1].args, body[i].text)
		}
	}
	return lines
}

// caddyLimits knows two ways to keep strangers out with "remote_ip" or
// "client_ip": refuse everybody else, or "handle" only the known ones and
// refuse the rest. Anything else counts as open.
func caddyLimits(body []caddyToken) bool {
	lines := caddyLines(body)
	// true: the matcher fits the known addresses, false: it fits all others.
	known := map[string]bool{}
	for _, line := range lines {
		if !strings.HasPrefix(line.name, "@") {
			continue
		}
		words := line.args
		if inner := caddyLines(line.block); len(words) == 0 && len(inner) == 1 {
			words = append([]string{inner[0].name}, inner[0].args...)
		}
		inside := len(words) == 0 || words[0] != "not"
		if !inside {
			words = words[1:]
		}
		if len(words) > 1 && (words[0] == "remote_ip" || words[0] == "client_ip") && !slices.ContainsFunc(words[1:], isEveryone) {
			known[line.name] = inside
		}
	}
	refused, handles, restRefused := false, false, false
	for _, line := range lines {
		inside, matched := false, false
		if len(line.args) > 0 {
			inside, matched = known[line.args[0]]
		}
		switch line.name {
		case "route":
			return false
		case "handle", "handle_path":
			switch {
			case matched && inside:
				handles = true
			case len(line.args) == 0 && onlyRefuses(line.block):
				restRefused = true
			default:
				return false
			}
		case "abort", "respond", "error":
			if !refuses(line) {
				continue
			}
			if matched && !inside {
				refused = true
			} else if len(line.args) == 0 || line.name != "abort" && !strings.HasPrefix(line.args[0], "@") && !strings.HasPrefix(line.args[0], "/") {
				restRefused = true
			}
		}
	}
	// "handle" comes before "respond" and "abort", whatever the file says.
	if handles || restRefused {
		return restRefused
	}
	return refused
}

// refuses is true for "abort" and for "respond" or "error" with a 4xx status.
func refuses(line caddyLine) bool {
	return line.name == "abort" || slices.ContainsFunc(line.args, func(a string) bool {
		return len(a) == 3 && a[0] == '4'
	})
}

func onlyRefuses(block []caddyToken) bool {
	lines := caddyLines(block)
	return len(lines) == 1 && (lines[0].name == "abort" || lines[0].name == "respond" || lines[0].name == "error") &&
		refuses(lines[0]) && (len(lines[0].args) == 0 || !strings.HasPrefix(lines[0].args[0], "@"))
}
