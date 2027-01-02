// This file reads the configuration of Apache into the same server list that
// the Nginx reader builds, so that the scan of the sites stays one. It knows
// only the directives that tell names, addresses and TLS.

package checks

import (
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	apacheDebian    = "/etc/apache2/apache2.conf"
	apacheRedHat    = "/etc/httpd/conf/httpd.conf"
	maxApacheListen = 100
)

var apacheVariable = regexp.MustCompile(`\$\{[^}]*\}`)

// apacheHost is the main server or one <VirtualHost>.
type apacheHost struct {
	addresses []apacheAddress // only of a virtual host
	name      string          // ServerName, the last one wins
	aliases   []string
	ssl       string // "on", "off" or "" when not given
	root      string // DocumentRoot
	sections  []*apacheAccess
	elsewhere bool // what we ask for may not come from the DocumentRoot
}

// apacheAddress is one address of <VirtualHost>.
type apacheAddress struct {
	ip   netip.Addr // invalid for "*" and "_default_"
	port uint16     // 0 for every port
}

// apacheReader uses the Nginx reader for files, limits and the problem.
type apacheReader struct {
	nginxReader
	folder    string // ServerRoot
	variables map[string]string
	main      apacheHost
	hosts     []*apacheHost
	listens   []netip.AddrPort
}

// apacheScope is what we are inside of while reading.
type apacheScope struct {
	host     *apacheHost
	ignore   bool          // nothing here changes a server
	access   *apacheAccess // the <Directory> and the like that we are in
	unsure   bool          // "Require" here does not always count
	sections []apacheSection
}

type apacheSection struct {
	name   string
	host   *apacheHost // of the outside
	ignore bool
	access *apacheAccess
	unsure bool
}

func readApache(root string) nginxConfig {
	r := apacheReader{nginxReader: nginxReader{root: root, open: map[string]bool{}}, variables: map[string]string{}}
	main := apacheDebian
	r.folder = "/etc/apache2"
	if !r.exists(apacheDebian) && r.exists(apacheRedHat) {
		main, r.folder = apacheRedHat, "/etc/httpd"
	}
	scope := apacheScope{host: &r.main}
	r.read(main, &scope, 0)
	r.build()
	return r.config
}

// load reads one file within the limits of the Nginx reader.
func (r *nginxReader) load(path string) (string, bool) {
	if r.open[path] || r.files >= maxNginxFiles || r.size >= maxNginxSize {
		r.fail(path)
		return "", false
	}
	r.files++
	content, err := readNginxFile(filepath.Join(r.root, path))
	if err != nil {
		r.fail(path)
		return "", false
	}
	r.size += len(content)
	return string(content), true
}

func (r *apacheReader) read(path string, scope *apacheScope, depth int) {
	if depth > maxNginxDepth {
		r.fail(path)
		return
	}
	content, ok := r.load(path)
	if !ok {
		return
	}
	if strings.IndexByte(content, 0) >= 0 {
		r.fail(path) // not a text
		return
	}
	r.open[path] = true
	defer func(outer string) {
		delete(r.open, path)
		r.path = outer
	}(r.path)
	r.path = path
	opened := len(scope.sections)
	// A backslash at the end joins lines, also those of a comment.
	content = strings.ReplaceAll(strings.ReplaceAll(content, "\r\n", "\n"), "\\\n", " ")
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && line[0] != '#' {
			r.line(line, scope, depth)
		}
	}
	// A section must end in the file where it starts.
	if len(scope.sections) != opened {
		r.fail(path)
	}
}

func (r *apacheReader) line(line string, scope *apacheScope, depth int) {
	if strings.HasPrefix(line, "</") {
		r.closeSection(line, scope)
		return
	}
	section := strings.HasPrefix(line, "<")
	if section {
		if !strings.HasSuffix(line, ">") {
			r.fail(r.path)
			return
		}
		line = line[1 : len(line)-1]
	}
	words, ok := apacheWords(line)
	if !ok || len(words) == 0 {
		r.fail(r.path)
		return
	}
	name, args := strings.ToLower(words[0]), words[1:]
	if !section && !scope.ignore {
		scope.host.elsewhere = scope.host.elsewhere || servesElsewhere(name, args, scope.access)
	}
	if section {
		r.openSection(name, args, scope)
	} else if !scope.ignore && len(args) > 0 && scope.access != nil {
		r.accessDirective(name, args, scope, depth)
	} else if !scope.ignore && len(args) > 0 {
		r.apacheDirective(name, args, scope, depth)
	}
}

// apacheWords cuts a line at spaces. Quotes keep spaces together.
func apacheWords(line string) ([]string, bool) {
	words := []string{}
	word, quote, inside := []byte{}, byte(0), false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case quote != 0 && c == '\\' && i+1 < len(line) && (line[i+1] == quote || line[i+1] == '\\'):
			i++
			word = append(word, line[i])
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && !inside && (c == '"' || c == '\''):
			quote, inside = c, true
		case quote == 0 && (c == ' ' || c == '\t'):
			if inside {
				words = append(words, string(word))
				word, inside = word[:0], false
			}
		default:
			word, inside = append(word, c), true
		}
	}
	if inside {
		words = append(words, string(word))
	}
	return words, quote == 0
}

func (r *apacheReader) openSection(name string, args []string, scope *apacheScope) {
	scope.sections = append(scope.sections, apacheSection{name, scope.host, scope.ignore, scope.access, scope.unsure})
	if len(scope.sections) > maxNginxDepth {
		r.fail(r.path)
	}
	switch {
	case strings.HasPrefix(name, "if") || name == "else" || name == "elseif":
		// We do not know which modules and parameters are on: all of it counts.
		// <If> is decided for every request, so its rules are not for all.
		scope.unsure = scope.unsure || name == "if" || name == "else" || name == "elseif"
	case name == "requireany":
	case scope.access != nil && (name == "requireall" || name == "requirenone"):
		scope.access.open = true
		scope.ignore = true
	case !scope.ignore && accessSection(name):
		scope.access = r.addAccess(name, args, scope.host)
	case name == "virtualhost" && !scope.ignore:
		scope.host = r.addHost(args)
	default:
		// mod_macro makes servers that we cannot see.
		if name == "macro" {
			r.fail(r.path)
		}
		scope.ignore = true
	}
}

func (r *apacheReader) closeSection(line string, scope *apacheScope) {
	name := strings.ToLower(strings.TrimSpace(strings.Trim(line, "</>")))
	last := len(scope.sections) - 1
	if last < 0 || scope.sections[last].name != name {
		r.fail(r.path)
		return
	}
	outer := scope.sections[last]
	scope.host, scope.ignore, scope.access, scope.unsure = outer.host, outer.ignore, outer.access, outer.unsure
	scope.sections = scope.sections[:last]
}

func (r *apacheReader) addHost(args []string) *apacheHost {
	host := &apacheHost{}
	if len(r.hosts) >= maxNginxServers {
		r.config.dropped++
		return host
	}
	for _, arg := range r.expandVariables(args) {
		address, err := parseApacheAddress(arg)
		if r.entries++; err != nil || r.entries > maxNginxEntries {
			r.fail(r.path)
			continue
		}
		host.addresses = append(host.addresses, address)
	}
	r.hosts = append(r.hosts, host)
	return host
}

// parseApacheAddress reads "*", "*:443", "_default_:443", "10.0.0.5" and
// "[::1]:*". A host name would need DNS, so it is an error.
func parseApacheAddress(text string) (apacheAddress, error) {
	ip, port := text, "*"
	if colon := strings.LastIndexByte(text, ':'); colon > strings.LastIndexByte(text, ']') && (strings.Count(text, ":") == 1 || strings.HasPrefix(text, "[")) {
		ip, port = text[:colon], text[colon+1:]
	}
	address := apacheAddress{}
	if port != "*" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return address, errNginxSyntax
		}
		address.port = uint16(number)
	}
	if ip == "*" || strings.EqualFold(ip, "_default_") {
		return address, nil
	}
	parsed, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil {
		return address, errNginxSyntax
	}
	address.ip = parsed.Unmap()
	return address, nil
}

// expandVariables puts in what "Define" has set. Variables of the environment
// are not known to us: such a word is left out and reported.
func (r *apacheReader) expandVariables(args []string) []string {
	expanded := []string{}
	for _, arg := range args {
		known := true
		arg = apacheVariable.ReplaceAllStringFunc(arg, func(name string) string {
			value, ok := r.variables[name[2:len(name)-1]]
			known = known && ok
			return value
		})
		// Variables can be built from variables, each time longer.
		if !known || len(arg) > maxNginxPattern {
			r.fail(r.path)
			continue
		}
		expanded = append(expanded, arg)
	}
	return expanded
}

func (r *apacheReader) apacheDirective(name string, args []string, scope *apacheScope, depth int) {
	switch name {
	case "define", "serverroot", "include", "includeoptional", "listen", "servername", "serveralias", "sslengine", "documentroot":
		args = r.expandVariables(args)
	case "use": // a macro of mod_macro
		r.fail(r.path)
		return
	default:
		return // others may have variables that we do not need
	}
	if len(args) == 0 {
		return
	}
	if name == "listen" || name == "servername" || name == "serveralias" {
		if r.entries += len(args); r.entries > maxNginxEntries {
			r.fail(r.path)
			return
		}
	}
	switch name {
	case "define":
		if len(args) > 1 {
			r.variables[args[0]] = args[1]
		}
	case "serverroot":
		r.folder = args[0]
	case "include", "includeoptional":
		r.include(args[0], name == "includeoptional", scope, depth)
	case "listen":
		r.addListen(args[0])
	case "servername":
		scope.host.name = apacheName(args[0])
	case "serveralias":
		scope.host.aliases = append(scope.host.aliases, args...)
	case "documentroot":
		scope.host.root = args[0]
	case "sslengine":
		scope.host.ssl = "off"
		if strings.EqualFold(args[0], "on") {
			scope.host.ssl = "on"
		}
	}
}

// apacheName takes the host out of "[scheme://]name[:port]".
func apacheName(text string) string {
	if _, rest, found := strings.Cut(text, "://"); found {
		text = rest
	}
	name, _, _ := strings.Cut(text, ":")
	return name
}

func (r *apacheReader) addListen(text string) {
	address, err := parseNginxAddress(text)
	if err != nil || len(r.listens) >= maxApacheListen {
		r.fail(r.path)
		return
	}
	if !slices.Contains(r.listens, address) {
		r.listens = append(r.listens, address)
	}
}

func (r *apacheReader) include(pattern string, optional bool, scope *apacheScope, depth int) {
	if !strings.HasPrefix(pattern, "/") {
		pattern = r.folder + "/" + pattern
	}
	for _, path := range r.expand(pattern) {
		if !optional || r.exists(path) {
			r.includePath(path, scope, depth+1)
		}
	}
}

// includePath reads a file, or every file of a folder and the folders in it.
func (r *apacheReader) includePath(path string, scope *apacheScope, depth int) {
	names, err := listNginxFolder(filepath.Join(r.root, path))
	if err != nil && len(names) == 0 {
		r.read(path, scope, depth) // not a folder, or one we may not read
		return
	}
	if err != nil || depth > maxNginxDepth {
		r.fail(path)
		return
	}
	for _, name := range names {
		if r.lookups++; r.lookups > maxNginxLookups {
			r.fail(path)
			return
		}
		r.includePath(filepath.Join(path, name), scope, depth+1)
	}
}

// build turns the virtual hosts into server blocks with their listen addresses.
// Apache opens only what "Listen" says. A virtual host takes what fits to it,
// and the main server answers where none takes all connections.
func (r *apacheReader) build() {
	if len(r.listens) == 0 && len(r.hosts) > 0 {
		r.fail(r.folder) // Apache would not start: we have missed something
	}
	covered := map[netip.AddrPort]bool{}
	for _, host := range r.hosts {
		listens := []nginxListen{}
		for _, listen := range r.listens {
			for _, address := range host.addresses {
				target, ok := address.on(listen)
				if !ok {
					continue
				}
				covered[listen] = covered[listen] || !address.ip.IsValid()
				if !slices.Contains(listens, nginxListen{address: target}) {
					listens = append(listens, nginxListen{address: target})
				}
			}
		}
		if host.name == "" {
			host.name = r.main.name
		}
		r.addServer(host, listens)
	}
	rest := []nginxListen{}
	for _, listen := range r.listens {
		// "Listen 443" in <IfModule> without mod_ssl opens nothing.
		if !covered[listen] && (listen.Port() != 443 || r.main.ssl == "on") {
			rest = append(rest, nginxListen{address: listen})
		}
	}
	r.addServer(&r.main, rest)
	r.ssl = r.main.ssl
	r.finish()
}

// on tells at which address the virtual host gets connections of a "Listen".
func (a apacheAddress) on(listen netip.AddrPort) (netip.AddrPort, bool) {
	if a.port != 0 && a.port != listen.Port() {
		return netip.AddrPort{}, false
	}
	if !a.ip.IsValid() || a.ip == listen.Addr() {
		return listen, true
	}
	// "Listen 80" takes IPv6, too.
	all := listen.Addr().IsUnspecified() && (listen.Addr().Is4() || a.ip.Is6())
	return netip.AddrPortFrom(a.ip, listen.Port()), all
}

func (r *apacheReader) addServer(host *apacheHost, listens []nginxListen) {
	if len(listens) == 0 {
		return // it gets no connection
	}
	names := host.aliases
	if host.name != "" {
		names = append([]string{host.name}, names...)
	}
	r.config.servers = append(r.config.servers, &nginxServer{names: names, listens: listens, hasListen: true,
		ssl: host.ssl, limited: r.limits(host)})
}

// apacheAccess is what one <Directory>, <Location> or <Files> lets in.
type apacheAccess struct {
	kind, path    string
	pattern       bool // a wildcard or regular expression in the place of the path
	limited, open bool // it has rules; one of them can let in anybody
}

func accessSection(name string) bool {
	switch strings.TrimSuffix(name, "match") {
	case "directory", "location", "files":
		return true
	}
	return false
}

func (r *apacheReader) addAccess(name string, args []string, host *apacheHost) *apacheAccess {
	access := &apacheAccess{kind: strings.TrimSuffix(name, "match"), pattern: strings.HasSuffix(name, "match")}
	if len(args) > 1 && args[0] == "~" {
		access.pattern, args = true, args[1:]
	}
	if len(args) > 0 {
		access.path = args[0]
		access.pattern = access.pattern || strings.ContainsAny(access.path, "*?[")
	}
	if r.entries++; r.entries > maxNginxEntries {
		r.fail(r.path)
		return access
	}
	host.sections = append(host.sections, access)
	return access
}

// servesElsewhere is true when a rule takes one of our paths to another program
// or folder. The rules of <Directory> then say nothing about the answer.
func servesElsewhere(name string, args []string, inside *apacheAccess) bool {
	switch {
	case len(args) == 0 || name == "proxypass" && args[len(args)-1] == "!":
		return false
	case name == "rewriterule":
		flags := strings.Split(strings.ToLower(strings.Trim(args[len(args)-1], "[]")), ",")
		return len(args) > 2 && (slices.Contains(flags, "p") || slices.Contains(flags, "proxy"))
	case name == "proxypass" || name == "alias":
		if inside != nil && len(args) < 2 || inside != nil && !strings.HasPrefix(args[0], "/") { // the path is that of the section
			return inside.pattern || canMatch(inside.path, false, false)
		}
		return canMatch(args[0], false, false)
	case name == "proxypassmatch" || name == "aliasmatch":
		return canMatch(args[0], true, false)
	}
	return false
}

func (r *apacheReader) accessDirective(name string, args []string, scope *apacheScope, depth int) {
	access := scope.access
	switch name {
	case "include", "includeoptional":
		r.apacheDirective(name, args, scope, depth)
	case "satisfy":
		access.open = access.open || strings.EqualFold(args[0], "any")
	case "require":
		if len(args) > 1 && strings.EqualFold(args[0], "all") && strings.EqualFold(args[1], "denied") {
			return // we ask only about files that were given, so this is not for them
		}
		if scope.unsure || !requireLimits(args) {
			access.open = true
		}
		access.limited = true
	}
}

// requireLimits is true for "Require" lines that leave strangers out. Lines
// beside each other are alternatives, so each one must.
func requireLimits(args []string) bool {
	switch strings.ToLower(args[0]) {
	case "ip":
		return len(args) > 1 && !slices.ContainsFunc(args[1:], isEveryone)
	case "local", "host", "user", "group", "valid-user":
		return true
	}
	return false
}

// limits follows the order of Apache: <Location> beats <Directory>.
func (r *apacheReader) limits(host *apacheHost) bool {
	sections, root := r.main.sections, r.main.root
	if host != &r.main {
		sections = append(slices.Clone(sections), host.sections...)
		if host.root != "" {
			root = host.root
		}
	}
	root = filepath.Clean(root)
	location, directory := false, (*apacheAccess)(nil)
	for _, s := range sections {
		if !s.limited && !s.open {
			continue
		}
		open := s.open || !s.limited
		switch {
		case s.kind == "location" && (s.pattern || canMatch(s.path, false, false)):
			if open {
				return false
			}
			location = location || s.path == "/" && !s.pattern
		case s.kind == "files" && open:
			return false
		case s.kind == "directory" && s.pattern:
			if open {
				return false
			}
		case s.kind == "directory" && within(root, filepath.Clean(s.path)):
			// The deepest folder around the files counts, and of equals the last.
			if directory == nil || len(filepath.Clean(s.path)) >= len(filepath.Clean(directory.path)) {
				directory = s
			}
		case s.kind == "directory" && open && within(filepath.Clean(s.path), root):
			return false
		}
	}
	if r.main.elsewhere || host.elsewhere {
		return location
	}
	return location || root != "." && directory != nil && !directory.open
}

// within is true when path is the folder or something in it.
func within(path, folder string) bool {
	return path == folder || strings.HasPrefix(path, strings.TrimSuffix(folder, "/")+"/")
}
