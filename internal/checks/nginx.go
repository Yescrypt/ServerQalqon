package checks

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Limits of the Nginx reader. Real configurations are far below them.
const (
	maxNginxFiles    = 1000 // read files, and names in one folder
	maxNginxFileSize = 1 << 20
	maxNginxSize     = 16 << 20 // of all files together
	maxNginxDepth    = 50       // blocks and includes inside each other
	maxNginxServers  = 1000
	maxNginxLookups  = 5000   // folders and files that includes look for
	maxNginxEntries  = 20_000 // names and addresses of all server blocks
	maxNginxPattern  = 4096
)

const nginxFolder = "/etc/nginx"

var (
	errNginxSyntax = errors.New("not an nginx configuration we understand")
	errNginxLimit  = errors.New("over a limit")
)

// nginxListen is one TCP address of a server block.
type nginxListen struct {
	address   netip.AddrPort // 0.0.0.0 or :: when it listens on all addresses
	tls       bool
	isDefault bool // default_server
}

// nginxServer is one server block of http.
type nginxServer struct {
	names     []string // as written, so hostile
	listens   []nginxListen
	hasListen bool   // true also for listens that we skip, such as unix sockets
	ssl       string // of the old "ssl on|off": "on", "off" or "" when not given
	closes    bool   // "return 444": it closes every connection and gives no file
	rejectTLS bool   // "ssl_reject_handshake on": the same, but for TLS only
	limited   bool   // only some addresses get the secret files, see access.go
	access    nginxRules
	locations []*nginxLocation
}

// nginxConfig is what the check needs from the configuration.
type nginxConfig struct {
	servers  []*nginxServer
	defaults map[netip.AddrPort]*nginxServer // who answers when no name matches
	dropped  int                             // server blocks over the limit
	problem  string                          // the first file that could not be read completely
}

// nginxReader is not a full parser. It knows words, quotes, comments and
// blocks, and looks only at the few directives in directive().
type nginxReader struct {
	root   string // "/" except in tests
	config nginxConfig
	ssl    string     // "ssl on" for all of http
	access nginxRules // "allow" and "deny" for all of http
	// "satisfy any" with "auth_request" can let in anybody.
	satisfyAny, authRequest bool
	// Includes in locations are counted apart, so that they cannot use up the
	// limits that the names and addresses of the sites need.
	inLocation                       bool
	sideFiles, sideSize, sideLookups int
	path                             string          // the file that is read now
	open                             map[string]bool // files we are inside of, to stop an include loop
	files                            int
	size                             int

	// One site owner could write includes that match nothing, or millions of
	// names, to keep the whole scan busy.
	lookups int
	entries int
}

// nginxScope tells which block we are in. The same directive can mean something
// else in another block: "stream" also has "server" blocks, without HTTP.
type nginxScope struct {
	kind     string // "main", "http", "server", "location" or "other"
	server   *nginxServer
	location *nginxLocation
}

func readNginx(root string) nginxConfig {
	r := nginxReader{root: root, open: map[string]bool{}}
	r.readFile(nginxFolder+"/nginx.conf", nginxScope{kind: "main"}, 0)
	r.finish()
	r.applyAccess()
	return r.config
}

// applyAccess runs last: rules of outside may be written after a block.
func (r *nginxReader) applyAccess() {
	if r.satisfyAny && r.authRequest {
		return
	}
	for _, server := range r.config.servers {
		server.limited = server.limits(r.access)
	}
}

// finish applies what is known only after the last file was read.
func (r *nginxReader) finish() {
	tls := map[netip.AddrPort]bool{}
	for _, server := range r.config.servers {
		if !server.hasListen {
			all := netip.AddrPortFrom(netip.IPv4Unspecified(), 80)
			server.listens = []nginxListen{{address: all}}
		}
		if server.ssl == "" {
			server.ssl = r.ssl
		}
		for i := range server.listens {
			listen := &server.listens[i]
			listen.tls = listen.tls || server.ssl == "on"
			tls[listen.address] = tls[listen.address] || listen.tls
		}
	}
	// "ssl" belongs to the address: one server block sets it for all others.
	for _, server := range r.config.servers {
		for i := range server.listens {
			server.listens[i].tls = tls[server.listens[i].address]
		}
	}
	r.findDefaults()
}

// findDefaults takes the block with default_server, or else the first one.
func (r *nginxReader) findDefaults() {
	r.config.defaults = map[netip.AddrPort]*nginxServer{}
	explicit := map[netip.AddrPort]bool{}
	for _, server := range r.config.servers {
		for _, listen := range server.listens {
			known := r.config.defaults[listen.address] != nil
			if !known || listen.isDefault && !explicit[listen.address] {
				r.config.defaults[listen.address] = server
				explicit[listen.address] = listen.isDefault
			}
		}
	}
}

func (r *nginxReader) fail(path string) {
	if r.config.problem == "" {
		r.config.problem = path
	}
}

func (r *nginxReader) readFile(path string, scope nginxScope, depth int) {
	if r.open[path] || r.files >= maxNginxFiles || r.size >= maxNginxSize {
		r.fail(path)
		return
	}
	r.files++
	content, err := readNginxFile(filepath.Join(r.root, path))
	if err != nil {
		r.fail(path)
		return
	}
	r.size += len(content)
	r.open[path] = true
	defer func(outer string) {
		delete(r.open, path)
		r.path = outer
	}(r.path)
	r.path = path
	text := &nginxText{text: string(content)}
	if err := r.readBlock(text, scope, depth, true); err != nil {
		r.fail(path)
	}
}

// readNginxFile follows links, because sites-enabled is made of them. We have
// no special rights, so a link cannot show us more than any user can see. A
// FIFO would block us for ever: the type is checked before opening and again on
// the open file, and O_NONBLOCK keeps the moment in between harmless.
func readNginxFile(path string) ([]byte, error) {
	if info, err := os.Stat(path); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, errNginxSyntax
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, errNginxSyntax
	}
	content, err := io.ReadAll(io.LimitReader(file, maxNginxFileSize+1))
	if err == nil && len(content) > maxNginxFileSize {
		err = errNginxLimit
	}
	return content, err
}

// readBlock reads directives up to the end of the block, or of the file.
func (r *nginxReader) readBlock(text *nginxText, scope nginxScope, depth int, wholeFile bool) error {
	if depth > maxNginxDepth {
		return errNginxLimit
	}
	words := []string{}
	for {
		kind, word := text.next()
		switch kind {
		case nginxWord:
			words = append(words, word)
			continue
		case nginxBroken:
			return errNginxSyntax
		case nginxEnd, '}':
			if len(words) > 0 || (kind == nginxEnd) != wholeFile {
				return errNginxSyntax
			}
			return nil
		}
		if len(words) == 0 {
			return errNginxSyntax
		}
		var err error
		if kind == ';' {
			r.directive(words[0], words[1:], scope, depth)
		} else {
			err = r.child(text, words, scope, depth)
		}
		if err != nil {
			return err
		}
		words = nil
	}
}

// child reads the block that starts after "name ... {".
func (r *nginxReader) child(text *nginxText, words []string, scope nginxScope, depth int) error {
	name, inside := words[0], nginxScope{kind: "other"}
	switch {
	case strings.HasSuffix(name, "_by_lua_block"):
		return text.skipLua()
	case scope.kind == "main" && name == "http":
		inside.kind = "http"
	case scope.kind == "http" && name == "server":
		inside = nginxScope{kind: "server", server: &nginxServer{}}
		if len(r.config.servers) < maxNginxServers {
			r.config.servers = append(r.config.servers, inside.server)
		} else {
			r.config.dropped++
		}
	case (scope.kind == "server" || scope.kind == "location") && name == "location":
		if r.entries++; r.entries <= maxNginxEntries {
			inside = nginxScope{kind: "location", server: scope.server, location: newLocation(words[1:], scope.location)}
			scope.server.locations = append(scope.server.locations, inside.location)
		} else {
			r.fail(r.path)
		}
	}
	return r.readBlock(text, inside, depth+1, false)
}

func (r *nginxReader) directive(name string, args []string, scope nginxScope, depth int) {
	// Nothing inside "if", "stream" and so on can change a server block.
	if scope.kind == "other" || len(args) == 0 {
		return
	}
	if name == "include" {
		r.include(args[0], scope, depth)
		return
	}
	if r.accessDirective(name, args, scope) {
		return
	}
	if scope.kind == "http" && name == "ssl" {
		r.ssl = args[0]
	}
	if scope.kind != "server" {
		return
	}
	if name == "server_name" || name == "listen" {
		if r.entries += len(args); r.entries > maxNginxEntries {
			r.fail(r.path)
			return
		}
	}
	switch name {
	case "server_name":
		scope.server.names = append(scope.server.names, args...)
	case "listen":
		// One strange address must not hide the server blocks after it.
		if err := scope.server.addListen(args); err != nil {
			r.fail(r.path)
		}
	case "ssl":
		scope.server.ssl = args[0]
	case "return":
		scope.server.closes = scope.server.closes || args[0] == "444"
	case "ssl_reject_handshake":
		scope.server.rejectTLS = args[0] == "on"
	}
}

// include inside a location is read only for its access rules. What cannot be
// read there makes the location open, not the configuration unreadable.
func (r *nginxReader) include(pattern string, scope nginxScope, depth int) {
	if scope.kind == "location" && !r.inLocation {
		r.swapCounts()
		defer r.swapCounts()
	}
	before := r.config.problem
	r.config.problem = ""
	for _, path := range r.expand(pattern) {
		r.readFile(path, scope, depth+1)
	}
	if scope.kind == "location" && r.config.problem != "" {
		scope.location.rules = nginxRules{given: true}
		r.config.problem = ""
	}
	if before != "" || r.config.problem == "" {
		r.config.problem = before
	}
}

func (r *nginxReader) swapCounts() {
	r.inLocation = !r.inLocation
	r.files, r.sideFiles = r.sideFiles, r.files
	r.size, r.sideSize = r.sideSize, r.size
	r.lookups, r.sideLookups = r.sideLookups, r.lookups
}

func (r *nginxReader) accessDirective(name string, args []string, scope nginxScope) bool {
	switch name {
	case "satisfy":
		r.satisfyAny = r.satisfyAny || args[0] == "any"
	case "auth_request":
		r.authRequest = r.authRequest || args[0] != "off"
	case "allow", "deny":
		switch scope.kind {
		case "http":
			r.access.add(name, args[0])
		case "server":
			scope.server.access.add(name, args[0])
		case "location":
			scope.location.rules.add(name, args[0])
		}
	default:
		return false
	}
	return true
}

func (s *nginxServer) addListen(args []string) error {
	s.hasListen = true
	// We speak neither to unix sockets nor QUIC, which is UDP.
	if strings.HasPrefix(args[0], "unix:") || slices.Contains(args, "quic") {
		return nil
	}
	address, err := parseNginxAddress(args[0])
	if err != nil {
		return err
	}
	s.listens = append(s.listens, nginxListen{
		address:   address,
		tls:       slices.Contains(args, "ssl"),
		isDefault: slices.Contains(args, "default_server") || slices.Contains(args, "default"),
	})
	return nil
}

// parseNginxAddress reads "80", "*:80", "10.0.0.5", "10.0.0.5:80", "[::]:80"
// and localhost. Another name would need DNS, so it is an error.
func parseNginxAddress(text string) (netip.AddrPort, error) {
	if port, err := strconv.ParseUint(text, 10, 16); err == nil && port > 0 {
		return netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port)), nil
	}
	if rest, ok := strings.CutPrefix(text, "*"); ok {
		text = "0.0.0.0" + rest
	} else if rest, ok := strings.CutPrefix(text, "localhost"); ok {
		text = "127.0.0.1" + rest
	}
	if both, err := netip.ParseAddrPort(text); err == nil && both.Port() > 0 {
		return netip.AddrPortFrom(both.Addr().Unmap(), both.Port()), nil
	}
	address, err := netip.ParseAddr(strings.Trim(text, "[]"))
	if err != nil {
		return netip.AddrPort{}, errNginxSyntax // err would quote the text
	}
	return netip.AddrPortFrom(address.Unmap(), 80), nil
}

// expand returns the files of an include. filepath.Glob is not used because it
// is silent about a folder that it may not read.
func (r *nginxReader) expand(pattern string) []string {
	if !strings.HasPrefix(pattern, "/") {
		pattern = nginxFolder + "/" + pattern
	}
	if len(pattern) > maxNginxPattern {
		r.fail(r.path)
		return nil
	}
	paths, globbed := []string{"/"}, false
	for _, part := range strings.Split(filepath.Clean(pattern), "/")[1:] {
		isGlob := strings.ContainsAny(part, "*?[")
		globbed = globbed || isGlob
		next := []string{}
		for _, path := range paths {
			if r.lookups++; r.lookups > maxNginxLookups {
				r.fail(r.path)
				return nil
			}
			switch {
			case isGlob:
				next = append(next, r.match(path, part)...)
			case !globbed || r.exists(filepath.Join(path, part)):
				next = append(next, filepath.Join(path, part))
			}
			if len(next) > maxNginxFiles {
				r.fail(pattern)
				return nil
			}
		}
		paths = next
	}
	return paths
}

// exists is true also when we may not look: reading then fails and is reported.
func (r *nginxReader) exists(path string) bool {
	_, err := os.Lstat(filepath.Join(r.root, path))
	return !isMissing(err)
}

func isMissing(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// match lists the names in a folder that match one part of a pattern.
func (r *nginxReader) match(folder, part string) []string {
	names, err := listNginxFolder(filepath.Join(r.root, folder))
	if isMissing(err) {
		return nil // for Nginx, too, a pattern without files is fine
	}
	if err != nil {
		r.fail(folder)
	}
	goPattern := strings.ReplaceAll(part, "[!", "[^") // Go writes "not" differently
	found := []string{}
	for _, name := range names {
		ok, err := filepath.Match(goPattern, name)
		if err != nil {
			r.fail(folder)
			return nil
		}
		// Like in a shell, "*" does not match hidden files, such as .site.swp.
		if ok && (name[0] != '.' || part[0] == '.') {
			found = append(found, filepath.Join(folder, name))
		}
	}
	return found
}

func listNginxFolder(path string) ([]string, error) {
	folder, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer folder.Close()
	names, err := folder.Readdirnames(maxNginxFiles + 1)
	if err == io.EOF {
		err = nil // an empty folder
	}
	if len(names) > maxNginxFiles {
		names, err = names[:maxNginxFiles], errNginxLimit
	}
	// Nginx reads them sorted, and the first server of an address is its default.
	slices.Sort(names)
	return names, err
}

// The kinds of tokens besides ';', '{' and '}'.
const (
	nginxEnd    = 0
	nginxWord   = 'w'
	nginxBroken = '!' // a quote without its end
)

// nginxText cuts the text of one file into tokens.
type nginxText struct {
	text string
	pos  int
}

func (t *nginxText) next() (kind byte, word string) {
	t.skipSpace()
	if t.pos >= len(t.text) {
		return nginxEnd, ""
	}
	switch c := t.text[t.pos]; c {
	case ';', '{', '}':
		t.pos++
		return c, ""
	case '"', '\'':
		return t.quoted(c)
	}
	return nginxWord, t.word()
}

func (t *nginxText) skipSpace() {
	for ; t.pos < len(t.text); t.pos++ {
		c := t.text[t.pos]
		if c == '#' {
			end := strings.IndexByte(t.text[t.pos:], '\n')
			if end < 0 {
				t.pos = len(t.text)
				return
			}
			t.pos += end
		} else if !isNginxSpace(c) {
			return
		}
	}
}

func isNginxSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func (t *nginxText) quoted(quote byte) (kind byte, word string) {
	start := t.pos + 1
	for i := start; i < len(t.text); i++ {
		switch t.text[i] {
		case '\\':
			i++
		case quote:
			t.pos = i + 1
			return nginxWord, t.text[start:i]
		}
	}
	return nginxBroken, ""
}

// word reads up to a space, ';' or '{'. The bracket of "${name}" belongs to the
// word, and so does '}'. A backslash protects the next character.
func (t *nginxText) word() string {
	start := t.pos
	for ; t.pos < len(t.text); t.pos++ {
		c := t.text[t.pos]
		if c == '\\' {
			t.pos++
		} else if c == '{' && t.pos > start && t.text[t.pos-1] == '$' {
			continue
		} else if c == ';' || c == '{' || isNginxSpace(c) {
			break
		}
	}
	t.pos = min(t.pos, len(t.text)) // a backslash can be the last character
	return t.text[start:t.pos]
}

// skipLua jumps over a block with Lua code, which has its own quotes.
// shortcut: a single bracket in a Lua string is counted, too. The file then
// ends at the wrong depth and is reported as not read. Parse Lua strings when
// users of OpenResty meet this.
func (t *nginxText) skipLua() error {
	for depth := 1; t.pos < len(t.text); {
		c := t.text[t.pos]
		t.pos++
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
	return errNginxSyntax
}
