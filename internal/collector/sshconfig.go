package collector

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	sshdProgram    = "/usr/sbin/sshd"
	sshdConfigFile = "/etc/ssh/sshd_config"
	sshdPIDFile    = "/run/sshd.pid" // sshd writes it at every start and reload

	sshdTimeout   = 10 * time.Second
	sshdWaitDelay = time.Second // for a child that keeps the pipe open
	sshdMaxOutput = 1 << 20

	sshMaxConfigFiles = 200
	sshMaxConfigSize  = 1 << 20
	sshMaxDepth       = 16 // the same limit as in sshd

	sshMaxMatchUsers = 20
	sshMatchTime     = 30 * time.Second // for all users together
)

// These errors carry no detail on purpose: paths and lines come from the
// configuration, and its content must not reach a log or an answer.
var (
	errSSHUnsure = errors.New("sshd configuration could not be read completely")
)

// readSSHConfig asks sshd for the settings it really uses.
func readSSHConfig(ctx context.Context) (model.SSHConfig, []string, error) {
	return sshReadConfig(ctx, sshdProgram, sshdConfigFile, sshdPIDFile, accountsFile)
}

func sshReadConfig(ctx context.Context, program, configFile, pidFile, passwdFile string) (model.SSHConfig, []string, error) {
	warnings := []string{}
	if _, err := os.Stat(program); errors.Is(err, fs.ErrNotExist) {
		return model.SSHConfig{Ports: []int{}}, warnings, nil
	}

	config := model.SSHConfig{Ports: []int{}}
	output, err := sshRunTest(ctx, program)
	if err != nil {
		warnings = append(warnings, "ssh: sshd -T failed, settings are unknown")
	} else {
		var missing []string
		config, missing = sshParseOutput(output)
		for _, key := range missing {
			warnings = append(warnings, "ssh: sshd -T did not report "+key)
		}
	}
	config.Installed = true

	config.HasMatch, err = sshHasMatch(ctx, configFile)
	if err != nil {
		// When we cannot be sure we answer true: it means "values may differ
		// for some users", while false would claim that we checked.
		config.HasMatch = true
		warnings = append(warnings, "ssh: could not check all config files for Match blocks")
	}
	if config.Known && config.HasMatch {
		var complete bool
		if config.MatchUsers, complete = sshMatchUsers(ctx, program, passwdFile, config); !complete {
			warnings = append(warnings, WarnSSHMatchUsers)
		}
	}
	config.ReloadPending = sshReloadPending(configFile, pidFile)
	if config.ReloadPending {
		warnings = append(warnings, "ssh: settings changed after sshd was started, it may still use the old ones")
	}
	return config, warnings, ctx.Err()
}

// WarnSSHMatchUsers: MatchUsers may not have everybody.
const WarnSSHMatchUsers = "ssh: could not check the Match blocks for every user"

// sshMatchUsers asks sshd for the settings of root and of everybody with a
// login shell, and returns those that differ from the general ones.
func sshMatchUsers(ctx context.Context, program, passwdFile string, general model.SSHConfig) (differ []model.SSHMatchUser, complete bool) {
	ctx, cancel := context.WithTimeout(ctx, sshMatchTime)
	defer cancel()
	content, err := sshReadFile(passwdFile)
	if err != nil {
		return nil, false
	}
	names, complete := sshLoginNames(content)
	for _, name := range names {
		// An address and a name that are kept for examples: nobody comes from there.
		output, err := sshRunTest(ctx, program, "-C", "user="+name+",host=visitor.invalid,addr=192.0.2.1")
		config, _ := sshParseOutput(output)
		if err != nil || !config.Known {
			complete = false
			continue
		}
		if user := sshMatchUser(name, config); user != sshMatchUser(name, general) {
			differ = append(differ, user)
		}
	}
	return differ, complete
}

func sshMatchUser(name string, c model.SSHConfig) model.SSHMatchUser {
	return model.SSHMatchUser{User: model.CleanName(name), PasswordAuthentication: c.PasswordAuthentication,
		KbdInteractiveAuthentication: c.KbdInteractiveAuthentication, PermitRootLogin: c.PermitRootLogin, PermitEmptyPasswords: c.PermitEmptyPasswords}
}

// sshLoginNames returns root first, so that the limit never leaves it out.
func sshLoginNames(passwd string) (names []string, complete bool) {
	names, complete = []string{"root"}, true
	for _, account := range parseAccounts(passwd) {
		switch {
		case slices.Contains(names, account.name) || !account.hasLoginShell():
		case strings.ContainsFunc(account.name, func(r rune) bool { return r == ',' || r == '=' || unicode.IsSpace(r) || !unicode.IsPrint(r) }):
			complete = false // it would change the question to sshd
		case len(names) == sshMaxMatchUsers:
			return names, false
		default:
			names = append(names, account.name)
		}
	}
	return names, complete
}

// sshReloadPending tells that the config is newer than the running sshd.
// "sshd -T" reads the files, so without this check an owner who edits them and
// forgets the reload would be told that the problem is solved.
// Without a PID file nothing is known to run, and sshd reads the files at start.
// shortcut: files included from other folders are not looked at.
func sshReloadPending(configFile, pidFile string) bool {
	started, err := os.Stat(pidFile)
	if err != nil {
		return false
	}
	dropIns := configFile + ".d"
	paths := []string{configFile, dropIns} // the folder changes when a file is added or removed
	entries, _ := os.ReadDir(dropIns)
	for _, entry := range entries {
		paths = append(paths, filepath.Join(dropIns, entry.Name()))
	}
	for _, path := range paths {
		var info syscall.Stat_t
		// Ctim, because "cp -p" and "mv" keep the old modification time.
		if syscall.Stat(path, &info) == nil && time.Unix(info.Ctim.Unix()).After(started.ModTime()) {
			return true
		}
	}
	return false
}

// sshRunTest runs "sshd -T" with more arguments. Its error text is dropped, because it can quote
// the configuration.
func sshRunTest(ctx context.Context, program string, more ...string) ([]byte, error) {
	if err := sshHideDescriptors(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, sshdTimeout)
	defer cancel()

	output := &limitedOutput{most: sshdMaxOutput}
	command := exec.CommandContext(ctx, program, append([]string{"-T"}, more...)...)
	command.Env = []string{"LC_ALL=C"}
	command.Dir = "/"
	command.Stdout = output // stdin and stderr stay nil: /dev/null
	command.WaitDelay = sshdWaitDelay
	if err := command.Run(); err != nil {
		return nil, err
	}
	return output.data.Bytes(), nil
}

// sshHideDescriptors keeps our open files away from the child. Go already does
// this for files it opens, but the socket passed by systemd is not one of them.
func sshHideDescriptors() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if fd, err := strconv.Atoi(entry.Name()); err == nil && fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
	return nil
}

// sshParseOutput picks the six settings we need and names those not found.
// When one is missing the result is empty and Known stays false: a half-filled
// answer would look like a good one.
func sshParseOutput(output []byte) (model.SSHConfig, []string) {
	config := model.SSHConfig{Ports: []int{}}
	settings := []struct {
		key   string
		value *string
	}{
		{"passwordauthentication", &config.PasswordAuthentication},
		{"kbdinteractiveauthentication", &config.KbdInteractiveAuthentication},
		{"permitrootlogin", &config.PermitRootLogin},
		{"permitemptypasswords", &config.PermitEmptyPasswords},
		{"pubkeyauthentication", &config.PubkeyAuthentication},
	}

	for line := range strings.Lines(string(output)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		key = strings.ToLower(key) // OpenSSH 10 prints "PermitRootLogin", older ones lower case
		if port, err := strconv.ParseUint(value, 10, 16); key == "port" && err == nil && port > 0 {
			config.Ports = append(config.Ports, int(port))
		}
		for _, setting := range settings {
			if key == setting.key {
				*setting.value = model.CleanName(value)
			}
		}
	}

	var missing []string
	if len(config.Ports) == 0 {
		missing = append(missing, "port")
	}
	for _, setting := range settings {
		if *setting.value == "" {
			missing = append(missing, setting.key)
		}
	}
	if len(missing) > 0 {
		return model.SSHConfig{Ports: []int{}}, missing
	}
	config.Known = true
	return config, nil
}

// sshHasMatch looks for a Match block in the config file and everything it
// includes. "sshd -T" does not show these blocks.
func sshHasMatch(ctx context.Context, configFile string) (bool, error) {
	scan := sshMatchScan{folder: filepath.Dir(configFile), filesLeft: sshMaxConfigFiles}
	return scan.file(ctx, configFile, 0)
}

type sshMatchScan struct {
	folder    string // relative Include paths start here, also in nested files
	filesLeft int
}

func (s *sshMatchScan) file(ctx context.Context, path string, depth int) (bool, error) {
	if ctx.Err() != nil || depth > sshMaxDepth || s.filesLeft == 0 {
		return false, errSSHUnsure
	}
	s.filesLeft--

	content, err := sshReadFile(path)
	if err != nil {
		return false, err
	}
	for line := range strings.Lines(content) {
		keyword, rest := sshSplitKeyword(line)
		if strings.EqualFold(keyword, "match") {
			return true, nil
		}
		if !strings.EqualFold(keyword, "include") {
			continue
		}
		if found, err := s.include(ctx, rest, depth); found || err != nil {
			return found, err
		}
	}
	return false, nil
}

func (s *sshMatchScan) include(ctx context.Context, arguments string, depth int) (bool, error) {
	patterns, err := sshSplitArguments(arguments)
	if err != nil {
		return false, err
	}
	for _, pattern := range patterns {
		if !strings.HasPrefix(pattern, "/") {
			pattern = s.folder + "/" + pattern
		}
		paths, err := sshGlob(pattern)
		if err != nil {
			return false, err
		}
		for _, path := range paths {
			if found, err := s.file(ctx, path, depth+1); found || err != nil {
				return found, err
			}
		}
	}
	return false, nil
}

// sshReadFile reads one config file. An Include may point into a folder that
// another user can write to, so the path may be a FIFO, a device or endless.
// Symlinks are followed, because sshd follows them too.
func sshReadFile(path string) (string, error) {
	// Checked before opening, because opening a device can already act on it.
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", errSSHUnsure
	}
	// O_NONBLOCK: do not hang if the file was swapped for a FIFO just now.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return "", errSSHUnsure
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", errSSHUnsure
	}
	content, err := io.ReadAll(io.LimitReader(file, sshMaxConfigSize+1))
	if err != nil || len(content) > sshMaxConfigSize {
		return "", errSSHUnsure
	}
	return string(content), nil
}

// sshGlob expands an Include pattern. No match is normal, sshd accepts it too.
// shortcut: an unreadable folder matched by a wildcard in the middle of a path
// goes unnoticed, write our own walk if the collector ever loses
// CAP_DAC_READ_SEARCH.
func sshGlob(pattern string) ([]string, error) {
	// Go reads these two forms differently from the C library that sshd uses.
	if strings.Contains(pattern, "[!") || strings.Contains(pattern, "[[") {
		return nil, errSSHUnsure
	}
	// filepath.Glob hides read errors, so try the fixed part of the path first.
	fixed := pattern
	if wildcard := strings.IndexAny(pattern, `*?[\`); wildcard >= 0 {
		fixed = pattern[:wildcard]
	}
	// The slash at the end makes opening anything but a folder fail.
	folder, err := os.Open(fixed[:strings.LastIndex(fixed, "/")+1])
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errSSHUnsure
	}
	folder.Close()

	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, errSSHUnsure
	}
	return paths, nil
}

// sshSplitKeyword cuts the first word off a config line the way sshd does:
// `Match all`, `Match=all` and `"Match" all` are the same.
func sshSplitKeyword(line string) (keyword, rest string) {
	const separators = " \t\r\n="
	line = strings.TrimLeft(line, separators)
	end := strings.IndexAny(line, separators+`"`)
	if end < 0 {
		return line, ""
	}
	if line[end] != '"' {
		return line[:end], strings.TrimLeft(line[end:], separators)
	}
	quoted, rest, _ := strings.Cut(line[end+1:], `"`)
	return line[:end] + quoted, strings.TrimLeft(rest, separators)
}

// sshSplitArguments splits the rest of a line into words. It follows sshd's
// rules for quotes, backslashes and a comment at the end.
func sshSplitArguments(text string) ([]string, error) {
	var words []string
	var word strings.Builder
	var quote byte // the open quote, 0 when outside
	inWord := false

	text = strings.TrimRight(text, " \t\r\n\f")
	for i := 0; i < len(text); i++ {
		char := text[i]
		blank := quote == 0 && (char == ' ' || char == '\t')
		switch {
		case blank && inWord:
			words = append(words, word.String())
			word.Reset()
			inWord = false
		case blank:
		case char == '#' && !inWord:
			return words, nil
		case char == '\\' && i+1 < len(text) && sshIsEscaped(text[i+1], quote):
			i++
			word.WriteByte(text[i])
			inWord = true
		case quote == 0 && (char == '"' || char == '\''):
			quote = char
			inWord = true
		case quote != 0 && char == quote:
			quote = 0
		default:
			word.WriteByte(char)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, errSSHUnsure
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, nil
}

// sshIsEscaped tells whether a backslash before next is removed. Any other
// backslash stays in the word.
func sshIsEscaped(next, quote byte) bool {
	return next == '\\' || next == '"' || next == '\'' || (next == ' ' && quote == 0)
}
