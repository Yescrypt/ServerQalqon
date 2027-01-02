package collector

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	accessSudoers    = "/etc/sudoers"
	accessSudoersDir = "/etc/sudoers.d"
	accessCrontabs   = "/var/spool/cron/crontabs"
)

// The limits are variables so that tests can make them small.
var (
	accessMaxFile   = 8 << 20 // a Git server has thousands of keys in one file
	accessMaxFiles  = 2000    // in one folder
	accessMaxKeys   = 2000    // in one file, so that it cannot push out the others
	accessMaxItems  = 20000
	accessFileTime  = 5 * time.Second
	accessWholeTime = time.Minute
)

// The warnings of this operation, the bot knows them. After one of them a
// missing item of the kind may still be there, and a new one may be an old one.
const (
	WarnAccessKeys     = "access: not all SSH keys could be read"
	WarnAccessSudoers  = "access: not all sudoers files could be read"
	WarnAccessCrontabs = "access: not all crontabs could be read"
)

var (
	errAccessUnread  = errors.New("could not be read completely")
	errAccessLarge   = errors.New("too large")
	errAccessNotFile = errors.New("not a regular file")
)

// accessReader collects the items. What it reads never gets into an error.
type accessReader struct {
	space    *projectSpace
	items    []model.AccessItem
	warnings []string
}

// readAccess returns what lets somebody in again or makes him root: the places
// where an attacker leaves something to come back.
func readAccess(ctx context.Context, procRoot string) (model.Access, []string, error) {
	return accessRead(ctx, procRoot, func(ctx context.Context) ([]byte, error) { return sshRunTest(ctx, sshdProgram) })
}

func accessRead(ctx context.Context, procRoot string, settings func(context.Context) ([]byte, error)) (model.Access, []string, error) {
	space, err := projectOpenHost(procRoot)
	if err != nil {
		return model.Access{}, nil, err
	}
	defer space.root.Close()
	r := &accessReader{space: space, items: []model.AccessItem{}, warnings: []string{}}
	limited, cancel := context.WithTimeout(ctx, accessWholeTime)
	defer cancel()
	accounts, accountsErr := r.accounts(limited)
	patterns, patternsErr := accessKeyFiles(limited, settings)
	// The homes come last: their owners can make them slow.
	r.sudoers(limited)
	r.crontabs(limited, accounts)
	if accountsErr != nil || patternsErr != nil {
		r.warn(WarnAccessKeys)
	}
	r.keys(limited, accounts, patterns)
	return model.Access{Items: r.items}, r.warnings, ctx.Err()
}

func (r *accessReader) warn(warning string) {
	if !slices.Contains(r.warnings, warning) {
		r.warnings = append(r.warnings, warning)
	}
}

func (r *accessReader) add(kind, name, mark, warning string) {
	if len(r.items) >= accessMaxItems {
		r.warn(warning)
		return
	}
	r.items = append(r.items, model.AccessItem{Kind: kind, Name: model.CleanName(name), Mark: mark})
}

func (r *accessReader) accounts(ctx context.Context) ([]account, error) {
	content, err := r.read(ctx, accountsFile)
	accounts := parseAccounts(string(content))
	if err == nil && len(accounts) == 0 { // every server has some
		err = errAccessUnread
	}
	return accounts, err
}

// shortcut: a file that sudoers includes from another folder is not read, only
// the line that includes it counts; follow the lines if this ever matters.
func (r *accessReader) sudoers(ctx context.Context) {
	names, err := r.list(ctx, accessSudoersDir)
	if err != nil {
		r.warn(WarnAccessSudoers)
	}
	files := []string{accessSudoers}
	for _, name := range names {
		if !strings.Contains(name, ".") && !strings.HasSuffix(name, "~") { // sudo skips these
			files = append(files, path.Join(accessSudoersDir, name))
		}
	}
	for _, file := range files {
		content, err := r.read(ctx, file)
		if errors.Is(err, errAccessNotFile) && file != accessSudoers {
			continue // a folder, for example: sudo skips it too
		}
		if err != nil {
			r.warn(WarnAccessSudoers)
		} else if content != nil {
			r.add(model.AccessSudoers, file, accessMark(content), WarnAccessSudoers)
		}
	}
}

func (r *accessReader) crontabs(ctx context.Context, accounts []account) {
	names, err := r.list(ctx, accessCrontabs)
	if err != nil {
		r.warn(WarnAccessCrontabs)
	}
	for _, name := range names {
		isAccount := slices.ContainsFunc(accounts, func(a account) bool { return a.name == name })
		// cron skips the first, and the second exist while somebody edits a crontab.
		if !isAccount && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "tmp.")) {
			continue
		}
		content, err := r.read(ctx, path.Join(accessCrontabs, name))
		if errors.Is(err, errAccessLarge) {
			r.add(model.AccessCrontab, name, model.AccessUnread, WarnAccessCrontabs)
		}
		if err != nil {
			r.warn(WarnAccessCrontabs)
		} else if jobs := accessJobs(content); len(jobs) > 0 {
			r.add(model.AccessCrontab, name, accessMark(jobs), WarnAccessCrontabs)
		}
	}
}

// accessJobs leaves out blank lines and comments: a new crontab is full of them.
func accessJobs(content []byte) []byte {
	var jobs []byte
	for line := range strings.Lines(string(content)) {
		if text := strings.TrimSpace(line); text != "" && text[0] != '#' {
			jobs = append(append(jobs, text...), '\n')
		}
	}
	return jobs
}

func accessMark(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])[:16]
}

// accessKeyFiles returns the patterns of AuthorizedKeysFile. After an error they
// are the ones that sshd has without a setting.
// shortcut: a Match block can name other files for some users, and
// AuthorizedKeysCommand can bring keys from anywhere; ask for both if needed.
func accessKeyFiles(ctx context.Context, settings func(context.Context) ([]byte, error)) ([]string, error) {
	usual := []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	output, err := settings(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return usual, nil // without sshd the keys wait for its installation
	}
	if err != nil {
		return usual, err
	}
	for line := range strings.Lines(string(output)) {
		// sshd prints no quotes, so a path with a space looks like two here.
		fields := strings.Fields(line)
		if len(fields) > 1 && strings.EqualFold(fields[0], "authorizedkeysfile") {
			if fields[1] == "none" {
				return nil, nil
			}
			return fields[1:], nil
		}
	}
	return usual, errAccessUnread
}

// accessKeys are the fingerprints in one file.
type accessKeys struct {
	marks    []string
	complete bool
	// strange: the file is made so that it cannot be read completely. Its owner
	// is named, because somebody may hide a new key that way.
	strange bool
}

func (r *accessReader) keys(ctx context.Context, accounts []account, patterns []string) {
	known := map[string]accessKeys{} // dozens of system accounts share one home
	for _, a := range accounts {
		seen := map[string]bool{}
		for _, pattern := range patterns {
			file, err := accessKeyFile(pattern, a)
			if err != nil {
				r.warn(WarnAccessKeys)
				continue
			}
			if _, ok := known[file]; !ok {
				content, err := r.read(ctx, file)
				keys := accessParseKeys(content)
				keys.strange = !keys.complete || errors.Is(err, errAccessLarge)
				keys.complete = keys.complete && err == nil
				known[file] = keys
			}
			if !known[file].complete {
				r.warn(WarnAccessKeys)
			}
			marks := known[file].marks
			if known[file].strange {
				marks = append(slices.Clone(marks), model.AccessUnread)
			}
			for _, mark := range marks {
				if !seen[mark] {
					seen[mark] = true
					r.add(model.AccessSSHKey, a.name, mark, WarnAccessKeys)
				}
			}
		}
	}
}

// accessKeyFile fills in a pattern for one account, as sshd does.
func accessKeyFile(pattern string, a account) (string, error) {
	// %% comes first, so that "%%h" does not become the home.
	file := strings.NewReplacer("%%", "\x00", "%h", a.home, "%u", a.name, "%U", a.uid, "%", "\x01").Replace(pattern)
	if strings.Contains(file, "\x01") {
		return "", errAccessUnread // something that we do not know
	}
	file = strings.ReplaceAll(file, "\x00", "%")
	if path.IsAbs(file) {
		return path.Clean(file), nil
	}
	return path.Join("/", a.home, file), nil
}

// accessParseKeys returns the fingerprint of every key in a file, each once.
func accessParseKeys(content []byte) accessKeys {
	seen, marks := map[string]bool{}, []string{}
	for line := range strings.Lines(string(content)) {
		mark := accessFingerprint(line)
		if mark == "" || seen[mark] {
			continue
		}
		if len(marks) >= accessMaxKeys {
			return accessKeys{marks: marks}
		}
		seen[mark] = true
		marks = append(marks, mark)
	}
	return accessKeys{marks: marks, complete: true}
}

// accessFingerprint returns "" for a line without a key. It is as generous as
// sshd, or an attacker could write a key that works and is not seen here.
func accessFingerprint(line string) string {
	line, _, _ = strings.Cut(line, "\x00") // where a text ends for sshd
	line = strings.Trim(line, " \t\r\n")
	if line == "" || line[0] == '#' {
		return ""
	}
	first, rest := accessCutWord(line)
	// A quote begins an option, and what follows may only look like a key.
	if !strings.Contains(first, `"`) {
		if mark := accessKeyMark(rest); mark != "" {
			return mark
		}
	}
	end := accessOptionsEnd(line)
	_, rest = accessCutWord(strings.TrimLeft(line[end:], " \t"))
	mark := accessKeyMark(rest)
	if mark != "" { // without its "command=" or "from=" a key can do more
		mark += " " + accessMark([]byte(line[:end]))
	}
	return mark
}

func accessCutWord(text string) (word, rest string) {
	end := strings.IndexAny(text, " \t")
	if end < 0 {
		return text, ""
	}
	return text[:end], strings.TrimLeft(text[end:], " \t")
}

// accessOptionsEnd finds the first space outside quotes. Only \" is special.
func accessOptionsEnd(line string) int {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '\\' && i+1 < len(line) && line[i+1] == '"':
			i++
		case line[i] == '"':
			quoted = !quoted
		case !quoted && (line[i] == ' ' || line[i] == '\t'):
			return i
		}
	}
	return len(line)
}

// accessKeyMark returns the fingerprint of the key that the text begins with.
// The name before it is not compared: sshd knows several for one type.
func accessKeyMark(text string) string {
	word, _ := accessCutWord(text)
	word = strings.NewReplacer("\r", "", "\v", "", "\f", "").Replace(word) // sshd skips them
	blob, err := base64.StdEncoding.DecodeString(word)
	if err != nil || len(blob) < 5 {
		return ""
	}
	// A key begins with the length and the name of its type.
	if size := binary.BigEndian.Uint32(blob); size == 0 || size > 100 || int(size) > len(blob)-4 {
		return ""
	}
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// read returns nil without an error when there is no such file. It gives up on
// a file that blocks, for example in a folder of a FUSE program.
func (r *accessReader) read(ctx context.Context, name string) ([]byte, error) {
	var content []byte
	err := accessInTime(ctx, name, func() (err error) {
		content, err = accessReadFile(r.space, name)
		return err
	})
	if err != nil {
		return nil, err // content may still be written to
	}
	return content, nil
}

// list returns the names in a folder in order, and none when there is no folder.
func (r *accessReader) list(ctx context.Context, name string) ([]string, error) {
	var names []string
	err := accessInTime(ctx, name, func() (err error) {
		names, err = accessListFolder(r.space, name)
		return err
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	if len(names) > accessMaxFiles {
		return names[:accessMaxFiles], errAccessUnread
	}
	return names, nil
}

// accessInTime: what does not exist is no error.
func accessInTime(ctx context.Context, name string, work func() error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// The home of many system accounts. Nothing can be below it, but it is on a
	// file system that is not read, which would be a warning.
	if projectInside(name, "/dev/null") {
		return nil
	}
	err := finishInTime(accessFileTime, work)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil
	}
	return err
}

func accessListFolder(space *projectSpace, name string) ([]string, error) {
	real, err := space.resolve(name)
	if err != nil {
		return nil, err
	}
	dir, err := space.open(real)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	list, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer list.Close()
	names, err := list.Readdirnames(accessMaxFiles + 1) // one more shows that there are too many
	if err == io.EOF {
		err = nil
	}
	return names, err
}

// accessReadFile follows symlinks as sshd and sudo do, but only on local disks.
func accessReadFile(space *projectSpace, name string) ([]byte, error) {
	real, err := space.resolve(name)
	if err != nil {
		return nil, err
	}
	dir, err := space.open(path.Dir(real))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	before, err := dir.Lstat(path.Base(real))
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errAccessNotFile
	}
	// O_NONBLOCK: do not hang if the file was swapped for a FIFO just now.
	file, err := dir.OpenFile(path.Base(real), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if after, err := file.Stat(); err != nil || !os.SameFile(before, after) {
		return nil, errAccessUnread
	}
	content, err := io.ReadAll(io.LimitReader(file, int64(accessMaxFile)+1))
	if err != nil {
		return nil, errAccessUnread
	}
	if len(content) > accessMaxFile {
		return nil, errAccessLarge
	}
	return content, nil
}
