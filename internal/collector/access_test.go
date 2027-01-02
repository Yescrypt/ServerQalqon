package collector

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// The fingerprints are those that ssh-keygen -l shows for the three keys.
var accessTestMarks = []string{
	"SHA256:EKEF4jbviBVPCU9GYi9Cb02r5ZOjiyiRw9rOO3wVA7E",
	"SHA256:B+3nuglArtwrGqhNyCYFhb60YZHaw2yJ17jFo3MQ7Ss",
	"SHA256:m30Fuu1mcWgbqQg0tVAtPLA+97/GODokqEFhjWM+XBY",
}

// accessTestKey is a line that sshd would take, with a key made of the text.
func accessTestKey(text string) string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("\x00\x00\x00\x0bssh-ed25519"+text))
}

func accessTestRead(t *testing.T, h *projectTestHost, keyFiles string) (items, warnings []string) {
	t.Helper()
	access, warnings, err := accessRead(t.Context(), h.proc, func(context.Context) ([]byte, error) {
		if keyFiles == "" {
			return nil, fs.ErrNotExist
		}
		return []byte("port 22\nAuthorizedKeysFile " + keyFiles + "\n"), nil
	})
	if err != nil || access.Items == nil || warnings == nil {
		t.Fatalf("%+v %v %v", access, warnings, err)
	}
	items = []string{}
	for _, item := range access.Items {
		items = append(items, item.Kind+" "+item.Name+" "+item.Mark)
	}
	if text := fmt.Sprint(items, warnings); strings.Contains(text, "SECRET") {
		t.Errorf("content got out: %s", text)
	}
	return items, warnings
}

func accessTestHost(t *testing.T, passwd string) *projectTestHost {
	t.Helper()
	h := projectTestNew(t)
	procTestFile(t, filepath.Join(h.root, "etc/passwd"), passwd)
	return h
}

func TestAccessKeys(t *testing.T) {
	real, err := os.ReadFile("testdata/authorized_keys")
	if err != nil {
		t.Fatal(err)
	}
	h := accessTestHost(t, "# x\nroot:x:0:0::/root:/bin/bash\nnobody:x:9:9::/nonexistent:/bin/false\nnull:x:8:8::/dev/null:/bin/false\nsys:x:3:3::/dev:/bin/false\n"+
		"git:x:10:10::/srv/git:/usr/sbin/nologin\nalso:x:11:11::/srv/git:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\n+::::::\nbroken\n")
	// On every Debian the home of "sys" is /dev, which is no reason to warn.
	h.mounts(1, "12 10 0:12 / /dev rw - devtmpfs udev rw\n")
	procTestFile(t, filepath.Join(h.root, "dev/null"), "")
	procTestFile(t, filepath.Join(h.root, "root/.ssh/authorized_keys"), string(real))
	procTestFile(t, filepath.Join(h.root, "root/.ssh/authorized_keys2"), string(real)+accessTestKey("2")+"\n")
	procTestFile(t, filepath.Join(h.root, "srv/git/.ssh/authorized_keys"), accessTestKey("g"))
	procTestFile(t, filepath.Join(h.root, "etc/ssh/keys/ann%"), accessTestKey("a"))
	procTestLink(t, "/etc/ssh/keys/ann%", filepath.Join(h.root, "home/ann/.ssh/authorized_keys"))
	key := func(name, text string) string { return "sshkey " + name + " " + accessFingerprint(accessTestKey(text)) }

	items, _ := accessTestRead(t, h, "")
	want := []string{}
	for _, mark := range accessTestMarks {
		at := slices.IndexFunc(items, func(item string) bool { return strings.HasPrefix(item, "sshkey root "+mark) })
		if at < 0 {
			t.Fatalf("%s is missing: %q", mark, items)
		}
		want = append(want, items[at]) // ssh-keygen does not know our mark of the options
	}
	want = append(want, key("root", "2"), key("git", "g"), key("also", "g"), key("ann", "a"))
	if items, warnings := accessTestRead(t, h, ""); !reflect.DeepEqual(items, want) || len(warnings) != 0 {
		t.Errorf("got  %q %q\nwant %q", items, warnings, want)
	}
	for files, want := range map[string][]string{
		"/etc/ssh/keys/%u%%": {key("ann", "a")}, "%h/.ssh/authorized_keys2": nil, "none": nil, "/etc/ssh/keys/%U": nil,
	} {
		items, warnings := accessTestRead(t, h, files)
		if files == "%h/.ssh/authorized_keys2" && len(items) == 4 {
			items = nil // those of root
		}
		if !slices.Equal(items, want) || len(warnings) != 0 {
			t.Errorf("%s: %q %q", files, items, warnings)
		}
	}
	if _, warnings := accessTestRead(t, h, "/keys/%k"); !slices.Equal(warnings, []string{WarnAccessKeys}) {
		t.Errorf("an unknown token: %q", warnings)
	}
	_, warnings, _ := accessRead(t.Context(), h.proc, func(context.Context) ([]byte, error) { return nil, errors.New("SECRET") })
	if !slices.Equal(warnings, []string{WarnAccessKeys}) {
		t.Errorf("sshd fails: %q", warnings)
	}
}

// What sshd takes must be seen, and what it does not take must not hide a key.
func TestAccessFingerprint(t *testing.T) {
	plain, fake := accessTestKey("real"), strings.Fields(accessTestKey("fake"))[1]
	blob, want := strings.Fields(plain)[1], accessFingerprint(plain)
	for _, line := range []string{
		plain + "\r\n", "  \t" + plain, "ED25519 " + blob, "ssh-ed25519\t \t" + blob + " comment", plain + "\x00junk",
		"ssh-ed25519 " + blob[:8] + "\f" + blob[8:],
	} {
		if got := accessFingerprint(line); got != want || want == "" {
			t.Errorf("%q: %q", line, got)
		}
	}
	// Other options are other rights, so the mark differs.
	seen := map[string]bool{want: true}
	for _, line := range []string{`command="a ` + fake + ` b" ` + plain, `command="\" ` + fake + `" ` + plain, `a,b="x y",c ` + plain, "cert-authority " + plain} {
		got := accessFingerprint(line)
		if !strings.HasPrefix(got, want+" ") || seen[got] {
			t.Errorf("%q: %q", line, got)
		}
		seen[got] = true
	}
	for _, line := range []string{"", "#" + plain, "  # " + plain, "ssh-ed25519", "ssh-ed25519 AAAA", "ssh-ed25519 /////w==", `command="` + plain, "\x00" + plain} {
		if got := accessFingerprint(line); got != "" {
			t.Errorf("%q: %q", line, got)
		}
	}
}

func FuzzAccessFingerprint(f *testing.F) {
	f.Add(accessTestKey("x"))
	f.Add(`command="\" x" ` + accessTestKey("x"))
	f.Fuzz(func(t *testing.T, line string) {
		if mark := accessFingerprint(line); mark != "" && len(mark) != len("SHA256:")+43 && len(mark) != len("SHA256:")+43+1+16 {
			t.Errorf("%q", mark)
		}
	})
}

func TestAccessSudoersAndCrontabs(t *testing.T) {
	h := accessTestHost(t, "root:x:0:0::/root:/bin/bash\n")
	for name, content := range map[string]string{
		"etc/sudoers": "root ALL=(ALL) ALL\n", "etc/sudoers.d/10-app": "#1000 ALL=(ALL) NOPASSWD: ALL\n",
		"etc/sudoers.d/a.dpkg-new": "x", "etc/sudoers.d/b~": "x", "etc/sudoers.d/folder/x": "x", "etc/sudoers.d/empty": "",
		"var/spool/cron/crontabs/root":     "# SECRET\n\n* * * * * x\n",
		"var/spool/cron/crontabs/new":      "# m h  dom mon dow   command\n\n \t\n",
		"var/spool/cron/crontabs/tmp.Ab12": "* * * * * x\n", "var/spool/cron/crontabs/.x": "* * * * * x\n",
	} {
		procTestFile(t, filepath.Join(h.root, name), content)
	}
	want := []string{"sudoers /etc/sudoers " + accessMark([]byte("root ALL=(ALL) ALL\n")),
		"sudoers /etc/sudoers.d/10-app " + accessMark([]byte("#1000 ALL=(ALL) NOPASSWD: ALL\n")),
		"sudoers /etc/sudoers.d/empty e3b0c44298fc1c14", "crontab root " + accessMark([]byte("* * * * * x\n"))}
	items, warnings := accessTestRead(t, h, "")
	if !reflect.DeepEqual(items, want) || len(warnings) != 0 {
		t.Errorf("got  %q %q\nwant %q", items, warnings, want)
	}
	procTestFile(t, filepath.Join(h.root, "etc/sudoers.d/10-app"), "1000 ALL=(ALL) NOPASSWD: ALL\n")
	procTestFile(t, filepath.Join(h.root, "var/spool/cron/crontabs/root"), "# another comment\n* * * * * x")
	if items, _ := accessTestRead(t, h, ""); len(items) != 4 || items[1] == want[1] || items[3] != want[3] {
		t.Errorf("after the change: %q", items)
	}
}

// Nothing here may hang, and every trouble is told for its own kind only.
func TestAccessHostileFiles(t *testing.T) {
	const passwd = "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/sh\n"
	link := func(target string) func(*testing.T, string) {
		return func(t *testing.T, name string) { procTestLink(t, target, name) }
	}
	odd := map[string]func(*testing.T, string){
		"fifo": func(t *testing.T, name string) {
			if err := syscall.Mkfifo(name, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"huge": func(t *testing.T, name string) {
			procTestFile(t, name, "")
			if err := os.Truncate(name, 1<<40); err != nil {
				t.Fatal(err)
			}
		},
		"loop":    link("authorized_keys"),
		"remote":  link("/mnt/fuse/x"),
		"folder":  func(t *testing.T, name string) { procTestFile(t, filepath.Join(name, "x"), "") },
		"private": func(t *testing.T, name string) { procTestFile(t, name, "x"); procTestForbid(t, name) },
	}
	places := map[string]string{
		"home/ann/.ssh/authorized_keys": WarnAccessKeys, "etc/sudoers": WarnAccessSudoers, "var/spool/cron/crontabs/ann": WarnAccessCrontabs,
	}
	for kind, make := range odd {
		for place, warning := range places {
			t.Run(kind+" "+filepath.Base(place), func(t *testing.T) {
				t.Parallel()
				h := accessTestHost(t, passwd)
				h.mounts(1, projectTestRemote(11, "/mnt/fuse"))
				procTestFile(t, filepath.Join(h.root, "mnt/fuse/x"), "SECRET")
				procTestFile(t, filepath.Join(h.root, "root/.ssh/authorized_keys"), accessTestKey("r"))
				name := filepath.Join(h.root, place)
				if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
					t.Fatal(err)
				}
				if kind == "loop" {
					procTestLink(t, filepath.Base(name), name)
				} else {
					make(t, name)
				}
				items, warnings := accessTestRead(t, h, "")
				want := 1
				if kind == "huge" && warning != WarnAccessSudoers {
					want = 2 // the name of the one who did it
				}
				named := slices.ContainsFunc(items, func(item string) bool { return strings.HasSuffix(item, " ann "+model.AccessUnread) })
				if len(items) != want || named != (want == 2) || !slices.Equal(warnings, []string{warning}) {
					t.Errorf("%q %q", items, warnings)
				}
			})
		}
	}
}

func TestAccessMissingAccounts(t *testing.T) {
	h := projectTestNew(t)
	if items, warnings := accessTestRead(t, h, ""); len(items) != 0 || !slices.Equal(warnings, []string{WarnAccessKeys}) {
		t.Errorf("%q %q", items, warnings)
	}
	if _, _, err := accessRead(t.Context(), t.TempDir(), nil); err == nil {
		t.Error("without /proc there is no answer")
	}
}

func TestAccessLimits(t *testing.T) {
	h := accessTestHost(t, "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/sh\n")
	procTestFile(t, filepath.Join(h.root, "root/.ssh/authorized_keys"), accessTestKey("1")+"\n"+accessTestKey("2")+"\n"+accessTestKey("3")+"\n")
	procTestFile(t, filepath.Join(h.root, "home/ann/.ssh/authorized_keys"), accessTestKey("4"))
	for _, name := range []string{"a", "b", "c"} {
		procTestFile(t, filepath.Join(h.root, "etc/sudoers.d", name), name)
	}
	check := func(name string, items int, want ...string) {
		t.Helper()
		got, warnings := accessTestRead(t, h, "")
		if len(got) != items || !slices.Equal(warnings, want) {
			t.Errorf("%s: %q %q", name, got, warnings)
		}
	}
	check("none", 7)
	t.Run("keys", func(t *testing.T) {
		projectTestSet(t, &accessMaxKeys, 2)
		check("keys", 7, WarnAccessKeys) // two of root, his mark, and ann keeps hers
	})
	t.Run("items", func(t *testing.T) {
		projectTestSet(t, &accessMaxItems, 5)
		check("items", 5, WarnAccessKeys)
	})
	t.Run("files", func(t *testing.T) {
		projectTestSet(t, &accessMaxFiles, 2)
		check("files", 6, WarnAccessSudoers)
	})
	t.Run("time", func(t *testing.T) {
		projectTestSet(t, &accessWholeTime, time.Nanosecond)
		check("time", 0, WarnAccessSudoers, WarnAccessCrontabs, WarnAccessKeys)
	})
}

// A file that blocks is given up, and the next one is read.
func TestAccessInTime(t *testing.T) {
	projectTestSet(t, &accessFileTime, 20*time.Millisecond)
	release := make(chan struct{})
	defer close(release)
	if err := accessInTime(t.Context(), "/x", func() error { <-release; return nil }); !errors.Is(err, errServicesStuck) {
		t.Errorf("got %v", err)
	}
	if err := accessInTime(t.Context(), "/x", func() error { return fs.ErrNotExist }); err != nil {
		t.Errorf("no file: %v", err)
	}
}

// The owner of a home swaps the file for a link or a pipe while it is read.
func TestAccessReadFileRace(t *testing.T) {
	h := accessTestHost(t, "")
	name, other := filepath.Join(h.root, "home/ann/keys"), filepath.Join(h.root, "home/ann/other")
	procTestFile(t, name, "own")
	procTestFile(t, filepath.Join(h.root, "root/secret"), "SECRET")
	space, err := projectOpenHost(h.proc)
	if err != nil {
		t.Fatal(err)
	}
	defer space.root.Close()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Remove(other)
			if i%2 == 0 {
				_ = syscall.Mkfifo(other, 0o600)
			} else {
				_ = os.WriteFile(other, []byte("own"), 0o600)
			}
			_ = os.Rename(other, name)
		}
	}()
	for range 2000 {
		if content, err := accessReadFile(space, "/home/ann/keys"); err == nil && string(content) != "own" {
			t.Errorf("read %q", content)
		}
	}
	close(stop)
	<-done
}

func TestAccessNamesAreCleaned(t *testing.T) {
	r := &accessReader{}
	r.add(model.AccessCrontab, "a\x1b[31m\u202e", "x", WarnAccessCrontabs)
	if r.items[0].Name != "a[31m" {
		t.Errorf("%q", r.items[0].Name)
	}
}
