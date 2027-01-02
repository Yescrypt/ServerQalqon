package advice

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// Not one of these may give a command, neither as a name nor as a version nor
// as a part of a path.
var hostile = []string{
	"$(id)", "`id`", "<b>", "&", "a\nid", "a\rid", "a;id", "a|id", "a&&id", "a'b", "a';id;'", `a"b`, `a\b`, "a!b", "!!",
	"..", "a/../b", "a..b", "~", "~root", "a\tb", "a\x00b", "a\x1b[31m", "a*", "a?", "a[b]", "a{b,c}", "a(b)", "a#b", "#a", "a%b",
	"ünicode", "a\u202eb", "a\u00a0b", "a\xffb", "=ls", "^a^b", "a>b", "a<b", strings.Repeat("a", 5000),
}

// Harmless in a quoted path, but an instruction for a package manager.
var hostileNames = []string{"", " ", "-g", "--prefix=/", "a b", "a@b", "a:b", "a=b", "https://a.b/c", "git+ssh://a", "/etc", "./a", "@a", "@a/", "@/a", "@a/-b", "a/b/c", "a/-b", "a\n"}

var hostileVersions = []string{"", " ", "-1", "latest", "file:1", "1 2", "1@2", "1:2", "1/2", "1=2", ">=1", "^1", "1,2", "1\n", "1!2.0"}

var hostilePaths = []string{"", "/", "srv/shop", "./shop", "/srv/", "/srv//shop", "/srv/./shop", "/srv/../etc", "-", "~/shop", "/srv/shop\n"}

func variants(manager string) []model.Finding {
	direct := finding(manager, nameFor(manager))
	indirect := direct
	indirect.Reasons = []string{assess.ReasonIndirect}
	return []model.Finding{direct, indirect}
}

func TestHostile(t *testing.T) {
	check := func(f model.Finding, what, note string) {
		t.Helper()
		if got := For(f); len(got.Lines) != 0 || len(got.Notes) != 1 || got.Notes[0] != note {
			t.Errorf("%s: %s of %q %q %q gives %+v", f.Manager, what, f.Subject, f.Target, f.Path, got)
		}
	}
	for manager := range templates {
		for _, f := range variants(manager) {
			for _, text := range slices.Concat(hostile, hostileNames) {
				bad := f
				bad.Subject = text
				check(bad, "name", "commands.unsafe_name")
			}
			for _, text := range hostile {
				bad := f
				bad.Subject = f.Subject + text
				check(bad, "end of the name", "commands.unsafe_name")
				bad = f
				bad.Path = "/srv/" + text
				check(bad, "path", "commands.unsafe_path")
			}
			for _, text := range slices.Concat(hostile, hostileVersions) {
				bad := f
				bad.Target = text
				if text != "" && !strings.Contains(text, ",") { // those have their own notes
					check(bad, "version", "commands.unsafe_version")
				}
			}
			for _, text := range hostilePaths {
				bad := f
				bad.Path = text
				check(bad, "path", "commands.unsafe_path")
			}
		}
	}
}

var errOpenQuote = errors.New("quote is not closed")

// shellWords splits as a shell does. An unquoted newline is a word of its own.
func shellWords(text string) ([]string, error) {
	words, word, open := []string{}, "", false
	end := func() {
		if open {
			words = append(words, word)
		}
		word, open = "", false
	}
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case ' ', '\t':
			end()
		case '\n':
			end()
			words = append(words, "\n")
		case '\'':
			length := strings.IndexByte(text[i+1:], '\'')
			if length < 0 {
				return nil, errOpenQuote
			}
			word, open = word+text[i+1:i+1+length], true
			i += length + 1
		case '\\':
			if i++; i == len(text) {
				return nil, errOpenQuote
			}
			word, open = word+string(text[i]), true
		default: // double quotes stay as they are, no name is ever inside them
			word, open = word+string(c), true
		}
	}
	end()
	return words, nil
}

// checkWords compares the block with that of a harmless finding: the words must
// be the same, with the hostile text inside the words of the harmless one.
func checkWords(t *testing.T, f model.Finding) {
	t.Helper()
	lines := For(f).Lines
	if len(lines) == 0 {
		return
	}
	text := strings.Join(lines, "\n")
	for _, line := range lines {
		if strings.ContainsAny(line, "!`\n\r\x00") {
			t.Errorf("line %q", line)
		}
	}
	model := f
	model.Subject, model.Target, model.Path = "NAME", "1.TARGET", "/PATH"
	if f.Manager == "composer" {
		model.Subject = "NAME/NAME"
	}
	want, err := shellWords(strings.Join(For(model).Lines, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range want {
		want[i] = strings.NewReplacer(model.Subject, f.Subject, model.Target, f.Target, model.Path, f.Path).Replace(want[i])
	}
	got, err := shellWords(text)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%v: %q %q %q change the block:\n%s", err, f.Subject, f.Target, f.Path, text)
	}
	if count := len(slices.DeleteFunc(got, func(word string) bool { return word != f.Path })); count != 1 {
		t.Errorf("path %q is %d words", f.Path, count)
	}
}

func FuzzFor(f *testing.F) {
	for _, text := range slices.Concat(hostile, hostileNames, hostileVersions, hostilePaths) {
		f.Add(text, "1.2.3", "/srv/shop")
		f.Add("next", text, "/srv/shop")
		f.Add("next", "1.2.3", text)
		f.Add("vendor/a"+text, "1"+text, "/srv/a "+text)
	}
	f.Add("@a/b.c_d", "1.2.3-rc.1+x_y", "/srv/a b/@c+d,f:g/-h")
	f.Add("vendor/package", "v1.2.3", "/srv/a  b/current")
	f.Fuzz(func(t *testing.T, name, version, folder string) {
		for manager := range templates {
			for _, found := range variants(manager) {
				found.Subject, found.Target, found.Path = name, version, folder
				checkWords(t, found)
			}
		}
	})
}

// The quotes must hold without the patterns too.
func TestQuote(t *testing.T) {
	for _, text := range slices.Concat(hostile, hostileNames, hostileVersions, hostilePaths) {
		if words, err := shellWords(quote(text)); err != nil || len(words) != 1 || words[0] != text {
			t.Errorf("%q: %q %v", text, words, err)
		}
		if strings.Contains(text, "\x00") {
			continue // cannot be passed to a program at all
		}
		for _, shell := range shells(t) {
			out, err := exec.Command(shell, "-c", "printf %s "+quote(text)).Output()
			if err != nil || string(out) != text {
				t.Errorf("%s: %q became %q, %v", shell, text, out, err)
			}
		}
	}
}

func shells(t *testing.T) []string {
	t.Helper()
	found := []string{"/bin/sh"}
	for _, name := range []string{"bash", "dash", "zsh"} {
		if program, err := exec.LookPath(name); err == nil {
			found = append(found, program)
		} else if name == "bash" {
			t.Fatal(err)
		}
	}
	return found
}

// sandbox has a project folder and fake programs that write down their
// arguments. The real package managers and sudo are never reached.
type sandbox struct{ dir, bin, project, log string }

func newSandbox(t *testing.T) sandbox {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s := sandbox{dir, filepath.Join(dir, "bin"), filepath.Join(dir, "a b", "-shop"), filepath.Join(dir, "log")}
	for _, folder := range []string{s.bin, filepath.Join(s.project, "venv", "bin")} {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	record := "#!/bin/sh\n{ printf %s \"${0##*/}\"; printf '|%s' \"$@\"; echo \" in $PWD\"; } >> " + quote(s.log) + "\n"
	for _, name := range []string{"npm", "pnpm", "yarn", "composer", "poetry", "uv", "go", "bundle"} {
		s.write(t, filepath.Join(s.bin, name), record)
	}
	s.write(t, filepath.Join(s.project, "venv", "bin", "python"), record)
	// It accepts only the owner of the folder.
	s.write(t, filepath.Join(s.bin, "sudo"), "#!/bin/sh\n[ \"$1 $2 $3\" = "+quote("-u "+me.Username+" -H")+" ] || exit 9\nshift 3\nexec \"$@\"\n")
	for _, manager := range templates {
		for _, name := range manager.files {
			s.write(t, filepath.Join(s.project, name), "old "+name)
		}
	}
	return s
}

func (s sandbox) write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

// run returns what the fake programs were given.
func (s sandbox) run(t *testing.T, shell string, lines []string) ([]string, error) {
	t.Helper()
	os.Remove(s.log)
	cmd := exec.Command(shell) // the lines come through the standard input, like a paste
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	cmd.Dir = s.dir
	cmd.Env = []string{"PATH=" + s.bin + ":/usr/bin:/bin", "HOME=" + s.dir}
	err := cmd.Run()
	log, _ := os.ReadFile(s.log) // no file: nothing was called
	calls := strings.Split(string(log), " in "+s.project+"\n")
	return calls[:len(calls)-1], err
}

func TestRunInShells(t *testing.T) {
	composer := "composer|update|--with-dependencies|--with|vendor/pack.age_x:1.2.3|--|vendor/pack.age_x"
	pip := []string{"python|-m|pip|install|--|pack.age_x==1.2.3"}
	poetry := []string{"poetry|update|--|pack.age_x"}
	uv := []string{"uv|lock|--upgrade-package|pack.age_x==1.2.3", "uv|sync|--inexact"}
	goGet := []string{"go|get|pack.age/x_y@v1.2.3", "go|mod|tidy"}
	bundle := []string{"bundle|update|--conservative|pack.age_x"}
	want := map[string][2][]string{ // direct, indirect
		"npm":      {{"npm|install|--|pack.age_x@1.2.3"}, {"npm|pkg|set|--|overrides[pack.age_x]=1.2.3", "npm|install"}},
		"pnpm":     {{"pnpm|update|pack.age_x@1.2.3"}, {"npm|pkg|set|--|pnpm.overrides[pack.age_x]=1.2.3", "pnpm|install"}},
		"yarn":     {{"yarn|upgrade|pack.age_x@1.2.3"}, {"npm|pkg|set|--|resolutions[pack.age_x]=1.2.3", "yarn|install"}},
		"composer": {{"composer|require|--no-update|--|vendor/pack.age_x:^1.2.3", composer}, {composer}},
		"pip":      {pip, pip}, "poetry": {poetry, poetry}, "uv": {uv, uv},
		"go": {goGet, goGet}, "bundler": {bundle, bundle},
	}
	for _, shell := range shells(t) {
		s := newSandbox(t)
		for manager := range templates {
			for i, f := range variants(manager) {
				f.Path = s.project
				calls, err := s.run(t, shell, For(f).Lines)
				if err != nil || !slices.Equal(calls, want[manager][i]) {
					t.Errorf("%s %s: calls %q, %v", shell, manager, calls, err)
				}
			}
			for _, file := range templates[manager].files {
				if text, err := os.ReadFile(filepath.Join(s.project, file+".old")); err != nil || string(text) != "old "+file {
					t.Errorf("%s: copy of %s: %q %v", shell, file, text, err)
				}
			}
		}
	}
}

// After an error nothing more may run. Without the "&&" a missing folder would
// mean an update in the folder where the owner happens to be.
func TestStopsAtFirstError(t *testing.T) {
	breaks := map[string]func(t *testing.T, s sandbox){
		"no folder": func(t *testing.T, s sandbox) { os.RemoveAll(s.project) },
		"no copy":   func(t *testing.T, s sandbox) { os.Remove(filepath.Join(s.project, "package.json")) },
		"no sudo":   func(t *testing.T, s sandbox) { s.write(t, filepath.Join(s.bin, "sudo"), "#!/bin/sh\nexit 1\n") },
		"folder of root": func(t *testing.T, s sandbox) {
			s.write(t, filepath.Join(s.bin, "stat"), "#!/bin/sh\ncase $2 in %u) echo 0;; *) id -un;; esac\n")
		},
		"npm fails": func(t *testing.T, s sandbox) { s.write(t, filepath.Join(s.bin, "npm"), "#!/bin/sh\nexit 1\n") },
	}
	for name, breakIt := range breaks {
		for _, shell := range shells(t) {
			s := newSandbox(t)
			breakIt(t, s)
			s.write(t, filepath.Join(s.dir, "package.json"), "another project")
			f := variants("pnpm")[1]
			f.Path = s.project
			if calls, err := s.run(t, shell, For(f).Lines); err == nil || len(calls) != 0 {
				t.Errorf("%s, %s: calls %q, %v", name, shell, calls, err)
			}
		}
	}
}
