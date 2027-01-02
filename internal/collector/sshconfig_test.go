package collector

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const sshTestOutput = `port 22
passwordauthentication no
kbdinteractiveauthentication no
permitrootlogin without-password
permitemptypasswords no
pubkeyauthentication yes
`

func sshTestWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
}

// sshTestRead runs a shell script in place of sshd, next to an empty config.
func sshTestRead(t *testing.T, script string) (model.SSHConfig, []string) {
	t.Helper()
	folder := t.TempDir()
	program, configFile := filepath.Join(folder, "sshd"), filepath.Join(folder, "sshd_config")
	sshTestWrite(t, program, "#!/bin/sh\n"+script)
	sshTestWrite(t, configFile, "")
	config, warnings, err := sshReadConfig(t.Context(), program, configFile, "/none", "/none")
	if err != nil {
		t.Fatal(err)
	}
	return config, warnings
}

func TestSSHRealOutput(t *testing.T) {
	output, err := os.ReadFile("testdata/sshd_openssh10.txt")
	if err != nil {
		t.Fatal(err)
	}
	got, missing := sshParseOutput(output)
	want := model.SSHConfig{
		Known: true, Ports: []int{22, 2222},
		PasswordAuthentication: "yes", KbdInteractiveAuthentication: "yes",
		PermitRootLogin: "prohibit-password", PermitEmptyPasswords: "no", PubkeyAuthentication: "yes",
	}
	if !reflect.DeepEqual(got, want) || len(missing) != 0 {
		t.Errorf("got %+v, missing %q", got, missing)
	}
}

func TestSSHCommandIsIsolated(t *testing.T) {
	t.Setenv("SSH_TEST_SECRET", "x")
	// Opened without O_CLOEXEC, like the socket that systemd passes.
	fd, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)

	script := fmt.Sprintf(`[ "$*" = "-T" ] || exit 1
[ "$LC_ALL" = C ] || exit 2
[ -z "$SSH_TEST_SECRET$HOME" ] || exit 3
[ ! -e /proc/$$/fd/%d ] || exit 4
[ -z "$(cat)" ] || exit 5
printf '%%s' '%s'`, fd, sshTestOutput)
	config, warnings := sshTestRead(t, script)
	if !config.Known || !config.Installed || config.HasMatch || len(warnings) != 0 {
		t.Errorf("got %+v, warnings %q", config, warnings)
	}
}

func TestSSHNotInstalled(t *testing.T) {
	config, warnings, err := sshReadConfig(t.Context(), filepath.Join(t.TempDir(), "none"), "/none", "/none", "/none")
	if err != nil || config.Installed || config.Known || len(warnings) != 0 || config.Ports == nil {
		t.Errorf("got %+v, %q, %v", config, warnings, err)
	}
}

func TestSSHUnknownSettings(t *testing.T) {
	good := "printf '%s' '" + sshTestOutput + "'\n"
	for name, script := range map[string]string{
		"failure":        good + "echo 'Missing privilege separation directory: SECRET' >&2; exit 255",
		"missing key":    strings.Replace(good, "permitrootlogin", "other", 1),
		"no port":        strings.Replace(good, "port 22", "port 70000", 1),
		"no output":      "",
		"endless output": "while :; do printf '%01000d' 0; done",
		"pipe held open": good + "sleep 3 &",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			config, warnings := sshTestRead(t, script)
			want := model.SSHConfig{Installed: true, Ports: []int{}}
			if !reflect.DeepEqual(config, want) || len(warnings) == 0 {
				t.Errorf("got %+v, warnings %q", config, warnings)
			}
			if strings.Contains(strings.Join(warnings, ""), "SECRET") {
				t.Errorf("stderr in warnings %q", warnings)
			}
			if name == "pipe held open" && time.Since(start) > 2500*time.Millisecond {
				t.Error("waited for the child")
			}
		})
	}
}

func TestSSHHonoursContext(t *testing.T) {
	folder := t.TempDir()
	program := filepath.Join(folder, "sshd")
	sshTestWrite(t, program, "#!/bin/sh\nexec sleep 5\n")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	config, _, err := sshReadConfig(ctx, program, filepath.Join(folder, "none"), "/none", filepath.Join(folder, "passwd"))
	if err == nil || config.Known {
		t.Errorf("got %+v, %v", config, err)
	}
}

func TestSSHHasMatch(t *testing.T) {
	folder := t.TempDir()
	if err := os.MkdirAll(filepath.Join(folder, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"conf.d/match.conf": "Match User bob\n",
		"conf.d/plain.conf": "Port 22\n",
		"with space":        "match all\n",
		// Relative to the main folder, not to conf.d.
		"conf.d/nested": "Include conf.d/match.conf\n",
		"loop":          "Include loop\n",
		"huge":          strings.Repeat("#\n", sshMaxConfigSize),
	} {
		sshTestWrite(t, filepath.Join(folder, name), content)
	}
	if err := syscall.Mkfifo(filepath.Join(folder, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"dangling": "none", "zero": "/dev/zero", "link": "conf.d/match.conf"} {
		if err := os.Symlink(target, filepath.Join(folder, link)); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		config string
		found  bool
		unsure bool
	}{
		{config: "Port 22\n#Match all\n  # Match all\nMatchbox 1\nBanner Match\n"},
		{config: "Match User bob", found: true},
		{config: "\t mATCH\tall\r\n", found: true},
		{config: "Match=User bob", found: true},
		{config: "Match = User bob", found: true},
		{config: `"Match" User bob`, found: true},
		{config: "Include conf.d/*.conf", found: true},
		{config: "include=conf.d/match.conf", found: true},
		{config: "Include " + folder + "/conf.d/match.conf", found: true},
		{config: "Include none conf.d/plain.conf conf.d/m*", found: true},
		{config: "Include conf.d/nested", found: true},
		{config: "Include link", found: true},
		{config: `Include "with space"`, found: true},
		{config: `Include 'with space'`, found: true},
		{config: `Include with\ space`, found: true},
		{config: `Include "with"' space'`, found: true},
		{config: "Include conf.d/plain.conf # conf.d/match.conf"},
		{config: "Include none none.d/*.conf"},
		{config: "Include loop", unsure: true},
		{config: "Include huge", unsure: true},
		{config: "Include fifo", unsure: true},
		{config: "Include zero", unsure: true},
		{config: "Include dangling", unsure: true},
		{config: "Include conf.d", unsure: true},
		{config: "Include fifo/*", unsure: true},
		{config: "Include conf.d/[!x]*", unsure: true},
		{config: "Include conf.d/[", unsure: true},
		{config: `Include "conf.d/match.conf`, unsure: true},
		{config: strings.Repeat("Include conf.d/plain.conf\n", sshMaxConfigFiles), unsure: true},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%.40q", c.config), func(t *testing.T) {
			configFile := filepath.Join(folder, "sshd_config")
			sshTestWrite(t, configFile, c.config)
			found, err := sshHasMatch(t.Context(), configFile)
			if found != c.found || (err != nil) != c.unsure {
				t.Errorf("got %v, %v", found, err)
			}
		})
	}
}

func TestSSHUnsureMatchIsReported(t *testing.T) {
	folder := t.TempDir()
	program := filepath.Join(folder, "sshd")
	sshTestWrite(t, program, "#!/bin/sh\nprintf '%s' '"+sshTestOutput+"'\n")
	sshTestWrite(t, filepath.Join(folder, "passwd"), "")
	config, warnings, err := sshReadConfig(t.Context(), program, filepath.Join(folder, "none"), "/none", filepath.Join(folder, "passwd"))
	if err != nil || !config.Known || !config.HasMatch || len(warnings) != 1 {
		t.Errorf("got %+v, %q, %v", config, warnings, err)
	}
}

func TestSSHReloadPending(t *testing.T) {
	folder := t.TempDir()
	configFile, pidFile := filepath.Join(folder, "sshd_config"), filepath.Join(folder, "sshd.pid")
	write := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reload := func(at time.Time) {
		t.Helper()
		if err := os.Chtimes(pidFile, at, at); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(when string, want bool) {
		t.Helper()
		if got := sshReloadPending(configFile, pidFile); got != want {
			t.Errorf("%s: got %v", when, got)
		}
	}

	write(configFile)
	expect("sshd does not run", false)
	write(pidFile)
	reload(time.Now().Add(time.Minute))
	expect("started after the change", false)
	reload(time.Now().Add(-time.Minute))
	expect("changed after the start", true)

	configFile = filepath.Join(folder, "other")
	expect("nothing changed", false)
	if err := os.Mkdir(configFile+".d", 0o700); err != nil {
		t.Fatal(err)
	}
	expect("new file in the .d folder", true)
}

// sshTestMatch has a Match block for ann. The script answers like sshd, and
// notes every question.
func sshTestMatch(t *testing.T, passwd, script string) (model.SSHConfig, []string, string) {
	t.Helper()
	folder := t.TempDir()
	file := func(name string) string { return filepath.Join(folder, name) }
	sshTestWrite(t, file("out"), sshTestOutput)
	sshTestWrite(t, file("ann"), strings.Replace(sshTestOutput, "passwordauthentication no", "passwordauthentication yes", 1))
	sshTestWrite(t, file("sshd_config"), "Match User ann\n")
	sshTestWrite(t, file("passwd"), passwd)
	sshTestWrite(t, file("sshd"), "#!/bin/sh\necho \"$*\" >> "+file("asked")+"\n"+script+"\ncase \"$*\" in *user=ann,*) cat "+file("ann")+";; *) cat "+file("out")+";; esac\n")
	config, warnings, err := sshReadConfig(t.Context(), file("sshd"), file("sshd_config"), "/none", file("passwd"))
	if err != nil {
		t.Fatal(err)
	}
	asked, _ := os.ReadFile(file("asked"))
	return config, warnings, string(asked)
}

func TestSSHMatchUsers(t *testing.T) {
	const passwd = "root:x:0:0::/root:/bin/bash\nbin:x:2:2::/bin:/usr/sbin/nologin\nann:x:1000:1000::/home/ann:/bin/bash\nbob:x:1001:1001::/home/bob:\n"
	config, warnings, asked := sshTestMatch(t, passwd, "")
	want := []model.SSHMatchUser{{User: "ann", PasswordAuthentication: "yes", KbdInteractiveAuthentication: "no", PermitRootLogin: "without-password", PermitEmptyPasswords: "no"}}
	if !reflect.DeepEqual(config.MatchUsers, want) || config.PasswordAuthentication != "no" || len(warnings) != 0 {
		t.Errorf("%+v %q", config, warnings)
	}
	const end = ",host=visitor.invalid,addr=192.0.2.1\n"
	if asked != "-T\n-T -C user=root"+end+"-T -C user=ann"+end+"-T -C user=bob"+end {
		t.Errorf("asked %q", asked)
	}

	hostile := "x,user=root:x:5:5::/:/bin/sh\na b:x:6:6::/:/bin/sh\nc=d:x:7:7::/:/bin/sh\ne\x01:x:8:8::/:/bin/sh\n"
	config, warnings, asked = sshTestMatch(t, hostile+passwd, "")
	if len(config.MatchUsers) != 1 || !reflect.DeepEqual(warnings, []string{WarnSSHMatchUsers}) || strings.Count(asked, "\n") != 4 {
		t.Errorf("hostile names: %+v %q %q", config.MatchUsers, warnings, asked)
	}
	config, warnings, _ = sshTestMatch(t, passwd, `case "$*" in *user=root*) echo SECRET >&2; exit 1;; esac`)
	if !config.Known || len(config.MatchUsers) != 1 || !reflect.DeepEqual(warnings, []string{WarnSSHMatchUsers}) {
		t.Errorf("one fails: %+v %q", config, warnings)
	}
	many := ""
	for i := range sshMaxMatchUsers + 5 {
		many += fmt.Sprintf("u%d:x:%d:1::/:/bin/sh\n", i, 2000+i)
	}
	if _, warnings, asked = sshTestMatch(t, many, ""); strings.Count(asked, "\n") != sshMaxMatchUsers+1 || !strings.Contains(asked, "user=root,") || len(warnings) != 1 {
		t.Errorf("many: %q %q", warnings, asked)
	}
}
