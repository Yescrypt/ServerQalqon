package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTraces(t *testing.T) {
	m := machine{root: t.TempDir()}
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(m.root, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(text), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\nbob:x:1001:27::/home/bob:/bin/sh\n"+
		"postgres:x:110:110::/var/lib/postgresql:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\ngamer:x:1002:1002::/:/bin/false\n"+
		"runner:x:120:120::/:/usr/sbin/nologin\nroot\u200b:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/:/bin/sh\nbroken line\n")
	write("etc/group", "root:x:0:\nsudo:x:27:\ndocker:x:999:runner\nann:x:1000:\nvideo:x:44:ann\n")
	write("etc/systemd/system/miner.service", "")
	write("etc/systemd/system/snap-core.service", "")
	write("etc/systemd/system/ssh.service.d/x.conf", "")
	write("etc/cron.d/job", "")
	write("etc/cron.d/.placeholder", "")
	write("etc/cron.d/job.dpkg-new", "")
	write("etc/ld.so.preload", "\n")
	if err := os.Symlink("/usr/lib/systemd/system/x.service", filepath.Join(m.root, "etc/systemd/system/x.service")); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		t.Helper()
		all, blind, err := m.readTraces()
		if err != nil || !slices.Contains(blind, TraceRoot) { // for the broken line
			t.Fatal(blind, err)
		}
		keys := []string{}
		for _, trace := range all {
			keys = append(keys, trace.Key())
		}
		slices.Sort(keys)
		return strings.Join(keys, "|")
	}
	const want = "admin bob|admin runner|cron /etc/cron.d/job|root root\u200b|unit /etc/systemd/system/miner.service|user ann|user bob"
	if got := read(); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if shown := (Trace{Kind: TraceRoot, Name: "root\u200b"}).Shown(); shown != `"root\u200b"` {
		t.Error("it looks like the real one:", shown)
	}
	write("etc/ld.so.preload", "/tmp/x.so\n")
	if got := read(); !strings.Contains(got, "preload /etc/ld.so.preload") {
		t.Error(got)
	}
	write("etc/passwd", "ann:x:1000:1000::/home/ann:/bin/bash\n")
	if all, _, err := m.readTraces(); err == nil {
		t.Errorf("half a file: %v", all)
	}
}

func TestTracesBlind(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	m := machine{root: t.TempDir()}
	for name, mode := range map[string]os.FileMode{"etc/cron.d": 0, "etc/systemd/system": 0o755} {
		if err := errors.Join(os.MkdirAll(filepath.Join(m.root, name), 0o755), os.Chmod(filepath.Join(m.root, name), mode)); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(m.root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/sh\n"), 0o644)
	_ = os.WriteFile(filepath.Join(m.root, "etc/group"), nil, 0o644)
	if _, blind, err := m.readTraces(); err != nil || !slices.Equal(blind, []string{TraceCron}) {
		t.Errorf("%v %v", blind, err)
	}
}

func TestPackaged(t *testing.T) {
	answer, failure := "cron: /etc/cron.d/e2scrub_all\n", error(nil)
	m := machine{run: func(context.Context, string, ...string) ([]byte, error) { return []byte(answer), failure }}
	if !m.packaged(t.Context(), "/etc/cron.d/e2scrub_all") || m.packaged(t.Context(), "/etc/cron.d/other") {
		t.Error("the path must be the same")
	}
	if failure = errors.New("x"); m.packaged(t.Context(), "/etc/cron.d/e2scrub_all") {
		t.Error("not known is not packaged")
	}
}
