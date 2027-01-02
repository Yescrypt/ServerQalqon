package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// 203.0.113.9:4444 is on the other side of 101, 10.0.0.9 of 102, and 103 came in
// through port 2323, which listens.
const shellsTable = `titles
0: 0100000A:C000 097100CB:115C 01 00000000:00000000 00:00000000 00000000 0 0 101 1
1: 0100000A:C001 0900000A:115C 01 00000000:00000000 00:00000000 00000000 0 0 102 1
2: 0100000A:0913 0A7100CB:C002 08 00000000:00000000 00:00000000 00000000 0 0 103 1
3: 00000000:0913 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 104 1
`

func shellsProcess(pid int, exe, comm string, fds ...string) procTestProcess {
	return procTestProcess{pid: pid, comm: comm, exe: exe, cgroup: "/system.slice/nginx.service", fds: fds}
}

// shellsTree adds what only a look for shells needs: parent 1, started 5 s after boot.
func shellsTree(t *testing.T, processes ...procTestProcess) string {
	t.Helper()
	root := procTestTree(t, processes...)
	for _, p := range processes {
		shellsStat(t, root, p.pid, 1, 500)
		procTestFile(t, filepath.Join(root, strconv.Itoa(p.pid), "net/tcp"), shellsTable)
	}
	return root
}

func shellsStat(t *testing.T, root string, pid, parent, ticks int) {
	t.Helper()
	procTestFile(t, filepath.Join(root, strconv.Itoa(pid), "stat"),
		fmt.Sprintf("%d (a) 7 (b) S %d%s %d 0 0\n", pid, parent, strings.Repeat(" 0", 17), ticks))
}

func TestFindShells(t *testing.T) {
	processes := []procTestProcess{
		shellsProcess(10, "/usr/bin/bash", "nginx", "socket:[101]", "socket:[101]", "socket:[101]"), // a changed name
		shellsProcess(11, "/usr/bin/dash", "sh", "/dev/null", "/dev/null", "socket:[101]"),
		shellsProcess(12, "/usr/bin/dash (deleted)", "sh", "socket:[103]"),
		shellsProcess(13, "/bin/busybox", "sh", "socket:[101]"),
		shellsProcess(20, "/usr/bin/bash", "bash", "/dev/pts/0", "/dev/pts/0", "/dev/pts/0", "socket:[101]"),
		shellsProcess(21, "/usr/bin/bash", "bash", "socket:[102]"),             // inside
		shellsProcess(22, "/usr/bin/bash", "bash", "pipe:[1]", "socket:[999]"), // the journal
		shellsProcess(23, "/usr/sbin/nginx", "sh", "socket:[101]"),
		shellsProcess(24, "/bin/busybox", "httpd", "socket:[101]"),
		{pid: 25, comm: "kworker"},
	}
	root := shellsTree(t, processes...)
	found, _, complete := findShells(t.Context(), root, time.Hour)
	if !complete || len(found) != 4 {
		t.Fatalf("%v %+v", complete, found)
	}
	for i, want := range []struct {
		pid     int
		process string
		ip      string
		port    int
		inbound bool
	}{{10, "bash", "203.0.113.9", 4444, false}, {11, "dash", "203.0.113.9", 4444, false},
		{12, "dash", "203.0.113.10", 2323, true}, {13, "sh", "203.0.113.9", 4444, false}} {
		got := found[i]
		if got.PID != want.pid || got.Process != want.process || got.IP != want.ip || got.Port != want.port || got.Inbound != want.inbound || got.Unit != "nginx.service" {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
}

// A decoy that moves to an empty network must not hide the others.
func TestShellTableOfAnotherNetwork(t *testing.T) {
	root := procTestTree(t, shellsProcess(10, "/usr/bin/bash", "bash", "socket:[101]"), shellsProcess(11, "/usr/bin/bash", "bash", "socket:[101]"))
	procTestFile(t, filepath.Join(root, "10/net/tcp"), "titles\n")
	procTestFile(t, filepath.Join(root, "11/net/tcp"), shellsTable)
	if err := os.Remove(filepath.Join(root, "10/ns/net")); err != nil {
		t.Fatal(err)
	}
	procTestLink(t, "net:[2]", filepath.Join(root, "10/ns/net"))
	both := []shellSocket{{model.RemoteShell{PID: 10}, []uint64{101}}, {model.RemoteShell{PID: 11}, []uint64{101}}}
	if found, err := shellConnections(t.Context(), root, "net:[1]", both); err != nil || len(found) != 1 {
		t.Errorf("%v %+v", err, found)
	}
}

func TestFindShellsHasALimit(t *testing.T) {
	processes := []procTestProcess{}
	for i := range shellsPerUser + 5 {
		processes = append(processes, shellsProcess(10+i, "/usr/bin/bash", "bash", "socket:[101]"))
	}
	root := shellsTree(t, processes...)
	procTestFile(t, filepath.Join(root, "10/net/tcp"), shellsTable)
	if found, _, _ := findShells(t.Context(), root, time.Hour); len(found) != shellsPerUser {
		t.Errorf("%d shells", len(found))
	}
	if _, _, complete := findShells(t.Context(), filepath.Join(root, "missing"), time.Hour); complete {
		t.Error("an unreadable /proc is not an answer")
	}
}

func TestShellsBehindARelay(t *testing.T) {
	relay := func(pid int, exe string, fds ...string) procTestProcess {
		return shellsProcess(pid, exe, "kworker", fds...)
	}
	root := shellsTree(t,
		relay(10, "/usr/bin/socat1", "/dev/null", "/dev/null", "/dev/null", "/dev/null", "socket:[101]"), // EXEC:sh,pty
		shellsProcess(11, "/usr/bin/bash", "bash", "/dev/pts/3", "/dev/pts/3", "/dev/pts/3"),
		relay(20, "/usr/bin/nc.openbsd", "pipe:[7]", "/tmp/f (deleted)", "/dev/pts/1", "socket:[103]"), // mkfifo
		shellsProcess(21, "/usr/bin/dash", "sh", "pipe:[8]", "pipe:[7]", "pipe:[7]"),
		relay(30, "/usr/bin/openssl (deleted)", "/dev/shm/a", "/dev/shm/b", "/dev/null", "socket:[101]"), // two named pipes
		shellsProcess(31, "/usr/bin/bash", "bash", "/dev/shm/b", "/dev/shm/a", "/dev/shm/a"),
		relay(40, "/usr/bin/ncat", "socket:[101]"), // the shell has the connection itself
		shellsProcess(41, "/usr/bin/bash", "bash", "socket:[101]"),
		// None of these is a remote shell.
		relay(50, "/usr/bin/nc.openbsd", "/dev/pts/1", "pipe:[9]", "pipe:[9]", "socket:[101]"), // a script with one log
		shellsProcess(51, "/usr/bin/bash", "bash", "/dev/pts/1", "pipe:[9]", "pipe:[9]"),
		relay(60, "/usr/bin/socat", "pipe:[10]", "pipe:[10]", "/dev/null", "socket:[102]"), // inside
		shellsProcess(61, "/usr/bin/bash", "bash", "pipe:[10]"),
		relay(70, "/usr/sbin/sshd", "/dev/null", "/dev/null", "/dev/null", "socket:[101]"),
		shellsProcess(71, "/usr/bin/bash", "bash", "/dev/pts/2"),
		shellsProcess(80, "/usr/local/bin/worker", "nc", "pipe:[11]", "/dev/null", "/dev/null", "socket:[101]"), // only its name
		shellsProcess(81, "/usr/bin/bash", "bash", "/dev/null", "pipe:[11]"))
	for child, parent := range map[int]int{11: 10, 41: 40, 61: 60, 71: 70, 50: 51} {
		shellsStat(t, root, child, parent, 500)
	}
	found, _, complete := findShells(t.Context(), root, time.Hour)
	got := []string{}
	for _, s := range found {
		got = append(got, fmt.Sprintf("%d %s %s %s:%d %v %s", s.PID, s.Process, s.Via, s.IP, s.Port, s.Inbound, s.Unit))
	}
	want := []string{"11 bash socat1 203.0.113.9:4444 false nginx.service", "21 dash nc.openbsd 203.0.113.10:2323 true nginx.service",
		"31 bash openssl 203.0.113.9:4444 false nginx.service", "41 bash  203.0.113.9:4444 false nginx.service"}
	if !complete || !reflect.DeepEqual(got, want) {
		t.Errorf("%v\ngot  %q\nwant %q", complete, got, want)
	}
}

// A relay with endless open files costs a warning, not the time of the others.
func TestRelayWithManyFiles(t *testing.T) {
	fds := []string{"/dev/null", "/dev/null", "/dev/null"}
	for range shellsMostFiles {
		fds = append(fds, "socket:[999]")
	}
	root := shellsTree(t, shellsProcess(10, "/usr/bin/nc", "nc", fds...), shellsProcess(11, "/usr/bin/bash", "bash", "socket:[101]"))
	if found, _, complete := findShells(t.Context(), root, time.Hour); complete || len(found) != 1 {
		t.Errorf("%v %+v", complete, found)
	}
}

func TestSuspects(t *testing.T) {
	in := func(unit string, p procTestProcess) procTestProcess { p.cgroup = "/system.slice/" + unit; return p }
	old, young := 500, 3600*100-500
	person := func(p procTestProcess) procTestProcess {
		p.cgroup = "/user.slice/user-1000.slice/session-3.scope"
		return p
	}
	root := shellsTree(t,
		shellsProcess(10, "/tmp/x/kdevtmpfsi", "secret name"),
		shellsProcess(11, "/var/tmp/.a\x1b[31m (deleted)", "a"),
		shellsProcess(12, "/dev/shm/b", "b"),
		shellsProcess(13, "/memfd:evil (deleted)", "b"),
		shellsProcess(14, "/memfd:runc_cloned:/proc/self/exe (deleted)", "runc"), // young
		person(shellsProcess(15, "/tmp/go-build716565216/b250/feeds.test", "x")),
		person(shellsProcess(16, "/tmp/.mount_abc/app", "x")),
		shellsProcess(18, "/tmp/go-build1/x", "x"), // the name alone is no excuse
		shellsProcess(17, "/srv/tmp/x", "x"),
		in("php8.4-fpm.service", shellsProcess(20, "/usr/bin/dash", "php", "/dev/null")),
		in("php84-php-fpm.service", shellsProcess(21, "/usr/bin/bash", "sh")),
		in("apache2@shop.service", shellsProcess(22, "/bin/busybox", "sh")),
		in("caddy.service", shellsProcess(23, "/usr/bin/dash", "sh")), // young
		in("nginx.service", shellsProcess(24, "/usr/sbin/nginx", "sh")),
		in("cron.service", shellsProcess(25, "/usr/bin/dash", "sh")),
		in("my-nginx.service", shellsProcess(26, "/usr/bin/dash", "sh")))
	shellsStat(t, root, 14, 1, young)
	shellsStat(t, root, 23, 1, young)
	shellsStat(t, root, 13, 1, old)
	_, suspects, complete := findShells(t.Context(), root, time.Hour)
	got := []string{}
	for _, s := range suspects {
		got = append(got, fmt.Sprintf("%s %d %s %s", s.Kind, s.PID, s.Process, s.Unit))
	}
	want := []string{"tmp 10 kdevtmpfsi nginx.service", "tmp 11 .a[31m nginx.service", "tmp 12 b nginx.service", "tmp 13 memfd:evil nginx.service", "tmp 18 x nginx.service",
		"webshell 20 dash php8.4-fpm.service", "webshell 21 bash php84-php-fpm.service", "webshell 22 busybox apache2@shop.service"}
	if !complete || !reflect.DeepEqual(got, want) {
		t.Errorf("%v\ngot  %q\nwant %q", complete, got, want)
	}
	if _, _, complete := findShells(t.Context(), root, 0); complete {
		t.Error("without a clock the age is not known")
	}
}

func TestSuspectsHaveALimit(t *testing.T) {
	processes := []procTestProcess{}
	for i := range shellsPerUser + 5 {
		processes = append(processes, shellsProcess(10+i, "/tmp/x", "x"))
	}
	other := shellsProcess(99, "/tmp/y", "y")
	other.cgroup = "/system.slice/other.service"
	_, suspects, _ := findShells(t.Context(), shellsTree(t, append(processes, other)...), time.Hour)
	if len(suspects) != shellsPerUser+1 {
		t.Errorf("%d suspects", len(suspects))
	}
}

func TestSinceBoot(t *testing.T) {
	process, err := procOpen("/proc", os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer process.close()
	stat, _ := process.readSmall("stat")
	ticks, ok := projectStartTicks(stat)
	if age := sinceBoot() - time.Duration(ticks)*(time.Second/projectTicks); !ok || age < -time.Second || age > time.Hour {
		t.Errorf("this test runs for %v", age)
	}
	if shellParent(stat) != os.Getppid() || shellParent("") != 0 {
		t.Errorf("parent %d", shellParent(stat))
	}
}
