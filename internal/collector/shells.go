package collector

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	shellsTime    = 20 * time.Second
	shellsPerUser = 20 // in each unit: any user can start thousands, they must not hide another one's

	shellsMostFiles = 1000 // of one relay
)

var shellNames = []string{"sh", "bash", "rbash", "dash", "ash", "zsh", "ksh", "ksh93", "mksh", "fish", "csh", "tcsh"}

// shellRelays are the programs that can lead a connection to a shell. Debian
// keeps some of them under a longer name.
var shellRelays = []string{"socat", "socat1", "nc", "nc.openbsd", "nc.traditional", "ncat", "netcat",
	"telnet", "telnet.netkit", "inetutils-telnet", "openssl"}

// shellSocket is a shell or a relay, with the sockets that it reads and writes.
type shellSocket struct {
	shell  model.RemoteShell
	inodes []uint64
}

// shellLinks tells how a shell or a relay is tied to others.
type shellLinks struct {
	parent int
	ends   [3]string // what its input, output and errors lead to
}

// shellScan is what one look at all processes has found.
type shellScan struct {
	sinceBoot  time.Duration
	networks   map[string][]shellSocket // by network: each has its own table of connections
	shells     map[int]shellLinks       // by PID
	relays     map[int]shellLinks
	suspects   []model.Suspect
	perSuspect map[string]int
}

// findShells looks for shells that are connected to an address outside without
// sshd in between. That is how a "reverse shell" works, the usual first step
// after a break-in. The connection can belong to the shell or to a relay that
// is its parent or shares a pipe with it. It also returns the programs that run
// from folders for temporary files, and shells that a web server has started.
// complete is false when some process could not be examined.
//
// shortcut: a relay that is not in the list, or is two steps away from the
// shell, is not seen. Follow whole chains if such attacks turn up.
func findShells(ctx context.Context, procRoot string, sinceBoot time.Duration) (found []model.RemoteShell, suspects []model.Suspect, complete bool) {
	ctx, cancel := context.WithTimeout(ctx, shellsTime)
	defer cancel()
	scan := &shellScan{sinceBoot: sinceBoot, networks: map[string][]shellSocket{}, shells: map[int]shellLinks{},
		relays: map[int]shellLinks{}, suspects: []model.Suspect{}, perSuspect: map[string]int{}}
	pids, err := procPIDs(procRoot)
	complete = err == nil
	for _, pid := range pids {
		if ctx.Err() != nil {
			complete = false
			break
		}
		if err := scan.examine(ctx, procRoot, pid); err != nil && !procGone(err) {
			complete = false
		}
	}
	found, connected := scan.connected(ctx, procRoot)
	return found, scan.suspects, complete && connected
}

// connected returns the shells with a connection to the outside.
func (s *shellScan) connected(ctx context.Context, procRoot string) (found []model.RemoteShell, complete bool) {
	direct, relayed := []model.RemoteShell{}, []model.RemoteShell{}
	complete = true
	for network, candidates := range s.networks {
		connections, err := shellConnections(ctx, procRoot, network, candidates)
		if err != nil {
			complete = false
		}
		for _, c := range candidates {
			for _, inode := range c.inodes {
				connection, ok := connections[inode]
				if !ok {
					continue
				}
				c.shell.IP, c.shell.Port, c.shell.Inbound = connection.IP, connection.Port, connection.Inbound
				if _, isRelay := s.relays[c.shell.PID]; isRelay {
					relayed = append(relayed, c.shell)
				} else {
					direct = append(direct, c.shell)
				}
				break
			}
		}
	}
	found = []model.RemoteShell{}
	perUser, seen := map[string]int{}, map[int]bool{}
	add := func(shell model.RemoteShell) {
		// "root" alone would also be that of every container.
		who := shell.User + "\n" + shell.Unit
		if perUser[who]++; perUser[who] <= shellsPerUser {
			found = append(found, shell)
		}
	}
	for _, shell := range direct {
		seen[shell.PID] = true
		add(shell)
	}
	for _, relay := range relayed {
		if ctx.Err() != nil {
			return found, false
		}
		for pid, links := range s.shells {
			if seen[pid] || !links.behind(relay.PID, s.relays[relay.PID]) {
				continue
			}
			shell, err := shellBehind(procRoot, pid, relay)
			if err != nil {
				complete = complete && procGone(err)
				continue
			}
			seen[pid] = true
			add(shell)
		}
	}
	slices.SortFunc(found, func(a, b model.RemoteShell) int { return a.PID - b.PID })
	return found, complete
}

// behind tells whether the relay feeds this shell or gets its output. Only
// crosswise: everything in a script can write its errors to the same pipe.
func (l shellLinks) behind(relayPID int, relay shellLinks) bool {
	return l.parent == relayPID ||
		shellPipe(l.ends[0]) && l.ends[0] == relay.ends[1] ||
		shellPipe(relay.ends[0]) && (relay.ends[0] == l.ends[1] || relay.ends[0] == l.ends[2])
}

// shellPipe is also true for a path, which can be a pipe with a name (mkfifo).
// Devices are shared by everything in a terminal.
func shellPipe(target string) bool {
	return strings.HasPrefix(target, "pipe:[") ||
		strings.HasPrefix(target, "/") && (!strings.HasPrefix(target, "/dev/") || strings.HasPrefix(target, "/dev/shm/"))
}

// shellBehind describes a shell with the connection of its relay.
func shellBehind(procRoot string, pid int, relay model.RemoteShell) (model.RemoteShell, error) {
	process, err := procOpen(procRoot, pid)
	if err != nil {
		return model.RemoteShell{}, err
	}
	defer process.close()
	program, err := shellProgram(process)
	if err != nil {
		return model.RemoteShell{}, err
	}
	owner, err := portsDescribe(process)
	shell := relay // the connection
	shell.User, shell.Process, shell.PID, shell.Unit, shell.Via = owner.user, shellName(program, owner.process), pid, owner.unit, relay.Process
	return shell, err
}

// shellProgram returns the path of the program file. The name of a process can
// be changed by itself, that of the file cannot.
func shellProgram(process procProcess) (string, error) {
	exe, err := process.dir.Readlink("exe") // an error also for kernel threads, which have none
	return strings.TrimSuffix(exe, " (deleted)"), err
}

// shellName returns the name of a program file. BusyBox is many programs in one
// file, so there only the name of the process can tell.
func shellName(exe, process string) string {
	program := filepath.Base(exe)
	switch {
	case program != "busybox":
		return program
	case process == "busybox" || slices.Contains(shellNames, process):
		return "sh"
	case slices.Contains(shellRelays, process):
		return process
	}
	return program
}

// examine notes one process if it is a shell, a relay or a suspect.
func (s *shellScan) examine(ctx context.Context, procRoot string, pid int) error {
	process, err := procOpen(procRoot, pid)
	if err != nil {
		return err
	}
	defer process.close()
	exe, err := shellProgram(process)
	if err != nil {
		return err
	}
	comm, err := process.name()
	if err != nil {
		return err
	}
	program := shellName(exe, comm)
	isShell, isRelay := slices.Contains(shellNames, program), slices.Contains(shellRelays, program)
	suspectErr := s.suspect(process, exe, isShell)
	if !isShell && !isRelay {
		return suspectErr
	}
	stat, err := process.readSmall("stat")
	if err != nil {
		return err
	}
	links := shellLinks{parent: shellParent(stat)}
	socket := shellSocket{}
	for i, fd := range []string{"0", "1", "2"} {
		links.ends[i], _ = process.dir.Readlink("fd/" + fd) // it may be closed
		if inode, ok := portsSocketInode(links.ends[i]); ok {
			socket.inodes = append(socket.inodes, inode)
		}
	}
	var socketsErr error
	if isShell {
		s.shells[pid] = links
	} else {
		s.relays[pid] = links
		socket.inodes, socketsErr = shellSockets(ctx, process) // some are better than none
	}
	if len(socket.inodes) == 0 {
		return cmp.Or(socketsErr, suspectErr)
	}
	owner, err := portsDescribe(process)
	if err != nil {
		return err
	}
	network, err := process.namespace("net")
	socket.shell = model.RemoteShell{User: owner.user, Process: program, PID: pid, Unit: owner.unit}
	s.networks[network] = append(s.networks[network], socket)
	return cmp.Or(err, socketsErr, suspectErr)
}

// shellParent reads the fourth field. The name before ")" can contain anything.
func shellParent(stat string) int {
	fields := strings.Fields(stat[strings.LastIndex(stat, ")")+1:]) // the first one is field 3
	if len(fields) < 2 {
		return 0
	}
	parent, _ := strconv.Atoi(fields[1])
	return parent
}

// shellSockets returns all sockets that a relay has open.
func shellSockets(ctx context.Context, process procProcess) ([]uint64, error) {
	fds, err := process.dir.Open("fd")
	if err != nil {
		return nil, err
	}
	defer fds.Close()
	// Everybody can start a relay with a million open files.
	names, err := fds.Readdirnames(shellsMostFiles + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	sockets := []uint64{}
	for _, name := range names {
		target, _ := process.dir.Readlink("fd/" + name)
		if inode, ok := portsSocketInode(target); ok {
			sockets = append(sockets, inode)
		}
	}
	if len(names) > shellsMostFiles {
		return sockets, errors.New("too many open files")
	}
	return sockets, ctx.Err()
}

// shellConnections returns the connections to the outside among the sockets.
func shellConnections(ctx context.Context, procRoot, network string, candidates []shellSocket) (map[uint64]model.RemoteShell, error) {
	wanted := map[uint64]bool{}
	for _, c := range candidates {
		for _, inode := range c.inodes {
			wanted[inode] = true
		}
	}
	type connection struct{ local, remote netip.AddrPort }
	connections, listening := map[uint64]connection{}, map[uint16]bool{}
	var failed error
	for _, table := range []string{"net/tcp", "net/tcp6"} {
		err := shellReadTable(ctx, procRoot, network, candidates, table, func(fields []string) error {
			socket, err := parseProcNetLine(strings.Join(fields, " "))
			if err != nil {
				return err
			}
			if socket.state == portsTCPListen {
				listening[socket.local.Port()] = true
			} else if remote, err := portsParseAddress(fields[2]); err == nil && wanted[socket.inode] && model.Outside(remote.Addr()) {
				connections[socket.inode] = connection{socket.local, remote}
			}
			return nil
		})
		if err != nil && (!procGone(err) || table == "net/tcp") { // no IPv6, no file
			failed = err
		}
	}
	result := map[uint64]model.RemoteShell{}
	for inode, c := range connections {
		shell := model.RemoteShell{IP: c.remote.Addr().String(), Port: int(c.remote.Port())}
		if listening[c.local.Port()] {
			shell.Port, shell.Inbound = int(c.local.Port()), true
		}
		result[inode] = shell
	}
	return result, failed
}

// shellReadTable reads the table through the first of the processes that still
// lives: all of them are in the same network.
func shellReadTable(ctx context.Context, procRoot, network string, candidates []shellSocket, table string, line func(fields []string) error) error {
	var failed error
	for _, c := range candidates {
		process, err := procOpen(procRoot, c.shell.PID)
		if err != nil {
			failed = err
			continue
		}
		file, err := process.dir.Open(table)
		// It may have moved to an empty network since, to hide the others.
		now, nowErr := process.namespace("net")
		process.close()
		if err != nil {
			failed = err
			continue
		}
		defer file.Close()
		if nowErr != nil || now != network {
			failed = errors.New("the process has moved to another network")
			continue
		}
		limited := &io.LimitedReader{R: file, N: portsMaxTable}
		lines := bufio.NewScanner(limited)
		var badLine error
		lines.Scan() // column titles
		for lines.Scan() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if limited.N <= 0 {
				return errPortsTooMany
			}
			fields := strings.Fields(lines.Text())
			if len(fields) < 10 {
				badLine = errors.New("short line")
			} else if err := line(fields); err != nil {
				badLine = err
			}
		}
		return cmp.Or(lines.Err(), badLine)
	}
	return failed
}
