package bot

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/collectclient"
	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// Local is the server that this program runs on.
type Local struct {
	Config config.Config
	Socket string // of the collector
	Saved  *store.Store
	Data   *feeds.Feeds
	// Version of this program.
	Version string

	known *scan.Known // the packages that were read last, nil when they may have changed
}

func (l *Local) input() scan.Input {
	return scan.Input{Config: l.Config, Socket: l.Socket, Blocker: blocker.DefaultSocket, Saved: l.Saved, Data: l.Data, Version: l.Version, Now: time.Now()}
}

// Scan is never called twice at the same time, nor beside Recheck.
func (l *Local) Scan(ctx context.Context, some config.Checks, known bool) (*scan.Result, error) {
	// The answers about many packages need much memory for a moment. Without this
	// the bot would keep it for minutes on a small server.
	defer debug.FreeOSMemory()
	in := l.input()
	if known {
		in.Known = l.known
	}
	result, err := scan.RunPart(ctx, in, some)
	if some.Packages {
		l.known = nil
		if err == nil && result.CollectorErr == nil {
			l.known = result.Known
		}
	}
	return result, err
}

// Recheck looks at one finding again.
func (l *Local) Recheck(ctx context.Context, f model.Finding) (*scan.Checked, error) {
	l.known = nil // the owner has changed something: the old list would bring it back
	return scan.Recheck(ctx, l.input(), f)
}

// Logins tells who logged in with SSH, and who tried.
func (l *Local) Logins(ctx context.Context) (model.Logins, []string, error) {
	logins, warnings, err := collectclient.Logins(ctx, l.Socket)
	if err != nil {
		return logins, warnings, err
	}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return logins, warnings, err // rather no message than one with the own address
	}
	hideOwn(&logins, own)
	return logins, warnings, nil
}

// thisServer stands for an address of this server, which Telegram must not learn.
const thisServer = "this server"

func hideOwn(logins *model.Logins, own []net.Addr) {
	hide := func(address *string) {
		ip, err := netip.ParseAddr(*address)
		if err != nil || ip.IsLoopback() {
			return
		}
		for _, network := range own {
			if prefix, err := netip.ParsePrefix(network.String()); err == nil && prefix.Addr().Unmap() == ip {
				*address = thisServer
			}
		}
	}
	for i := range logins.Accepted {
		hide(&logins.Accepted[i].IP)
	}
	for i := range logins.Failed {
		hide(&logins.Failed[i].IP)
	}
	for i := range logins.Shells {
		hide(&logins.Shells[i].IP)
	}
}

// Traces reads who can log in and what starts by itself.
func (l *Local) Traces() ([]checks.Trace, []string, error) { return checks.ReadTraces() }

// Access reads what lets somebody in again or makes him root, which only the
// collector can see.
func (l *Local) Access(ctx context.Context) (all []checks.Trace, blind []string, err error) {
	access, warnings, err := collectclient.Access(ctx, l.Socket)
	if err != nil {
		return nil, nil, err
	}
	for _, item := range access.Items {
		all = append(all, checks.Trace{Kind: item.Kind, Name: item.Name, Mark: item.Mark})
	}
	for warning, kind := range map[string]string{collector.WarnAccessKeys: checks.TraceKey, collector.WarnAccessSudoers: checks.TraceSudoers, collector.WarnAccessCrontabs: checks.TraceCrontab} {
		if slices.Contains(warnings, warning) {
			blind = append(blind, kind)
		}
	}
	return all, blind, nil
}

// Packaged tells whether a file came with a package.
func (l *Local) Packaged(ctx context.Context, path string) bool { return checks.Packaged(ctx, path) }

// PasswordsOff is true only when sshd surely lets nobody in with a password.
func (l *Local) PasswordsOff(ctx context.Context) bool {
	c, _, err := collectclient.SSHConfig(ctx, l.Socket)
	return err == nil && checks.PasswordsOff(c)
}

// IPInfo asks the internet about an address.
func (l *Local) IPInfo(ctx context.Context, ip netip.Addr) (feeds.IPInfo, error) {
	info, err := l.Data.IPInfo(ctx, ip)
	if l.Config.Lookup.Shodan && !errors.Is(err, feeds.ErrNotPublic) {
		device, deviceErr := l.Data.Device(ctx, ip)
		if deviceErr != nil { // the place alone is useful, too
			slog.Warn("the kind of a device is not known", "error", deviceErr)
		}
		info.Device = device
	}
	return info, err
}

// Blocker asks the helper that can block addresses.
func (l *Local) Blocker(ctx context.Context, r blocker.Request) (blocker.Lists, error) {
	return blocker.Ask(ctx, blocker.DefaultSocket, r)
}

// Ports lists the open ports. complete is false when some may be missing.
func (l *Local) Ports(ctx context.Context) (open []checks.OpenPort, complete bool, err error) {
	ports, warnings, err := collectclient.Ports(ctx, l.Socket)
	if err != nil {
		return nil, false, err
	}
	containers, more, err := collectclient.Containers(ctx, l.Socket)
	// Most servers have no Docker, and that is no problem.
	more = slices.DeleteFunc(more, func(w string) bool {
		return w == collector.WarnDockerMissing || w == collector.WarnDockerNotRunning
	})
	open = checks.ListPorts(ports, containers)
	ssh, _, sshErr := collectclient.SSHConfig(ctx, l.Socket)
	checks.MarkSSH(open, ssh, sshErr)
	return open, err == nil && len(warnings)+len(more) == 0, nil
}
