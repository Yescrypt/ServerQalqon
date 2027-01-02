// This file looks for what somebody who got in leaves behind to come back: a new
// user, more rights, a program that starts by itself. Everybody may read these
// places, so the collector is not needed. The bot tells what is new.
package checks

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// The kinds of traces.
const (
	TraceRoot    = "root"    // a second user with the rights of root
	TracePreload = "preload" // a library that is loaded into every program
	TraceAdmin   = "admin"
	TraceUser    = "user"
	TraceUnit    = "unit" // a systemd service or timer
	TraceCron    = "cron"

	// Only root can read these, so they come from the collector.
	TraceKey     = model.AccessSSHKey
	TraceSudoers = model.AccessSudoers
	TraceCrontab = model.AccessCrontab
)

// LocalKinds are the ones that everybody can read.
var LocalKinds = []string{TraceRoot, TracePreload, TraceAdmin, TraceUser, TraceUnit, TraceCron}

// AccessKinds are those of the collector.
var AccessKinds = []string{TraceKey, TraceSudoers, TraceCrontab}

// maxTraces: a strange system must not fill the database.
const maxTraces = 5000

// Trace is one of them.
type Trace struct {
	Kind, Name string // the name of a user, or a path
	Mark       string // changes with the content, when that matters
}

// Shown is the name for a message. One with a hidden character must not look
// like another, as "root" and "root\u200b" do.
func (t Trace) Shown() string {
	if ascii := strconv.QuoteToASCII(t.Name); ascii != `"`+t.Name+`"` {
		return ascii
	}
	return t.Name
}

// Key is how it is remembered. It is not for showing.
func (t Trace) Key() string {
	if t.Mark == "" {
		return t.Kind + " " + t.Name
	}
	return t.Kind + " " + t.Name + "\n" + t.Mark
}

// adminGroups can become root, those of containers by mounting the whole disk.
var adminGroups = []string{"sudo", "admin", "wheel", "root", "docker", "lxd", "incus-admin", "disk"}

// traceFolders hold what starts by itself.
var traceFolders = []struct{ kind, path string }{
	{TraceUnit, "etc/systemd/system"},
	{TraceCron, "etc/cron.d"}, {TraceCron, "etc/cron.hourly"}, {TraceCron, "etc/cron.daily"},
	{TraceCron, "etc/cron.weekly"}, {TraceCron, "etc/cron.monthly"},
}

// ReadTraces returns all of them, and the kinds that could not be read.
func ReadTraces() (all []Trace, blind []string, err error) { return thisMachine.readTraces() }

func (m machine) readTraces() (all []Trace, blind []string, err error) {
	if all, blind, err = m.readAccounts(); err != nil {
		return nil, nil, err
	}
	switch preload, err := m.readFile("etc/ld.so.preload"); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		blind = append(blind, TracePreload)
	case len(bytes.TrimSpace(preload)) > 0:
		all = append(all, Trace{Kind: TracePreload, Name: "/etc/ld.so.preload"})
	}
	for _, folder := range traceFolders {
		names, err := m.startFiles(folder.kind, folder.path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !slices.Contains(blind, folder.kind) {
			blind = append(blind, folder.kind)
		}
		for _, name := range names {
			all = append(all, Trace{Kind: folder.kind, Name: "/" + folder.path + "/" + name})
		}
	}
	if len(all) > maxTraces {
		return nil, nil, errors.New("too many users and services")
	}
	return all, blind, nil
}

// startFiles leaves out links: those only switch on what a package brought.
func (m machine) startFiles(kind, folder string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(m.root, folder))
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case !entry.Type().IsRegular(), strings.HasPrefix(name, "."):
			continue // cron and systemd do not read hidden files either
		case kind == TraceCron && strings.Contains(name, "."):
			continue // nor does cron these, such as "x.dpkg-new"
		case kind == TraceUnit && !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".timer"):
			continue
		case kind == TraceUnit && (strings.HasPrefix(name, "snap.") || strings.HasPrefix(name, "snap-")):
			continue // snapd writes them again with every update
		}
		names = append(names, name)
	}
	return names, nil
}

// readAccounts returns users who can log in, and those who can become root. It
// is blind for lines that it does not understand, and for users of NIS ("+").
func (m machine) readAccounts() (all []Trace, blind []string, err error) {
	passwd, err := m.readFile("etc/passwd")
	if err != nil {
		return nil, nil, err
	}
	groups, err := m.readFile("etc/group")
	if err != nil {
		return nil, nil, err
	}
	admins, adminIDs := map[string]bool{}, map[string]bool{}
	for line := range strings.Lines(string(groups)) { // "sudo:x:27:ann,bob"
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) != 4 || !slices.Contains(adminGroups, fields[0]) {
			continue
		}
		adminIDs[fields[2]] = true
		for _, name := range strings.Split(fields[3], ",") {
			admins[name] = true
		}
	}
	root := false
	for line := range strings.Lines(string(passwd)) { // "ann:x:1000:1000:Ann:/home/ann:/bin/bash"
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) == 1 && fields[0] == "" {
			continue
		}
		uid, err := uint64(0), errors.New("not a user")
		if len(fields) == 7 && fields[0] != "" {
			uid, err = strconv.ParseUint(fields[2], 10, 32)
		}
		if err != nil {
			blind = []string{TraceUser, TraceAdmin, TraceRoot}
			continue
		}
		name := fields[0]
		if name == "root" {
			root = true
			continue
		}
		if uid == 0 {
			all = append(all, Trace{Kind: TraceRoot, Name: name})
			continue
		}
		canLogin := !slices.Contains([]string{"nologin", "false", "sync"}, filepath.Base(fields[6]))
		if admins[name] || canLogin && adminIDs[fields[3]] {
			all = append(all, Trace{Kind: TraceAdmin, Name: name})
		}
		// Packages make system users of their own, below 1000.
		if canLogin && uid >= 1000 && uid != 65534 {
			all = append(all, Trace{Kind: TraceUser, Name: name})
		}
	}
	if !root { // half a file would make everybody look new later
		return nil, nil, errors.New("/etc/passwd has no root")
	}
	return all, blind, nil
}

// Packaged tells whether a file belongs to an installed package. When that is
// not known, it does not: the owner looks once too often then.
func Packaged(ctx context.Context, path string) bool { return thisMachine.packaged(ctx, path) }

func (m machine) packaged(ctx context.Context, path string) bool {
	output, err := m.run(ctx, "/usr/bin/dpkg-query", "-S", path)
	return err == nil && bytes.HasSuffix(bytes.TrimSpace(output), []byte(": "+path))
}
