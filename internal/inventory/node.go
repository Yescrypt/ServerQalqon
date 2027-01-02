// Node.js: what is installed is read from node_modules, because that is what
// really runs. A lock file only says what should be there, so it comes last.
// The lock file formats are parsed in node_lock.go.
package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	maxModuleEntries = 100_000
	maxModuleDepth   = 20
	maxManifestSize  = 1 << 20
)

// A variable so that a test can make it small.
var maxCompareTime = 3 * time.Second // a slow disk, see foldersFit

// errNoSource means that there is nothing to read, so no warning is needed.
var errNoSource = errors.New("no such source")

// nodeScan is one attempt to read the packages of a project.
type nodeScan struct {
	ctx      context.Context
	dir      *os.Root
	set      *packageSet
	warnings []string
	notes    []string
	listed   map[string]string // what npm says is directly in node_modules, with versions
	outside  int               // packages from git, a web address or a private registry
}

type nodeSource struct {
	name   string // shown in the warning when the source is broken
	source string
	read   func(*nodeScan) (manifestAt time.Time, err error)
}

var nodeSources = []nodeSource{
	{"node_modules/.package-lock.json", model.SourceInstalled, (*nodeScan).installedList},
	{"node_modules/.pnpm", model.SourceInstalled, (*nodeScan).pnpmFolders},
	{"node_modules", model.SourceInstalled, (*nodeScan).moduleFolders},
	{"package-lock.json", model.SourceLock, lockReader("package-lock.json", parsePackageLock)},
	{"yarn.lock", model.SourceLock, lockReader("yarn.lock", parseYarnLock)},
	{"pnpm-lock.yaml", model.SourceLock, lockReader("pnpm-lock.yaml", parsePnpmLock)},
}

// readNode returns nil when the folder is not a Node.js project.
func readNode(ctx context.Context, dir *os.Root) *Found {
	if !exists(dir, "package.json") && !exists(dir, "node_modules") {
		return nil
	}
	if OnlyMarksModules(dir) {
		return nil
	}
	found := readNodePackages(ctx, dir)
	markIndirect(found.Packages, wantedByNode(dir))
	return found
}

// OnlyMarksModules finds folders such as .next and .next/types of a built Next.js:
// their package.json only says how to read .js files. Without this every Next.js
// server would be told that two "projects" could not be checked. When there is
// anything else in the file or beside it, the folder stays a project.
func OnlyMarksModules(dir *os.Root) bool {
	for _, name := range []string{"node_modules", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"} {
		if _, err := dir.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	content, _, err := readFileUpTo(dir, "package.json", maxManifestSize)
	if err != nil {
		return false
	}
	var fields map[string]json.RawMessage // the values can be built to fill the memory
	if json.Unmarshal(content, &fields) != nil || len(fields["type"]) == 0 {
		return false
	}
	delete(fields, "type")
	delete(fields, "sideEffects")
	return len(fields) == 0
}

func readNodePackages(ctx context.Context, dir *os.Root) *Found {
	var warnings, notes []string
	// A link that leads outside is reported once, not once for every source.
	_, err := dir.Stat("node_modules")
	noModules := err != nil
	if noModules && !errors.Is(err, fs.ErrNotExist) {
		warnings = append(warnings, "node: node_modules could not be read")
	}
	for _, source := range nodeSources {
		if noModules && source.source == model.SourceInstalled {
			continue
		}
		// A fresh set: nothing of a broken source may stay in the result.
		scan := &nodeScan{ctx: ctx, dir: dir, set: newPackageSet(ecosystemNPM), warnings: warnings, notes: notes, listed: map[string]string{}}
		manifestAt, err := source.read(scan)
		if ctx.Err() != nil {
			used := source.source
			if len(scan.set.packages) == 0 {
				used = model.SourceNone
			}
			return scan.set.found("node", used, manifestAt, append(scan.warnings, "node: reading was stopped, the list is incomplete")...)
		}
		if err == nil {
			if scan.outside > 0 {
				scan.notes = append(scan.notes, fmt.Sprintf("node: %d packages are not from the npm registry and are not checked", scan.outside))
			}
			found := scan.set.found("node", source.source, manifestAt, scan.warnings...)
			found.Notes = scan.notes
			return found
		}
		warnings, notes = scan.warnings, scan.notes
		if !errors.Is(err, errNoSource) {
			warnings = append(warnings, "node: "+source.name+" could not be read")
		}
	}
	warnings = append(warnings, "node: versions are unknown, no lock file and no node_modules")
	found := newPackageSet(ecosystemNPM).found("node", model.SourceNone, time.Time{}, warnings...)
	found.Notes = notes
	return found
}

// lockReader reads one file and gives its content to a parser.
func lockReader(name string, parse func(*nodeScan, []byte) error) func(*nodeScan) (time.Time, error) {
	return func(s *nodeScan) (time.Time, error) {
		if !exists(s.dir, name) {
			return time.Time{}, errNoSource
		}
		content, changed, err := readFile(s.dir, name)
		if err != nil {
			return time.Time{}, err
		}
		return changed, parse(s, content)
	}
}

// installedList reads the list that npm keeps of what it installed. It is only
// believed when it fits the folders. An install script or another package
// manager can leave a wrong one, and a vulnerable package would be hidden.
func (s *nodeScan) installedList() (time.Time, error) {
	const file = "node_modules/.package-lock.json"
	changed, err := lockReader(file, parsePackageLock)(s)
	if err != nil || s.ctx.Err() != nil || s.set.full {
		return changed, err
	}
	fits := s.foldersFit(func(name, version string, link bool) bool {
		listed, ok := s.listed[name]
		return ok && (link || version == "" || version == listed)
	})
	if !fits {
		s.notes = append(s.notes, "node: node_modules does not match npm's own list, the folders are read instead")
	}
	if !fits || len(s.listed) == 0 {
		return time.Time{}, errNoSource
	}
	return changed, nil
}

// foldersFit asks about every package directly in node_modules.
func (s *nodeScan) foldersFit(known func(name, version string, link bool) bool) bool {
	left, until, slow := maxModuleEntries, time.Now().Add(maxCompareTime), false
	fits := func(scope string) bool {
		names, err := listFolder(s.dir, "node_modules/"+scope, left)
		left -= len(names)
		if err != nil {
			return false
		}
		for _, name := range names {
			if s.ctx.Err() != nil {
				return true // the caller sees that the time is over
			}
			if slow = time.Now().After(until); slow {
				return true
			}
			if !s.folderFits(scope+name, known) {
				return false
			}
		}
		return true
	}
	if !fits("") {
		return false
	}
	scopes, err := listFolder(s.dir, "node_modules", maxModuleEntries)
	for _, scope := range scopes {
		if s.ctx.Err() != nil || slow {
			break
		}
		if strings.HasPrefix(scope, "@") && !fits(scope+"/") {
			return false
		}
	}
	if slow {
		s.warnings = append(s.warnings, "node: reading is slow, not all of node_modules was compared with the list")
	}
	return err == nil
}

func (s *nodeScan) folderFits(name string, known func(name, version string, link bool) bool) bool {
	folder := "node_modules/" + name
	info, err := s.dir.Lstat(folder)
	link := err == nil && info.Mode()&fs.ModeSymlink != 0
	switch {
	case err != nil || strings.HasPrefix(name, "."):
		return true
	case strings.HasPrefix(name, "@") && !strings.Contains(name, "/"):
		return !link // neither npm nor pnpm makes such a link
	case link:
		return known(name, "", true)
	case !info.IsDir():
		return true
	}
	manifest, err := s.manifest(folder)
	return errors.Is(err, fs.ErrNotExist) || known(name, strings.TrimLeft(manifest.Version, "v= "), false)
}

// add takes a package of a lock file or a folder name. Local, git and URL
// versions are not from the registry, so they are left out on purpose.
// It returns false when the set is full.
func (s *nodeScan) add(name, version string, dev bool) bool {
	if alias, ok := strings.CutPrefix(version, "npm:"); ok { // package-lock v1
		if at := strings.LastIndex(alias, "@"); at > 0 {
			name, version = alias[:at], alias[at+1:]
		}
	}
	if strings.Contains(version, ":") {
		if !localPackage(version) {
			s.outside++
		}
		return true
	}
	return s.set.add(name, version, dev)
}

// localPackage tells whether a wanted version names a folder of the project. A
// patched package counts too: yarn also lists the original one.
func localPackage(version string) bool {
	return slices.ContainsFunc([]string{"file:", "link:", "portal:", "workspace:", "exec:", "patch:", ".", "/"},
		func(prefix string) bool { return strings.HasPrefix(version, prefix) })
}

func (s *nodeScan) modTime(name string) time.Time {
	info, err := s.dir.Stat(name)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// pnpmFolders reads names such as "@babel+core@7.0.0_peer@1.0.0".
func (s *nodeScan) pnpmFolders() (time.Time, error) {
	const folder = "node_modules/.pnpm"
	if !exists(s.dir, folder) {
		return time.Time{}, errNoSource
	}
	names, err := listFolder(s.dir, folder, maxModuleEntries)
	if errors.Is(err, errTooMany) {
		s.warnings = append(s.warnings, "node: node_modules is too large, the list is incomplete")
	} else if err != nil {
		return time.Time{}, err
	}
	installed := s.pnpmInstalled()
	leftovers := 0
	for _, entry := range names {
		if s.ctx.Err() != nil {
			break
		}
		name, version, ok := splitPnpmFolder(entry)
		if ok && installed != nil && !installed[packageKey{name, version}] {
			leftovers++
			continue
		}
		if !ok && entry != "node_modules" && entry != "lock.yaml" && !strings.Contains(entry, "file+") && !strings.Contains(entry, "link+") {
			s.outside++
		}
		if ok && !s.add(name, version, false) {
			break
		}
	}
	if leftovers > 0 {
		s.notes = append(s.notes, fmt.Sprintf("node: %d old packages that pnpm no longer uses are left out", leftovers))
	}
	if len(s.set.packages) == 0 {
		return time.Time{}, errNoSource
	}
	changed := s.modTime("node_modules")
	if inner := s.modTime(folder); inner.After(changed) {
		changed = inner
	}
	fits := s.foldersFit(func(name, version string, link bool) bool {
		_, ok := s.set.packages[packageKey{name, version}]
		return ok || link // to a local package, or into .pnpm
	})
	if !fits && !s.set.full && s.ctx.Err() == nil {
		// Both are kept: .pnpm has the packages that are not directly visible.
		s.notes = append(s.notes, "node: node_modules contains packages that are not from pnpm")
		if _, err := s.moduleFolders(); err != nil {
			return time.Time{}, err
		}
	}
	return changed, nil
}

// pnpmInstalled reads what pnpm says is installed now. Folders of old versions
// stay in .pnpm for days, and would be reported as still installed. It returns
// nil when the list cannot be relied on: then every folder counts.
func (s *nodeScan) pnpmInstalled() map[packageKey]bool {
	content, _, err := readFile(s.dir, "node_modules/.pnpm/lock.yaml")
	if err != nil {
		return nil
	}
	lock := &nodeScan{ctx: s.ctx, dir: s.dir, set: newPackageSet(ecosystemNPM)}
	// Since version 9 "snapshots" follows the packages: without it the file is cut off.
	cut := bytes.Contains(content, []byte("lockfileVersion: '9.")) && !bytes.Contains(content, []byte("\nsnapshots:"))
	if cut || parsePnpmLock(lock, content) != nil || lock.set.full || lock.set.skipped > 0 || len(lock.set.packages) == 0 {
		return nil
	}
	// Whatever is visible in node_modules is surely used, so the list must name it.
	fits := s.foldersFit(func(name, _ string, link bool) bool {
		target, err := s.dir.Readlink("node_modules/" + name)
		if !link || err != nil || !strings.Contains(target, ".pnpm/") {
			return true // a local package, or not from pnpm
		}
		manifest, err := s.manifest("node_modules/" + name)
		_, listed := lock.set.packages[packageKey{manifest.Name, manifest.Version}]
		return err == nil && listed
	})
	if !fits || s.ctx.Err() != nil {
		return nil
	}
	installed := map[packageKey]bool{}
	for key := range lock.set.packages {
		installed[key] = true
	}
	return installed
}

func splitPnpmFolder(entry string) (name, version string, ok bool) {
	// The first "@" after the start: "_" may be part of a name, and peers that
	// follow the version have their own "@".
	at := strings.Index(entry[min(1, len(entry)):], "@") + 1
	if at <= 0 {
		return "", "", false // "node_modules", "lock.yaml", old git and file kinds
	}
	name, version = entry[:at], entry[at+1:]
	if end := strings.IndexAny(version, "_("); end >= 0 {
		version = version[:end]
	}
	for _, kind := range []string{"file+", "link+", "git+", "http+", "https+"} {
		if strings.HasPrefix(version, kind) {
			return "", "", false
		}
	}
	if strings.HasPrefix(name, "@") {
		name = strings.Replace(name, "+", "/", 1)
	}
	return name, version, true
}

// moduleWalk goes through the package.json files of node_modules.
type moduleWalk struct {
	*nodeScan
	left       int                // entries that may still be listed
	seen       map[[2]uint64]bool // package folders, so that links cannot loop
	incomplete bool
	unreadable bool
}

func (s *nodeScan) moduleFolders() (time.Time, error) {
	walk := &moduleWalk{nodeScan: s, left: maxModuleEntries, seen: map[[2]uint64]bool{}}
	err := walk.modules("node_modules", 1)
	if walk.incomplete {
		s.warnings = append(s.warnings, "node: node_modules is too large or too deep, the list is incomplete")
	}
	if walk.unreadable {
		s.warnings = append(s.warnings, "node: some packages in node_modules could not be read")
	}
	if err != nil {
		return time.Time{}, err
	}
	if len(s.set.packages) == 0 {
		return time.Time{}, errNoSource
	}
	return s.modTime("node_modules"), nil
}

// modules reads a node_modules folder or a "@scope" folder inside one.
func (w *moduleWalk) modules(folder string, depth int) error {
	if depth > maxModuleDepth {
		w.incomplete = true
		return nil
	}
	names, err := listFolder(w.dir, folder, w.left)
	if errors.Is(err, errTooMany) {
		w.incomplete = true
	} else if err != nil {
		return err
	}
	w.left -= len(names)
	for _, name := range names {
		if w.ctx.Err() != nil || w.set.full {
			break
		}
		child := folder + "/" + name
		switch {
		case strings.HasPrefix(name, "."): // .bin, .cache, .pnpm
		case strings.HasPrefix(name, "@") && path.Base(folder) == "node_modules":
			if w.modules(child, depth) != nil {
				w.unreadable = true
			}
		default:
			w.module(child, depth)
		}
	}
	return nil
}

func (w *moduleWalk) module(folder string, depth int) {
	info, err := w.dir.Stat(folder)
	if err != nil {
		w.unreadable = true // such as a link that leads outside
		return
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok {
		return
	}
	id := [2]uint64{uint64(stat.Dev), stat.Ino}
	if w.seen[id] {
		return
	}
	w.seen[id] = true
	if manifest, err := w.nodeScan.manifest(folder); err == nil {
		w.set.add(manifest.Name, manifest.Version, false)
	} else if !errors.Is(err, fs.ErrNotExist) {
		w.unreadable = true
	}
	if exists(w.dir, folder+"/node_modules") {
		if w.modules(folder+"/node_modules", depth+1) != nil {
			w.unreadable = true
		}
	}
}

type nodeManifest struct{ Name, Version string }

func (s *nodeScan) manifest(folder string) (nodeManifest, error) {
	var manifest nodeManifest
	content, _, err := readFileUpTo(s.dir, folder+"/package.json", maxManifestSize)
	if err == nil {
		err = json.Unmarshal(content, &manifest)
	}
	return manifest, err
}
