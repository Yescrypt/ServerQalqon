package collector

import (
	"cmp"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	projectMaxDepth  = 5   // folders below a start folder
	projectMaxClimb  = 20  // folders above a working folder
	projectListNames = 256 // read at a time: a folder with a million files costs no memory
)

// projectSkipped are folders that are not entered. Virtual environments can
// have any name and are recognized by their content.
var projectSkipped = []string{".git", ".cache", ".npm", ".cargo", ".bundle", "lost+found", "node_modules"}

// projectVendors are files next to which "vendor" holds dependencies. Anywhere
// else it is a folder like all others.
var projectVendors = []string{"composer.json", "composer.lock", "package.json", "go.mod", "Gemfile", "Gemfile.lock"}

// projectGoModule is a folder in the module cache of Go, such as "yaml.v3@v3.0.1".
// The cache can be anywhere, and each module in it has a go.mod.
var projectGoModule = regexp.MustCompile(`@v[0-9]+\.[0-9]+\.[0-9]+`)

// projectWordPressFolders are read with the WordPress that they belong to. Its
// plugins bring their own composer.json and package.json.
var projectWordPressFolders = []string{"wp-admin", "wp-content", "wp-includes"}

// projectEnvFolders are the parts of a Python environment. Somebody may have
// made one in a folder that also holds projects.
var projectEnvFolders = []string{"bin", "conda-meta", "etc", "include", "lib", "lib64", "pkgs", "sbin", "share", "ssl"}

// projectWalk looks for project folders in one source. It works in turns, so
// that sources can share the time, and only the current turn may touch it.
type projectWalk struct {
	space    *projectSpace
	roots    []string // start folders that were not looked at yet
	required bool     // the owner named the folder, so tell when it is missing
	climbs   []projectClimb
	queue    []*projectStep
	listing  *projectListing // the folder that is being listed, or nil
	split    bool            // every folder in the start folder becomes a source of its own
}

// projectClimb is the working folder of a process.
type projectClimb struct {
	cwd string
	env projectEnv
}

// projectStep is a folder to look at. It holds its parent and not its path:
// thousands of long paths would take a lot of memory.
type projectStep struct {
	parent *projectStep
	name   string // the full path in a start folder
	depth  int
}

func (s *projectStep) path() string {
	if s.parent == nil {
		return s.name
	}
	return path.Join(s.parent.path(), s.name)
}

type projectListing struct {
	step   *projectStep
	folder string
	dir    *os.Root
	file   *os.File
	skip   []string
}

func (l *projectListing) close() {
	l.file.Close()
	l.dir.Close()
}

// projectTurn is the result of one turn.
type projectTurn struct {
	found    string     // a project folder, or ""
	env      projectEnv // of the process that led to it
	split    []*projectStep
	entries  int
	start    string // the real path of a start folder, or ""
	missed   []string
	links    []projectLink
	warnings []projectWarning
	done     bool
}

type projectLink struct{ from, to string }

type projectWarning struct{ name, text string }

func (t *projectTurn) warn(name string, err error) {
	if text := projectProblem(err); text != "" {
		t.warnings = append(t.warnings, projectWarning{name, text})
	}
}

// fail is for a folder that was just seen. If it is gone now, somebody may be
// replacing it, so that is no reason to forget its projects.
func (t *projectTurn) fail(name string, err error) {
	t.warn(name, err)
	if !errors.Is(err, errProjectExcluded) {
		t.missed = append(t.missed, name)
	}
}

// projectProblem returns "" for what needs no warning. Errors of the system are
// not quoted: they contain paths.
func projectProblem(err error) string {
	switch {
	case errors.Is(err, errProjectExcluded), errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return ""
	case errors.Is(err, errProjectUnread), errors.Is(err, errProjectReused):
		return err.Error()
	case errors.Is(err, errServicesStuck):
		return "reading takes too long"
	}
	return "could not be read"
}

// advance looks at up to limit entries, stops at the first project and gives
// the turn away when until has passed.
//
// Folders are visited level by level. Projects are usually near the start
// folder, and one site full of files should not hide its neighbours.
func (w *projectWalk) advance(limit int, until time.Time) projectTurn {
	turn := projectTurn{}
	for turn.entries < limit && turn.found == "" && time.Now().Before(until) {
		switch {
		case w.listing != nil:
			w.list(&turn, limit-turn.entries)
		case len(w.climbs) > 0:
			climb := w.climbs[0]
			w.climbs = w.climbs[1:]
			w.climb(&turn, climb)
		case len(w.queue) > 0:
			step := w.queue[0]
			w.queue = w.queue[1:]
			w.enter(&turn, step)
		case len(w.roots) > 0:
			root := w.roots[0]
			w.roots = w.roots[1:]
			w.start(&turn, root)
			return turn // so that the next one may hang, and we know where
		default:
			turn.done = true
			return turn
		}
	}
	return turn
}

func (w *projectWalk) close() {
	if w.listing != nil {
		w.listing.close()
		w.listing = nil
	}
}

func (w *projectWalk) start(turn *projectTurn, root string) {
	turn.entries++
	real, err := w.space.resolve(root)
	if err != nil {
		turn.warn(root, err)
		if projectHides(root, real, err) || w.required && projectGone(err) {
			turn.missed = append(turn.missed, real)
		}
		if w.required && errors.Is(err, fs.ErrNotExist) {
			turn.warnings = append(turn.warnings, projectWarning{root, "named in config.toml, but does not exist"})
		}
		return
	}
	turn.start = real
	turn.noteLink(root, real)
	step := &projectStep{name: real}
	if real == "/" && w.space.container.ID != "" {
		// The usual working folder of an image that sets none. The project may
		// be right there, but the rest of the system is not one.
		step.depth = projectMaxDepth
	}
	w.queue = append(w.queue, step)
}

// climb finds the project that a working folder belongs to. It never looks
// down from there: any user can start a process in any folder.
func (w *projectWalk) climb(turn *projectTurn, climb projectClimb) {
	outside := w.outsideDependencies(turn, climb.cwd)
	found, problem := w.above(turn, outside, false)
	if found == "" && outside != climb.cwd {
		// A program that was installed as a package: /usr/lib/node_modules/n8n.
		found, problem = w.above(turn, climb.cwd, true)
	}
	if found != "" {
		turn.found, turn.env = found, climb.env
	} else if problem != nil {
		turn.warn(climb.cwd, problem)
	}
}

// above looks for a project in a folder and in those above it, and returns the
// nearest or the highest.
func (w *projectWalk) above(turn *projectTurn, folder string, highest bool) (found string, problem error) {
	missed := "" // the highest one, it holds the others
	for range projectMaxClimb {
		if folder == "/" {
			break
		}
		turn.entries++
		dir, err := w.space.open(folder)
		if err == nil {
			// Such a folder belongs to the project above it.
			if w.space.has(dir, folder, projectMarkers...) && !w.space.onlyMarksModules(dir, folder) {
				found = folder
			}
			dir.Close()
			if found != "" && !highest {
				break
			}
		} else {
			problem = cmp.Or(problem, err)
			if projectProblem(err) != "" {
				missed = folder
			}
		}
		folder = path.Dir(folder)
	}
	if missed != "" {
		turn.missed = append(turn.missed, missed)
	}
	return found, problem
}

// outsideDependencies returns the folder that holds the dependency in which a
// process works, because a dependency is not a project.
func (w *projectWalk) outsideDependencies(turn *projectTurn, folder string) string {
	before, _, _ := strings.Cut(folder+"/", "/node_modules/")
	parts := strings.Split(strings.TrimSuffix(before, "/"), "/")
	for i, part := range parts {
		marks := projectVendors
		if slices.Contains(projectWordPressFolders, part) {
			marks = []string{"wp-includes/version.php"}
		} else if part != "vendor" {
			continue
		}
		holder := cmp.Or(strings.Join(parts[:i], "/"), "/")
		turn.entries++
		dir, err := w.space.open(holder)
		if err != nil {
			continue
		}
		holds := w.space.has(dir, holder, marks...)
		dir.Close()
		if holds {
			return holder
		}
	}
	return cmp.Or(strings.Join(parts, "/"), "/")
}

// enter checks one folder and prepares the listing of what is in it.
func (w *projectWalk) enter(turn *projectTurn, step *projectStep) {
	folder := step.path()
	dir, err := w.space.open(folder)
	if err != nil {
		turn.fail(folder, err)
		return
	}
	if w.space.has(dir, folder, projectMarkers...) {
		turn.found = folder
	}
	var skip []string
	if w.space.ownerHas(dir, folder, projectVendors...) {
		skip = append(skip, "vendor")
	}
	if w.space.ownerHas(dir, folder, "pyvenv.cfg", "conda-meta/history") {
		skip = append(skip, projectEnvFolders...)
	}
	if w.space.ownerHas(dir, folder, "wp-includes/version.php") {
		skip = append(skip, projectWordPressFolders...)
	}
	if w.space.isGemHome(dir, folder) {
		skip = append(skip, "gems", "bundler")
	}
	if step.depth >= projectMaxDepth {
		dir.Close()
		return
	}
	file, err := dir.Open(".")
	if err != nil {
		turn.fail(folder, err)
		dir.Close()
		return
	}
	w.listing = &projectListing{step, folder, dir, file, skip}
}

func (w *projectWalk) list(turn *projectTurn, limit int) {
	names, err := w.listing.file.Readdirnames(min(limit, projectListNames))
	turn.entries += len(names)
	for _, name := range names {
		w.look(turn, name)
	}
	if err != nil {
		if err != io.EOF {
			turn.fail(w.listing.folder, err)
		}
		w.close()
	}
}

func (w *projectWalk) look(turn *projectTurn, name string) {
	if slices.Contains(projectSkipped, name) || slices.Contains(w.listing.skip, name) || projectGoModule.MatchString(name) {
		return
	}
	full := path.Join(w.listing.folder, name)
	if err := w.space.check(full); err != nil {
		turn.fail(full, err)
		return
	}
	info, err := w.listing.dir.Lstat(name)
	switch {
	case err != nil:
		turn.fail(full, err)
	case info.IsDir():
		step := &projectStep{w.listing.step, name, w.listing.step.depth + 1}
		if w.split && step.depth == 1 {
			turn.split = append(turn.split, step)
		} else {
			w.queue = append(w.queue, step)
		}
	case info.Mode()&fs.ModeSymlink != 0:
		if target, err := w.listing.dir.Readlink(name); err == nil {
			if !path.IsAbs(target) {
				target = path.Join(w.listing.folder, target)
			}
			if target = path.Clean(target); w.mayName(info, target) {
				turn.noteLink(full, target)
			}
		}
	}
}

// mayName: in a folder where several users may write, one of them could make a
// link to the project of another. It would then get the name and the ID that
// belonged to a project of that user, with what the owner decided about it.
func (w *projectWalk) mayName(link fs.FileInfo, target string) bool {
	uid, ok := projectOwner(link, nil)
	if !ok || uid == 0 {
		return ok
	}
	if holder, ok := projectOwner(w.listing.dir.Stat(".")); ok && holder == uid {
		return true
	}
	inside, ok := strings.CutPrefix(target, w.listing.folder+"/")
	if !ok || strings.Count(inside, "/") > projectMaxDepth { // a very deep path takes long to resolve
		return false
	}
	if real, err := w.space.resolve(target); err != nil || real != target {
		return false // no project is found under that name
	}
	owner, ok := projectOwner(w.space.root.Lstat(projectRelative(target)))
	return ok && owner == uid
}

func projectOwner(info fs.FileInfo, err error) (uint32, bool) {
	if err != nil {
		return 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return stat.Uid, true
}

// noteLink remembers names like /var/www/shop/current -> releases/12. Symlinks
// are not followed in a walk, but such a name stays the same when the next
// version is deployed, and the real path does not. See projectScan.shownPath.
//
// The target must be below the folder that holds the link. Otherwise a user
// could make a link to somebody else's project, and the owner would be told to
// run commands in a folder of that user.
func (t *projectTurn) noteLink(from, to string) {
	holder := path.Dir(from)
	if holder != "/" && from != to && strings.HasPrefix(to, holder+"/") {
		t.links = append(t.links, projectLink{from, to})
	}
}
