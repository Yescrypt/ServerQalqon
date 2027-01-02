package collector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/inventory"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const projectMaxLinks = 40 // in one path, the kernel's own limit

var (
	errProjectExcluded = errors.New("excluded in config.toml")
	errProjectUnread   = errors.New("on a file system that is not read")
	errProjectChanged  = errors.New("the folder is not what it was")
	errProjectReused   = errors.New("the process does not belong to the container")
)

// projectMarkers are the files that make a folder a project.
var projectMarkers = []string{
	"package.json", "composer.json", "pyproject.toml", "requirements.txt", "manage.py",
	"composer.lock", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock",
	"venv/pyvenv.cfg", ".venv/pyvenv.cfg", "env/pyvenv.cfg",
	"go.mod", "Gemfile", "Gemfile.lock", "wp-includes/version.php",
}

// projectReaderNames is what package inventory opens in a project besides the
// markers. Keep it in step with the readers there.
var projectReaderNames = []string{
	"node_modules", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-workspace.yaml", "vendor", "composer.lock",
	"venv", ".venv", "env", "lib", "lib64", "poetry.lock", "uv.lock", "Pipfile.lock",
	"node_modules/.package-lock.json", "node_modules/.pnpm", "vendor/composer",
	"venv/lib", "venv/lib64", ".venv/lib", ".venv/lib64", "env/lib", "env/lib64",
	"wp-includes", "wp-content", "wp-content/plugins", "wp-content/themes",
}

// projectSpace is one tree of files: the host's or a container's. All paths
// are absolute inside it. It does not change once it is open, so goroutines
// that were left behind may go on using it.
type projectSpace struct {
	container model.Container // empty for the host
	root      *os.Root
	mounts    projectMounts
	env       string // where Python packages of a container are

	excludedPaths  []string          // on the host
	excludedPlaces []projectLocation // for containers, which show host folders under other paths
}

// projectOpenHost opens the tree that PID 1 sees. The collector's own has a
// private /tmp and does not match the mount list of PID 1.
func projectOpenHost(procRoot string) (*projectSpace, error) {
	first, err := procOpen(procRoot, 1)
	if err != nil {
		return nil, err
	}
	defer first.close()
	return projectOpenSpace(procRoot, first)
}

// projectOpenContainer opens the tree of a container's main process.
func projectOpenContainer(procRoot string, container model.Container) (*projectSpace, error) {
	process, err := procOpen(procRoot, container.PID)
	if err != nil {
		return nil, err
	}
	defer process.close()
	space, err := projectOpenSpace(procRoot, process)
	if err != nil {
		return nil, err
	}
	// Docker's answer is some seconds old, and the PID may belong to another
	// process by now. The check comes last: if the process that we hold open is
	// alive after its root was opened by number, both were the same process.
	content, err := process.readSmall("cgroup")
	if err != nil || !strings.Contains(content, container.ID) {
		space.root.Close()
		return nil, cmp.Or(err, errProjectReused)
	}
	space.container = container
	space.env = cmp.Or(projectMappedEnvironment(process), "/usr/local")
	return space, nil
}

func projectOpenSpace(procRoot string, process procProcess) (*projectSpace, error) {
	mounts, err := projectReadMounts(process)
	if err != nil {
		return nil, err
	}
	space := &projectSpace{mounts: mounts}
	if err := space.check("/"); err != nil {
		return nil, err
	}
	// os.Root refuses this link because it is absolute, so it is opened by path.
	space.root, err = os.OpenRoot(filepath.Join(procRoot, strconv.Itoa(process.pid), "root"))
	return space, err
}

// check tells whether a path may be touched at all. It works on text only.
func (s *projectSpace) check(name string) error {
	inside := func(folder string) bool { return projectInside(name, folder) }
	if slices.ContainsFunc(s.excludedPaths, inside) {
		return errProjectExcluded
	}
	if len(s.excludedPlaces) > 0 {
		place := s.mounts.locate(name)
		for _, excluded := range s.excludedPlaces {
			if place.device == excluded.device && projectInside(place.path, excluded.path) {
				return errProjectExcluded
			}
		}
	}
	if _, kind := s.mounts.find(name); kind != "" {
		return fmt.Errorf("%w (%s)", errProjectUnread, model.CleanName(kind))
	}
	return nil
}

// resolve returns the path without symlinks. It follows them itself, one name
// at a time, to check every step before touching it. This also makes absolute
// links in a container work, which os.Root refuses: they start at the
// container's root and cannot leave it. After an error it returns the place
// where it stopped.
func (s *projectSpace) resolve(name string) (string, error) {
	real, rest, links := "/", strings.Split(name, "/"), 0
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		if part == "" {
			continue
		}
		next := path.Join(real, part) // also understands "." and ".."
		if err := s.check(next); err != nil {
			return next, err
		}
		info, err := s.root.Lstat(projectRelative(next))
		if err != nil {
			return next, err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			real = next
			continue
		}
		if links++; links > projectMaxLinks {
			return next, errors.New("too many symlinks")
		}
		target, err := s.root.Readlink(projectRelative(next))
		if err != nil {
			return next, err
		}
		if path.IsAbs(target) {
			real = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return real, nil
}

func projectRelative(name string) string {
	return cmp.Or(strings.TrimPrefix(name, "/"), ".")
}

// open opens a folder and refuses every symlink in its path. The path has none
// when we learn it, but its owner can put one there a moment later, to make us
// read a folder that is excluded or belongs to somebody else.
func (s *projectSpace) open(name string) (*os.Root, error) {
	if err := s.check(name); err != nil {
		return nil, err
	}
	dir, err := s.root.OpenRoot(".")
	for part := range strings.SplitSeq(strings.Trim(name, "/"), "/") {
		if err != nil || part == "" {
			break
		}
		var next *os.Root
		next, err = projectOpenChild(dir, part)
		dir.Close()
		dir = next
	}
	return dir, err
}

func projectOpenChild(dir *os.Root, name string) (*os.Root, error) {
	before, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errProjectChanged
	}
	// This would follow a symlink. The "/." refuses anything that is not a
	// folder: a FIFO that has just taken its place would block us.
	child, err := dir.OpenRoot(name + "/.")
	if err != nil {
		return nil, err
	}
	after, err := child.Stat(".")
	if err == nil && !os.SameFile(before, after) {
		err = errProjectChanged
	}
	if err != nil {
		child.Close()
		return nil, err
	}
	return child, nil
}

// has tells whether the open folder contains one of the names.
func (s *projectSpace) has(dir *os.Root, folder string, names ...string) bool {
	for _, name := range names {
		err := s.check(path.Join(folder, name))
		if errors.Is(err, errProjectUnread) {
			return true // it is there; reading will say why it cannot be read
		}
		if err != nil {
			continue
		}
		if info, err := dir.Lstat(name); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

// ownerHas is has for files that hide other folders from the search. In a folder
// that everybody may write to, only its owner and root may do that.
func (s *projectSpace) ownerHas(dir *os.Root, folder string, names ...string) bool {
	info, err := dir.Stat(".")
	owner, known := projectOwner(info, err)
	return slices.ContainsFunc(names, func(name string) bool {
		if !s.has(dir, folder, name) {
			return false
		}
		if known && info.Mode().Perm()&0o022 == 0 {
			return true // nobody else can put a file here, so its owner does not matter
		}
		uid, ok := projectOwner(dir.Lstat(name))
		return known && ok && (uid == 0 || uid == owner)
	})
}

// isGemHome finds the folder where RubyGems or Bundler installs. Most gems in it
// have a Gemfile, but are no projects.
func (s *projectSpace) isGemHome(dir *os.Root, folder string) bool {
	owner, known := projectOwner(dir.Stat("."))
	for _, name := range []string{"specifications", "extensions"} {
		if !known || s.check(path.Join(folder, name)) != nil {
			return false
		}
		info, err := dir.Lstat(name)
		if uid, ok := projectOwner(info, err); !ok || !info.IsDir() || uid != 0 && uid != owner {
			return false
		}
	}
	return true
}

// onlyMarksModules finds folders whose package.json describes no project.
func (s *projectSpace) onlyMarksModules(dir *os.Root, folder string) bool {
	others := slices.DeleteFunc(slices.Clone(projectMarkers), func(name string) bool { return name == "package.json" })
	return !s.has(dir, folder, others...) && s.checkReaders(folder) == nil && inventory.OnlyMarksModules(dir)
}

// checkReaders: the readers know nothing about mounts, so all that they could
// touch is checked for them. They cannot leave the folder, but a symlink can
// lead to a mount inside of it.
func (s *projectSpace) checkReaders(folder string) error {
	for _, name := range slices.Concat(projectMarkers, projectReaderNames) {
		name = path.Join(folder, name)
		if err := s.check(name); err != nil {
			return err
		}
		where, err := s.resolve(name)
		if (errors.Is(err, errProjectUnread) || errors.Is(err, errProjectExcluded)) && projectInside(where, folder) {
			return err
		}
	}
	return nil
}

// read reads the packages of the project in a folder. env is the Python
// environment of its process, or empty.
func (s *projectSpace) read(ctx context.Context, folder string, env projectEnv) ([]inventory.Found, error) {
	if err := s.checkReaders(folder); err != nil {
		return nil, err
	}
	dir, err := s.open(folder)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	all := inventory.Read(ctx, dir)
	for i, found := range all {
		if found.Stack != "python" || inventory.Useful(&found) {
			continue
		}
		// "python -m venv ." makes the project folder itself an environment.
		own := inventory.ReadPythonEnv(ctx, dir)
		if !inventory.Useful(own) && env.path != "" {
			if !env.trusted(dir) {
				all[i].Warnings = append(all[i].Warnings, errProjectForeignEnv)
				continue
			}
			var err error
			own, err = s.readEnvironment(ctx, env.path)
			if err != nil || own != nil && !inventory.Useful(own) && len(own.Warnings) > 0 {
				all[i].Warnings = append(all[i].Warnings, errProjectBrokenEnv)
				continue
			}
		}
		if inventory.Useful(own) {
			own.Manager = found.Manager // the lock file tells it, not the environment
			all[i] = *own
		}
	}
	if owner, ok := projectOwner(dir.Stat(".")); ok {
		for i := range all {
			all[i].Owner = strconv.FormatUint(uint64(owner), 10)
		}
	}
	return all, nil
}

const errProjectForeignEnv = "python: a process of another user runs here with its own environment, which is not read"

const errProjectBrokenEnv = "python: the environment of the running process could not be read"

// trusted: anybody can start a process in a folder that they may enter. Only
// root and the owner of the project may say where its packages are, otherwise
// a user could replace the list of somebody else's project.
func (e projectEnv) trusted(project *os.Root) bool {
	if e.uid == "0" {
		return true
	}
	owner, ok := projectOwner(project.Stat("."))
	return ok && e.uid == strconv.FormatUint(uint64(owner), 10)
}

// readEnvironment returns nil when there is no site-packages folder.
func (s *projectSpace) readEnvironment(ctx context.Context, env string) (*inventory.Found, error) {
	real, err := s.resolve(env)
	if err != nil {
		return nil, err
	}
	dir, err := s.open(real)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return inventory.ReadPythonEnv(ctx, dir), nil
}
