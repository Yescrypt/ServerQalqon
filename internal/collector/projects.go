package collector

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/inventory"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	projectTurnEntries = 1000        // looked at in one turn of a walk
	projectTurnPause   = time.Second // a slow disk gives its turn away after this
	projectMaxHomes    = 1000        // also the folders in a start folder that get their own turns
	projectMaxWarnings = 100
	projectOwnWarnings = 20 // of one source
	projectDockerTime  = 20 * time.Second
	projectPackageJSON = 100 // bytes around the name and version of a package
)

// Variables so that tests can make them small.
var (
	projectsTime       = 60 * time.Second // for everything
	projectTurnTime    = 10 * time.Second // after this a turn is stuck
	projectReadTime    = 10 * time.Second // for the packages of one project
	projectOpenTime    = 2 * time.Second  // for a small step such as opening a container
	projectMaxEntries  = 100_000
	projectMaxCount    = 500
	projectMaxPackages = 200_000
	projectMaxBytes    = 32 << 20 // of packages in the answer, which may have 64 MB
)

// projectPlace is one way to reach a folder.
type projectPlace struct {
	space *projectSpace
	path  string
}

// compare puts the place first that is shown when a folder has several. A
// container comes before the host. It must not depend on what was found first
// or on processes, or anybody could change a project's ID.
func (p projectPlace) compare(other projectPlace) int {
	if inside, otherInside := p.space.container.ID != "", other.space.container.ID != ""; inside != otherInside {
		if inside {
			return -1
		}
		return 1
	}
	a, b := p.space.container, other.space.container
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(p.path, other.path),
		cmp.Compare(projectEngine(a), projectEngine(b)), cmp.Compare(a.ID, b.ID)) // the two engines can have containers of one name
}

func projectEngine(container model.Container) string {
	if container.Podman {
		return enginePodman
	}
	return engineDocker
}

func (p projectPlace) name() string {
	return cmp.Or(p.space.container.Name, path.Base(p.path))
}

// projectFolder is a folder with one or more technologies.
type projectFolder struct {
	place   projectPlace
	source  *projectSource // counts the warnings, nil for the environment of a container
	found   []inventory.Found
	bytes   int
	running map[string]time.Time // by technology: the oldest start
	unread  bool                 // a later attempt to read it failed
}

// started notes a running process. The oldest counts, because one process with
// old code is enough to be vulnerable. The zero time, unknown, is older than all.
func (f *projectFolder) started(stack string, at time.Time) {
	if known, ok := f.running[stack]; !ok || at.Before(known) {
		f.running[stack] = at
	}
}

func (f *projectFolder) has(stack string) bool {
	return slices.ContainsFunc(f.found, func(found inventory.Found) bool { return found.Stack == stack })
}

// projectSource is one start folder, one container or the processes of one user.
type projectSource struct {
	name string
	walk *projectWalk
	top  string // holds all that the walk looks at, "" until that is known

	processes                bool // of a user, not a folder
	children                 int  // folders that became sources
	entries, projects, bytes int
	time                     time.Duration
}

// used returns the largest part that the source has taken of any limit.
func (s *projectSource) used() float64 {
	return max(float64(s.entries)/float64(projectMaxEntries), float64(s.projects)/float64(projectMaxCount),
		float64(s.bytes)/float64(projectMaxBytes), float64(s.time)/float64(projectsTime))
}

// projectScan is the state of one request.
type projectScan struct {
	settings   config.Projects
	host       *projectSpace
	containers []*projectSpace
	processes  projectProcesses
	folders    map[projectPlace]*projectFolder
	split      []*projectSource                    // new sources that wait for their first turn
	links      map[*projectSpace]map[string]string // real path -> stable name

	entries, projects, packages, bytes int

	missed   projectMissed
	limits   []string         // about the whole scan, always shown
	warnings map[any][]string // by source, or by name when there is none
	order    []any            // the keys of warnings
	hidden   int              // warnings above the limit
}

// readProjects finds the projects on the host and in running containers.
func readProjects(ctx context.Context, procRoot, configPath string, engines containerEngines) ([]model.Project, []model.Unchecked, []string, error) {
	settings, err := config.Load(configPath)
	if err != nil {
		// Without the list of excluded folders we could read what the owner forbade.
		return []model.Project{}, projectNothingChecked(), []string{"projects: config.toml is not valid, nothing was scanned"}, nil
	}
	timed, cancel := context.WithTimeout(ctx, projectsTime)
	defer cancel()
	scan := &projectScan{settings: settings.Projects,
		folders: map[projectPlace]*projectFolder{}, links: map[*projectSpace]map[string]string{}, warnings: map[any][]string{},
		missed: projectMissed{}}
	defer scan.close()
	if !scan.openHost(procRoot) {
		return []model.Project{}, projectNothingChecked(), []string{"projects: the server's list of mounts could not be read, nothing was scanned"}, nil
	}
	ids := scan.openContainers(timed, procRoot, engines)
	scan.processes = projectReadProcesses(timed, procRoot, scan.host, ids)
	scan.run(timed, scan.sources())
	scan.readContainerEnvironments(timed)
	if ctx.Err() != nil {
		return nil, nil, nil, ctx.Err()
	}
	if timed.Err() != nil {
		scan.exhausted(timed) // the loop may have ended with its last source
	}
	scan.matchProcesses()
	projects := scan.build() // adds warnings and missed places
	return projects, scan.unchecked(), scan.allWarnings(), nil
}

func (s *projectScan) close() {
	for _, space := range s.containers {
		space.root.Close()
	}
	if s.host != nil {
		s.host.root.Close()
	}
}

// warn notes a problem. from is the source, which has its own limit.
func (s *projectScan) warn(from any, name, text string) {
	s.add(from, "projects: "+model.CleanName(name)+": "+text)
}

func (s *projectScan) add(from any, warning string) {
	own, known := s.warnings[from]
	if !known {
		s.order = append(s.order, from)
	}
	if len(own) >= projectOwnWarnings {
		s.hidden++
		return
	}
	s.warnings[from] = append(own, warning)
}

func (s *projectScan) allWarnings() []string {
	if !s.processes.complete {
		s.limits = append(s.limits, "projects: some processes could not be checked, it may be unknown what is running")
	}
	if s.processes.foreign > 0 {
		s.limits = append(s.limits, fmt.Sprintf(
			"projects: %d processes run in containers that Docker does not know, their projects are not checked", s.processes.foreign))
	}
	all := append([]string{}, s.limits...)
	// Everybody's first warning comes before anybody's second. A user with
	// hundreds of odd folders must not push out the warnings of others.
	for i := range projectOwnWarnings {
		for _, from := range s.order {
			if own := s.warnings[from]; i < len(own) {
				if len(all)-len(s.limits) >= projectMaxWarnings {
					s.hidden++
				} else {
					all = append(all, own[i])
				}
			}
		}
	}
	if s.hidden > 0 {
		all = append(all, fmt.Sprintf("projects: and %d more warnings", s.hidden))
	}
	return all
}

func (s *projectScan) openHost(procRoot string) bool {
	var host *projectSpace
	err := finishInTime(projectOpenTime, func() (err error) {
		host, err = projectOpenHost(procRoot)
		return err
	})
	if err != nil {
		return false
	}
	paths := []string{}
	for _, excluded := range s.settings.Exclude {
		excluded = path.Clean(excluded)
		paths = append(paths, excluded)
		var real string
		err := finishInTime(projectOpenTime, func() (err error) {
			real, err = host.resolve(excluded)
			return err
		})
		if err == nil {
			paths = append(paths, real)
		}
	}
	// A copy, because a goroutine left behind may still use the old one.
	opened := *host
	opened.excludedPaths = paths
	s.host = &opened
	return true
}

// openContainers returns the ids of all containers that the engines know.
func (s *projectScan) openContainers(ctx context.Context, procRoot string, engines containerEngines) []string {
	// Docker gets a part of the time, so that a daemon that hangs does not
	// keep us from the folders of the host.
	limited, cancel := context.WithTimeout(ctx, projectDockerTime)
	defer cancel()
	list, warnings, err := engines.read(limited)
	if err != nil {
		s.limits = append(s.limits, "docker: answers too slowly, not all containers are checked")
		s.missContainers()
	}
	for _, warning := range warnings {
		s.add("docker", warning)
		if warning != WarnDockerMissing && projectListIncomplete(warning) { // without Docker there is nothing to miss
			s.missContainers()
		}
	}
	if engines.hasRootless() {
		s.add("docker", WarnPodmanRootless)
	}
	excluded := []projectLocation{}
	for _, name := range s.host.excludedPaths {
		excluded = append(excluded, s.host.mounts.locate(name))
	}
	ids := []string{}
	stopped, opened := []model.Container{}, map[string]bool{}
	for _, container := range list {
		ids = append(ids, container.ID)
		if container.PID <= 0 {
			s.warn(container.ID, container.Name, "the container is not running, its projects are not checked")
			stopped = append(stopped, container)
			continue
		}
		if ctx.Err() != nil {
			continue // the limit is reported at the end
		}
		if s.openContainer(procRoot, container, excluded) {
			opened[projectStableName(container.Name)] = true
		}
	}
	for _, container := range stopped {
		// Swarm keeps the last tasks of a service. Only the running one counts.
		stable := projectStableName(container.Name)
		if stable == container.Name || !opened[stable] {
			s.missContainer(container)
		}
	}
	return ids
}

func (s *projectScan) missContainer(container model.Container) {
	s.missed.add(projectPlace{&projectSpace{container: container}, "/"})
}

func (s *projectScan) openContainer(procRoot string, container model.Container, excluded []projectLocation) bool {
	var space *projectSpace
	err := finishInTime(projectOpenTime, func() (err error) {
		space, err = projectOpenContainer(procRoot, container)
		return err
	})
	if err != nil {
		s.warn(container.ID, container.Name, "the container could not be opened: "+cmp.Or(projectProblem(err), "it has just stopped"))
		s.missContainer(container)
		return false
	}
	space.excludedPlaces = excluded
	s.containers = append(s.containers, space)
	return true
}

// sources lists everything that is searched.
func (s *projectScan) sources() []*projectSource {
	sources := s.processSources()
	for _, space := range s.containers {
		folder := cmp.Or(space.container.WorkingDir, "/")
		sources = append(sources, &projectSource{name: space.container.Name,
			walk: &projectWalk{space: space, roots: []string{folder, "/app", "/srv", "/usr/src/app", "/var/www/html"}}})
	}
	add := func(walk projectWalk, folders ...string) {
		for _, folder := range folders {
			walk.space, walk.roots = s.host, []string{folder}
			own := walk
			sources = append(sources, &projectSource{name: folder, walk: &own})
		}
	}
	add(projectWalk{split: true}, "/var/www", "/srv", "/opt")
	add(projectWalk{}, append(s.homes(), "/root")...)
	for _, folder := range s.settings.Paths {
		add(projectWalk{split: true, required: true}, path.Clean(folder))
	}
	return sources
}

// processSources makes one source per user, so that somebody who starts
// thousands of processes delays only himself.
func (s *projectScan) processSources() []*projectSource {
	sources := []*projectSource{}
	byUser := map[string]*projectWalk{}
	known := map[projectClimb]bool{}
	for _, process := range s.processes.list {
		climb := projectClimb{process.cwd, process.env}
		if known[climb] {
			continue
		}
		known[climb] = true
		walk := byUser[process.env.uid]
		if walk == nil {
			walk = &projectWalk{space: s.host}
			byUser[process.env.uid] = walk
			sources = append(sources, &projectSource{name: "processes of user " + process.env.uid, processes: true, walk: walk})
		}
		walk.climbs = append(walk.climbs, climb)
	}
	return sources
}

func (s *projectScan) homes() []string {
	var real string
	var names []string
	err := finishInTime(projectOpenTime, func() (err error) {
		real, names, err = projectListHomes(s.host)
		return err
	})
	if err != nil {
		if text := projectProblem(err); text != "" {
			s.warn("/home", "/home", text)
		}
		where := "/" // the goroutine left behind may still write to real
		if !errors.Is(err, errServicesStuck) {
			where = real
		}
		if projectHides("/home", where, err) {
			s.missed.add(projectPlace{s.host, where})
		}
		return nil
	}
	if len(names) > projectMaxHomes {
		s.missed.add(projectPlace{s.host, real})
		s.warn("/home", "/home", fmt.Sprintf("only %d folders are checked", projectMaxHomes))
		names = names[:projectMaxHomes]
	}
	folders := []string{}
	for _, name := range names {
		folders = append(folders, path.Join("/home", name))
	}
	slices.Sort(folders)
	return folders
}

// projectListHomes also returns the real path of /home, or how far it got.
func projectListHomes(host *projectSpace) (real string, names []string, err error) {
	real, err = host.resolve("/home")
	if err != nil {
		return real, nil, err
	}
	dir, err := host.open(real)
	if err != nil {
		return real, nil, err
	}
	defer dir.Close()
	file, err := dir.Open(".")
	if err != nil {
		return real, nil, err
	}
	defer file.Close()
	names, err = file.Readdirnames(projectMaxHomes + 1)
	if err != nil && err != io.EOF { // io.EOF: an empty folder
		return real, nil, err
	}
	return real, slices.DeleteFunc(names, func(name string) bool { return slices.Contains(projectSkipped, name) }), nil
}

// run gives the next turn always to the source that has used the least so far.
// A user with a million files, or with a thousand invented projects, only gets
// what the others leave.
func (s *projectScan) run(ctx context.Context, sources []*projectSource) {
	defer func() {
		for _, source := range sources {
			source.walk.close()
		}
	}()
	for len(sources) > 0 {
		sources = append(sources, s.split...)
		s.split = nil
		if s.exhausted(ctx) {
			return
		}
		next := slices.MinFunc(sources, func(a, b *projectSource) int { return cmp.Compare(a.used(), b.used()) })
		began := time.Now()
		goOn := s.turn(ctx, next)
		next.time += time.Since(began)
		if !goOn && len(s.split) == 0 {
			sources = slices.DeleteFunc(sources, func(source *projectSource) bool { return source == next })
		}
	}
}

// exhausted tells whether a limit is reached, and writes the warning.
func (s *projectScan) exhausted(ctx context.Context) bool {
	var limit string
	switch {
	case ctx.Err() != nil:
		limit = fmt.Sprintf("time limit of %v", projectsTime)
	case s.entries >= projectMaxEntries:
		limit = fmt.Sprintf("limit of %d files and folders", projectMaxEntries)
	case s.projects >= projectMaxCount:
		limit = fmt.Sprintf("limit of %d projects", projectMaxCount)
	case s.packages >= projectMaxPackages || s.bytes >= projectMaxBytes:
		limit = fmt.Sprintf("limit of %d packages", projectMaxPackages)
	default:
		return false
	}
	s.limit("projects: the " + limit + " was reached, the list is incomplete")
	return true
}

func (s *projectScan) limit(warning string) {
	if !slices.Contains(s.limits, warning) {
		s.limits = append(s.limits, warning)
	}
	s.missAll()
}

// projectTimeLeft shortens a limit to what is left of the whole scan.
func projectTimeLeft(ctx context.Context, limit time.Duration) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline))
	}
	return limit
}

// turn returns false when the source has nothing more.
func (s *projectScan) turn(ctx context.Context, source *projectSource) bool {
	var turn projectTurn
	walk := source.walk
	limit := min(projectTurnEntries, projectMaxEntries-s.entries)
	until := time.Now().Add(projectTurnPause)
	err := finishInTime(projectTimeLeft(ctx, projectTurnTime), func() error {
		turn = walk.advance(limit, until)
		return nil
	})
	if err != nil {
		if ctx.Err() == nil {
			s.warn(source, source.name, projectProblem(err)+", not everything there was checked")
		}
		s.missed.add(projectPlace{walk.space, cmp.Or(source.top, "/")})
		// The walk now belongs to the goroutine that hangs.
		source.walk = &projectWalk{}
		return false
	}
	s.entries += turn.entries
	source.entries += turn.entries
	for _, warning := range turn.warnings {
		s.warn(source, warning.name, warning.text)
	}
	for _, name := range turn.missed {
		s.missed.add(projectPlace{walk.space, name})
	}
	if turn.start != "" && walk.space.container.ID == "" { // a container has several start folders
		source.top = turn.start
	}
	s.noteLinks(walk.space, turn.links)
	for _, step := range turn.split {
		if source.children++; source.children > projectMaxHomes {
			walk.queue = append(walk.queue, step) // the rest shares the turns of the start folder
			turn.done = false
			continue
		}
		s.split = append(s.split, &projectSource{name: step.path(), top: step.path(), walk: &projectWalk{space: walk.space, queue: []*projectStep{step}}})
	}
	if turn.found != "" {
		s.visit(ctx, source, projectPlace{walk.space, turn.found}, turn.env)
	}
	return !turn.done
}

func (s *projectScan) noteLinks(space *projectSpace, links []projectLink) {
	for _, link := range links {
		if s.links[space] == nil {
			s.links[space] = map[string]string{}
		}
		if known, ok := s.links[space][link.to]; !ok || link.from < known {
			s.links[space][link.to] = link.from
		}
	}
}

// visit reads a project folder, unless it was already read from this place.
//
// The same folder can look different from another place: developers often mount
// their code into a container and node_modules separately. So every place is
// read, and build joins those that have the same packages.
func (s *projectScan) visit(ctx context.Context, source *projectSource, place projectPlace, env projectEnv) {
	folder := s.folders[place]
	if folder != nil && !source.processes {
		// Anybody can start a process here, and their other warnings must not
		// use up the share of this project.
		folder.source = source
	}
	if folder != nil && (env.path == "" || !folder.lacksPackages()) {
		return
	}
	if place.space.container.ID != "" {
		env = projectEnv{place.space.env, "0"} // everything in a container belongs together
	}
	found, err := s.read(ctx, place, env)
	if err != nil {
		if ctx.Err() == nil {
			s.warn(source, place.name(), projectReadProblem(err))
		}
		if folder != nil {
			folder.unread = true
		}
		if !errors.Is(err, errProjectExcluded) {
			s.missed.add(place)
		}
		return
	}
	if len(found) == 0 {
		return
	}
	if folder == nil {
		folder = &projectFolder{place: place, source: source, running: map[string]time.Time{}}
		source.projects += len(found)
	}
	if s.store(folder, found) {
		folder.noteContainer()
		source.bytes += folder.bytes
	}
}

func (f *projectFolder) lacksPackages() bool {
	return slices.ContainsFunc(f.found, func(found inventory.Found) bool {
		return found.Stack == "python" && !inventory.Useful(&found)
	})
}

func projectReadProblem(err error) string {
	switch {
	case errors.Is(err, errProjectExcluded):
		return "not read, a part of it is excluded in config.toml"
	case errors.Is(err, os.ErrNotExist):
		return "disappeared while it was read"
	}
	return "not read: " + projectProblem(err)
}

func (s *projectScan) read(ctx context.Context, place projectPlace, env projectEnv) ([]inventory.Found, error) {
	limit := projectTimeLeft(ctx, projectReadTime)
	limited, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var found []inventory.Found
	err := finishInTime(limit, func() (err error) {
		found, err = place.space.read(limited, place.path, env)
		return err
	})
	if err != nil {
		return nil, err
	}
	if limited.Err() != nil {
		return nil, errServicesStuck // the reader stopped in the middle
	}
	return found, nil
}

// store keeps what was found if the limits allow it. It replaces what the
// folder had before.
func (s *projectScan) store(folder *projectFolder, found []inventory.Found) bool {
	packages, bytes := projectSize(found)
	oldPackages, _ := projectSize(folder.found)
	projects := s.projects + len(found) - len(folder.found)
	packages += s.packages - oldPackages
	total := s.bytes + bytes - folder.bytes
	if projects > projectMaxCount || packages > projectMaxPackages || total > projectMaxBytes {
		s.limit("projects: there are too many projects or packages, the list is incomplete")
		return false
	}
	s.projects, s.packages, s.bytes = projects, packages, total
	folder.found, folder.bytes = found, bytes
	s.folders[folder.place] = folder
	return true
}

func projectSize(all []inventory.Found) (packages, bytes int) {
	for _, found := range all {
		packages += len(found.Packages)
		for _, p := range found.Packages {
			bytes += len(p.Name) + len(p.Version) + projectPackageJSON
		}
	}
	return packages, bytes
}

// noteContainer marks a folder of a running container.
func (f *projectFolder) noteContainer() {
	if f.place.space.container.ID != "" {
		f.started("node", f.place.space.container.StartedAt)
		f.started("python", f.place.space.container.StartedAt)
		f.started("ruby", f.place.space.container.StartedAt)
	}
}

// readContainerEnvironments looks at containers in which no Python project was
// found. A small Python image often has its packages in /usr/local and no file
// that marks the project.
func (s *projectScan) readContainerEnvironments(ctx context.Context) {
	python, any := map[*projectSpace]bool{}, map[*projectSpace]bool{}
	for place, folder := range s.folders {
		any[place.space] = true
		python[place.space] = python[place.space] || folder.has("python")
	}
	for _, space := range s.containers {
		if python[space] || ctx.Err() != nil {
			continue
		}
		s.readContainerEnvironment(ctx, space, any[space])
	}
}

func (s *projectScan) readContainerEnvironment(ctx context.Context, space *projectSpace, hasProject bool) {
	limit := projectTimeLeft(ctx, projectReadTime)
	limited, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var env *inventory.Found
	err := finishInTime(limit, func() (err error) {
		env, err = space.readEnvironment(limited, space.env)
		return err
	})
	if err == nil {
		err = limited.Err()
	}
	if err == nil && inventory.Useful(env) {
		// The environment can be the folder of a project: "python -m venv .".
		folder := s.folders[projectPlace{space, space.env}]
		if folder == nil {
			folder = &projectFolder{place: projectPlace{space, space.env}, running: map[string]time.Time{}}
		}
		if s.store(folder, append(slices.Clone(folder.found), *env)) {
			folder.noteContainer()
		}
		return
	}
	if ctx.Err() != nil {
		return // the limit is reported at the end
	}
	if err != nil && projectProblem(err) != "" || err == nil && env != nil && len(env.Warnings) > 0 {
		s.warn(space.container.ID, space.container.Name, "its Python packages could not be read")
		s.missed.add(projectPlace{space, "/"})
	}
	if errors.Is(space.check(cmp.Or(space.container.WorkingDir, "/")), errProjectExcluded) {
		return // the owner knows
	}
	versions := space.container.Versions
	if !hasProject && versions["NODE_VERSION"]+versions["PHP_VERSION"]+versions["PYTHON_VERSION"] != "" {
		// It is somewhere else, for example in an environment that is not in use yet.
		s.warn(space.container.ID, space.container.Name, "no project was found in the container")
		s.missed.add(projectPlace{space, "/"})
	}
}

// matchProcesses gives every process to the nearest project above its working
// folder that uses the same technology.
func (s *projectScan) matchProcesses() {
	for _, process := range s.processes.list {
		name, placed := process.cwd, false
		for range projectMaxClimb {
			folder := s.folders[projectPlace{s.host, name}]
			if folder != nil && folder.has(process.stack) {
				folder.started(process.stack, process.started)
				placed = true
				break
			}
			if name == "/" {
				break
			}
			name = path.Dir(name)
		}
		if !placed {
			s.processes.unplaced[process.stack] = true
		}
	}
}

// projectSeen is one technology of a folder, seen from one place.
type projectSeen struct {
	folder     *projectFolder
	found      inventory.Found
	incomplete bool
	joined     []projectPlace // other places that this entry stands for
}

// projectJoin leaves one entry for a folder that was reached in several ways,
// for example on the host and in a container.
//
// The entry stands for all of them, so it is incomplete if one is. The places
// that are left out were checked: what they had is in the entry. Only when the
// entry is incomplete, something may be missing in both.
func (s *projectScan) join(folders []*projectFolder) []*projectSeen {
	type key struct {
		location projectLocation
		stack    string
	}
	groups := map[key][]*projectSeen{}
	joined := []*projectSeen{}
	for _, folder := range folders {
		location := folder.place.space.mounts.locate(folder.place.path)
		for _, found := range folder.found {
			group := key{location, found.Stack}
			incomplete := folder.unread || found.Incomplete()
			same := slices.IndexFunc(groups[group], func(other *projectSeen) bool {
				return other.found.Source == found.Source && slices.EqualFunc(other.found.Packages, found.Packages, projectSamePackage)
			})
			if same >= 0 {
				kept := groups[group][same]
				if at, running := folder.running[found.Stack]; running {
					kept.folder.started(found.Stack, at)
				}
				for i, p := range found.Packages { // only what is certain in both places
					kept.found.Packages[i].Indirect = kept.found.Packages[i].Indirect && p.Indirect
				}
				kept.incomplete = kept.incomplete || incomplete
				kept.joined = append(kept.joined, folder.place)
				continue
			}
			seen := &projectSeen{folder: folder, found: found, incomplete: incomplete}
			groups[group] = append(groups[group], seen)
			joined = append(joined, seen)
		}
	}
	// A lock file only says what should be installed. When it is certain that
	// nothing runs with it and the same folder has its packages in another
	// place, those count.
	joined = slices.DeleteFunc(joined, func(seen *projectSeen) bool {
		running, _ := s.state(seen.folder, seen.found.Stack)
		if seen.found.Source == model.SourceInstalled || running != "no" {
			return false
		}
		location := seen.folder.place.space.mounts.locate(seen.folder.place.path)
		others := groups[key{location, seen.found.Stack}]
		better := slices.IndexFunc(others, func(other *projectSeen) bool {
			return other.found.Source == model.SourceInstalled && len(other.found.Packages) > 0
		})
		if better >= 0 {
			others[better].joined = append(others[better].joined, append(seen.joined, seen.folder.place)...)
		}
		return better >= 0
	})
	for _, seen := range joined {
		for _, place := range seen.joined {
			if seen.incomplete {
				s.missed.add(place)
			}
		}
	}
	return joined
}

// projectSamePackage leaves out Indirect: package.json may be readable in one
// place only, and that does not make another project.
func projectSamePackage(a, b model.Package) bool {
	a.Indirect = b.Indirect
	return a == b
}

func (s *projectScan) build() []model.Project {
	folders := []*projectFolder{}
	for _, folder := range s.folders {
		folders = append(folders, folder)
	}
	slices.SortFunc(folders, func(a, b *projectFolder) int { return a.place.compare(b.place) })
	projects := []model.Project{}
	used := map[string]bool{}
	for _, seen := range s.join(folders) {
		project := s.project(seen.folder, seen.found)
		project.Incomplete = seen.incomplete
		if place, ok := seen.onHost(); ok && project.ContainerID != "" {
			// A folder of the host that a container shows. It keeps the ID that it
			// has without the container, or all its findings would be new then.
			project.ID = s.hostID(place, seen.found.Stack)
		}
		for used[project.ID] {
			// Only for containers whose long names are equal after shortening, and
			// for the old and the new task of a Swarm service during an update, or
			// when a link was changed during the scan.
			// Two projects under one ID would overwrite each other.
			project.ID = projectID(project.ID, project.ContainerID)
		}
		used[project.ID] = true
		projects = append(projects, project)
	}
	return projects
}

// onHost returns the place on the host that the entry stands for.
func (seen *projectSeen) onHost() (projectPlace, bool) {
	for _, place := range seen.joined {
		if place.space.container.ID == "" {
			return place, true
		}
	}
	return projectPlace{}, false
}

func (s *projectScan) hostID(place projectPlace, stack string) string {
	return projectID("host", "", s.shownPath(place), stack)
}

func (s *projectScan) project(folder *projectFolder, found inventory.Found) model.Project {
	container := folder.place.space.container
	shown := s.shownPath(folder.place)
	project := model.Project{
		Name: container.Name, Path: shown, ContainerID: container.ID, Stack: found.Stack, Manager: found.Manager, Source: found.Source,
		Packages: found.Packages, ManifestAt: found.ManifestAt, Owner: found.Owner, OnlyRunning: folder.source != nil && folder.source.processes,
	}
	if container.ID == "" {
		project.ID = s.hostID(folder.place, found.Stack)
		project.Name = model.CleanName(projectFolderName(shown))
	} else {
		project.ID = projectID(projectEngine(container), projectStableName(container.Name), shown, found.Stack)
	}
	if project.Packages == nil {
		project.Packages = []model.Package{} // null in JSON would mean something else
	}
	project.Running, project.StartedAt = s.state(folder, found.Stack)
	if !dockerPlainPath(shown) {
		// It would be shown in commands, and a cleaned path is another folder.
		project.Path = ""
		s.warn(folder.source, project.Name, "its path has unusual characters and is not shown")
	}
	for _, warning := range slices.Concat(found.Warnings, found.Notes) {
		s.warn(folder.source, project.Name, warning)
	}
	return project
}

// state: php-fpm is not tied to a folder, so nothing is known about PHP and
// WordPress. A Go program can have any name and runs without its source. "no"
// is only for sure when every process of the technology belongs to a project.
func (s *projectScan) state(folder *projectFolder, stack string) (string, time.Time) {
	started, running := folder.running[stack]
	switch {
	case stack == "php", stack == "wordpress", stack == "go":
		return "unknown", time.Time{}
	case running:
		return "yes", started
	case !s.processes.complete || s.processes.unplaced[stack]:
		return "unknown", time.Time{}
	}
	return "no", time.Time{}
}

// shownPath replaces the folder of a release by the link that leads to it, so
// that the project keeps its path and ID when the next release is deployed.
func (s *projectScan) shownPath(place projectPlace) string {
	links := s.links[place.space]
	for name := place.path; name != "/"; name = path.Dir(name) {
		if link, ok := links[name]; ok {
			return link + strings.TrimPrefix(place.path, name)
		}
	}
	return place.path
}

// projectFolderName: every site has a "current", so its parent tells more.
func projectFolderName(name string) string {
	if path.Base(name) == "current" {
		return path.Base(path.Dir(name))
	}
	return path.Base(name)
}

// projectID hashes the parts of a location. No path contains a zero byte.
func projectID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}
