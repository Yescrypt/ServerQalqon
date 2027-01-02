package collector

import (
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// The bot calls a finding solved when its project is gone. So the answer also
// says which places were not seen, because a project could still be there.

const projectMaxUnchecked = 200 // in the answer

// projectEveryContainer stands for all containers, also those we know nothing of.
var projectEveryContainer = &projectSpace{container: model.Container{ID: model.EveryContainer, Name: model.EveryContainer}}

// projectNothingChecked is for a scan that did not even start.
func projectNothingChecked() []model.Unchecked {
	return []model.Unchecked{{Path: "/"}, {Container: model.EveryContainer, Path: "/"}}
}

// projectMissed holds folders that were not seen, each with all below it. Any
// user can make thousands of odd folders. Above the limit, folders are replaced
// by the one that holds them: too much is unknown then, but nothing is lost.
type projectMissed map[projectPlace]bool

func (m projectMissed) add(place projectPlace) {
	for !path.IsAbs(place.path) || !dockerPlainPath(place.path) {
		if place.path = path.Dir(place.path); place.path == "." {
			place.path = "/"
		}
	}
	if m.covers(place) {
		return
	}
	m[place] = true
	if len(m) >= 2*projectMaxUnchecked { // not at every step, as shrinking is slow
		m.shrink()
	}
}

// covers tells whether the place or a folder above it is in the list.
func (m projectMissed) covers(place projectPlace) bool {
	if place.space.container.ID != "" && m[projectPlace{projectEveryContainer, "/"}] {
		return true
	}
	for !m[place] {
		if place.path == "/" {
			return false
		}
		place.path = path.Dir(place.path)
	}
	return true
}

func (m projectMissed) shrink() {
	for _, place := range slices.Collect(maps.Keys(m)) {
		delete(m, place)
		if !m.covers(place) {
			m[place] = true
		}
	}
	for len(m) > projectMaxUnchecked {
		m.raise()
	}
}

// raise puts one folder in the place of those in it. It takes the folder with
// the most, so that the user who made them loses first. The rest of the order
// only makes the result the same every time.
func (m projectMissed) raise() {
	groups := map[projectPlace]int{}
	for place := range m {
		if place.path != "/" {
			groups[projectPlace{place.space, path.Dir(place.path)}]++
		}
	}
	if len(groups) == 0 { // whole containers only
		maps.DeleteFunc(m, func(place projectPlace, _ bool) bool { return place.space.container.ID != "" })
		m[projectPlace{projectEveryContainer, "/"}] = true
		return
	}
	folder := slices.MinFunc(slices.Collect(maps.Keys(groups)), func(a, b projectPlace) int {
		return cmp.Or(cmp.Compare(groups[b], groups[a]), cmp.Compare(strings.Count(b.path, "/"), strings.Count(a.path, "/")),
			a.compare(b), cmp.Compare(a.space.container.ID, b.space.container.ID))
	})
	maps.DeleteFunc(m, func(place projectPlace, _ bool) bool {
		return place.space == folder.space && projectInside(place.path, folder.path)
	})
	m[folder] = true
}

// missAll is for a limit of the whole scan.
func (s *projectScan) missAll() {
	s.missed.add(projectPlace{s.host, "/"})
	s.missContainers()
}

func (s *projectScan) missContainers() {
	s.missed.add(projectPlace{projectEveryContainer, "/"})
}

// unchecked returns the missed places in the form of Project.Path.
func (s *projectScan) unchecked() []model.Unchecked {
	s.missed.shrink()
	all := maps.Clone(s.missed)
	// A project there may have been shown under a link, see shownPath. The link
	// can lead to the folder, to one above it or to one below it. The real paths
	// stay in the list, as the link may be new.
	for place := range s.missed {
		all.add(projectPlace{place.space, s.shownPath(place)})
	}
	for space, links := range s.links {
		for to, from := range links {
			if s.missed.covers(projectPlace{space, to}) {
				all.add(projectPlace{space, from})
			}
		}
	}
	all.shrink()
	list := []model.Unchecked{}
	for place := range all {
		list = append(list, model.Unchecked{Container: projectUncheckedName(place.space.container), Path: place.path})
	}
	slices.SortFunc(list, func(a, b model.Unchecked) int {
		return cmp.Or(cmp.Compare(a.Container, b.Container), cmp.Compare(a.Path, b.Path))
	})
	return slices.Compact(list)
}

// projectUncheckedName: the name must fit what an earlier scan has found. That
// of a Swarm task is new after every deployment, so it cannot.
func projectUncheckedName(container model.Container) string {
	if container.ID != "" && (container.Name == "" || projectStableName(container.Name) != container.Name) {
		return model.EveryContainer
	}
	return container.Name
}

// projectSwarmTask matches "web.1.<task>" and, for a service that runs once on
// every node, "web.<node>.<task>". Long names were cut by model.CleanName.
var projectSwarmTask = regexp.MustCompile(`^(.+\.(?:[0-9]+|[a-z0-9]{25}))\.(?:[a-z0-9]{25}|[a-z0-9]{0,24}…)$`)

// projectStableName leaves out the part of a Swarm task that changes with
// every deployment. Otherwise all alerts would come again.
func projectStableName(name string) string {
	if match := projectSwarmTask.FindStringSubmatch(name); match != nil {
		return match[1]
	}
	return name
}

// projectHides tells whether projects can be behind an error of resolve(root),
// which got as far as where. A folder that does not exist has none. But a link
// that leads nowhere can mean a disk that is not mounted now.
func projectHides(root, where string, err error) bool {
	return projectProblem(err) != "" || projectGone(err) && !projectInside(root, where)
}

func projectGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// projectDockerDetails are the warnings about a container that is in the list.
// All others mean that containers may be missing there.
var projectDockerDetails = []string{"unusual working folder in container ", "could not read all ports of container "}

func projectListIncomplete(warning string) bool {
	_, warning, _ = strings.Cut(warning, ": ") // the name of the engine
	return !slices.ContainsFunc(projectDockerDetails, func(detail string) bool { return strings.HasPrefix(warning, detail) })
}
