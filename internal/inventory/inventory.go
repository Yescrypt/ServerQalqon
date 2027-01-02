// Package inventory finds out which package versions a project really has.
// It only reads files: npm, composer, pip and the project itself are never run.
// The folder may belong to an attacker while the reader is root, so all file
// access goes through read.go and all names through packageSet.
package inventory

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// Found is what one technology of a project folder uses.
type Found struct {
	Stack      string // "node", "php", "python", "go", "ruby", "wordpress"
	Manager    string // see model.Project
	Source     string // model.SourceInstalled, SourceLock or SourceNone
	Packages   []model.Package
	ManifestAt time.Time // change time of the file that was used
	Owner      string    // see model.Project, set by the collector
	// Warnings tell why packages may be missing in the list, Notes everything
	// else that the owner should know. Both are without any file content.
	Warnings []string
	Notes    []string
}

// Incomplete tells whether packages may be missing in the list.
func (f *Found) Incomplete() bool {
	return f.Source == model.SourceNone || len(f.Warnings) > 0
}

// reader returns nil when the folder does not use its technology.
type reader func(ctx context.Context, dir *os.Root) *Found

// Read returns one entry for every technology found in the folder itself.
// Folders below it are not searched for other projects.
func Read(ctx context.Context, dir *os.Root) []Found {
	all := readAll(ctx, dir, map[string]reader{"node": readNode, "php": readPHP, "python": readPython, "go": readGo, "ruby": readRuby,
		"wordpress": readWordPress})
	for i := range all {
		all[i].Manager = managerOf(dir, all[i].Stack)
	}
	return all
}

func readAll(ctx context.Context, dir *os.Root, readers map[string]reader) []Found {
	all := []Found{}
	for _, stack := range []string{"node", "php", "python", "go", "ruby", "wordpress"} {
		if readers[stack] == nil {
			continue
		}
		if found := readSafely(ctx, dir, stack, readers[stack]); found != nil {
			all = append(all, *found)
		}
	}
	return all
}

// managerOf tells which program updates the packages. Two lock files of
// different programs give no answer: the wrong command would break the project.
func managerOf(dir *os.Root, stack string) string {
	files := map[string][][2]string{
		"node":   {{"package-lock.json", "npm"}, {"npm-shrinkwrap.json", "npm"}, {"yarn.lock", "yarn"}, {"pnpm-lock.yaml", "pnpm"}},
		"php":    {{"composer.json", "composer"}, {"composer.lock", "composer"}},
		"python": {{"poetry.lock", "poetry"}, {"uv.lock", "uv"}, {"Pipfile.lock", "pipenv"}},
		"go":     {{"go.mod", "go"}},
		"ruby":   {{"Gemfile", "bundler"}}, // without it bundle does not work
	}
	manager := ""
	for _, known := range files[stack] {
		if !exists(dir, known[0]) || known[1] == manager {
			continue
		}
		if manager != "" {
			return ""
		}
		manager = known[1]
	}
	switch {
	case manager == "pipenv": // no command for it in this version
		return ""
	case manager == "" && stack == "python" && exists(dir, "requirements.txt"):
		return "pip"
	}
	return manager
}

// readSafely keeps a file that breaks one reader from stopping the scan.
func readSafely(ctx context.Context, dir *os.Root, stack string, read reader) (found *Found) {
	defer func() {
		if value := recover(); value != nil {
			// Only the type: the value could quote the file.
			warning := fmt.Sprintf("%s: reader failed (%T)", stack, value)
			found = &Found{Stack: stack, Packages: []model.Package{}, Warnings: []string{warning}}
		}
	}()
	return read(ctx, dir)
}
