// go.mod names every module that a Go program is built from (since Go 1.17),
// so it is read like a lock file. The standard library is not in it.
// shortcut: go.work and vendor/modules.txt are not read.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

type goModule struct {
	name, version string
	indirect      bool
}

// goMod is what one go.mod says.
type goMod struct {
	requires []goModule
	replaced map[string]goModule // by "name" or "name version", empty: a local folder
	excluded map[goModule]bool
	minor    int // of the "go" line
	broken   int // lines that were not understood
	local    int // modules from a folder of this server
}

func readGo(ctx context.Context, dir *os.Root) *Found {
	content, changed, err := readFile(dir, "go.mod")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var mod *goMod
	if err == nil {
		mod, err = parseGoMod(ctx, string(content))
	}
	set := newPackageSet(ecosystemGo)
	if err != nil {
		return set.found("go", model.SourceNone, time.Time{}, "go: go.mod could not be read")
	}
	direct, excluded := mod.addTo(set)
	var warnings []string
	if mod.broken > 0 {
		warnings = append(warnings, "go: some lines of go.mod were not understood")
	}
	if excluded {
		warnings = append(warnings, "go: go.mod requires a version that it excludes, the used one is unknown")
	}
	// Before 1.17 modules that only others need are not all listed.
	old := mod.minor < 17
	if old {
		warnings = append(warnings, "go: go.mod is older than Go 1.17, the list is incomplete")
	}
	found := set.found("go", model.SourceLock, changed, warnings...)
	if !old {
		markIndirect(found.Packages, direct)
	}
	if mod.local > 0 {
		found.Notes = append(found.Notes, fmt.Sprintf("go: %d modules come from a local folder and are not checked", mod.local))
	}
	return found
}

// addTo puts the modules that are really built from into the set.
func (m *goMod) addTo(set *packageSet) (direct map[string]bool, excluded bool) {
	direct = map[string]bool{}
	for _, required := range m.requires {
		if m.excluded[goModule{name: required.name, version: required.version}] {
			excluded = true
			continue
		}
		used := required
		replacement, replaced := m.replaced[required.name+" "+required.version]
		if !replaced {
			replacement, replaced = m.replaced[required.name]
		}
		if replaced {
			used.name, used.version = replacement.name, replacement.version
		}
		if used.name == "" { // a local folder, not a published module
			m.local++
			continue
		}
		if !required.indirect {
			direct[used.name] = true
		}
		if !set.add(used.name, strings.TrimPrefix(used.version, "v"), false) {
			break
		}
	}
	return direct, excluded
}

func parseGoMod(ctx context.Context, content string) (*goMod, error) {
	mod := &goMod{replaced: map[string]goModule{}, excluded: map[goModule]bool{}}
	block := ""
	for line := range strings.Lines(content) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		code, comment, _ := strings.Cut(line, "//")
		words := strings.Fields(code)
		switch {
		case len(words) == 0:
		case block != "" && words[0] == ")":
			block = ""
		case block != "":
			mod.add(block, words, comment)
		case len(words) == 2 && words[1] == "(":
			block = words[0]
		default:
			mod.add(words[0], words[1:], comment)
		}
	}
	if block != "" { // the file was cut off
		mod.broken++
	}
	return mod, nil
}

// add takes one directive.
func (m *goMod) add(verb string, words []string, comment string) {
	switch verb {
	case "require":
		if len(words) != 2 || !isGoVersion(words[1]) {
			m.broken++
		} else if len(m.requires) <= maxPackages {
			indirect, _, _ := strings.Cut(strings.TrimSpace(comment), ";")
			m.requires = append(m.requires, goModule{unquote(words[0]), words[1], indirect == "indirect"})
		}
	case "replace":
		m.addReplace(words)
	case "exclude":
		if len(words) == 2 {
			m.excluded[goModule{name: unquote(words[0]), version: words[1]}] = true
		} else {
			m.broken++
		}
	case "go":
		parts := strings.Split(strings.Join(words, ""), ".")
		if len(parts) >= 2 && parts[0] == "1" {
			m.minor, _ = strconv.Atoi(parts[1])
		}
	case "module", "toolchain", "retract", "godebug", "tool", "ignore":
	default:
		m.broken++
	}
}

// addReplace reads "old [version] => new version" or "old [version] => folder".
func (m *goMod) addReplace(words []string) {
	arrow := slices.Index(words, "=>")
	if arrow < 1 || arrow > 2 || arrow == len(words)-1 {
		m.broken++
		return
	}
	old := unquote(words[0])
	if arrow == 2 {
		old += " " + words[1]
	}
	target := words[arrow+1:]
	switch path := unquote(target[0]); {
	case strings.HasPrefix(path, ".") || strings.HasPrefix(path, "/"):
		m.replaced[old] = goModule{}
	case len(target) == 2 && isGoVersion(target[1]):
		m.replaced[old] = goModule{name: path, version: target[1]}
	default:
		m.broken++
	}
}

func isGoVersion(text string) bool { return len(text) > 1 && text[0] == 'v' }

func unquote(text string) string { return strings.Trim(text, "\"`") }
