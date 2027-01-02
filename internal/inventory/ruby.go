// Gemfile.lock tells which gems Bundler installs. The Gemfile is Ruby code and
// is never read.
// shortcut: gems.locked is not read. Development groups are only in the
// Gemfile, so no gem is marked as "for development".
package inventory

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// gemSections are all headers of Gemfile.lock. Anything else at the start of a
// line is a damaged file, such as a merge conflict.
var gemSections = map[string]bool{"GEM": true, "GIT": true, "PATH": true, "PLUGIN SOURCE": true,
	"PLATFORMS": true, "DEPENDENCIES": true, "RUBY VERSION": true, "CHECKSUMS": true, "BUNDLED WITH": true}

// gemLock is the state while reading.
type gemLock struct {
	set     *packageSet
	section string
	wanted  map[string]bool // nil until DEPENDENCIES is seen
	broken  bool
	outside int // gems from Git or a local folder
}

func readRuby(ctx context.Context, dir *os.Root) *Found {
	if !exists(dir, "Gemfile") && !exists(dir, "Gemfile.lock") {
		return nil
	}
	lock := &gemLock{set: newPackageSet(ecosystemRubyGems)}
	content, changed, err := readFile(dir, "Gemfile.lock")
	if errors.Is(err, fs.ErrNotExist) {
		return lock.set.found("ruby", model.SourceNone, time.Time{}, "ruby: versions are unknown, there is no Gemfile.lock")
	}
	for line := range strings.Lines(string(content)) {
		if ctx.Err() != nil || lock.set.full {
			break
		}
		lock.read(strings.TrimRight(line, "\r\n"))
	}
	var warnings []string
	if ctx.Err() != nil {
		warnings = append(warnings, "ruby: reading was stopped, the list is incomplete")
	}
	// Bundler always writes DEPENDENCIES: without it the file is cut off.
	if err != nil || lock.wanted == nil && !lock.set.full {
		return newPackageSet(ecosystemRubyGems).found("ruby", model.SourceNone, time.Time{}, append(warnings, "ruby: Gemfile.lock could not be read")...)
	}
	if lock.broken {
		warnings = append(warnings, "ruby: some lines of Gemfile.lock were not understood")
	}
	found := lock.set.found("ruby", model.SourceLock, changed, warnings...)
	markIndirect(found.Packages, lock.wanted)
	if lock.outside > 0 {
		found.Notes = append(found.Notes, fmt.Sprintf("ruby: %d gems are not from rubygems.org and are not checked", lock.outside))
	}
	return found
}

func (l *gemLock) read(line string) {
	text := strings.TrimLeft(line, " ")
	indent := len(line) - len(text)
	switch {
	case text == "":
	case indent == 0:
		l.section = text
		l.broken = l.broken || !gemSections[text]
		if text == "DEPENDENCIES" {
			l.wanted = map[string]bool{}
		}
	case l.section == "DEPENDENCIES" && indent == 2: // "rails (~> 7.0)" or "own!"
		name, _, _ := strings.Cut(text, " ")
		l.wanted[strings.TrimSuffix(name, "!")] = true
	case (l.section == "GIT" || l.section == "PATH") && indent == 4:
		l.outside++
	case l.section == "GEM" && indent == 4: // 6 spaces are what a gem needs
		l.addSpec(text)
	}
}

// addSpec reads "nokogiri (1.16.0-x86_64-linux)". A version of a gem has no
// "-", what follows one is the platform.
func (l *gemLock) addSpec(text string) {
	name, rest, found := strings.Cut(text, " (")
	version, closed := strings.CutSuffix(rest, ")")
	if !found || !closed {
		l.broken = true
		return
	}
	version, _, _ = strings.Cut(version, "-")
	l.set.add(name, version, false)
}
