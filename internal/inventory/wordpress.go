// WordPress has no lock file: the version of the core is in a PHP file and that
// of every plugin and theme in a comment at its start. Both are read as text.
// shortcut: mu-plugins and a wp-content moved by wp-config.php are not read.
package inventory

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	wordPressVersionFile = "wp-includes/version.php"
	wordPressHeader      = 8 << 10 // WordPress itself reads no further
	maxExtensions        = 1000    // plugins or themes
	maxHeaderFiles       = 200     // that are opened in one plugin
)

var (
	wpVersion     = regexp.MustCompile(`(?m)^\s*\$wp_version\s*=\s*['"]([^'"\n]+)['"]`)
	wpPluginName  = wpField("Plugin Name")
	wpVersionLine = wpField("Version")
)

// wpField finds a header line the way WordPress does.
func wpField(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?mi)^(?:[ \t]*<\?php)?[ \t/*#@]*` + name + `:(.*)$`)
}

// wpScan is the state of one read.
type wpScan struct {
	ctx                    context.Context
	dir                    *os.Root
	core, plugins, themes  *packageSet
	unknown                int // plugins and themes without a readable version
	tooMany, missingFolder bool
}

func readWordPress(ctx context.Context, dir *os.Root) *Found {
	if !exists(dir, wordPressVersionFile) {
		return nil
	}
	s := &wpScan{ctx: ctx, dir: dir, core: newPackageSet(ecosystemWPCore),
		plugins: newPackageSet(ecosystemWPPlugin), themes: newPackageSet(ecosystemWPTheme)}
	var warnings []string
	content, changed, err := readFile(dir, wordPressVersionFile)
	if match := wpVersion.FindSubmatch(content); err == nil && match != nil {
		s.core.add("wordpress", string(match[1]), false)
	} else {
		warnings = append(warnings, "wordpress: the version of WordPress could not be read")
	}
	s.each("wp-content/plugins", s.plugin)
	s.each("wp-content/themes", s.theme)
	if ctx.Err() != nil {
		warnings = append(warnings, "wordpress: reading was stopped, the list is incomplete")
	}
	if s.unknown > 0 {
		warnings = append(warnings, "wordpress: some plugins or themes have no readable version")
	}
	if s.tooMany {
		warnings = append(warnings, "wordpress: too many files, the list is incomplete")
	}
	if s.missingFolder {
		warnings = append(warnings, "wordpress: wp-content could not be read, plugins or themes are missing")
	}
	return s.result(changed, warnings)
}

// result joins the three lists, each has its own ecosystem.
func (s *wpScan) result(changed time.Time, warnings []string) *Found {
	all := &Found{Stack: "wordpress", Source: model.SourceInstalled, Packages: []model.Package{}, ManifestAt: changed, Warnings: warnings}
	for _, set := range []*packageSet{s.core, s.plugins, s.themes} {
		found := set.found("wordpress", all.Source, changed)
		all.Packages = append(all.Packages, found.Packages...)
		all.Warnings = append(all.Warnings, found.Warnings...)
	}
	if len(all.Packages) == 0 {
		all.Source = model.SourceNone
	}
	return all
}

// each calls read for every entry of a folder of plugins or themes.
func (s *wpScan) each(folder string, read func(folder, name string)) {
	names, err := listFolder(s.dir, folder, maxExtensions)
	if errors.Is(err, errTooMany) {
		s.tooMany = true
	} else if err != nil {
		s.missingFolder = true
	}
	for _, name := range names {
		if s.ctx.Err() != nil {
			return
		}
		read(folder, name)
	}
}

// plugin takes "<slug>.php" or the file with the header in the folder "<slug>".
func (s *wpScan) plugin(folder, name string) {
	path := folder + "/" + name
	info, err := s.dir.Stat(path)
	if err != nil {
		s.unknown++ // such as a link that leads outside
		return
	}
	if !info.IsDir() {
		if slug, ok := strings.CutSuffix(name, ".php"); ok {
			if slug == "hello" { // its name in the directory
				slug = "hello-dolly"
			}
			s.header(path, slug)
		}
		return
	}
	files, err := listFolder(s.dir, path, maxExtensions)
	if errors.Is(err, errTooMany) {
		s.tooMany = true
	} else if err != nil {
		s.unknown++
		return
	}
	files = slices.DeleteFunc(files, func(file string) bool { return !strings.HasSuffix(file, ".php") })
	// The usual name first, so that the limit rarely matters.
	if slices.Contains(files, name+".php") {
		files = append([]string{name + ".php"}, files...)
	}
	for i, file := range files {
		if i == maxHeaderFiles {
			s.tooMany = true
			return
		}
		if s.header(path+"/"+file, name) || s.ctx.Err() != nil {
			return
		}
	}
}

// header adds the plugin if the file is the main one of a plugin.
func (s *wpScan) header(file, slug string) bool {
	head, err := readHead(s.dir, file, wordPressHeader)
	if err != nil {
		s.unknown++
		return false
	}
	head = bytes.ReplaceAll(head, []byte("\r"), []byte("\n")) // as WordPress does
	if !wpPluginName.Match(head) {
		return false
	}
	s.add(s.plugins, slug, head)
	return true
}

// theme reads style.css. A folder without one is no theme.
func (s *wpScan) theme(folder, slug string) {
	head, err := readHead(s.dir, folder+"/"+slug+"/style.css", wordPressHeader)
	switch {
	case err == nil:
		s.add(s.themes, slug, head)
	case !errors.Is(err, fs.ErrNotExist) && exists(s.dir, folder+"/"+slug+"/style.css"):
		s.unknown++
	}
}

func (s *wpScan) add(set *packageSet, slug string, head []byte) {
	version := ""
	if match := wpVersionLine.FindSubmatch(head); match != nil {
		version, _, _ = strings.Cut(string(match[1]), "*/")
		version = strings.TrimSpace(version)
	}
	if version == "" {
		s.unknown++
		return
	}
	set.add(slug, version, false)
}
