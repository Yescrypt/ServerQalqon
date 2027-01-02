package inventory

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// The names that OSV uses.
const (
	ecosystemNPM       = "npm"
	ecosystemPackagist = "Packagist"
	ecosystemPyPI      = "PyPI"
	ecosystemGo        = "Go"
	ecosystemRubyGems  = "RubyGems"
	ecosystemWPCore    = "WordPress:Core"
	ecosystemWPPlugin  = "WordPress:Plugin"
	ecosystemWPTheme   = "WordPress:Theme"
)

// maxPackages is far above real projects (a big one has about 3000). Without
// it a 50 MB file of invented packages would exhaust the collector's memory.
const maxPackages = 20_000

const maxNameLength = 214 // npm's own limit, the others have shorter names

// A name or version that does not match is dropped: these texts go to the bot,
// into messages and to OSV, and the file they come from may be hostile.
var (
	wordPressSlug = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	namePatterns  = map[string]*regexp.Regexp{
		ecosystemNPM:       regexp.MustCompile(`^(@[A-Za-z0-9~_-][A-Za-z0-9~._-]*/)?[A-Za-z0-9~_-][A-Za-z0-9~._-]*$`),
		ecosystemPackagist: regexp.MustCompile(`^[a-z0-9]([_.-]*[a-z0-9]+)*/[a-z0-9]([_.-]*[a-z0-9]+)*$`),
		ecosystemPyPI:      regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`), // after normalizing
		ecosystemGo:        regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9~._-]*(/[A-Za-z0-9~_.-]+)*$`),
		ecosystemRubyGems:  regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`),
		ecosystemWPCore:    wordPressSlug,
		ecosystemWPPlugin:  wordPressSlug,
		ecosystemWPTheme:   wordPressSlug,
	}
	// The slash is for Composer branches such as "dev-feature/login".
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~!/-]{0,99}$`)
)

// packageSet collects the packages of one project.
type packageSet struct {
	ecosystem string
	packages  map[packageKey]bool // value: needed for development only
	listed    map[string]bool     // names that Composer lists, also those left out
	skipped   int
	full      bool
}

type packageKey struct{ name, version string }

func newPackageSet(ecosystem string) *packageSet {
	return &packageSet{ecosystem: ecosystem, packages: map[packageKey]bool{}, listed: map[string]bool{}}
}

// add takes a package unless its name or version has an unexpected form. The
// same version found twice is one package, and it is "dev" only if every copy is.
// It returns false when the set is full, so that the reader can stop.
func (s *packageSet) add(name, version string, dev bool) bool {
	if len(name) > maxNameLength || !namePatterns[s.ecosystem].MatchString(name) || !versionPattern.MatchString(version) {
		s.skipped++
		return true
	}
	key := packageKey{name, version}
	known, found := s.packages[key]
	if !found && len(s.packages) >= maxPackages {
		s.full = true
		return false
	}
	s.packages[key] = dev && (known || !found)
	return true
}

// found builds the result. Warnings of the reader come first.
func (s *packageSet) found(stack, source string, manifestAt time.Time, warnings ...string) *Found {
	if s.skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("%s: skipped %d packages with an unexpected name or version", stack, s.skipped))
	}
	if s.full {
		warnings = append(warnings, fmt.Sprintf("%s: more than %d packages, the list is incomplete", stack, maxPackages))
	}
	packages := make([]model.Package, 0, len(s.packages))
	for key, dev := range s.packages {
		packages = append(packages, model.Package{
			Ecosystem: s.ecosystem, Name: key.name, Version: key.version, Dev: dev,
			Uncomparable: uncomparable(s.ecosystem, key.version),
		})
	}
	slices.SortFunc(packages, func(a, b model.Package) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	return &Found{Stack: stack, Source: source, Packages: packages, ManifestAt: manifestAt, Warnings: warnings}
}

// uncomparable tells that a version is a branch or a commit and has no order.
// Composer also names branches "1.x-dev"; in npm "1.0.0-dev" is a real version.
func uncomparable(ecosystem, version string) bool {
	return version[0] < '0' || version[0] > '9' ||
		ecosystem == ecosystemPackagist && strings.HasSuffix(version, "-dev")
}
