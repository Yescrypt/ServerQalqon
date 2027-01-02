package assess

// Versions are never compared as text ("10.0" would sort before "9.0"), and
// every ecosystem orders its suffixes differently, so each has its own parser.
// All of them fill the same struct, which one compare function can order.

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// maxVersionLength keeps hostile input from costing time or memory.
const maxVersionLength = 100

// Numbers are kept as digit strings without leading zeros (zero is ""), so a
// number of any length can be compared without overflow.
type version struct {
	epoch   string   // PyPI only
	release []string // 1.2.3 is {"1", "2", "3"}
	suffix  []part   // what follows the release, in the order it is compared
	local   []part   // PyPI only: the text after "+"
	pre     bool
}

// part is one step of a suffix: rank decides first, then the number, then the text.
// The zero part stands for "nothing here" and sorts before everything.
type part struct {
	rank int
	num  string
	text string
}

// parseVersion reads a version of "npm", "Packagist", "PyPI", "Go", "RubyGems" or "WordPress:...".
// false means it cannot be compared; the caller must not guess.
func parseVersion(ecosystem, text string) (version, bool) {
	if len(text) > maxVersionLength {
		return version{}, false
	}
	text = strings.TrimSpace(text)
	switch ecosystem {
	case "npm", "Go": // Go modules use SemVer 2.0 as well
		return parseNPM(text)
	case "RubyGems":
		return parseGem(text)
	case "WordPress:Core", "WordPress:Plugin", "WordPress:Theme":
		return parsePHP(text)
	case "Packagist":
		return parseComposer(text)
	case "PyPI":
		return parsePyPI(text)
	}
	return version{}, false
}

// compare returns -1, 0 or 1. Both versions must be of the same ecosystem.
func (v version) compare(other version) int {
	if c := compareNumbers(v.epoch, other.epoch); c != 0 {
		return c
	}
	if c := compareRelease(v.release, other.release); c != 0 {
		return c
	}
	if c := compareParts(v.suffix, other.suffix); c != 0 {
		return c
	}
	return compareParts(v.local, other.local)
}

// prerelease reports rc, beta, alpha and dev versions.
func (v version) prerelease() bool {
	return v.pre
}

// major is equal for two versions exactly when they share the major number.
// A PyPI epoch restarts the numbering, so it is part of the answer.
func (v version) major() string {
	major := cmp.Or(v.number(0), "0")
	if v.epoch != "" {
		return v.epoch + "!" + major
	}
	return major
}

// number is the release part at index i; missing parts are zero.
func (v version) number(i int) string {
	if i < len(v.release) {
		return v.release[i]
	}
	return ""
}

// breakRisk guesses how likely an upgrade is to break the project.
func breakRisk(ecosystem, current, target string) string {
	from, fromOK := parseVersion(ecosystem, current)
	to, toOK := parseVersion(ecosystem, target)
	if !fromOK || !toOK {
		return "medium"
	}
	if from.major() != to.major() {
		return "high"
	}
	if from.number(1) == to.number(1) {
		return "low"
	}
	// Before 1.0 a new minor is allowed to break everything.
	if from.number(0) == "" {
		return "high"
	}
	return "medium"
}

func trimZeros(digits string) string {
	return strings.TrimLeft(digits, "0")
}

// compareNumbers relies on there being no leading zeros: longer means bigger.
func compareNumbers(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// compareRelease treats missing parts as zero, so 1.0 equals 1.0.0.
func compareRelease(a, b []string) int {
	for i := range max(len(a), len(b)) {
		var x, y string
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if c := compareNumbers(x, y); c != 0 {
			return c
		}
	}
	return 0
}

func comparePart(a, b part) int {
	return cmp.Or(
		cmp.Compare(a.rank, b.rank),
		compareNumbers(a.num, b.num),
		strings.Compare(a.text, b.text),
	)
}

// compareParts puts the shorter list first when one is the start of the other.
func compareParts(a, b []part) int {
	return slices.CompareFunc(a, b, comparePart)
}

func splitNumbers(dotted string) []string {
	numbers := strings.Split(dotted, ".")
	for i := range numbers {
		numbers[i] = trimZeros(numbers[i])
	}
	return numbers
}

func isNumber(text string) bool {
	return text != "" && strings.Trim(text, "0123456789") == ""
}

// ---- npm: SemVer 2.0 ----

// Minor and patch are optional because OSV writes "0" for "from the beginning".
var npmPattern = regexp.MustCompile(`^[v=]?\s*(\d+(?:\.\d+){0,2})` +
	`(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?` +
	`(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

const (
	npmPrerelease = 1 // as the first part of a suffix
	npmFinal      = 2
	npmNumeric    = 1 // as an identifier: numbers sort before words
	npmWord       = 2
)

func parseNPM(text string) (version, bool) {
	match := npmPattern.FindStringSubmatch(text)
	if match == nil {
		return version{}, false
	}
	v := version{release: splitNumbers(match[1]), suffix: []part{{rank: npmFinal}}}
	if match[2] == "" {
		return v, true
	}
	v.pre = true
	v.suffix = []part{{rank: npmPrerelease}}
	for _, id := range strings.Split(match[2], ".") {
		if isNumber(id) {
			v.suffix = append(v.suffix, part{rank: npmNumeric, num: trimZeros(id)})
		} else {
			v.suffix = append(v.suffix, part{rank: npmWord, text: id})
		}
	}
	return v, true
}

// ---- Packagist: the rules of composer/semver ----

// Branch names (dev-main, 1.x-dev) do not match and so are not comparable.
var composerPattern = regexp.MustCompile(`^v?(\d+(?:\.\d+){0,3})` +
	`[._-]?(?:(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?` +
	`([.-]?dev)?$`)

var composerBuild = regexp.MustCompile(`^([^,\s+]+)\+\S+$`)

var digitRuns = regexp.MustCompile(`\d+`)

// The order is that of PHP's version_compare, which Composer uses.
const (
	composerDev = iota + 1
	composerAlpha
	composerBeta
	composerRC
	composerEnd // the end of a suffix: "beta" < "beta1", "1.0" < "1.0-patch"
	composerNumber
	composerPatch
)

var composerRanks = map[string]int{
	"alpha": composerAlpha, "a": composerAlpha,
	"beta": composerBeta, "b": composerBeta,
	"rc":    composerRC,
	"patch": composerPatch, "pl": composerPatch, "p": composerPatch,
}

func parseComposer(text string) (version, bool) {
	text = strings.ToLower(text)
	if m := composerBuild.FindStringSubmatch(text); m != nil {
		text = m[1]
	}
	match := composerPattern.FindStringSubmatch(text)
	if match == nil {
		return version{}, false
	}
	v := version{release: splitNumbers(match[1])}
	word, numbers, dev := match[2], match[3], match[4]
	if word == "stable" {
		// Composer orders nothing after "stable", but still calls "-dev" unstable.
		v.pre = dev != ""
	} else {
		v.addComposerSuffix(word, numbers, dev != "")
	}
	v.suffix = append(v.suffix, part{rank: composerEnd})
	return v, true
}

func (v *version) addComposerSuffix(word, numbers string, dev bool) {
	if word != "" {
		rank := composerRanks[word]
		v.pre = rank < composerEnd
		v.suffix = append(v.suffix, part{rank: rank})
		for _, n := range digitRuns.FindAllString(numbers, -1) {
			v.suffix = append(v.suffix, part{rank: composerNumber, num: trimZeros(n)})
		}
	}
	if dev {
		v.pre = true
		v.suffix = append(v.suffix, part{rank: composerDev})
	}
}

// ---- PyPI: PEP 440 ----

// The pattern is the one from the "packaging" library, without named groups.
var pypiPattern = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` + // epoch, release
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` + // pre-release
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` + // post-release
	`(?:[-_.]?(dev)[-_.]?(\d*))?` + // dev release
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`) // local version

var localSeparators = regexp.MustCompile(`[-_.]`)

var pypiPhases = map[string]int{
	"a": 2, "alpha": 2,
	"b": 3, "beta": 3,
	"c": 4, "rc": 4, "pre": 4, "preview": 4,
}

const (
	pypiDevOnly = 1 // 1.0.dev1 comes before 1.0a1
	pypiNoPre   = 5 // 1.0 comes after 1.0rc1
)

func parsePyPI(text string) (version, bool) {
	m := pypiPattern.FindStringSubmatch(strings.ToLower(text))
	if m == nil {
		return version{}, false
	}
	phase, preNumber := m[3], m[4]
	postDash, postWord, postNumber := m[5], m[6], m[7]
	devWord, devNumber := m[8], m[9]
	hasPost := postDash != "" || postWord != ""
	hasDev := devWord != ""

	pre := part{rank: pypiNoPre}
	if phase != "" {
		pre = part{rank: pypiPhases[phase], num: trimZeros(preNumber)}
	} else if hasDev && !hasPost {
		pre = part{rank: pypiDevOnly}
	}
	post := part{rank: 1}
	if hasPost {
		post = part{rank: 2, num: trimZeros(postDash + postNumber)}
	}
	dev := part{rank: 2} // a final version comes after its dev releases
	if hasDev {
		dev = part{rank: 1, num: trimZeros(devNumber)}
	}
	return version{
		epoch:   trimZeros(m[1]),
		release: splitNumbers(m[2]),
		suffix:  []part{pre, post, dev},
		local:   parseLocal(m[10]),
		pre:     phase != "" || hasDev,
	}, true
}

// In a local version numbers sort after words, the opposite of npm.
func parseLocal(text string) []part {
	if text == "" {
		return nil
	}
	var parts []part
	for _, id := range localSeparators.Split(text, -1) {
		if isNumber(id) {
			parts = append(parts, part{rank: 2, num: trimZeros(id)})
		} else {
			parts = append(parts, part{rank: 1, text: id})
		}
	}
	return parts
}

// ---- RubyGems: the rules of Gem::Version ----

var gemPattern = regexp.MustCompile(`^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

var (
	gemSegments      = regexp.MustCompile(`[0-9]+|[a-zA-Z]+`)
	gemTrailingZeros = regexp.MustCompile(`([a-zA-Z.])[.0]+$`)
)

// In Gem::Version a word sorts before the end of a version, a number after it.
const (
	gemWord = iota + 1
	gemEnd
	gemNumber
)

// parseGem puts the numbers before the first letter into release, where
// missing ones are zero, and all that follows into suffix.
func parseGem(text string) (version, bool) {
	if !gemPattern.MatchString(text) {
		return version{}, false
	}
	text = strings.ReplaceAll(text, "-", ".pre.")
	text = gemTrailingZeros.ReplaceAllString(text, "$1")
	v := version{}
	for _, segment := range gemSegments.FindAllString(text, -1) {
		switch {
		case !isNumber(segment):
			v.pre = true
			v.suffix = append(v.suffix, part{rank: gemWord, text: segment})
		case v.pre:
			v.suffix = append(v.suffix, part{rank: gemNumber, num: trimZeros(segment)})
		default:
			v.release = append(v.release, trimZeros(segment))
		}
	}
	v.suffix = append(v.suffix, part{rank: gemEnd})
	return v, true
}

// ---- WordPress: PHP's version_compare ----

var (
	phpPattern  = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+_-]*$`)
	phpSegments = regexp.MustCompile(`[0-9]+|[a-zA-Z]+`)
)

// The order of version_compare. A number counts as "#" when compared with a
// word, and so does the end of a version.
const (
	phpOther = iota + 1
	phpDev
	phpAlpha
	phpBeta
	phpRC
	phpEnd
	phpNumber
	phpPL
)

var phpWords = map[string]int{"dev": phpDev, "alpha": phpAlpha, "a": phpAlpha, "beta": phpBeta, "b": phpBeta,
	"rc": phpRC, "pl": phpPL, "p": phpPL}

// parsePHP differs from PHP in one thing: "6.0" equals "6.0.0", where PHP calls
// the first one older and would see a range from "6.0.0" as not reaching it.
func parsePHP(text string) (version, bool) {
	if !phpPattern.MatchString(text) {
		return version{}, false
	}
	v, words := version{}, false
	for _, segment := range phpSegments.FindAllString(strings.ToLower(strings.TrimPrefix(text, "v")), -1) {
		switch {
		case !isNumber(segment):
			words = true
			rank := cmp.Or(phpWords[segment], phpOther)
			v.pre = v.pre || rank > phpOther && rank < phpEnd
			v.suffix = append(v.suffix, part{rank: rank})
		case words:
			v.suffix = append(v.suffix, part{rank: phpNumber, num: trimZeros(segment)})
		default:
			v.release = append(v.release, trimZeros(segment))
		}
	}
	v.suffix = append(v.suffix, part{rank: phpEnd})
	return v, true
}
