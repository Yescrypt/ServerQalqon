package assess

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	maxRounds    = 8   // recommended versions that are tried for one package
	maxDates     = 200 // release dates that are asked for one project
	waitForTrust = 3 * 24 * time.Hour
)

// Codes in Fix.Notes.
const (
	NoteNoFix       = "no_fix"
	NoteManual      = "check_manually"      // the versions cannot be compared or no good one was found
	NotePartly      = "partly_fixed"        // something stays open, there is no version without it
	NoteUnchecked   = "target_unchecked"    // OSV could not be asked about the target
	NoteNew         = "target_new"          // published less than 3 days ago, but it is urgent
	NoteWait        = "target_wait"         // published less than 3 days ago
	NoteDateUnknown = "target_date_unknown" // nobody could tell when it was published
)

// plan is one installed version of a package and the way out of it.
type plan struct {
	installed model.Package
	vulns     []feeds.Vulnerability
	severity  model.Severity
	reasons   []string
	cwes      []string // of the vulnerabilities that gave the severity
	summary   string

	offered []string                 // newer versions in the WordPress directory
	known   []feeds.Vulnerability    // vulns, and those of the versions that were tried
	parsed  map[string][]parsedRange // of known, by ID
	refused []string                 // versions that must not be recommended
	chosen  string
	fix     model.Fix
	done    bool
}

func compareTexts(ecosystem, a, b string) int {
	first, ok := parseVersion(ecosystem, a)
	second, ok2 := parseVersion(ecosystem, b)
	if !ok || !ok2 {
		return strings.Compare(a, b) // only to have some order
	}
	return first.compare(second)
}

// candidate is a version in which something was fixed.
type candidate struct {
	text    string
	version version
}

// parsedRange is a feeds.Range whose versions can be compared.
type parsedRange struct {
	from, fixed, last          version
	hasFrom, hasFixed, hasLast bool
	fixedText                  string
}

// ranges returns where the package of the plan has the problem. Every range is
// compared with every candidate, so it is parsed only once.
func (p *plan) ranges(v feeds.Vulnerability) []parsedRange {
	if ranges, ok := p.parsed[v.ID]; ok {
		return ranges
	}
	ranges := []parsedRange{}
	for _, a := range v.Affected {
		if a.Ecosystem != p.installed.Ecosystem || !strings.EqualFold(a.Name, p.installed.Name) {
			continue
		}
		for _, r := range a.Ranges {
			parsed := parsedRange{fixedText: r.Fixed}
			parsed.from, parsed.hasFrom = parseVersion(a.Ecosystem, r.Introduced)
			parsed.fixed, parsed.hasFixed = parseVersion(a.Ecosystem, r.Fixed)
			parsed.last, parsed.hasLast = parseVersion(a.Ecosystem, r.LastAffected)
			ranges = append(ranges, parsed)
		}
		break
	}
	if p.parsed == nil {
		p.parsed = map[string][]parsedRange{}
	}
	p.parsed[v.ID] = ranges
	return ranges
}

// plainVersion: the owner will see a target inside a command, and the text
// comes from the internet.
var plainVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~!-]{0,99}$`)

// candidates returns the possible versions, best first: the same major from
// low to high, then the higher ones.
func (p *plan) candidates(current version) []candidate {
	found, known := []candidate{}, p.known
	// What the directory offers is all that the admin page can install.
	for _, text := range p.offered {
		if v, ok := parseVersion(p.installed.Ecosystem, text); ok && !slices.Contains(p.refused, text) {
			found = append(found, candidate{text, v})
		}
	}
	if len(p.offered) > 0 {
		known = nil
	}
	for _, v := range known {
		for _, r := range p.ranges(v) {
			if !r.hasFixed || r.fixed.compare(current) <= 0 || slices.Contains(p.refused, r.fixedText) {
				continue
			}
			if r.fixed.prerelease() && !current.prerelease() || !plainVersion.MatchString(r.fixedText) {
				continue
			}
			found = append(found, candidate{r.fixedText, r.fixed})
		}
	}
	slices.SortFunc(found, func(a, b candidate) int { return a.version.compare(b.version) })
	// Versions of the same major are below all higher ones, so this is the order.
	return slices.CompactFunc(found, func(a, b candidate) bool { return a.version.compare(b.version) == 0 })
}

// open tells whether version v has the problem, as far as the ranges say.
func (p *plan) open(v version, vuln feeds.Vulnerability) bool {
	for _, r := range p.ranges(vuln) {
		if r.hasFrom && v.compare(r.from) < 0 || r.hasFixed && v.compare(r.fixed) >= 0 || r.hasLast && v.compare(r.last) > 0 {
			continue
		}
		return true
	}
	// Without ranges nothing is known. Asking OSV about the version will tell.
	return false
}

// choose takes the lowest version that solves everything that can be solved. A
// harmless problem without any fix must not hide the fix of an urgent one.
func (p *plan) choose() {
	p.chosen = ""
	current, ok := parseVersion(p.installed.Ecosystem, p.installed.Version)
	if !ok {
		p.finish("", NoteManual)
		return
	}
	candidates := p.candidates(current)
	fewest := len(p.known)
	if fewest == 0 && len(candidates) > 0 { // only outdated
		p.chosen = candidates[0].text
	}
	for _, c := range candidates {
		if left := p.countOpen(c.version); left < fewest {
			fewest, p.chosen = left, c.text
		}
	}
	if p.chosen == "" {
		note := NoteNoFix
		if len(p.refused) > 0 {
			note = NoteManual // there is a version, but not a good one
		}
		p.finish("", note)
	}
}

func (p *plan) countOpen(v version) int {
	count := 0
	for _, vuln := range p.known {
		if p.open(v, vuln) {
			count++
		}
	}
	return count
}

func (p *plan) finish(target string, notes ...string) {
	p.done = true
	p.fix = model.Fix{Current: p.installed.Version, Target: target, Notes: append([]string{}, notes...)}
	if target != "" {
		p.fix.BreakRisk = breakRisk(p.installed.Ecosystem, p.installed.Version, target)
	}
}

// recommend finds a version for every plan. Each round asks OSV about the
// chosen versions of all plans together: a fix can have new problems of its
// own, or can be a release of somebody who stole the account.
func (a *assessor) recommend(ctx context.Context, plans []*plan) (answered bool, err error) {
	slices.SortStableFunc(plans, func(a, b *plan) int { return b.severity.Rank() - a.severity.Rank() })
	answered, dates := true, maxDates
	for range maxRounds {
		waiting := []*plan{}
		for _, p := range plans {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			if !p.done {
				p.choose()
			}
			if !p.done {
				waiting = append(waiting, p)
			}
		}
		if len(waiting) == 0 {
			return answered, nil
		}
		all, err := a.askTargets(ctx, waiting)
		if err != nil {
			return false, err
		}
		answered = answered && all
		for _, p := range waiting {
			if err := a.check(ctx, p, &dates); err != nil {
				return false, err
			}
		}
	}
	for _, p := range plans {
		if !p.done {
			p.finish("", NoteManual)
		}
	}
	return answered, nil
}

func (p *plan) target() model.Package {
	return model.Package{Ecosystem: p.installed.Ecosystem, Name: p.installed.Name, Version: p.chosen}
}

func (a *assessor) askTargets(ctx context.Context, plans []*plan) (bool, error) {
	ask, asked := []model.Package{}, map[model.Package]bool{}
	for _, p := range plans {
		if _, known := a.targets[p.target()]; !known && !asked[p.target()] {
			ask = append(ask, p.target())
			asked[p.target()] = true
		}
	}
	if len(ask) == 0 {
		return true, nil
	}
	results, answered, err := a.packages(ctx, ask)
	if err != nil {
		return false, err
	}
	for i, result := range results {
		a.targets[ask[i]] = result
	}
	return answered, nil
}

// learn adds the problems of a version that was tried. Their fixes are new candidates.
func (p *plan) learn(vulns []feeds.Vulnerability) (news bool) {
	for _, v := range vulns {
		if !slices.ContainsFunc(p.known, func(known feeds.Vulnerability) bool { return known.ID == v.ID }) {
			p.known = append(p.known, v)
			news = true
		}
	}
	return news
}

// check decides about the chosen version. Without a decision the plan goes
// into the next round, where the version is refused or more is known.
func (a *assessor) check(ctx context.Context, p *plan, dates *int) error {
	result := a.targets[p.target()]
	news := p.learn(result.Vulns)
	if slices.ContainsFunc(result.Vulns, func(v feeds.Vulnerability) bool { return v.Malicious }) {
		p.refused = append(p.refused, p.chosen)
		return nil
	}
	if news {
		return nil // choose again: a later version may solve this too
	}
	date := feeds.ReleaseDate{}
	if *dates > 0 {
		*dates--
		var err error
		if date, err = a.data.ReleaseDate(ctx, p.target()); err != nil {
			return err
		}
	}
	if date.Withdrawn {
		p.refused = append(p.refused, p.chosen)
		return nil
	}
	notes := []string{}
	if result.Reason != "" || a.now.Sub(result.CheckedAt) > oldAfter {
		notes = append(notes, NoteUnchecked)
	}
	if len(result.Vulns) > 0 {
		notes = append(notes, NotePartly)
	}
	trusted := date.At.Add(waitForTrust)
	wait := time.Time{}
	switch {
	case !date.Known:
		notes = append(notes, NoteDateUnknown)
	case !a.now.Before(trusted):
	case p.severity == model.Red:
		notes = append(notes, NoteNew)
	default:
		notes, wait = append(notes, NoteWait), trusted
	}
	p.finish(p.chosen, notes...)
	p.fix.WaitUntil = wait
	return nil
}
