package assess

// OSV cannot tell which versions of WordPress, its plugins and themes have a
// problem: it is asked for all of a package, and the ranges are compared here.
// Their newest versions come from the directory of wordpress.org.

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func isWordPress(ecosystem string) bool { return strings.HasPrefix(ecosystem, "WordPress:") }

// packages asks OSV and leaves out the problems of other WordPress versions.
func (a *assessor) packages(ctx context.Context, ask []model.Package) ([]feeds.PackageResult, bool, error) {
	results, answered, err := a.data.Packages(ctx, ask)
	for i := range results {
		if isWordPress(results[i].Package.Ecosystem) && results[i].Reason == "" {
			keepAffecting(&results[i])
		}
	}
	return results, answered, err
}

// keepAffecting drops the other versions' problems. When nothing is left but
// something could not be compared, the package counts as not checked.
func keepAffecting(r *feeds.PackageResult) {
	kept, unclear := []feeds.Vulnerability{}, false
	for _, v := range r.Vulns {
		yes, sure := affects(r.Package, v)
		if yes {
			kept = append(kept, v)
		}
		unclear = unclear || !yes && !sure
	}
	r.Vulns = kept
	if unclear && len(kept) == 0 {
		r.Reason = feeds.ReasonUncomparable
	}
}

// affects tells whether the version has the problem. sure is false when the
// record has no range, or one that cannot be read, that could include it.
func affects(p model.Package, v feeds.Vulnerability) (yes, sure bool) {
	current, ok := parseVersion(p.Ecosystem, p.Version)
	if !ok {
		return false, false
	}
	read, unread := false, false
	for _, a := range v.Affected {
		if a.Ecosystem != p.Ecosystem || !strings.EqualFold(a.Name, p.Name) {
			continue
		}
		for _, r := range a.Ranges {
			from, hasFrom, ok1 := bound(p.Ecosystem, r.Introduced)
			fixed, hasFixed, ok2 := bound(p.Ecosystem, r.Fixed)
			last, hasLast, ok3 := bound(p.Ecosystem, r.LastAffected)
			if !ok1 || !ok2 || !ok3 || !hasFrom && !hasFixed && !hasLast {
				unread = true
				continue
			}
			read = true
			if !(hasFrom && current.compare(from) < 0 || hasFixed && current.compare(fixed) >= 0 || hasLast && current.compare(last) > 0) {
				return true, true
			}
		}
	}
	return false, read && !unread
}

// bound reads one end of a range. ok is false when it is there but unreadable.
func bound(ecosystem, text string) (v version, present, ok bool) {
	if text == "" {
		return version{}, false, true
	}
	v, ok = parseVersion(ecosystem, text)
	return v, ok, ok
}

// directory is what wordpress.org offers for the packages of one project.
type directory struct {
	newer             map[model.Package][]string // versions above the installed one
	unlisted, unknown []string                   // names
}

func (a *assessor) askDirectory(ctx context.Context, results []feeds.PackageResult) (directory, error) {
	found := directory{newer: map[model.Package][]string{}}
	for _, result := range results {
		p := result.Package
		if !isWordPress(p.Ecosystem) || result.Reason == feeds.ReasonPrivate {
			continue
		}
		offer, err := a.data.Offered(ctx, p)
		if err != nil {
			return found, err
		}
		current, ok := parseVersion(p.Ecosystem, p.Version)
		switch {
		case !offer.Known:
			found.unknown = append(found.unknown, p.Name)
		case len(offer.Versions) == 0:
			found.unlisted = append(found.unlisted, p.Name)
		case ok:
			for _, text := range offer.Versions {
				if v, ok := parseVersion(p.Ecosystem, text); ok && v.compare(current) > 0 {
					found.newer[p] = append(found.newer[p], text)
				}
			}
		}
	}
	return found, nil
}

// missing tells that it is not known whether the package is outdated.
func (d directory) missing(name string) bool {
	return slices.Contains(d.unknown, name) || slices.Contains(d.unlisted, name)
}

func (a *assessor) noteDirectory(project string, d directory) {
	// OSV has hardly anything about plugins before 2022.
	a.note("wp_old_data", "project", project)
	for code, names := range map[string][]string{"wp_not_listed": d.unlisted, "wp_newest_unknown": d.unknown} {
		if len(names) == 0 {
			continue
		}
		count := strconv.Itoa(len(names))
		slices.Sort(names)
		if len(names) > 3 {
			names = append(names[:3:3], "…")
		}
		a.note(code, "project", project, "count", count, "names", strings.Join(names, ", "))
	}
}

// subjectOf is the name in a finding. A theme and a plugin can have the same
// slug, and must not become one finding.
func subjectOf(p model.Package) string {
	if p.Ecosystem == "WordPress:Theme" {
		return "themes/" + p.Name
	}
	return p.Name
}
