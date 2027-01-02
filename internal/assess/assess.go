// Package assess turns hundreds of vulnerabilities into a few clear tasks: one
// finding for each package of a project, with its urgency, the version to
// install and the risk that the update breaks something. What could not be
// checked is part of the result, so that silence never looks like safety.
package assess

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	projectTime = 15 * time.Minute // the first look at a project can need thousands of records
	allTime     = 2 * time.Hour
	oldAfter    = 48 * time.Hour

	// A user can invent many bad projects. Their findings must not fill the memory.
	allFindings     = 10_000
	projectFindings = 500
)

// Databases is what assess needs from internal/feeds. It is an interface so
// that the tests can use invented vulnerabilities.
type Databases interface {
	Packages(ctx context.Context, packages []model.Package) ([]feeds.PackageResult, bool, error)
	OSVUpdated(ctx context.Context) error
	KEV(ctx context.Context) (feeds.KEV, error)
	EPSS(ctx context.Context, cves []string) (map[string]feeds.Probability, error)
	ReleaseDate(ctx context.Context, p model.Package) (feeds.ReleaseDate, error)
	Offered(ctx context.Context, p model.Package) (feeds.Offer, error)
}

// Server is what the collector found.
type Server struct {
	Projects     []model.Project
	Unchecked    []model.Unchecked
	Ports        []model.Port
	Containers   []model.Container
	ProjectsRead bool               // false: the collector gave no list of projects
	NetworkRead  bool               // false: ports or containers may be missing
	NoDocker     bool               // Docker is not there, or is switched off completely
	ClosedPorts  []model.ClosedPort // the owner closed them with the blocker
}

// Report is the result of one check of the packages.
type Report struct {
	At       time.Time       `json:"at"`
	Projects int             `json:"projects"`
	Findings []model.Finding `json:"findings"` // the most urgent first
	Notes    []Note          `json:"notes"`    // what could not be checked

	projectsRead bool
	noDocker     bool
	unchecked    []model.Unchecked
	seen         map[string]seenProject // by project ID
}

// Note is a text key with its parameters, such as "osv_old".
type Note struct {
	Code   string            `json:"code"`
	Params map[string]string `json:"params,omitempty"`
}

// seenProject remembers what was checked, for Covers.
type seenProject struct {
	checked    bool            // false: nothing is known about its packages
	incomplete bool            // the list of packages has gaps
	packages   map[string]bool // by name: false when a version of it was not checked
}

// assessor is the state of one check.
type assessor struct {
	data    Databases
	now     time.Time
	server  Server
	kev     feeds.KEV
	epss    map[string]feeds.Probability
	targets map[model.Package]feeds.PackageResult // recommended versions that were asked before
	oldest  time.Time                             // of the answers of OSV that were used
	skipped map[string]int                        // packages that were not checked, by reason
	gaps    map[string][]string                   // the projects with these packages, by reason
	asked   bool                                  // OSV knows something about at least one package
	report  *Report
}

// Run checks the packages of all projects. The error is only for a broken
// database or a cancelled ctx: other trouble is told in the notes.
func Run(ctx context.Context, data Databases, server Server, now time.Time) (*Report, error) {
	a := &assessor{data: data, now: now, server: server, epss: map[string]feeds.Probability{},
		targets: map[model.Package]feeds.PackageResult{}, oldest: now, skipped: map[string]int{}, gaps: map[string][]string{},
		report: &Report{At: now, Projects: len(server.Projects), Findings: []model.Finding{}, Notes: []Note{},
			projectsRead: server.ProjectsRead, noDocker: server.NoDocker, unchecked: server.Unchecked, seen: map[string]seenProject{}}}
	if !server.ProjectsRead {
		a.note("projects_unknown")
		return a.report, nil
	}
	if len(server.Unchecked) > 0 {
		a.note("projects_incomplete")
	}
	var err error
	if a.kev, err = data.KEV(ctx); err != nil {
		return nil, err
	}
	complete, err := a.projects(ctx)
	if err != nil {
		return nil, err
	}
	if complete && a.asked {
		if err := data.OSVUpdated(ctx); err != nil {
			return nil, err
		}
	}
	a.noteFeeds()
	slices.SortFunc(a.report.Findings, compareFindings)
	return a.report, nil
}

func compareFindings(a, b model.Finding) int {
	return cmp.Or(b.Severity.Rank()-a.Severity.Rank(), cmp.Compare(a.ProjectName, b.ProjectName),
		cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.Fingerprint, b.Fingerprint))
}

// projects checks one project after the other. The small ones come first, and
// each may use an equal part of the time that is left: neither one huge invented
// project nor hundreds of small ones may use up the time of the real ones.
func (a *assessor) projects(ctx context.Context) (complete bool, err error) {
	all, cancel := context.WithTimeout(ctx, allTime)
	defer cancel()
	projects := slices.Clone(a.server.Projects)
	slices.SortStableFunc(projects, func(a, b model.Project) int { return len(a.Packages) - len(b.Packages) })
	complete = true
	end, _ := all.Deadline()
	for i, project := range projects {
		share := time.Until(end) / time.Duration(len(projects)-i)
		limited, cancel := context.WithTimeout(all, min(projectTime, share))
		// Equal parts of what is left, so that projects without problems use nothing.
		most := min(projectFindings, (allFindings-len(a.report.Findings))/(len(projects)-i))
		findings, answered, err := a.project(limited, project, most)
		tooSlow := limited.Err() != nil
		cancel()
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if err != nil && !tooSlow {
			return false, err
		}
		if err != nil {
			a.report.seen[project.ID] = seenProject{}
			a.note("project_slow", "project", project.Name)
			complete = false
			continue
		}
		complete = complete && answered
		a.report.Findings = append(a.report.Findings, findings...)
	}
	return complete, nil
}

// StackNames are the same in every language. One folder can have two of them, and
// without the name a Laravel with a package.json would look not checked at all.
var StackNames = map[string]string{"node": "Node.js", "php": "PHP", "python": "Python", "go": "Go", "ruby": "Ruby", "wordpress": "WordPress"}

// project returns the findings of one project. answered is false when OSV did
// not answer everything.
func (a *assessor) project(ctx context.Context, project model.Project, most int) (findings []model.Finding, answered bool, err error) {
	if project.Source == model.SourceNone {
		a.report.seen[project.ID] = seenProject{}
		a.note("versions_unknown", "project", project.Name, "stack", StackNames[project.Stack])
		return nil, true, nil
	}
	if project.Incomplete {
		a.note("project_incomplete", "project", project.Name, "stack", StackNames[project.Stack])
	}
	if project.Stack == "go" {
		// go.mod names only the oldest Go that may build it, not the one that did.
		a.note("go_stdlib", "project", project.Name)
	}
	results, answered, err := a.packages(ctx, project.Packages)
	if err != nil {
		return nil, false, err
	}
	offered, err := a.askDirectory(ctx, results)
	if err != nil {
		return nil, false, err
	}
	seen := seenProject{checked: true, incomplete: project.Incomplete, packages: map[string]bool{}}
	skipped := map[string]int{}
	plans := []*plan{}
	for _, result := range results {
		name, newer := subjectOf(result.Package), offered.newer[result.Package]
		known, before := seen.packages[name]
		checked := result.Reason == ""
		// Without the directory an outdated one cannot be called solved.
		if len(result.Vulns) == 0 && offered.missing(result.Package.Name) {
			checked = false
		}
		seen.packages[name] = checked && (known || !before)
		if result.Reason != "" {
			skipped[result.Reason]++
			continue
		}
		a.asked = true
		if result.CheckedAt.Before(a.oldest) {
			a.oldest = result.CheckedAt
		}
		if len(result.Vulns) > 0 || len(newer) > 0 {
			plans = append(plans, &plan{installed: result.Package, vulns: result.Vulns, known: slices.Clone(result.Vulns), offered: newer})
		}
	}
	if err := a.askEPSS(ctx, plans); err != nil {
		return nil, false, err
	}
	exposed := exposureOf(project, a.server)
	for _, p := range plans {
		if len(p.vulns) > 0 {
			a.judge(p, project, exposed)
		} else {
			p.severity, p.reasons = model.Grey, []string{ReasonOutdated}
		}
	}
	targetsAnswered, err := a.recommend(ctx, plans)
	if err != nil && ctx.Err() != nil {
		// The time is over, but how urgent it is, is known already.
		for _, p := range plans {
			if !p.done {
				p.finish("", NoteManual)
			}
		}
		targetsAnswered, err = false, nil
	}
	if err != nil {
		return nil, false, err
	}
	findings = makeFindings(project, plans)
	slices.SortFunc(findings, compareFindings)
	if len(findings) > most {
		a.note("findings_cut", "project", project.Name, "count", strconv.Itoa(len(findings)-most))
		for _, f := range findings[most:] {
			seen.packages[f.Subject] = false // it is not solved
		}
		findings = slices.Clone(findings[:most]) // lets go of the rest
	}
	if project.Stack == "wordpress" {
		a.noteDirectory(project.Name, offered)
	}
	// Only now: nothing of a project that took too long may be counted.
	a.report.seen[project.ID] = seen
	for reason, count := range skipped {
		a.skipped[reason] += count
		if !slices.Contains(a.gaps[reason], project.Name) {
			a.gaps[reason] = append(a.gaps[reason], project.Name)
		}
	}
	return findings, answered && targetsAnswered, nil
}

// makeFindings joins the versions of the same package.
func makeFindings(project model.Project, plans []*plan) []model.Finding {
	byName := map[string][]*plan{}
	for _, p := range plans {
		byName[subjectOf(p.installed)] = append(byName[subjectOf(p.installed)], p)
	}
	findings := []model.Finding{}
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		findings = append(findings, makeFinding(project, name, byName[name]))
	}
	return findings
}

func makeFinding(project model.Project, name string, plans []*plan) model.Finding {
	slices.SortFunc(plans, func(a, b *plan) int {
		return compareTexts(a.installed.Ecosystem, a.installed.Version, b.installed.Version)
	})
	f := model.Finding{
		Fingerprint: model.Fingerprint(model.KindPackage, project.ID, name),
		Kind:        model.KindPackage, ProjectID: project.ID, Subject: name,
		ProjectName: project.Name, Path: project.Path, OnlyRunning: project.OnlyRunning, Owner: project.Owner,
		Stack: project.Stack, Manager: project.Manager, Fixes: []model.Fix{},
	}
	if project.ContainerID != "" {
		f.Container = project.Name
	}
	reasons, ids, current, targets, indirect := map[string]bool{}, []string{}, []string{}, []string{}, true
	for _, p := range plans {
		if p.severity.Rank() > f.Severity.Rank() {
			f.Severity = p.severity
		}
	}
	for _, p := range plans {
		if p.severity == f.Severity { // a harmless copy explains nothing about the urgent one
			for _, reason := range p.reasons {
				reasons[reason] = true
			}
			f.CWEs, f.Summary = append(f.CWEs, p.cwes...), cmp.Or(f.Summary, p.summary)
		}
		for _, v := range p.vulns {
			ids = append(ids, v.ID)
		}
		current = append(current, p.installed.Version)
		if p.fix.Target != "" && !slices.Contains(targets, p.fix.Target) {
			targets = append(targets, p.fix.Target)
		}
		if riskRank(p.fix.BreakRisk) > riskRank(f.BreakRisk) {
			f.BreakRisk = p.fix.BreakRisk
		}
		indirect = indirect && p.installed.Indirect
		f.Fixes = append(f.Fixes, p.fix)
	}
	if indirect {
		reasons[ReasonIndirect] = true
	}
	if project.Source == model.SourceLock {
		reasons[ReasonLockOnly] = true
	}
	slices.Sort(f.CWEs)
	f.CWEs = slices.Compact(f.CWEs)
	slices.Sort(ids)
	f.VulnIDs = slices.Compact(ids)
	f.Current, f.Target = strings.Join(current, ", "), strings.Join(targets, ", ")
	f.Reasons = sortReasons(reasons)
	return f
}

func riskRank(risk string) int { return slices.Index([]string{"low", "medium", "high"}, risk) }

func (a *assessor) note(code string, params ...string) {
	note := Note{Code: code}
	for i := 0; i+1 < len(params); i += 2 {
		if note.Params == nil {
			note.Params = map[string]string{}
		}
		note.Params[params[i]] = params[i+1]
	}
	a.report.Notes = append(a.report.Notes, note)
}

// noteFeeds puts its notes before those of single projects. Telegram shows only
// the first ones, and any user of the server can add broken projects.
func (a *assessor) noteFeeds() {
	ofProjects := a.report.Notes
	a.report.Notes = []Note{}
	defer func() { a.report.Notes = append(a.report.Notes, ofProjects...) }()
	for _, reason := range slices.Sorted(maps.Keys(a.skipped)) {
		names := a.gaps[reason]
		if len(names) > 3 {
			names = append(slices.Clone(names[:3]), "…")
		}
		a.note("packages_"+reason, "count", strconv.Itoa(a.skipped[reason]), "projects", strings.Join(names, ", "))
	}
	if age := a.now.Sub(a.oldest); age > oldAfter {
		a.note("osv_old", "days", days(age))
	}
	if a.kev.CheckedAt.IsZero() {
		a.note("kev_unknown")
	} else if age := a.now.Sub(a.kev.CheckedAt); age > oldAfter {
		a.note("kev_old", "days", days(age))
	}
	oldest := time.Duration(0)
	for _, probability := range a.epss {
		if probability.CheckedAt.IsZero() { // never asked with success: a likely attack may look minor
			a.note("epss_unknown")
			break
		}
		if age := a.now.Sub(probability.CheckedAt); age > oldAfter && age > oldest {
			oldest = age
		}
	}
	if oldest > 0 {
		a.note("epss_old", "days", days(oldest))
	}
	if !a.server.NetworkRead {
		a.note("network_unknown")
	}
}

func days(age time.Duration) string { return strconv.Itoa(int(age / (24 * time.Hour))) }

// Covers tells whether an older finding would be in this report if it still
// existed. Only then its absence means that it is solved.
func (r *Report) Covers(f model.Finding) bool {
	if f.Kind != model.KindPackage || !r.projectsRead {
		return false
	}
	project, ok := r.seen[f.ProjectID]
	if !ok {
		// A project that is found by its process only, or in a container, is also
		// gone when that was just stopped. Better a solved finding that stays open.
		return !f.OnlyRunning && !(f.Container != "" && r.noDocker) && !r.mayHide(f)
	}
	checked, present := project.packages[f.Subject]
	if present {
		return checked
	}
	return project.checked && !project.incomplete
}

// mayHide tells whether the project of f can be in a place that was not checked.
func (r *Report) mayHide(f model.Finding) bool {
	return slices.ContainsFunc(r.unchecked, func(place model.Unchecked) bool {
		if place.Container != f.Container && !(place.Container == model.EveryContainer && f.Container != "") {
			return false
		}
		folder := strings.TrimRight(place.Path, "/")
		return f.Path == "" || f.Path == folder || strings.HasPrefix(f.Path, folder+"/")
	})
}

// Score is 100 for a server without problems. One red finding keeps it at 40
// or below, however good the rest is. Grey findings do not count.
func Score(red, yellow int) int {
	score := max(0, 100-30*red-min(40, 5*yellow))
	if red > 0 {
		score = min(score, 40)
	}
	return score
}
