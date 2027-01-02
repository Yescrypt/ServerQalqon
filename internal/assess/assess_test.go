package assess

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

var testNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

const (
	vectorRemote = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" // 9.8
	vectorLogin  = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H" // 9.9
	vectorHigh   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" // 7.5
)

// fakeData is OSV and the others with invented content.
type fakeData struct {
	vulns   map[string][]feeds.Vulnerability // by "name@version"
	reasons map[string]string
	kev     map[string]bool
	epss    map[string]float64
	epssAt  time.Time                    // zero: the source never answered
	dates   map[string]feeds.ReleaseDate // unknown versions are old
	offers  map[string]feeds.Offer       // of WordPress, by name
	offline bool
	age     time.Duration // of the saved answers
	longest time.Duration // that a project may use
	slowAt  string        // "name@version" whose answer takes longer than there is time
	slow    string        // name of a package that never gets an answer

	updated  bool
	askedCVE []string
	asked    []string
}

func (d *fakeData) Packages(ctx context.Context, packages []model.Package) ([]feeds.PackageResult, bool, error) {
	if end, ok := ctx.Deadline(); ok {
		d.longest = max(d.longest, time.Until(end))
	}
	results := []feeds.PackageResult{}
	for _, p := range packages {
		if p.Name == d.slow {
			return nil, false, context.DeadlineExceeded
		}
		key := p.Name + "@" + p.Version
		if key == d.slowAt {
			<-ctx.Done()
			return nil, false, ctx.Err()
		}
		d.asked = append(d.asked, key)
		r := feeds.PackageResult{Package: p, Reason: d.reasons[key]}
		if r.Reason == "" {
			r.Vulns, r.CheckedAt = d.vulns[key], testNow.Add(-d.age)
		}
		results = append(results, r)
	}
	return results, !d.offline, ctx.Err()
}

func (d *fakeData) OSVUpdated(context.Context) error { d.updated = true; return nil }

func (d *fakeData) KEV(context.Context) (feeds.KEV, error) {
	list := feeds.KEV{CVEs: map[string]feeds.Exploited{}}
	if !d.offline {
		list.CheckedAt = testNow.Add(-d.age)
	}
	for cve := range d.kev {
		list.CVEs[cve] = feeds.Exploited{}
	}
	return list, nil
}

func (d *fakeData) EPSS(_ context.Context, cves []string) (map[string]feeds.Probability, error) {
	d.askedCVE = append(d.askedCVE, cves...)
	found := map[string]feeds.Probability{}
	for _, cve := range cves {
		value, known := d.epss[cve]
		found[cve] = feeds.Probability{Known: known, Value: value, CheckedAt: d.epssAt}
	}
	return found, nil
}

func (d *fakeData) Offered(_ context.Context, p model.Package) (feeds.Offer, error) {
	return d.offers[p.Name], nil
}

func (d *fakeData) ReleaseDate(_ context.Context, p model.Package) (feeds.ReleaseDate, error) {
	if date, ok := d.dates[p.Name+"@"+p.Version]; ok {
		return date, nil
	}
	return feeds.ReleaseDate{Known: true, At: testNow.AddDate(-1, 0, 0)}, nil
}

// vuln makes a vulnerability of the npm package "p". The first range begins at
// 0, every other one at the start of the minor version that it is fixed in.
func vuln(id string, change func(*feeds.Vulnerability), fixed ...string) feeds.Vulnerability {
	v := feeds.Vulnerability{ID: id, CVEs: []string{"CVE-2026-" + id}, Severity: "high", Complete: true}
	a := feeds.Affected{Ecosystem: "npm", Name: "p"}
	for i, f := range fixed {
		from := "0"
		if i > 0 {
			from = f[:strings.LastIndex(f, ".")] + ".0"
		}
		a.Ranges = append(a.Ranges, feeds.Range{Introduced: from, Fixed: f})
	}
	if len(fixed) == 0 {
		a.Ranges = []feeds.Range{{Introduced: "0"}}
	}
	v.Affected = []feeds.Affected{a}
	if change != nil {
		change(&v)
	}
	return v
}

func critical(v *feeds.Vulnerability) { v.Severity, v.CVSS = "critical", []string{vectorRemote} }
func minor(v *feeds.Vulnerability)    { v.Severity = "low" }
func malicious(v *feeds.Vulnerability) {
	v.ID, v.Malicious, v.Severity, v.CVEs = "MAL-"+v.ID, true, "", nil
}

func npm(version string) model.Package {
	return model.Package{Ecosystem: "npm", Name: "p", Version: version}
}

func project(packages ...model.Package) model.Project {
	return model.Project{ID: "id", Name: "shop", Path: "/srv/shop", Stack: "node", Source: model.SourceInstalled,
		Running: "yes", Packages: packages}
}

// open is a server with nginx in front.
func open(projects ...model.Project) Server {
	return Server{Projects: projects, ProjectsRead: true, NetworkRead: true,
		Ports: []model.Port{{Proto: "tcp", Address: "0.0.0.0", Port: 443, Process: "nginx"}}}
}

func check(t *testing.T, data *fakeData, server Server) *Report {
	t.Helper()
	report, err := Run(t.Context(), data, server, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func one(t *testing.T, data *fakeData, server Server) model.Finding {
	t.Helper()
	report := check(t, data, server)
	if len(report.Findings) != 1 {
		t.Fatalf("%d findings: %+v", len(report.Findings), report.Findings)
	}
	return report.Findings[0]
}

func TestSeverity(t *testing.T) {
	kev := func(v *feeds.Vulnerability) { v.Severity, v.CVEs = "low", []string{"CVE-1"} }
	set := func(change func(*model.Project)) func(*Server) {
		return func(s *Server) { change(&s.Projects[0]) }
	}
	dev := set(func(p *model.Project) { p.Packages[0].Dev = true })
	stopped := set(func(p *model.Project) { p.Running = "no" })
	unknown := set(func(p *model.Project) { p.Running = "unknown" })
	closed := func(s *Server) { s.Ports = nil }
	port := func(p model.Port) func(*Server) { return func(s *Server) { s.Ports = []model.Port{p} } }
	container := func(id string, p model.PublishedPort) func(*Server) {
		return func(s *Server) {
			s.Ports, s.Containers = nil, []model.Container{{ID: id, Ports: []model.PublishedPort{p}}}
			s.Projects[0].ContainerID = "own"
		}
	}
	cases := map[string]struct {
		vuln    func(*feeds.Vulnerability)
		server  func(*Server)
		want    model.Severity
		reasons string
	}{
		"malicious":              {malicious, nil, model.Red, "malicious"},
		"malicious, dev":         {malicious, dev, model.Red, "malicious"},
		"malicious, stopped":     {malicious, stopped, model.Red, "malicious"},
		"kev":                    {kev, nil, model.Red, "kev"},
		"kev, not open":          {kev, closed, model.Red, "kev"},
		"kev, state unknown":     {kev, unknown, model.Red, "kev"},
		"kev, stopped":           {kev, stopped, model.Yellow, "kev not_running"},
		"kev, dev":               {kev, dev, model.Grey, "kev dev"},
		"kev only in the text":   {func(v *feeds.Vulnerability) { v.CVEs, v.Mentioned = nil, []string{"CVE-1"} }, nil, model.Red, "kev"},
		"critical":               {critical, nil, model.Red, "critical_remote"},
		"critical by score only": {func(v *feeds.Vulnerability) { v.Severity, v.CVSS = "", []string{vectorRemote} }, nil, model.Red, "critical_remote"},
		"critical, version 4": {func(v *feeds.Vulnerability) {
			v.Severity, v.CVSS = "critical", []string{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}
		}, nil, model.Red, "critical_remote"},
		"critical, dev":             {critical, dev, model.Grey, "critical_remote dev"},
		"critical, stopped":         {critical, stopped, model.Yellow, "critical_remote not_running"},
		"critical, state unknown":   {critical, unknown, model.Red, "critical_remote"},
		"critical, login needed":    {func(v *feeds.Vulnerability) { v.Severity, v.CVSS = "critical", []string{vectorLogin} }, nil, model.Yellow, "critical"},
		"critical, no vector":       {func(v *feeds.Vulnerability) { v.Severity = "critical" }, nil, model.Yellow, "critical"},
		"critical, not open":        {critical, closed, model.Yellow, "critical"},
		"critical, only local":      {critical, port(model.Port{Proto: "tcp", Address: "127.0.0.1", Port: 80, Process: "nginx"}), model.Yellow, "critical"},
		"critical, only SSH":        {critical, port(model.Port{Proto: "tcp6", Address: "::", Port: 22, Process: "sshd"}), model.Yellow, "critical"},
		"critical, SSH by systemd":  {critical, port(model.Port{Proto: "tcp6", Address: "::", Port: 22, Process: "systemd"}), model.Yellow, "critical"},
		"critical, app by systemd":  {critical, port(model.Port{Proto: "tcp6", Address: "::", Port: 8080, Process: "systemd"}), model.Red, "critical_remote exposure_unknown"},
		"critical, some listener":   {critical, port(model.Port{Proto: "tcp6", Address: "::", Port: 3000, Process: "node"}), model.Red, "critical_remote exposure_unknown"},
		"critical, ports unknown":   {critical, func(s *Server) { s.Ports, s.NetworkRead = nil, false }, model.Red, "critical_remote exposure_unknown"},
		"critical, own container":   {critical, container("own", model.PublishedPort{HostAddress: "0.0.0.0", HostPort: 8080}), model.Red, "critical_remote"},
		"critical, own local port":  {critical, container("own", model.PublishedPort{HostAddress: "127.0.0.1", HostPort: 8080}), model.Yellow, "critical"},
		"critical, proxy container": {critical, container("other", model.PublishedPort{HostAddress: "::", HostPort: 443}), model.Red, "critical_remote"},
		"critical, other container": {critical, container("other", model.PublishedPort{HostAddress: "::", HostPort: 8080}), model.Red, "critical_remote exposure_unknown"},
		"high":                      {nil, nil, model.Yellow, "high"},
		"critical, score 9.0": {func(v *feeds.Vulnerability) {
			v.Severity, v.CVSS = "", []string{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"}
		}, nil, model.Red, "critical_remote"},
		"high, score 7.0": {func(v *feeds.Vulnerability) {
			v.Severity, v.CVSS = "", []string{"CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"}
		}, nil, model.Yellow, "high"},
		"high by score":              {func(v *feeds.Vulnerability) { v.Severity, v.CVSS = "moderate", []string{vectorHigh} }, nil, model.Yellow, "high"},
		"high, stopped":              {nil, stopped, model.Yellow, "high"},
		"high, dev":                  {nil, dev, model.Grey, "high dev"},
		"low, likely to be attacked": {func(v *feeds.Vulnerability) { v.Severity, v.CVEs = "low", []string{"CVE-2"} }, nil, model.Yellow, "epss"},
		"low, unlikely":              {func(v *feeds.Vulnerability) { v.Severity, v.CVEs = "low", []string{"CVE-3"} }, nil, model.Grey, "minor"},
		"high, unlikely":             {func(v *feeds.Vulnerability) { v.CVEs = []string{"CVE-3"} }, nil, model.Yellow, "high"},
		"low":                        {minor, nil, model.Grey, "minor"},
		"no severity":                {func(v *feeds.Vulnerability) { v.Severity = "" }, nil, model.Yellow, "unknown_severity"},
		"strange severity":           {func(v *feeds.Vulnerability) { v.Severity = "?" }, nil, model.Yellow, "unknown_severity"},
		"details missing":            {func(v *feeds.Vulnerability) { v.Severity, v.Complete = "low", false }, nil, model.Yellow, "unknown_severity"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			data := &fakeData{vulns: map[string][]feeds.Vulnerability{"p@1.0.0": {vuln("1", c.vuln, "1.0.1")}},
				kev: map[string]bool{"CVE-1": true}, epss: map[string]float64{"CVE-2": 0.5, "CVE-3": 0.49}}
			server := open(project(npm("1.0.0")))
			if c.server != nil {
				c.server(&server)
			}
			if f := one(t, data, server); f.Severity != c.want || strings.Join(f.Reasons, " ") != c.reasons {
				t.Errorf("%s %v, want %s %s", f.Severity, f.Reasons, c.want, c.reasons)
			}
		})
	}
}

func TestOneFindingPerPackage(t *testing.T) {
	many := []feeds.Vulnerability{vuln("0", critical, "1.0.9")}
	for i := range 39 {
		many = append(many, vuln(fmt.Sprint(i+1), nil, "1.0.1"))
	}
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{"p@1.0.0": many, "p@2.0.0": {vuln("x", minor, "2.0.1")}}}
	p := project(npm("2.0.0"), npm("1.0.0"), npm("3.0.0"))
	p.ContainerID, p.Source = "c", model.SourceLock
	p.Packages[0].Indirect, p.Packages[1].Indirect = true, true
	f := one(t, data, open(p))
	if len(f.VulnIDs) != 41 || f.Current != "1.0.0, 2.0.0" || f.Target != "1.0.9, 2.0.1" || f.BreakRisk != "low" || len(f.Fixes) != 2 {
		t.Errorf("%+v", f)
	}
	if !slices.Equal(f.Reasons, []string{"critical_remote", "indirect", "lock_only"}) || f.Severity != model.Red {
		t.Errorf("%v %v", f.Severity, f.Reasons)
	}
	if f.Subject != "p" || f.ProjectID != "id" || f.Container != "shop" || f.Path != "/srv/shop" ||
		f.Fingerprint != model.Fingerprint("package", "id", "p") {
		t.Errorf("%+v", f)
	}
}

// One harmless copy for development must not hide the one that runs.
func TestDevAndNormalVersion(t *testing.T) {
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{
		"p@1.0.0": {vuln("1", critical, "1.0.1")}, "p@2.0.0": {vuln("2", critical, "2.0.1")}}}
	p := project(npm("1.0.0"), npm("2.0.0"))
	p.Packages[0].Dev = true
	if f := one(t, data, open(p)); f.Severity != model.Red || slices.Contains(f.Reasons, "dev") {
		t.Errorf("%v %v", f.Severity, f.Reasons)
	}
}

func TestTarget(t *testing.T) {
	yesterday := feeds.ReleaseDate{Known: true, At: testNow.Add(-24 * time.Hour)}
	cases := map[string]struct {
		current string
		vulns   map[string][]feeds.Vulnerability // the installed version is the key ""
		dates   map[string]feeds.ReleaseDate
		reasons map[string]string
		target  string
		risk    string
		notes   string
	}{
		"same major":          {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8", "4.2.3", "5.0.1")}}, nil, nil, "4.0.8", "low", ""},
		"closes all":          {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8"), vuln("2", nil, "4.2.0")}}, nil, nil, "4.2.0", "medium", ""},
		"numbers, not text":   {"9.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "9.9.0"), vuln("2", nil, "9.10.0")}}, nil, nil, "9.10.0", "medium", ""},
		"only the next major": {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8"), vuln("2", nil, "5.1.0", "6.0.1")}}, nil, nil, "5.1.0", "high", ""},
		"below 1.0":           {"0.4.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "0.5.0")}}, nil, nil, "0.5.0", "high", ""},
		"older fix":           {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "3.9.0")}}, nil, nil, "", "", "no_fix"},
		"no fix":              {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil)}}, nil, nil, "", "", "no_fix"},
		"one has no fix": {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", critical, "4.0.8"), vuln("2", minor)}, "4.0.8": {vuln("2", minor)}},
			nil, nil, "4.0.8", "low", "partly_fixed"},
		"no release candidate":     {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8-rc.1", "4.1.0")}}, nil, nil, "4.1.0", "medium", ""},
		"from a release candidate": {"4.0.0-rc.1", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.0-rc.2")}}, nil, nil, "4.0.0-rc.2", "", ""},
		"the fix is malicious": {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8", "4.1.3")}, "4.0.8": {vuln("2", func(v *feeds.Vulnerability) {
			malicious(v)
			v.Affected[0].Ranges = []feeds.Range{{Introduced: "4.0.8", LastAffected: "4.0.8"}}
		})}}, nil, nil, "4.1.3", "medium", ""},
		"only fix is malicious":    {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8")}, "4.0.8": {vuln("2", malicious)}}, nil, nil, "", "", "check_manually"},
		"the fix is vulnerable":    {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8")}, "4.0.8": {vuln("2", nil, "4.0.10")}}, nil, nil, "4.0.10", "low", ""},
		"withdrawn":                {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8", "4.1.3")}}, map[string]feeds.ReleaseDate{"p@4.0.8": {Known: true, Withdrawn: true}}, nil, "4.1.3", "medium", ""},
		"yesterday":                {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8")}}, map[string]feeds.ReleaseDate{"p@4.0.8": yesterday}, nil, "4.0.8", "low", "target_wait"},
		"yesterday, urgent":        {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", critical, "4.0.8")}}, map[string]feeds.ReleaseDate{"p@4.0.8": yesterday}, nil, "4.0.8", "low", "target_new"},
		"three days ago":           {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8")}}, map[string]feeds.ReleaseDate{"p@4.0.8": {Known: true, At: testNow.Add(-72 * time.Hour)}}, nil, "4.0.8", "low", ""},
		"date unknown":             {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8")}}, map[string]feeds.ReleaseDate{"p@4.0.8": {}}, nil, "4.0.8", "low", "target_date_unknown"},
		"target cannot be checked": {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8")}}, nil, map[string]string{"p@4.0.8": "unavailable"}, "4.0.8", "low", "target_unchecked"},
		"unreadable own version":   {"4.x", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8")}}, nil, nil, "", "", "check_manually"},
		"the last bad version is bad": {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", func(v *feeds.Vulnerability) {
			v.Affected[0].Ranges = []feeds.Range{{Introduced: "0", Fixed: "4.0.10"}, {Introduced: "4.0.11", Fixed: "4.0.12"}}
		}), vuln("2", func(v *feeds.Vulnerability) {
			v.Affected[0].Ranges = []feeds.Range{{Introduced: "0", LastAffected: "4.0.10"}}
		})}}, nil, nil, "4.0.12", "low", ""},
		"last bad version is known": {"4.0.0", map[string][]feeds.Vulnerability{"": {vuln("1", nil, "4.0.8"), vuln("3", nil, "4.0.12"), vuln("2", func(v *feeds.Vulnerability) {
			v.Affected[0].Ranges = []feeds.Range{{Introduced: "0", LastAffected: "4.0.10"}}
		})}}, nil, nil, "4.0.12", "low", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			data := &fakeData{vulns: map[string][]feeds.Vulnerability{}, dates: c.dates, reasons: c.reasons}
			for version, vulns := range c.vulns {
				if version == "" {
					version = c.current
				}
				data.vulns["p@"+version] = vulns
			}
			f := one(t, data, open(project(npm(c.current))))
			fix := f.Fixes[0]
			if f.Target != c.target || fix.Target != c.target || strings.Join(fix.Notes, " ") != c.notes {
				t.Errorf("target %q, notes %v", f.Target, fix.Notes)
			}
			if c.risk != "" && f.BreakRisk != c.risk || c.target == "" && f.BreakRisk != "" {
				t.Errorf("risk %q", f.BreakRisk)
			}
			if wait := testNow.Add(48 * time.Hour); (c.notes == "target_wait") != fix.WaitUntil.Equal(wait) {
				t.Errorf("wait until %v", fix.WaitUntil)
			}
		})
	}
}

func TestTargetNeverEnds(t *testing.T) {
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{}}
	for i := range 50 {
		data.vulns[fmt.Sprintf("p@1.0.%d", i)] = []feeds.Vulnerability{vuln(fmt.Sprint(i), nil, fmt.Sprintf("1.0.%d", i+1))}
	}
	f := one(t, data, open(project(npm("1.0.0"))))
	if f.Target != "" || f.Fixes[0].Notes[0] != NoteManual || len(data.asked) > maxRounds+1 {
		t.Errorf("%+v after %d questions", f, len(data.asked))
	}
}

func TestNotesAndCovers(t *testing.T) {
	data := &fakeData{reasons: map[string]string{"q@1.0.0": "private"}, slow: "slow"}
	broken := model.Project{ID: "broken", Name: "broken", Stack: "node", Path: "/srv/broken"}
	slow := project(model.Package{Ecosystem: "npm", Name: "slow", Version: "1.0.0"})
	slow.ID, slow.Name = "slow", "slow"
	gaps := project(npm("1.0.0"))
	gaps.ID, gaps.Incomplete = "gaps", true
	server := open(project(npm("1.0.0"), model.Package{Ecosystem: "npm", Name: "q", Version: "1.0.0"}), broken, slow, gaps)
	server.Unchecked = []model.Unchecked{{Path: "/opt/secret"}, {Container: "web", Path: "/"}}
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(time.Hour))
	defer cancel()
	report, err := Run(expired, data, server, testNow)
	if !errors.Is(err, context.DeadlineExceeded) { // not our limit: a real error
		t.Fatalf("%v %v", report, err)
	}

	data.slow, server.Projects = "", slices.Delete(server.Projects, 2, 3)
	report = check(t, data, server)
	codes := []string{}
	for _, note := range report.Notes {
		codes = append(codes, note.Code)
		if (note.Code == "versions_unknown" || note.Code == "project_incomplete") && note.Params["stack"] != "Node.js" {
			t.Errorf("no technology in %+v", note)
		}
	}
	for _, want := range []string{"projects_incomplete", "versions_unknown", "project_incomplete", "packages_private"} {
		if !slices.Contains(codes, want) {
			t.Errorf("%s is missing in %v", want, codes)
		}
	}
	cases := []struct {
		name string
		f    model.Finding
		want bool
	}{
		{"solved", model.Finding{ProjectID: "id", Subject: "p"}, true},
		{"removed package", model.Finding{ProjectID: "id", Subject: "gone"}, true},
		{"private package", model.Finding{ProjectID: "id", Subject: "q"}, false},
		{"versions unknown", model.Finding{ProjectID: "broken", Subject: "p"}, false},
		{"gaps, updated", model.Finding{ProjectID: "gaps", Subject: "p"}, true},
		{"gaps, missing", model.Finding{ProjectID: "gaps", Subject: "gone"}, false},
		{"deleted project", model.Finding{ProjectID: "x", Path: "/opt/secrets"}, true},
		{"hidden project", model.Finding{ProjectID: "x", Path: "/opt/secret/app"}, false},
		{"hidden itself", model.Finding{ProjectID: "x", Path: "/opt/secret"}, false},
		{"unknown path", model.Finding{ProjectID: "x"}, false},
		{"stopped container", model.Finding{ProjectID: "x", Container: "web", Path: "/app"}, false},
		{"deleted container", model.Finding{ProjectID: "x", Container: "old", Path: "/app"}, true},
		{"found by its process", model.Finding{ProjectID: "x", Path: "/data/app", OnlyRunning: true}, false},
		{"found by its process, solved", model.Finding{ProjectID: "id", Subject: "p", OnlyRunning: true}, true},
		{"another kind", model.Finding{Kind: "port", ProjectID: "id", Subject: "p"}, false},
	}
	for _, c := range cases {
		if c.f.Kind == "" {
			c.f.Kind = model.KindPackage
		}
		if got := report.Covers(c.f); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	report.unchecked = []model.Unchecked{{Container: "*", Path: "/"}}
	if report.Covers(model.Finding{Kind: "package", ProjectID: "x", Container: "old", Path: "/app"}) ||
		!report.Covers(model.Finding{Kind: "package", ProjectID: "x", Path: "/app"}) {
		t.Error("all containers")
	}
	report.unchecked, report.noDocker = nil, true
	if report.Covers(model.Finding{Kind: "package", ProjectID: "x", Container: "old", Path: "/app"}) ||
		!report.Covers(model.Finding{Kind: "package", ProjectID: "x", Path: "/app"}) {
		t.Error("no Docker")
	}
}

// Many findings of invented projects must not fill the memory, and those that
// are left out are not solved.
func TestTooManyFindings(t *testing.T) {
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{}}
	p := project()
	for i := range projectFindings + 100 {
		name, change := fmt.Sprintf("p%04d", i), minor
		if i == projectFindings+50 {
			change = critical
		}
		data.vulns[name+"@1.0.0"] = []feeds.Vulnerability{vuln("1", change)}
		p.Packages = append(p.Packages, model.Package{Ecosystem: "npm", Name: name, Version: "1.0.0"})
	}
	data.epssAt = testNow
	report := check(t, data, open(p))
	if len(report.Findings) != projectFindings || report.Findings[0].Severity != model.Red {
		t.Errorf("%d findings", len(report.Findings))
	}
	if len(report.Notes) != 1 || report.Notes[0].Code != "findings_cut" || report.Notes[0].Params["count"] != "100" {
		t.Errorf("%+v", report.Notes)
	}
	if last := fmt.Sprintf("p%04d", projectFindings+99); report.Covers(model.Finding{Kind: "package", ProjectID: "id", Subject: last}) {
		t.Error("a finding that was left out would be solved")
	}

	projects := []model.Project{}
	for i := range 400 {
		p.ID, p.Name = fmt.Sprint(i), fmt.Sprint(i)
		projects = append(projects, p)
	}
	if report = check(t, data, open(projects...)); len(report.Findings) != allFindings {
		t.Errorf("%d findings in all", len(report.Findings))
	}
}

// Projects without problems must not shrink the limit of the others.
func TestEmptyProjectsUseNoFindings(t *testing.T) {
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{}}
	real := project()
	for i := range 300 {
		name := fmt.Sprint("p", i)
		data.vulns[name+"@1.0.0"] = []feeds.Vulnerability{vuln("1", critical)}
		real.Packages = append(real.Packages, model.Package{Ecosystem: "npm", Name: name, Version: "1.0.0"})
	}
	projects := []model.Project{real}
	for i := range 499 {
		empty := project()
		empty.ID = fmt.Sprint(i)
		projects = append(projects, empty)
	}
	if report := check(t, data, open(projects...)); len(report.Findings) != 300 {
		t.Errorf("%d findings", len(report.Findings))
	}
}

// How urgent it is must be told even when there is no time to find a version.
func TestNoTimeForTarget(t *testing.T) {
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{"p@1.0.0": {vuln("1", critical, "1.0.1")}}, slowAt: "p@1.0.1"}
	a := &assessor{data: data, now: testNow, server: open(project(npm("1.0.0"))), epss: map[string]feeds.Probability{},
		targets: map[model.Package]feeds.PackageResult{}, skipped: map[string]int{}, report: &Report{seen: map[string]seenProject{}}}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	findings, answered, err := a.project(ctx, a.server.Projects[0], 500)
	if err != nil || answered || len(findings) != 1 || findings[0].Severity != model.Red ||
		!slices.Equal(findings[0].Fixes[0].Notes, []string{NoteManual}) {
		t.Errorf("%+v, %v, %v", findings, answered, err)
	}
}

func TestTimeIsShared(t *testing.T) {
	projects := []model.Project{}
	for range 100 {
		projects = append(projects, project(npm("1.0.0")))
	}
	data := &fakeData{}
	if check(t, data, open(projects[0])); data.longest > projectTime || data.longest < projectTime-time.Minute {
		t.Errorf("a single project may use %v", data.longest)
	}
	data = &fakeData{slow: "p"} // stops at the first one
	server := open(projects...)
	if _, err := Run(t.Context(), data, server, testNow); err == nil || data.longest > allTime/100+time.Second {
		t.Errorf("the first of 100 may use %v: %v", data.longest, err)
	}
}

// The target is shown inside a command later.
func TestTargetIsPlainText(t *testing.T) {
	for _, bad := range []string{"1.0.1+$(id)", "1.0.1+`id`", "1.0.1+;id"} {
		v := vuln("1", nil)
		v.Affected = []feeds.Affected{{Ecosystem: "Packagist", Name: "a/b", Ranges: []feeds.Range{{Introduced: "0", Fixed: bad}}}}
		if _, ok := parseVersion("Packagist", bad); !ok {
			t.Errorf("%s is refused earlier, the test shows nothing", bad)
		}
		data := &fakeData{vulns: map[string][]feeds.Vulnerability{"a/b@1.0.0": {v}}}
		if f := one(t, data, open(project(model.Package{Ecosystem: "Packagist", Name: "a/b", Version: "1.0.0"}))); f.Target != "" {
			t.Errorf("target %q", f.Target)
		}
	}
}

// A user of the server must not push the note about the database out of the
// Telegram message with broken projects.
func TestDatabaseNotesComeFirst(t *testing.T) {
	projects := []model.Project{}
	for _, name := range []string{"a", "b", "c", "d"} {
		p := project(model.Package{Ecosystem: "npm", Name: "q", Version: "1.0.0"})
		p.ID, p.Name = name, name
		projects = append(projects, p, model.Project{ID: "broken-" + name, Name: "broken-" + name, Stack: "node"})
	}
	report := check(t, &fakeData{reasons: map[string]string{"q@1.0.0": feeds.ReasonUnavailable}}, open(projects...))
	first := report.Notes[0]
	if first.Code != "packages_unavailable" || first.Params["count"] != "4" || first.Params["projects"] != "a, b, c, …" || len(report.Notes) != 5 {
		t.Errorf("%+v", report.Notes)
	}
}

func TestOldAnswerAboutTarget(t *testing.T) {
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{"p@1.0.0": {vuln("1", nil, "1.0.1")}}, age: 72 * time.Hour}
	if f := one(t, data, open(project(npm("1.0.0")))); !slices.Equal(f.Fixes[0].Notes, []string{NoteUnchecked}) {
		t.Errorf("%+v", f.Fixes)
	}
}

func TestOldAnswers(t *testing.T) {
	for age, want := range map[time.Duration]int{48 * time.Hour: 0, 72 * time.Hour: 2} {
		report := check(t, &fakeData{age: age}, open(project(npm("1.0.0"))))
		if len(report.Notes) != want {
			t.Errorf("%v: %+v", age, report.Notes)
		}
		for _, note := range report.Notes {
			if !strings.HasSuffix(note.Code, "_old") || note.Params["days"] != "3" {
				t.Errorf("%v: %+v", age, note)
			}
		}
	}
}

func TestFeedsUpdated(t *testing.T) {
	for _, c := range []struct {
		offline bool
		server  Server
		want    bool
	}{{false, open(project(npm("1.0.0"))), true}, {true, open(project(npm("1.0.0"))), false}, {false, open(), false}} {
		data := &fakeData{offline: c.offline}
		report := check(t, data, c.server)
		if data.updated != c.want {
			t.Errorf("%+v: updated is %v", c.server.Projects, data.updated)
		}
		if noted := slices.ContainsFunc(report.Notes, func(n Note) bool { return n.Code == "kev_unknown" }); noted != c.offline {
			t.Errorf("notes %v", report.Notes)
		}
	}
}

func TestEPSSIsOld(t *testing.T) {
	for age, want := range map[time.Duration]bool{time.Hour: false, 10 * 24 * time.Hour: true} {
		data := &fakeData{epssAt: testNow.Add(-age), vulns: map[string][]feeds.Vulnerability{"p@1.0.0": {vuln("1", minor, "1.0.1")}}}
		report := check(t, data, open(project(npm("1.0.0"))))
		if noted := slices.ContainsFunc(report.Notes, func(n Note) bool { return n.Code == "epss_old" && n.Params["days"] == "10" }); noted != want {
			t.Errorf("%v old: notes %v", age, report.Notes)
		}
	}
}

func TestEPSSNeverAnswered(t *testing.T) {
	for _, at := range []time.Time{{}, testNow} {
		data := &fakeData{epssAt: at, vulns: map[string][]feeds.Vulnerability{"p@1.0.0": {vuln("1", minor, "1.0.1")}}}
		report := check(t, data, open(project(npm("1.0.0"))))
		if noted := slices.ContainsFunc(report.Notes, func(n Note) bool { return n.Code == "epss_unknown" }); noted != at.IsZero() {
			t.Errorf("asked at %v: notes %v", at, report.Notes)
		}
	}
}

func TestSameResultTwice(t *testing.T) {
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{
		"p@1.0.0": {vuln("1", critical, "1.0.1"), vuln("2", nil, "1.0.2")}, "p@2.0.0": {vuln("3", minor, "2.0.1")}}}
	other := project(npm("2.0.0"))
	other.ID = "other"
	first := check(t, data, open(project(npm("1.0.0"), npm("2.0.0")), other))
	second := check(t, data, open(other, project(npm("2.0.0"), npm("1.0.0"))))
	if !reflect.DeepEqual(first.Findings, second.Findings) || len(first.Findings) != 2 {
		t.Errorf("%+v\n%+v", first.Findings, second.Findings)
	}
}

func TestSaveAndResolve(t *testing.T) {
	saved, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	data := &fakeData{vulns: map[string][]feeds.Vulnerability{"p@1.0.0": {vuln("1", critical, "1.0.1")}}}
	count := func(server Server) int {
		t.Helper()
		report := check(t, data, server)
		if err := saved.SyncFindings(t.Context(), report.At, report.Findings, report.Covers); err != nil {
			t.Fatal(err)
		}
		list, err := saved.Findings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	if n := count(open(project(npm("1.0.0")))); n != 1 {
		t.Fatalf("%d findings", n)
	}
	if n := count(Server{}); n != 1 {
		t.Error("a failed collector solved the finding")
	}
	if n := count(open(project(npm("1.0.1")))); n != 0 {
		t.Error("the finding is not solved")
	}
}

func TestServerScore(t *testing.T) {
	for _, c := range [][3]int{{0, 0, 100}, {0, 1, 95}, {0, 8, 60}, {0, 100, 60}, {1, 0, 40}, {1, 7, 35}, {2, 0, 40}, {3, 0, 10}, {4, 9, 0}} {
		if got := Score(c[0], c[1]); got != c[2] {
			t.Errorf("%d red, %d yellow: %d, want %d", c[0], c[1], got, c[2])
		}
	}
}

// The text for the owner must be about the urgent problem, not about any.
func TestImpactOfTheWorst(t *testing.T) {
	bad, mild := vuln("1", critical, "1.0.1"), vuln("2", func(v *feeds.Vulnerability) { v.Severity = "low" }, "1.0.1")
	bad.CWEs, bad.Summary = []string{"CWE-78"}, "runs commands"
	mild.CWEs, mild.Summary = []string{"CWE-400"}, "slow"
	report := check(t, &fakeData{vulns: map[string][]feeds.Vulnerability{"p@1.0.0": {mild, bad}}}, open(project(npm("1.0.0"))))
	if f := report.Findings[0]; !slices.Equal(f.CWEs, []string{"CWE-78"}) || f.Summary != "runs commands" {
		t.Errorf("%v %q", f.CWEs, f.Summary)
	}
}
