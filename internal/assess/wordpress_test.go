package assess

import (
	"slices"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestPHPOrder(t *testing.T) {
	ordered := []string{"1.0.x", "1.0-dev", "1.0-alpha", "1.0-beta", "1.0RC1", "1.0", "1.0pl1", "1.0.1", "2.0", "10.0"}
	for i := 1; i < len(ordered); i++ {
		low, _ := parseVersion("WordPress:Plugin", ordered[i-1])
		high, _ := parseVersion("WordPress:Plugin", ordered[i])
		if low.compare(high) != -1 || high.compare(low) != 1 {
			t.Errorf("%s < %s", ordered[i-1], ordered[i])
		}
	}
}

// OSV gives all problems of a WordPress package, whatever version was asked.
func TestWordPress(t *testing.T) {
	vuln := func(ecosystem, name, id string, r feeds.Range) feeds.Vulnerability {
		return feeds.Vulnerability{ID: id, Complete: true, Severity: "high",
			Affected: []feeds.Affected{{Ecosystem: ecosystem, Name: name, Ranges: []feeds.Range{r}}}}
	}
	const plugin = "WordPress:Plugin"
	old := vuln(plugin, "form", "CVE-1", feeds.Range{Introduced: "0", Fixed: "2.0.4"})
	last := vuln(plugin, "form", "CVE-2", feeds.Range{Introduced: "0", LastAffected: "2.3.3"})
	unclear := vuln(plugin, "odd", "CVE-3", feeds.Range{})
	data := &fakeData{
		vulns: map[string][]feeds.Vulnerability{"form@2.0.0": {old, last}, "form@2.4.3": {old, last}, "odd@1.0": {unclear}},
		offers: map[string]feeds.Offer{
			"form": {Known: true, Versions: []string{"2.4.3"}}, "stale": {Known: true, Versions: []string{"3.0"}},
			"odd": {Known: true, Versions: []string{"1.0"}}, "premium": {Known: true},
		},
	}
	project := model.Project{ID: "w", Name: "blog", Stack: "wordpress", Source: model.SourceInstalled, Packages: []model.Package{
		{Ecosystem: plugin, Name: "form", Version: "2.0.0"}, {Ecosystem: plugin, Name: "stale", Version: "2.0"},
		{Ecosystem: "WordPress:Theme", Name: "stale", Version: "1.0"},
		{Ecosystem: plugin, Name: "odd", Version: "1.0"}, {Ecosystem: plugin, Name: "premium", Version: "1.0"},
	}}
	report, err := Run(t.Context(), data, Server{Projects: []model.Project{project}, ProjectsRead: true, NetworkRead: true}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]model.Finding{}
	for _, f := range report.Findings {
		got[f.Subject] = f
	}
	if len(got) != 3 || got["form"].Target != "2.4.3" || got["form"].Severity != model.Yellow || len(got["form"].VulnIDs) != 2 {
		t.Fatalf("%+v", report.Findings)
	}
	if f := got["stale"]; f.Severity != model.Grey || f.Target != "3.0" || !slices.Equal(f.Reasons, []string{ReasonOutdated}) {
		t.Errorf("%+v", f)
	}
	if got["themes/stale"].Target != "3.0" {
		t.Errorf("%+v", got["themes/stale"])
	}
	codes := []string{}
	for _, note := range report.Notes {
		codes = append(codes, note.Code)
	}
	for _, want := range []string{"wp_old_data", "wp_not_listed", "packages_uncomparable"} {
		if !slices.Contains(codes, want) {
			t.Errorf("no %s in %v", want, codes)
		}
	}
	// Neither an unclear nor an unlisted one may be called solved.
	for _, name := range []string{"odd", "premium"} {
		if report.Covers(model.Finding{Kind: model.KindPackage, ProjectID: "w", Subject: name}) {
			t.Errorf("%s is covered", name)
		}
	}
}
