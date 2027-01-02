package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// fakeOSV answers like OSV and remembers what it was asked.
type fakeOSV struct {
	mu      sync.Mutex
	batches [][]osvQuestion
	details []string // asked IDs
	seen    []string // every URL and body

	batch  func(questions []osvQuestion) (int, string)
	detail map[string]string // body by ID, else the sample, else 404
}

func (o *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seen = append(o.seen, r.URL.String()+" "+string(body))
	if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
		o.details = append(o.details, id)
		if text, ok := o.detail[id]; ok {
			_, _ = io.WriteString(w, text)
		} else if content, err := os.ReadFile("../../testdata/feeds/osv-vuln-" + id + ".json"); err == nil {
			_, _ = w.Write(content)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	var sent struct{ Queries []osvQuestion }
	_ = json.Unmarshal(body, &sent)
	o.batches = append(o.batches, sent.Queries)
	code, text := o.batch(sent.Queries)
	w.WriteHeader(code)
	_, _ = io.WriteString(w, text)
}

// listing answers every package with the IDs that are given for its name.
func listing(ids map[string][]string) func([]osvQuestion) (int, string) {
	return func(questions []osvQuestion) (int, string) {
		results := []osvPage{}
		for _, q := range questions {
			page := osvPage{}
			for _, id := range ids[q.Package.Name] {
				page.Vulns = append(page.Vulns, osvListed{id, "2020-01-01T00:00:00Z"})
			}
			results = append(results, page)
		}
		text, _ := json.Marshal(map[string]any{"results": results})
		return http.StatusOK, string(text)
	}
}

func npm(name string) model.Package {
	return model.Package{Ecosystem: "npm", Name: name, Version: "1.0.0"}
}

func check(t *testing.T, f *Feeds, packages ...model.Package) []PackageResult {
	t.Helper()
	results, complete, err := f.Packages(t.Context(), packages)
	if err != nil || len(results) != len(packages) {
		t.Fatalf("%d results, %v", len(results), err)
	}
	if complete {
		if err := f.OSVUpdated(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	return results
}

func find(vulns []Vulnerability, id string) Vulnerability {
	for _, v := range vulns {
		if v.ID == id {
			return v
		}
	}
	return Vulnerability{}
}

func osvFresh(t *testing.T, f *Feeds) bool {
	t.Helper()
	all, err := f.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return !all[0].Stale
}

func TestPackagesSample(t *testing.T) {
	sample := string(testSample(t, "osv-querybatch.json"))
	o := &fakeOSV{batch: func([]osvQuestion) (int, string) { return 200, sample }}
	f := testFeeds(t, o.ServeHTTP)
	packages := []model.Package{
		{Ecosystem: "npm", Name: "next", Version: "15.0.0"},
		{Ecosystem: "Packagist", Name: "laravel/framework", Version: "8.0.0"},
		{Ecosystem: "PyPI", Name: "django", Version: "3.2.0"},
		{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"},
	}
	results := check(t, f, packages...)
	for i, q := range o.batches[0] {
		if q.Package.Name != packages[i].Name || q.Version != packages[i].Version {
			t.Errorf("query %d is %+v", i, q)
		}
	}
	if len(results[3].Vulns) != 0 || results[3].CheckedAt.IsZero() || results[3].Reason != "" {
		t.Errorf("left-pad: %+v", results[3])
	}
	next := find(results[0].Vulns, "GHSA-f82v-jwr5-mffw")
	if !next.Complete || next.Severity != "critical" || !slices.Equal(next.CVEs, []string{"CVE-2025-29927"}) ||
		len(next.CVSS) != 1 || len(next.CWEs) != 2 || len(next.Affected) != 1 || len(next.Affected[0].Ranges) != 4 {
		t.Errorf("%+v", next)
	}
	mentioned := find(results[0].Vulns, "GHSA-9qr9-h5gf-34mp")
	if len(mentioned.CVEs) != 0 || !slices.Contains(mentioned.Mentioned, "CVE-2025-55182") {
		t.Errorf("%+v", mentioned)
	}
	django := find(results[2].Vulns, "GHSA-53qw-q765-4fww")
	if !slices.Contains(django.Aliases, "PYSEC-2022-1") || django.Summary != "Denial-of-service in Django" ||
		django.Severity != "high" || find(results[2].Vulns, "PYSEC-2022-1").ID != "" || len(django.Affected) != 1 {
		t.Errorf("%+v", django)
	}
	// Details without a sample give 404: still listed, and no reason to call the source stale.
	other := find(results[0].Vulns, "GHSA-2464-fhr4-w9xw")
	if other.ID == "" || other.Complete || !osvFresh(t, f) {
		t.Errorf("%+v", other)
	}
}

func TestPackagesPages(t *testing.T) {
	first, second := string(testSample(t, "osv-page1.json")), string(testSample(t, "osv-page2.json"))
	o := &fakeOSV{batch: func(q []osvQuestion) (int, string) {
		if q[0].PageToken != "" {
			return 200, second
		}
		return 200, first
	}}
	f := testFeeds(t, o.ServeHTTP)
	results := check(t, f, model.Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "linux", Version: "5.15.0-25.25"}, npm("next"))
	if len(results[0].Vulns) != 6 || len(results[1].Vulns) != 2 {
		t.Errorf("%d and %d", len(results[0].Vulns), len(results[1].Vulns))
	}
	if len(o.batches) != 2 || len(o.batches[1]) != 1 || o.batches[1][0].Package.Name != "linux" {
		t.Errorf("%+v", o.batches)
	}

	// A token for ever: stop, and do not trust the part that came.
	o.batches = nil
	o.batch = func(q []osvQuestion) (int, string) { return 200, `{"results":[{"next_page_token":"x"}]}` }
	r := check(t, f, npm("endless"))[0]
	if len(o.batches) != osvMaxPages || r.Reason != ReasonUnavailable || !r.CheckedAt.IsZero() {
		t.Errorf("%d requests, %+v", len(o.batches), r)
	}
}

func TestPackagesRecords(t *testing.T) {
	o := &fakeOSV{batch: listing(map[string][]string{
		"@ctrl/tinycolor": {"DRUPAL-CONTRIB-2024-004", "MAL-2025-47141", "UBUNTU-CVE-2024-13176"},
	})}
	f := testFeeds(t, o.ServeHTTP)
	vulns := check(t, f, npm("@ctrl/tinycolor"))[0].Vulns
	if len(vulns) != 2 || !osvFresh(t, f) {
		t.Fatalf("%+v", vulns) // the withdrawn one is left out
	}
	bad := find(vulns, "MAL-2025-47141")
	if !bad.Malicious || bad.Affected[0].Ranges[0] != (Range{Introduced: "4.1.1", LastAffected: "4.1.2"}) {
		t.Errorf("%+v", bad)
	}
	ubuntu := find(vulns, "UBUNTU-CVE-2024-13176")
	if ubuntu.Severity != "low" || !slices.Equal(ubuntu.CVEs, []string{"CVE-2024-13176"}) || ubuntu.Malicious {
		t.Errorf("%+v", ubuntu)
	}
}

func TestPackagesJoin(t *testing.T) {
	// The last record connects two that had nothing in common.
	o := &fakeOSV{batch: listing(map[string][]string{"a": {"X-1", "CVE-2020-0001", "Y-2"}}), detail: map[string]string{
		"X-1":           `{"id":"X-1","summary":"x","database_specific":{"severity":7,"cwe_ids":["CWE-1"]},"details":"CVE-2019-9999"}`,
		"CVE-2020-0001": `{"id":"CVE-2020-0001","summary":"c\u0007ve"}`,
		"Y-2":           `{"id":"Y-2","aliases":["X-1","CVE-2020-0001","../bad"],"affected":[{"package":{"name":"a","ecosystem":"npm"},"ranges":[{"type":"GIT","events":[{"introduced":"abc"}]}]}]}`,
	}}
	f := testFeeds(t, o.ServeHTTP)
	vulns := check(t, f, npm("a"))[0].Vulns
	if len(vulns) != 1 {
		t.Fatalf("%+v", vulns)
	}
	v := vulns[0]
	if v.ID != "CVE-2020-0001" || !slices.Equal(v.Aliases, []string{"X-1", "Y-2"}) || v.Summary != "cve" ||
		len(v.Mentioned) != 0 || len(v.CWEs) != 1 || len(v.Affected[0].Ranges) != 0 {
		t.Errorf("%+v", v)
	}
}

func TestPackagesBatches(t *testing.T) {
	o := &fakeOSV{batch: listing(nil)}
	f := testFeeds(t, o.ServeHTTP)
	packages := []model.Package{}
	for i := range 1200 {
		packages = append(packages, npm("p"+strconv.Itoa(i)))
	}
	check(t, f, append(packages, packages[:10]...)...)
	if len(o.batches) != 3 || len(o.batches[0]) != 500 || len(o.batches[2]) != 200 {
		t.Errorf("%d batches", len(o.batches))
	}
}

func TestPackagesHalving(t *testing.T) {
	good := listing(nil)
	o := &fakeOSV{batch: func(q []osvQuestion) (int, string) {
		if slices.ContainsFunc(q, func(one osvQuestion) bool { return one.Package.Name == "bad" }) {
			return 400, `{"code":3}`
		}
		return good(q)
	}}
	f := testFeeds(t, o.ServeHTTP)
	for i, r := range check(t, f, npm("a"), npm("b"), npm("bad"), npm("c"), npm("d")) {
		if want := map[bool]string{true: ReasonInvalid}[i == 2]; r.Reason != want || r.CheckedAt.IsZero() != (i == 2) {
			t.Errorf("%d: %+v", i, r)
		}
	}
}

func TestPackagesNotSent(t *testing.T) {
	o := &fakeOSV{batch: listing(nil)}
	f := testFeeds(t, o.ServeHTTP, "@secret")
	uncomparable := npm("branchpkg")
	uncomparable.Uncomparable = true
	packages := []model.Package{
		npm("@secret/ui"), uncomparable, npm(""), npm(strings.Repeat("n", 215)),
		{Ecosystem: "npm", Name: "noversion"},
		{Ecosystem: "npm", Name: "longversion", Version: strings.Repeat("1", 101)},
		{Ecosystem: "crates.io", Name: "gopkg", Version: "1"},
		npm("public"),
	}
	want := []string{ReasonPrivate, ReasonUncomparable, ReasonInvalid, ReasonInvalid, ReasonInvalid, ReasonInvalid, ReasonInvalid, ""}
	for i, r := range check(t, f, packages...) {
		if r.Reason != want[i] {
			t.Errorf("%d: %q", i, r.Reason)
		}
	}
	all := strings.Join(o.seen, "\n")
	for _, hidden := range []string{"secret", "branchpkg", "nnnn", "noversion", "longversion", "gopkg"} {
		if strings.Contains(all, hidden) {
			t.Errorf("%q was sent", hidden)
		}
	}
}

// A source that lost its data answers like one that knows no vulnerability.
func TestPackagesSuddenlyClean(t *testing.T) {
	o := &fakeOSV{batch: listing(map[string][]string{"a": {"GHSA-f82v-jwr5-mffw"}})}
	f := testFeeds(t, o.ServeHTTP)
	check(t, f, npm("a"))
	lost := listing(nil)
	for _, answer := range []string{`{"results":[{"code":13,"message":"internal"}]}`, `{"results":[null]}`, ""} {
		testServer(t, f, (&fakeOSV{batch: func(q []osvQuestion) (int, string) {
			if answer == "" {
				return lost(q)
			}
			return 200, answer
		}}).ServeHTTP)
		testLater(f, 9*time.Hour)
		if _, complete, err := f.Packages(t.Context(), []model.Package{npm("a")}); err != nil || complete {
			t.Errorf("%q: complete %v, %v", answer, complete, err)
		}
		if r := check(t, f, npm("a")); len(r[0].Vulns) != 1 {
			t.Errorf("%q solved it: %+v", answer, r[0])
		}
	}
	testLater(f, 9*time.Hour) // it says so for more than a day: it was withdrawn
	if r := check(t, f, npm("a")); len(r[0].Vulns) != 0 || r[0].Reason != "" {
		t.Errorf("got %+v", r[0])
	}
}

func TestPackagesSaved(t *testing.T) {
	o := &fakeOSV{batch: listing(map[string][]string{"a": {"GHSA-f82v-jwr5-mffw"}})}
	f := testFeeds(t, o.ServeHTTP)
	first := check(t, f, npm("a"))[0]

	testLater(f, 49*3600e9)
	for name, handler := range map[string]http.HandlerFunc{
		"offline": testOffline,
		"HTML":    func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>") },
		"short":   func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) },
		"odd ID": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"../x"}]},{"vulns":[{"id":"../x"}]}]}`)
		},
	} {
		testServer(t, f, handler)
		r := check(t, f, npm("a"), npm("new"))
		if r[0].CheckedAt.Unix() != first.CheckedAt.Unix() || r[0].Reason != "" || len(r[0].Vulns) != 1 || !r[0].Vulns[0].Complete {
			t.Errorf("%s: %+v", name, r[0])
		}
		if r[1].Reason != ReasonUnavailable || !r[1].CheckedAt.IsZero() || osvFresh(t, f) {
			t.Errorf("%s: %+v", name, r[1])
		}
	}
}

func TestPackagesModified(t *testing.T) {
	const id = "GHSA-f82v-jwr5-mffw"
	modified := "2026-12-22T17:00:38.179596Z" // the sample has nanoseconds
	o := &fakeOSV{batch: func([]osvQuestion) (int, string) {
		return 200, `{"results":[{"vulns":[{"id":"` + id + `","modified":"` + modified + `"}]}]}`
	}}
	f := testFeeds(t, o.ServeHTTP)
	check(t, f, npm("a"))
	check(t, f, npm("a"))
	if len(o.details) != 1 {
		t.Fatalf("fetched %d times", len(o.details))
	}
	// Newer in the list, but the record is still old: used, asked again next time.
	modified = "2026-12-23T00:00:00Z"
	check(t, f, npm("a"))
	check(t, f, npm("a"))
	if len(o.details) != 3 {
		t.Errorf("fetched %d times", len(o.details))
	}
	// The record cannot be fetched: the saved one is used, but marked as outdated.
	o.detail = map[string]string{id: "<html>"}
	testLater(f, 49*3600e9)
	v := check(t, f, npm("a"))[0].Vulns[0]
	if v.Complete || v.Severity != "critical" || osvFresh(t, f) {
		t.Errorf("%+v", v)
	}
}

func TestPackagesMissingDetail(t *testing.T) {
	o := &fakeOSV{batch: listing(map[string][]string{"a": {"MAL-2000-1"}})}
	f := testFeeds(t, o.ServeHTTP)
	v := check(t, f, npm("a"))[0].Vulns[0]
	if v.ID != "MAL-2000-1" || v.Complete || !v.Malicious {
		t.Errorf("%+v", v)
	}
}

func TestPackagesCancelled(t *testing.T) {
	f := testFeeds(t, testOffline)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := f.Packages(ctx, []model.Package{npm("a")}); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func FuzzOSVRecord(f *testing.F) {
	for _, id := range []string{"GHSA-9qr9-h5gf-34mp", "MAL-2025-47141", "UBUNTU-CVE-2024-13176", "PYSEC-2022-1"} {
		content, err := os.ReadFile("../../testdata/feeds/osv-vuln-" + id + ".json")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(content)
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		var record osvRecord
		if json.Unmarshal(content, &record) != nil {
			return
		}
		v := record.extract([]osvPackage{{"npm", "next"}}).Vuln
		unprintable := func(r rune) bool { return !unicode.IsPrint(r) }
		if len([]rune(v.Summary)) > osvMaxSummary || strings.ContainsFunc(v.Summary+v.Severity, unprintable) ||
			len(v.Mentioned) > osvMaxMentions {
			t.Errorf("%+v", v)
		}
		osvMerge([]Vulnerability{v})
	})
}

func TestPackagesAllRefused(t *testing.T) {
	o := &fakeOSV{batch: listing(map[string][]string{"p0": {"MAL-2025-47141"}})}
	f := testFeeds(t, o.ServeHTTP)
	packages := []model.Package{}
	for i := range 400 {
		packages = append(packages, npm("p"+strconv.Itoa(i)))
	}
	check(t, f, packages[:300]...)
	testLater(f, 49*3600e9)
	o.batches = nil
	o.batch = func([]osvQuestion) (int, string) { return 400, `{"code":3}` }
	results := check(t, f, packages...)
	if r := results[0]; r.Reason != "" || r.CheckedAt.IsZero() || len(r.Vulns) != 1 {
		t.Errorf("the saved copy is not used: %+v", r)
	}
	if r := results[399]; r.Reason != ReasonUnavailable || osvFresh(t, f) {
		t.Errorf("%+v", r)
	}
	if len(o.batches) > 100 {
		t.Errorf("%d requests", len(o.batches))
	}
}

// Another package with the same problem needs its own ranges.
func TestPackagesRangesOfNewPackage(t *testing.T) {
	const id = "UBUNTU-CVE-2024-13176"
	o := &fakeOSV{batch: func(q []osvQuestion) (int, string) {
		page := `{"vulns":[{"id":"` + id + `","modified":"2020-01-01T00:00:00Z"}]}`
		return 200, `{"results":[` + strings.TrimSuffix(strings.Repeat(page+",", len(q)), ",") + `]}`
	}}
	f := testFeeds(t, o.ServeHTTP)
	noble := model.Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "openssl", Version: "1"}
	jammy := model.Package{Ecosystem: "Ubuntu:22.04:LTS", Name: "openssl", Version: "1"}
	for _, p := range []model.Package{noble, jammy, noble, jammy} {
		v := check(t, f, p)[0].Vulns[0]
		if !slices.ContainsFunc(v.Affected, func(a Affected) bool {
			return a.Ecosystem == p.Ecosystem && a.Name == p.Name && len(a.Ranges) > 0
		}) {
			t.Errorf("%v: %+v", p, v.Affected)
		}
	}
	if len(o.details) != 2 {
		t.Errorf("fetched %d times", len(o.details))
	}
}

func TestPackagesInterrupted(t *testing.T) {
	ids := []string{}
	for i := range osvSaveEvery + 50 {
		ids = append(ids, "GHSA-"+strconv.Itoa(1000+i))
	}
	o := &fakeOSV{batch: listing(map[string][]string{"a": ids}), detail: map[string]string{}}
	for _, id := range ids {
		o.detail[id] = `{"id":"` + id + `","modified":"2021-01-01T00:00:00Z"}`
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		o.ServeHTTP(w, r)
		if strings.HasSuffix(r.URL.Path, ids[10]) {
			cancel()
		}
	})
	if _, _, err := f.Packages(ctx, []model.Package{npm("a")}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	o.mu.Lock() // the server may still work on requests that were cancelled
	before := len(o.details)
	o.mu.Unlock()
	r := check(t, f, npm("a"))[0]
	o.mu.Lock()
	defer o.mu.Unlock()
	if again := len(o.details) - before; len(r.Vulns) != len(ids) || again > osvSaveEvery/2 {
		t.Errorf("%d vulnerabilities, %d fetched again", len(r.Vulns), again)
	}
}

func TestPackagesLargeAnswer(t *testing.T) {
	o := &fakeOSV{batch: func(q []osvQuestion) (int, string) {
		page := `{"vulns":[` + strings.Repeat(`{"id":"MAL-2025-47141"},`, maxCommas/3) + `{"id":"MAL-2025-47141"}]},`
		return 200, `{"results":[` + strings.TrimSuffix(strings.Repeat(page, len(q)), ",") + `]}`
	}}
	f := testFeeds(t, o.ServeHTTP)
	for _, r := range check(t, f, npm("a"), npm("b"), npm("c"), npm("d")) {
		if r.Reason != "" || len(r.Vulns) != 1 {
			t.Errorf("%s: %q, %d", r.Package.Name, r.Reason, len(r.Vulns))
		}
	}
}

// More new records than one call may fetch: the rest comes with the next calls.
func TestPackagesFetchLimit(t *testing.T) {
	ids := []string{}
	o := &fakeOSV{detail: map[string]string{}}
	for i := range osvMaxFetch + 300 {
		id := "UBUNTU-CVE-2024-" + strconv.Itoa(10000+i)
		ids = append(ids, id)
		o.detail[id] = `{"id":"` + id + `","modified":"2021-01-01T00:00:00Z"}`
	}
	o.batch = listing(map[string][]string{"a": ids})
	f := testFeeds(t, o.ServeHTTP)
	for _, want := range []int{300, 0} {
		missing := 0
		for _, v := range check(t, f, npm("a"))[0].Vulns {
			if len(v.CVEs) != 1 {
				t.Fatalf("no CVE: %+v", v)
			}
			if !v.Complete {
				missing++
			}
		}
		if missing != want || !osvFresh(t, f) {
			t.Errorf("%d details are missing, want %d", missing, want)
		}
	}
	if len(o.details) != len(ids) || o.details[0] < ids[len(ids)-2*osvParallel] {
		t.Errorf("%d fetched, first %s", len(o.details), o.details[0])
	}
}

// An invented lock file: many versions with the same problems, then too many.
func TestPackagesManyVersions(t *testing.T) {
	ids := []string{}
	for i := range 40 {
		ids = append(ids, "GHSA-"+strconv.Itoa(1000+i))
	}
	o := &fakeOSV{batch: listing(map[string][]string{"next": ids, "bad": {"MAL-2025-47141"}})}
	f := testFeeds(t, o.ServeHTTP)
	packages := []model.Package{npm("bad")}
	for i := range 2000 {
		packages = append(packages, model.Package{Ecosystem: "npm", Name: "next", Version: strconv.Itoa(i)})
	}
	results := check(t, f, packages...)
	if r := results[0]; r.Reason != "" || len(r.Vulns) != 1 {
		t.Errorf("%+v", r)
	}
	if first, second := results[1].Vulns, results[2].Vulns; len(first) != 40 || &first[0] != &second[0] {
		t.Error("the same result is kept more than once")
	}
	if r := results[2000]; r.Reason != ReasonLimit || !r.CheckedAt.IsZero() || len(r.Vulns) != 0 {
		t.Errorf("%q, %d", r.Reason, len(r.Vulns))
	}
	if !osvFresh(t, f) {
		t.Error("the limit is not the fault of OSV")
	}
}

func TestJoinKeepsTheWorst(t *testing.T) {
	low := Vulnerability{ID: "GHSA-1", Aliases: []string{"CVE-2020-0001"}, Severity: "low", Complete: true}
	high := Vulnerability{ID: "GHSA-2", Aliases: []string{"CVE-2020-0001"}, Severity: "critical", Complete: true}
	missing := Vulnerability{ID: "GHSA-3"}
	if v := osvMerge([]Vulnerability{low, high}); v.Severity != "critical" || !v.Complete {
		t.Errorf("%+v", v)
	}
	if v := osvMerge([]Vulnerability{low, missing}); v.Complete || v.Severity != "low" {
		t.Errorf("%+v", v)
	}
}

func TestPackagesWithdrawnAgainValid(t *testing.T) {
	const id = "DRUPAL-CONTRIB-2024-004"
	modified := "2020-01-01T00:00:00Z"
	o := &fakeOSV{batch: func([]osvQuestion) (int, string) {
		return 200, `{"results":[{"vulns":[{"id":"` + id + `","modified":"` + modified + `"}]}]}`
	}}
	f := testFeeds(t, o.ServeHTTP)
	if r := check(t, f, npm("a"))[0]; len(r.Vulns) != 0 {
		t.Fatalf("%+v", r)
	}
	modified = "2030-01-01T00:00:00Z"
	o.detail = map[string]string{id: "<html>"}
	for range 2 {
		if r := check(t, f, npm("a"))[0]; len(r.Vulns) != 1 || r.Vulns[0].Complete {
			t.Errorf("a changed record is taken for withdrawn: %+v", r)
		}
	}
}

func TestPackagesLargeDetail(t *testing.T) {
	record := func(id string, commas int) string {
		return `{"id":"` + id + `","severity":[{"type":"Ubuntu","score":"high"}],"affected":[{"database_specific":[0` +
			strings.Repeat(",0", commas) + `]}]}`
	}
	// The largest real one, USN-8961-1, has 220 000 commas.
	o := &fakeOSV{batch: listing(map[string][]string{"a": {"USN-1", "USN-2", "USN-3"}}), detail: map[string]string{
		"USN-1": record("USN-1", 250_000), "USN-2": record("USN-2", 250_000), "USN-3": record("USN-3", 700_000)}}
	f := testFeeds(t, o.ServeHTTP)
	vulns := check(t, f, npm("a"))[0].Vulns
	if len(vulns) != 3 || !vulns[0].Complete || vulns[1].Severity != "high" || vulns[2].Complete || osvFresh(t, f) {
		t.Errorf("%+v", vulns)
	}
}

func TestSystemCVEs(t *testing.T) {
	osv := &fakeOSV{batch: listing(map[string][]string{
		"linux": {"UBUNTU-CVE-2024-1086", "USN-1-1", "DEBIAN-CVE-2025-12345", "UBUNTU-CVE-2024-10861x"}})}
	f := testFeeds(t, osv.ServeHTTP)
	linux := model.Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux", Version: "6.8.0-45.45"}
	clean := model.Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "clean", Version: "1"}
	got, complete, err := f.SystemCVEs(t.Context(), []model.Package{linux, clean, {Ecosystem: "Ubuntu:24.04:LTS"}, linux})
	if err != nil || !complete || len(got) != 4 {
		t.Fatal(got, complete, err)
	}
	want := []string{"CVE-2024-1086", "CVE-2025-12345"}
	if !slices.Equal(got[0], want) || !slices.Equal(got[3], want) || got[1] == nil || len(got[1]) != 0 || got[2] != nil {
		t.Errorf("%#v", got)
	}
	if len(osv.details) != 0 {
		t.Errorf("details were loaded: %v", osv.details)
	}
}
