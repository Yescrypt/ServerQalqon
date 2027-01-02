package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/i18n"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// fakeCollector answers every request with the data for its operation.
func fakeCollector(t *testing.T, answers map[string]string) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "c.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var request struct{ Op string }
			data, _ := io.ReadAll(conn)
			_ = json.Unmarshal(data, &request)
			_, _ = io.WriteString(conn, answers[request.Op])
			conn.Close()
		}
	}()
	return socket
}

func answer(data, warnings string) string {
	return `{"v":1,"ok":true,"data":` + data + `,"warnings":[` + warnings + `]}`
}

// fakeDatabases knows one critical vulnerability of lodash.
type fakeDatabases struct{}

func (fakeDatabases) OwnReleases(context.Context) ([]feeds.OwnRelease, error) { return nil, nil }

func (fakeDatabases) Packages(_ context.Context, packages []model.Package) ([]feeds.PackageResult, bool, error) {
	results := []feeds.PackageResult{}
	for _, p := range packages {
		result := feeds.PackageResult{Package: p, CheckedAt: time.Now()}
		if p.Name == "lodash" && p.Version == "4.17.20" {
			result.Vulns = []feeds.Vulnerability{{ID: "GHSA-1", Severity: "critical", Complete: true,
				CVSS: []string{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				Affected: []feeds.Affected{{Ecosystem: p.Ecosystem, Name: p.Name,
					Ranges: []feeds.Range{{Introduced: "0", Fixed: "4.17.21"}}}}}}
		}
		results = append(results, result)
	}
	return results, true, nil
}
func (fakeDatabases) OSVUpdated(context.Context) error { return nil }
func (fakeDatabases) KEV(context.Context) (feeds.KEV, error) {
	return feeds.KEV{CheckedAt: time.Now()}, nil
}
func (fakeDatabases) Offered(context.Context, model.Package) (feeds.Offer, error) {
	return feeds.Offer{}, nil
}
func (fakeDatabases) EPSS(context.Context, []string) (map[string]feeds.Probability, error) {
	return nil, nil
}
func (fakeDatabases) ReleaseDate(context.Context, model.Package) (feeds.ReleaseDate, error) {
	return feeds.ReleaseDate{Known: true, At: time.Now().AddDate(-1, 0, 0)}, nil
}

func (fakeDatabases) SystemCVEs(context.Context, []model.Package) ([][]string, bool, error) {
	return nil, false, nil
}
func (fakeDatabases) Lifecycles(context.Context) (map[string]feeds.Lifecycle, error) { return nil, nil }

func openFake(*store.Store, config.Config) scan.Databases { return fakeDatabases{} }

// notes leaves out the checks that the test itself switched off.
func notes(r *scan.Result) []assess.Note {
	return slices.DeleteFunc(slices.Clone(r.Notes), func(n assess.Note) bool { return strings.HasSuffix(n.Code, "_off") })
}

var packagesOn = config.Config{Checks: config.Checks{Packages: true}}

const shop = `[{"id":"p1","name":"shop","path":"/srv/shop","ecosystem":"npm","source":"installed","running":"yes",
	"packages":[{"ecosystem":"npm","name":"lodash","version":"4.17.20"},{"ecosystem":"npm","name":"ok","version":"1.0.0"}]}]`

func TestScanOnce(t *testing.T) {
	socket := fakeCollector(t, map[string]string{
		"projects": answer(shop, `"w1"`), "ports": answer("[]", ""), "containers": answer("[]", `"docker: not installed"`),
	})
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	database := filepath.Join(t.TempDir(), "serverqalqon.db")
	ctx := context.Background()

	result, err := scanOnce(ctx, packagesOn, socket, database, openFake)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Target != "4.17.21" || !slices.Equal(result.Warnings, []string{"w1"}) {
		t.Fatalf("got %+v", result)
	}
	if len(notes(result)) != 0 { // a server without Docker is not a gap
		t.Errorf("notes %+v", result.Notes)
	}
	first := result.Findings[0]
	want := assess.Score(result.Count(model.Red), result.Count(model.Yellow))
	if want == 100 || *result.Score != want {
		t.Errorf("score %d, want %d and less than 100", *result.Score, want)
	}
	if _, err := os.Stat(database); !os.IsNotExist(err) {
		t.Errorf("the scan made a database: %v", err)
	}

	// The owner ignores it: still found, but not counted.
	saved, err := store.Open(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	all := func(model.Finding) bool { return true }
	if err := saved.SyncFindings(ctx, time.Now(), []model.Finding{first}, all); err != nil {
		t.Fatal(err)
	}
	if err := saved.IgnoreFinding(ctx, first.Fingerprint); err != nil {
		t.Fatal(err)
	}
	before, err := saved.Findings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if result, err = scanOnce(ctx, packagesOn, socket, database, openFake); err != nil {
		t.Fatal(err)
	}
	if *result.Score != 100 || len(result.Ignored) != 1 || len(result.Findings) != 1 {
		t.Errorf("ignored: score %d, %+v", *result.Score, result)
	}
	after, err := saved.Findings(ctx)
	if err != nil || !after[0].LastSeen.Equal(before[0].LastSeen) {
		t.Errorf("the scan changed the database: %v, %v", after, err)
	}
	saved.Close()
	if left, _ := os.ReadDir(temp); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestScanUnknownNetwork(t *testing.T) {
	for name, answers := range map[string]map[string]string{
		"ports failed":       {"ports": `{"v":1,"ok":false,"error":"failed"}`, "containers": answer("[]", "")},
		"ports warning":      {"ports": answer("[]", `"x"`), "containers": answer("[]", "")},
		"containers failed":  {"ports": answer("[]", ""), "containers": `{"v":1,"ok":false,"error":"failed"}`},
		"containers warning": {"ports": answer("[]", ""), "containers": answer("[]", `"x"`)},
	} {
		answers["projects"] = answer(shop, "")
		result, err := scanOnce(context.Background(), packagesOn, fakeCollector(t, answers), filepath.Join(t.TempDir(), "x.db"), openFake)
		if err != nil {
			t.Fatal(err)
		}
		if len(notes(result)) != 1 || notes(result)[0].Code != "network_unknown" || result.Findings[0].Severity != model.Red {
			t.Errorf("%s: notes %+v, severity %s", name, result.Notes, result.Findings[0].Severity)
		}
	}
}

// No list of projects must never look like a server without problems.
func TestScanWithoutProjects(t *testing.T) {
	socket := fakeCollector(t, map[string]string{"projects": `{"v":1,"ok":false,"error":"failed"}`})
	if result, err := scanOnce(context.Background(), packagesOn, socket, filepath.Join(t.TempDir(), "x.db"), openFake); err == nil {
		t.Errorf("got %+v", result)
	}
	result, err := scanOnce(context.Background(), config.Config{}, socket, "", openFake)
	if err != nil || result.Score != nil || len(result.Notes) != 9 {
		t.Errorf("switched off: %+v, %v", result, err)
	}
}

func TestScanText(t *testing.T) {
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	score := 40
	result := &scan.Result{Projects: 1, Score: &score, Ignored: []string{"b"}, Findings: []model.Finding{
		{Kind: model.KindPackage, Severity: model.Red, Fingerprint: "a", ProjectName: "shop\x1b[2J", Path: "/srv/shop", Subject: "<b>x</b>", Reasons: []string{"kev"},
			Fixes: []model.Fix{{Current: "1.0", Target: "1.1", BreakRisk: "low"}}, VulnIDs: []string{"A", "B", "C", "D"}},
		{Severity: model.Grey, Fingerprint: "b", Subject: "hidden"},
	}}
	text := terminal{texts: texts, lang: "en"}.scanText(result)
	for _, want := range []string{"🔴 <b>x</b> (shop[2J, /srv/shop)", "1.0 → 1.1", "low", "4 (A, B, C, ...)", "40/100", "Ignored: 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "hidden") || strings.Contains(text, "\x1b") {
		t.Errorf("got:\n%s", text)
	}
}

// Every code that the checks can give needs a text, otherwise the owner would
// see the name of the key. The codes are read from the source, so that a new
// one cannot be forgotten.
func TestScanTextsExist(t *testing.T) {
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []struct{ file, pattern, key string }{
		{"assess/severity.go", `Reason\w+\s+= "(\w+)"`, "scan.reason_"},
		{"assess/target.go", `Note\w+\s+= "(\w+)"`, "scan.fix_"},
		{"assess/assess.go", `a\.note\("(\w+[a-z])"`, "scan.note_"},
		{"checks/*.go", `Reason\w+\s+= "(\w+)"`, "scan.reason_"},
		{"checks/*.go", `(?:Code: |note\()"(\w+[a-z])"`, "scan.note_"},
		{"checks/*.go", `Name: "(\w+)", Kinds`, "scan.note_check_failed_"},
		{"scan/scan.go", `"(\w+_off)"`, "scan.note_"},
		{"feeds/osv.go", `Reason\w+\s+= "(\w+)"`, "scan.note_packages_"},
	} {
		files, err := filepath.Glob("../../internal/" + source.file)
		if err != nil {
			t.Fatal(err)
		}
		data := []byte{}
		for _, file := range files {
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(file, "_test.go") {
				data = append(data, text...)
			}
		}
		codes := regexp.MustCompile(source.pattern).FindAllStringSubmatch(string(data), -1)
		if len(codes) < 5 {
			t.Errorf("%s: only %d codes found", source.file, len(codes))
		}
		for _, code := range codes {
			key := source.key + code[1]
			for _, lang := range []string{"en", "uz"} {
				if texts.T(lang, key, nil) == key {
					t.Errorf("%s: no text for %s", lang, key)
				}
			}
		}
	}
}

func TestCopyPrintable(t *testing.T) {
	var out bytes.Buffer
	err := copyPrintable(&out, strings.NewReader("a\x1b]0;x\a\r\n\u009b2J\u202eпаст 🔴 → "+strings.Repeat("y", 9000)))
	if want := "a]0;x\n2Jпаст 🔴 → " + strings.Repeat("y", 9000); err != nil || out.String() != want {
		t.Errorf("got %.60q, %d bytes, %v", out.String(), out.Len(), err)
	}
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer full.Close()
	rest := strings.NewReader("a\nb\n")
	if err := copyPrintable(full, rest); err == nil || rest.Len() != 0 {
		t.Errorf("a full disk: %v, %d bytes not read", err, rest.Len())
	}
}

func TestServiceUserMayNotBeRoot(t *testing.T) {
	for _, name := range []string{"root", "no-such-user-here"} {
		if got, err := credentialOf(name); err == nil {
			t.Errorf("credentialOf(%s) = %+v", name, got)
		}
	}
}

func TestScanWithoutCollector(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root it would start itself as another user")
	}
	var out, errOut bytes.Buffer
	code := run([]string{"scan", "--json", "--config", writeConfig(t, "")}, &out, &errOut, func(string) string { return "" })
	if code != exitError || out.Len() != 0 || !strings.Contains(errOut.String(), "Cannot reach the collector") {
		t.Errorf("code %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

// Every kind of finding has a title, and the SSH advice says first how not to
// lock oneself out.
func TestServerFindingTexts(t *testing.T) {
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "uz"} {
		for kind, subjects := range map[string][]string{
			checks.KindOS:         {checks.SubjectSecurityUpdates, checks.SubjectOtherRepository, checks.SubjectOldLists},
			checks.KindAutoUpdate: {checks.SubjectAutoUpdateOff, checks.SubjectNotRunning},
			checks.KindReboot:     {checks.SubjectReboot}, checks.KindRestart: {checks.SubjectServices},
			checks.KindSSH: {checks.SubjectEmptyPasswords, checks.SubjectPasswords},
			checks.KindEOL: {"php"}, checks.KindPort: {"redis 6379/tcp"}, checks.KindSecretFile: {"example.com/.env"}, checks.KindServerQalqon: {checks.SubjectServerQalqon},
		} {
			for _, subject := range subjects {
				var out strings.Builder
				terminal{texts: texts, lang: lang}.findingText(&out, model.Finding{Kind: kind, Subject: subject,
					Severity: model.Yellow, Target: "9", Port: 6379, Names: []string{"nginx"}})
				if text := out.String(); strings.Contains(text, "scan.") || strings.Contains(text, "{") || strings.Contains(text, "()") {
					t.Errorf("%s %s %s:\n%s", lang, kind, subject, text)
				}
				if warning := strings.Index(out.String(), "⚠️"); kind == checks.KindSSH &&
					(warning < 0 || strings.Index(out.String(), "systemctl reload") < warning) {
					t.Errorf("%s: no warning before the SSH advice:\n%s", lang, out.String())
				}
			}
		}
	}
}

func TestDiskAndCertificateTexts(t *testing.T) {
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	for reason, kind := range map[string]string{checks.ReasonDiskFull: checks.KindDisk, checks.ReasonDiskFiles: checks.KindDisk,
		checks.ReasonCertSoon: checks.KindCertificate, checks.ReasonCertEnded: checks.KindCertificate} {
		for _, lang := range []string{"en", "uz"} {
			var out strings.Builder
			terminal{texts: texts, lang: lang}.findingText(&out, model.Finding{Kind: kind, Subject: "a.example", Severity: model.Red, Current: "97%", Reasons: []string{reason}})
			if text := out.String(); strings.Contains(text, "scan.") || strings.Contains(text, "{") || !strings.Contains(text, "a.example") || !strings.Contains(text, "sudo") {
				t.Errorf("%s %s:\n%s", lang, reason, text)
			}
		}
	}
}

// A key that is written out in the code must have a text in both languages.
func TestWrittenKeysHaveTexts(t *testing.T) {
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, pattern := range []string{"*.go", "../../internal/bot/*.go", "../../internal/setup/*.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range regexp.MustCompile(`"((?:bot|setup|cli|start)\.\w*[a-z])"`).FindAllStringSubmatch(string(data), -1) {
				found++
				for _, lang := range []string{"en", "uz"} {
					if texts.T(lang, key[1], nil) == key[1] {
						t.Errorf("%s: no text for %s", lang, key[1])
					}
				}
			}
		}
	}
	if found < 80 {
		t.Error("only", found, "keys were found")
	}
}
