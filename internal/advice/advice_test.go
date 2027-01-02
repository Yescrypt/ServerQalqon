package advice

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/i18n"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func finding(manager, name string) model.Finding {
	return model.Finding{
		Kind: model.KindPackage, Manager: manager, Subject: name, Path: "/srv/shop api", Target: "1.2.3",
		Fixes: []model.Fix{{Current: "1.0.0", Target: "1.2.3"}},
	}
}

// nameFor gives a normal name in the form of the manager.
func nameFor(manager string) string {
	if manager == "composer" {
		return "vendor/pack.age_x"
	}
	if manager == "go" { // a module path starts with a domain
		return "pack.age/x_y"
	}
	return "pack.age_x"
}

func TestImpact(t *testing.T) {
	tests := []struct {
		name    string
		cwes    []string
		reasons []string
		want    string
	}{
		{"command", []string{"CWE-78"}, nil, "impact.command"},
		{"worst wins", []string{"CWE-1333", "CWE-20", "CWE-89", "CWE-94"}, nil, "impact.command"},
		{"specific before general", []string{"CWE-20", "CWE-400"}, nil, "impact.dos"},
		{"unknown one is skipped", []string{"CWE-99999", "CWE-79"}, nil, "impact.xss"},
		{"malicious wins", []string{"CWE-78"}, []string{assess.ReasonMalicious}, "impact.malicious"},
		{"malicious without CWE", nil, []string{assess.ReasonMalicious}, "impact.malicious"},
		{"prototype", []string{"CWE-1321"}, nil, "impact.prototype"},
		{"unknown", []string{"CWE-99999", "", "78"}, nil, ""},
		{"none", nil, nil, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := Impact(model.Finding{CWEs: test.cwes, Reasons: test.reasons}); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestImpactTable(t *testing.T) {
	seen := map[string]bool{}
	for _, impact := range impacts {
		for _, cwe := range impact.cwes {
			if seen[cwe] || !regexp.MustCompile(`^CWE-[1-9][0-9]*$`).MatchString(cwe) {
				t.Errorf("%s: %s is repeated or malformed", impact.key, cwe)
			}
			seen[cwe] = true
		}
	}
}

// Every key in the source has a text in both languages. The keys are taken
// from the source, so a new one cannot be forgotten here.
func TestLocales(t *testing.T) {
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, file := range []string{"impact.go", "commands.go", "templates.go"} {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if text, ok := n.(*ast.BasicLit); ok && regexp.MustCompile(`^"(impact|commands)\.[a-z_]+"$`).MatchString(text.Value) {
				keys[strings.Trim(text.Value, `"`)] = true
			}
			return true
		})
	}
	if len(keys) < 50 {
		t.Fatalf("only %d keys found", len(keys))
	}
	for key := range keys {
		en, uz := texts.T("en", key, nil), texts.T("uz", key, nil)
		// Without an Uzbek text the English one comes back.
		if en == key || uz == key || en == uz || strings.ContainsAny(en+uz, "<>&{}") {
			t.Errorf("%s: en %q, uz %q", key, en, uz)
		}
	}
}

func TestLines(t *testing.T) {
	const as = `sudo -u "$(stat -c %U .)" -H setsid -w `
	const composerLine = as + `composer update --with-dependencies --with 'vendor/package:1.2.3' -- 'vendor/package'`
	override := func(field, manager string) []string {
		return []string{as + `npm pkg set -- '` + field + `[@scope/na.me_x]=1.2.3'`, as + manager + ` install`}
	}
	packageJSON := as + "cp package.json package.json.old"
	pnpmLock, yarnLock := as+"cp pnpm-lock.yaml pnpm-lock.yaml.old", as+"cp yarn.lock yarn.lock.old"
	composerFiles := []string{as + "cp composer.json composer.json.old", as + "cp composer.lock composer.lock.old"}
	tests := []struct {
		manager, name string
		indirect      bool
		want          []string // after "cd"
		note          string
	}{
		{"npm", "@scope/na.me_x", false, []string{packageJSON, as + `npm install -- '@scope/na.me_x@1.2.3'`}, ""},
		{"npm", "@scope/na.me_x", true, append([]string{packageJSON}, override("overrides", "npm")...), "commands.override"},
		{"pnpm", "next", false, []string{packageJSON, pnpmLock, as + `pnpm update 'next@1.2.3'`}, ""},
		{"pnpm", "@scope/na.me_x", true, append([]string{packageJSON, pnpmLock}, override("pnpm.overrides", "pnpm")...), "commands.override_pnpm"},
		{"yarn", "next", false, []string{packageJSON, yarnLock, as + `yarn upgrade 'next@1.2.3'`}, "commands.yarn"},
		{"yarn", "@scope/na.me_x", true, append([]string{packageJSON, yarnLock}, override("resolutions", "yarn")...), "commands.override"},
		{"composer", "vendor/package", false, slices.Concat(composerFiles, []string{as + `composer require --no-update -- 'vendor/package:^1.2.3'`, composerLine}), ""},
		{"composer", "vendor/package", true, slices.Concat(composerFiles, []string{composerLine}), "commands.indirect"},
		{"pip", "django", false, []string{as + "cp requirements.txt requirements.txt.old", as + `venv/bin/python -m pip install -- 'django==1.2.3'`}, "commands.pip"},
		{"poetry", "django", false, []string{as + "cp poetry.lock poetry.lock.old", as + `poetry update -- 'django'`}, "commands.poetry_range"},
		{"uv", "django", true, []string{as + "cp uv.lock uv.lock.old", as + `uv lock --upgrade-package 'django==1.2.3'`, as + `uv sync --inexact`}, "commands.uv_range"},
		{"go", "github.com/Acme/lib/v2", true, []string{as + "cp go.mod go.mod.old", as + "cp go.sum go.sum.old", as + `go get 'github.com/Acme/lib/v2@v1.2.3'`, as + `go mod tidy`}, "commands.go_rebuild"},
		{"bundler", "rails", false, []string{as + "cp Gemfile Gemfile.old", as + "cp Gemfile.lock Gemfile.lock.old", as + `bundle update --conservative 'rails'`}, "commands.bundle_range"},
	}
	for _, test := range tests {
		f := finding(test.manager, test.name)
		if test.indirect {
			f.Reasons = []string{assess.ReasonIndirect}
		}
		got := For(f)
		want := strings.Join(append([]string{"cd -- '/srv/shop api'", `[ "$(stat -c %u .)" -ne 0 ]`}, test.want...), " &&\n")
		if text := strings.Join(got.Lines, "\n"); text != want {
			t.Errorf("%s indirect=%v: got\n%s\nwant\n%s", test.manager, test.indirect, text, want)
		}
		wantNotes := []string{"commands.owner", "commands.restart"}
		if test.note != "" {
			wantNotes = append([]string{test.note}, wantNotes...)
		}
		if !slices.Equal(got.Notes, wantNotes) {
			t.Errorf("%s indirect=%v: notes %v", test.manager, test.indirect, got.Notes)
		}
	}
}

func TestNoCommand(t *testing.T) {
	tests := []struct {
		name   string
		change func(*model.Finding)
		want   []string
	}{
		{"malicious", func(f *model.Finding) { f.Reasons = []string{assess.ReasonMalicious} }, []string{"commands.malicious", "commands.change_secrets"}},
		{"no fix", func(f *model.Finding) { f.Target = "" }, []string{"commands.no_fix"}},
		{"manual", func(f *model.Finding) { f.Target, f.Fixes[0].Notes = "", []string{assess.NoteManual} }, []string{"commands.check_manually"}},
		{"several targets", func(f *model.Finding) { f.Target = "1.2.3, 2.0.1" }, []string{"commands.several_versions"}},
		{"several versions", func(f *model.Finding) { f.Fixes = append(f.Fixes, model.Fix{Current: "0.9", Target: "1.2.3"}) }, []string{"commands.several_versions"}},
		{"container", func(f *model.Finding) { f.Container = "web"; f.Fixes[0].WaitUntil = time.Now() }, []string{"commands.container", "commands.wait"}},
		{"no manager", func(f *model.Finding) { f.Manager = "" }, []string{"commands.manager_unknown"}},
		{"new manager", func(f *model.Finding) { f.Manager = "bun; id" }, []string{"commands.manager_unknown"}},
		{"no path", func(f *model.Finding) { f.Path = "" }, []string{"commands.unsafe_path"}},
		{"another kind", func(f *model.Finding) { f.Kind = "port" }, []string{"commands.not_package"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := finding("npm", "next")
			test.change(&f)
			if got := For(f); len(got.Lines) != 0 || !slices.Equal(got.Notes, test.want) {
				t.Errorf("got %+v, want %v", got, test.want)
			}
		})
	}
}

func TestNotesBesideCommand(t *testing.T) {
	f := finding("npm", "next")
	f.Reasons = []string{assess.ReasonLockOnly}
	if got := For(f); len(got.Lines) == 0 || !slices.Equal(got.Notes, []string{"commands.lock_only", "commands.owner", "commands.restart"}) {
		t.Errorf("%+v", got)
	}
	f.Manager, f.Fixes[0].WaitUntil = "uv", time.Now()
	if got := For(f); len(got.Lines) == 0 || !slices.Equal(got.Notes, []string{"commands.wait", "commands.uv_range", "commands.owner", "commands.restart"}) {
		t.Errorf("%+v", got)
	}
}

func TestWordPressHasNoCommands(t *testing.T) {
	f := finding("", "akismet")
	f.Stack = "wordpress"
	if got := For(f); len(got.Lines) != 0 || !slices.Equal(got.Notes, []string{"commands.wp_admin"}) {
		t.Errorf("%+v", got)
	}
}
