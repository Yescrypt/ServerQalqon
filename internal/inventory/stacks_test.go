package inventory

import (
	"slices"
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func versions(found Found) string {
	all := []string{}
	for _, p := range found.Packages {
		all = append(all, p.Name+"@"+p.Version)
	}
	return strings.Join(all, " ")
}

func TestReadGo(t *testing.T) {
	const mod = `module example.com/shop

go 1.22.0
toolchain go1.23.1

require github.com/BurntSushi/toml v1.3.2
require (
	golang.org/x/net v0.16.0 // indirect
	example.com/local v0.0.0
	example.com/forked v1.0.0
	example.com/other v1.0.0
	example.com/old v3.0.0+incompatible
)

replace example.com/local => ../local
replace (
	example.com/forked v1.0.0 => example.com/fork v1.0.1
	example.com/other v9.0.0 => example.com/fork v1.0.1
)
retract [v0.1.0, v0.2.0]
`
	found := Read(t.Context(), testFolder(t, map[string]string{"go.mod": mod}))
	const want = "example.com/fork@1.0.1 example.com/old@3.0.0+incompatible example.com/other@1.0.0 github.com/BurntSushi/toml@1.3.2 golang.org/x/net@0.16.0"
	if len(found) != 1 || versions(found[0]) != want || found[0].Manager != "go" || found[0].Source != model.SourceLock ||
		found[0].Incomplete() || indirect(&found[0]) != "golang.org/x/net" || !slices.Equal(found[0].Notes, []string{"go: 1 modules come from a local folder and are not checked"}) {
		t.Fatalf("%+v", found)
	}
	for name, broken := range map[string]string{
		"old":          "go 1.16\nrequire a.com/b v1.0.0\n",
		"cut off":      "go 1.22\nrequire (\n a.com/b v1.0.0\n",
		"no version":   "go 1.22\nrequire a.com/b\n",
		"conflict":     "go 1.22\n<<<<<<< HEAD\n",
		"bad replace":  "go 1.22\nreplace a.com/b =>\n",
		"excluded":     "go 1.22\nrequire a.com/b v1.0.0\nexclude a.com/b v1.0.0\n",
		"hostile name": "go 1.22\nrequire -rf v1.0.0\n",
	} {
		if found := Read(t.Context(), testFolder(t, map[string]string{"go.mod": broken})); len(found) != 1 || !found[0].Incomplete() {
			t.Errorf("%s: %+v", name, found)
		}
	}
}

func TestReadRuby(t *testing.T) {
	const lock = `GIT
  remote: https://example.com/own.git
  specs:
    own (0.1.0)

PATH
  remote: engines/shop
  specs:
    shop (1.0.0)
      rack

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.0-x86_64-linux)
      racc (~> 1.4)
    nokogiri (1.16.0-arm64-darwin)
    racc (1.7.3)
    rails (7.1.0.beta1)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  own!
  rails (~> 7.1)
  shop!

BUNDLED WITH
   2.5.4
`
	found := Read(t.Context(), testFolder(t, map[string]string{"Gemfile": "", "Gemfile.lock": strings.ReplaceAll(lock, "\n", "\r\n")}))
	const want = "nokogiri@1.16.0 racc@1.7.3 rails@7.1.0.beta1"
	if len(found) != 1 || versions(found[0]) != want || found[0].Manager != "bundler" || found[0].Incomplete() ||
		indirect(&found[0]) != "nokogiri racc" || !slices.Equal(found[0].Notes, []string{"ruby: 2 gems are not from rubygems.org and are not checked"}) {
		t.Fatalf("%+v", found)
	}
	for name, files := range map[string]map[string]string{
		"no lock":  {"Gemfile": ""},
		"cut off":  {"Gemfile.lock": "GEM\n  specs:\n    rack (3.0.0)\n"},
		"conflict": {"Gemfile.lock": "<<<<<<< HEAD\nDEPENDENCIES\n"},
		"bad spec": {"Gemfile.lock": "GEM\n  specs:\n    rack 3.0.0\nDEPENDENCIES\n"},
	} {
		if found := Read(t.Context(), testFolder(t, files)); len(found) != 1 || !found[0].Incomplete() {
			t.Errorf("%s: %+v", name, found)
		}
	}
}
