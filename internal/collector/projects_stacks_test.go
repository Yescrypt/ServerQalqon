package collector

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	stacksGoMod   = "module x\n\ngo 1.22\n\nrequire gopkg.in/yaml.v3 v3.0.1\n"
	stacksGemLock = "GEM\n  specs:\n    rack (3.0.0)\n\nDEPENDENCIES\n  rack\n"
)

// stacksSites creates one project of each kind, with all that it brings along.
func stacksSites(t *testing.T, root string) {
	t.Helper()
	for name, content := range map[string]string{
		"srv/api/go.mod":                              stacksGoMod,
		"srv/api/vendor/gopkg.in/yaml.v3/go.mod":      stacksGoMod,
		"srv/shop/Gemfile":                            "gem 'rack'",
		"srv/shop/Gemfile.lock":                       stacksGemLock,
		"srv/shop/vendor/bundle/ruby/a/Gemfile":       "x",
		"srv/shop/.bundle/ruby/Gemfile":               "x",
		"srv/blog/wp-includes/version.php":            "<?php\n$wp_version = '6.8.1';\n",
		"srv/blog/wp-includes/sodium/composer.json":   "{}",
		"srv/blog/wp-content/plugins/a/a.php":         "<?php\n/*\nPlugin Name: A\nVersion: 1.0\n*/",
		"srv/blog/wp-content/plugins/a/package.json":  "{}",
		"srv/blog/wp-content/plugins/a/composer.json": "{}",
		"srv/blog/wp-content/themes/b/package.json":   "{}",
	} {
		procTestFile(t, filepath.Join(root, name), content)
	}
}

func TestProjectsNewStacks(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "puma 6.4 (tcp:", exe: "/usr/bin/ruby3.2", cgroup: "/system.slice/shop.service"},
		procTestProcess{pid: 21, comm: "php", exe: "/usr/bin/php8.4", cgroup: "/system.slice/cron.service"})
	stacksSites(t, h.root)
	procTestFile(t, filepath.Join(h.root, "srv/idle/Gemfile.lock"), stacksGemLock)
	h.process(20, "/srv/shop", 100)
	h.process(21, "/srv/blog/wp-content/plugins/a", 100)
	projects := h.expect(0, "/srv/api", "/srv/blog", "/srv/idle", "/srv/shop")
	got := map[string]string{}
	for _, p := range projects {
		got[p.Path] = p.Stack + " " + p.Running
		if len(p.Packages) == 0 || p.Incomplete {
			t.Errorf("%+v", p)
		}
	}
	for path, want := range map[string]string{"/srv/api": "go unknown", "/srv/blog": "wordpress unknown", "/srv/idle": "ruby no", "/srv/shop": "ruby yes"} {
		if got[path] != want {
			t.Errorf("%s: got %q, want %q", path, got[path], want)
		}
	}
}

func TestProjectsNewStacksInContainer(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	root := h.container(projectTestID, "shop", "/srv", 50)
	stacksSites(t, root)
	for _, p := range h.expect(0, "/srv/api", "/srv/blog", "/srv/shop") {
		if want := map[bool]string{true: "yes", false: "unknown"}[p.Stack == "ruby"]; p.Running != want {
			t.Errorf("%s: %s", p.Path, p.Running)
		}
	}
}

// What a package manager has downloaded is not a project, wherever it is.
func TestProjectsCachesAreLeftOut(t *testing.T) {
	h := projectTestNew(t)
	for _, name := range []string{
		"home/u/go/pkg/mod/gopkg.in/yaml.v3@v3.0.1/go.mod",
		"srv/cache/x@v0.0.0-2024/go.mod",
		"home/u/.gem/ruby/3.2.0/gems/rack-3.0.0/Gemfile",
		"home/u/.rvm/gems/ruby-3.2/gems/puma-6.4.0/Gemfile",
	} {
		procTestFile(t, filepath.Join(h.root, name), "x")
	}
	for _, home := range []string{"home/u/.gem/ruby/3.2.0", "home/u/.rvm/gems/ruby-3.2"} {
		for _, name := range []string{"specifications", "extensions"} {
			if err := os.MkdirAll(filepath.Join(h.root, home, name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	h.expect(0)
	procTestFile(t, filepath.Join(h.root, "srv/gems/Gemfile.lock"), stacksGemLock) // only a name
	h.expect(0, "/srv/gems")
}
