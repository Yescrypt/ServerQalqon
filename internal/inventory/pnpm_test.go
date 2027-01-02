package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pnpmProject is the tree of the real install behind current-lock.yaml: the
// folder of lodash 4.17.15 is a leftover, 3.10.1 is a really used second one.
func pnpmProject(t *testing.T, lock string) *Found {
	t.Helper()
	files := map[string]string{"package.json": "{}", "node_modules/.pnpm/lock.yaml": lock}
	for folder, name := range map[string]string{"js-tokens@3.0.2": "js-tokens", "lodash@3.10.1": "lodash",
		"lodash@4.17.15": "lodash", "lodash@4.17.21": "lodash", "loose-envify@1.4.0": "loose-envify"} {
		_, version, _ := strings.Cut(folder, "@")
		files["node_modules/.pnpm/"+folder+"/node_modules/"+name+"/package.json"] = `{"name":"` + name + `","version":"` + version + `"}`
	}
	dir := testFolder(t, files)
	for link, target := range map[string]string{"lodash": "lodash@4.17.21/node_modules/lodash",
		"old-lodash": "lodash@3.10.1/node_modules/lodash", "loose-envify": "loose-envify@1.4.0/node_modules/loose-envify"} {
		if err := os.Symlink(".pnpm/"+target, filepath.Join(dir.Name(), "node_modules", link)); err != nil {
			t.Fatal(err)
		}
	}
	return readNode(t.Context(), dir)
}

func TestPnpmLeftovers(t *testing.T) {
	sample, err := os.ReadFile("../../testdata/projects/pnpm/current-lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const used = "js-tokens@3.0.2 lodash@3.10.1 lodash@4.17.21 loose-envify@1.4.0"
	const all = "js-tokens@3.0.2 lodash@3.10.1 lodash@4.17.15 lodash@4.17.21 loose-envify@1.4.0"
	found := pnpmProject(t, string(sample))
	if versions(*found) != used || len(found.Notes) != 1 || found.Incomplete() {
		t.Errorf("real: %+v", found)
	}
	// Nothing may be hidden by a list that does not fit.
	for name, lock := range map[string]string{
		"missing packages": "lockfileVersion: '9.0'\npackages:\n  js-tokens@3.0.2: {}\nsnapshots:\n",
		"cut off":          string(sample)[:strings.Index(string(sample), "  loose-envify@1.4.0:\n    resolution")],
		"empty":            "",
		"not a lock file":  "\x00\x01",
		"bad name":         strings.Replace(string(sample), "  js-tokens@3.0.2:", "  js-tokens@3 0:", 1),
	} {
		if found := pnpmProject(t, lock); versions(*found) != all {
			t.Errorf("%s: %s", name, versions(*found))
		}
	}
}
