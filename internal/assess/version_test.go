package assess

import (
	"strings"
	"testing"
)

// Each list is in strictly rising order.
var orderedVersions = map[string][]string{
	"npm": {
		"0", "0.0.1", "0.9", "1.0.0-0", "1.0.0-2", "1.0.0-10", "1.0.0-99999999999999999999",
		"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
		"1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "9.0.0", "10.0.0", "99999999999999999999.0.0",
	},
	"PyPI": {
		"0", "1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0+abc", "1.0+abc.1",
		"1.0+1", "1.0.post1.dev1", "1.0.post1", "1.0.1", "9.0", "10.0", "1!0.1",
	},
	"Packagist": {
		"0", "1.0.0-dev", "1.0.0-alpha-dev", "1.0.0-alpha", "1.0.0-alpha0", "1.0.0-alpha2",
		"1.0.0-alpha10", "1.0.0-beta", "1.0.0-RC1", "1.0.0", "1.0.0-patch", "1.0.0-p1",
		"1.0.0.1", "9.0", "10.0",
	},
}

func mustParse(t *testing.T, ecosystem, text string) version {
	t.Helper()
	v, ok := parseVersion(ecosystem, text)
	if !ok {
		t.Fatalf("%s %q: not parsed", ecosystem, text)
	}
	return v
}

func TestCompareOrder(t *testing.T) {
	for ecosystem, list := range orderedVersions {
		for i, a := range list {
			for j, b := range list {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				got := mustParse(t, ecosystem, a).compare(mustParse(t, ecosystem, b))
				if got != want {
					t.Errorf("%s: compare(%q, %q) = %d, want %d", ecosystem, a, b, got, want)
				}
			}
		}
	}
}

func TestCompareEqual(t *testing.T) {
	tests := []struct{ ecosystem, a, b string }{
		{"npm", "0", "0.0.0"},
		{"npm", "v1.2.3", "=1.2.3+build.5"},
		{"PyPI", "1.0", "v1.0.0.0"},
		{"PyPI", "1.0a1", "1.0-ALPHA.1"},
		{"PyPI", "1.0rc1", "1.0.preview_1"},
		{"PyPI", "1.0rc0", "1.0c"},
		{"PyPI", "1.0.post1", "1.0-1"},
		{"PyPI", "1.0.post2", "1.0rev2"},
		{"PyPI", "1.0+a.1", "1.0+A-01"},
		{"Packagist", "v1", "1.0.0.0"},
		{"Packagist", "1.0.0-RC1", "1.0.0rc.1"},
		{"Packagist", "1.0-pl1", "1.0_PATCH1"},
		{"Packagist", "1.0-stable", "1.0+build"},
	}
	for _, test := range tests {
		got := mustParse(t, test.ecosystem, test.a).compare(mustParse(t, test.ecosystem, test.b))
		if got != 0 {
			t.Errorf("%s: compare(%q, %q) = %d, want 0", test.ecosystem, test.a, test.b, got)
		}
	}
}

func TestNotComparable(t *testing.T) {
	long := "1." + strings.Repeat("1", maxVersionLength)
	tests := map[string][]string{
		"npm":       {"", "v", "1.2.3.4", "1.x", "latest", "1.0.0-", "1.0.0-a..b", "^1.0", "1.0\n2", long},
		"PyPI":      {"", "1.0.x", "1.0+", "1.0-foo", ">=1", "1..0", "!1", long},
		"Packagist": {"", "dev-main", "dev-master", "1.x-dev", "2.0.x-dev", "1.2.3.4.5", "^1.0", "1.0-foo", long},
		"crates.io": {"1.0.0"},
	}
	for ecosystem, texts := range tests {
		for _, text := range texts {
			if _, ok := parseVersion(ecosystem, text); ok {
				t.Errorf("%s: %q parsed, want false", ecosystem, text)
			}
		}
	}
}

func TestPrerelease(t *testing.T) {
	tests := []struct {
		ecosystem, text string
		want            bool
	}{
		{"npm", "1.0.0", false},
		{"npm", "1.0.0-rc.1", true},
		{"PyPI", "1.0.post1", false},
		{"PyPI", "1.0rc1", true},
		{"PyPI", "1.0.post1.dev1", true},
		{"Packagist", "1.0", false},
		{"Packagist", "1.0-p1", false},
		{"Packagist", "1.0-beta", true},
		{"Packagist", "1.0-p1-dev", true},
		{"Packagist", "1.0-stable-dev", true},
	}
	for _, test := range tests {
		if got := mustParse(t, test.ecosystem, test.text).prerelease(); got != test.want {
			t.Errorf("%s %q: prerelease = %v", test.ecosystem, test.text, got)
		}
	}
}

func TestMajor(t *testing.T) {
	if got := mustParse(t, "npm", "05.1.0").major(); got != "5" {
		t.Errorf("major = %q, want 5", got)
	}
	if got := mustParse(t, "PyPI", "0.4").major(); got != "0" {
		t.Errorf("major = %q, want 0", got)
	}
	if got := mustParse(t, "PyPI", "2!4.0").major(); got != "2!4" {
		t.Errorf("major = %q, want 2!4", got)
	}
}

func TestBreakRisk(t *testing.T) {
	tests := []struct{ ecosystem, current, target, want string }{
		{"npm", "5.2.1", "5.2.8", "low"},
		{"npm", "5.1.0", "5.2.0", "medium"},
		{"npm", "4.0.0", "5.0.0", "high"},
		{"npm", "0.4.0", "0.5.0", "high"},
		{"npm", "0.4.0", "0.4.1", "low"},
		{"PyPI", "4.2", "5.0", "high"},
		{"PyPI", "5.0", "5.1", "medium"},
		{"PyPI", "1.0", "1!1.0", "high"},
		{"Packagist", "1.2.3.1", "1.2.3.2", "low"},
		{"Packagist", "dev-main", "1.0", "medium"},
		{"npm", "1.0.0", "", "medium"},
	}
	for _, test := range tests {
		if got := breakRisk(test.ecosystem, test.current, test.target); got != test.want {
			t.Errorf("breakRisk(%s, %q, %q) = %s, want %s",
				test.ecosystem, test.current, test.target, got, test.want)
		}
	}
}

func FuzzCompare(f *testing.F) {
	f.Add("1.0.0-rc.1", "1.0.0")
	f.Add("1!1.0a1.post2.dev3+x.1", "v1.0")
	f.Add("1.0.0.0-patch1-dev+b", "0")
	f.Fuzz(func(t *testing.T, a, b string) {
		for ecosystem := range orderedVersions {
			x, xOK := parseVersion(ecosystem, a)
			y, yOK := parseVersion(ecosystem, b)
			breakRisk(ecosystem, a, b)
			if xOK && x.compare(x) != 0 {
				t.Errorf("%s: compare(%q, itself) != 0", ecosystem, a)
			}
			if xOK && yOK && x.compare(y) != -y.compare(x) {
				t.Errorf("%s: compare(%q, %q) is not antisymmetric", ecosystem, a, b)
			}
		}
	})
}
