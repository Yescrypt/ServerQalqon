package assess

import "testing"

// The orders are those of Gem::Version.
func TestGemAndGoOrder(t *testing.T) {
	for ecosystem, ordered := range map[string][]string{
		"RubyGems": {"1.0.a", "1.0.a1", "1.0.b1", "1.0.0-1", "1.0.0.rc1", "1.0.0.rc2", "1", "1.0.1", "3.0.9", "3.0.9.1", "3.0.10"},
		"Go":       {"0.0.0-20200101000000-abcdefabcdef", "0.1.0", "1.21.0-0", "1.21.0", "1.21.3"},
	} {
		for i := 1; i < len(ordered); i++ {
			low, ok := parseVersion(ecosystem, ordered[i-1])
			high, ok2 := parseVersion(ecosystem, ordered[i])
			if !ok || !ok2 || low.compare(high) != -1 || high.compare(low) != 1 {
				t.Errorf("%s: %s < %s", ecosystem, ordered[i-1], ordered[i])
			}
		}
	}
	short, _ := parseVersion("RubyGems", "1.0")
	long, _ := parseVersion("RubyGems", "1.0.0.0")
	if short.compare(long) != 0 {
		t.Error("1.0 and 1.0.0.0")
	}
}
