package bot

import (
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// WordPress only: there is a newer version, and no hole is known.
func TestOutdatedIsNoHole(t *testing.T) {
	w := linked(t, "en")
	f := model.Finding{Kind: model.KindPackage, Severity: model.Grey, Stack: "wordpress", ProjectName: "blog", Subject: "akismet", Current: "5.0", Target: "5.7.2",
		Reasons: []string{assess.ReasonOutdated}, Fixes: []model.Fix{{Current: "5.0", Target: "5.7.2"}}}
	text := w.card(f, "")
	for _, want := range []string{"akismet</code> is an old version", "no hole is known", "5.7.2"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in %s", want, text)
		}
	}
	if strings.Contains(text, "none are known yet") {
		t.Error("it speaks of attacks:", text)
	}
}
