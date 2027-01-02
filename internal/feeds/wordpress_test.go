package feeds

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func wp(ecosystem, name string) model.Package {
	return model.Package{Ecosystem: ecosystem, Name: name, Version: "1.0"}
}

func TestOffered(t *testing.T) {
	samples := map[string]string{
		"/plugins/info/1.0/akismet.json":         "wordpress-plugin-akismet.json",
		"/plugins/info/1.0/gravityforms.json":    "wordpress-plugin-missing.json",
		"/plugins/info/1.0/display-widgets.json": "wordpress-plugin-closed.json",
		"/themes/info/1.2/":                      "wordpress-theme-twentyfifteen.json",
		"/core/version-check/1.7/":               "wordpress-version-check.json",
	}
	asked := []string{}
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.String())
		if strings.Contains(r.URL.Path, "gravity") || strings.Contains(r.URL.Path, "display") {
			w.WriteHeader(http.StatusNotFound)
		}
		_, _ = w.Write(testSample(t, samples[r.URL.Path]))
	}, "secret-*")
	offer := func(p model.Package) Offer {
		got, err := f.Offered(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := offer(wp(ecosystemWPPlugin, "akismet")); !got.Known || !slices.Equal(got.Versions, []string{"5.7.2"}) {
		t.Errorf("plugin: %+v", got)
	}
	if got := offer(wp(ecosystemWPTheme, "twentyfifteen")); !slices.Equal(got.Versions, []string{"4.3"}) {
		t.Errorf("theme: %+v", got)
	}
	if got := offer(wp(ecosystemWPCore, "wordpress")); !slices.Contains(got.Versions, "7.2") || !slices.Contains(got.Versions, "6.8.13") {
		t.Errorf("core: %+v", got)
	}
	for _, name := range []string{"gravityforms", "display-widgets"} {
		if got := offer(wp(ecosystemWPPlugin, name)); !got.Known || len(got.Versions) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	before := len(asked)
	if got := offer(wp(ecosystemWPPlugin, "secret-shop")); got.Known || len(asked) != before {
		t.Errorf("private: %+v", got)
	}
	testServer(t, f, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") })
	if got := offer(wp(ecosystemWPPlugin, "jetpack")); got.Known {
		t.Errorf("empty answer: %+v", got)
	}
}

func TestOSVWordPressWithoutVersion(t *testing.T) {
	q := &osvQuery{ecosystem: ecosystemWPPlugin, name: "x"}
	body, err := json.Marshal(q.question(""))
	if err != nil || strings.Contains(string(body), "version") {
		t.Errorf("%s %v", body, err)
	}
	var record osvRecord
	if err := json.Unmarshal([]byte(`{"affected":[{"package":{"ecosystem":"WordPress:Plugin","name":"x"},"ranges":[{"type":"NEW","events":[{"introduced":"0"}]}]}]}`), &record); err != nil {
		t.Fatal(err)
	}
	got := record.affected([]osvPackage{{ecosystemWPPlugin, "x"}})
	if len(got) != 1 || !slices.Equal(got[0].Ranges, []Range{{}}) {
		t.Errorf("%+v", got)
	}
	o := &fakeOSV{batch: listing(nil)}
	f := testFeeds(t, o.ServeHTTP)
	for _, r := range check(t, f, wp(ecosystemWPPlugin, "x"), wp(ecosystemWPCore, "wordpress")) {
		if r.Reason != "" {
			t.Errorf("%+v", r)
		}
	}
	if strings.Contains(strings.Join(o.seen, ""), `"version"`) {
		t.Errorf("sent %q", o.seen)
	}
}
