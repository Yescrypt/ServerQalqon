package feeds

import (
	"net/http"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestReleaseDateRubyGemsAndGo(t *testing.T) {
	gem := model.Package{Ecosystem: ecosystemRubyGems, Name: "rack", Version: "3.2.9"}
	module := model.Package{Ecosystem: ecosystemGo, Name: "github.com/BurntSushi/toml", Version: "1.6.0"}
	samples := map[string]string{
		"/api/v1/versions/rack.json":                   "rubygems-rack.json",
		"/github.com/!burnt!sushi/toml/@v/v1.6.0.info": "goproxy-toml-info.json",
	}
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		name, ok := samples[r.URL.Path]
		if !ok {
			t.Errorf("asked %s", r.URL.Path)
		}
		_, _ = w.Write(testSample(t, name))
	})
	if date := testDate(t, f, gem); date.At.Format(time.RFC3339Nano) != "2026-11-20T23:14:58.183Z" {
		t.Errorf("gem: %+v", date)
	}
	// An old commit time proves nothing.
	if date := testDate(t, f, module); date.Known {
		t.Errorf("old module: %+v", date)
	}
	f.client.now = func() time.Time { return time.Date(2025, 12, 19, 0, 0, 0, 0, time.UTC) }
	if date := testDate(t, f, module); !date.Known {
		t.Errorf("young module: %+v", date)
	}
	if got := goInfoAddress("github.com/docker/docker", "20.10.7"); got != "https://proxy.golang.org/github.com/docker/docker/@v/v20.10.7+incompatible.info" {
		t.Error(got)
	}
}

func TestPrivateGoAndGems(t *testing.T) {
	f := &Feeds{private: []string{"github.com/acme", "acme-*"}}
	for _, p := range []model.Package{
		{Ecosystem: ecosystemGo, Name: "github.com/Acme/billing", Version: "1.0.0"},
		{Ecosystem: ecosystemRubyGems, Name: "acme-billing", Version: "1.0.0"},
	} {
		if f.osvSkip(p) != ReasonPrivate {
			t.Errorf("%s is sent", p.Name)
		}
	}
}
