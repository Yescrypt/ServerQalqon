// Package feeds asks the free databases on the internet about packages and
// products: OSV, CISA KEV, EPSS, endoflife.date and the package registries.
// Good answers are saved, so that it keeps working without the internet, and
// every result tells how old it is. What is not known is reported as such.
package feeds

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// The sources that Status reports.
const (
	SourceOSV  = "osv"
	SourceKEV  = "kev"
	SourceEPSS = "epss"
	SourceEOL  = "endoflife"
)

// staleAfter is the age after which the owner has to know about it.
const staleAfter = 48 * time.Hour

// Feeds answers questions about packages and products.
type Feeds struct {
	client  *client
	store   *store.Store
	large   sync.Mutex // held while a very large answer is read
	private []string   // lower case, see isPrivate; a "*" at the end means "begins with"
}

// New needs the version of this program for the User-Agent, and the names from
// the setting private_scopes, which are never sent anywhere.
func New(saved *store.Store, version string, privateScopes []string) *Feeds {
	f := &Feeds{client: newClient(version), store: saved}
	for _, scope := range privateScopes {
		scope = strings.ToLower(strings.TrimRight(strings.TrimSuffix(strings.TrimSpace(scope), "/*"), "/"))
		if scope != "" {
			f.private = append(f.private, scope)
		}
	}
	return f
}

// isPrivate must be asked before a package name goes into any request. "@acme"
// covers "@acme/ui", "acme" covers "acme/billing" and the package "acme", and
// "acme-*" covers "acme-billing".
func (f *Feeds) isPrivate(p model.Package) bool {
	name := strings.ToLower(p.Name)
	for _, scope := range f.private {
		if p.Ecosystem == ecosystemPyPI { // its names are normalized before they come here
			scope = strings.NewReplacer("_", "-", ".", "-").Replace(scope)
		}
		start, open := strings.CutSuffix(scope, "*")
		if name == scope || strings.HasPrefix(name, scope+"/") || open && strings.HasPrefix(name, start) {
			return true
		}
	}
	return false
}

// The names that OSV uses.
const (
	ecosystemNPM       = "npm"
	ecosystemPackagist = "Packagist"
	ecosystemPyPI      = "PyPI"
	ecosystemGo        = "Go"
	ecosystemRubyGems  = "RubyGems"
	ecosystemWPCore    = "WordPress:Core"
	ecosystemWPPlugin  = "WordPress:Plugin"
	ecosystemWPTheme   = "WordPress:Theme"
)

// SourceStatus tells how fresh the data of one source is.
type SourceStatus struct {
	Source    string
	UpdatedAt time.Time // zero when it never worked
	Stale     bool      // older than 48 hours, or never fetched
}

// Status returns one entry for every source.
func (f *Feeds) Status(ctx context.Context) ([]SourceStatus, error) {
	sources := []string{SourceOSV, SourceKEV, SourceEPSS, SourceEOL}
	keys := make([]string, len(sources))
	for i, source := range sources {
		keys[i] = statusKey(source)
	}
	saved, err := f.store.Feeds(ctx, keys...)
	if err != nil {
		return nil, err
	}
	all := []SourceStatus{}
	for i, source := range sources {
		at := saved[keys[i]].FetchedAt
		age := f.client.now().Sub(at)
		// A date in the future means that the clock was wrong: the age is unknown.
		all = append(all, SourceStatus{source, at, age > staleAfter || age < -time.Hour})
	}
	return all, nil
}

func statusKey(source string) string { return "status:" + source }

// updated is the entry to save when a source has answered everything it was
// asked. A partial success must not make the data look fresh.
func (f *Feeds) updated(source string) store.FeedEntry {
	return store.FeedEntry{Key: statusKey(source), FetchedAt: f.client.now()}
}
