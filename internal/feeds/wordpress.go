// This file asks the directory of wordpress.org which versions it offers. Only
// the slug of a plugin or theme is sent, and never a private one.
package feeds

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

const (
	wordPressAPI    = "https://api.wordpress.org/"
	wordPressPeriod = 23 * time.Hour
)

// Offer is what the directory has for one package.
type Offer struct {
	Known bool // false: nothing is known, the directory was not asked or did not answer
	// Versions is empty when Known and the directory does not have it: a
	// premium or own plugin, or a closed one.
	Versions []string
}

// Offered returns the newest version of a plugin or theme, and of WordPress the
// newest one of every branch.
func (f *Feeds) Offered(ctx context.Context, p model.Package) (Offer, error) {
	address := offerAddress(p)
	if address == "" || f.isPrivate(p) {
		return Offer{}, nil
	}
	saved, err := f.savedCopy(ctx, "offer:"+p.Ecosystem+"/"+p.Name)
	if err != nil {
		return Offer{}, err
	}
	var old Offer
	if json.Unmarshal(saved.Body, &old) != nil {
		old = Offer{}
	}
	if old.Known && f.isFresh(saved, wordPressPeriod) {
		return old, nil
	}
	found := Offer{Known: true}
	_, err = f.client.do(ctx, request{address: address, read: func(source io.Reader) (err error) {
		found.Versions, err = parseOffer(source, p.Ecosystem)
		return err
	}})
	// 404 is the answer for an unknown and for a closed one.
	if err != nil && !(p.Ecosystem != ecosystemWPCore && hasStatus(err, http.StatusNotFound)) {
		return old, ctx.Err()
	}
	if err != nil {
		found.Versions = nil
	}
	body, err := json.Marshal(found)
	if err != nil {
		return Offer{}, err
	}
	return found, f.store.SaveFeeds(ctx, store.FeedEntry{Key: saved.Key, Body: body, FetchedAt: f.checkTime()})
}

// offerAddress returns "" for what must not be asked.
func offerAddress(p model.Package) string {
	if !gemName.MatchString(p.Name) { // slugs have the same letters
		return ""
	}
	switch p.Ecosystem {
	case ecosystemWPCore:
		return wordPressAPI + "core/version-check/1.7/"
	case ecosystemWPPlugin:
		return wordPressAPI + "plugins/info/1.0/" + p.Name + ".json"
	case ecosystemWPTheme:
		query := url.Values{"action": {"theme_information"}, "request[slug]": {p.Name}}
		return wordPressAPI + "themes/info/1.2/?" + query.Encode()
	}
	return ""
}

// parseOffer fails for an answer without a version: it must not look like
// "not in the directory".
func parseOffer(source io.Reader, ecosystem string) ([]string, error) {
	var answer struct {
		Version string `json:"version"`
		Offers  []struct {
			Version string `json:"version"`
		} `json:"offers"`
	}
	if err := json.NewDecoder(source).Decode(&answer); err != nil {
		return nil, errContent
	}
	all := []string{answer.Version}
	if ecosystem == ecosystemWPCore {
		all = nil
		for _, offer := range answer.Offers {
			all = append(all, offer.Version)
		}
	}
	versions := []string{}
	for _, version := range all {
		if plainVersion.MatchString(version) {
			versions = append(versions, version)
		}
	}
	if len(versions) == 0 {
		return nil, errContent
	}
	return osvUnique(versions), nil
}
