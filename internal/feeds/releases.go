// This file asks the package registries when a recommended version was
// published, so that a version that is too new is not recommended. Private
// names are never sent.
package feeds

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// pypiPeriod: a version of PyPI can be yanked and get new files later.
const pypiPeriod = 23 * time.Hour

// The names and versions that may go into an address.
var (
	npmName       = regexp.MustCompile(`^(@[A-Za-z0-9~_-][A-Za-z0-9~._-]*/)?[A-Za-z0-9~_-][A-Za-z0-9~._-]*$`)
	packagistName = regexp.MustCompile(`^[a-z0-9]([_.-]*[a-z0-9]+)*/[a-z0-9]([_.-]*[a-z0-9]+)*$`)
	pypiName      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	goName        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9~._-]*(/[A-Za-z0-9_~][A-Za-z0-9~._-]*)*$`)
	gemName       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	goMajorPath   = regexp.MustCompile(`(/v[0-9]+|^gopkg\.in/.*)$`)
	plainVersion  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~!-]{0,99}$`)
)

// ReleaseDate of one version. At and Withdrawn mean nothing when Known is false.
type ReleaseDate struct {
	Known     bool
	At        time.Time
	Withdrawn bool // yanked, only PyPI tells it
}

// ReleaseDate asks the registry of the package, once for every version.
func (f *Feeds) ReleaseDate(ctx context.Context, p model.Package) (ReleaseDate, error) {
	address := releaseAddress(p)
	if address == "" || p.Uncomparable || f.isPrivate(p) {
		return ReleaseDate{}, nil
	}
	saved, err := f.savedCopy(ctx, "release:"+p.Ecosystem+"/"+p.Name+"@"+p.Version)
	if err != nil {
		return ReleaseDate{}, err
	}
	var old ReleaseDate
	if json.Unmarshal(saved.Body, &old) != nil {
		old = ReleaseDate{}
	}
	if old.Known && (p.Ecosystem != ecosystemPyPI || f.isFresh(saved, pypiPeriod)) {
		return old, nil
	}
	found, err := f.askRelease(ctx, address, p)
	if err != nil || !found.Known {
		return old, err
	}
	body, err := json.Marshal(found)
	if err != nil {
		return ReleaseDate{}, err
	}
	return found, f.store.SaveFeeds(ctx, store.FeedEntry{Key: saved.Key, Body: body, FetchedAt: f.checkTime()})
}

// releaseAddress returns "" for what must not be asked.
func releaseAddress(p model.Package) string {
	if !plainVersion.MatchString(p.Version) {
		return ""
	}
	switch {
	case p.Ecosystem == ecosystemNPM && npmName.MatchString(p.Name):
		return "https://registry.npmjs.org/" + strings.Replace(p.Name, "/", "%2F", 1)
	case p.Ecosystem == ecosystemPyPI && pypiName.MatchString(p.Name):
		return "https://pypi.org/pypi/" + p.Name + "/" + url.PathEscape(p.Version) + "/json"
	case p.Ecosystem == ecosystemPackagist && packagistName.MatchString(p.Name):
		return "https://repo.packagist.org/p2/" + p.Name + ".json"
	case p.Ecosystem == ecosystemRubyGems && gemName.MatchString(p.Name):
		return "https://rubygems.org/api/v1/versions/" + p.Name + ".json"
	case p.Ecosystem == ecosystemGo && goName.MatchString(p.Name) && !strings.Contains(p.Name, ".."):
		return goInfoAddress(p.Name, p.Version)
	}
	return ""
}

// goInfoAddress adds "+incompatible", which the proxy wants for major 2 and
// higher of a module without the major in its path, and OSV leaves out.
func goInfoAddress(name, version string) string {
	major, _, _ := strings.Cut(version, ".")
	if major != "0" && major != "1" && !goMajorPath.MatchString(name) && !strings.Contains(version, "+") {
		version += "+incompatible"
	}
	return "https://proxy.golang.org/" + goEscape(name) + "/@v/v" + goEscape(version) + ".info"
}

// goEscape is the case encoding of the module proxy: "B" is sent as "!b".
func goEscape(text string) string {
	var escaped strings.Builder
	for _, r := range text {
		if r >= 'A' && r <= 'Z' {
			escaped.WriteByte('!')
			r += 'a' - 'A'
		}
		escaped.WriteRune(r)
	}
	return escaped.String()
}

// askRelease returns an unknown date for every trouble but a cancelled ctx.
func (f *Feeds) askRelease(ctx context.Context, address string, p model.Package) (ReleaseDate, error) {
	var found ReleaseDate
	limit := 0
	if p.Ecosystem == ecosystemNPM || p.Ecosystem == ecosystemRubyGems { // both are read piece by piece
		limit = maxStream
	}
	_, err := f.client.do(ctx, request{address: address, limit: limit, read: func(source io.Reader) (err error) {
		switch p.Ecosystem {
		case ecosystemNPM:
			found, err = parseNPMDate(source, p.Version)
		case ecosystemPyPI:
			found, err = parsePyPIDate(source)
		case ecosystemRubyGems:
			found, err = parseRubyGemsDate(source, p.Version)
		case ecosystemGo:
			found, err = parseGoDate(source, f.client.now())
		default:
			found, err = parsePackagistDate(source, p.Name, p.Version)
		}
		return err
	}})
	if err != nil || found.At.After(f.client.now()) {
		return ReleaseDate{}, ctx.Err()
	}
	return found, nil
}

func knownDate(value string) ReleaseDate {
	at, err := time.Parse(time.RFC3339, value)
	if err != nil || at.IsZero() {
		return ReleaseDate{}
	}
	return ReleaseDate{Known: true, At: at.UTC()}
}

// parseNPMDate reads time[version] of the top level. The answer can have tens
// of megabytes, so it is read token by token and nothing else is kept.
// shortcut: one single string of 50 MB would still need 300 MB of memory. The
// registry cuts readme texts, so an author cannot make one.
func parseNPMDate(source io.Reader, version string) (ReleaseDate, error) {
	decoder := json.NewDecoder(source)
	found, err := findKey(decoder, "time")
	if err != nil || !found {
		return ReleaseDate{}, err
	}
	found, err = findKey(decoder, version)
	if err != nil || !found {
		return ReleaseDate{}, err
	}
	value, err := decoder.Token()
	if err != nil {
		return ReleaseDate{}, errContent
	}
	text, _ := value.(string)
	return knownDate(text), nil
}

// findKey enters the object that comes next and stops before the value of key.
func findKey(decoder *json.Decoder, key string) (bool, error) {
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return false, errContent
	}
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return false, errContent
		}
		if name == key {
			return true, nil
		}
		if err := skipValue(decoder); err != nil {
			return false, errContent
		}
	}
	if _, err := decoder.Token(); err != nil { // the closing brace, missing when cut off
		return false, errContent
	}
	return false, nil
}

func skipValue(decoder *json.Decoder) error {
	depth := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// parsePyPIDate takes the last upload of the version. Files can be added to an
// old version, and a stolen account could hide a new, malicious one there.
func parsePyPIDate(source io.Reader) (ReleaseDate, error) {
	var answer struct {
		URLs []struct {
			Uploaded string `json:"upload_time_iso_8601"`
			Yanked   bool   `json:"yanked"`
		} `json:"urls"`
	}
	if err := json.NewDecoder(source).Decode(&answer); err != nil {
		return ReleaseDate{}, errContent
	}
	last, withdrawn := ReleaseDate{}, true
	for _, file := range answer.URLs {
		date := knownDate(file.Uploaded)
		if !date.Known {
			return ReleaseDate{}, nil // it could be the newest one
		}
		if date.At.After(last.At) {
			last = date
		}
		withdrawn = withdrawn && file.Yanked
	}
	last.Withdrawn = last.Known && withdrawn
	return last, nil
}

// parsePackagistDate uses only "published-time", which Packagist sets itself.
// "time" is the date of the commit, which the author can forge.
func parsePackagistDate(source io.Reader, name, version string) (ReleaseDate, error) {
	var answer struct {
		Minified string
		Packages map[string][]struct {
			Version   string
			Published *string `json:"published-time"`
		}
	}
	if err := json.NewDecoder(source).Decode(&answer); err != nil || answer.Packages == nil {
		return ReleaseDate{}, errContent
	}
	published := ""
	for _, entry := range answer.Packages[name] {
		// The list is "minified": a missing field is the same as in the entry
		// before, a removed one has the value "__unset".
		if entry.Published != nil {
			published = *entry.Published
		} else if answer.Minified == "" {
			published = ""
		}
		if strings.TrimPrefix(entry.Version, "v") == strings.TrimPrefix(version, "v") {
			return knownDate(published), nil
		}
	}
	return ReleaseDate{}, nil
}

// goYoung is the age below which the date of a Go version is believed.
const goYoung = 3 * 24 * time.Hour

// parseGoDate reads the .info of the module proxy. Its time is that of the
// commit, which the author can set to the past but hardly gains from setting
// to now. So only a young version is "known": it makes the owner wait, and an
// old date is never used as a proof of age.
func parseGoDate(source io.Reader, now time.Time) (ReleaseDate, error) {
	var answer struct{ Time string }
	if err := json.NewDecoder(source).Decode(&answer); err != nil {
		return ReleaseDate{}, errContent
	}
	date := knownDate(answer.Time)
	if now.Sub(date.At) >= goYoung {
		return ReleaseDate{}, nil
	}
	return date, nil
}

// parseRubyGemsDate takes the last upload of the version: one for another
// platform can be added later. "created_at" is set by rubygems.org itself,
// "built_at" by the author. Yanked versions are not in the list at all.
func parseRubyGemsDate(source io.Reader, version string) (ReleaseDate, error) {
	decoder := json.NewDecoder(source)
	if start, err := decoder.Token(); err != nil || start != json.Delim('[') {
		return ReleaseDate{}, errContent
	}
	last, unknown := ReleaseDate{}, false
	for decoder.More() {
		var entry struct {
			Number  string `json:"number"`
			Created string `json:"created_at"`
		}
		if err := decoder.Decode(&entry); err != nil {
			return ReleaseDate{}, errContent
		}
		if entry.Number != version {
			continue
		}
		date := knownDate(entry.Created)
		unknown = unknown || !date.Known // it could be the newest one
		if date.At.After(last.At) {
			last = date
		}
	}
	if _, err := decoder.Token(); err != nil { // missing when cut off
		return ReleaseDate{}, errContent
	}
	if unknown {
		return ReleaseDate{}, nil
	}
	return last, nil
}
