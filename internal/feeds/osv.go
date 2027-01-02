// Asking OSV which vulnerabilities the installed packages have. First the IDs
// of all packages in batches, then the details of every new or changed ID, and
// at last the records of several databases about one problem are joined.
package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// Vulnerability is one problem. Records of several databases about it are joined.
type Vulnerability struct {
	ID      string   // the main ID
	Aliases []string // all other IDs, sorted
	CVEs    []string // sorted
	// Mentioned: CVEs only named in the text, links or "related"; set only when CVEs is empty.
	Mentioned []string
	Summary   string
	Severity  string   // as the source words it, lower case: "critical", "high", "moderate", "low"..., "" unknown
	CVSS      []string // vectors
	CWEs      []string
	Malicious bool // ID or alias starts with MAL-
	Affected  []Affected
	Complete  bool // false: details of a record are missing or outdated
}

// Affected is a package with the versions that have the problem.
type Affected struct {
	Ecosystem string
	Name      string
	Ranges    []Range
}

// Range is one stretch of bad versions.
type Range struct {
	Introduced   string
	Fixed        string
	LastAffected string
}

// PackageResult is what is known about one package.
type PackageResult struct {
	Package   model.Package
	Vulns     []Vulnerability
	CheckedAt time.Time // zero: nothing is known about this package
	Reason    string    // why it was not checked, "" when checked
}

// Why a package was not checked.
const (
	ReasonPrivate      = "private"
	ReasonUncomparable = "uncomparable"
	ReasonUnavailable  = "unavailable"
	ReasonInvalid      = "invalid"
	ReasonLimit        = "limit" // too many vulnerabilities in one call
)

const (
	osvBatchURL    = "https://api.osv.dev/v1/querybatch"
	osvVulnURL     = "https://api.osv.dev/v1/vulns/"
	osvBatchSize   = 500
	osvMaxPages    = 50
	osvParallel    = 16   // measured: 32 was slower
	osvMaxFetch    = 2000 // new details in one call, some minutes
	osvMaxName     = 214  // the limit of npm
	osvMaxVersion  = 100
	osvMaxSummary  = 300
	osvMaxMentions = 20
	osvMaxRefused  = 20       // packages in one run
	osvSaveEvery   = 200      // details
	osvMaxFound    = 50_000   // vulnerabilities of all packages in one call
	osvMaxDetail   = 4 << 20  // several come at the same time
	osvLargeDetail = 32 << 20 // one at a time, some of Ubuntu (USN) have 6 MB
	osvKeepAlive   = 7 * 24 * time.Hour
)

var (
	// An ID goes into an address and to the user, so only plain ones pass.
	osvIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)
	osvSystemID  = regexp.MustCompile(`^(?:UBUNTU|DEBIAN)-(CVE-\d{4}-\d{4,})$`)
	osvCVEID     = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)
	osvCVEInText = regexp.MustCompile(`CVE-\d{4}-\d{4,19}`)
)

// osvListed is one line of the answer to a batch.
type osvListed struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

// osvQuery is one package version that is asked about.
type osvQuery struct {
	ecosystem, name, version string

	found   []osvListed
	vulns   []Vulnerability
	online  bool // found is the complete answer of this run
	checked time.Time
	reason  string
}

func (q *osvQuery) key() string {
	return "osv:package:" + q.ecosystem + "/" + q.name + "@" + q.version
}

// Packages returns one result for every package, in the same order. Results can
// share their Vulns, so do not change them. The error is only for a broken
// database or a cancelled ctx.
//
// Call it for every project alone: an invented lock file can only use up the
// limit of its own project. complete is false when OSV did not answer
// everything. When all calls were complete, call OSVUpdated.
func (f *Feeds) Packages(ctx context.Context, packages []model.Package) (results []PackageResult, complete bool, err error) {
	results, asked, queries, complete, err := f.osvFind(ctx, packages)
	if err != nil {
		return nil, false, err
	}
	details, all, err := f.osvDetails(ctx, queries)
	if err != nil {
		return nil, false, err
	}
	osvJoinAll(queries, details)
	for i, q := range asked {
		if q != nil {
			results[i].Vulns, results[i].CheckedAt, results[i].Reason = q.vulns, q.checked, q.reason
		}
	}
	return results, complete && all, nil
}

// SystemCVEs returns the CVEs of packages of Ubuntu or Debian, in the same
// order, nil when nothing is known about a package. These two have one record
// for every CVE and its ID contains the number, so no details are loaded: an
// old kernel alone has 13000 of them. Their other records (USN, DSA) only
// repeat the same CVEs.
func (f *Feeds) SystemCVEs(ctx context.Context, packages []model.Package) (cves [][]string, complete bool, err error) {
	_, asked, _, complete, err := f.osvFind(ctx, packages)
	if err != nil {
		return nil, false, err
	}
	cves = make([][]string, len(packages))
	for i, q := range asked {
		if q == nil || q.reason != "" {
			continue
		}
		cves[i] = []string{}
		for _, listed := range q.found {
			if match := osvSystemID.FindStringSubmatch(listed.ID); match != nil {
				cves[i] = append(cves[i], match[1])
			}
		}
	}
	return cves, complete, nil
}

// osvFind asks for the list of IDs of every package. asked is nil for packages
// that are not asked, equal packages share one of the queries.
func (f *Feeds) osvFind(ctx context.Context, packages []model.Package) (results []PackageResult, asked, queries []*osvQuery, complete bool, err error) {
	results = make([]PackageResult, len(packages))
	asked = make([]*osvQuery, len(packages))
	unique := map[string]*osvQuery{}
	for i, p := range packages {
		results[i] = PackageResult{Package: p, Reason: f.osvSkip(p)}
		if results[i].Reason != "" {
			continue
		}
		q := &osvQuery{ecosystem: p.Ecosystem, name: p.Name, version: p.Version}
		// With a version OSV answers an empty list for WordPress, also for a
		// vulnerable one. So all are asked for, and the caller compares.
		if isWordPress(p.Ecosystem) {
			q.version = ""
		}
		if known := unique[q.key()]; known != nil {
			q = known
		} else {
			unique[q.key()] = q
			queries = append(queries, q)
		}
		asked[i] = q
	}
	complete = true
	refused, left := 0, osvMaxFound
	for batch := range slices.Chunk(queries, osvBatchSize) {
		f.osvAsk(ctx, batch, &refused)
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, false, err
		}
		all, err := f.osvLists(ctx, batch)
		if err != nil {
			return nil, nil, nil, false, err
		}
		complete = complete && all
		for _, q := range batch {
			if left -= len(q.found); left < 0 {
				*q = osvQuery{ecosystem: q.ecosystem, name: q.name, version: q.version, reason: ReasonLimit}
				left = 0
			}
		}
	}
	return results, asked, queries, complete, nil
}

// OSVUpdated remembers that OSV has answered everything of a whole scan.
func (f *Feeds) OSVUpdated(ctx context.Context) error {
	return f.store.SaveFeeds(ctx, f.updated(SourceOSV))
}

// osvJoinAll fills vulns. Packages with the same list share the result: a lock
// file can hold thousands of versions with the same vulnerabilities.
func osvJoinAll(queries []*osvQuery, details map[string]*osvDetail) {
	joined := map[string][]Vulnerability{}
	for _, q := range queries {
		ids := make([]string, len(q.found))
		for i, listed := range q.found {
			ids[i] = listed.ID
		}
		slices.Sort(ids)
		key := strings.Join(ids, " ")
		if _, ok := joined[key]; !ok {
			joined[key] = osvJoin(q.found, details)
		}
		q.vulns, q.found = joined[key], nil
	}
}

func isWordPress(ecosystem string) bool {
	return ecosystem == ecosystemWPCore || ecosystem == ecosystemWPPlugin || ecosystem == ecosystemWPTheme
}

// osvSkip tells why a package must not go into a request. One bad ecosystem or
// empty name makes OSV refuse the whole batch, and for versions that cannot be
// compared it answers with a wrong list.
func (f *Feeds) osvSkip(p model.Package) string {
	known := p.Ecosystem == ecosystemNPM || p.Ecosystem == ecosystemPackagist || p.Ecosystem == ecosystemPyPI ||
		p.Ecosystem == ecosystemGo || p.Ecosystem == ecosystemRubyGems || isWordPress(p.Ecosystem) ||
		strings.HasPrefix(p.Ecosystem, "Ubuntu:") || strings.HasPrefix(p.Ecosystem, "Debian:")
	switch {
	case f.isPrivate(p):
		return ReasonPrivate
	case p.Uncomparable:
		return ReasonUncomparable
	case !known || p.Name == "" || len(p.Name) > osvMaxName || p.Version == "" || len(p.Version) > osvMaxVersion:
		return ReasonInvalid
	}
	return ""
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvQuestion struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version,omitempty"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvPage struct {
	Vulns         []osvListed `json:"vulns"`
	NextPageToken string      `json:"next_page_token"`
	// A package without vulnerabilities is "{}", so an error in its place must
	// not look like that. These are the fields of every other error of OSV.
	Code    json.RawMessage `json:"code,omitempty"`
	Message json.RawMessage `json:"message,omitempty"`
}

// osvAsk asks one batch. A refused batch is halved until the bad query is
// alone, so that all others still get their answer. When too many are refused,
// OSV has a problem and not the packages: the rest counts as not answered.
// A batch with a too large answer is halved as well.
func (f *Feeds) osvAsk(ctx context.Context, batch []*osvQuery, refused *int) {
	if *refused >= osvMaxRefused {
		return
	}
	questions := make([]osvQuestion, len(batch))
	for i, q := range batch {
		questions[i] = q.question("")
	}
	pages, err := f.osvPost(ctx, questions)
	switch {
	case (hasStatus(err, http.StatusBadRequest) || errors.Is(err, errTooLarge)) && len(batch) > 1:
		f.osvAsk(ctx, batch[:len(batch)/2], refused)
		f.osvAsk(ctx, batch[len(batch)/2:], refused)
	case hasStatus(err, http.StatusBadRequest):
		batch[0].reason = ReasonInvalid
		*refused++
	case err == nil:
		for i, q := range batch {
			f.osvCollect(ctx, q, pages[i])
		}
	case ctx.Err() == nil && !errors.Is(err, errHostRest): // said once, not for every project
		slog.Warn("the vulnerability database gave no answer", "error", err)
	}
}

func (q *osvQuery) question(pageToken string) osvQuestion {
	return osvQuestion{osvPackage{q.ecosystem, q.name}, q.version, pageToken}
}

func (f *Feeds) osvPost(ctx context.Context, questions []osvQuestion) ([]osvPage, error) {
	body, err := json.Marshal(map[string][]osvQuestion{"queries": questions})
	if err != nil {
		return nil, err
	}
	var reply struct {
		Results []*osvPage `json:"results"`
	}
	if _, err := f.client.do(ctx, request{address: osvBatchURL, body: body, read: jsonInto(&reply)}); err != nil {
		return nil, err
	}
	// The order is the only thing that says which answer is for which package.
	if len(reply.Results) != len(questions) {
		return nil, errContent
	}
	pages := []osvPage{}
	for _, page := range reply.Results {
		if page == nil || page.Code != nil || page.Message != nil {
			return nil, errContent
		}
		pages = append(pages, *page)
	}
	return pages, nil
}

// osvCollect follows the pages of one package. Only a complete list counts: a
// part of it would look like the other problems are solved.
func (f *Feeds) osvCollect(ctx context.Context, q *osvQuery, page osvPage) {
	found := page.Vulns
	for count := 1; page.NextPageToken != ""; count++ {
		if count == osvMaxPages {
			return
		}
		pages, err := f.osvPost(ctx, []osvQuestion{q.question(page.NextPageToken)})
		if err != nil {
			return
		}
		page = pages[0]
		found = append(found, page.Vulns...)
	}
	seen, unique := map[string]bool{}, []osvListed{}
	for _, v := range found {
		// Skipping only the odd ID could make the package look clean.
		if !osvIDPattern.MatchString(v.ID) {
			return
		}
		if !seen[v.ID] { // the work of joining grows with the square of repeated ones
			seen[v.ID] = true
			unique = append(unique, v)
		}
	}
	q.found, q.online, q.checked = unique, true, f.client.now()
}

// osvEmptyAfter is how long an empty list must wait until it replaces one with
// vulnerabilities. They belong to a version, so they hardly ever disappear, but
// a source that lost its data answers the same: all urgent findings would be
// told as solved. Longer than two scans.
const osvEmptyAfter = 30 * time.Hour

// osvLists saves the new lists and takes the saved ones for packages without an
// answer. It returns false when OSV did not answer for a package.
func (f *Feeds) osvLists(ctx context.Context, batch []*osvQuery) (bool, error) {
	keys := []string{}
	for _, q := range batch {
		if !q.online || len(q.found) == 0 {
			keys = append(keys, q.key())
		}
	}
	saved, err := f.store.Feeds(ctx, keys...)
	if err != nil {
		return false, err
	}
	all, save := true, []store.FeedEntry{}
	for _, q := range batch {
		if q.online && len(q.found) == 0 && f.osvTooSoon(saved[q.key()]) {
			q.online = false
		}
		if q.online {
			body, err := json.Marshal(q.found)
			if err != nil {
				return false, err
			}
			save = append(save, store.FeedEntry{Key: q.key(), Body: body, FetchedAt: q.checked})
			continue
		}
		all = all && q.reason == ReasonInvalid
		entry, ok := saved[q.key()]
		if ok && json.Unmarshal(entry.Body, &q.found) == nil {
			q.checked, q.reason = entry.FetchedAt, ""
			continue
		}
		q.found = nil
		if q.reason == "" {
			q.reason = ReasonUnavailable
		}
	}
	return all, f.store.SaveFeeds(ctx, save...)
}

// osvTooSoon tells that a saved list is too new to be replaced by an empty one.
func (f *Feeds) osvTooSoon(saved store.FeedEntry) bool {
	var found []osvListed
	if json.Unmarshal(saved.Body, &found) != nil || len(found) == 0 {
		return false
	}
	age := f.client.now().Sub(saved.FetchedAt)
	return age >= 0 && age < osvEmptyAfter
}

// osvDetail is what is saved of one record.
type osvDetail struct {
	Modified  string
	Withdrawn bool
	Vuln      Vulnerability
}

// osvWanted is one ID that some package has.
type osvWanted struct {
	id       string
	modified time.Time    // the newest that a list names
	packages []osvPackage // that have it

	detail *osvDetail // nil when nothing is known
	save   bool
	failed bool
}

// osvTime reads a time of OSV. The lists have microseconds, the records
// nanoseconds, so both are cut to compare them.
func osvTime(text string) time.Time {
	at, _ := time.Parse(time.RFC3339Nano, text) // zero when unreadable
	return at.Truncate(time.Microsecond)
}

// osvDetails returns the details of every listed ID, and false when one of them
// could not be fetched. It works in parts and saves each one: the first run can
// need thousands of records, and must not start again from nothing when it is
// interrupted. An old Ubuntu kernel has 13000 of them, so one call takes only
// some, the newest first. The others are reported with Complete false, and
// their IDs contain the CVE, so that comparing them with KEV works from the start.
func (f *Feeds) osvDetails(ctx context.Context, queries []*osvQuery) (map[string]*osvDetail, bool, error) {
	wanted := map[string]*osvWanted{}
	for _, q := range queries {
		for _, v := range q.found {
			w := wanted[v.ID]
			if w == nil {
				w = &osvWanted{id: v.ID}
				wanted[v.ID] = w
			}
			if at := osvTime(v.Modified); at.After(w.modified) {
				w.modified = at
			}
			if p := (osvPackage{q.ecosystem, q.name}); !slices.Contains(w.packages, p) {
				w.packages = append(w.packages, p)
			}
		}
	}
	details, all, left := map[string]*osvDetail{}, true, osvMaxFetch
	sorted := slices.Sorted(maps.Keys(wanted))
	slices.Reverse(sorted)
	for ids := range slices.Chunk(sorted, osvSaveEvery) {
		part := make([]*osvWanted, len(ids))
		for i, id := range ids {
			part[i] = wanted[id]
		}
		if err := f.osvDetailPart(ctx, part, &left); err != nil {
			return nil, false, err
		}
		for _, w := range part {
			details[w.id] = w.detail
			all = all && !w.failed
		}
	}
	return details, all, nil
}

// osvDetailPart loads the saved details, fetches what is missing or changed,
// and saves it. left is how many may still be fetched.
func (f *Feeds) osvDetailPart(ctx context.Context, part []*osvWanted, left *int) error {
	keys := make([]string, len(part))
	for i, w := range part {
		keys[i] = w.key()
	}
	saved, err := f.store.Feeds(ctx, keys...)
	if err != nil {
		return err
	}
	missing := []*osvWanted{}
	for _, w := range part {
		entry := saved[w.key()]
		var detail osvDetail
		if json.Unmarshal(entry.Body, &detail) == nil {
			w.detail = &detail
		}
		// Saving it again from time to time keeps it from being pruned.
		w.save = f.client.now().Sub(entry.FetchedAt) > osvKeepAlive
		if w.isKnown() {
			continue
		}
		if *left > 0 {
			*left--
			missing = append(missing, w)
		} else {
			w.markOutdated()
		}
	}
	f.osvFetchAll(ctx, missing)
	save := []store.FeedEntry{}
	for _, w := range part {
		if w.detail == nil || w.failed || !w.save {
			continue
		}
		body, err := json.Marshal(w.detail)
		if err != nil {
			return err
		}
		save = append(save, store.FeedEntry{Key: w.key(), Body: body, FetchedAt: f.client.now()})
	}
	// What has arrived is saved even when ctx was cancelled meanwhile.
	if err := f.store.SaveFeeds(context.WithoutCancel(ctx), save...); err != nil {
		return err
	}
	return ctx.Err()
}

func (w *osvWanted) key() string { return "osv:vuln:" + w.id }

// isKnown tells whether the saved detail is new enough and was reduced with
// all packages in mind that have the problem now.
func (w *osvWanted) isKnown() bool {
	if w.detail == nil || w.isOutdated() {
		return false
	}
	for _, p := range w.packages {
		if !slices.ContainsFunc(w.detail.Vuln.Affected, p.isOf) {
			return false
		}
	}
	return true
}

func (w *osvWanted) isOutdated() bool { return w.modified.After(osvTime(w.detail.Modified)) }

func (p osvPackage) isOf(a Affected) bool { return a.Ecosystem == p.Ecosystem && a.Name == p.Name }

// osvFetchAll asks for a few records at the same time.
func (f *Feeds) osvFetchAll(ctx context.Context, part []*osvWanted) {
	var group sync.WaitGroup
	free := make(chan struct{}, osvParallel)
	for _, w := range part {
		free <- struct{}{}
		group.Go(func() {
			defer func() { <-free }()
			f.osvFetch(ctx, w)
		})
	}
	group.Wait()
}

// markOutdated is for a detail that is still used although the list names a
// newer one. A withdrawn record that has changed can be valid again.
func (w *osvWanted) markOutdated() {
	if w.detail != nil && w.isOutdated() {
		w.detail.Withdrawn, w.detail.Vuln.Complete, w.save = false, false, false
	}
}

// osvFetch keeps the saved older detail when the new one cannot be fetched.
func (f *Feeds) osvFetch(ctx context.Context, w *osvWanted) {
	var record osvRecord
	question := request{address: osvVulnURL + url.PathEscape(w.id), limit: osvMaxDetail, read: jsonInto(&record)}
	_, err := f.client.do(ctx, question)
	if errors.Is(err, errTooLarge) {
		f.large.Lock() // together they could need too much memory
		defer f.large.Unlock()
		question.limit = osvLargeDetail
		_, err = f.client.do(ctx, question)
	}
	if err != nil || record.ID != w.id {
		// A deleted record never comes back. The problem is still reported by its ID.
		w.failed = !hasStatus(err, http.StatusNotFound)
		w.markOutdated()
		return
	}
	packages := w.packages
	if w.detail != nil { // packages of other runs, which would fetch it again
		for _, a := range w.detail.Vuln.Affected {
			packages = append(packages, osvPackage{a.Ecosystem, a.Name})
		}
	}
	detail := record.extract(packages)
	w.detail, w.save = &detail, true
}

// osvRecord is the part of an OSV record that we use.
type osvRecord struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Related   []string `json:"related"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	// Every database writes here what it likes, so it is read separately.
	DatabaseSpecific json.RawMessage `json:"database_specific"`
	AffectedPackages []struct {
		Package osvPackage `json:"package"`
		Ranges  []struct {
			Type   string     `json:"type"`
			Events []osvEvent `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

// osvText makes a text of others safe to show and limits its length.
// model.CleanName is not used, as it cuts at 80.
func osvText(text string, limit int) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
	if runes := []rune(clean); len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return clean
}

// osvCVE returns the CVE that an ID stands for, or "". Ubuntu and Debian put
// their name in front of it.
func osvCVE(id string) string {
	id = strings.TrimPrefix(strings.TrimPrefix(id, "UBUNTU-"), "DEBIAN-")
	if osvCVEID.MatchString(id) {
		return id
	}
	return ""
}

// extract keeps what we need. A record about the Linux kernel names hundreds of
// packages, so only the ranges of the given packages are kept.
func (r *osvRecord) extract(packages []osvPackage) osvDetail {
	v := Vulnerability{ID: r.ID, Summary: osvText(r.Summary, osvMaxSummary), Complete: true}
	for _, alias := range r.Aliases {
		if osvIDPattern.MatchString(alias) && alias != r.ID {
			v.Aliases = append(v.Aliases, alias)
		}
	}
	for _, id := range slices.Concat([]string{r.ID}, v.Aliases, r.Upstream) {
		if cve := osvCVE(id); cve != "" {
			v.CVEs = append(v.CVEs, cve)
		}
	}
	r.extractSeverity(&v)
	v.Affected = r.affected(packages)
	if len(v.CVEs) == 0 {
		v.Mentioned = r.mentioned()
	}
	return osvDetail{Modified: osvText(r.Modified, 40), Withdrawn: r.Withdrawn != "", Vuln: v}
}

func (r *osvRecord) extractSeverity(v *Vulnerability) {
	var specific struct {
		Severity string   `json:"severity"`
		CWEs     []string `json:"cwe_ids"`
	}
	// A field of another type is left empty, the others are still read.
	_ = json.Unmarshal(r.DatabaseSpecific, &specific)
	v.Severity = specific.Severity
	for _, s := range r.Severity {
		if strings.HasPrefix(s.Type, "CVSS_") {
			v.CVSS = append(v.CVSS, osvText(s.Score, 200))
		} else if s.Type == "Ubuntu" && v.Severity == "" {
			v.Severity = s.Score
		}
	}
	v.Severity = osvText(strings.ToLower(v.Severity), 20)
	for _, cwe := range specific.CWEs {
		v.CWEs = append(v.CWEs, osvText(cwe, 20))
	}
}

// affected returns an entry for every given package. It has no ranges when the
// record does not tell them.
func (r *osvRecord) affected(packages []osvPackage) []Affected {
	all := []Affected{}
	for _, p := range packages {
		entry := Affected{Ecosystem: p.Ecosystem, Name: p.Name}
		for _, a := range r.AffectedPackages {
			if a.Package.Ecosystem != p.Ecosystem || !strings.EqualFold(a.Package.Name, p.Name) {
				continue
			}
			for _, one := range a.Ranges {
				switch {
				case one.Type == "GIT": // commits, not versions
				case isWordPress(p.Ecosystem) && one.Type != "ECOSYSTEM":
					entry.Ranges = append(entry.Ranges, Range{}) // not understood
				default:
					entry.Ranges = append(entry.Ranges, osvRanges(one.Events)...)
				}
			}
		}
		all = osvAddAffected(all, entry)
	}
	return all
}

// osvRanges cuts a list of events into pairs.
func osvRanges(events []osvEvent) []Range {
	ranges := []Range{}
	open := Range{}
	for _, e := range events {
		if e.Introduced != "" {
			if open.Introduced != "" {
				ranges = append(ranges, open)
			}
			open = Range{Introduced: osvText(e.Introduced, osvMaxVersion)}
		}
		if e.Fixed != "" || e.LastAffected != "" {
			open.Fixed = osvText(e.Fixed, osvMaxVersion)
			open.LastAffected = osvText(e.LastAffected, osvMaxVersion)
			ranges = append(ranges, open)
			open = Range{}
		}
	}
	if open.Introduced != "" {
		ranges = append(ranges, open)
	}
	return ranges
}

// osvAddAffected keeps one entry for every package, without repeated ranges.
func osvAddAffected(all []Affected, more Affected) []Affected {
	i := slices.IndexFunc(all, func(a Affected) bool {
		return a.Ecosystem == more.Ecosystem && a.Name == more.Name
	})
	if i < 0 {
		i = len(all)
		all = append(all, Affected{Ecosystem: more.Ecosystem, Name: more.Name})
	}
	for _, r := range more.Ranges {
		if !slices.Contains(all[i].Ranges, r) {
			all[i].Ranges = append(all[i].Ranges, r)
		}
	}
	return all
}

func (r *osvRecord) mentioned() []string {
	texts := append(slices.Clone(r.Related), r.Details, r.Summary)
	for _, reference := range r.References {
		texts = append(texts, reference.URL)
	}
	found := []string{}
	for _, text := range texts {
		for _, cve := range osvCVEInText.FindAllString(text, -1) {
			if len(found) < osvMaxMentions && !slices.Contains(found, cve) {
				found = append(found, cve)
			}
		}
	}
	return found
}

// osvJoin makes one Vulnerability of all records that share an ID or alias.
func osvJoin(found []osvListed, details map[string]*osvDetail) []Vulnerability {
	groupOf := map[string]*[]Vulnerability{} // by every ID of its records
	for _, listed := range found {
		v := Vulnerability{ID: listed.ID}
		if cve := osvCVE(listed.ID); cve != "" {
			v.CVEs = []string{cve}
		}
		if detail := details[listed.ID]; detail != nil {
			if detail.Withdrawn {
				continue
			}
			v = detail.Vuln
		}
		osvGroup(groupOf, v)
	}
	joined := []Vulnerability{}
	done := map[*[]Vulnerability]bool{}
	for _, group := range groupOf {
		if !done[group] {
			done[group] = true
			joined = append(joined, osvMerge(*group))
		}
	}
	slices.SortFunc(joined, func(a, b Vulnerability) int { return strings.Compare(a.ID, b.ID) })
	return joined
}

// osvGroup adds v to the group of its IDs. It can connect groups that had
// nothing in common before.
func osvGroup(groupOf map[string]*[]Vulnerability, v Vulnerability) {
	ids := append([]string{v.ID}, v.Aliases...)
	group := &[]Vulnerability{v}
	for _, id := range ids {
		other := groupOf[id]
		if other == nil || other == group {
			continue
		}
		*group = append(*group, *other...)
		for _, member := range *other {
			for _, known := range append([]string{member.ID}, member.Aliases...) {
				groupOf[known] = group
			}
		}
	}
	for _, id := range ids {
		groupOf[id] = group
	}
}

// osvBefore orders IDs by which one is the best name of a problem.
func osvBefore(a, b string) int {
	rank := func(id string) int {
		for i, prefix := range []string{"MAL-", "GHSA-", "CVE-"} {
			if strings.HasPrefix(id, prefix) {
				return i
			}
		}
		return 3
	}
	if d := rank(a) - rank(b); d != 0 {
		return d
	}
	return strings.Compare(a, b)
}

// osvRank orders the words for the severity. An unknown word is more than none.
func osvRank(severity string) int {
	if severity == "" {
		return -1
	}
	order := []string{"negligible", "low", "medium", "moderate", "high", "critical"}
	return slices.Index(order, severity) + 1
}

func osvUnique(list []string) []string {
	slices.Sort(list)
	return slices.Compact(list)
}

func osvMerge(records []Vulnerability) Vulnerability {
	slices.SortFunc(records, func(a, b Vulnerability) int { return osvBefore(a.ID, b.ID) })
	all := Vulnerability{Complete: true}
	ids := []string{}
	for _, v := range records {
		ids = append(append(ids, v.ID), v.Aliases...)
		all.CVEs = append(all.CVEs, v.CVEs...)
		all.Mentioned = append(all.Mentioned, v.Mentioned...)
		all.CVSS = append(all.CVSS, v.CVSS...)
		all.CWEs = append(all.CWEs, v.CWEs...)
		for _, a := range v.Affected {
			all.Affected = osvAddAffected(all.Affected, a)
		}
		if all.Summary == "" {
			all.Summary = v.Summary
		}
		if osvRank(v.Severity) > osvRank(all.Severity) {
			all.Severity = v.Severity
		}
		all.Complete = all.Complete && v.Complete
	}
	slices.SortFunc(ids, osvBefore)
	ids = slices.Compact(ids)
	all.ID, all.Aliases = ids[0], ids[1:]
	slices.Sort(all.Aliases)
	all.Malicious = strings.HasPrefix(all.ID, "MAL-") // MAL- sorts first
	all.CVEs, all.CVSS, all.CWEs = osvUnique(all.CVEs), osvUnique(all.CVSS), osvUnique(all.CWEs)
	all.Mentioned = osvUnique(all.Mentioned)
	if len(all.CVEs) > 0 {
		all.Mentioned = nil
	}
	return all
}
