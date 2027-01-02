package feeds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

const (
	connectTime    = 10 * time.Second
	requestTime    = 30 * time.Second // with reading the answer
	maxStream      = 50 << 20         // after decompression
	maxAnswer      = 16 << 20         // when it is decoded as a whole, real ones have 2 MB
	longestPause   = 24 * time.Hour
	maxCommas      = 300_000 // in such an answer, real ones have 40 000
	maxRetries     = 3
	firstPause     = time.Second
	maxPause       = 30 * time.Second
	hostRestTime   = time.Minute
	maxFailures    = 3 // requests in a row that a host may answer with 5xx
	maxRedirects   = 3
	acceptedFormat = "application/json"
)

// allowedHosts is everything that this package may talk to.
var allowedHosts = map[string]bool{
	"api.github.com":       true,
	"api.osv.dev":          true,
	"api.wordpress.org":    true,
	"www.cisa.gov":         true,
	"api.first.org":        true,
	"endoflife.date":       true,
	"registry.npmjs.org":   true,
	"pypi.org":             true,
	"repo.packagist.org":   true,
	"proxy.golang.org":     true,
	"rubygems.org":         true,
	"stat.ripe.net":        true,
	"internetdb.shodan.io": true,
}

var (
	errAddress  = errors.New("address is not allowed")
	errTooLarge = errors.New("answer is too large")
	errHostRest = errors.New("the host did not answer a moment ago")
	// errContent means that the answer arrived, but is not what we expect.
	errContent = errors.New("unexpected answer")
)

// statusError is an HTTP status that is not a success.
type statusError struct {
	code  int
	pause time.Duration // from Retry-After, 0 when there was none
}

func (e *statusError) Error() string { return fmt.Sprintf("status %d", e.code) }

func hasStatus(err error, code int) bool {
	var status *statusError
	return errors.As(err, &status) && status.code == code
}

// client sends requests to the allowed hosts and repeats them when it helps.
type client struct {
	http  *http.Client
	agent string
	now   func() time.Time
	wait  func(ctx context.Context, pause time.Duration) error

	mu       sync.Mutex
	resting  map[string]time.Time // hosts that failed, until when they are not asked
	failures map[string]int       // failed requests since the last success
}

func newClient(version string) *client {
	return &client{
		agent: "ServerQalqon/" + version,
		now:   time.Now,
		wait:  sleep,
		http: &http.Client{
			Timeout: requestTime,
			Transport: &http.Transport{
				DialContext:         (&net.Dialer{Timeout: connectTime}).DialContext,
				TLSHandshakeTimeout: connectTime,
				ForceAttemptHTTP2:   true, // OSV limits the size of its answers without it
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     requestTime,
			},
			CheckRedirect: checkRedirect,
		},
		resting:  map[string]time.Time{},
		failures: map[string]int{},
	}
}

func sleep(ctx context.Context, pause time.Duration) error {
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func checkAddress(address *url.URL) error {
	if address.Scheme != "https" || !allowedHosts[address.Host] || address.User != nil {
		return errAddress
	}
	return nil
}

// checkRedirect lets a source move a file, but not send us to another place.
func checkRedirect(next *http.Request, before []*http.Request) error {
	if len(before) > maxRedirects || next.URL.Host != before[0].URL.Host {
		return errAddress
	}
	return checkAddress(next.URL)
}

// request describes one question to a source.
type request struct {
	address string
	body    []byte // sent with POST when it is not nil
	etag    string // of the copy that we have, or ""
	// read gets the answer, limited in size. It may be called again when the
	// connection breaks, so it must start from nothing every time.
	read func(io.Reader) error
	// limit of the size, 0 for the usual one.
	limit int
}

// answer tells what came with a successful request.
type answer struct {
	etag      string
	unchanged bool // our copy is still right, read was not called
}

// jsonInto returns a read function. target must be a pointer.
func jsonInto[T any](target *T) func(io.Reader) error {
	return func(source io.Reader) error {
		var fresh T
		if err := json.NewDecoder(source).Decode(&fresh); err != nil {
			return err
		}
		*target = fresh
		return nil
	}
}

// do sends a request. Broken connections, 429 and 5xx are tried again with
// growing pauses. A host that still fails is left alone for a while: without
// the internet, hundreds of requests would otherwise wait one after the other.
func (c *client) do(ctx context.Context, r request) (answer, error) {
	address, err := url.Parse(r.address)
	if err != nil || checkAddress(address) != nil {
		return answer{}, errAddress // without the address: it may come from a package name
	}
	if c.rests(address.Host) {
		return answer{}, fmt.Errorf("%s: %w", address.Host, errHostRest)
	}
	for try := 0; ; try++ {
		result, err := c.once(ctx, r)
		if err == nil {
			c.worked(address.Host)
			return result, nil
		}
		err = fmt.Errorf("%s: %w", address.Host, err)
		if ctx.Err() != nil || !worthRetry(err) {
			return answer{}, err
		}
		pause := pauseAfter(err, try)
		if try == maxRetries || pause > maxPause {
			c.failed(address.Host, err)
			return answer{}, err
		}
		if waitErr := c.wait(ctx, pause); waitErr != nil {
			return answer{}, waitErr
		}
	}
}

func (c *client) rests(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now().Before(c.resting[host])
}

func (c *client) worked(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures[host] = 0
}

// failed lets the host rest. A 5xx can be the trouble of one address only, and
// must not keep us from asking for all others, so it has to come repeatedly.
func (c *client) failed(host string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures[host]++
	var status *statusError
	if errors.As(err, &status) && status.code >= 500 && c.failures[host] < maxFailures {
		return
	}
	c.failures[host] = 0
	rest := hostRestTime
	if status != nil {
		rest = max(rest, status.pause)
	}
	c.resting[host] = c.now().Add(rest)
}

func worthRetry(err error) bool {
	if errors.Is(err, errContent) || errors.Is(err, errTooLarge) || errors.Is(err, errAddress) {
		return false
	}
	var status *statusError
	if errors.As(err, &status) {
		return status.code == http.StatusTooManyRequests || status.code >= 500
	}
	return true // the connection
}

func pauseAfter(err error, try int) time.Duration {
	pause := firstPause << try
	var status *statusError
	if errors.As(err, &status) && status.pause > pause {
		return status.pause
	}
	return pause + rand.N(pause/2) // not all servers at the same moment
}

func (c *client) once(ctx context.Context, r request) (answer, error) {
	method, body := http.MethodGet, io.Reader(nil)
	if r.body != nil {
		method, body = http.MethodPost, bytes.NewReader(r.body)
	}
	question, err := http.NewRequestWithContext(ctx, method, r.address, body)
	if err != nil {
		return answer{}, errAddress
	}
	question.Header.Set("User-Agent", c.agent)
	question.Header.Set("Accept", acceptedFormat)
	if r.body != nil {
		question.Header.Set("Content-Type", "application/json")
	}
	if r.etag != "" {
		question.Header.Set("If-None-Match", r.etag)
	}
	reply, err := c.http.Do(question)
	if err != nil {
		return answer{}, plainError(err)
	}
	defer reply.Body.Close()
	if reply.StatusCode == http.StatusNotModified && r.etag != "" {
		return answer{etag: r.etag, unchanged: true}, nil
	}
	if reply.StatusCode != http.StatusOK {
		return answer{}, &statusError{reply.StatusCode, c.retryAfter(reply.Header.Get("Retry-After"))}
	}
	source := &limitedReader{source: reply.Body, left: maxAnswer, commas: maxCommas}
	if r.limit > 0 {
		source.left = r.limit
		source.commas = maxCommas / (maxAnswer / 1024) * (r.limit / 1024)
	}
	if r.limit == maxStream { // read keeps nothing of what it skips
		source.commas = maxStream
	}
	if err := r.read(source); err != nil {
		if source.err != nil {
			return answer{}, source.err // it was cut off or is too long, the content is not to blame
		}
		// The parser's own error could quote the answer.
		return answer{}, errContent
	}
	return answer{etag: reply.Header.Get("ETag")}, nil
}

// plainError takes away the address, which http puts into every error.
func plainError(err error) error {
	var wrapped *url.Error
	if errors.As(err, &wrapped) {
		return wrapped.Err
	}
	return err
}

// retryAfter understands seconds and a date.
func (c *client) retryAfter(value string) time.Duration {
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return min(time.Duration(min(seconds, 1e6))*time.Second, longestPause)
	}
	if at, err := http.ParseTime(value); err == nil {
		return min(max(0, at.Sub(c.now())), longestPause)
	}
	return 0
}

// limitedReader fails when there is more than it may read, where
// io.LimitReader would silently cut the answer. It remembers its error, as
// parsers often replace it by their own, and gives nothing after it: some
// parsers go on as long as bytes come.
//
// The commas are counted because the size alone does not limit the memory:
// "{},{},{}" becomes a hundred times larger when it is decoded into structs.
type limitedReader struct {
	source io.Reader
	left   int
	commas int
	err    error
}

func (l *limitedReader) Read(buffer []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	n, err := l.source.Read(buffer)
	l.left -= n
	l.commas -= bytes.Count(buffer[:n], []byte(","))
	if l.left < 0 || l.commas < 0 {
		n, err = 0, errTooLarge
	}
	if err != nil && err != io.EOF {
		l.err = err
	}
	return n, err
}
