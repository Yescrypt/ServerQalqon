package bot

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/i18n"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/setup"
	"github.com/Yescrypt/serverqalqon/internal/store"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	owner    = 1001
	stranger = 2002
	code     = "K7QP9XWM"
)

type sent struct {
	id, chat int64
	text     string
	rows     [][]telegram.Button
}

// fakeTelegram refuses what the real one would refuse.
type fakeTelegram struct {
	t        *testing.T
	messages []sent
	answers  []string
	menu     []telegram.Command
	fail     error // of Send and Edit
	updates  func(offset int64) ([]telegram.Update, error)
}

var (
	tag    = regexp.MustCompile(`</?[a-z]+(?: expandable)?>`)
	entity = regexp.MustCompile(`&(lt|gt|amp|quot|#[0-9]+);`)
)

func (f *fakeTelegram) check(text string, rows [][]telegram.Button) {
	f.t.Helper()
	open := []string{}
	for _, one := range tag.FindAllString(text, -1) {
		name, _, _ := strings.Cut(strings.Trim(one, "</>"), " ")
		if !slices.Contains([]string{"b", "i", "code", "pre", "blockquote"}, name) {
			f.t.Errorf("tag %s in %q", one, text)
		}
		if !strings.HasPrefix(one, "</") {
			open = append(open, name)
		} else if len(open) == 0 || open[len(open)-1] != name {
			f.t.Errorf("wrong tags in %q", text)
		} else {
			open = open[:len(open)-1]
		}
	}
	plain := entity.ReplaceAllString(tag.ReplaceAllString(text, ""), "x")
	if len(open) > 0 || strings.ContainsAny(plain, "<>&") || strings.TrimSpace(plain) == "" || len(utf16.Encode([]rune(plain))) > 4096 {
		f.t.Errorf("Telegram would refuse %q", text)
	}
	filled := strings.ReplaceAll(regexp.MustCompile(`(?s)<pre>.*</pre>`).ReplaceAllString(text, ""), "{evil}", "")
	if strings.ContainsAny(filled, "{}") || regexp.MustCompile(`\b(bot|scan|impact|commands|start)\.[a-z_]+`).MatchString(filled) {
		f.t.Errorf("a text is missing or not filled: %q", text)
	}
	for _, row := range rows {
		for _, button := range row {
			if button.Text == "" || (button.Data == "") == (button.URL == "") || len(button.Data) > 64 {
				f.t.Errorf("wrong button %+v", button)
			}
		}
	}
}

func (f *fakeTelegram) Send(_ context.Context, chat int64, text string, rows [][]telegram.Button) (int64, error) {
	if f.fail != nil {
		return 0, f.fail
	}
	f.check(text, rows)
	f.messages = append(f.messages, sent{int64(len(f.messages) + 1), chat, text, rows})
	return int64(len(f.messages)), nil
}

func (f *fakeTelegram) Edit(_ context.Context, chat, message int64, text string, rows [][]telegram.Button) error {
	if f.fail != nil {
		return f.fail
	}
	f.check(text, rows)
	if message < 1 || int(message) > len(f.messages) || f.messages[message-1].chat != chat {
		f.t.Errorf("no message %d", message)
		return errors.New("no message")
	}
	f.messages[message-1].text, f.messages[message-1].rows = text, rows
	return nil
}

func (f *fakeTelegram) Answer(_ context.Context, _, text string) error {
	if len([]rune(text)) > 200 || strings.ContainsAny(text, "<&") {
		f.t.Errorf("wrong answer %q", text)
	}
	f.answers = append(f.answers, text)
	return nil
}
func (f *fakeTelegram) SetCommands(_ context.Context, menu []telegram.Command, _ string) error {
	f.menu = menu
	return nil
}
func (f *fakeTelegram) Me(context.Context) (telegram.User, error) {
	return telegram.User{Username: "x_bot"}, nil
}
func (f *fakeTelegram) DeleteWebhook(context.Context) error { return nil }
func (f *fakeTelegram) Updates(_ context.Context, offset int64) ([]telegram.Update, error) {
	return f.updates(offset)
}

func (f *fakeTelegram) last() sent {
	f.t.Helper()
	if len(f.messages) == 0 {
		f.t.Fatal("nothing was sent")
	}
	return f.messages[len(f.messages)-1]
}

// fakeServer finds what the test wants, and saves it as the real one does.
type fakeServer struct {
	asking   sync.Mutex
	mu       sync.Mutex
	b        *Bot
	findings []model.Finding
	notes    []assess.Note
	err      error
	outcome  scan.Outcome
	ports    []checks.OpenPort
	scans    int // of the packages
	parts    []config.Checks
	scan     func(config.Checks)

	collectorErr error
	newVersion   string

	logins        model.Logins
	loginWarnings []string
	passwordsOff  bool
	traces        []checks.Trace
	tracesBlind   []string
	tracesErr     error
	access        []checks.Trace
	accessBlind   []string
	accessErr     error
	ipInfo        feeds.IPInfo
	ipErr         error
	askedIPs      []string
	blockAsked    []blocker.Request
	lists         blocker.Lists
	blockErr      error
}

func (s *fakeServer) Scan(ctx context.Context, some config.Checks, _ bool) (*scan.Result, error) {
	s.mu.Lock() // the ports run beside the others
	s.parts = append(s.parts, some)
	if some.Packages {
		s.scans++
	}
	s.mu.Unlock()
	if s.scan != nil {
		s.scan(some)
	}
	if s.err != nil {
		return nil, s.err
	}
	all := func(model.Finding) bool { return true }
	return &scan.Result{At: s.b.Now(), Projects: 3, Notes: s.notes, CollectorErr: s.collectorErr, NewVersion: s.newVersion},
		s.b.Store.SyncFindings(ctx, s.b.Now(), s.findings, all)
}

func (s *fakeServer) Recheck(ctx context.Context, f model.Finding) (*scan.Checked, error) {
	if s.err != nil {
		return nil, s.err
	}
	checked := &scan.Checked{Outcome: s.outcome, Finding: f, Notes: s.notes}
	if s.outcome == scan.Solved {
		same := func(other model.Finding) bool { return other.Fingerprint == f.Fingerprint }
		return checked, s.b.Store.SyncFindings(ctx, s.b.Now(), nil, same)
	}
	return checked, nil
}

func (s *fakeServer) Logins(context.Context) (model.Logins, []string, error) {
	return s.logins, s.loginWarnings, s.err
}

func (s *fakeServer) Traces() ([]checks.Trace, []string, error) {
	return s.traces, s.tracesBlind, s.tracesErr
}

func (s *fakeServer) Access(context.Context) ([]checks.Trace, []string, error) {
	return s.access, s.accessBlind, s.accessErr
}

func (s *fakeServer) Packaged(_ context.Context, path string) bool {
	return strings.Contains(path, "packaged")
}

func (s *fakeServer) PasswordsOff(context.Context) bool { return s.passwordsOff }

func (s *fakeServer) IPInfo(_ context.Context, ip netip.Addr) (feeds.IPInfo, error) {
	s.askedIPs = append(s.askedIPs, ip.String())
	return s.ipInfo, s.ipErr
}

func (s *fakeServer) Blocker(_ context.Context, r blocker.Request) (blocker.Lists, error) {
	s.asking.Lock() // checks run beside each other
	defer s.asking.Unlock()
	s.blockAsked = append(s.blockAsked, r)
	return s.lists, s.blockErr
}

func (s *fakeServer) Ports(context.Context) ([]checks.OpenPort, bool, error) {
	return s.ports, false, s.err
}

type world struct {
	*Bot
	t        *testing.T
	telegram *fakeTelegram
	server   *fakeServer
	now      time.Time
	updateID int64
}

// newWorld is a server where the owner is not linked yet.
func newWorld(t *testing.T) *world {
	t.Helper()
	texts, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { saved.Close() })
	w := &world{t: t, telegram: &fakeTelegram{t: t}, server: &fakeServer{}, now: time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)}
	w.Bot = &Bot{Telegram: w.telegram, Server: w.server, Store: saved, Texts: texts, Claim: filepath.Join(t.TempDir(), "claim"),
		Owner: filepath.Join(t.TempDir(), "owner.json"),
		Config: config.Config{ServerName: "server-1", WeeklyDay: "monday", WeeklyTime: "09:00", Timezone: "UTC",
			Checks:   config.Checks{Packages: true, OS: true, EOL: true, Ports: true, SSH: true, SecretFiles: true, Certificates: true, Disks: true, NewVersion: true, Logins: true},
			Channels: []config.Channel{{Name: "News", URL: "https://t.me/x"}}},
		Now:  func() time.Time { return w.now },
		Wait: func(context.Context, time.Duration) error { return nil }, strange: map[int64]time.Time{}, plan: plan{Parts: map[string]partState{}}}
	w.server.b = w.Bot
	w.writeClaim("salt")
	return w
}

func (w *world) writeClaim(salt string) {
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(code))
	raw, err := json.Marshal(setup.Claim{Salt: salt, Hash: hex.EncodeToString(mac.Sum(nil)), ExpiresAt: w.now.Add(10 * time.Minute), Lang: "uz"})
	if err == nil {
		err = os.WriteFile(w.Claim, raw, 0o600)
	}
	if err != nil {
		w.t.Fatal(err)
	}
}

// linked is a server whose owner is through the first start.
func linked(t *testing.T, lang string) *world {
	t.Helper()
	w := newWorld(t)
	w.state = state{owner: owner, lang: lang, step: stepDone}
	for _, p := range parts { // everything was checked a moment ago
		w.plan.Parts[p.name] = partState{Next: w.now.Add(p.every), Done: w.now}
	}
	if err := w.saveState(t.Context()); err != nil {
		t.Fatal(err)
	}
	return w
}

// sendCard is what "open" does.
func (w *world) sendCard(ctx context.Context, f model.Finding) error {
	err := w.addFinding(ctx, f.Fingerprint, reply)
	w.flush(ctx)
	return err
}

// round is what Run does with one update.
func (w *world) round(u telegram.Update) {
	w.locked(func() { w.handle(w.t.Context(), u) })
	w.work.Wait()
	w.locked(func() { w.deliver(w.t.Context()) })
}

func (w *world) write(from int64, text string) {
	w.updateID++
	w.round(telegram.Update{ID: w.updateID, Message: &telegram.Message{From: telegram.User{ID: from}, ChatID: from, Private: true, Text: text}})
}

func (w *world) pressAs(from int64, message sent, data string) {
	w.updateID++
	w.round(telegram.Update{ID: w.updateID, Callback: &telegram.Callback{ID: "q", From: telegram.User{ID: from}, ChatID: from, Private: true,
		MessageID: message.id, Data: data}})
}

// data finds the button of a message by a part of its text.
func (w *world) data(message sent, label string) string {
	w.t.Helper()
	for _, button := range slices.Concat(message.rows...) {
		if strings.Contains(button.Text, label) {
			return button.Data
		}
	}
	w.t.Fatalf("no button %q in %+v", label, message)
	return ""
}

func (w *world) tap(message sent, label string) {
	w.t.Helper()
	before := len(w.telegram.answers)
	w.pressAs(owner, message, w.data(message, label))
	if len(w.telegram.answers) != before+1 {
		w.t.Error("the press was not answered once")
	}
}

func (w *world) message(id int64) sent { return w.telegram.messages[id-1] }

func pack(name string, severity model.Severity, reasons ...string) model.Finding {
	return model.Finding{Fingerprint: "fp-" + name, Kind: model.KindPackage, Severity: severity, ProjectID: "p", ProjectName: "shop-api",
		Path: "/srv/shop-api", Stack: "node", Manager: "npm", Subject: name, Current: "1.0.0", Target: "1.0.1", BreakRisk: "low",
		Reasons: reasons, CWEs: []string{"CWE-78"}, Fixes: []model.Fix{{Current: "1.0.0", Target: "1.0.1", BreakRisk: "low"}}}
}
