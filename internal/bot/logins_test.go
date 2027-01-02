package bot

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func (w *world) login(user, ip string) {
	l := model.Login{At: w.now, User: user, IP: ip, Method: "password"}
	w.server.logins.Accepted = slices.Insert(w.server.logins.Accepted, 0, l) // the newest first
}

// told lets ten minutes go by and returns what was sent.
func (w *world) told() []string {
	count := len(w.telegram.messages)
	w.pass(10*time.Minute, time.Minute)
	return w.after(count)
}

func TestLoginsAreTold(t *testing.T) {
	w := linked(t, "uz")
	w.login("root", "192.0.2.1")
	w.login("root", "192.0.2.1")
	if told := w.told(); len(told) != 1 || having(told, "Tanimaganingiz bormi") != 1 || having(told, "2 marta") != 1 {
		t.Fatalf("first: %q", told)
	}
	w.login("root", "192.0.2.1")
	if told := w.told(); len(told) != 0 {
		t.Errorf("a known one: %q", told)
	}
	w.login("root", "192.0.2.2")
	if told := w.told(); len(told) != 1 || having(told, "yangi joydan") != 1 || having(told, "192.0.2.2") != 1 {
		t.Errorf("a new one: %q", told)
	}
	w.restarted()
	if told := w.told(); having(told, "yangi joydan") != 0 || having(told, "Tanimaganingiz") != 0 {
		t.Errorf("after a restart: %q", told)
	}
	w.login("root", "2001:db8::1")
	w.told()
	w.login("root", "2001:db8::2")
	if told := w.told(); len(told) != 0 {
		t.Errorf("the same network: %q", told)
	}
	w.login("", "")
	if told := w.told(); having(told, "IP: <code>noma&#39;lum</code>") != 1 {
		t.Errorf("an unreadable one: %q", told)
	}
}

// A guessed password is told for a known place too, and however much else there is.
func TestLoginAfterManyTries(t *testing.T) {
	w := linked(t, "en")
	w.login("root", "192.0.2.1")
	w.told()
	for i := range 30 {
		w.login("guest", fmt.Sprintf("198.51.100.%d", i))
	}
	w.login("root", "192.0.2.77")
	told := w.told()
	if having(told, "from a new place</b>\n") != loginsMost+1 || having(told, "<code>192.0.2.77</code>") != 1 || having(told, "<code>guest</code>: 25") != 1 {
		t.Errorf("many: %q", told)
	}
	w.write(owner, "/who")
	w.contains(w.telegram.last(), "192.0.2.77", "192.0.2.1<")
	w.server.logins.Failed = []model.FailedLogins{{IP: "192.0.2.1", Count: failedDanger + 1, Passwords: failedDanger + 1}}
	w.login("root", "192.0.2.1")
	if told := w.told(); len(told) != 1 || having(told, "🔴") != 1 || having(told, "failed <b>6 times</b>") != 1 {
		t.Errorf("danger: %q", told)
	}
	w.login("root", "192.0.2.1")
	if told := w.told(); len(told) != 0 {
		t.Errorf("danger twice: %q", told)
	}
}

// The red ones over the limit come together, and nothing is lost.
func TestManyRedLogins(t *testing.T) {
	w := linked(t, "en")
	w.login("root", "192.0.2.1")
	w.told()
	for i := range 8 {
		ip := fmt.Sprintf("2001:db8:0:%d::1", i)
		w.server.logins.Failed = append(w.server.logins.Failed, model.FailedLogins{IP: ip + "2", Count: failedDanger + 1, Passwords: failedDanger + 1}) // the same /64
		w.login("guest", ip)
	}
	told := w.told()
	if having(told, "after many wrong tries</b>\n") != loginsMost || having(told, "🔴 Some of them") != 1 || having(told, "<code>guest</code>: 3") != 1 {
		t.Errorf("%q", told)
	}
}

// Silence must not look like nobody came.
func TestBlindLoginsAreTold(t *testing.T) {
	w := linked(t, "en")
	w.server.loginWarnings = []string{collector.WarnLoginsCut, collector.WarnLoginsDropped, collector.WarnFailedCut, collector.WarnFailedUnknown}
	w.login("root", "192.0.2.1")
	if told := w.told(); having(told, "may be missing") != 1 || having(told, "too many failed") != 0 {
		t.Errorf("%q", told)
	}
	w.login("root", "192.0.2.2")
	if told := w.told(); len(told) != 1 || having(told, "not known how often") != 1 {
		t.Errorf("again: %q", told)
	}
	card := w.ipText("192.0.2.55", feeds.IPInfo{}, nil, w.server.logins, w.server.loginWarnings, nil)
	if !strings.Contains(card, "in 3 days: ?") || !strings.Contains(card, "in a day: ?") {
		t.Errorf("unknown is shown as none: %s", card)
	}
}

func TestOwnAddressIsHidden(t *testing.T) {
	_, own, _ := net.ParseCIDR("203.0.113.7/32")
	logins := model.Logins{Accepted: []model.Login{{User: "root", IP: "203.0.113.7"}, {User: "root", IP: "192.0.2.1"}},
		Failed: []model.FailedLogins{{IP: "203.0.113.7"}}, Shells: []model.RemoteShell{{IP: "203.0.113.7"}}}
	hideOwn(&logins, []net.Addr{own})
	if text := fmt.Sprint(logins); strings.Contains(text, "203.0.113.7") || !strings.Contains(text, "192.0.2.1") {
		t.Error(text)
	}
	w := linked(t, "en")
	w.server.logins = logins
	w.write(owner, "/who")
	w.contains(w.telegram.last(), "this server itself")
	if rows := w.telegram.last().rows; len(rows) != 1 {
		t.Errorf("a button for the own address: %+v", rows)
	}
}

func TestLoginsUnknownAreNotNobody(t *testing.T) {
	w := linked(t, "en")
	w.server.loginWarnings = []string{collector.WarnLoginsUnknown}
	w.told()
	if w.plan.Logins != nil {
		t.Fatal("an unreadable journal counted as the first look")
	}
	w.server.loginWarnings = nil
	w.login("root", "192.0.2.1")
	if told := w.told(); having(told, "in the last 3 days") != 1 {
		t.Errorf("%q", told)
	}
}

func TestLoginsOff(t *testing.T) {
	w := linked(t, "en")
	w.Config.Checks.Logins = false
	w.login("root", "192.0.2.1")
	if told := w.told(); len(told) != 0 {
		t.Errorf("%q", told)
	}
	w.write(owner, "/who")
	w.contains(w.telegram.last(), "switched off")
}

func TestWhoAndAddress(t *testing.T) {
	w := linked(t, "uz")
	w.login("root", "192.0.2.1")
	w.server.logins.Failed = []model.FailedLogins{{IP: "192.0.2.9", Count: 7}}
	w.server.loginWarnings = []string{collector.WarnLoginsCut}
	w.write(owner, "/kim")
	w.contains(w.telegram.last(), "<code>root</code>", "192.0.2.9", "7 marta", "juda ko'p", "Docker yoki hosting paneli orqali kirganlar")

	w.server.ipInfo = feeds.IPInfo{Country: "NL", Provider: "<b>x</b> evil.com", Network: "NET", Range: "192.0.2.0/24", Abuse: "abuse@example.com"}
	list := w.telegram.last()
	for range 2 { // it can be pressed again
		w.tap(list, "192.0.2.9")
		w.work.Wait()
		card := w.telegram.last()
		w.contains(card, "🇳🇱 NL", "&lt;b&gt;x&lt;/b&gt; <code>evil.com</code>", "NET (", "<code>abuse@example.com</code>", "xato urinishlar: 7\n", "VPN")
		if strings.Contains(card.text, "Shahar") {
			t.Errorf("an unknown city is shown: %s", card.text)
		}
	}
	w.server.ipInfo, w.server.ipErr = feeds.IPInfo{}, feeds.ErrNotPublic
	w.tap(list, "192.0.2.1")
	w.work.Wait()
	w.contains(w.telegram.last(), "ichki tarmoq", "kirishlar: 1\n")
	w.server.ipErr = errors.New("x")
	w.tap(list, "192.0.2.1")
	w.work.Wait()
	w.contains(w.telegram.last(), "javob bermadi")
}

func TestForgetOldLogins(t *testing.T) {
	now := time.Unix(1e9, 0)
	p := &loginPlan{Known: map[string]time.Time{"old": now.Add(-knownAge - 1)}, Danger: map[string]time.Time{"old": now.Add(-day)}}
	for i := range knownMost + 5 {
		p.Known[fmt.Sprint(i)] = now.Add(-time.Duration(i) * time.Second)
	}
	forgetOld(p, now)
	if _, newest := p.Known["0"]; len(p.Known) != knownMost || !newest || len(p.Danger) != 0 {
		t.Errorf("%d known, %d danger", len(p.Known), len(p.Danger))
	}
}

// Everybody can pretend a shell, but nobody can use up the messages of others.
func TestShellsAreTold(t *testing.T) {
	w := linked(t, "en")
	w.server.loginWarnings = []string{collector.WarnLoginsUnknown} // it has nothing to do with the journal
	for i := range 8 {
		w.server.logins.Shells = append(w.server.logins.Shells, model.RemoteShell{User: "guest", Process: "sh", PID: 100 + i, IP: fmt.Sprintf("203.0.113.%d", i), Port: 443})
	}
	w.server.logins.Shells = append(w.server.logins.Shells, model.RemoteShell{User: "www-data", Process: "bash", PID: 7, Unit: "nginx.service", IP: "203.0.113.99", Port: 2323, Inbound: true})
	told := w.told()
	if having(told, "PID 10") != shellsMost || having(told, "Even more shells") != 1 || having(told, "nginx.service") != 1 || having(told, "came in through port 2323") != 1 || having(told, "kill -9 7<") != 1 {
		t.Errorf("%q", told)
	}
	w.restarted()
	if told := w.told(); having(told, "🔴") != 0 {
		t.Errorf("told twice: %q", told)
	}
	w.write(owner, "/who")
	w.contains(w.telegram.last(), "A shell is connected outside", "www-data", "6 more", "could not be read")
	w.data(w.telegram.last(), "203.0.113.0")
}

// When the collector is gone, silence must not look like "nobody came".
func TestBlindCheckIsTold(t *testing.T) {
	w := linked(t, "en")
	w.server.err = errors.New("x")
	count := 0
	for i := range 2 * loginsBlind {
		if i == loginsBlind-1 && count != 0 {
			t.Error("told too early")
		}
		w.now = w.now.Add(loginsEvery)
		w.locked(func() { w.startLogins(t.Context()) })
		w.work.Wait()
		count = 0
		for _, m := range w.telegram.messages {
			if strings.Contains(m.text, "log of SSH could not be read") {
				count++
			}
		}
	}
	if count != 1 {
		t.Errorf("told %d times", count)
	}
}
