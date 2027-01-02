package bot

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestNewKeysAreTold(t *testing.T) {
	w := linked(t, "en")
	old := []checks.Trace{{Kind: checks.TraceKey, Name: "root", Mark: "SHA256:old"}, {Kind: checks.TraceSudoers, Name: "/etc/sudoers", Mark: "1"}, {Kind: checks.TraceCrontab, Name: "ann", Mark: "1"}}
	// The collector does not answer at first, so nothing is known to be old.
	w.server.accessErr = errors.New("x")
	w.told()
	w.server.access, w.server.accessErr = old, nil
	if told := w.told(); len(told) != 0 {
		t.Errorf("the first look: %q", told)
	}
	w.restarted()
	w.server.access = append([]checks.Trace{{Kind: checks.TraceKey, Name: "root", Mark: "SHA256:new"}, {Kind: checks.TraceKey, Name: "root", Mark: "SHA256:new2"}}, old...)
	if told := w.told(); len(told) != 1 || having(told, "log in as <code>root</code>\"\n🔑") != 0 || having(told, "A new SSH key") != 1 || having(told, "SHA256") != 0 {
		t.Errorf("new keys: %q", told)
	}
	w.server.access = old
	w.server.accessBlind = []string{checks.TraceKey}
	w.told()
	w.server.accessBlind = nil
	w.server.access = []checks.Trace{old[0], {Kind: checks.TraceSudoers, Name: "/etc/sudoers", Mark: "2"}, {Kind: checks.TraceCrontab, Name: "ann", Mark: "2"}}
	if told := w.told(); len(told) != 1 || having(told, "changed: <code>/etc/sudoers</code>") != 1 || having(told, "jobs of <code>ann</code>") != 1 || having(told, "SSH key:") != 0 {
		t.Errorf("changed files: %q", told)
	}
	w.server.access = append(w.server.access, checks.Trace{Kind: checks.TraceSudoers, Name: "/etc/sudoers.d/packaged", Mark: "1"})
	if told := append(w.told(), w.told()...); len(told) != 0 {
		t.Errorf("of a package: %q", told)
	}
}

// A user can make his own file unreadable, from the first look on.
func TestNewKeysAreToldBesideAnUnreadableOne(t *testing.T) {
	w := linked(t, "en")
	w.server.access, w.server.accessBlind = []checks.Trace{{Kind: checks.TraceKey, Name: "root", Mark: "SHA256:old"}}, []string{checks.TraceKey}
	w.told()
	w.server.access = append(w.server.access, checks.Trace{Kind: checks.TraceKey, Name: "root", Mark: "SHA256:new"})
	if told := w.told(); having(told, "A new SSH key") != 1 {
		t.Errorf("%q", told)
	}
}

// What an older version has remembered does not make all keys new.
func TestKeysAfterAnUpdate(t *testing.T) {
	w := linked(t, "en")
	w.server.traces = []checks.Trace{{Kind: checks.TraceUser, Name: "ann"}}
	w.told()
	w.plan.TraceKinds = nil
	w.server.traces = append(w.server.traces, checks.Trace{Kind: checks.TraceUser, Name: "bob"})
	w.server.access = []checks.Trace{{Kind: checks.TraceKey, Name: "ann", Mark: "SHA256:a"}}
	if told := w.told(); len(told) != 1 || having(told, "bob") != 1 || having(told, "SSH key:") != 0 {
		t.Errorf("%q", told)
	}
}

func TestSuspectsAreTold(t *testing.T) {
	w := linked(t, "en")
	miner := model.Suspect{Kind: model.SuspectTmp, User: "www-data", Unit: "docker-abc.scope", Process: "x<b>", PID: 7}
	for pid := range 3 { // an installer starts it for a moment, again and again
		if err := w.newSuspects(t.Context(), []model.Suspect{{Kind: model.SuspectTmp, Process: "x", PID: pid}}); err != nil || len(w.plan.Suspects) != 0 {
			t.Errorf("only for a moment: %v %v", w.plan.Suspects, err)
		}
	}
	w.server.logins.Suspects = []model.Suspect{miner}
	if told := w.told(); len(told) != 1 || having(told, "x&lt;b&gt;") != 1 || having(told, "PID 7") != 1 {
		t.Errorf("it stays: %q", told)
	}
	w.restarted()
	miner.Unit, miner.PID = "docker-def.scope", 9
	w.server.logins.Suspects = []model.Suspect{miner, {Kind: model.SuspectWebShell, User: "www-data", Unit: "php8.4-fpm.service", Process: "sh", PID: 8}}
	if told := append(w.told(), w.told()...); len(told) != 1 || having(told, "🔴 The web server started a shell") != 1 || having(told, "x&lt;b&gt;") != 0 {
		t.Errorf("only what is new: %q", told)
	}
	w.now = w.now.Add(suspectAgain)
	if told := append(w.told(), w.told()...); having(told, "x&lt;b&gt;") != 1 {
		t.Errorf("after a month: %q", told)
	}
}

func TestConsoleLoginIsTold(t *testing.T) {
	w := linked(t, "en")
	w.told()
	w.login("root", "")
	w.server.logins.Accepted[0].Method = "console"
	if told := w.told(); len(told) != 1 || having(told, "at the console of the server") != 1 || having(told, "This was not SSH") != 1 {
		t.Errorf("%q", told)
	}
}

func TestShellBehindARelay(t *testing.T) {
	w := linked(t, "en")
	w.server.logins.Shells = []model.RemoteShell{{User: "ann", Process: "bash", PID: 5, IP: "192.0.2.1", Port: 443, Via: "socat"}}
	if told := w.told(); having(told, "through <code>socat</code>") != 1 {
		t.Errorf("%q", told)
	}
}

// A user can change his own keys and crontab all day.
func TestOneUserCannotFillTheChat(t *testing.T) {
	w := linked(t, "en")
	key := func(name, mark string) checks.Trace {
		return checks.Trace{Kind: checks.TraceKey, Name: name, Mark: mark}
	}
	w.server.access = []checks.Trace{key("guest", "0")}
	w.told()
	told := []string{}
	for i := range 3 * tracesADay {
		w.server.access = []checks.Trace{key("guest", "new"+number(i))}
		told = append(told, w.told()...)
	}
	if len(told) != tracesADay+1 || having(told, "again and again") != 1 {
		t.Errorf("%d: %q", len(told), told)
	}
	w.server.access = append(w.server.access, key("root", "1"), key("deploy", model.AccessUnread))
	if told := w.told(); having(told, "log in as <code>root</code>") != 1 || having(told, "SSH keys of <code>deploy</code> is too large") != 1 {
		t.Errorf("the others: %q", told)
	}
	w.now = w.now.Add(day)
	w.server.access = []checks.Trace{key("guest", "tomorrow")}
	if told := w.told(); having(told, "log in as <code>guest</code>") != 1 {
		t.Errorf("the next day: %q", told)
	}
}

func TestManySuspects(t *testing.T) {
	w := linked(t, "en")
	w.told()
	for i := range 3 * suspectsADay {
		w.server.logins.Suspects = append(w.server.logins.Suspects, model.Suspect{Kind: model.SuspectTmp, User: "ann", Process: "x" + number(i), PID: 10 + i})
	}
	w.server.logins.Suspects = append(w.server.logins.Suspects, model.Suspect{Kind: model.SuspectWebShell, User: "www-data", Unit: "php.service", Process: "sh", PID: 9})
	told := append(append(w.told(), w.told()...), w.told()...)
	if len(told) != 1 || having(told, "started a shell") != 1 || having(told, "Even more such programs") != 1 || strings.Count(told[0], "🟡") != suspectsADay {
		t.Errorf("%q", told)
	}
	// The next break-in through the same site is news again.
	w.now = w.now.Add(day)
	w.server.logins.Suspects = []model.Suspect{{Kind: model.SuspectWebShell, User: "www-data", Unit: "php.service", Process: "sh", PID: 99}}
	if told := append(w.told(), w.told()...); having(told, "started a shell") != 1 {
		t.Errorf("the next one: %q", told)
	}
}

// The console is read after SSH, so its login can be newer than one not seen yet.
func TestConsoleLoginDoesNotHideOneWithSSH(t *testing.T) {
	w := linked(t, "en")
	w.told()
	ssh := model.Login{At: w.now.Add(time.Second), User: "ann", IP: "192.0.2.7", Method: "password"}
	console := model.Login{At: w.now.Add(2 * time.Second), User: "root", Method: "console"}
	w.now = w.now.Add(time.Minute)
	w.server.logins.Accepted = []model.Login{console}
	w.told()
	w.server.logins.Accepted = []model.Login{console, ssh}
	if told := w.told(); len(told) != 1 || having(told, "192.0.2.7") != 1 {
		t.Errorf("%q", told)
	}
}
