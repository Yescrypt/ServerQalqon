package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const loginsExe = "/usr/lib/openssh/sshd-session"

// journalOf encodes messages as journalctl does, one second between them.
func journalOf(exe string, messages ...string) []byte {
	lines := []string{}
	for i, message := range messages {
		entry := map[string]any{"MESSAGE": message, "__REALTIME_TIMESTAMP": fmt.Sprint(int64(1000-i) * 1e6)}
		if exe != "" {
			entry["_EXE"] = exe
		}
		line, _ := json.Marshal(entry)
		lines = append(lines, string(line))
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// loginsFrom reads once, at the time of the newest line of journalOf.
func loginsFrom(ctx context.Context, journal func(context.Context, ...string) ([]byte, error), settings func(context.Context) ([]byte, error)) (model.Logins, []string, error) {
	r := loginReader{journal: journal, settings: settings, now: func() time.Time { return time.Unix(1000, 0) }}
	return r.fromJournal(ctx)
}

// loginsOf runs the reader with a journal that gives these answers.
func loginsOf(t *testing.T, accepted, all, dropped []byte, loglevel string) (model.Logins, []string) {
	t.Helper()
	logins, warnings, err := loginsFrom(t.Context(), func(_ context.Context, args ...string) ([]byte, error) {
		switch {
		case slices.Contains(args, "_TRANSPORT=driver"):
			return dropped, nil
		case slices.Contains(args, "--grep=^Accepted "):
			return accepted, nil
		case slices.Contains(args, "--grep=."):
			return journalOf("/usr/bin/something", "any line"), nil
		}
		return all, nil
	}, func(context.Context) ([]byte, error) { return []byte("port 22\nloglevel " + loglevel + "\n"), nil })
	if err != nil {
		t.Fatal(err)
	}
	return logins, warnings
}

// The lines are real ones of OpenSSH 10.0 on Debian 13. Somebody logged in with
// the user name "x from 8.8.8.8 port 1 ssh2": that address did nothing.
func TestLogins(t *testing.T) {
	accepted := journalOf(loginsExe, "Accepted publickey for debian from 10.0.2.2 port 58798 ssh2: ED25519 SHA256:abc",
		"Accepted password for root from 2001:db8::1 port 1 ssh2", "Accepted password for a b from 192.0.2.1 port 1 ssh2")
	all := journalOf(loginsExe,
		"Connection closed by authenticating user root 192.0.2.7 port 46092 [preauth]",
		"Invalid user nobody2 from 192.0.2.7 port 46098",
		"Connection closed by invalid user nobody2 192.0.2.7 port 46098 [preauth]",
		"Invalid user x from 8.8.8.8 port 1 ssh2 from 127.0.0.1 port 47862",
		"Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 127.0.0.1 port 47862 ssh2",
		"Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 127.0.0.1 port 47862 ssh2",
		"Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 127.0.0.1 port 47862 ssh2",
		"Connection closed by invalid user x from 8.8.8.8 port 1 ssh2 127.0.0.1 port 47862 [preauth]",
		"Connection closed by invalid user  192.0.2.9 port 5 [preauth]")
	got, warnings := loginsOf(t, accepted, all, nil, "INFO")
	at := func(second int64) time.Time { return time.Unix(second, 0).UTC() }
	want := model.Logins{Accepted: []model.Login{{At: at(1000), User: "debian", IP: "10.0.2.2", Method: "publickey"},
		{At: at(999), User: "root", IP: "2001:db8::1", Method: "password"}, {At: at(998)}},
		Failed:  []model.FailedLogins{{IP: "127.0.0.1", Count: 3, Passwords: 3, Last: at(996)}, {IP: "192.0.2.7", Count: 2, Last: at(1000)}, {IP: "192.0.2.9", Count: 1, Last: at(992)}},
		Guesses: 3, Guessers: 1, Shells: []model.RemoteShell{}, Suspects: []model.Suspect{}}
	if !reflect.DeepEqual(got, want) || len(warnings) != 0 {
		t.Errorf("got  %+v %q\nwant %+v", got, warnings, want)
	}
	if text := fmt.Sprintf("%+v", got); strings.Contains(text, "nobody2") || strings.Contains(text, "8.8.8.8") {
		t.Errorf("a failed name got out: %s", text)
	}
}

func TestLoginsOnlyOfSSHD(t *testing.T) {
	line := "Accepted password for root from 192.0.2.1 port 1 ssh2"
	for exe, want := range map[string]int{loginsExe: 1, "/usr/sbin/sshd (deleted)": 1, "/usr/bin/logger": 0, "": 1} {
		got, _ := loginsOf(t, journalOf(exe, line), nil, nil, "INFO")
		if len(got.Accepted) != want || want == 1 && got.Accepted[0].Unverified != (exe == "") {
			t.Errorf("%q: %+v", exe, got.Accepted)
		}
	}
}

func TestLoginsUnknown(t *testing.T) {
	// Nothing is kept in the journal at all, or it cannot be searched.
	_, empty, err := loginsFrom(t.Context(), func(context.Context, ...string) ([]byte, error) { return nil, nil },
		func(context.Context) ([]byte, error) { return nil, nil })
	if err != nil || !slices.Equal(empty, []string{WarnLoginsUnknown}) {
		t.Errorf("an empty journal: %q, %v", empty, err)
	}
	if _, warnings := loginsOf(t, nil, nil, nil, "INFO"); len(warnings) != 0 {
		t.Errorf("nobody logged in: %q", warnings)
	}
	if _, warnings := loginsOf(t, nil, nil, nil, "ERROR"); !slices.Equal(warnings, []string{WarnLoginsQuiet}) {
		t.Errorf("quiet: %q", warnings)
	}
	many := slices.Repeat([]string{"Accepted password for root from 192.0.2.1 port 1 ssh2"}, loginsMost)
	if _, warnings := loginsOf(t, journalOf("/usr/local/sbin/sshd", many[0]), nil, nil, "ERROR"); !slices.Equal(warnings, []string{WarnLoginsOther}) {
		t.Errorf("another sshd: %q", warnings)
	}
	_, warnings := loginsOf(t, journalOf(loginsExe, many...), nil, journalOf("", "Suppressed 5 messages from ssh.service"), "INFO")
	if !slices.Equal(warnings, []string{WarnLoginsCut, WarnLoginsDropped}) {
		t.Errorf("cut: %q", warnings)
	}
	broken := func(context.Context, ...string) ([]byte, error) { return nil, errors.New("x") }
	if _, warnings, err := loginsFrom(t.Context(), broken, nil); err != nil || !slices.Equal(warnings, []string{WarnLoginsUnknown}) {
		t.Errorf("broken: %q %v", warnings, err)
	}
}

// Many others try more often, but the one that got in must be in the list.
func TestLoginsKeepsWhoGotIn(t *testing.T) {
	lines := []string{"Failed password for root from 192.0.2.1 port 1 ssh2"}
	for i := range 90 {
		for port := range 2 {
			lines = append(lines, fmt.Sprintf("Failed password for root from 198.51.100.%d port %d ssh2", i, port))
		}
	}
	got, _ := loginsOf(t, journalOf(loginsExe, "Accepted password for root from 192.0.2.1 port 9 ssh2"), journalOf(loginsExe, lines...), nil, "INFO")
	if len(got.Failed) != failedIPs+1 || got.Failed[failedIPs].IP != "192.0.2.1" {
		t.Errorf("%d: %+v", len(got.Failed), got.Failed)
	}
}

// A program with an old key fails all day, but it guesses nothing.
func TestLoginsPasswordsApart(t *testing.T) {
	all := journalOf(loginsExe, "Failed publickey for root from 192.0.2.1 port 1 ssh2: ED25519 SHA256:abc", "Failed publickey for root from 192.0.2.1 port 1 ssh2",
		"Failed none for invalid user x from 192.0.2.1 port 2 ssh2", "Failed keyboard-interactive/pam for root from 192.0.2.2 port 3 ssh2",
		"Failed password for root from 192.0.2.2 port 3 ssh2", "Failed password for root from 2001:db8::1 port 3 ssh2", "Failed password for root from 2001:db8::2 port 3 ssh2")
	got, _ := loginsOf(t, nil, all, nil, "INFO")
	passwords := map[string]int{}
	for _, f := range got.Failed {
		passwords[f.IP] = f.Passwords
	}
	if got.Guesses != 4 || got.Guessers != 2 || passwords["192.0.2.1"] != 0 || passwords["192.0.2.2"] != 2 || passwords["2001:db8::1"] != 2 {
		t.Errorf("%+v", got)
	}
}

// The lines are real ones of OpenSSH 10.0. With two tries in each connection sshd
// itself writes nothing about them for a user that exists.
func TestLoginsCountsPAM(t *testing.T) {
	all := journalOf(loginsExe, "error: PAM: Authentication failure for root from 192.0.2.1", "error: PAM: Authentication failure for root from 192.0.2.1",
		"Connection closed by authenticating user root 192.0.2.1 port 46700 [preauth]",
		"error: PAM: Authentication failure for illegal user x from 8.8.8.8 from 192.0.2.2",
		"Failed keyboard-interactive/pam for invalid user x from 8.8.8.8 from 192.0.2.2 port 46714 ssh2")
	got, _ := loginsOf(t, nil, all, nil, "INFO")
	if got.Guesses != 3 || got.Guessers != 2 || len(got.Failed) != 2 || got.Failed[0].IP != "192.0.2.1" || got.Failed[0].Passwords != 2 || got.Failed[0].Count != 2 {
		t.Errorf("%+v", got)
	}
}

// Connections without a password must not push the guesses out.
func TestLoginsNoiseWithoutPasswords(t *testing.T) {
	noise := slices.Repeat([]string{"Connection closed by authenticating user root 198.51.100.1 port 1 [preauth]"}, failedMost)
	logins, _, err := loginsFrom(t.Context(), func(_ context.Context, args ...string) ([]byte, error) {
		switch {
		case slices.Contains(args, "--grep=^Accepted "):
			return journalOf(loginsExe, "Accepted password for root from 192.0.2.1 port 9 ssh2"), nil
		case slices.Contains(args, "--grep="+failedLines):
			return journalOf(loginsExe, noise...), nil
		case slices.Contains(args, "--grep="+passwordLines):
			return journalOf(loginsExe, slices.Repeat([]string{"Failed password for root from 192.0.2.1 port 7 ssh2"}, 9)...), nil
		}
		return nil, nil
	}, nil)
	if err != nil || len(logins.Failed) != 2 || logins.Failed[0].Passwords != 9 {
		t.Errorf("%+v %v", logins.Failed, err)
	}
}

// Others fill the log with their tries while somebody guesses a password.
func TestLoginsCountsWhoGotInApart(t *testing.T) {
	noise := slices.Repeat([]string{"Failed password for root from 198.51.100.1 port 1 ssh2"}, failedMost)
	guessed := slices.Repeat([]string{"Failed password for root from 2001:db8::5 port 7 ssh2"}, 9)
	asked := ""
	logins, warnings, err := loginsFrom(t.Context(), func(_ context.Context, args ...string) ([]byte, error) {
		switch {
		case slices.Contains(args, "--grep=^Accepted "):
			return journalOf(loginsExe, "Accepted password for root from 2001:db8::1 port 9 ssh2"), nil
		case slices.Contains(args, "--grep="+failedLines), slices.Contains(args, "--grep="+passwordLines):
			return journalOf(loginsExe, noise...), errJournalCut
		case slices.Contains(args, "_TRANSPORT=driver"):
			return nil, nil
		}
		asked = args[1]
		return journalOf(loginsExe, guessed...), nil
	}, nil)
	if err != nil || !slices.Equal(warnings, []string{WarnFailedCut}) || asked != "--grep="+passwordLines+".* from (2001:)[0-9a-f:]*( port [0-9]+ ssh2)?$" {
		t.Fatalf("%v %q %q", err, warnings, asked)
	}
	if len(logins.Failed) != 2 || logins.Failed[1].IP != "2001:db8::5" || logins.Failed[1].Count != 9 {
		t.Errorf("%+v", logins.Failed)
	}
}

// Lines of another program use up the limit as well.
func TestLoginsFailuresHiddenByAnotherProgram(t *testing.T) {
	noise := slices.Repeat([]string{"Failed password for root from 198.51.100.1 port 1 ssh2"}, failedMost)
	if _, warnings := loginsOf(t, nil, journalOf("/usr/bin/python3", noise...), nil, "INFO"); !slices.Equal(warnings, []string{WarnFailedCut}) {
		t.Errorf("%q", warnings)
	}
}

func TestRunJournal(t *testing.T) {
	program := filepath.Join(t.TempDir(), "journalctl")
	for script, want := range map[string]bool{"exit 1": true, "echo x; exit 1": false, "kill -9 $$": false, "echo x": true} {
		if err := os.WriteFile(program, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := runJournal(t.Context(), program, "--grep=x"); (err == nil) != want {
			t.Errorf("%s: %v", script, err)
		}
	}
	script := "#!/bin/sh\necho newest; exec head -c 20000000 /dev/zero"
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if output, err := runJournal(t.Context(), program); !errors.Is(err, errJournalCut) || !strings.HasPrefix(string(output), "newest") {
		t.Errorf("too long: %d bytes, %v", len(output), err)
	}
	if _, err := runJournal(t.Context(), program+"-missing"); err == nil {
		t.Error("no journalctl, no error")
	}
}

// journalSince is a journal that keeps its lines and answers as journalctl does.
type journalSince struct {
	lines []journalLine // the oldest first
	asked []int64       // --since of the questions about wrong passwords
}

func (j *journalSince) read(_ context.Context, args ...string) ([]byte, error) {
	if args[1] == "--grep=." {
		return []byte("x"), nil
	}
	if args[1] != "--grep="+passwordLines {
		return nil, nil
	}
	since, _ := strconv.ParseInt(strings.TrimPrefix(args[0], "--since=@"), 10, 64)
	most, _ := strconv.Atoi(args[3])
	j.asked = append(j.asked, since)
	output := []string{}
	for _, l := range slices.Backward(j.lines) {
		if l.at.Unix() >= since && len(output) < most {
			line, _ := json.Marshal(map[string]string{"MESSAGE": l.message, "__REALTIME_TIMESTAMP": fmt.Sprint(l.at.UnixMicro()), "_EXE": loginsExe})
			output = append(output, string(line))
		}
	}
	return []byte(strings.Join(output, "\n")), nil
}

// Only new lines are read again, and the counts are as if everything was.
func TestLoginsReadsOnlyWhatIsNew(t *testing.T) {
	now, j := time.Unix(1_800_000_000, 0), &journalSince{}
	r := loginReader{journal: j.read, settings: func(context.Context) ([]byte, error) { return nil, nil }, now: func() time.Time { return now }}
	try := func(count int, at time.Time) {
		for range count {
			j.lines = append(j.lines, journalLine{message: "Failed password for root from 192.0.2.1 port 1 ssh2", at: at})
		}
	}
	check := func(name string, guesses int, since time.Time, want ...string) {
		t.Helper()
		logins, warnings, err := r.fromJournal(t.Context())
		if asked := j.asked[len(j.asked)-1]; err != nil || logins.Guesses != guesses || asked != since.Unix() || !slices.Equal(warnings, want) {
			t.Errorf("%s: %d guesses, since %d, %q %v; want %d since %d, %q", name, logins.Guesses, asked, warnings, err, guesses, since.Unix(), want)
		}
	}
	try(3, now.Add(-time.Hour))
	try(2, now.Add(-time.Second))
	check("the first time", 5, now.Add(-failedWindow))
	last := now
	try(1, now.Add(-time.Second)) // the journal shows it a moment late
	now = now.Add(2 * time.Minute)
	try(4, now.Add(-time.Minute))
	check("new ones", 10, last.Add(-journalOverlap))
	last = now
	now = now.Add(failedWindow - 30*time.Minute)
	check("the oldest are over", 7, last.Add(-journalOverlap))
	last = now
	now = now.Add(2 * time.Minute)
	j.lines = nil
	try(failedMost+5, now.Add(-time.Second))
	check("more than can be read", failedMost, last.Add(-journalOverlap), WarnFailedCut)
	last = now
	now = now.Add(2 * time.Minute)
	check("some are still missing", failedMost, last.Add(-journalOverlap), WarnFailedCut)
	now = now.Add(-time.Hour)
	j.lines = nil
	try(1, now)
	check("the clock was set back", 1, now.Add(-failedWindow))
	now = now.Add(2 * failedWindow)
	check("nothing for a long time", 0, now.Add(-failedWindow))
}

// What was not read in time is asked for again, and nothing old hides that the
// journal is gone.
func TestLoginsAfterASlowJournal(t *testing.T) {
	now, asked := time.Unix(1_800_000_000, 0), ""
	var answer error
	lines := []byte(nil)
	r := loginReader{now: func() time.Time { return now }, journal: func(_ context.Context, args ...string) ([]byte, error) {
		if args[1] == "--grep=^Accepted " {
			asked = args[0]
			return lines, answer
		}
		return nil, nil
	}}
	line, _ := json.Marshal(map[string]string{"MESSAGE": "Accepted password for root from 192.0.2.1 port 1 ssh2", "__REALTIME_TIMESTAMP": fmt.Sprint(now.UnixMicro())})
	lines, answer = line, errJournalSlow
	if logins, warnings, _ := r.fromJournal(t.Context()); len(logins.Accepted) != 1 || !slices.Contains(warnings, WarnLoginsCut) {
		t.Errorf("slow: %+v %q", logins.Accepted, warnings)
	}
	now, answer = now.Add(2*time.Minute), nil
	_, warnings, _ := r.fromJournal(t.Context())
	if want := fmt.Sprintf("--since=@%d", now.Add(-loginsWindow).Unix()); asked != want || len(warnings) != 0 {
		t.Errorf("asked %s, want %s; %q", asked, want, warnings)
	}
	now, lines = now.Add(2*time.Minute), nil
	if logins, warnings, _ := r.fromJournal(t.Context()); len(logins.Accepted) != 1 || !slices.Equal(warnings, []string{WarnLoginsUnknown}) {
		t.Errorf("the journal is gone: %+v %q", logins.Accepted, warnings)
	}
}

func TestLongLinesAreNotKept(t *testing.T) {
	if got := journalLines(journalOf(loginsExe, strings.Repeat("x", longestLine+1)), journalSSHD.files); len(got) != 1 || got[0].message != "" {
		t.Errorf("%d lines", len(got))
	}
}

// After an error nothing is skipped.
func TestLoginsReadsAgainAfterAnError(t *testing.T) {
	now, asked, fails := time.Unix(1_800_000_000, 0), "", false
	r := loginReader{now: func() time.Time { return now }, journal: func(_ context.Context, args ...string) ([]byte, error) {
		if args[1] == "--grep=^Accepted " {
			asked = args[0]
			if fails {
				return nil, errors.New("x")
			}
		}
		return []byte("x"), nil
	}, settings: func(context.Context) ([]byte, error) { return nil, nil }}
	_, _, _ = r.fromJournal(t.Context())
	first := now
	fails = true
	for range 3 {
		now = now.Add(2 * time.Minute)
		if _, warnings, _ := r.fromJournal(t.Context()); !slices.Equal(warnings, []string{WarnLoginsUnknown}) {
			t.Errorf("%q", warnings)
		}
	}
	if want := fmt.Sprintf("--since=@%d", first.Add(-journalOverlap).Unix()); asked != want {
		t.Errorf("asked %s, want %s", asked, want)
	}
}

// The first text is from a real login on Debian 13, the others are those of older PAM.
func TestLoginsAtTheConsole(t *testing.T) {
	const exe = "/usr/bin/login"
	read := func(console []byte, consoleErr error) (model.Logins, []string) {
		t.Helper()
		r := loginReader{now: func() time.Time { return time.Unix(1000, 0) }, settings: func(context.Context) ([]byte, error) { return nil, nil },
			journal: func(_ context.Context, args ...string) ([]byte, error) {
				switch {
				case slices.Contains(args, "SYSLOG_IDENTIFIER=login"):
					if !slices.Contains(args, "_UID=0") || !slices.Contains(args, "--grep="+consoleLines) || slices.Contains(args, "SYSLOG_IDENTIFIER=sshd") {
						t.Errorf("asked %q", args)
					}
					return console, consoleErr
				case slices.Contains(args, "--grep=^Accepted "):
					return journalOf(loginsExe, "x", "Accepted password for ann from 192.0.2.1 port 1 ssh2")[len(journalOf(loginsExe, "x")):], nil
				}
				return nil, nil
			}}
		root := procTestTree(t)
		logins, warnings, err := r.read(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		return logins, warnings
	}
	const opened = "pam_unix(login:session): session opened for user "
	lines := []string{opened + "apptest(uid=1002) by apptest(uid=0)", opened + "root(uid=0) by LOGIN(uid=0)", opened + "bob by (uid=0)", opened + "bob", opened + "bob and more"}
	logins, warnings := read(journalOf(exe, lines...), nil)
	users := []string{}
	for _, l := range logins.Accepted {
		users = append(users, l.Method+" "+l.User+" "+l.IP)
	}
	want := []string{"console apptest ", "password ann 192.0.2.1", "console root ", "console bob ", "console bob ", "console  "}
	if !slices.Equal(users, want) || len(warnings) != 0 {
		t.Errorf("got  %q %q\nwant %q", users, warnings, want)
	}
	if logins, warnings := read(journalOf("/usr/bin/logger", lines[0]), nil); len(logins.Accepted) != 1 || !slices.Equal(warnings, []string{WarnLoginsOther}) {
		t.Errorf("forged: %+v %q", logins.Accepted, warnings)
	}
	if logins, _ := read(journalOf("", lines[0]), nil); len(logins.Accepted) != 2 || !logins.Accepted[0].Unverified {
		t.Errorf("without a program: %+v", logins.Accepted)
	}
	if logins, warnings := read(nil, errors.New("x")); len(logins.Accepted) != 1 || !slices.Equal(warnings, []string{WarnConsoleUnknown}) {
		t.Errorf("an error hides SSH: %+v %q", logins.Accepted, warnings)
	}
	many := slices.Repeat([]string{lines[0]}, loginsMost)
	if logins, warnings := read(journalOf(exe, many...), nil); len(logins.Accepted) != loginsMost+1 || !slices.Equal(warnings, []string{WarnLoginsCut}) {
		t.Errorf("many: %d %q", len(logins.Accepted), warnings)
	}
}
