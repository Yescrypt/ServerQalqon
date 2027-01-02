package collector

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	journalProgram   = "/usr/bin/journalctl"
	journalTimeout   = 20 * time.Second
	journalMaxOutput = 16 << 20

	loginsMost  = 1000
	failedMost  = 10000 // lines
	failedIPs   = 50
	longestLine = 2048 // sshd itself writes at most 1024

	loginsWindow = 3 * 24 * time.Hour
	failedWindow = 24 * time.Hour
	// The journal stamps a line a moment before it can be read.
	journalOverlap = time.Minute
)

// The warnings of this operation, the bot knows them.
const (
	WarnLoginsUnknown  = "logins: the journal could not be read"
	WarnLoginsQuiet    = "logins: sshd does not write logins, see LogLevel"
	WarnLoginsCut      = "logins: there are more than could be read"
	WarnLoginsOther    = "logins: a program that is not known wrote logins as root"
	WarnFailedCut      = "logins: not all failures could be counted"
	WarnFailedUnknown  = "logins: the failures of those who got in could not be counted"
	WarnLoginsDropped  = "logins: the journal dropped messages of sshd"
	WarnShellsUnknown  = "logins: not every process could be examined"
	WarnConsoleUnknown = "logins: the logins at the console could not be read"
)

// A client chooses its user name freely, also "x from 8.8.8.8 port 1 ssh2". So
// a whole line must fit, the address is the last one in it, and the name of a
// successful login, which is a real account, has no spaces.
var (
	loginAccepted = regexp.MustCompile(`^Accepted ([a-z/-]+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: .*)?$`)
	loginFailed   = regexp.MustCompile(`^Failed \S+ for .* from (\S+) port (\d+) ssh2$`)
	loginClosed   = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user .* (\S+) port (\d+) \[preauth\]$`)
)

// loginPAM is a wrong password where sshd asks with "keyboard-interactive".
var loginPAM = regexp.MustCompile(`^error: PAM: .* for .* from (\S+)$`)

// journalWriter tells who has to have written a line. Everybody can write "sshd"
// into the journal, but the journal itself adds the UID and the program.
type journalWriter struct{ names, files []string }

var (
	journalSSHD = journalWriter{[]string{"sshd", "sshd-session", "sshd-auth"},
		[]string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"}}
	journalConsole = journalWriter{[]string{"login"}, []string{"/usr/bin/login", "/bin/login"}}
)

// The texts are from login.c of util-linux. The one with quotes is from that of
// shadow, which older systems have, such as Debian 12.
// shortcut: shadow writes nothing here about users other than root, read the
// lines of pam_unix(login:session) if they are needed.
var (
	consoleRoot = regexp.MustCompile(`^ROOT LOGIN (?:ON \S+(?: FROM \S+)?| on '[^']+'(?: from '[^']+')?)$`)
	consoleUser = regexp.MustCompile(`^LOGIN ON \S+ BY (\S+)(?: FROM \S+)?$`)
)

const consoleLines = "^(ROOT LOGIN|LOGIN ON) "

// What the journal is asked for, the exact patterns are above.
const failedLines = "^(Failed |Connection (closed|reset) by (authenticating|invalid) user |Disconnected from (authenticating|invalid) user )"

// passwordLines are only those about a wrong password.
const passwordLines = "^(Failed password |Failed keyboard-interactive|error: PAM: )"

type journalLine struct {
	message    string
	at         time.Time
	unverified bool
	other      bool // another program has written it
}

// keptLines is what the journal has said before, so that only newer lines have
// to be read. On a server that is attacked, a whole day is thousands of lines.
type keptLines struct {
	pattern string
	read    time.Time     // when the journal was asked the last time
	lines   []journalLine // the newest first
	lost    time.Time     // the newest time from which a line may be missing
	fresh   int           // lines in the last answer
	again   bool          // the last answer was cut by time, so everything is asked again
}

// loginReader lives as long as the collector, which runs one request at a time.
type loginReader struct {
	journal  func(context.Context, ...string) ([]byte, error)
	settings func(context.Context) ([]byte, error)
	now      func() time.Time

	accepted, tries, passwords, theirs, console keptLines
}

func newLoginReader() *loginReader {
	return &loginReader{
		journal: func(ctx context.Context, args ...string) ([]byte, error) {
			return runJournal(ctx, journalProgram, args...)
		},
		settings: func(ctx context.Context) ([]byte, error) { return sshRunTest(ctx, sshdProgram) },
		now:      time.Now,
	}
}

// update asks for what is new since the last time, or for the whole window.
func (r *loginReader) update(ctx context.Context, k *keptLines, writer journalWriter, pattern string, window time.Duration, most int) error {
	now := r.now()
	// Sub uses the clock that nobody can set, Round(0) leaves only the other one.
	// When they disagree, the clock was set and the kept times mean nothing.
	wall := now.Round(0).Sub(k.read.Round(0))
	if k.again || k.pattern != pattern || wall < 0 || (wall-now.Sub(k.read)).Abs() > journalOverlap/2 {
		*k = keptLines{pattern: pattern}
	}
	start := now.Add(-window)
	since := start
	if from := k.read.Add(-journalOverlap); from.After(since) {
		since = from
	}
	since = since.Truncate(time.Second) // journalctl gets whole seconds
	args := []string{"--since=@" + strconv.FormatInt(since.Unix(), 10), "--grep=" + pattern, "-n", strconv.Itoa(most)}
	for i, name := range writer.names {
		if i > 0 {
			args = append(args, "+")
		}
		args = append(args, "_UID=0", "_TRANSPORT=syslog", "SYSLOG_IDENTIFIER="+name)
	}
	output, err := r.journal(ctx, args...)
	if err != nil && !errors.Is(err, errJournalCut) {
		return err // the next time asks for the same again
	}
	lines := journalLines(output, writer.files)
	k.fresh, k.again = len(lines), errors.Is(err, errJournalSlow)
	if err != nil || len(lines) >= most { // it began with the newest, so older ones are missing
		k.lost = now
		if len(lines) > 0 {
			k.lost = lines[len(lines)-1].at
		}
	}
	for _, line := range k.lines {
		if line.at.Before(since) && !line.at.Before(start) {
			lines = append(lines, line)
		}
	}
	if len(lines) > most {
		if at := lines[most].at; at.After(k.lost) {
			k.lost = at
		}
		lines = slices.Clone(lines[:most])
	}
	k.lines, k.read = lines, now
	return nil
}

// complete: nothing is missing in the window.
func (k *keptLines) complete(now time.Time, window time.Duration) bool {
	return k.lost.Before(now.Add(-window))
}

// genuine leaves out what another program has written.
func (k *keptLines) genuine() []journalLine {
	return slices.DeleteFunc(slices.Clone(k.lines), func(l journalLine) bool { return l.other })
}

func (r *loginReader) read(ctx context.Context, procRoot string) (model.Logins, []string, error) {
	logins, warnings, err := r.fromJournal(ctx)
	if err != nil {
		return logins, warnings, err
	}
	warnings = r.addConsole(ctx, &logins, warnings)
	var complete bool
	if logins.Shells, logins.Suspects, complete = findShells(ctx, procRoot, sinceBoot()); !complete {
		warnings = append(warnings, WarnShellsUnknown)
	}
	return logins, warnings, ctx.Err()
}

// addConsole adds the logins past SSH: at a screen, or the console of a hoster.
// It comes after those with SSH and only adds, so its errors hide none of them.
func (r *loginReader) addConsole(ctx context.Context, logins *model.Logins, warnings []string) []string {
	if err := r.update(ctx, &r.console, journalConsole, consoleLines, loginsWindow, loginsMost); err != nil {
		return append(warnings, WarnConsoleUnknown)
	}
	lines := r.console.genuine()
	if len(lines) < len(r.console.lines) && !slices.Contains(warnings, WarnLoginsOther) {
		warnings = append(warnings, WarnLoginsOther)
	}
	if !r.console.complete(r.now(), loginsWindow) && !slices.Contains(warnings, WarnLoginsCut) {
		warnings = append(warnings, WarnLoginsCut)
	}
	for _, line := range lines {
		logins.Accepted = append(logins.Accepted, parseConsole(line))
	}
	slices.SortStableFunc(logins.Accepted, func(a, b model.Login) int { return b.At.Compare(a.At) })
	return warnings
}

// parseConsole never drops a login: one that is not understood has no name.
func parseConsole(line journalLine) model.Login {
	login := model.Login{At: line.at, Method: "console", Unverified: line.unverified}
	if found := consoleUser.FindStringSubmatch(line.message); found != nil {
		login.User = model.CleanName(found[1])
	} else if consoleRoot.MatchString(line.message) {
		login.User = "root"
	}
	return login
}

func (r *loginReader) fromJournal(ctx context.Context) (model.Logins, []string, error) {
	logins, warnings := model.Logins{Accepted: []model.Login{}, Failed: []model.FailedLogins{}, Shells: []model.RemoteShell{}, Suspects: []model.Suspect{}}, []string{}
	// Asked apart from the failures: thousands of them must not hide a login.
	if err := r.update(ctx, &r.accepted, journalSSHD, "^Accepted ", loginsWindow, loginsMost); err != nil {
		return logins, append(warnings, WarnLoginsUnknown), ctx.Err()
	}
	accepted := r.accepted.genuine()
	if len(accepted) < len(r.accepted.lines) {
		warnings = append(warnings, WarnLoginsOther)
	}
	for _, line := range accepted {
		logins.Accepted = append(logins.Accepted, parseLogin(line))
	}
	cut := !r.accepted.complete(r.now(), loginsWindow)
	if cut {
		warnings = append(warnings, WarnLoginsCut)
	}
	if r.accepted.fresh == 0 {
		// journalctl says the same when nothing fits, when the journal is empty and
		// when it cannot search. Any line at all shows that it can.
		if output, err := r.journal(ctx, "--since=-3d", "--grep=.", "-n", "1"); err != nil || len(output) == 0 {
			return logins, append(warnings, WarnLoginsUnknown), ctx.Err()
		}
		if len(r.accepted.lines) == 0 && !cut {
			if output, err := r.settings(ctx); err == nil && sshdIsQuiet(output) {
				warnings = append(warnings, WarnLoginsQuiet)
			}
		}
	}
	failures := func(k *keptLines, pattern string) (lines []journalLine, complete bool) {
		if r.update(ctx, k, journalSSHD, pattern, failedWindow, failedMost) != nil {
			return nil, false
		}
		return k.genuine(), k.complete(r.now(), failedWindow)
	}
	// Passwords are asked for apart: anybody can open thousands of connections
	// without trying one, and that must not push the guesses out.
	tries, allTries := failures(&r.tries, failedLines)
	passwords, allPasswords := failures(&r.passwords, passwordLines)
	if !allTries || !allPasswords {
		warnings = append(warnings, WarnFailedCut)
	}
	if addresses := acceptedAddresses(logins.Accepted); !allPasswords && len(addresses) > 0 {
		// The noise of others must not hide that somebody guessed a password, so
		// those who got in are counted once more, alone. Only the end of a line is
		// from sshd: a user name can look like an address too.
		theirs, complete := failures(&r.theirs, passwordLines+".* from ("+strings.Join(addresses, "|")+")[0-9a-f:]*( port [0-9]+ ssh2)?$")
		if !complete {
			warnings = append(warnings, WarnFailedUnknown)
		}
		known := map[journalLine]bool{}
		for _, line := range theirs {
			known[line] = true
		}
		passwords = append(theirs, slices.DeleteFunc(passwords, func(l journalLine) bool { return known[l] })...)
	}
	countFailed(&logins, tries, passwords)

	output, err := r.journal(ctx, "--since=-1d", "-n", "100", "_TRANSPORT=driver", "MESSAGE_ID=a596d6fe7bfa4994828e72309e95d61e")
	if err != nil || bytes.Contains(output, []byte("messages from ssh")) {
		warnings = append(warnings, WarnLoginsDropped)
	}
	return logins, warnings, ctx.Err()
}

func runJournal(ctx context.Context, program string, args ...string) ([]byte, error) {
	if err := sshHideDescriptors(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, journalTimeout)
	defer cancel()
	output := &limitedOutput{most: journalMaxOutput}
	// The arguments are fixed but for addresses that were parsed before.
	command := exec.CommandContext(ctx, program, append([]string{"--system", "--no-pager", "--quiet", "--reverse", "--output=json",
		"--output-fields=MESSAGE,_EXE"}, args...)...)
	command.Env = []string{"LC_ALL=C"}
	command.Dir = "/"
	command.Stdout = output // stdin and stderr stay nil: /dev/null
	command.WaitDelay = time.Second
	err := command.Run()
	// With --grep it ends with 1 when nothing fits, and then it says nothing.
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 && output.data.Len() == 0 && slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--grep=") }) {
		return nil, nil
	}
	if output.data.Len() > 0 && output.full {
		return output.data.Bytes(), errJournalCut // the newest lines come first
	}
	if output.data.Len() > 0 && ctx.Err() != nil {
		return output.data.Bytes(), errJournalSlow
	}
	return output.data.Bytes(), err
}

var (
	errJournalCut  = errors.New("the journal is too long")
	errJournalSlow = fmt.Errorf("%w: it took too long", errJournalCut)
)

// limitedOutput refuses to grow over most.
type limitedOutput struct {
	data bytes.Buffer
	most int
	full bool
}

func (o *limitedOutput) Write(p []byte) (int, error) {
	if o.data.Len()+len(p) > o.most {
		o.full = true
		return 0, errors.New("output is too large")
	}
	return o.data.Write(p)
}

// acceptedAddresses are the patterns of the networks that the last ones came from.
func acceptedAddresses(accepted []model.Login) []string {
	patterns := []string{}
	for _, l := range accepted {
		pattern := regexp.QuoteMeta(l.IP)
		if ip, err := netip.ParseAddr(l.IP); err == nil && ip.Is6() {
			// The text of an address is not always as long, so this only has to be
			// wide enough: countFailed looks at the real network.
			first, _, _ := strings.Cut(l.IP, ":")
			pattern = first + ":"
		}
		if l.IP != "" && !slices.Contains(patterns, pattern) && len(patterns) < failedIPs {
			patterns = append(patterns, pattern)
		}
	}
	return patterns
}

// journalLines marks what was not written by one of the program files.
func journalLines(output []byte, files []string) []journalLine {
	lines := []journalLine{}
	for raw := range bytes.Lines(output) {
		var entry struct {
			Message any    `json:"MESSAGE"` // a list of numbers when it is not text
			Exe     string `json:"_EXE"`
			Time    string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal(raw, &entry) != nil {
			continue
		}
		micros, err := strconv.ParseInt(entry.Time, 10, 64)
		exe := strings.TrimSuffix(entry.Exe, " (deleted)") // after an update of sshd
		if err != nil {
			continue
		}
		line := journalLine{at: time.UnixMicro(micros).UTC(), unverified: exe == "", other: exe != "" && !slices.Contains(files, exe)}
		if !line.other { // nobody needs the text of the others
			if line.message, _ = entry.Message.(string); len(line.message) > longestLine {
				line.message = "" // these lines stay in memory
			}
		}
		lines = append(lines, line)
	}
	return lines
}

// parseLogin never drops a login: one that is not understood has no name.
func parseLogin(line journalLine) model.Login {
	login := model.Login{At: line.at, Unverified: line.unverified}
	if found := loginAccepted.FindStringSubmatch(line.message); found != nil {
		login.Method, login.User, login.IP = model.CleanName(found[1]), model.CleanName(found[2]), plainIP(found[3])
	}
	return login
}

func plainIP(text string) string {
	ip, err := netip.ParseAddr(text)
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}

// countFailed keeps the most active addresses, and every one that got in.
func countFailed(logins *model.Logins, lines, passwordLines []journalLine) {
	type connection struct{ ip, port string }
	tries := map[connection]int{}
	last := map[string]model.FailedLogins{} // by network
	see := func(ip string, at time.Time) string {
		network := model.Network(ip)
		if at.After(last[network].Last) {
			last[network] = model.FailedLogins{IP: ip, Last: at}
		}
		return network
	}
	for _, line := range lines {
		found, wrong := loginFailed.FindStringSubmatch(line.message), 1
		if found == nil {
			// Who offers only keys leaves no other line. After wrong passwords
			// this one comes as well and counts nothing.
			found, wrong = loginClosed.FindStringSubmatch(line.message), 0
		}
		if found == nil || plainIP(found[1]) == "" {
			continue
		}
		ip := plainIP(found[1])
		tries[connection{ip, found[2]}] += wrong
		see(ip, line.at)
	}
	passwords, asked, askedFailed := map[string]int{}, map[string]int{}, map[string]int{}
	for _, line := range passwordLines {
		if found := loginPAM.FindStringSubmatch(line.message); found != nil && plainIP(found[1]) != "" {
			asked[see(plainIP(found[1]), line.at)]++
			continue
		}
		found := loginFailed.FindStringSubmatch(line.message)
		if found == nil || plainIP(found[1]) == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line.message, "Failed password "):
			passwords[see(plainIP(found[1]), line.at)]++
		case strings.HasPrefix(line.message, "Failed keyboard-interactive"):
			askedFailed[see(plainIP(found[1]), line.at)]++
		}
	}
	// One wrong answer to PAM has one line of PAM, and another one of sshd only
	// after the third in a connection.
	for network := range last {
		if count := max(asked[network], askedFailed[network]); count > 0 {
			passwords[network] += count
		}
		logins.Guesses += passwords[network]
	}
	logins.Guessers = len(passwords)
	counts := map[string]int{}
	for c, count := range tries {
		counts[model.Network(c.ip)] += max(count, 1)
	}
	for network, count := range passwords {
		counts[network] = max(counts[network], count)
	}
	all := []model.FailedLogins{}
	for network, count := range counts {
		all = append(all, model.FailedLogins{IP: last[network].IP, Count: count, Passwords: passwords[network], Last: last[network].Last})
	}
	slices.SortFunc(all, func(a, b model.FailedLogins) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.IP, b.IP)) })
	for i, f := range all {
		if i < failedIPs || slices.ContainsFunc(logins.Accepted, func(l model.Login) bool { return model.Network(l.IP) == model.Network(f.IP) }) {
			logins.Failed = append(logins.Failed, f)
		}
	}
}

// sshdIsQuiet: below INFO there is no line about a login.
func sshdIsQuiet(output []byte) bool {
	for line := range strings.Lines(string(output)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if strings.EqualFold(key, "loglevel") {
			return slices.Contains([]string{"QUIET", "FATAL", "ERROR"}, strings.ToUpper(value))
		}
	}
	return false
}
