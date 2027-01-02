package bot

import (
	"cmp"
	"context"
	"errors"
	"html"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	loginsEvery  = 2 * time.Minute
	loginsTime   = 3 * time.Minute // it can wait for a search of projects
	loginsBlind  = 5               // failed checks before the owner is told
	loginsMost   = 5               // messages in a day for each user, and as many red ones
	knownMost    = 2000
	knownAge     = 90 * day
	failedDanger = 5 // more wrong tries than this, and then a login
	whoMost      = 10
	whoFailed    = 5
	whoPerUser   = 4
	failedShown  = 50 // the collector sends no more
	shellsShown  = 10
	roamsFrom    = 5  // large networks
	suspectsMost = 10 // lines in a message
	suspectAgain = 30 * day
	suspectsADay = 5 // for each user of each service
	shellsMost   = 5 // for each user of each service in a day
	ipTime       = time.Minute
)

// loginPlan is what is known about the logins so far.
type loginPlan struct {
	Newest time.Time // everything up to it was handled
	// The same for the console. Its lines are read later, so a login there must
	// not make one with SSH look handled that came in between.
	NewestConsole time.Time
	Known         map[string]time.Time // when a user came from an address the last time
	Quiet         map[string]time.Time // the same for logins with a key that were not told
	Danger        map[string]time.Time // when a red message was sent about them
	Sent          []loginSent          // messages of the last day

	Waiting    map[string]int // logins over the limit, by user
	WaitingRed bool
	WaitingAt  time.Time // when they were told the last time
}

type loginSent struct {
	At   time.Time
	User string
	Red  bool
	Roam bool // it said that the other new places of this day are not told
}

// startLogins asks beside everything else: a search of projects can take long.
func (b *Bot) startLogins(ctx context.Context) {
	if b.state.step != stepDone || !b.Config.Checks.Logins || b.loginsBusy {
		return
	}
	if wait := b.loginsNext.Sub(b.Now()); wait > 0 && wait <= loginsEvery {
		return
	}
	b.loginsNext = b.Now().Add(loginsEvery)
	b.start(ctx, &b.loginsBusy, loginsTime, func(limited context.Context) func() {
		logins, warnings, err := b.Server.Logins(limited)
		return func() {
			if err == nil {
				b.loginsFailed = 0
				err = errors.Join(b.newShells(ctx, logins.Shells), b.newSuspects(ctx, logins.Suspects))
			} else if b.loginsFailed++; b.loginsFailed >= loginsBlind {
				if err := b.newWarnings(ctx, []string{collector.WarnLoginsUnknown, collector.WarnShellsUnknown}); err != nil {
					slog.Error("save a message", "error", err)
				}
			}
			if err == nil {
				err = b.newWarnings(ctx, warnings)
			}
			if err == nil && len(logins.Accepted) == 0 && slices.Contains(warnings, collector.WarnLoginsUnknown) {
				err = errors.New(collector.WarnLoginsUnknown) // not the same as nobody
			}
			if err == nil {
				err = b.newLogins(ctx, logins, slices.Contains(warnings, collector.WarnFailedUnknown))
			}
			if err == nil {
				b.newAttack(ctx, logins, warnings)
			}
			if err != nil && ctx.Err() == nil {
				slog.Warn("the logins are not known", "error", err)
			}
			b.flush(ctx)
		}
	})
}

// newWarnings tells when the check is blind: silence would look like "nobody
// came". A setting of the owner is repeated less often.
func (b *Bot) newWarnings(ctx context.Context, warnings []string) error {
	warned := maps.Clone(b.plan.Warned)
	if warned == nil {
		warned = map[string]time.Time{}
	}
	changed := false
	for _, key := range warningTexts(warnings) {
		every := day
		switch key {
		case "bot.who_failed_cut":
			continue // usual on a server that many try; it matters only together with a login
		case "bot.who_quiet", "bot.who_shells_unknown", "bot.who_console_unknown":
			every = 7 * day
		}
		if age := b.Now().Sub(warned[key]); age >= 0 && age < every {
			continue
		}
		text := b.t(key, nil) + "\n\n🖥 " + html.EscapeString(b.Config.ServerName)
		if err := b.add(ctx, key, news, waiting{About: aboutText, Text: text}); err != nil {
			return err
		}
		warned[key], changed = b.Now(), true
	}
	if changed {
		b.plan.Warned = warned
		b.savePlan(ctx)
	}
	return nil
}

// warningTexts names the texts about the warnings, each of them once.
func warningTexts(warnings []string) []string {
	keys := []string{}
	for _, warning := range warnings {
		key := "bot.who_unknown"
		switch warning {
		case collector.WarnLoginsQuiet:
			key = "bot.who_quiet"
		case collector.WarnLoginsCut, collector.WarnLoginsDropped:
			key = "bot.who_cut"
		case collector.WarnLoginsOther:
			key = "bot.who_other"
		case collector.WarnFailedCut, collector.WarnFailedUnknown:
			key = "bot.who_failed_cut"
		case collector.WarnShellsUnknown:
			key = "bot.who_shells_unknown"
		case collector.WarnConsoleUnknown:
			key = "bot.who_console_unknown"
		}
		if !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// place is a user and where he came from.
func place(l model.Login) string { return l.User + " " + model.Network(l.IP) }

func copyLogins(old *loginPlan) *loginPlan {
	if old == nil {
		old = &loginPlan{}
	}
	p := *old
	p.Sent = slices.Clone(old.Sent)
	p.Known, p.Danger, p.Waiting = maps.Clone(old.Known), maps.Clone(old.Danger), maps.Clone(old.Waiting)
	p.Quiet = maps.Clone(old.Quiet)
	if p.Quiet == nil {
		p.Quiet = map[string]time.Time{}
	}
	if p.Known == nil {
		p.Known = map[string]time.Time{}
	}
	if p.Danger == nil {
		p.Danger = map[string]time.Time{}
	}
	if p.Waiting == nil {
		p.Waiting = map[string]int{}
	}
	return &p
}

func (b *Bot) newLogins(ctx context.Context, logins model.Logins, uncounted bool) error {
	now := b.Now()
	first := b.plan.Logins == nil
	p := copyLogins(b.plan.Logins) // a copy: after an error nothing may count as told
	if p.Newest.After(now) {
		// The clock was wrong. Who came since it was set right is not lost.
		p.Newest = now.Add(-2 * loginsEvery)
	}
	if p.NewestConsole.IsZero() || p.NewestConsole.After(now) {
		p.NewestConsole = p.Newest
	}
	failed := map[string]int{}
	for _, f := range logins.Failed {
		failed[model.Network(f.IP)] += f.Passwords // all own addresses are one
	}
	p.Sent = slices.DeleteFunc(p.Sent, func(s loginSent) bool { return now.Sub(s.At) < 0 || now.Sub(s.At) >= day })
	// Each user has his own limit: a guest who logs in again and again must not
	// use up the messages about root.
	allowed := func(l model.Login, red bool) bool {
		count := 0
		for _, s := range p.Sent {
			if s.User == l.User && s.Red == red {
				count++
			}
		}
		if count >= loginsMost {
			p.Waiting[l.User]++
			p.WaitingRed = p.WaitingRed || red
			return false
		}
		p.Sent = append(p.Sent, loginSent{At: now, User: l.User, Red: red})
		return true
	}
	newest, newestConsole, before := p.Newest, p.NewestConsole, len(p.Waiting)
	for _, l := range slices.Backward(logins.Accepted) { // the oldest first
		handled, last := p.Newest, &newest
		if l.Method == "console" {
			handled, last = p.NewestConsole, &newestConsole
		}
		if !l.At.After(handled) {
			continue
		}
		if l.At.After(*last) {
			*last = l.At
		}
		who, count := place(l), failed[model.Network(l.IP)]
		_, known := p.Known[who]
		near, roams := p.placesOf(l)
		// A key from where passwords were guessed is news in any case, and so is
		// a line that may not be from sshd.
		quiet := !guessable(l) && !l.Unverified && count <= failedDanger
		p.Known[who] = l.At
		// The owner does not know this place, so a password from there is still news.
		untold := func() {
			delete(p.Known, who)
			p.Quiet[who] = l.At
		}
		told, warned := p.Danger[who]
		var err error
		switch {
		case count > failedDanger && guessable(l) && (!warned || l.At.Sub(told) >= day):
			// Also for a known one: his password may be the guessed one.
			p.Danger[who] = l.At
			if allowed(l, true) {
				note := ""
				if ip, err := netip.ParseAddr(l.IP); err == nil && !model.Outside(ip) {
					note = b.t("bot.login_inside", nil)
				}
				err = b.addLogin(ctx, "bot.login_danger", urgent, l, count, note)
			}
		case first, known && l.IP != "":
		case near && quiet: // the same provider gave him another address
			untold()
		case roams && quiet:
			if slices.ContainsFunc(p.Sent, func(s loginSent) bool { return s.User == l.User && s.Roam }) {
				untold()
			} else if allowed(l, false) {
				p.Sent[len(p.Sent)-1].Roam = true
				err = b.addLogin(ctx, "bot.login_new", news, l, 0, b.t("bot.login_roams", nil))
			}
		case allowed(l, false):
			err = b.addLogin(ctx, "bot.login_new", news, l, 0, b.newLoginNote(l, count, logins.Guesses, uncounted))
		}
		if err != nil {
			return err // the next time all of them come again
		}
	}
	if newest.Equal(p.Newest) && newestConsole.Equal(p.NewestConsole) && !first && len(p.Waiting) == 0 {
		return nil
	}
	p.Newest, p.NewestConsole = newest, newestConsole
	if first && len(logins.Accepted) > 0 {
		// Somebody can be inside for days already, and only the owner can know.
		text := b.t("bot.login_first", map[string]string{"server": b.Config.ServerName}) + "\n\n" + strings.Join(b.acceptedLines(logins), "\n")
		if err := b.add(ctx, "logins first", news, waiting{About: aboutText, Text: text, Rows: b.ipButtons(ctx, logins, 0)}); err != nil {
			return err
		}
	}
	if err := b.addWaiting(ctx, p, before == 0); err != nil {
		return err
	}
	forgetOld(p, now)
	b.plan.Logins = p
	b.savePlan(ctx)
	return nil
}

// placesOf looks where a user came from before. near: from the same large network.
// roams: from so many that one more is no news, such as a program that deploys
// from the cloud or a phone. Both only matter for a login with a key.
func (p *loginPlan) placesOf(l model.Login) (near, roams bool) {
	here, networks := wide(l.IP), map[string]bool{}
	for _, places := range []map[string]time.Time{p.Known, p.Quiet} {
		for who := range places {
			if user, network, _ := strings.Cut(who, " "); user == l.User {
				networks[wide(strings.TrimSuffix(network, "/64"))] = true
			}
		}
	}
	delete(networks, "")
	return networks[here], here != "" && len(networks) >= roamsFrom
}

// wide is the large network around an address, or "" for none.
func wide(address string) string {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	bits := 16
	if ip.Is6() {
		bits = 32
	}
	network, _ := ip.Prefix(bits)
	return network.String()
}

// guessable: wrong passwords say nothing about somebody who has the right key.
func guessable(l model.Login) bool { return l.Method != "publickey" }

// newLoginNote is what makes a login from a new place more or less suspicious.
// Who guesses from many addresses has few tries on the one that got in.
func (b *Bot) newLoginNote(l model.Login, count, guesses int, uncounted bool) string {
	switch {
	case l.Method == "console":
		return b.t("bot.login_console_note", nil)
	case !guessable(l) && count > failedDanger:
		return b.t("bot.login_key", map[string]string{"count": number(count)})
	case !guessable(l):
		return ""
	case guesses >= attackTries:
		return b.t("bot.login_guessed", map[string]string{"count": number(guesses)})
	case uncounted:
		return b.t("bot.login_uncounted", nil)
	}
	return ""
}

// addWaiting tells about the logins over the limit together, once an hour.
func (b *Bot) addWaiting(ctx context.Context, p *loginPlan, fresh bool) error {
	now := b.Now()
	if len(p.Waiting) == 0 || now.Sub(p.WaitingAt) < time.Hour && !now.Before(p.WaitingAt) {
		return nil
	}
	if fresh {
		p.WaitingAt = now.Add(-time.Hour + loginsEvery) // a few minutes, for the rest of them
		return nil
	}
	lines := []string{b.t("bot.login_more", map[string]string{"server": b.Config.ServerName})}
	priority := news
	if p.WaitingRed {
		priority = urgent
		lines = append(lines, b.t("bot.login_more_red", nil))
	}
	for i, user := range slices.Sorted(maps.Keys(p.Waiting)) {
		if i == 20 {
			lines = append(lines, b.t("bot.more", map[string]string{"count": number(len(p.Waiting) - i)}))
			break
		}
		lines = append(lines, b.t("bot.login_more_line", map[string]string{"user": cmp.Or(user, b.t("bot.login_unread", nil)), "count": number(p.Waiting[user])}))
	}
	if err := b.add(ctx, "", priority, waiting{About: aboutText, Text: strings.Join(lines, "\n")}); err != nil {
		return err
	}
	p.Waiting, p.WaitingRed, p.WaitingAt = nil, false, now
	return nil
}

// forgetOld keeps the plan small.
func forgetOld(p *loginPlan, now time.Time) {
	for _, places := range []map[string]time.Time{p.Known, p.Quiet} {
		names := []string{}
		for name, at := range places {
			if now.Sub(at) > knownAge {
				delete(places, name)
				continue
			}
			names = append(names, name)
		}
		slices.SortFunc(names, func(a, b string) int { return places[b].Compare(places[a]) })
		for _, name := range names[min(len(names), knownMost):] {
			delete(places, name)
		}
	}
	for name, at := range p.Danger {
		if now.Sub(at) >= day {
			delete(p.Danger, name)
		}
	}
}

func (b *Bot) addLogin(ctx context.Context, key string, priority int, l model.Login, failed int, note string) error {
	text := b.t(key, b.loginParams(l, failed))
	if l.Unverified {
		text += "\n\n" + b.t("bot.login_unverified", nil)
	}
	if note != "" {
		text += "\n\n" + note
	}
	w := waiting{About: aboutText, Text: text, Rows: b.ipButtons(ctx, model.Logins{Accepted: []model.Login{l}}, 0)}
	return b.add(ctx, "login "+l.At.Format(time.RFC3339Nano)+" "+place(l), priority, w)
}

func (b *Bot) loginParams(l model.Login, count int) map[string]string {
	unread := b.t("bot.login_unread", nil)
	method := cmp.Or(l.Method, unread)
	if method == "password" || method == "publickey" || method == "console" {
		method = b.t("bot.login_"+method, nil)
	}
	return map[string]string{"server": b.Config.ServerName, "user": cmp.Or(l.User, unread), "ip": b.address(l.IP),
		"method": method, "time": b.clock(l.At), "count": number(count)}
}

// address is how an address is shown to the owner.
func (b *Bot) address(ip string) string {
	switch ip {
	case "":
		return b.t("bot.login_unread", nil)
	case thisServer:
		return b.t("bot.this_server", nil)
	}
	return ip
}

// acceptedLines has one line for everybody, the last one first. One user with
// many addresses does not fill the list.
func (b *Bot) acceptedLines(logins model.Logins) []string {
	count, order := map[string]int{}, []model.Login{}
	for _, l := range logins.Accepted {
		who := l.User + " " + l.IP
		if count[who]++; count[who] == 1 {
			order = append(order, l)
		}
	}
	lines, perUser := []string{}, map[string]int{}
	for _, l := range order {
		if perUser[l.User]++; perUser[l.User] > whoPerUser || len(lines) == whoMost {
			continue
		}
		lines = append(lines, b.t("bot.who_line", b.loginParams(l, count[l.User+" "+l.IP])))
	}
	if left := len(order) - len(lines); left > 0 {
		lines = append(lines, b.t("bot.more", map[string]string{"count": number(left)}))
	}
	return lines
}

// newShells tells at once about a shell of somebody outside. Any user can
// pretend one, so each has a limit of his own.
func (b *Bot) newShells(ctx context.Context, shells []model.RemoteShell) error {
	told := maps.Clone(b.plan.Shells)
	if told == nil {
		told = map[string]time.Time{}
	}
	maps.DeleteFunc(told, func(_ string, at time.Time) bool { age := b.Now().Sub(at); return age < 0 || age >= day })
	changed := false
	for _, s := range shells {
		// "root" alone would also be that of every container.
		group := s.User + "\n" + s.Unit + "\n"
		if _, known := told[group+s.IP]; known {
			continue
		}
		count := 0
		for other := range told {
			if strings.HasPrefix(other, group) {
				count++
			}
		}
		key, text, rows := group+s.IP, b.shellText("bot.shell_found", s), b.addressButtons(ctx, []string{s.IP})
		if count > shellsMost {
			continue // they were told that there are more
		}
		if count == shellsMost {
			key, text, rows = group+"more", b.shellText("bot.shell_more", s), nil
		}
		if err := b.add(ctx, "shell "+key, urgent, waiting{About: aboutText, Text: text, Rows: rows}); err != nil {
			return err
		}
		told[key], changed = b.Now(), true
	}
	if changed {
		b.plan.Shells = told
		b.savePlan(ctx)
	}
	return nil
}

// newSuspects tells about programs that seldom run on a healthy server. They must
// be there in two looks, because installers start such programs for a moment.
func (b *Bot) newSuspects(ctx context.Context, suspects []model.Suspect) error {
	told, seen := maps.Clone(b.plan.Suspects), map[string]bool{}
	if told == nil {
		told = map[string]time.Time{}
	}
	maps.DeleteFunc(told, func(key string, at time.Time) bool {
		age := b.Now().Sub(at)
		// A second web shell looks like the first, so a day is enough for it.
		return age < 0 || age >= suspectAgain || age >= day && (strings.HasPrefix(key, model.SuspectWebShell+"\n") || strings.HasSuffix(key, "\n"))
	})
	lines, priority := []string{}, news
	// The web shells first: other programs must not push them out.
	suspects = slices.Clone(suspects)
	slices.SortStableFunc(suspects, func(x, y model.Suspect) int {
		return cmp.Compare(y.Kind, x.Kind)
	})
	for _, s := range suspects {
		process := strings.Join([]string{s.Kind, number(s.PID), s.Process}, " ")
		seen[process] = true
		unit := s.Unit
		if strings.HasPrefix(unit, "docker-") || strings.HasPrefix(unit, "session-") {
			unit, _, _ = strings.Cut(unit, "-") // the rest is new every time
		}
		group := strings.Join([]string{s.Kind, s.User, unit, ""}, "\n")
		key, text := group+s.Process, "bot.suspect_"+s.Kind
		if _, known := told[key]; known || !b.suspectsSeen[process] || len(lines) == suspectsMost {
			continue // what does not fit now comes with the next look
		}
		// Any user can start such programs under a new name all day.
		count := 0
		for other, at := range told {
			if strings.HasPrefix(other, group) && b.Now().Sub(at) < day {
				count++
			}
		}
		if count > suspectsADay {
			continue // the owner knows that there are more
		}
		if count == suspectsADay {
			key, text = group, "bot.suspect_more"
		}
		told[key] = b.Now()
		if s.Kind == model.SuspectWebShell {
			priority = urgent
		}
		lines = append(lines, b.t(text, map[string]string{"user": s.User, "process": s.Process, "pid": number(s.PID), "unit": cmp.Or(s.Unit, b.t("bot.login_unread", nil))}))
	}
	b.suspectsSeen = seen
	if len(lines) == 0 {
		return nil
	}
	text := b.t("bot.suspects", map[string]string{"server": b.Config.ServerName}) + "\n\n" + strings.Join(lines, "\n") + "\n\n" + b.t("bot.suspects_look", nil)
	if err := b.add(ctx, "", priority, waiting{About: aboutText, Text: text}); err != nil {
		return err
	}
	b.plan.Suspects = told
	b.savePlan(ctx)
	return nil
}

func (b *Bot) shellText(key string, s model.RemoteShell) string {
	way := b.t("bot.shell_out", map[string]string{"port": number(s.Port)})
	if s.Inbound {
		way = b.t("bot.shell_in", map[string]string{"port": number(s.Port)})
	}
	text := b.t(key, map[string]string{"server": b.Config.ServerName, "user": s.User, "process": s.Process, "pid": number(s.PID),
		"ip": b.address(s.IP), "unit": cmp.Or(s.Unit, b.t("bot.login_unread", nil))})
	if s.Via != "" {
		way += ", " + b.t("bot.shell_via", map[string]string{"program": s.Via})
	}
	return strings.Replace(text, "[way]", way, 1)
}

// shownShells takes at most two of each user and service.
func shownShells(shells []model.RemoteShell) []model.RemoteShell {
	shown, count := []model.RemoteShell{}, map[string]int{}
	for _, s := range shells {
		group := s.User + "\n" + s.Unit
		if count[group]++; count[group] <= 2 && len(shown) < shellsShown {
			shown = append(shown, s)
		}
	}
	return shown
}

// ipButtons has one button for every address that is shown.
func (b *Bot) ipButtons(ctx context.Context, logins model.Logins, failed int) [][]telegram.Button {
	ips := []string{}
	for _, s := range shownShells(logins.Shells) {
		if !slices.Contains(ips, s.IP) {
			ips = append(ips, s.IP)
		}
	}
	for _, l := range logins.Accepted {
		if l.IP != "" && !slices.Contains(ips, l.IP) && len(ips) < whoMost {
			ips = append(ips, l.IP)
		}
	}
	for _, f := range logins.Failed[:min(failed, len(logins.Failed))] {
		if !slices.Contains(ips, f.IP) {
			ips = append(ips, f.IP)
		}
	}
	return b.addressButtons(ctx, ips)
}

func (b *Bot) addressButtons(ctx context.Context, ips []string) [][]telegram.Button {
	rows := [][]telegram.Button{}
	for _, ip := range ips {
		if ip == thisServer {
			continue
		}
		rows = append(rows, b.buttons(ctx, "", []choice{{b.t("bot.ip_button", map[string]string{"ip": ip}), "ip " + ip}})...)
	}
	return rows
}

// who answers /who.
func (b *Bot) who(ctx context.Context) {
	if !b.Config.Checks.Logins {
		_ = b.send(ctx, b.t("bot.who_off", nil), nil)
		return
	}
	limited, cancel := context.WithTimeout(ctx, portsTime)
	defer cancel()
	logins, warnings, err := b.Server.Logins(limited)
	if err != nil {
		slog.Warn("cannot read the logins", "error", err)
		_ = b.send(ctx, b.collectorError(err), nil)
		return
	}
	lines := []string{}
	shells := shownShells(logins.Shells)
	for _, s := range shells {
		lines = append(lines, b.shellText("bot.who_shell", s))
	}
	if left := len(logins.Shells) - len(shells); left > 0 {
		lines = append(lines, b.t("bot.more", map[string]string{"count": number(left)}))
	}
	if len(lines) > 0 {
		lines = append(lines, "")
	}
	lines = append(append(lines, b.t("bot.who_title", nil)), b.acceptedLines(logins)...)
	if len(logins.Accepted) == 0 && len(warnings) == 0 {
		lines = append(lines, b.t("bot.who_none", nil))
	}
	if len(logins.Failed) > 0 {
		lines = append(lines, "", b.t("bot.who_failed", nil))
	}
	for _, f := range logins.Failed[:min(whoFailed, len(logins.Failed))] {
		lines = append(lines, b.t("bot.who_failed_line", map[string]string{"ip": b.address(f.IP), "count": number(f.Count)}))
	}
	if logins.Guessers > whoFailed {
		lines = append(lines, b.t("bot.who_failed_all", map[string]string{"guesses": number(logins.Guesses), "guessers": number(logins.Guessers)}))
	}
	for _, key := range warningTexts(warnings) {
		lines = append(lines, "", b.t(key, nil))
	}
	lines = append(lines, "", b.admins(), b.t("bot.who_note", nil))
	_ = b.send(ctx, strings.Join(lines, "\n"), b.ipButtons(ctx, logins, whoFailed))
}

// aboutIP tells what is known about an address. The questions to the internet
// can take long, so nobody waits for them.
func (b *Bot) aboutIP(ctx context.Context, text string) error {
	ip, err := netip.ParseAddr(text)
	if err != nil {
		return err
	}
	started := b.start(ctx, &b.ipBusy, ipTime, func(limited context.Context) func() {
		info, infoErr := b.Server.IPInfo(limited, ip)
		logins, warnings, loginsErr := b.Server.Logins(limited)
		lists, blockErr := b.askBlocker(ctx, blocker.Request{Op: blocker.OpList})
		return func() {
			if infoErr != nil && !errors.Is(infoErr, feeds.ErrNotPublic) {
				slog.Warn("nothing is known about an address", "error", infoErr)
			}
			if loginsErr != nil {
				slog.Warn("cannot read the logins", "error", loginsErr)
			}
			text, rows := b.ipText(ip.String(), info, infoErr, logins, warnings, loginsErr), [][]telegram.Button(nil)
			if model.Outside(ip) {
				var state string
				if state, rows = b.blockState(ctx, ip.String(), lists, blockErr); state != "" {
					text += "\n\n" + state
				}
				rows = append(b.linkButtons(ip.String(), info), rows...)
			}
			_ = b.send(ctx, text, rows)
		}
	})
	if !started {
		return errBusy
	}
	return nil
}

func (b *Bot) ipText(ip string, info feeds.IPInfo, infoErr error, logins model.Logins, warnings []string, loginsErr error) string {
	lines := append([]string{b.t("bot.ip_title", map[string]string{"ip": ip}), ""}, b.placeLines(info, infoErr)...)
	if loginsErr == nil {
		// Nothing was found is not the same as nothing was there.
		complete := len(slices.DeleteFunc(slices.Clone(warnings), func(w string) bool { return w == collector.WarnShellsUnknown })) == 0
		known := func(count int) string {
			if count == 0 && (!complete || len(logins.Failed) >= failedShown) {
				return "?"
			}
			return number(count)
		}
		count, failed := 0, 0
		for _, l := range logins.Accepted {
			if l.IP == ip {
				count++
			}
		}
		for _, f := range logins.Failed {
			if model.Network(f.IP) == model.Network(ip) {
				failed = f.Count
			}
		}
		lines = append(lines, "", b.t("bot.ip_here", map[string]string{"logins": known(count), "failed": known(failed)}))
		if known(count) == "?" || known(failed) == "?" {
			lines = append(lines, b.t("bot.ip_here_unknown", nil))
		}
	}
	if !errors.Is(infoErr, feeds.ErrNotPublic) {
		lines = append(lines, "", b.t("bot.ip_note", nil))
	}
	return strings.Join(lines, "\n")
}

// placeLines tell who an address belongs to.
func (b *Bot) placeLines(info feeds.IPInfo, infoErr error) []string {
	lines, network := []string{}, info.Network
	if info.Range != "" {
		network = strings.TrimSpace(network + " (" + info.Range + ")")
	}
	for _, fact := range []struct{ key, value string }{{"country", flag(info.Country)}, {"city", info.City}, {"provider", info.Provider},
		{"network", network}, {"owner", info.Owner}, {"abuse", info.Abuse}} {
		if fact.value != "" { // the values are written by strangers
			lines = append(lines, codeTags.Replace(b.t("bot.ip_"+fact.key, map[string]string{"value": markLinks(fact.value)})))
		}
	}
	device := b.deviceLines(info.Device)
	info.Device = feeds.Device{}
	switch {
	case errors.Is(infoErr, feeds.ErrNotPublic):
		lines = append(lines, b.t("bot.ip_inside", nil))
	case infoErr != nil || info == feeds.IPInfo{}:
		lines = append(lines, b.t("bot.ip_failed", nil))
	}
	return append(lines, device...)
}

// deviceLines tell what Shodan has seen at an address.
func (b *Bot) deviceLines(d feeds.Device) []string {
	if !d.Asked {
		return nil
	}
	if !d.Seen {
		return []string{b.t("bot.device_unknown", nil)}
	}
	lines := []string{b.t("bot.device_"+cmp.Or(d.Kind, "unclear"), nil)}
	if d.Via != "" {
		lines = append(lines, b.t("bot.device_via_"+d.Via, nil))
	}
	if d.Ports != "" {
		lines = append(lines, b.t("bot.device_ports", map[string]string{"ports": d.Ports}))
	}
	if d.Holes > 0 {
		lines = append(lines, b.t("bot.device_holes", map[string]string{"count": number(d.Holes)}))
	}
	return lines
}

// flag: "NL" -> "🇳🇱 NL".
func flag(country string) string {
	if len(country) != 2 {
		return ""
	}
	return string([]rune{0x1F1E6 + rune(country[0]) - 'A', 0x1F1E6 + rune(country[1]) - 'A'}) + " " + country
}
