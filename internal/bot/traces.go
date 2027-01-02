package bot

import (
	"context"
	"html"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	tracesEvery = 2 * time.Minute
	tracesTime  = time.Minute
	tracesShown = 15
	tracesAsked = 50 // questions to dpkg in one look
	tracesADay  = 5  // messages about the keys or the crontab of one user
)

// startTraces tells about a new user, admin, service or cron file. Only root can
// make them. Keys and crontabs belong to the users, so each has a limit there.
func (b *Bot) startTraces(ctx context.Context) {
	if b.state.step != stepDone || !b.Config.Checks.Logins {
		return
	}
	if wait := b.tracesNext.Sub(b.Now()); wait > 0 && wait <= tracesEvery {
		return
	}
	b.tracesNext = b.Now().Add(tracesEvery)
	known, kinds, seen := b.plan.Traces, b.plan.TraceKinds, b.tracesSeen
	if known != nil && kinds == nil { // written by a version that knew only these
		kinds = checks.LocalKinds
	}
	b.start(ctx, &b.tracesBusy, tracesTime, func(limited context.Context) func() {
		all, blind, err := b.Server.Traces()
		if err != nil {
			slog.Warn("the users and services are not known", "error", err)
			return func() { b.tracesUnknown(ctx) }
		}
		unread := slices.Clone(blind)
		access, more, err := b.Server.Access(limited)
		if err != nil {
			unread = append(unread, checks.AccessKinds...)
			slog.Warn("the SSH keys and the rules of sudo are not known", "error", err)
			more = checks.AccessKinds
		}
		all, blind = append(all, access...), append(blind, more...)
		fresh, waiting := b.freshTraces(limited, all, known, kinds, seen)
		for _, kind := range slices.Concat(checks.LocalKinds, checks.AccessKinds) {
			// Any user can spoil the reading of his own keys. That must not keep
			// the keys of the others "never read", because then no new one is told.
			if !slices.Contains(unread, kind) && !slices.Contains(kinds, kind) {
				kinds = append(slices.Clone(kinds), kind)
			}
		}
		return func() {
			if len(blind) > 0 {
				b.tracesUnknown(ctx)
			} else {
				b.tracesFailed = 0
			}
			if b.tracesSeen = waiting; len(fresh) > 0 {
				if err := b.addTraces(ctx, fresh); err != nil {
					slog.Error("save a message", "error", err)
					return
				}
			}
			keys := []string{} // not nil: this was the first look
			for _, trace := range all {
				if !waiting[trace.Key()] {
					keys = append(keys, trace.Key())
				}
			}
			for _, key := range known { // what cannot be read now must not be new later
				if kind, _, _ := strings.Cut(key, " "); slices.Contains(blind, kind) && !slices.Contains(keys, key) {
					keys = append(keys, key)
				}
			}
			if known == nil || !slices.Equal(keys, known) || !slices.Equal(kinds, b.plan.TraceKinds) {
				b.plan.Traces, b.plan.TraceKinds = keys, kinds
				b.savePlan(ctx)
			}
			b.flush(ctx)
		}
	})
}

// tracesUnknown tells it once a week: silence would look like nothing is new.
func (b *Bot) tracesUnknown(ctx context.Context) {
	const key = "bot.traces_blind"
	if b.tracesFailed++; b.tracesFailed < loginsBlind {
		return
	}
	if age := b.Now().Sub(b.plan.Warned[key]); age >= 0 && age < week {
		return
	}
	if b.notify(ctx, key, b.t(key, nil)+"\n\n🖥 "+html.EscapeString(b.Config.ServerName)) != nil {
		return
	}
	if b.plan.Warned == nil {
		b.plan.Warned = map[string]time.Time{}
	}
	b.plan.Warned[key] = b.Now()
	b.savePlan(ctx)
	b.flush(ctx)
}

// freshTraces leaves out what the first look finds, but for what no healthy
// server has. A new file waits for the second look: while a package is being
// installed, nobody knows yet that the file belongs to it.
func (b *Bot) freshTraces(ctx context.Context, all []checks.Trace, known, kinds []string, seen map[string]bool) (fresh []checks.Trace, waiting map[string]bool) {
	waiting = map[string]bool{}
	asked := 0
	for _, trace := range all {
		key := trace.Key()
		never := trace.Kind == checks.TraceRoot || trace.Kind == checks.TracePreload
		if slices.Contains(known, key) || !slices.Contains(kinds, trace.Kind) && !never {
			continue
		}
		// A file of sudo that was there before belongs to a package perhaps, but
		// its new content does not.
		changed := trace.Mark != "" && slices.ContainsFunc(known, func(old string) bool { return strings.HasPrefix(old, trace.Kind+" "+trace.Name+"\n") })
		if trace.Kind == checks.TraceUnit || trace.Kind == checks.TraceCron || trace.Kind == checks.TraceSudoers && !changed {
			if !seen[key] {
				waiting[key] = true
				continue
			}
			// When there is no time left, a file counts as one that no package has:
			// a hundred new files must not hold up the news of a new admin.
			if asked++; asked <= tracesAsked && b.Server.Packaged(ctx, trace.Name) {
				continue
			}
		}
		fresh = append(fresh, trace)
	}
	return fresh, waiting
}

func (b *Bot) addTraces(ctx context.Context, fresh []checks.Trace) error {
	lines, look, priority := []string{}, []string{}, news
	told := map[string][]time.Time{}
	for who, times := range b.plan.TraceTold {
		if times = slices.DeleteFunc(slices.Clone(times), func(at time.Time) bool { age := b.Now().Sub(at); return age < 0 || age >= day }); len(times) > 0 {
			told[who] = times
		}
	}
	counted := map[string]bool{}
	for _, trace := range fresh {
		name := "bot.trace_" + trace.Kind
		if trace.Mark == model.AccessUnread {
			name += "_unread"
		}
		if trace.Kind == checks.TraceKey || trace.Kind == checks.TraceCrontab {
			who := trace.Kind + " " + trace.Name
			if !counted[who] {
				counted[who] = true
				told[who] = append(told[who], b.Now())
			}
			if len(told[who]) > tracesADay+1 {
				told[who] = told[who][:tracesADay+1]
				continue // the owner knows that there are more
			}
			if len(told[who]) == tracesADay+1 {
				name = "bot.trace_more"
			}
		}
		if !slices.Contains([]string{checks.TraceUser, checks.TraceUnit, checks.TraceCron, checks.TraceCrontab}, trace.Kind) {
			priority = urgent
		}
		advice := "bot.trace_look_" + trace.Kind
		if trace.Kind == checks.TraceAdmin || trace.Kind == checks.TraceUser {
			advice = "bot.trace_look_root" // the same for every user
		}
		if text := b.t(advice, nil); !slices.Contains(look, text) {
			look = append(look, text)
		}
		// Ten new keys of one user are one line.
		line := b.t(name, map[string]string{"name": model.CleanName(trace.Shown())})
		if slices.Contains(lines, line) {
			continue
		}
		lines = append(lines, line)
	}
	b.plan.TraceTold = told
	if len(lines) == 0 {
		return nil
	}
	if left := len(lines) - tracesShown; left > 0 {
		lines = append(lines[:tracesShown], b.t("bot.more", map[string]string{"count": number(left)}))
	}
	text := strings.Join([]string{b.t("bot.traces", map[string]string{"server": b.Config.ServerName}), strings.Join(lines, "\n"),
		b.t("bot.traces_ask", nil) + "\n" + strings.Join(look, "\n")}, "\n\n")
	return b.add(ctx, "", priority, waiting{About: aboutText, Text: text})
}

// admins is the line of /who about those who can do everything.
func (b *Bot) admins() string {
	all, blind, err := b.Server.Traces()
	if err != nil {
		slog.Warn("the users and services are not known", "error", err)
		return b.t("bot.traces_blind", nil)
	}
	names := []string{}
	for _, trace := range all {
		if trace.Kind != checks.TraceAdmin && trace.Kind != checks.TraceRoot {
			continue
		}
		if len(names) == tracesShown {
			names = append(names, "...")
			break
		}
		names = append(names, "<code>"+html.EscapeString(model.CleanName(trace.Shown()))+"</code>")
	}
	shown := strings.Join(names, ", ")
	if len(names) == 0 {
		shown = b.t("bot.admins_root_only", nil)
	}
	line := strings.Replace(b.t("bot.admins", nil), "{names}", shown, 1)
	if len(blind) > 0 {
		line += "\n" + b.t("bot.traces_blind", nil)
	}
	return line + "\n"
}
