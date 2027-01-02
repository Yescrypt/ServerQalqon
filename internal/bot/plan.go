package bot

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/schedule"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// part is a group of checks that run together.
type part struct {
	name   string
	every  time.Duration
	checks config.Checks
}

const (
	partPackages = "packages"
	partPorts    = "ports"
	partAttacks  = "attacks" // the known packages against the new list of attacked vulnerabilities
)

// parts are in the order in which they run when several are due.
var parts = []part{
	{partPackages, 12 * time.Hour, config.Checks{Packages: true, OS: true}},
	{"daily", 24 * time.Hour, config.Checks{EOL: true, SSH: true, SecretFiles: true, Certificates: true, NewVersion: true}},
	{partPorts, 5 * time.Minute, config.Checks{Ports: true}},
	{partAttacks, 6 * time.Hour, config.Checks{Packages: true, OS: true}},
	{"disks", time.Hour, config.Checks{Disks: true}},
}

const (
	retryPart    = time.Hour     // after a failure, or after it has ended the whole program
	catchUp      = 2 * time.Hour // how long a planned message waits for the checks after a start
	freshRed     = 12 * time.Hour
	quietMost    = 3 // daily messages in a week that are not about urgent things
	week         = 7 * 24 * time.Hour
	weeklyMost   = 3
	aliveEvery   = time.Minute
	floodPause   = time.Hour
	offlineLong  = time.Hour
	day          = 24 * time.Hour
	newPortsMost = 5 // new ports in a day that are told at once
)

// plan is what the schedule remembers over a restart.
type plan struct {
	Parts                  map[string]partState
	Daily, Weekly, Monthly time.Time   // the planned moment of the last one
	Quiet                  []time.Time // daily messages without anything urgent
	Score                  *int        // in the last weekly message
	ScoreAt                time.Time
	NewVersion             string    // of ServerQalqon, "" when this one is the newest
	OfflineSince           time.Time // Telegram cannot be reached
	RestartTold            time.Time
	FloodAt                time.Time              // the last message with many urgent findings
	Ports                  map[string]portTold    `json:",omitempty"` // by fingerprint, of the last day
	Logins                 *loginPlan             `json:",omitempty"` // nil: never read
	Shells                 map[string]time.Time   `json:",omitempty"` // of somebody outside, when they were told
	Attacks                map[string]time.Time   `json:",omitempty"` // who guessed passwords, when it was told
	AttackDays             []attackDay            `json:",omitempty"` // the last one is the newest
	Suspects               map[string]time.Time   `json:",omitempty"` // that were told, see newSuspects
	TraceKinds             []string               `json:",omitempty"` // that were read at least once
	Traces                 []string               // that are known, see checks.Trace; nil: never read, so an empty one must stay
	TraceTold              map[string][]time.Time `json:",omitempty"` // messages of the last day about what a user can change himself
	Warned                 map[string]time.Time   `json:",omitempty"` // that the logins are not all known
}

type portTold struct {
	At     time.Time
	ByUser bool
}

type partState struct {
	Next     time.Time
	Done     time.Time // zero: never
	Projects int
	Notes    []assess.Note
	Warnings int
}

func (b *Bot) loadPlan(ctx context.Context) error {
	b.plan = plan{}
	saved, err := b.Store.Setting(ctx, "plan")
	if err == nil && saved != "" {
		if err := json.Unmarshal([]byte(saved), &b.plan); err != nil {
			slog.Error("the plan is unreadable, a new one is made", "error", err)
			b.plan = plan{}
		}
	}
	if b.plan.Parts == nil {
		b.plan.Parts = map[string]partState{}
	}
	return err
}

func (b *Bot) savePlan(ctx context.Context) {
	raw, err := json.Marshal(b.plan)
	if err == nil {
		err = b.Store.SaveSettings(ctx, map[string]string{"plan": string(raw)})
	}
	if err != nil {
		b.saveFailed(ctx, err)
	}
}

// active leaves out the parts that are switched off.
func (b *Bot) active() []part {
	return slices.DeleteFunc(slices.Clone(parts), func(p part) bool { return b.Config.Checks.And(p.checks) == config.Checks{} })
}

// due is also true when the clock was years ahead and was set right.
func (b *Bot) due(p part) bool {
	next, now := b.plan.Parts[p.name].Next, b.Now()
	return !now.Before(next) || next.Sub(now) > 2*p.every
}

// startDue starts one part. The next one has its turn when this one is ready.
func (b *Bot) startDue(ctx context.Context) {
	if b.state.step != stepDone {
		return
	}
	for _, p := range b.active() {
		// A scan that the owner waits for can take hours when somebody has
		// invented projects. The ports wait for nothing.
		if b.due(p) && (b.state.due != dueScan || p.name == partPorts) {
			b.runParts(ctx, []part{p}, func(bool) { b.deliver(ctx) })
		}
	}
}

// flag: invented projects can make the packages take two hours, and the ports
// must not wait for that.
func (b *Bot) flag(list []part) *bool {
	if len(list) == 1 && list[0].name == partPorts {
		return &b.portsBusy
	}
	return &b.busy
}

// runParts runs parts one after the other beside the talk with the owner. It
// returns false when something runs already.
func (b *Bot) runParts(ctx context.Context, list []part, then func(failed bool)) bool {
	flag := b.flag(list)
	if *flag {
		return false
	}
	for _, p := range list {
		// Before it runs: a part that ends the whole program must not do so again
		// at once after every restart.
		state := b.plan.Parts[p.name]
		state.Next = b.Now().Add(min(p.every, retryPart))
		b.plan.Parts[p.name] = state
	}
	b.savePlan(ctx)
	return b.start(ctx, flag, scanTime, func(limited context.Context) func() {
		results := make([]*scan.Result, len(list))
		for i, p := range list {
			err := guard(func() (err error) {
				results[i], err = b.Server.Scan(limited, p.checks, p.name == partAttacks)
				return err
			})
			if err != nil {
				slog.Error("a check failed", "part", p.name, "error", err)
				results[i] = nil
			}
		}
		return func() {
			failed := false
			for i, p := range list {
				if results[i] == nil {
					failed = true
					continue
				}
				b.keep(p, results[i])
			}
			b.savePlan(ctx)
			then(failed)
		}
	})
}

// keep remembers the result of a part. The findings are saved already.
func (b *Bot) keep(p part, r *scan.Result) {
	state := b.plan.Parts[p.name]
	if r.CollectorErr == nil { // else it is tried again soon
		state.Next = schedule.Next(b.Now(), p.every, rand.Float64())
	}
	if p.name != partAttacks { // that one reads nothing on the server
		state.Done, state.Projects, state.Notes, state.Warnings = r.At, r.Projects, r.Notes, len(r.Warnings)
	}
	b.plan.Parts[p.name] = state
	if p.name == partPackages { // it has just read the newest list of attacks, too
		b.plan.Parts[partAttacks] = partState{Next: schedule.Next(b.Now(), 6*time.Hour, rand.Float64())}
	}
	if p.checks.NewVersion && b.Config.Checks.NewVersion {
		b.plan.NewVersion = r.NewVersion
	}
}

// planMessages puts the daily, weekly and monthly message into the queue.
func (b *Bot) planMessages(ctx context.Context) error {
	now := b.Now()
	for _, last := range []*time.Time{&b.plan.Daily, &b.plan.Weekly, &b.plan.Monthly} {
		if last.IsZero() || last.After(now) { // the first time, or the clock was wrong
			*last = now
		}
	}
	// After a long break the weekly message shall not tell about old checks.
	if now.Sub(b.started) < catchUp && (b.busy || b.portsBusy || slices.ContainsFunc(b.active(), b.due)) {
		return nil
	}
	zone, clock := b.zone(), b.Config.WeeklyTime
	daily := schedule.Latest(now, clock, zone, schedule.EveryDay)
	weekly := schedule.Latest(now, clock, zone, schedule.On(b.Config.WeeklyDay))
	monthly := schedule.Latest(now, clock, zone, schedule.FirstOfMonth)
	isWeekly := schedule.Due(b.plan.Weekly, weekly)
	changed := false
	if isWeekly {
		if err := b.add(ctx, aboutWeekly, news, waiting{About: aboutWeekly}); err != nil {
			return err
		}
		b.plan.Weekly, changed = weekly, true
	}
	if schedule.Due(b.plan.Monthly, monthly) {
		if err := b.add(ctx, aboutMonthly, news, waiting{About: aboutMonthly}); err != nil {
			return err
		}
		b.plan.Monthly, changed = monthly, true
	}
	if schedule.Due(b.plan.Daily, daily) {
		if err := b.planDaily(ctx, isWeekly); err != nil {
			return err
		}
		b.plan.Daily, changed = daily, true
	}
	if changed {
		b.savePlan(ctx)
	}
	return nil
}

func (b *Bot) planDaily(ctx context.Context, isWeekly bool) error {
	reds, yellows, err := b.daily(ctx)
	if err != nil || len(reds)+len(yellows) == 0 {
		return err
	}
	// The weekly message names the first three and counts the others.
	if isWeekly && len(reds) <= weeklyMost {
		return nil
	}
	if len(reds) > 0 {
		return b.add(ctx, aboutDaily, urgent, waiting{About: aboutDaily})
	}
	b.plan.Quiet = slices.DeleteFunc(b.plan.Quiet, func(at time.Time) bool { return b.Now().Sub(at) >= week-time.Hour })
	if len(b.plan.Quiet) >= quietMost {
		return nil // the weekly message tells it
	}
	return b.add(ctx, aboutDaily, news, waiting{About: aboutDaily})
}

// daily returns the urgent findings that the owner knows but has not solved,
// and the new ones that are less urgent.
func (b *Bot) daily(ctx context.Context) (reds, yellows []store.StoredFinding, err error) {
	all, err := b.open(ctx)
	if err != nil {
		return nil, nil, err
	}
	reds = slices.DeleteFunc(only(all, model.Red), func(f store.StoredFinding) bool {
		// One that was not told yet has its own message in the queue.
		return f.Status != "open" || f.NotifiedSeverity != model.Red || b.Now().Sub(f.FirstSeen) < freshRed
	})
	yellows, err = b.pending(ctx, model.Yellow)
	return reds, yellows, err
}

// queuePorts tells of a new open port at once, though it is not red: it can be
// the work of somebody who got in. Any user can open ports, so there is a limit,
// and his do not use up that of the services. The daily message has the others.
func (b *Bot) queuePorts(ctx context.Context) error {
	yellows, err := b.pending(ctx, model.Yellow)
	if err != nil {
		return err
	}
	maps.DeleteFunc(b.plan.Ports, func(_ string, told portTold) bool {
		age := b.Now().Sub(told.At)
		return age < 0 || age >= day
	})
	for _, f := range yellows {
		if !slices.Contains(f.Reasons, checks.ReasonNewPort) {
			continue
		}
		if _, known := b.plan.Ports[f.Fingerprint]; !known {
			count := 0
			for _, told := range b.plan.Ports {
				if told.ByUser == f.ByUser() {
					count++
				}
			}
			if count >= newPortsMost {
				continue
			}
			if b.plan.Ports == nil {
				b.plan.Ports = map[string]portTold{}
			}
			b.plan.Ports[f.Fingerprint] = portTold{b.Now(), f.ByUser()}
			b.savePlan(ctx)
		}
		if err := b.addFinding(ctx, f.Fingerprint, news); err != nil {
			return err
		}
	}
	return nil
}

// queueNews puts into the queue what must be told at once: urgent findings,
// and those that the owner wanted to be reminded of.
func (b *Bot) queueNews(ctx context.Context, most int) error {
	woken, err := b.Store.WakeSnoozed(ctx, b.Now())
	if err != nil {
		return err
	}
	for _, fingerprint := range woken {
		if err := b.addFinding(ctx, fingerprint, reply); err != nil {
			return err
		}
	}
	reds, err := b.pending(ctx, model.Red)
	if err != nil {
		return err
	}
	if len(reds) > most {
		// Somebody can invent thousands of findings. They must not fill
		// the chat, and those of the server itself come first, see Store.Findings.
		if age := b.Now().Sub(b.plan.FloodAt); age >= 0 && age < floodPause {
			reds = slices.DeleteFunc(reds, func(f store.StoredFinding) bool { return f.ByUser() })
		} else {
			b.plan.FloodAt = b.Now()
			b.savePlan(ctx)
		}
	}
	for _, f := range reds[:min(most, len(reds))] {
		if err := b.addFinding(ctx, f.Fingerprint, urgent); err != nil {
			return err
		}
	}
	if len(reds) > most {
		return b.add(ctx, aboutNews, urgent, waiting{About: aboutNews})
	}
	return nil
}
