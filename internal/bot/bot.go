// Package bot talks with the owner in Telegram: it links the owner, tells
// about findings and answers commands and buttons. It never runs a command that
// comes from Telegram, it only shows texts. The one thing that a button can
// change on the server is the list of blocked addresses, see internal/blocker.
package bot

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/feeds"
	"github.com/Yescrypt/serverqalqon/internal/i18n"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/scan"
	"github.com/Yescrypt/serverqalqon/internal/store"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	// DefaultClaim is the file with the code that "serverqalqon setup" shows.
	DefaultClaim = "/etc/serverqalqon/claim"
	// DefaultOwner lies beside the database.
	DefaultOwner = "/var/lib/serverqalqon/owner.json"

	retryPause    = 10 * time.Second // doubled after every failure
	longestPause  = 5 * time.Minute
	conflictPause = time.Minute
	tokenPause    = time.Hour
	tokenTurn     = time.Minute
	scanTime      = 3 * time.Hour // more than all checks together may take
	recheckTime   = 15 * time.Minute
)

// Telegram is what the bot needs of telegram.Client.
type Telegram interface {
	Me(ctx context.Context) (telegram.User, error)
	Updates(ctx context.Context, offset int64) ([]telegram.Update, error)
	Send(ctx context.Context, chatID int64, html string, rows [][]telegram.Button) (int64, error)
	Edit(ctx context.Context, chatID, messageID int64, html string, rows [][]telegram.Button) error
	Answer(ctx context.Context, callbackID, text string) error
	SetCommands(ctx context.Context, commands []telegram.Command, languageCode string) error
	DeleteWebhook(ctx context.Context) error
}

// Server is what the bot can ask about this server.
type Server interface {
	// Scan runs some checks. known is true when what was read on the server last
	// time is good enough, see scan.Known.
	Scan(ctx context.Context, some config.Checks, known bool) (*scan.Result, error)
	Recheck(ctx context.Context, f model.Finding) (*scan.Checked, error)
	Ports(ctx context.Context) (open []checks.OpenPort, complete bool, err error)
	Logins(ctx context.Context) (model.Logins, []string, error)
	PasswordsOff(ctx context.Context) bool
	Traces() (all []checks.Trace, blind []string, err error)
	Access(ctx context.Context) (all []checks.Trace, blind []string, err error)
	Packaged(ctx context.Context, path string) bool
	IPInfo(ctx context.Context, ip netip.Addr) (feeds.IPInfo, error)
	Blocker(ctx context.Context, r blocker.Request) (blocker.Lists, error)
}

// Bot is one running bot.
type Bot struct {
	Telegram Telegram
	Server   Server
	Store    *store.Store
	Texts    *i18n.Translator
	Config   config.Config
	Claim    string // path of the file with the hash of the code
	Owner    string // path of a copy of the owner, for when the database is damaged
	Now      func() time.Time
	Wait     func(ctx context.Context, pause time.Duration) error

	mu                 sync.Mutex // held while something is told or a press is handled
	state              state
	plan               plan
	started            time.Time
	diedAt             time.Time // the last trace of an earlier run that ended without a goodbye
	work               sync.WaitGroup
	busy               bool // a scan or recheck runs
	portsBusy          bool // the check of the ports runs, it waits for nothing else
	loginsBusy, ipBusy bool
	attackBusy         bool
	tracesBusy         bool
	tracesNext         time.Time
	suspectsSeen       map[string]bool // in the last look
	tracesFailed       int             // one after another
	tracesSeen         map[string]bool // files that were new at the last look
	passwordsOff       time.Time       // when sshd said the last time that it takes no passwords
	loginsNext         time.Time
	loginsFailed       int // one after another
	blockerBusy        bool
	blockerNext        time.Time
	blockerFailed      int            // checks, one after another
	blockerTold        time.Time      // when the owner was told about it
	sent               map[int64]bool // messages that are sent but could not be deleted from the queue
	toldFull           time.Time      // when the owner was told that nothing can be saved
	nextTry            time.Time      // after old messages could not be changed
	failures           int            // of getUpdates, one after another
	strange            map[int64]time.Time
	conflict           time.Time // the last one
	told409            time.Time // when the owner was told about it
}

// Run works until ctx ends. It returns an error only when the database cannot be
// read at the start.
func (b *Bot) Run(stopped context.Context) error {
	ctx, cancel := context.WithCancel(stopped)
	b.strange = map[int64]time.Time{}
	if err := errors.Join(b.loadState(ctx), b.loadPlan(ctx)); err != nil {
		cancel()
		return err
	}
	b.started, b.diedAt = b.Now(), b.state.alive
	defer b.work.Wait()
	defer cancel() // after an error no check may hold up the restart
	defer b.goodbye(stopped)
	if !b.connect(ctx) {
		return nil
	}
	b.locked(func() {
		b.online(ctx) // before any check: one that ends the program must not hold up old news
		b.greet(ctx)
		b.resume(ctx)
	})
	for ctx.Err() == nil {
		updates, err := b.Telegram.Updates(ctx, b.offset())
		if err != nil {
			if !b.survive(ctx, err) {
				return nil
			}
			b.locked(func() { b.turn(ctx) }) // sending may work all the same
			continue
		}
		b.failures = 0
		b.locked(func() {
			if !b.plan.OfflineSince.IsZero() {
				b.online(ctx)
			}
		})
		for _, update := range updates {
			// Before it is handled: a press that breaks the bot must not break
			// it again after every restart.
			b.locked(func() {
				// Ending here would bring the same message again after every
				// restart, and nothing would be checked as long as the disk is full.
				if err := b.saveOffset(ctx, update.ID+1); err != nil {
					b.saveFailed(ctx, err)
				}
				b.handle(ctx, update)
			})
		}
		b.locked(func() { b.turn(ctx) })
	}
	return nil
}

// turn is done at least once a minute, and every few minutes without Telegram.
func (b *Bot) turn(ctx context.Context) {
	b.markAlive(ctx)
	b.deliver(ctx)
	b.startDue(ctx)
	b.startLogins(ctx)
	b.startTraces(ctx)
	b.checkBlocker(ctx)
}

func (b *Bot) locked(do func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	do()
}

// connect waits for Telegram. A webhook of an earlier program would keep all
// messages from us.
func (b *Bot) connect(ctx context.Context) bool {
	for {
		me, err := b.Telegram.Me(ctx)
		if err == nil {
			err = errors.Join(b.know(ctx, me.ID), b.Telegram.DeleteWebhook(ctx))
		}
		if err == nil {
			slog.Info("the bot is connected", "bot", model.CleanName(me.Username))
			return true
		}
		if !b.survive(ctx, err) {
			return false
		}
		b.locked(func() { b.turn(ctx) }) // the checks go on without Telegram
	}
}

// survive decides what to do after an error of Telegram. It returns false when
// the bot has to stop.
func (b *Bot) survive(ctx context.Context, err error) bool {
	switch {
	case ctx.Err() != nil:
		return false
	case errors.Is(err, telegram.ErrToken):
		// Ending would make systemd start us again and again. The checks go on, and
		// "serverqalqon setup --new-token" restarts the bot.
		slog.Error("Telegram does not accept the token any more, run: sudo serverqalqon setup --new-token")
		// What is checked meanwhile must not wait for the next try.
		for range tokenPause / tokenTurn {
			if b.Wait(ctx, tokenTurn) != nil {
				return false
			}
			b.locked(func() { b.turn(ctx) })
		}
		return true
	case errors.Is(err, telegram.ErrConflict):
		slog.Error("another program uses the token of this bot, it was installed twice or the token was stolen")
		b.locked(func() { b.tellConflict(ctx) })
		return b.Wait(ctx, conflictPause) == nil
	}
	b.locked(func() { b.offline(ctx) })
	pause := min(retryPause<<min(b.failures, 10), longestPause)
	b.failures++
	var refusal *telegram.Error
	if errors.As(err, &refusal) {
		pause = max(pause, min(refusal.RetryAfter, time.Hour))
	}
	slog.Warn("Telegram does not answer", "error", err, "wait", pause.String())
	return b.Wait(ctx, pause) == nil
}

// tellConflict waits for a second conflict: one alone can come from our own old
// connection after a restart, and "the token was stolen" must not be a false alarm.
func (b *Bot) tellConflict(ctx context.Context) {
	now, last := b.Now(), b.conflict
	b.conflict = now
	if b.state.owner == 0 || now.Sub(last) > 10*time.Minute || now.Sub(b.told409) < 24*time.Hour {
		return
	}
	if b.notify(ctx, "conflict", b.t("bot.conflict", nil)) == nil {
		b.told409 = now
	}
	b.flush(ctx)
}

// start runs a check beside the talk with the owner. It returns false when
// another one runs that has the same flag. b.mu must be held, done is called
// with it.
func (b *Bot) start(ctx context.Context, busy *bool, limit time.Duration, check func(ctx context.Context) (done func())) bool {
	if *busy {
		return false
	}
	*busy = true
	b.work.Go(func() {
		limited, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		done := check(limited)
		b.locked(func() {
			*busy = false
			if ctx.Err() == nil { // else it is told after the restart
				done()
			}
		})
	})
	return true
}

// t returns a text in the language of the owner. The values are escaped.
func (b *Bot) t(key string, params map[string]string) string {
	return b.Texts.T(b.lang(), key, params)
}

func (b *Bot) lang() string {
	if b.state.lang == "" {
		return "en"
	}
	return b.state.lang
}

// sendID sends at once, in several messages when the text is long. The buttons
// belong to the last one. Everybody but the queue uses send.
func (b *Bot) sendID(ctx context.Context, text string, rows [][]telegram.Button) (id int64, err error) {
	parts := telegram.Split(text)
	for i, part := range parts {
		var buttons [][]telegram.Button
		if i == len(parts)-1 {
			buttons = rows
		}
		if id, err = b.Telegram.Send(ctx, b.state.owner, part, buttons); err != nil {
			slog.Warn("a message could not be sent", "error", err)
			return 0, err
		}
	}
	return id, nil
}

func number(n int) string { return strconv.Itoa(n) }
