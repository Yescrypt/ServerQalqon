package bot

import (
	"html"
	"regexp"
	"slices"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/advice"
	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	namesMost   = 8
	fixesMost   = 8   // a made-up lock file can have thousands of versions
	summaryMost = 300 // characters of a text from the vulnerability database
)

var icons = map[model.Severity]string{model.Red: "🔴", model.Yellow: "🟡", model.Grey: "⚪"}

// Telegram makes links of everything that looks like an address, and anybody can
// call a folder "fix-it-at.evil.com". Nothing in <code> becomes a link. The marks
// stand for the tags until the value is escaped; names never have such characters.
var (
	linkLike = regexp.MustCompile(`\S*(?://|@|[\pL\pN_-]\.\pL{2})\S*`)
	codeTags = strings.NewReplacer("\x01", "<code>", "\x02", "</code>")
)

func markLinks(text string) string { return linkLike.ReplaceAllString(text, "\x01$0\x02") }

// commandLike finds the commands in a text of the terminal, so that a tap copies them.
var commandLike = regexp.MustCompile(`(?:sudo|systemctl|apt list|nc -vz)(?: (?:[^\s.,()<>\x01\x02]|[.,][^\s<>\x01\x02])+)+`)

// line returns a text of the terminal without the space in front of it. Such a
// text has no tags, so the values may get their own.
func (b *Bot) line(key string, params map[string]string) string {
	marked := map[string]string{}
	for name, value := range params {
		marked[name] = markLinks(value)
	}
	text := commandLike.ReplaceAllString(b.t(key, marked), "\x01$0\x02")
	return strings.TrimPrefix(strings.TrimSpace(codeTags.Replace(text)), "- ")
}

// params are the values that the texts about a finding may use. Neither a
// domain nor an address may be among them: Telegram must not learn them.
func (b *Bot) params(f model.Finding) map[string]string {
	subject := f.Subject
	if f.Kind == checks.KindSecretFile {
		_, file, _ := strings.Cut(subject, "/") // the site is in front of it
		subject = "/" + file
	}
	if f.Kind == checks.KindCertificate {
		subject = "" // it is a domain
	}
	date := b.t("scan.date_unknown", nil)
	if !f.EndsAt.IsZero() {
		date = f.EndsAt.Format("2006-01-02") // a day, not a moment: no time zone
	}
	names := f.Names
	if len(names) > namesMost {
		names = append(slices.Clone(names[:namesMost]), "...")
	}
	stack := assess.StackNames[f.Stack]
	return map[string]string{"subject": subject, "current": f.Current, "target": f.Target, "port": number(f.Port),
		"date": date, "names": strings.Join(names, ", "), "project": f.ProjectName, "stack": stack, "container": f.Container}
}

// title says in one line what was found.
func (b *Bot) title(f model.Finding) string {
	params := b.params(f)
	place := ""
	if f.Container != "" && f.Container != f.ProjectName {
		place = " " + b.t("bot.in_container", params)
	}
	switch f.Kind {
	case model.KindPackage:
		key := "bot.title_package_" + string(f.Severity)
		if slices.Contains(f.Reasons, assess.ReasonMalicious) {
			key = "bot.title_malicious"
		} else if onlyOutdated(f) {
			key = "bot.title_outdated"
		}
		return b.t(key, params) + place
	case checks.KindEOL:
		return b.t("bot.title_"+f.Reasons[0], params) + place
	case checks.KindPort:
		return b.t("bot.title_port", params) + place
	case checks.KindSecretFile:
		return b.t("scan.title_secret_file", params)
	case checks.KindDisk:
		return b.t("scan.title_disk", params)
	case checks.KindCertificate:
		return b.t("bot.title_"+f.Reasons[0], params)
	}
	return b.t("scan.title_"+f.Kind+"_"+f.Subject, params)
}

// head is the first line of the message about a finding.
func (b *Bot) head(f model.Finding) string { return icons[f.Severity] + " " + b.title(f) }

// card is the message about one finding. It answers: what was found, what can
// happen, what to do, and whether something may break.
func (b *Bot) card(f model.Finding, notice string) string {
	parts := []string{icons[f.Severity] + " <b>" + b.t("bot.urgency_"+string(f.Severity), nil) + "</b>\n" + b.title(f)}
	if notice != "" {
		parts = append(parts, notice)
	}
	if f.Kind == model.KindPackage {
		parts = append(parts, b.packageText(f)...)
	} else {
		parts = append(parts, b.serverText(f)...)
	}
	return strings.Join(parts, "\n\n")
}

func (b *Bot) packageText(f model.Finding) []string {
	facts := []string{b.fact("bot.may_happen", b.impact(f))}
	switch {
	case slices.Contains(f.Reasons, assess.ReasonMalicious):
		return append(facts, b.fact("bot.solution", b.line("scan.reason_malicious", nil)))
	case slices.Contains(f.Reasons, assess.ReasonKEV):
		facts = append(facts, b.fact("bot.attacks", b.t("bot.attacks_now", nil)))
	case slices.Contains(f.Reasons, assess.ReasonEPSS):
		facts = append(facts, b.fact("bot.attacks", b.t("bot.attacks_soon", nil)))
	case !onlyOutdated(f):
		facts = append(facts, b.fact("bot.attacks", b.t("bot.attacks_unknown", nil)))
	}
	solution := []string{}
	for i, fix := range f.Fixes {
		if i == fixesMost {
			solution = append(solution, b.t("bot.more", map[string]string{"count": number(len(f.Fixes) - i)}))
			break
		}
		params := map[string]string{"subject": f.Subject, "current": fix.Current, "target": fix.Target,
			"date": fix.WaitUntil.Format("2006-01-02")}
		if fix.Target != "" {
			solution = append(solution, b.t("bot.update_to", params))
		} else {
			solution = append(solution, b.t("bot.installed", params))
		}
		for _, note := range fix.Notes {
			solution = append(solution, b.line("scan.fix_"+note, params))
		}
	}
	facts = append(facts, b.fact("bot.solution", strings.Join(solution, "\n")))
	if f.BreakRisk != "" {
		facts = append(facts, b.fact("bot.break_risk", b.t("bot.break_"+f.BreakRisk, nil)))
	}
	more := []string{}
	for _, reason := range f.Reasons {
		if slices.Contains([]string{assess.ReasonIndirect, assess.ReasonLockOnly, assess.ReasonDev, assess.ReasonNotRunning, assess.ReasonExposureUnknown}, reason) {
			more = append(more, b.line("scan.reason_"+reason, nil))
		}
	}
	if len(more) > 0 {
		facts = append(facts, strings.Join(more, "\n"))
	}
	return facts
}

// impact is our own text when the kind of the vulnerability is known, else the
// English one of the database.
// onlyOutdated: no hole is known, but there is a newer version.
func onlyOutdated(f model.Finding) bool {
	return slices.Contains(f.Reasons, assess.ReasonOutdated) && len(f.VulnIDs) == 0
}

func (b *Bot) impact(f model.Finding) string {
	if onlyOutdated(f) {
		return b.t("bot.impact_outdated", nil)
	}
	if key := advice.Impact(f); key != "" {
		return b.t(key, nil)
	}
	text := []rune(strings.TrimSpace(f.Summary))
	if len(text) == 0 {
		return b.t("bot.impact_unknown", nil)
	}
	if len(text) > summaryMost {
		text = append(text[:summaryMost], '…')
	}
	return codeTags.Replace(html.EscapeString(markLinks(string(text))))
}

func (b *Bot) serverText(f model.Finding) []string {
	params := b.params(f)
	details, advice := []string{}, []string{}
	for _, reason := range f.Reasons {
		details = append(details, b.line("scan.reason_"+reason, params))
	}
	if len(f.Names) > 0 {
		details = append(details, b.line("scan.names", params))
	}
	switch f.Kind {
	case checks.KindEOL:
		if f.Target != "" {
			advice = append(advice, b.line("scan.advice_eol", params))
		}
	case checks.KindPort:
		advice = append(advice, b.line("scan.advice_port", params))
	case checks.KindSecretFile:
		advice = append(advice, b.line("scan.advice_secret_file", params), b.t("bot.which_site", nil))
	case checks.KindDisk, checks.KindCertificate:
		advice = append(advice, b.line("scan.advice_"+f.Reasons[0], params))
		if f.Kind == checks.KindCertificate {
			advice = append(advice, b.t("bot.which_site", nil))
		}
	case checks.KindSSH:
		advice = append(advice, b.line("scan.advice_ssh_"+f.Subject, params))
	default: // the reasons of the others tell what to do
		details, advice = nil, details
	}
	may := "bot.may_" + f.Kind
	if slices.Contains(f.Reasons, checks.ReasonSecretLimited) {
		may = "bot.may_secret_limited"
	}
	parts := []string{b.fact("bot.may_happen", b.t(may, nil))}
	if len(details) > 0 {
		parts = append(parts, b.fact("bot.details", strings.Join(details, "\n")))
	}
	if len(advice) > 0 {
		parts = append(parts, b.fact("bot.solution", strings.Join(advice, "\n")))
	}
	return append(parts, b.fact("bot.break_risk", b.t("bot.break_"+f.Kind, nil)))
}

func (b *Bot) fact(key, text string) string {
	if key == "bot.solution" || key == "bot.details" || strings.Contains(text, "\n") {
		return "<b>" + b.t(key, nil) + "</b>\n<blockquote>" + text + "</blockquote>"
	}
	return "<b>" + b.t(key, nil) + "</b> " + text
}

// bar draws the score. It is full only when nothing is open.
func bar(score int) string {
	return strings.Repeat("▰", score/10) + strings.Repeat("▱", 10-score/10)
}

// commandsText shows commands to copy. They are never run by this program.
func (b *Bot) commandsText(f model.Finding) string {
	commands := advice.For(f)
	parts := []string{b.head(f)}
	if len(commands.Lines) > 0 {
		parts = append(parts, "<pre>"+html.EscapeString(strings.Join(commands.Lines, "\n"))+"</pre>")
	}
	for _, note := range commands.Notes {
		parts = append(parts, b.t(note, nil))
	}
	return strings.Join(parts, "\n\n")
}

// note tells what could not be checked, without the name of the site.
func (b *Bot) note(n assess.Note) string {
	params := map[string]string{}
	for name, value := range n.Params {
		if name == "domain" {
			value = html.UnescapeString(b.t("bot.a_site", nil)) // it is escaped again
		}
		params[name] = value
	}
	return "• " + b.line("scan.note_"+n.Code, params)
}
