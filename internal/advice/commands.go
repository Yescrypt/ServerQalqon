package advice

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// Commands is what the button "Commands" shows.
type Commands struct {
	// Lines are one block for a root shell (sh, bash or zsh), joined with
	// newlines and copied as a whole. Empty when no command can be given.
	Lines []string
	// Notes are locale keys that explain, in this order. When Lines is empty
	// the first one says why.
	Notes []string
}

// For returns the commands that solve a finding about a package.
func For(f model.Finding) Commands {
	if reason := refuse(f); len(reason) > 0 {
		return Commands{Notes: reason}
	}
	t := templates[f.Manager]
	update, note := t.direct, t.note
	if slices.Contains(f.Reasons, assess.ReasonIndirect) && t.indirect != nil {
		update, note = t.indirect, t.indirectNote
	}
	return Commands{Lines: block(f.Path, t.files, update(f.Subject, f.Target)), Notes: notes(f, note)}
}

// notes explains the commands. Why they stop in a folder of root is always told.
func notes(f model.Finding, ofManager string) []string {
	found := wait(f)
	if ofManager != "" {
		found = append(found, ofManager)
	}
	if len(found) == 0 && slices.Contains(f.Reasons, assess.ReasonLockOnly) {
		found = append(found, "commands.lock_only")
	}
	return append(found, "commands.owner", "commands.restart")
}

// refuse returns why no command can be given, nil when one can.
func refuse(f model.Finding) []string {
	t, known := templates[f.Manager]
	switch {
	case f.Kind != model.KindPackage:
		return []string{"commands.not_package"}
	case malicious(f):
		// An update would leave what it has already done or stolen.
		return []string{"commands.malicious", "commands.change_secrets"}
	case f.Target == "" && hasNote(f, assess.NoteManual):
		return []string{"commands.check_manually"}
	case f.Target == "":
		return []string{"commands.no_fix"}
	case len(f.Fixes) > 1 || strings.Contains(f.Target, ","):
		return []string{"commands.several_versions"}
	// wp-cli is often missing and cannot update premium plugins.
	case f.Stack == "wordpress":
		return append([]string{"commands.wp_admin"}, wait(f)...)
	case f.Container != "":
		return append([]string{"commands.container"}, wait(f)...)
	case !known:
		return []string{"commands.manager_unknown"}
	case !safe(t.name, f.Subject):
		return []string{"commands.unsafe_name"}
	case !safe(versionPattern, f.Target):
		return []string{"commands.unsafe_version"}
	case !safePath(f.Path):
		return []string{"commands.unsafe_path"}
	}
	return nil
}

func hasNote(f model.Finding, note string) bool {
	return slices.ContainsFunc(f.Fixes, func(fix model.Fix) bool { return slices.Contains(fix.Notes, note) })
}

// wait tells that the new version is too young to be trusted.
func wait(f model.Finding) []string {
	if slices.ContainsFunc(f.Fixes, func(fix model.Fix) bool { return !fix.WaitUntil.IsZero() }) {
		return []string{"commands.wait"}
	}
	return nil
}

// Two layers keep a hostile name from becoming a command, and each is enough
// against the shell. The patterns are also needed because quotes do not stop
// everything: a package manager reads "-g" or "file:../x" as an instruction,
// and "!" is expanded by some interactive shells. The quotes are also needed
// because a path may contain spaces, and a pattern may be loosened one day.
var (
	npmName      = regexp.MustCompile(`^(@[A-Za-z0-9_][A-Za-z0-9._-]*/)?[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	composerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	pythonName   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	// A module path starts with a domain, so "all" or "std" are not accepted.
	goName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*\.[A-Za-z0-9.-]+(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)
	gemName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	// It starts with a digit, so that a tag such as "latest" is not a version.
	versionPattern = regexp.MustCompile(`^v?[0-9][A-Za-z0-9.+_-]*$`)
	pathPattern    = regexp.MustCompile(`^/[A-Za-z0-9 ._/@+,:-]+$`)
)

const (
	maxName = 214  // npm's own limit
	maxPath = 1000 // a terminal cuts a pasted line after 4095 bytes
)

func safe(pattern *regexp.Regexp, text string) bool {
	return len(text) <= maxName && !strings.Contains(text, "..") && pattern.MatchString(text)
}

func safePath(folder string) bool {
	return len(folder) <= maxPath && !strings.Contains(folder, "..") && pathPattern.MatchString(folder) && path.Clean(folder) == folder
}

// quote makes one word for sh, bash and zsh out of any text.
func quote(text string) string {
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}
