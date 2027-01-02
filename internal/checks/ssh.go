package checks

import (
	"context"
	"slices"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// Subjects and reason codes of the SSH findings.
const (
	SubjectEmptyPasswords = "empty_passwords"
	SubjectPasswords      = "passwords"

	ReasonSSHEmpty     = "ssh_empty_passwords"
	ReasonSSHPassword  = "ssh_password"
	ReasonSSHKeyboard  = "ssh_keyboard_interactive" // usually asks for the password too
	ReasonSSHRoot      = "ssh_root_password"
	ReasonSSHKeysOff   = "ssh_keys_off" // keys must be allowed before passwords are switched off
	ReasonSSHMatch     = "ssh_match"    // can be different for some users
	ReasonSSHNotLoaded = "ssh_not_loaded"
	ReasonSSHUsers     = "ssh_match_users" // only for those in Current
)

// SSH judges the settings that sshd really uses, as the collector read them.
func SSH(read func(ctx context.Context) (model.SSHConfig, []string, error)) Check {
	return Check{Name: "ssh", Kinds: []string{KindSSH}, Run: func(ctx context.Context) (Result, error) {
		config, warnings, err := read(ctx)
		if err != nil {
			return Result{}, err
		}
		result := judgeSSH(config)
		if slices.Contains(warnings, collector.WarnSSHMatchUsers) {
			result.Notes = append(result.Notes, assess.Note{Code: "ssh_match_unknown"})
			result.Covers = func(model.Finding) bool { return false }
		}
		return result, nil
	}}
}

func judgeSSH(c model.SSHConfig) Result {
	if !c.Installed {
		return Result{}
	}
	notCovered := func(model.Finding) bool { return false }
	if !c.Known {
		return Result{Notes: []assess.Note{{Code: "ssh_unknown"}}, Covers: notCovered}
	}
	result := Result{}
	about := []string{} // is true for every finding
	if c.HasMatch {
		about = append(about, ReasonSSHMatch)
		// Also without a finding: a block can allow what is forbidden here.
		result.Notes = append(result.Notes, assess.Note{Code: "ssh_match"})
	}
	if c.ReloadPending {
		// The files are already better, but the running sshd may not know it.
		about = append(about, ReasonSSHNotLoaded)
		result.Notes = append(result.Notes, assess.Note{Code: "ssh_not_loaded"})
		result.Covers = notCovered
	}
	empty, password := matchUsers(c)
	if c.PermitEmptyPasswords == "yes" {
		result.Findings = append(result.Findings, finding(KindSSH, model.Red, SubjectEmptyPasswords, append([]string{ReasonSSHEmpty}, about...)...))
	} else if len(empty) > 0 {
		f := finding(KindSSH, model.Red, SubjectEmptyPasswords, append([]string{ReasonSSHUsers, ReasonSSHEmpty}, about...)...)
		f.Current = strings.Join(empty, ", ")
		result.Findings = append(result.Findings, f)
	}
	if reasons := passwordReasons(c); len(reasons) > 0 {
		result.Findings = append(result.Findings, finding(KindSSH, model.Yellow, SubjectPasswords, append(reasons, about...)...))
	} else if len(password) > 0 {
		f := finding(KindSSH, model.Yellow, SubjectPasswords, append([]string{ReasonSSHUsers, ReasonSSHPassword}, about...)...)
		f.Current = strings.Join(password, ", ")
		result.Findings = append(result.Findings, f)
	}
	return result
}

// matchUsers names those who can log in with an empty password or with a
// password at all, because a Match block lets them.
func matchUsers(c model.SSHConfig) (empty, password []string) {
	for _, u := range c.MatchUsers {
		if u.PasswordAuthentication != "yes" && u.KbdInteractiveAuthentication != "yes" || u.User == "root" && u.PermitRootLogin != "yes" {
			continue
		}
		password = append(password, u.User)
		if u.PermitEmptyPasswords == "yes" {
			empty = append(empty, u.User)
		}
	}
	return empty, password
}

// PasswordsOff is true only when that is sure for every user.
func PasswordsOff(c model.SSHConfig) bool {
	return c.Installed && c.Known && !c.HasMatch && !c.ReloadPending && len(passwordReasons(c)) == 0
}

// passwordReasons is empty when nobody can log in with a password.
func passwordReasons(c model.SSHConfig) []string {
	reasons := []string{}
	if c.PasswordAuthentication == "yes" {
		reasons = append(reasons, ReasonSSHPassword)
	}
	if c.KbdInteractiveAuthentication == "yes" {
		reasons = append(reasons, ReasonSSHKeyboard)
	}
	if len(reasons) == 0 {
		return nil
	}
	if c.PermitRootLogin == "yes" {
		reasons = append(reasons, ReasonSSHRoot)
	}
	if c.PubkeyAuthentication == "no" {
		reasons = append(reasons, ReasonSSHKeysOff)
	}
	return reasons
}
