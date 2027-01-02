package collector

import (
	"path"
	"slices"
	"strings"
)

const accountsFile = "/etc/passwd"

// account is one line of /etc/passwd.
// shortcut: accounts of LDAP or NIS are not in the file, ask getent if they matter.
type account struct{ name, uid, home, shell string }

// parseAccounts skips what is no account: comments and the "+" of NIS.
func parseAccounts(passwd string) []account {
	accounts := []account{}
	for line := range strings.Lines(passwd) { // "ann:x:1000:1000:Ann:/home/ann:/bin/bash"
		fields := strings.Split(strings.TrimRight(line, "\r\n"), ":")
		if len(fields) != 7 || fields[0] == "" || strings.ContainsAny(fields[0][:1], "#+-") {
			continue
		}
		accounts = append(accounts, account{fields[0], fields[2], fields[5], fields[6]})
	}
	return accounts
}

// hasLoginShell: an empty field means /bin/sh.
func (a account) hasLoginShell() bool {
	return !slices.Contains([]string{"nologin", "false", "sync", "shutdown", "halt"}, path.Base(a.shell))
}
