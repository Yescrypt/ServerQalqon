package checks

import (
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestSSHMatchUsers(t *testing.T) {
	c := model.SSHConfig{Installed: true, Known: true, PasswordAuthentication: "no", KbdInteractiveAuthentication: "no", PermitRootLogin: "prohibit-password", HasMatch: true,
		MatchUsers: []model.SSHMatchUser{{User: "root", PasswordAuthentication: "yes", PermitRootLogin: "prohibit-password"}}}
	if got := judgeSSH(c).Findings; len(got) != 0 {
		t.Errorf("root may not use it: %+v", got)
	}
	c.MatchUsers = append(c.MatchUsers, model.SSHMatchUser{User: "ann", PasswordAuthentication: "yes"}, model.SSHMatchUser{User: "bob", KbdInteractiveAuthentication: "yes", PermitEmptyPasswords: "yes"})
	got := judgeSSH(c).Findings
	if len(got) != 2 || got[0].Severity != model.Red || got[0].Current != "bob" || got[1].Current != "ann, bob" || got[1].Reasons[0] != ReasonSSHUsers {
		t.Errorf("%+v", got)
	}
}
