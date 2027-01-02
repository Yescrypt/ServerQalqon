package collector_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/collectclient"
	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestParseRequest(t *testing.T) {
	full := `{"v":1,"op":"ports"}`
	accepted := []string{
		full,
		`{"op":"ports","v":1}`,
		" \n\t" + full + "\r\n ",
		full + strings.Repeat(" ", 1024-len(full)),
	}
	for _, request := range accepted {
		if op, err := collector.ParseRequest([]byte(request)); err != nil || op != "ports" {
			t.Errorf("%.40q: %q, %v", request, op, err)
		}
	}

	refused := map[string]string{
		"empty":               ``,
		"only spaces":         `  `,
		"broken JSON":         `{"v":1,"op":ports}`,
		"cut off":             `{"v":1,"op":"ports"`,
		"over 1 KB":           full + strings.Repeat(" ", 1025-len(full)),
		"second object":       full + full,
		"trailing text":       full + "\nx",
		"trailing NUL":        full + "\x00",
		"extra field":         `{"v":1,"op":"ports","pid":1}`,
		"empty extra field":   `{"v":1,"op":"ports","":null}`,
		"op twice":            `{"v":1,"op":"ports","op":"ports"}`,
		"op twice, escaped":   `{"v":1,"op":"ports","\u006fp":"services"}`,
		"v twice":             `{"v":1,"v":1,"op":"ports"}`,
		"OP":                  `{"v":1,"OP":"ports"}`,
		"op and Op":           `{"v":1,"op":"ports","Op":"ports"}`,
		"V":                   `{"V":1,"op":"ports"}`,
		"no v":                `{"op":"ports"}`,
		"no op":               `{"v":1}`,
		"v is 2":              `{"v":2,"op":"ports"}`,
		"v is 1.0":            `{"v":1.0,"op":"ports"}`,
		"v is text":           `{"v":"1","op":"ports"}`,
		"v is null":           `{"v":null,"op":"ports"}`,
		"op is null":          `{"v":1,"op":null}`,
		"op is a list":        `{"v":1,"op":["ports"]}`,
		"fields one level in": `{"x":{"v":1,"op":"ports"}}`,
		"array":               `["v",1,"op","ports"]`,
		"text":                `"ports"`,
		"null":                `null`,
		"deeply nested":       strings.Repeat("[", 1000),
	}
	for name, request := range refused {
		if op, err := collector.ParseRequest([]byte(request)); err == nil {
			t.Errorf("%s: accepted as %q", name, op)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	for _, seed := range []string{
		`{"v":1,"op":"ports"}`, `{"v":1,"op":"ports","op":"x"}`, `{"V":1,"OP":"ports"}`,
		`{"v":{"v":1},"op":"ports"}`, `{"v":1,"op":"ports"} {}`, `[`, ``,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		op, err := collector.ParseRequest(data)
		if err != nil {
			return
		}
		// Whatever is accepted must mean the same to an ordinary JSON reader.
		var fields map[string]any
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatalf("accepted invalid JSON %q: %v", data, err)
		}
		want := map[string]any{"v": 1.0, "op": op}
		if len(data) > 1024 || !reflect.DeepEqual(fields, want) {
			t.Fatalf("accepted %q as %q", data, op)
		}
	})
}

func returns(data any, warnings ...string) collector.Operation {
	return func(context.Context) (any, []string, error) { return data, warnings, nil }
}

func TestClientGetsWhatTheServerSends(t *testing.T) {
	ports := []model.Port{{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "sshd", PID: 7, User: "root", Unit: "ssh.service"}}
	sshConfig := model.SSHConfig{Installed: true, Known: true, Ports: []int{22}, PermitRootLogin: "no"}
	containers := []model.Container{{ID: "ab", StartedAt: time.Unix(1, 0).UTC(), Versions: map[string]string{"PG_MAJOR": "17"}}}
	services := []model.Service{{Unit: "nginx.service", Files: []string{"/usr/lib/libssl.so"}}}
	projects := []model.Project{{ID: "ab", Name: "shop", Path: "/srv/shop", Stack: "node", Running: "no",
		Packages: []model.Package{{Ecosystem: "npm", Name: "next", Version: "15.0.0"}}}}
	unchecked := []model.Unchecked{{Path: "/srv/x"}, {Container: model.EveryContainer, Path: "/"}}
	logins := model.Logins{Accepted: []model.Login{{At: time.Unix(1, 0).UTC(), User: "root", IP: "192.0.2.1", Method: "password"}},
		Failed: []model.FailedLogins{{IP: "192.0.2.2", Count: 3, Last: time.Unix(2, 0).UTC()}}}
	access := model.Access{Items: []model.AccessItem{{Kind: model.AccessSSHKey, Name: "root", Mark: "SHA256:x"}}}
	socket := collector.StartServer(t, map[string]collector.Operation{
		collector.OpAccess:     returns(access, collector.WarnAccessKeys),
		collector.OpProjects:   returns(collector.ProjectsAnswer(projects, unchecked), "one warning"),
		collector.OpPorts:      returns(ports, "one warning"),
		collector.OpSSHConfig:  returns(sshConfig),
		collector.OpContainers: returns(containers),
		collector.OpServices:   returns(services),
		collector.OpLogins:     returns(logins),
	})
	ctx := context.Background()

	gotPorts, warnings, err := collectclient.Ports(ctx, socket)
	expect(t, gotPorts, ports, err)
	expect(t, warnings, []string{"one warning"}, nil)
	gotConfig, warnings, err := collectclient.SSHConfig(ctx, socket)
	expect(t, gotConfig, sshConfig, err)
	expect(t, warnings, []string{}, nil)
	gotContainers, _, err := collectclient.Containers(ctx, socket)
	expect(t, gotContainers, containers, err)
	gotServices, _, err := collectclient.Services(ctx, socket)
	expect(t, gotServices, services, err)
	gotLogins, _, err := collectclient.Logins(ctx, socket)
	expect(t, gotLogins, logins, err)
	gotAccess, warnings, err := collectclient.Access(ctx, socket)
	expect(t, gotAccess, access, err)
	expect(t, warnings, []string{collector.WarnAccessKeys}, nil)
	gotProjects, gotUnchecked, warnings, err := collectclient.Projects(ctx, socket)
	expect(t, gotProjects, projects, err)
	expect(t, gotUnchecked, unchecked, nil)
	expect(t, warnings, []string{"one warning"}, nil)
}

func expect(t *testing.T, got, want any, err error) {
	t.Helper()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v; want %+v", got, err, want)
	}
}

func TestClientMeetsBusyServer(t *testing.T) {
	block := func(ctx context.Context) (any, []string, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	socket := collector.StartServer(t, map[string]collector.Operation{collector.OpPorts: block})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results := make(chan error)
	for range 6 {
		go func() {
			_, _, err := collectclient.Ports(ctx, socket)
			results <- err
		}()
	}
	// Five wait for the blocked operation, so the first result is the sixth.
	if err := <-results; !errors.Is(err, collectclient.ErrBusy) {
		t.Errorf("got %v, want ErrBusy", err)
	}
	cancel()
	for range 5 {
		if err := <-results; !errors.Is(err, context.Canceled) {
			t.Errorf("got %v, want context.Canceled", err)
		}
	}
}
