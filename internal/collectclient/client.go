// Package collectclient is the bot's side of the collector socket.
// Every call opens a connection, sends one request and reads one answer.
// The protocol itself is described in internal/collector/protocol.go.
package collectclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/Yescrypt/serverqalqon/internal/collector"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// A variable so that a test can make it small.
var maxAnswerSize int64 = collector.MaxAnswerSize

// DefaultSocket is where systemd opens the collector's socket.
const DefaultSocket = "/run/serverqalqon/collector.sock"

var (
	// ErrBusy means that the collector has enough requests waiting: try later.
	ErrBusy = errors.New("collector is busy")
	// ErrNotReachable means that nobody listens on the socket or that this
	// user may not open it.
	ErrNotReachable = errors.New("collector not reachable")
)

// Ports returns the listening ports. Like in all calls here, the second value
// is the warnings: what could not be checked and is therefore unknown.
func Ports(ctx context.Context, socket string) ([]model.Port, []string, error) {
	var ports []model.Port
	answer, err := call(ctx, socket, collector.OpPorts, &ports)
	return ports, answer.Warnings, err
}

// SSHConfig returns the settings that sshd really uses.
func SSHConfig(ctx context.Context, socket string) (model.SSHConfig, []string, error) {
	var config model.SSHConfig
	answer, err := call(ctx, socket, collector.OpSSHConfig, &config)
	return config, answer.Warnings, err
}

// Containers returns the containers of Docker and of the Podman of root.
func Containers(ctx context.Context, socket string) ([]model.Container, []string, error) {
	var containers []model.Container
	answer, err := call(ctx, socket, collector.OpContainers, &containers)
	return containers, answer.Warnings, err
}

// Services returns the units that still run files replaced by an update.
func Services(ctx context.Context, socket string) ([]model.Service, []string, error) {
	var services []model.Service
	answer, err := call(ctx, socket, collector.OpServices, &services)
	return services, answer.Warnings, err
}

// Logins returns who logged in with SSH, and from where others tried to.
func Logins(ctx context.Context, socket string) (model.Logins, []string, error) {
	var logins model.Logins
	answer, err := call(ctx, socket, collector.OpLogins, &logins)
	return logins, answer.Warnings, err
}

// Access returns the SSH keys, sudoers files and crontabs of all accounts.
func Access(ctx context.Context, socket string) (model.Access, []string, error) {
	var access model.Access
	answer, err := call(ctx, socket, collector.OpAccess, &access)
	return access, answer.Warnings, err
}

// Projects returns the projects on the host and in running containers, and the
// places where others may be. The values of unchecked are for comparing with
// Project.Name and Project.Path, so they are not shortened.
func Projects(ctx context.Context, socket string) (projects []model.Project, unchecked []model.Unchecked, warnings []string, err error) {
	answer, err := call(ctx, socket, collector.OpProjects, &projects)
	return projects, answer.Unchecked, answer.Warnings, err
}

// call sends one request and decodes the data of the answer into target,
// which must be a pointer. The answer is empty after an error.
func call(ctx context.Context, socket, op string, target any) (collector.Response, error) {
	var dialer net.Dialer
	conn, err := dialer.DialUnix(ctx, "unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if ctx.Err() != nil {
		if err == nil {
			conn.Close()
		}
		return collector.Response{}, ctx.Err()
	}
	if err != nil {
		return collector.Response{}, fmt.Errorf("%w: %w", ErrNotReachable, err)
	}
	defer conn.Close()
	// Reading knows nothing about ctx; closing the connection wakes it up.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	answer, err := exchange(conn, op, target)
	if ctx.Err() != nil {
		return collector.Response{}, ctx.Err()
	}
	if err != nil {
		return collector.Response{}, fmt.Errorf("ask collector for %s: %w", op, err)
	}
	return answer, nil
}

func exchange(conn *net.UnixConn, op string, target any) (collector.Response, error) {
	answer := collector.Response{Data: target}
	sendErr := send(conn, op)
	// Read even when sending failed: a busy collector answers and closes
	// without waiting for the request.
	err := json.NewDecoder(io.LimitReader(conn, maxAnswerSize)).Decode(&answer)
	if err != nil {
		return answer, errors.Join(sendErr, fmt.Errorf("read answer: %w", err))
	}
	return answer, check(answer)
}

func send(conn *net.UnixConn, op string) error {
	request, err := json.Marshal(collector.Request{V: collector.ProtocolVersion, Op: op})
	if err != nil {
		return err
	}
	if _, err := conn.Write(request); err != nil {
		return err
	}
	return conn.CloseWrite() // marks the end of the request
}

func check(answer collector.Response) error {
	switch {
	case answer.V != collector.ProtocolVersion:
		return fmt.Errorf("answer has protocol version %d", answer.V)
	case answer.Error == collector.ErrorBusy:
		return ErrBusy
	case !answer.OK:
		return fmt.Errorf("collector answered %q", model.CleanName(answer.Error))
	case answer.Data == nil:
		// "null" would otherwise look like "nothing found".
		return errors.New("answer has no data")
	}
	return nil
}
