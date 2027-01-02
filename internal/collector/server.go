// Package collector is the part of ServerQalqon that runs as root. It reads what
// only root can see and answers a few fixed requests on a unix socket.
// It only reads, takes no parameters from the client and never uses the network.
package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/unixsocket"
)

const (
	serverBotUser        = "serverqalqon"
	serverMaxConnections = 5 // one running and four waiting
)

// serverOperation reads one kind of data. The warnings name what could not
// be checked.
type serverOperation func(ctx context.Context) (data any, warnings []string, err error)

// serverProjects is the data of the projects operation, the only one that
// fills Response.Unchecked.
type serverProjects struct {
	list      []model.Project
	unchecked []model.Unchecked
}

// server holds the limits as fields so that tests can make them small.
type server struct {
	botUID           uint32
	operations       map[string]serverOperation
	readTimeout      time.Duration
	operationTimeout time.Duration
	writeTimeout     time.Duration
	hangTimeout      time.Duration // after this a running operation is stuck for good
	onHang           func(operation string)
	maxAnswerSize    int

	slots   chan struct{} // one entry per open connection
	running sync.Mutex    // held while an operation runs
}

// Run answers requests on the socket from systemd until ctx ends. configPath is
// only read when projects are searched.
func Run(ctx context.Context, configPath string) error {
	// The unit may use 300 MB. Without a hint, Go would let garbage grow above
	// that after a big project, and the kernel would kill us.
	debug.SetMemoryLimit(200 << 20)
	uid, err := unixsocket.LookupUID(serverBotUser)
	if err != nil {
		return err
	}
	listener, err := unixsocket.Listen()
	if err != nil {
		return err
	}
	return newServer(uid, serverOperations(configPath)).serve(ctx, listener)
}

func newServer(botUID uint32, operations map[string]serverOperation) *server {
	return &server{
		botUID:           botUID,
		operations:       operations,
		readTimeout:      5 * time.Second,
		operationTimeout: 2 * time.Minute,
		writeTimeout:     30 * time.Second,
		hangTimeout:      2*time.Minute + 10*time.Second,
		onHang:           serverExit,
		maxAnswerSize:    MaxAnswerSize,
		slots:            make(chan struct{}, serverMaxConnections),
	}
}

// serverExit ends the program when an operation ignores its time limit: a
// blocked system call cannot be cancelled, and the operation would keep all
// others waiting for ever. systemd starts us again at the next request.
func serverExit(operation string) {
	slog.Error("operation hangs, giving up", "op", operation)
	os.Exit(1)
}

func serverOperations(configPath string) map[string]serverOperation {
	logins := newLoginReader()
	return map[string]serverOperation{
		OpPorts:      func(ctx context.Context) (any, []string, error) { return readPorts(ctx, "/proc") },
		OpSSHConfig:  func(ctx context.Context) (any, []string, error) { return readSSHConfig(ctx) },
		OpContainers: func(ctx context.Context) (any, []string, error) { return hostEngines.read(ctx) },
		OpServices:   func(ctx context.Context) (any, []string, error) { return readServices(ctx, "/proc") },
		OpLogins:     func(ctx context.Context) (any, []string, error) { return logins.read(ctx, "/proc") },
		OpAccess:     func(ctx context.Context) (any, []string, error) { return readAccess(ctx, "/proc") },
		OpProjects: func(ctx context.Context) (any, []string, error) {
			projects, unchecked, warnings, err := readProjects(ctx, "/proc", configPath, hostEngines)
			return serverProjects{projects, unchecked}, warnings, err
		},
	}
}

func (s *server) serve(ctx context.Context, listener *net.UnixListener) error {
	var connections sync.WaitGroup
	defer connections.Wait()
	// Runs before Wait: it also ends the open connections.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { listener.Close() })

	for {
		conn, err := listener.AcceptUnix()
		if ctx.Err() != nil {
			if err == nil {
				conn.Close()
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("accept connection: %w", err)
		}
		s.admit(ctx, conn, &connections)
	}
}

// admit decides without reading a byte whether conn is served. Nothing here
// may block, because no other connection is accepted meanwhile.
func (s *server) admit(ctx context.Context, conn *net.UnixConn, connections *sync.WaitGroup) {
	// Before taking a slot, so that strangers cannot use the slots up.
	uid, err := unixsocket.PeerUID(conn)
	if err != nil || !s.mayConnect(uid) {
		slog.Warn("connection refused", "uid", uid, "error", err)
		conn.Close()
		return
	}
	select {
	case s.slots <- struct{}{}:
	default:
		s.send(conn, serverFailure(ErrorBusy))
		conn.Close()
		return
	}
	connections.Go(func() {
		defer func() { <-s.slots }()
		defer conn.Close()
		s.handle(ctx, conn)
	})
}

func (s *server) mayConnect(uid uint32) bool {
	return uid == 0 || uid == s.botUID
}

func (s *server) handle(ctx context.Context, conn *net.UnixConn) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	name, err := s.readRequest(conn)
	if err != nil {
		slog.Warn("bad request", "error", err)
		s.send(conn, serverFailure(ErrorBadRequest))
		return
	}
	// The lock inside perform is free again before send: a client that reads
	// slowly holds up only itself.
	s.send(conn, s.perform(ctx, name))
}

// readRequest returns the name of an existing operation.
func (s *server) readRequest(conn *net.UnixConn) (string, error) {
	// One deadline for the whole request, or a byte now and then would
	// keep the connection open for ever.
	if err := conn.SetReadDeadline(time.Now().Add(s.readTimeout)); err != nil {
		return "", err
	}
	// One byte more than allowed, so that parseRequest notices the excess.
	data, err := io.ReadAll(io.LimitReader(conn, maxRequestSize+1))
	if err != nil {
		return "", err
	}
	name, err := parseRequest(data)
	if err != nil {
		return "", err
	}
	if s.operations[name] == nil {
		return "", errors.New("unknown operation")
	}
	return name, nil
}

// perform waits for its turn, runs the operation and returns the encoded answer.
func (s *server) perform(ctx context.Context, name string) []byte {
	s.running.Lock()
	defer s.running.Unlock()
	ctx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	defer cancel()
	watchdog := time.AfterFunc(s.hangTimeout, func() { s.onHang(name) })
	defer watchdog.Stop()

	answer, err := serverRunSafely(ctx, s.operations[name])
	if err == nil && len(answer) > s.maxAnswerSize {
		err = fmt.Errorf("answer too large: %d bytes", len(answer))
	}
	if err != nil {
		slog.Error("operation failed", "op", name, "error", err)
		return serverFailure(ErrorInternal)
	}
	return answer
}

// serverRunSafely turns a panic into an error: hostile input that breaks one
// operation must not take the others down.
func serverRunSafely(ctx context.Context, run serverOperation) (encoded []byte, err error) {
	defer func() {
		if value := recover(); value != nil {
			// Only the type: the value could quote the content of a file.
			err = fmt.Errorf("panic of type %T at %s", value, debug.Stack())
		}
	}()
	// The time may have run out, or the program may be stopping.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, warnings, err := run(ctx)
	if err == nil {
		// Cut short, the data may be half a list that looks complete.
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if warnings == nil {
		warnings = []string{}
	}
	answer := Response{V: ProtocolVersion, OK: true, Data: data, Warnings: warnings}
	if projects, ok := data.(serverProjects); ok {
		answer.Data, answer.Unchecked = projects.list, projects.unchecked
	}
	return json.Marshal(answer)
}

func serverFailure(text string) []byte {
	// Numbers and plain text only: Marshal cannot fail.
	answer, _ := json.Marshal(Response{V: ProtocolVersion, Error: text})
	return answer
}

func (s *server) send(conn *net.UnixConn, answer []byte) {
	err := conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	if err == nil {
		_, err = conn.Write(answer)
	}
	if err != nil {
		slog.Warn("answer not delivered", "error", err)
	}
}
