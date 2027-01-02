package collector

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// These names are for protocol_test.go. It uses the real client, which imports
// this package, so it has to live outside of it.
var ParseRequest = parseRequest

type Operation = serverOperation

func ProjectsAnswer(list []model.Project, unchecked []model.Unchecked) any {
	return serverProjects{list, unchecked}
}

func StartServer(t *testing.T, operations map[string]Operation) string {
	socket, _ := serverStart(t, newServer(uint32(os.Getuid()), operations))
	return socket
}

const (
	serverBusyAnswer     = `{"v":1,"ok":false,"error":"busy"}`
	serverBadAnswer      = `{"v":1,"ok":false,"error":"bad request"}`
	serverInternalAnswer = `{"v":1,"ok":false,"error":"internal error"}`
	serverPortsRequest   = `{"v":1,"op":"ports"}`
	serverSSHRequest     = `{"v":1,"op":"ssh_config"}`
)

// serverStart serves on a new socket. stop ends the server and waits for it;
// it also runs by itself at the end of the test.
func serverStart(t *testing.T, s *server) (socket string, stop func()) {
	t.Helper()
	socket = filepath.Join(t.TempDir(), "c.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, listener) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the server did not stop")
		}
	}
	t.Cleanup(stop)
	return socket, stop
}

func serverConnect(t *testing.T, socket string) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	// No test may hang when the server is wrong.
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func serverSend(t *testing.T, conn *net.UnixConn, request string) {
	t.Helper()
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
}

// serverReceive ignores the error: a server that closes before it has read
// everything resets the connection after its answer.
func serverReceive(conn *net.UnixConn) string {
	answer, _ := io.ReadAll(conn)
	return string(answer)
}

func serverAsk(t *testing.T, socket, request string) string {
	t.Helper()
	conn := serverConnect(t, socket)
	serverSend(t, conn, request)
	return serverReceive(conn)
}

func serverExpect(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("answer %.200q, want %q", got, want)
	}
}

// serverCaptureLog collects the log. Read it only after the server stopped.
func serverCaptureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var log bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil))) })
	return &log
}

func serverReturns(data any) serverOperation {
	return func(context.Context) (any, []string, error) { return data, nil, nil }
}

func serverForTest(operations map[string]serverOperation) *server {
	return newServer(uint32(os.Getuid()), operations)
}

func TestServerAnswers(t *testing.T) {
	broken := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(broken, []byte("nonsense = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	socket, _ := serverStart(t, serverForTest(map[string]serverOperation{
		OpPorts:    serverReturns([]int{}),
		OpProjects: serverOperations(broken)[OpProjects],
	}))
	tests := []struct{ name, request, want string }{
		{"ok", serverPortsRequest, `{"v":1,"ok":true,"data":[],"warnings":[]}`},
		{"newline at the end", serverPortsRequest + "\n", `{"v":1,"ok":true,"data":[],"warnings":[]}`},
		{"broken config", `{"v":1,"op":"projects"}`,
			`{"v":1,"ok":true,"data":[],"unchecked":[{"container":"","path":"/"},{"container":"*","path":"/"}],"warnings":["projects: config.toml is not valid, nothing was scanned"]}`},
		{"unknown op", `{"v":1,"op":"shell"}`, serverBadAnswer},
		{"path as a field", `{"v":1,"op":"ports","path":"/etc/shadow"}`, serverBadAnswer},
		{"too large", serverPortsRequest + strings.Repeat(" ", maxRequestSize), serverBadAnswer},
		{"empty", "", serverBadAnswer},
		{"cut off", `{"v":1,"op":"po`, serverBadAnswer},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			serverExpect(t, serverAsk(t, socket, test.request), test.want)
		})
	}
}

func TestServerOperationsAreTheKnownOnes(t *testing.T) {
	var names []string
	for name := range serverOperations("") {
		names = append(names, name)
	}
	slices.Sort(names)
	want := []string{"access", "containers", "logins", "ports", "projects", "services", "ssh_config"}
	if !slices.Equal(names, want) {
		t.Errorf("operations %v, want %v", names, want)
	}
}

func TestServerHalfSentRequest(t *testing.T) {
	s := serverForTest(map[string]serverOperation{OpPorts: serverReturns(1)})
	s.readTimeout = 100 * time.Millisecond
	socket, _ := serverStart(t, s)

	silent := serverConnect(t, socket)
	if _, err := silent.Write([]byte(`{"v":1,`)); err != nil {
		t.Fatal(err)
	}
	serverExpect(t, serverReceive(silent), serverBadAnswer)

	// Single bytes must not extend the deadline.
	slow := serverConnect(t, socket)
	go func() {
		for range 200 {
			if _, err := slow.Write([]byte(" ")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	started := time.Now()
	serverExpect(t, serverReceive(slow), serverBadAnswer)
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("a slow request was read for %v", took)
	}
}

func TestServerForeignUID(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always allowed")
	}
	log := serverCaptureLog(t)
	var ran atomic.Bool
	s := newServer(uint32(os.Getuid())+1, map[string]serverOperation{
		OpPorts: func(context.Context) (any, []string, error) { ran.Store(true); return 1, nil, nil },
	})
	socket, stop := serverStart(t, s)
	// More than there are slots: strangers must not get "busy" either.
	for range serverMaxConnections + 2 {
		conn := serverConnect(t, socket)
		// The server may have closed already, so writing may fail.
		_, _ = conn.Write([]byte(serverPortsRequest))
		serverExpect(t, serverReceive(conn), "")
	}
	stop()
	if ran.Load() {
		t.Error("an operation ran for a foreign user")
	}
	if !strings.Contains(log.String(), "connection refused") {
		t.Errorf("not logged: %q", log.String())
	}
}

func TestServerMayConnect(t *testing.T) {
	s := newServer(990, nil)
	for uid, want := range map[uint32]bool{0: true, 990: true, 1000: false, 65534: false} {
		if got := s.mayConnect(uid); got != want {
			t.Errorf("mayConnect(%d) = %v", uid, got)
		}
	}
}

func TestServerBusy(t *testing.T) {
	socket, _ := serverStart(t, serverForTest(map[string]serverOperation{OpPorts: serverReturns(1)}))
	// Connections that send nothing count too.
	var idle []*net.UnixConn
	for range serverMaxConnections {
		idle = append(idle, serverConnect(t, socket))
	}
	serverExpect(t, serverReceive(serverConnect(t, socket)), serverBusyAnswer)

	// A finished connection gives its slot back.
	serverSend(t, idle[0], serverPortsRequest)
	serverExpect(t, serverReceive(idle[0]), `{"v":1,"ok":true,"data":1,"warnings":[]}`)
	for range 100 {
		conn := serverConnect(t, socket)
		// Busy closes without reading, so writing may fail.
		_, _ = conn.Write([]byte(serverPortsRequest))
		_ = conn.CloseWrite()
		if serverReceive(conn) != serverBusyAnswer {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("still busy after a connection ended")
}

func TestServerOneAtATime(t *testing.T) {
	var running, most atomic.Int32
	socket, _ := serverStart(t, serverForTest(map[string]serverOperation{
		OpPorts: func(context.Context) (any, []string, error) {
			most.Store(max(most.Load(), running.Add(1)))
			time.Sleep(20 * time.Millisecond)
			running.Add(-1)
			return 1, nil, nil
		},
	}))
	var conns []*net.UnixConn
	for range serverMaxConnections {
		conn := serverConnect(t, socket)
		serverSend(t, conn, serverPortsRequest)
		conns = append(conns, conn)
	}
	for _, conn := range conns {
		serverExpect(t, serverReceive(conn), `{"v":1,"ok":true,"data":1,"warnings":[]}`)
	}
	if most.Load() != 1 {
		t.Errorf("%d operations ran at the same time", most.Load())
	}
}

func TestServerSlowReader(t *testing.T) {
	s := serverForTest(map[string]serverOperation{
		OpPorts:     serverReturns(strings.Repeat("x", 8<<20)), // far more than a socket buffers
		OpSSHConfig: serverReturns(1),
	})
	s.writeTimeout = time.Minute // longer than the deadline of serverConnect
	socket, _ := serverStart(t, s)

	slow := serverConnect(t, socket)
	serverSend(t, slow, serverPortsRequest)
	// The first byte shows that the answer is being written.
	if _, err := io.ReadFull(slow, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	serverExpect(t, serverAsk(t, socket, serverSSHRequest), `{"v":1,"ok":true,"data":1,"warnings":[]}`)
}

func TestServerWriteDeadline(t *testing.T) {
	s := serverForTest(map[string]serverOperation{OpPorts: serverReturns(strings.Repeat("x", 8<<20))})
	s.writeTimeout = 50 * time.Millisecond
	socket, _ := serverStart(t, s)
	conn := serverConnect(t, socket)
	serverSend(t, conn, serverPortsRequest)
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	// Nothing more is read, so the server has to give up by itself.
	for waited := 0; len(s.slots) > 0; waited++ {
		if waited == 500 {
			t.Fatal("the server still waits for a client that does not read")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(serverReceive(conn)); got >= 8<<20 {
		t.Errorf("read %d more bytes, want an answer that was cut off", got)
	}
}

func TestServerFailedOperations(t *testing.T) {
	const secret = "DB_PASSWORD=hunter2"
	tests := []struct {
		name      string
		operation serverOperation
		wantLog   string
	}{
		{"error", func(context.Context) (any, []string, error) {
			return nil, nil, errors.New("open /proc/1: denied")
		}, "open /proc/1: denied"},
		{"panic", func(context.Context) (any, []string, error) { panic(secret) }, "panic of type string"},
		{"too large", serverReturns(strings.Repeat("x", 2000)), "answer too large"},
		{"cannot be encoded", serverReturns(make(chan int)), "unsupported type"},
		{"half a result after the time ran out", func(ctx context.Context) (any, []string, error) {
			<-ctx.Done()
			return "half", nil, nil
		}, "deadline exceeded"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			log := serverCaptureLog(t)
			s := serverForTest(map[string]serverOperation{OpPorts: test.operation, OpSSHConfig: serverReturns(1)})
			s.maxAnswerSize = 1000
			s.operationTimeout = 200 * time.Millisecond
			socket, stop := serverStart(t, s)
			serverExpect(t, serverAsk(t, socket, serverPortsRequest), serverInternalAnswer)
			// The collector goes on and the lock is free.
			serverExpect(t, serverAsk(t, socket, serverSSHRequest), `{"v":1,"ok":true,"data":1,"warnings":[]}`)
			stop()
			if !strings.Contains(log.String(), test.wantLog) {
				t.Errorf("log %q, want %q in it", log.String(), test.wantLog)
			}
			if strings.Contains(log.String(), "hunter2") {
				t.Error("the panic value is in the log")
			}
		})
	}
}

func TestServerStopsWithOpenConnections(t *testing.T) {
	started := make(chan struct{})
	socket, stop := serverStart(t, serverForTest(map[string]serverOperation{
		OpPorts: func(ctx context.Context) (any, []string, error) {
			close(started)
			<-ctx.Done()
			return nil, nil, ctx.Err()
		},
	}))
	serverConnect(t, socket) // sends nothing
	serverSend(t, serverConnect(t, socket), serverPortsRequest)
	<-started
	stop() // reports an error when serve does not return
}

func TestServerHangingOperation(t *testing.T) {
	release := make(chan struct{})
	hung := make(chan string, 1)
	s := serverForTest(map[string]serverOperation{
		OpPorts: func(context.Context) (any, []string, error) { // like a blocked system call: deaf to ctx
			<-release
			return 1, nil, nil
		},
		OpSSHConfig: serverReturns(1),
	})
	s.hangTimeout = 50 * time.Millisecond
	s.onHang = func(operation string) {
		hung <- operation
		close(release)
	}
	socket, _ := serverStart(t, s)
	serverAsk(t, socket, serverPortsRequest)
	if got := <-hung; got != OpPorts {
		t.Errorf("gave up on %q", got)
	}
	// A normal operation must not trigger it later.
	serverAsk(t, socket, serverSSHRequest)
	time.Sleep(2 * s.hangTimeout)
	if len(hung) != 0 {
		t.Error("gave up on a finished operation")
	}
}
