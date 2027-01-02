package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

var (
	dockerTestA = strings.Repeat("a", 64)
	dockerTestB = strings.Repeat("b", 64)
)

// dockerTestServer serves fixed answers by request URI on its own socket and
// fails the test when anything else is requested.
func dockerTestServer(t *testing.T, answers map[string]string) string {
	t.Helper()
	return dockerTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		answer, ok := answers[r.RequestURI]
		if r.Method != http.MethodGet || !ok {
			t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
		}
		io.WriteString(w, answer)
	})
}

func dockerTestHandler(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "d.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return socket
}

func dockerTestAnswers(details string) map[string]string {
	return map[string]string{
		"/containers/json?all=1":               fmt.Sprintf(`[{"Id":%q}]`, dockerTestA),
		"/containers/" + dockerTestA + "/json": details,
	}
}

func dockerTestLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	old := slog.Default()
	t.Cleanup(func() { slog.SetDefault(old) })
	log := &bytes.Buffer{}
	slog.SetDefault(slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return log
}

func dockerTestRead(t *testing.T, socket string) ([]model.Container, []string) {
	t.Helper()
	containers, warnings, err := dockerReadAll(t.Context(), engineDocker, socket)
	if err != nil {
		t.Fatal(err)
	}
	if containers == nil || warnings == nil {
		t.Error("nil slice would become null in JSON")
	}
	return containers, warnings
}

func TestDockerContainer(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	log := dockerTestLog(t)
	details, err := os.ReadFile("testdata/docker_inspect.json")
	if err != nil {
		t.Fatal(err)
	}
	containers, warnings := dockerTestRead(t, dockerTestServer(t, dockerTestAnswers(string(details))))

	want := []model.Container{{
		ID: dockerTestA, Name: "shop", Image: "node:20", State: "running", PID: 1234,
		StartedAt:  time.Date(2020, 1, 6, 9, 6, 59, 461876391, time.UTC),
		WorkingDir: "/app",
		Ports: []model.PublishedPort{
			{Proto: "tcp", HostAddress: "0.0.0.0", HostPort: 80, ContainerPort: 8080},
			{Proto: "tcp", HostAddress: "::", HostPort: 80, ContainerPort: 8080},
			{Proto: "udp", HostAddress: "127.0.0.1", HostPort: 5353, ContainerPort: 53},
		},
		Versions: map[string]string{"NODE_VERSION": "20.1.0", "REDIS_VERSION": "7[31m"},
	}}
	if !reflect.DeepEqual(containers, want) {
		t.Errorf("got  %+v\nwant %+v", containers, want)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings %q", warnings)
	}
	answer, _ := json.Marshal(containers)
	for _, secret := range []string{"hunter2", "DB_PASSWORD", "secret"} {
		if strings.Contains(string(answer)+log.String(), secret) {
			t.Errorf("%s left the collector", secret)
		}
	}
}

func TestDockerBrokenAnswerIsNotQuoted(t *testing.T) {
	for name, details := range map[string]string{
		"wrong type":  `{"Name":"/x","Config":{"Env":{"DB_PASSWORD":"hunter2"}}}`,
		"bad escape":  `{"Config":{"Env":["DB_PASSWORD=hunter2\q"]}}`,
		"number":      `{"State":{"Pid":"hunter2"}}`,
		"huge answer": `{"Config":{"Env":["DB_PASSWORD=hunter2` + strings.Repeat("x", dockerMaxContainer) + `"]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			log := dockerTestLog(t)
			containers, warnings := dockerTestRead(t, dockerTestServer(t, dockerTestAnswers(details)))
			if len(containers) != 0 || len(warnings) != 1 {
				t.Errorf("got %d containers, warnings %.200q", len(containers), warnings)
			}
			if log.Len() == 0 || strings.Contains(log.String()+strings.Join(warnings, ""), "hunter2") {
				t.Errorf("log %.300q, warnings %.300q", log, warnings)
			}
		})
	}
}

func TestDockerBadIDIsNeverRequested(t *testing.T) {
	bad := []string{"", "abc", strings.ToUpper(dockerTestA), dockerTestA + "\n", "../images/json?" + dockerTestA, dockerTestA[:59] + "/../x"}
	var list []map[string]string
	for _, id := range append(bad, dockerTestB) {
		list = append(list, map[string]string{"Id": id})
	}
	body, _ := json.Marshal(list)
	containers, warnings := dockerTestRead(t, dockerTestServer(t, map[string]string{
		"/containers/json?all=1":               string(body),
		"/containers/" + dockerTestB + "/json": `{"Name":"/ok"}`,
	}))
	if len(containers) != 1 || containers[0].Name != "ok" || len(warnings) != len(bad) {
		t.Errorf("got %+v, warnings %q", containers, warnings)
	}
}

func TestDockerSortedAndGoneContainer(t *testing.T) {
	gone := strings.Repeat("c", 64)
	socket := dockerTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.RequestURI {
		case "/containers/json?all=1":
			fmt.Fprintf(w, `[{"Id":%q},{"Id":%q},{"Id":%q}]`, dockerTestA, gone, dockerTestB)
		case "/containers/" + gone + "/json":
			http.Error(w, `{"message":"No such container"}`, http.StatusNotFound)
		case "/containers/" + dockerTestA + "/json":
			io.WriteString(w, `{"Name":"/zebra","NetworkSettings":{"Ports":{}}}`)
		default:
			io.WriteString(w, `{"Name":"/apple","State":null,"Config":{"Env":null},"NetworkSettings":{"Ports":null}}`)
		}
	})
	containers, warnings := dockerTestRead(t, socket)
	if len(containers) != 2 || containers[0].Name != "apple" || containers[1].Name != "zebra" || len(warnings) != 0 {
		t.Fatalf("got %+v, warnings %q", containers, warnings)
	}
	if containers[0].Ports == nil || containers[0].Versions == nil || !containers[0].StartedAt.IsZero() {
		t.Errorf("got %+v", containers[0])
	}
}

func TestDockerUnavailable(t *testing.T) {
	folder := t.TempDir()
	dead := filepath.Join(folder, "dead.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: dead})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false) // leaves a socket nobody listens on
	listener.Close()

	status := func(code int) string {
		return dockerTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/secret") // must not be followed
			w.WriteHeader(code)
			if r.RequestURI != "/containers/json?all=1" {
				t.Errorf("unexpected request %s", r.RequestURI)
			}
		})
	}
	const unreadable = "docker: could not read the container list"
	for name, c := range map[string]struct{ socket, want string }{
		"no socket":  {filepath.Join(folder, "none.sock"), "docker: not installed"},
		"refused":    {dead, "docker: not running"},
		"status 500": {status(500), unreadable},
		"status 404": {status(404), unreadable},
		"redirect":   {status(302), unreadable},
		"huge list": {dockerTestServer(t, map[string]string{
			"/containers/json?all=1": "[" + strings.Repeat(" ", dockerMaxList) + "]"}), unreadable},
	} {
		t.Run(name, func(t *testing.T) {
			dockerTestLog(t)
			containers, warnings := dockerTestRead(t, c.socket)
			if len(containers) != 0 || len(warnings) != 1 || warnings[0] != c.want {
				t.Errorf("got %+v, warnings %q", containers, warnings)
			}
		})
	}
}

func TestDockerInspectError(t *testing.T) {
	dockerTestLog(t)
	socket := dockerTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/containers/json?all=1" {
			fmt.Fprintf(w, `[{"Id":%q}]`, dockerTestA)
			return
		}
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	containers, warnings := dockerTestRead(t, socket)
	if len(containers) != 0 || len(warnings) != 1 {
		t.Errorf("got %+v, warnings %q", containers, warnings)
	}
}

func TestDockerHonoursContext(t *testing.T) {
	dockerTestLog(t)
	socket := dockerTestHandler(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := dockerReadAll(ctx, engineDocker, socket); err == nil {
		t.Error("no error after the deadline")
	}
}

func TestDockerUnusualValues(t *testing.T) {
	details := `{"Name":"/a\u001b[2Jb","Config":{"WorkingDir":"/srv/\u001b[2J"},"HostConfig":{"Privileged":true},
		"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"","HostPort":""}],"/udp":[{"HostPort":"5"}],"81/tcp":[{"HostPort":"99999"}]}}}`
	containers, warnings := dockerTestRead(t, dockerTestServer(t, dockerTestAnswers(details)))
	if len(containers) != 1 || len(warnings) != 2 {
		t.Fatalf("got %+v, warnings %q", containers, warnings)
	}
	got := containers[0]
	if got.Name != "a[2Jb" || got.WorkingDir != "" || !got.Privileged || len(got.Ports) != 0 {
		t.Errorf("got %+v", got)
	}
	if strings.Contains(strings.Join(warnings, ""), "\x1b") {
		t.Errorf("control character in warnings %q", warnings)
	}
}

func TestDockerPlainPath(t *testing.T) {
	for path, want := range map[string]bool{
		"": true, "/srv/my app": true, "/" + strings.Repeat("d", 100): true,
		"/" + strings.Repeat("d", dockerMaxPath): false, "/a\nb": false, "/a\u202eb": false, "/a\xff": false,
	} {
		if got := dockerPlainPath(path); got != want {
			t.Errorf("%.20q (%d bytes): got %v", path, len(path), got)
		}
	}
}

func TestDockerSocketMounted(t *testing.T) {
	for source, want := range map[string]bool{
		"/var/run/docker.sock": true, "/run/docker.sock": true, "/var/run": true, "/run/": true,
		"/": true, "/var/../run": true,
		"": false, "/run/docker.sock.d": false, "/run/dock": false, "/var/lib": false, "run": false, "/srv": false,
	} {
		mounts, _ := json.Marshal(map[string]any{"Mounts": []any{map[string]string{"Source": source}}})
		binds, _ := json.Marshal(map[string]any{"HostConfig": map[string]any{"Binds": []string{source + ":/x:ro"}}})
		for _, body := range [][]byte{mounts, binds} {
			var details dockerDetails
			if err := json.Unmarshal(body, &details); err != nil {
				t.Fatal(err)
			}
			if got := dockerHasSocket(details); got != want {
				t.Errorf("%s: got %v", body, got)
			}
		}
	}
}

// The answer has the form that compat/containers.go of Podman 5.3 writes.
func TestPodman(t *testing.T) {
	details, err := os.ReadFile("testdata/podman_inspect.json")
	if err != nil {
		t.Fatal(err)
	}
	podman := dockerTestServer(t, map[string]string{"/containers/json?all=1": fmt.Sprintf(`[{"Id":%q}]`, dockerTestB), "/containers/" + dockerTestB + "/json": string(details)})
	docker := dockerTestServer(t, dockerTestAnswers(`{"Name":"/web","State":{"Status":"running","Pid":7}}`))
	none := filepath.Join(t.TempDir(), "none")
	read := func(e containerEngines) ([]model.Container, []string) {
		t.Helper()
		containers, warnings, err := e.read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return containers, warnings
	}
	containers, warnings := read(containerEngines{none, podman, none, none})
	if len(containers) != 1 || len(warnings) != 0 { // and not that there is no Docker
		t.Fatalf("%+v %q", containers, warnings)
	}
	c := containers[0]
	if !c.Podman || c.Name != "api" || c.PID != 4242 || c.State != "running" || c.WorkingDir != "/app" || c.Versions["NODE_VERSION"] != "22.1.0" ||
		len(c.Versions) != 1 || len(c.Ports) != 1 || c.Ports[0].HostPort != 8080 || c.StartedAt.IsZero() {
		t.Errorf("%+v", c)
	}
	if containers, _ = read(containerEngines{docker, podman, none, none}); len(containers) != 2 || !containers[0].Podman || containers[1].Podman {
		t.Errorf("both: %+v", containers)
	}
	if containers, _ = read(containerEngines{docker, docker, none, none}); len(containers) != 1 || containers[0].Podman {
		t.Errorf("one daemon behind both sockets: %+v", containers)
	}
	if _, warnings = read(containerEngines{none, none, none, none}); !slices.Equal(warnings, []string{WarnDockerMissing}) {
		t.Errorf("neither: %q", warnings)
	}
	if _, warnings = read(containerEngines{none, none, "/bin/sh", none}); !slices.Equal(warnings, []string{WarnPodmanNotRunning}) {
		t.Errorf("no socket: %q", warnings)
	}
}
