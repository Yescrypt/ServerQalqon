package collector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	engineDocker = "docker"
	enginePodman = "podman" // its socket answers the same questions in the same form

	dockerTimeout      = 10 * time.Second // for one request
	dockerMaxList      = 16 << 20
	dockerMaxContainer = 4 << 20
	dockerMaxPath      = 4096 // PATH_MAX
)

// The warnings that mean "there are no containers" and not "some are missing".
const (
	WarnDockerMissing    = "docker: not installed"
	WarnDockerNotRunning = "docker: not running"
)

// The warnings about Podman. Without Podman on the server there is none, and
// with it there is no WarnDockerMissing: its containers are there or unknown.
const (
	WarnPodmanNotRunning = "podman: its socket is not active, its containers are not checked"
	// Only with the projects. It hides nothing that was known before.
	WarnPodmanRootless = "podman: containers of users other than root are not checked"
)

// containerEngines tells where the engines are, so that tests can use others.
type containerEngines struct {
	docker, podman string // sockets
	podmanProgram  string
	userRuntime    string // has a folder for every user who is logged in or has services
}

var hostEngines = containerEngines{"/var/run/docker.sock", "/run/podman/podman.sock", "/usr/bin/podman", "/run/user"}

// The errors are fixed texts: those of net/http and encoding/json can quote
// the answer, and the answer contains passwords from Env.
var (
	errDockerMissing    = errors.New(WarnDockerMissing)
	errDockerNotRunning = errors.New(WarnDockerNotRunning)
	errDockerRequest    = errors.New("docker: request failed")
	errDockerGone       = errors.New("docker: container is gone")
	errDockerTooLarge   = errors.New("docker: answer is too large")
	errDockerJSON       = errors.New("docker: answer is not understood")
)

var dockerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// read lists all containers of both engines, stopped ones too.
func (e containerEngines) read(ctx context.Context) ([]model.Container, []string, error) {
	containers, warnings, err := dockerReadAll(ctx, engineDocker, e.docker)
	if err != nil || !e.hasPodman() {
		return containers, warnings, err
	}
	warnings = slices.DeleteFunc(warnings, func(w string) bool { return w == WarnDockerMissing })
	more, problems, err := dockerReadAll(ctx, enginePodman, e.podman)
	for _, container := range more {
		// The package podman-docker makes docker.sock a link to the socket of Podman.
		if !slices.ContainsFunc(containers, func(known model.Container) bool { return known.ID == container.ID }) {
			containers = append(containers, container)
		}
	}
	slices.SortFunc(containers, compareContainers)
	return containers, append(warnings, problems...), err
}

func (e containerEngines) hasPodman() bool {
	_, socketErr := os.Lstat(e.podman)
	_, programErr := os.Lstat(e.podmanProgram)
	return socketErr == nil || programErr == nil
}

// hasRootless tells whether a user runs a Podman of his own. Without his folder
// in /run none of his containers can run.
func (e containerEngines) hasRootless() bool {
	found := false
	err := finishInTime(projectOpenTime, func() error { // he could mount a program there that blocks
		users, err := os.ReadDir(e.userRuntime)
		for _, user := range users {
			if _, err := os.Lstat(path.Join(e.userRuntime, user.Name(), "libpod")); err == nil && user.Name() != "0" {
				found = true
			}
		}
		return err
	})
	return errors.Is(err, errServicesStuck) || err == nil && found
}

func compareContainers(a, b model.Container) int {
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
}

func dockerReadAll(ctx context.Context, engine, socket string) ([]model.Container, []string, error) {
	containers, warnings := []model.Container{}, []string{}
	client := dockerClient(socket)
	defer client.CloseIdleConnections()

	ids, err := dockerList(ctx, client)
	if err != nil {
		return containers, append(warnings, dockerListWarning(engine, err)), ctx.Err()
	}
	for _, id := range ids {
		if !dockerID.MatchString(id) {
			warnings = append(warnings, engine+": skipped a container with an unexpected id")
			continue
		}
		container, problems, err := dockerInspect(ctx, client, engine, id)
		if ctx.Err() != nil {
			return containers, warnings, ctx.Err()
		}
		if errors.Is(err, errDockerGone) {
			continue // removed since we asked for the list
		}
		if err != nil {
			slog.Warn("cannot read container", "engine", engine, "id", id[:12], "error", err)
			warnings = append(warnings, engine+": could not read container "+id[:12])
			continue
		}
		containers = append(containers, container)
		warnings = append(warnings, problems...)
	}
	slices.SortFunc(containers, compareContainers)
	return containers, warnings, nil
}

func dockerListWarning(engine string, err error) string {
	if errors.Is(err, errDockerMissing) || errors.Is(err, errDockerNotRunning) {
		if engine == enginePodman {
			return WarnPodmanNotRunning
		}
		return err.Error()
	}
	slog.Warn("cannot list containers", "engine", engine, "error", err)
	return engine + ": could not read the container list"
}

// dockerClient talks to the unix socket and to nothing else. Its transport has
// no Proxy, so HTTP_PROXY from the environment is ignored.
func dockerClient(socket string) *http.Client {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}
	return &http.Client{
		Transport:     &http.Transport{DialContext: dial},
		Timeout:       dockerTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// dockerList returns the ids of all containers.
func dockerList(ctx context.Context, client *http.Client) ([]string, error) {
	var list []struct{ Id string }
	if err := dockerGet(ctx, client, "/containers/json?all=1", dockerMaxList, &list); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list))
	for _, entry := range list {
		ids = append(ids, entry.Id)
	}
	return ids, nil
}

// dockerGet is the only place that sends a request, and it can only send GET.
func dockerGet(ctx context.Context, client *http.Client, path string, limit int64, answer any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return errDockerRequest
	}
	response, err := client.Do(request)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errDockerMissing
	case errors.Is(err, syscall.ECONNREFUSED):
		return errDockerNotRunning
	case err != nil:
		return errDockerRequest
	}
	defer response.Body.Close()

	if response.StatusCode == http.StatusNotFound {
		return errDockerGone
	}
	if response.StatusCode != http.StatusOK {
		return errDockerRequest
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return errDockerRequest
	}
	if int64(len(body)) > limit {
		return errDockerTooLarge
	}
	if json.Unmarshal(body, answer) != nil {
		return errDockerJSON
	}
	return nil
}

// dockerDetails has only the fields we need from GET /containers/{id}/json.
// https://docs.docker.com/reference/api/engine/version/v1.52/
// Podman gives the same: https://docs.podman.io/en/latest/_static/api.html#tag/containers-(compat)
type dockerDetails struct {
	Name  string
	State struct {
		Status    string
		Pid       int
		StartedAt string
	}
	Config struct {
		Image      string
		WorkingDir string
		Env        dockerVersions
	}
	HostConfig struct {
		Privileged bool
		Binds      []string // "/host/path:/container/path:options"
	}
	Mounts []struct {
		Source string
	}
	NetworkSettings struct {
		// Key "8080/tcp". The value is null when the port is not published.
		Ports map[string][]dockerBinding
	}
}

type dockerBinding struct {
	HostIp   string
	HostPort string
}

// dockerVersions is Env without everything we may not keep. The filter sits in
// the decoder, so no other code ever holds the passwords that Env contains.
type dockerVersions map[string]string

func (v *dockerVersions) UnmarshalJSON(data []byte) error {
	var env []string
	if json.Unmarshal(data, &env) != nil {
		return errDockerJSON
	}
	*v = dockerVersions{}
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		switch name {
		case "NODE_VERSION", "PHP_VERSION", "PYTHON_VERSION", "NGINX_VERSION",
			"PG_VERSION", "PG_MAJOR", "MYSQL_VERSION", "MARIADB_VERSION", "REDIS_VERSION":
			(*v)[name] = model.CleanName(value)
		}
	}
	return nil
}

func dockerInspect(ctx context.Context, client *http.Client, engine, id string) (model.Container, []string, error) {
	var details dockerDetails
	if err := dockerGet(ctx, client, "/containers/"+id+"/json", dockerMaxContainer, &details); err != nil {
		return model.Container{}, nil, err
	}
	container := model.Container{
		ID:         id,
		Podman:     engine == enginePodman,
		Name:       model.CleanName(strings.TrimPrefix(details.Name, "/")),
		Image:      model.CleanName(details.Config.Image),
		State:      model.CleanName(details.State.Status),
		PID:        details.State.Pid,
		StartedAt:  dockerTime(details.State.StartedAt),
		WorkingDir: details.Config.WorkingDir,
		Privileged: details.HostConfig.Privileged,
		DockerSock: dockerHasSocket(details),
		Versions:   details.Config.Env,
	}
	if container.Versions == nil {
		container.Versions = map[string]string{}
	}

	var warnings []string
	if !dockerPlainPath(container.WorkingDir) {
		// This path will be opened later. A cleaned path is a different
		// folder, so no path is better than a wrong one.
		container.WorkingDir = ""
		warnings = append(warnings, engine+": unusual working folder in container "+container.Name)
	}
	ports, complete := dockerPorts(details.NetworkSettings.Ports)
	container.Ports = ports
	if !complete {
		warnings = append(warnings, engine+": could not read all ports of container "+container.Name)
	}
	return container, warnings, nil
}

// dockerPlainPath accepts long paths, unlike CleanName: they are real folders.
func dockerPlainPath(path string) bool {
	isHidden := func(r rune) bool { return !unicode.IsPrint(r) }
	return len(path) <= dockerMaxPath && utf8.ValidString(path) && !strings.ContainsFunc(path, isHidden)
}

// dockerTime returns the zero time, meaning unknown, for anything unexpected.
// Docker itself sends year 1 for a container that never started.
func dockerTime(text string) time.Time {
	started, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}
	}
	return started.UTC()
}

// dockerHasSocket tells whether the container can reach docker.sock. Mounting
// it read-only changes nothing: a socket can still be connected to.
func dockerHasSocket(details dockerDetails) bool {
	for _, mount := range details.Mounts {
		if dockerGivesSocket(mount.Source) {
			return true
		}
	}
	for _, bind := range details.HostConfig.Binds {
		source, _, _ := strings.Cut(bind, ":")
		if dockerGivesSocket(source) {
			return true
		}
	}
	return false
}

// dockerGivesSocket is also true for a parent folder, such as /run or /.
// shortcut: a source that is a symlink to such a folder is missed, resolve
// links here if that turns up in practice.
func dockerGivesSocket(source string) bool {
	if source == "" {
		return false // tmpfs
	}
	folder := strings.TrimSuffix(path.Clean(source), "/") + "/"
	return strings.HasPrefix("/var/run/docker.sock/", folder) ||
		strings.HasPrefix("/run/docker.sock/", folder)
}

// dockerPorts lists the ports published on the host. The second result is
// false when some entry was not understood.
func dockerPorts(published map[string][]dockerBinding) ([]model.PublishedPort, bool) {
	ports, complete := []model.PublishedPort{}, true
	for key, bindings := range published {
		number, proto, _ := strings.Cut(key, "/")
		for _, binding := range bindings {
			containerPort, err1 := strconv.ParseUint(number, 10, 16)
			hostPort, err2 := strconv.ParseUint(binding.HostPort, 10, 16)
			if err1 != nil || err2 != nil || hostPort == 0 {
				complete = false
				continue
			}
			ports = append(ports, model.PublishedPort{
				Proto:         model.CleanName(proto),
				HostAddress:   model.CleanName(binding.HostIp),
				HostPort:      int(hostPort),
				ContainerPort: int(containerPort),
			})
		}
	}
	// Go walks a map in random order, the answer should not change each time.
	slices.SortFunc(ports, func(a, b model.PublishedPort) int {
		return cmp.Or(cmp.Compare(a.HostPort, b.HostPort), cmp.Compare(a.Proto, b.Proto),
			cmp.Compare(a.HostAddress, b.HostAddress))
	})
	return ports, complete
}
