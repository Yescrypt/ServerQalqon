package collector

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"golang.org/x/sys/unix"
)

// projectTestHost is a fake server: a /proc whose PID 1 has its root in a
// temporary folder, a config.toml and a Docker socket.
type projectTestHost struct {
	t                   *testing.T
	proc, root          string
	config              string
	docker              string
	podman, userRuntime string
	containers          map[string]string // answers of Docker by id
	unchecked           []string          // of the last read, as "container:path"
}

var projectTestID = strings.Repeat("c", 64)

func projectTestNew(t *testing.T, processes ...procTestProcess) *projectTestHost {
	t.Helper()
	h := &projectTestHost{t: t, proc: procTestTree(t, processes...), root: t.TempDir(),
		config: filepath.Join(t.TempDir(), "config.toml"), containers: map[string]string{}}
	procTestLink(t, h.root, filepath.Join(h.proc, "1/root"))
	h.mounts(1, "")
	h.settings("")
	procTestFile(t, filepath.Join(h.proc, "stat"), "cpu 1 2\nbtime 1000000\nprocesses 5\n")
	h.docker = dockerTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/containers/json?all=1" {
			list := []map[string]string{}
			for id := range h.containers {
				list = append(list, map[string]string{"Id": id})
			}
			_ = json.NewEncoder(w).Encode(list)
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.RequestURI, "/containers/"), "/json")
		_, _ = io.WriteString(w, h.containers[id])
	})
	return h
}

func (h *projectTestHost) settings(text string) { procTestFile(h.t, h.config, text) }

func (h *projectTestHost) mounts(pid int, more string) {
	device := fmt.Sprintf("10 1 0:%d / / rw - overlay overlay rw\n", 100+pid)
	if pid == 1 {
		device = projectTestRoot
	}
	procTestFile(h.t, filepath.Join(h.proc, strconv.Itoa(pid), "mountinfo"), device+more)
}

// project creates a Node project with one installed package, named after it.
func (h *projectTestHost) project(folder string) { projectTestNode(h.t, filepath.Join(h.root, folder)) }

func projectTestNode(t *testing.T, folder string) {
	t.Helper()
	procTestFile(t, filepath.Join(folder, "package.json"), "{}")
	procTestFile(t, filepath.Join(folder, "node_modules/.package-lock.json"),
		`{"lockfileVersion":3,"packages":{"node_modules/dep":{"version":"1.0.0"}}}`)
}

func projectTestPHP(t *testing.T, folder string) {
	t.Helper()
	procTestFile(t, filepath.Join(folder, "composer.json"), "{}")
	procTestFile(t, filepath.Join(folder, "composer.lock"), `{"packages":[{"name":"a/b","version":"1.0"}]}`)
}

func projectTestPython(t *testing.T, env string, names ...string) {
	t.Helper()
	for _, name := range names {
		procTestFile(t, filepath.Join(env, "lib/python3.12/site-packages", name+"-1.0.dist-info/METADATA"),
			"Name: "+name+"\nVersion: 1.0\n\n")
	}
}

// process adds the working folder and the start time to a process of the tree.
func (h *projectTestHost) process(pid int, cwd string, ticks int) {
	dir := filepath.Join(h.proc, strconv.Itoa(pid))
	procTestLink(h.t, cwd, filepath.Join(dir, "cwd"))
	procTestFile(h.t, filepath.Join(dir, "stat"), fmt.Sprintf("%d (a) S 1) S%s %d 0", pid, strings.Repeat(" 0", 18), ticks))
}

// container adds a running container and returns its file tree.
func (h *projectTestHost) container(id, name, workingDir string, pid int) string {
	root := h.t.TempDir()
	procTestLink(h.t, root, filepath.Join(h.proc, strconv.Itoa(pid), "root"))
	h.mounts(pid, "")
	h.containers[id] = fmt.Sprintf(`{"Name":"/%s","State":{"Status":"running","Pid":%d,"StartedAt":"2026-01-02T03:04:05Z"},
		"Config":{"WorkingDir":%q,"Env":["NODE_VERSION=20"]}}`, name, pid, workingDir)
	return root
}

func projectTestContainerProcess(pid int, id string) procTestProcess {
	return procTestProcess{pid: pid, comm: "node", exe: "/usr/local/bin/node", mountNS: "mnt:[9]", pidNS: "pid:[9]",
		cgroup: "/system.slice/docker-" + id + ".scope"}
}

// engines: no Podman, unless the test sets one.
func (h *projectTestHost) engines() containerEngines {
	none := filepath.Join(h.root, "none")
	return containerEngines{h.docker, cmp.Or(h.podman, none), none, cmp.Or(h.userRuntime, none)}
}

func (h *projectTestHost) read() ([]model.Project, []string) {
	h.t.Helper()
	projects, unchecked, warnings, err := readProjects(h.t.Context(), h.proc, h.config, h.engines())
	if err != nil {
		h.t.Fatal(err)
	}
	h.unchecked = []string{}
	for _, place := range unchecked {
		h.unchecked = append(h.unchecked, place.Container+":"+place.Path)
	}
	if projects == nil || warnings == nil {
		h.t.Error("nil would become null in JSON")
	}
	return projects, warnings
}

func projectTestPaths(projects []model.Project) []string {
	paths := []string{}
	for _, p := range projects {
		paths = append(paths, p.Path)
	}
	slices.Sort(paths)
	return paths
}

// expect compares the paths found and the number of warnings.
func (h *projectTestHost) expect(warnings int, paths ...string) []model.Project {
	h.t.Helper()
	projects, got := h.read()
	if !slices.Equal(projectTestPaths(projects), paths) || len(got) != warnings {
		h.t.Errorf("got %q, warnings %q\nwant %q and %d warnings", projectTestPaths(projects), got, paths, warnings)
	}
	return projects
}

func projectTestSet[T any](t *testing.T, variable *T, value T) {
	old := *variable
	t.Cleanup(func() { *variable = old })
	*variable = value
}

func TestProjectsSources(t *testing.T) {
	h := projectTestNew(t,
		procTestProcess{pid: 20, comm: "MainThread", exe: "/usr/bin/node", cgroup: "/a.service"},
		procTestProcess{pid: 21, comm: "bash", exe: "/usr/bin/bash", cgroup: "/a.service"})
	h.process(20, "/data/app/dist/server", 500)
	h.process(21, "/data/other", 500)
	for _, folder := range []string{"/data/app", "/data/other", "/var/www/a", "/srv/b", "/opt/c", "/home/u/d", "/root/e", "/mnt/f/g"} {
		h.project(folder)
	}
	h.settings("[projects]\npaths = [\"/mnt/f\", \"/mnt/none\"]\n")
	projects := h.expect(1, "/data/app", "/home/u/d", "/mnt/f/g", "/opt/c", "/root/e", "/srv/b", "/var/www/a")
	for _, p := range projects {
		want := "no"
		if p.Path == "/data/app" {
			want = "yes"
		}
		if p.Running != want || p.Name != path.Base(p.Path) || p.Stack != "node" || len(p.Packages) != 1 || p.ManifestAt.IsZero() {
			t.Errorf("got %+v", p)
		}
	}
}

func TestProjectsSameFolderOnce(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"})
	h.process(20, "/srv/shop", 1)
	h.project("/srv/shop")
	h.project("/var/www/bind") // stands for the same folder, see the mount
	procTestLink(t, "/srv/shop", filepath.Join(h.root, "home/u/link"))
	h.mounts(1, "11 10 8:1 /srv/shop /var/www/bind rw - ext4 /dev/sda1 rw\n")
	h.settings("[projects]\npaths = [\"/srv/shop/\", \"/home/u/link\"]\n")
	h.expect(0, "/srv/shop")
}

func TestProjectsWalkBorders(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"})
	h.process(20, "/data/x/node_modules/dep/bin", 1) // belongs to x, not to dep
	h.project("/data/x")
	procTestFile(t, filepath.Join(h.root, "data/x/node_modules/dep/package.json"), "{}")
	h.project("/srv/mono")
	h.project("/srv/mono/apps/web")
	h.project("/srv/1/2/3/4/5")
	h.project("/srv/1/2/3/4/5/6")
	for _, folder := range []string{".git", ".cache", ".npm", ".cargo", "lost+found", "node_modules"} {
		h.project("/srv/" + folder + "/x")
	}
	h.project("/srv/mono/vendor/x") // a dependency of mono
	h.project("/srv/vendor/x")      // just a folder with this name
	procTestFile(t, filepath.Join(h.root, "srv/myenv/pyvenv.cfg"), "")
	h.project("/srv/myenv/share/x")
	h.expect(0, "/data/x", "/srv/1/2/3/4/5", "/srv/mono", "/srv/mono/apps/web", "/srv/vendor/x")
}

func TestProjectsExclude(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID),
		procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"})
	h.process(20, "/home/u/private/app", 1)
	h.project("/home/u/private/app")
	h.project("/home/u/private2")
	h.project("/data/www/secret")
	h.project("/srv/part")
	procTestLink(t, "/data/www", filepath.Join(h.root, "var/www"))
	// The container shows a folder below an excluded one under another path.
	root := h.container(projectTestID, "dev", "/app", 50)
	projectTestNode(t, filepath.Join(root, "app"))
	h.mounts(50, "11 10 8:1 /home/u/private/app /app rw - ext4 /dev/sda1 rw\n")
	h.settings("[projects]\nexclude = [\"/home/u/private\", \"/var/www/secret/\", \"/srv/part/node_modules\"]\n")
	projects, warnings := h.read()
	if got := projectTestPaths(projects); !slices.Equal(got, []string{"/home/u/private2"}) {
		t.Errorf("got %q", got)
	}
	// srv/part cannot be read without the excluded part.
	if len(warnings) != 1 || !strings.Contains(warnings[0], "part: not read, a part of it is excluded") {
		t.Errorf("warnings %q", warnings)
	}
}

func TestProjectsBrokenConfig(t *testing.T) {
	h := projectTestNew(t)
	h.project("/srv/a")
	h.settings("[projects]\nexclude = [\"/srv\"\n")
	if projects := h.expect(1); len(projects) != 0 {
		t.Error("scanned without knowing what is excluded")
	}
}

func TestProjectsUnreadFileSystems(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/user.slice/user-1000.slice/a.scope"})
	h.process(20, "/home/u/fuse/app", 1)
	h.project("/home/u/fuse/app")
	h.project("/srv/nfs/app")
	h.project("/srv/ok")
	h.project("/srv/modules")
	h.mounts(1, `11 10 0:40 / /home/u/fuse rw - fuse.x x rw
12 10 0:41 / /srv/nfs rw - nfs4 x rw
13 10 0:42 / /srv/modules/node_modules rw - cifs x rw
14 10 0:43 / /srv/file rw - nfs4 x rw
`)
	// A file needs no opening, so only a warning shows that not even lstat was
	// tried on the mount.
	procTestFile(t, filepath.Join(h.root, "srv/file"), "")
	// For the process, the folder in the home, the two NFS mounts and the modules.
	h.expect(5, "/srv/ok")

	h.mounts(1, "11 10 0:40 / / rw - nfs4 x rw\n")
	h.expect(1)
}

func TestProjectsHostileFiles(t *testing.T) {
	h := projectTestNew(t)
	h.project("/etc/secret")
	h.project("/srv/good")
	dir := func(name string) string { return filepath.Join(h.root, "srv", name) }
	procTestFile(t, dir("loop/x"), "")
	procTestLink(t, "..", dir("loop/up"))
	procTestLink(t, "self", dir("loop/self"))
	procTestLink(t, "/etc/secret", dir("outside"))
	procTestFile(t, dir("fifo/x"), "")
	procTestFile(t, dir("links/x"), "")
	if err := syscall.Mkfifo(dir("fifo/package.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(dir("just-a-fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	procTestLink(t, "/etc/secret/package.json", dir("links/package.json"))
	procTestLink(t, "/etc/secret/node_modules", dir("links/node_modules"))
	h.settings("[projects]\npaths = [\"/srv/loop/self\"]\n")

	projects, _ := h.read()
	if got := projectTestPaths(projects); !slices.Equal(got, []string{"/srv/fifo", "/srv/good", "/srv/links"}) {
		t.Errorf("got %q", got)
	}
	for _, p := range projects {
		if p.Name != "good" && len(p.Packages) != 0 {
			t.Errorf("%s: read packages through a link: %v", p.Name, p.Packages)
		}
	}
}

func TestProjectsUnusualPath(t *testing.T) {
	h := projectTestNew(t)
	h.project("/srv/a\x1b[2J\nb")
	h.project("/srv/a\x1b[2Jb")
	projects := h.expect(2, "", "")
	if len(projects) == 2 && (projects[0].ID == projects[1].ID || projects[0].Name != "a[2Jb") {
		t.Errorf("got %+v", projects)
	}
}

func TestProjectsTwoStacks(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"},
		procTestProcess{pid: 21, comm: "php-fpm8.3", exe: "/usr/sbin/php-fpm8.3", cgroup: "/b.service"})
	h.process(20, "/srv/laravel", 1)
	h.process(21, "/srv/laravel", 1)
	h.project("/srv/laravel")
	projectTestPHP(t, filepath.Join(h.root, "srv/laravel"))
	projects := h.expect(0, "/srv/laravel", "/srv/laravel")
	if len(projects) != 2 || projects[0].ID == projects[1].ID {
		t.Fatalf("got %+v", projects)
	}
	for _, p := range projects {
		if p.Stack == "node" && p.Running != "yes" || p.Stack == "php" && (p.Running != "unknown" || !p.StartedAt.IsZero()) {
			t.Errorf("got %+v", p)
		}
	}
}

func TestProjectsRunning(t *testing.T) {
	node := procTestProcess{comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"}
	first, second := node, node
	first.pid, second.pid = 20, 21
	h := projectTestNew(t, first, second)
	h.project("/srv/mono")
	h.project("/srv/mono/web")
	h.process(20, "/srv/mono/web/dist", 900)
	h.process(21, "/srv/mono/web (deleted)", 250) // from before the last deploy
	for _, p := range h.expect(0, "/srv/mono", "/srv/mono/web") {
		want, started := "no", time.Time{}
		if p.Name == "web" {
			want, started = "yes", time.Unix(1000002, 5e8).UTC()
		}
		if p.Running != want || !p.StartedAt.Equal(started) {
			t.Errorf("%s: %s since %v, want %s since %v", p.Path, p.Running, p.StartedAt, want, started)
		}
	}

	// When a process cannot be checked, "no" would be a guess.
	procTestForbid(t, filepath.Join(h.proc, "20/comm"))
	for _, p := range h.expect(1, "/srv/mono", "/srv/mono/web") {
		if p.Name == "mono" && p.Running != "unknown" {
			t.Errorf("got %q", p.Running)
		}
	}
}

// A program in a folder that only marks modules belongs to the project above.
func TestProjectsRunningInMarkedFolder(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"})
	h.project("/data/app")
	procTestFile(t, filepath.Join(h.root, "data/app/server/package.json"), `{"type":"module"}`)
	h.process(20, "/data/app/server", 1)
	if projects := h.expect(0, "/data/app"); len(projects) == 1 && projects[0].Running != "yes" {
		t.Errorf("got %+v", projects[0])
	}
	// With another marker the folder is a project of its own.
	procTestFile(t, filepath.Join(h.root, "data/app/server/requirements.txt"), "flask\n")
	h.expect(2, "/data/app/server")
}

func TestProjectsLimits(t *testing.T) {
	h := projectTestNew(t)
	for i := range 300 {
		h.project(fmt.Sprintf("/home/evil/%d", i))
	}
	for _, folder := range []string{"/srv/a", "/srv/b", "/srv/c", "/root/d", "/mnt/deep/1/2/e"} {
		h.project(folder)
	}
	h.settings("[projects]\npaths = [\"/mnt\"]\n")
	want := []string{"/mnt/deep/1/2/e", "/root/d", "/srv/a", "/srv/b", "/srv/c"}
	check := func(limit string) {
		t.Helper()
		projects, warnings := h.read()
		got := projectTestPaths(projects)
		for _, folder := range want {
			if !slices.Contains(got, folder) {
				t.Errorf("%s: %s was crowded out", limit, folder)
			}
		}
		if len(got) >= 305 || len(warnings) == 0 || !strings.Contains(warnings[0], limit) {
			t.Errorf("%s: %d projects, warnings %q", limit, len(got), warnings)
		}
	}
	t.Run("projects", func(t *testing.T) {
		projectTestSet(t, &projectMaxCount, 20)
		check("limit of 20 projects")
	})
	t.Run("packages", func(t *testing.T) {
		projectTestSet(t, &projectMaxPackages, 20)
		check("limit of 20 packages")
	})
	t.Run("bytes", func(t *testing.T) {
		projectTestSet(t, &projectMaxBytes, 20*projectPackageJSON)
		check("too many projects or packages")
	})
	t.Run("entries", func(t *testing.T) {
		for i := range 3000 {
			procTestFile(t, filepath.Join(h.root, "home/evil/files", strconv.Itoa(i)), "")
		}
		projectTestSet(t, &projectMaxEntries, 1500)
		check("limit of 1500 files and folders")
	})
	t.Run("time", func(t *testing.T) {
		projectTestSet(t, &projectsTime, time.Nanosecond)
		if projects, warnings := h.read(); len(projects) != 0 || !strings.Contains(strings.Join(warnings, " "), "time limit") {
			t.Errorf("got %d projects, %q", len(projects), warnings)
		}
	})
}

func TestProjectsWarningLimit(t *testing.T) {
	h := projectTestNew(t)
	for i := range projectMaxWarnings + 7 {
		h.project(fmt.Sprintf("/srv/\x01%d", i))
	}
	_, warnings := h.read()
	if len(warnings) != projectMaxWarnings+1 || warnings[projectMaxWarnings] != "projects: and 7 more warnings" {
		t.Errorf("got %d, the last is %q", len(warnings), warnings[len(warnings)-1])
	}
}

func TestProjectsReleases(t *testing.T) {
	h := projectTestNew(t)
	h.project("/var/www/shop/releases/11")
	h.project("/var/www/shop/releases/12/web")
	current := filepath.Join(h.root, "var/www/shop/current")
	procTestLink(t, "releases/12", current)
	// A user must not be able to rename somebody else's project.
	procTestLink(t, "/var/www/shop/releases/12", filepath.Join(h.root, "home/evil/a"))
	before := h.expect(0, "/var/www/shop/current/web", "/var/www/shop/releases/11")

	h.project("/var/www/shop/releases/13/web")
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	procTestLink(t, "/var/www/shop/releases/13", current)
	after := h.expect(0, "/var/www/shop/current/web", "/var/www/shop/releases/11", "/var/www/shop/releases/12/web")
	if len(before) != 2 || len(after) != 3 || before[0].ID != after[0].ID {
		t.Errorf("the ID changed with a deploy\nbefore %+v\nafter  %+v", before, after)
	}
	if name := projectFolderName("/var/www/shop/current"); name != "shop" {
		t.Errorf("name %q", name)
	}
}

func TestProjectsContainer(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	root := h.container(projectTestID, "shop", "/app", 50)
	projectTestNode(t, filepath.Join(root, "srv/app"))
	procTestLink(t, "/srv/app", filepath.Join(root, "app")) // absolute: os.Root alone refuses it
	projectTestPHP(t, filepath.Join(root, "var/www/html"))
	h.containers[strings.Repeat("d", 64)] = `{"Name":"/old","State":{"Status":"exited","Pid":0}}`

	projects := h.expect(1, "/srv/app", "/var/www/html")
	if len(projects) != 2 {
		t.Fatal(projects)
	}
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	node, php := projects[0], projects[1]
	if node.Name != "shop" || node.ContainerID != projectTestID || node.Running != "yes" || !node.StartedAt.Equal(started) {
		t.Errorf("node: %+v", node)
	}
	if php.Stack != "php" || php.Running != "unknown" || !php.StartedAt.IsZero() {
		t.Errorf("php: %+v", php)
	}

	// The next deploy: the same name, another ID and process.
	next := strings.Repeat("e", 64)
	delete(h.containers, projectTestID)
	if err := os.RemoveAll(filepath.Join(h.proc, "50")); err != nil {
		t.Fatal(err)
	}
	procTestAdd(t, h.proc, projectTestContainerProcess(60, next))
	projectTestNode(t, filepath.Join(h.container(next, "shop", "/srv/app", 60), "srv/app"))
	if again := h.expect(1, "/srv/app"); len(again) != 1 || again[0].ID != node.ID || again[0].ContainerID != next {
		t.Errorf("got %+v", again)
	}
}

func TestProjectsContainerReusedPID(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 50, comm: "sh", exe: "/bin/sh", cgroup: "/user.slice/user-1000.slice/a.scope"})
	projectTestNode(t, filepath.Join(h.container(projectTestID, "shop", "/app", 50), "app"))
	h.expect(1)
}

func TestProjectsContainerEscape(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	h.project("/etc/secret")
	root := h.container(projectTestID, "evil", "/app", 50)
	up := strings.Repeat("../", 30)
	procTestLink(t, up+strings.TrimPrefix(h.root, "/")+"/etc/secret", filepath.Join(root, "app"))
	procTestLink(t, h.root+"/etc/secret", filepath.Join(root, "srv"))
	h.expect(1) // no project in the container
}

func TestProjectsContainerBindMount(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	h.project("/home/u/shop")
	root := h.container(projectTestID, "shop", "/app", 50)
	projectTestNode(t, filepath.Join(root, "app"))
	h.mounts(50, "11 10 8:1 /home/u/shop /app rw - ext4 /dev/sda1 rw\n")
	projects := h.expect(0, "/app")
	if len(projects) == 1 && (projects[0].Running != "yes" || projects[0].ContainerID == "") {
		t.Errorf("got %+v", projects[0])
	}
}

func TestProjectsContainerPython(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	root := h.container(projectTestID, "api", "", 50)
	projectTestPython(t, filepath.Join(root, "usr/local"), "pip", "setuptools")
	h.expect(1) // nothing but the tools of the image

	projectTestPython(t, filepath.Join(root, "usr/local"), "flask")
	projects := h.expect(0, "/usr/local")
	if len(projects) == 1 && (len(projects[0].Packages) != 3 || projects[0].Running != "yes") {
		t.Errorf("got %+v", projects[0])
	}

	procTestFile(t, filepath.Join(root, "app/requirements.txt"), "flask\n")
	projects = h.expect(0, "/app")
	if len(projects) == 1 && (len(projects[0].Packages) != 3 || projects[0].Source != model.SourceInstalled) {
		t.Errorf("got %+v", projects[0])
	}
}

func TestProjectsContainerHangs(t *testing.T) {
	projectTestSet(t, &projectOpenTime, 200*time.Millisecond)
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	h.project("/srv/a")
	h.container(projectTestID, "shop", "/app", 50)
	fifo := filepath.Join(h.proc, "50/mountinfo")
	if err := os.Remove(fifo); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // let the lost goroutine end
		if writer, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			writer.Close()
		}
	})
	h.expect(1, "/srv/a")
}

func TestProjectsPythonEnvironment(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "gunicorn", exe: "/usr/bin/python3.12", cgroup: "/a.service",
		maps: servicesTestMap("r--p", "/home/u/.envs/api/lib/python3.12/site-packages/_x.so") +
			servicesTestMap("r-xp", "/usr/lib/python3.12/site-packages/_y.so")})
	h.process(20, "/srv/api/src", 1)
	procTestFile(t, filepath.Join(h.root, "srv/api/requirements.txt"), "flask\n")
	projectTestPython(t, filepath.Join(h.root, "home/u/.envs/api"), "flask")
	projects := h.expect(0, "/srv/api")
	if len(projects) == 1 && (projects[0].Source != model.SourceInstalled || len(projects[0].Packages) != 1 || projects[0].Running != "yes") {
		t.Errorf("got %+v", projects[0])
	}

	procTestFile(t, filepath.Join(h.root, "srv/api/poetry.lock"), "")
	if projects := h.expect(0, "/srv/api"); len(projects) == 1 && (projects[0].Manager != "poetry" || len(projects[0].Packages) != 1) {
		t.Errorf("got %+v", projects[0])
	}

	// The project's own environment wins.
	procTestFile(t, filepath.Join(h.root, "srv/api/venv/pyvenv.cfg"), "")
	projectTestPython(t, filepath.Join(h.root, "srv/api/venv"), "django", "celery")
	if projects := h.expect(0, "/srv/api"); len(projects) == 1 && len(projects[0].Packages) != 2 {
		t.Errorf("got %+v", projects[0])
	}
}

func TestProjectsForeignContainer(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, strings.Repeat("f", 64)))
	h.process(50, "/app", 1)
	h.project("/app") // the same path on the host is another folder
	h.expect(1)
}

func TestProjectsServiceWithOwnMounts(t *testing.T) {
	service := procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service", mountNS: "mnt:[2]"}
	h := projectTestNew(t, service)
	// Here the fake server's root is the real one, so that the link of the
	// process and the path on the host can lead to the same folder.
	app := filepath.Join(h.root, "app")
	root := filepath.Join(h.proc, "1/root")
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	procTestLink(t, "/", root)
	h.settings(fmt.Sprintf("[projects]\nexclude = [\"/home\", \"/srv\", \"/opt\", \"/root\", \"/var/www\"]\npaths = [%q]\n", app))
	projectTestNode(t, app)
	h.process(20, app, 1)
	if projects := h.expect(0, app); len(projects) == 1 && projects[0].Running != "yes" {
		t.Errorf("got %+v", projects[0])
	}
	// The process sees another folder under the path.
	other := t.TempDir()
	h2 := projectTestNew(t, service)
	h2.project(other)
	h2.process(20, other, 1)
	h2.expect(1)
}

// The owner of a folder exchanges it with a link again and again.
func TestProjectOpenChildRace(t *testing.T) {
	base := t.TempDir()
	in := func(name string) string { return filepath.Join(base, name) }
	procTestFile(t, in("secret/here"), "")
	procTestFile(t, in("folder/x"), "")
	procTestLink(t, "secret", in("link"))
	dir, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, step := range [][2]string{{"folder", "a"}, {"link", "folder"}, {"folder", "link"}, {"a", "folder"}} {
				_ = os.Rename(in(step[0]), in(step[1]))
			}
		}
	}()
	for range 100_000 {
		child, err := projectOpenChild(dir, "folder")
		if err != nil {
			continue
		}
		_, err = child.Lstat("here")
		child.Close()
		if err == nil {
			t.Error("followed the link")
			break
		}
	}
	close(stop)
	<-stopped
}

func TestProjectSpaceOpenRefusesLinks(t *testing.T) {
	h := projectTestNew(t)
	h.project("/data/secret/x")
	procTestLink(t, "secret", filepath.Join(h.root, "data/link"))
	space, err := projectOpenHost(h.proc)
	if err != nil {
		t.Fatal(err)
	}
	defer space.root.Close()
	for name, want := range map[string]bool{"/data/secret/x": true, "/": true, "/data/link/x": false, "/data/link": false} {
		dir, err := space.open(name)
		if (err == nil) != want {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil {
			dir.Close()
		}
	}
	if real, err := space.resolve("/data/link/../link/x"); err != nil || real != "/data/secret/x" {
		t.Errorf("resolve: %q, %v", real, err)
	}
}

func TestProjectStartTicks(t *testing.T) {
	rest := " S" + strings.Repeat(" 1", 18) + " 4711 99"
	for stat, want := range map[string]int64{
		"20 (node)" + rest: 4711, "20 (a) S 1 (b c))" + rest: 4711, "20 (new\nline) )" + rest: 4711,
		"": -1, "20 (node)": -1, "20 (node) S 1 2": -1,
		"20 (node) S" + strings.Repeat(" 1", 18) + " 99999999999999999999": -1,
		"20 (node) S" + strings.Repeat(" 1", 18) + " -5":                   -1,
	} {
		ticks, ok := projectStartTicks(stat)
		if ok != (want >= 0) || ok && ticks != want {
			t.Errorf("%q: got %d, %v", stat, ticks, ok)
		}
	}
}

func TestProjectStack(t *testing.T) {
	for name, want := range map[string]string{
		"node": "node", "nodejs": "node", "php": "php", "php8.3": "php", "php-fpm8.3": "php", "php-fpm": "php",
		"python3.12": "python", "gunicorn": "python", "uvicorn": "python", "node_exporter": "", "pythonista": "", "bash": "",
	} {
		if got := projectStack(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	if projectStack("python3.12", "gunicorn") != "python" || projectStack("node", "PM2 v5.3: God") != "node" {
		t.Error("the program should count besides the process name")
	}
}

// A process that fits no project may be running any of them, for example a
// systemd service without WorkingDirectory. "no" would be a guess.
func TestProjectsRunningUnknown(t *testing.T) {
	for cwd, want := range map[string]string{"/": "unknown", "/var/lib/other": "unknown", "/srv/web": "no"} {
		h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"})
		h.project("/srv/web")
		h.project("/srv/shop")
		h.process(20, cwd, 1)
		for _, p := range h.expect(0, "/srv/shop", "/srv/web") {
			if p.Name == "shop" && p.Running != want {
				t.Errorf("process in %s: shop is %q, want %q", cwd, p.Running, want)
			}
		}
	}
}

// Any user can start a process in a folder that they may enter, and must not
// be able to say which packages the project there has.
func TestProjectsForeignEnvironment(t *testing.T) {
	for uid, trusted := range map[string]bool{"0": true, "4242": false} {
		h := projectTestNew(t, procTestProcess{pid: 20, comm: "python3", exe: "/usr/bin/python3.12", cgroup: "/a.service", uid: uid,
			maps: servicesTestMap("r--p", "/home/evil/x/lib/python3.12/site-packages/_x.so")})
		h.process(20, "/srv/api", 1)
		procTestFile(t, filepath.Join(h.root, "srv/api/requirements.txt"), "flask==1.0\n")
		projectTestPython(t, filepath.Join(h.root, "home/evil/x"), "flask", "other")
		want, warnings := model.SourceLock, 1
		if trusted {
			want, warnings = model.SourceInstalled, 0
		}
		if projects := h.expect(warnings, "/srv/api"); len(projects) == 1 && projects[0].Source != want {
			t.Errorf("user %s: got %+v", uid, projects[0])
		}
	}
}

func TestProjectUID(t *testing.T) {
	for status, want := range map[string]string{
		"Name:\tx\nUid:\t1000\t1000\t1000\t1000\n": "1000",
		"Name:\tx\nUid:\t1000\t0\t0\t0\n":          "several",
		"Name:\tx\n":                               "",
	} {
		proc := procTestTree(t)
		procTestFile(t, filepath.Join(proc, "1/status"), status)
		process, err := procOpen(proc, 1)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := projectUID(process); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: got %q, %v", status, got, err)
		}
		process.close()
	}
}

// Code that is mounted into a container can have other packages there.
func TestProjectsSameFolderOtherPackages(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID),
		procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service", uid: "4242"})
	h.process(20, "/srv/shop", 1)
	h.project("/srv/shop")
	root := h.container(projectTestID, "shop", "/app", 50)
	procTestFile(t, filepath.Join(root, "app/package.json"), "{}")
	procTestFile(t, filepath.Join(root, "app/node_modules/.package-lock.json"),
		`{"packages":{"node_modules/dep":{"version":"0.1.0"}}}`)
	h.mounts(50, "11 10 8:1 /srv/shop /app rw - ext4 /dev/sda1 rw\n")
	h.expect(0, "/app", "/srv/shop")

	// Without installed packages the folder on the host is only the source code.
	if err := os.RemoveAll(filepath.Join(h.root, "srv/shop/node_modules")); err != nil {
		t.Fatal(err)
	}
	procTestFile(t, filepath.Join(h.root, "srv/shop/package-lock.json"), `{"packages":{"node_modules/dep":{"version":"0.2.0"}}}`)
	h.expect(0, "/app", "/srv/shop") // a process runs there, so it may matter
}

func TestProjectsSourceOfContainer(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	procTestFile(t, filepath.Join(h.root, "srv/shop/package.json"), "{}")
	procTestFile(t, filepath.Join(h.root, "srv/shop/package-lock.json"), `{"packages":{"node_modules/dep":{"version":"0.2.0"}}}`)
	projectTestNode(t, filepath.Join(h.container(projectTestID, "shop", "/app", 50), "app"))
	h.mounts(50, "11 10 8:1 /srv/shop /app rw - ext4 /dev/sda1 rw\n")
	h.expect(0, "/app")
}

func TestProjectsContainerPythonBesideNode(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	root := h.container(projectTestID, "api", "/app", 50)
	projectTestNode(t, filepath.Join(root, "app"))
	projectTestPython(t, filepath.Join(root, "usr/local"), "flask")
	h.expect(0, "/app", "/usr/local")
}

// One site with many files must not hide its neighbours.
func TestProjectsNeighbours(t *testing.T) {
	projectTestSet(t, &projectMaxEntries, 5*projectTurnEntries)
	h := projectTestNew(t)
	for _, base := range []string{"/var/www", "/srv", "/opt", "/mnt/data"} {
		h.project(base + "/shop/web")
	}
	for i := range 40 { // 4000 files
		for j := range 100 {
			for _, base := range []string{"srv", "mnt/data"} {
				procTestFile(t, filepath.Join(h.root, base, "evil", strconv.Itoa(i), strconv.Itoa(j)), "")
			}
		}
	}
	h.settings("[projects]\npaths = [\"/mnt/data\"]\n")
	h.expect(1, "/mnt/data/shop/web", "/opt/shop/web", "/srv/shop/web", "/var/www/shop/web")
}

func TestProjectsUnusualFolders(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"},
		procTestProcess{pid: 21, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"})
	h.process(20, "/data/vendor/shop/vendor/dep", 1)
	h.project("/data/vendor/shop")
	h.project("/data/vendor/shop/vendor/dep")
	procTestFile(t, filepath.Join(h.root, "srv/pyvenv.cfg"), "") // an environment made in the wrong folder
	h.project("/srv/shop")
	h.project("/srv/lib/x")
	h.process(21, "/srv/shop", 1)
	h.expect(0, "/data/vendor/shop", "/srv/shop")
}

func TestProjectsLinkToMountInside(t *testing.T) {
	h := projectTestNew(t)
	h.project("/srv/a")
	if err := os.Rename(filepath.Join(h.root, "srv/a/node_modules"), filepath.Join(h.root, "srv/a/mnt")); err != nil {
		t.Fatal(err)
	}
	procTestLink(t, "./mnt", filepath.Join(h.root, "srv/a/node_modules"))
	h.expect(0, "/srv/a")
	// U+00A0 looks like a space, and the kernel prints it as it is.
	h.mounts(1, "11 10 0:40 / /srv/a/mnt rw - fuse.x x rw\n12 10 0:41 / /srv/b\u00a0c rw - fuse.x x rw\n")
	h.project("/srv/b\u00a0c")
	h.expect(3) // both mounts in the walk, and the project
}

// The owner of a folder puts a FIFO in its place, which would block for ever.
func TestProjectOpenChildFIFO(t *testing.T) {
	base := t.TempDir()
	folder, spare := filepath.Join(base, "folder"), filepath.Join(base, "spare")
	procTestFile(t, filepath.Join(folder, "x"), "")
	if err := syscall.Mkfifo(spare, 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				_ = unix.Renameat2(unix.AT_FDCWD, folder, unix.AT_FDCWD, spare, unix.RENAME_EXCHANGE)
			}
		}
	}()
	err = finishInTime(20*time.Second, func() error {
		for range 20_000 {
			if child, err := projectOpenChild(dir, "folder"); err == nil {
				child.Close()
			}
		}
		return nil
	})
	close(stop)
	<-stopped
	if err != nil {
		t.Error("opening blocked: ", err)
	}
}

// It is not known whether PHP runs in a folder, so nothing may be left out.
func TestProjectsSourceOfPHP(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	projectTestPHP(t, filepath.Join(h.root, "srv/blog"))
	app := filepath.Join(h.container(projectTestID, "tools", "/app", 50), "app")
	procTestFile(t, filepath.Join(app, "vendor/composer/installed.json"), `{"packages":[{"name":"a/b","version":"2.0"}]}`)
	procTestFile(t, filepath.Join(app, "composer.json"), "{}")
	h.mounts(50, "11 10 8:1 /srv/blog /app rw - ext4 /dev/sda1 rw\n")
	h.expect(0, "/app", "/srv/blog")
}

func TestProjectsContainerEnvironmentIsProject(t *testing.T) {
	process := projectTestContainerProcess(50, projectTestID)
	process.maps = servicesTestMap("r--p", "/app/lib/python3.12/site-packages/_x.so")
	h := projectTestNew(t, process)
	app := filepath.Join(h.container(projectTestID, "api", "/app", 50), "app")
	projectTestNode(t, app)
	projectTestPython(t, app, "flask")
	if projects := h.expect(0, "/app", "/app"); len(projects) == 2 && projects[0].Stack == projects[1].Stack {
		t.Errorf("got %+v", projects)
	}
}

func TestProjectsInstalledProgram(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"})
	h.process(20, "/usr/lib/node_modules/n8n/node_modules/dep", 1)
	h.project("/usr/lib/node_modules/n8n")
	h.project("/usr/lib/node_modules/n8n/node_modules/dep")
	if projects := h.expect(0, "/usr/lib/node_modules/n8n"); len(projects) == 1 && projects[0].Running != "yes" {
		t.Errorf("got %+v", projects[0])
	}
}

func TestProjectsWarningsOfOthers(t *testing.T) {
	h := projectTestNew(t)
	for i := range 2 * projectMaxWarnings {
		h.project(fmt.Sprintf("/home/evil/\x01%d", i))
	}
	procTestFile(t, filepath.Join(h.root, "srv/shop/package.json"), "{}")
	_, warnings := h.read()
	if !slices.ContainsFunc(warnings, func(w string) bool { return strings.HasPrefix(w, "projects: shop: ") }) {
		t.Errorf("the warning about shop is hidden: %q", warnings)
	}
	if want := fmt.Sprintf("projects: and %d more warnings", 2*projectMaxWarnings-projectOwnWarnings); warnings[len(warnings)-1] != want {
		t.Errorf("got %q, want %q", warnings[len(warnings)-1], want)
	}
}

func TestProjectsWarningsWithForeignProcesses(t *testing.T) {
	var processes []procTestProcess
	for i := range 2 * projectOwnWarnings {
		processes = append(processes, procTestProcess{pid: 20 + i, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service", uid: "4242"})
	}
	h := projectTestNew(t, processes...)
	for i, process := range processes {
		folder := fmt.Sprintf("/data/evil/%d", i)
		if i == 0 {
			folder = "/srv/shop"
		}
		h.process(process.pid, folder, 1)
		procTestFile(t, filepath.Join(h.root, folder, "package.json"), "{}")
	}
	_, warnings := h.read()
	if !slices.ContainsFunc(warnings, func(w string) bool { return strings.HasPrefix(w, "projects: shop: ") }) {
		t.Errorf("the warning about shop is hidden: %q", warnings)
	}
}

// In /tmp anybody may put a file. It must not hide the folders of the others.
func TestMarkerOfAStranger(t *testing.T) {
	info, err := os.Stat("/tmp")
	owner, ok := projectOwner(info, err)
	if !ok || owner != 0 || os.Getuid() == 0 {
		t.Skip("needs a /tmp of root and a user that is not root")
	}
	file, err := os.CreateTemp("/tmp", "pyvenv.cfg")
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	defer os.Remove(file.Name())
	check := func(folder string) bool {
		dir, err := os.OpenRoot(folder)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		return (&projectSpace{}).ownerHas(dir, folder, filepath.Base(file.Name()))
	}
	if check("/tmp") {
		t.Error("the file of a stranger counts")
	}
	own := t.TempDir()
	procTestFile(t, filepath.Join(own, filepath.Base(file.Name())), "")
	if !check(own) {
		t.Error("the file of the owner does not count")
	}
}

// A folder of the host is the same project with and without its container.
func TestProjectsBindMountKeepsItsID(t *testing.T) {
	second := strings.Repeat("d", 64)
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID), projectTestContainerProcess(51, second))
	h.project("/srv/shop")
	h.project("/srv/other")
	app := filepath.Join(h.container(projectTestID, "shop", "/app", 50), "app")
	projectTestNode(t, app)
	h.mounts(50, "11 10 8:1 /srv/shop /app rw - ext4 /dev/sda1 rw\n")
	projectTestNode(t, filepath.Join(h.container(second, "image", "/srv/shop", 51), "srv/shop")) // the same path inside an image
	ids := func() map[string]string {
		t.Helper()
		all := map[string]string{}
		projects, _ := h.read()
		for _, p := range projects {
			if all[p.ID] != "" {
				t.Errorf("two projects have one ID: %+v", p)
			}
			all[p.ID] = p.ContainerID + p.Path
		}
		return all
	}
	shop, other := projectID("host", "", "/srv/shop", "node"), projectID("host", "", "/srv/other", "node")
	image := projectID("docker", "image", "/srv/shop", "node")
	running := ids()
	if len(running) != 3 || running[shop] != projectTestID+"/app" || running[other] != "/srv/other" || running[image] != second+"/srv/shop" {
		t.Errorf("running: %v", running)
	}

	// Other packages in the container: two projects, and the host keeps its ID.
	lock := filepath.Join(app, "node_modules/.package-lock.json")
	procTestFile(t, lock, `{"lockfileVersion":3,"packages":{"node_modules/dep":{"version":"2.0.0"}}}`)
	if both := ids(); len(both) != 4 || both[shop] != "/srv/shop" || both[projectID("docker", "shop", "/app", "node")] == "" {
		t.Errorf("other packages: %v", both)
	}

	h.containers[projectTestID] = `{"Name":"/shop","State":{"Status":"exited","Pid":0}}`
	if stopped := ids(); len(stopped) != 3 || stopped[shop] != "/srv/shop" || stopped[image] == "" {
		t.Errorf("stopped: %v", stopped)
	}
}

func TestProjectsPodman(t *testing.T) {
	second := strings.Repeat("d", 64)
	pod := projectTestContainerProcess(51, second)
	pod.cgroup = "/machine.slice/libpod-" + second + ".scope/container"
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID), pod)
	projectTestNode(t, filepath.Join(h.container(projectTestID, "web", "/app", 50), "app"))
	projectTestNode(t, filepath.Join(h.container(second, "web", "/app", 51), "app"))
	h.podman = dockerTestServer(t, map[string]string{"/containers/json?all=1": `[{"Id":"` + second + `"}]`, "/containers/" + second + "/json": h.containers[second]})
	delete(h.containers, second)
	projects, warnings := h.missed()
	if len(projects) != 2 || len(warnings) != 0 || projects[0].ID != projectID("docker", "web", "/app", "node") || projects[1].ID != projectID("podman", "web", "/app", "node") {
		t.Errorf("%+v %q", projects, warnings)
	}

	h.userRuntime = t.TempDir()
	procTestFile(t, filepath.Join(h.userRuntime, "0/libpod/x"), "") // root has the other one
	procTestFile(t, filepath.Join(h.userRuntime, "1000/bus"), "")
	if _, warnings := h.missed(); len(warnings) != 0 {
		t.Errorf("no rootless Podman: %q", warnings)
	}
	procTestFile(t, filepath.Join(h.userRuntime, "1000/libpod/tmp/pause.pid"), "")
	if _, warnings := h.missed(); !slices.Equal(warnings, []string{WarnPodmanRootless}) {
		t.Errorf("rootless: %q", warnings)
	}
	h.userRuntime, h.podman = "", filepath.Join(t.TempDir(), "gone.sock")
	procTestFile(t, filepath.Join(h.root, "none"), "") // the program is there, its socket is not
	if _, warnings := h.missed("*:/"); !slices.Contains(warnings, WarnPodmanNotRunning) {
		t.Errorf("without a socket: %q", warnings)
	}
}
