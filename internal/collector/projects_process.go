package collector

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	projectMaxCwdDepth = 40 // folders in the path of a working folder
	projectTicks       = 100
)

var projectProcessesTime = 15 * time.Second // for all processes

// projectPrograms tells the technology by the name of the program. The process
// name counts too: gunicorn is a script, its program is python.
var projectPrograms = []struct {
	stack string
	names *regexp.Regexp
}{
	{"node", regexp.MustCompile(`^(node|nodejs|bun)$`)},
	{"php", regexp.MustCompile(`^php(-fpm|-cgi)?[0-9.]*$`)},
	{"python", regexp.MustCompile(`^(python[0-9.]*|gunicorn|uvicorn|uwsgi|hypercorn|daphne|celery)$`)},
	{"ruby", regexp.MustCompile(`^(ruby[0-9.]*|puma|unicorn|sidekiq)$`)},
}

// projectSitePackages finds the environment in the path of a loaded library.
var projectSitePackages = regexp.MustCompile(`^(/.*?)/lib(?:64)?/python3\.[0-9]+/site-packages/`)

// projectProcess is a running program that may belong to a project.
type projectProcess struct {
	stack   string
	cwd     string // "" when it says nothing
	env     projectEnv
	started time.Time
	foreign bool // in a container that Docker does not know
}

// projectEnv is a Python environment and the user of the process that runs with
// it. The path is "" when it is not known.
type projectEnv struct{ path, uid string }

// projectProcesses is what the process list tells.
type projectProcesses struct {
	list     []projectProcess
	unplaced map[string]bool // technologies with a process that no project explains
	foreign  int
	complete bool
}

// projectReadProcesses finds the processes of the host that run node, php,
// python or ruby. containers are the ids of the containers that Docker knows.
func projectReadProcesses(ctx context.Context, procRoot string, host *projectSpace, containers []string) projectProcesses {
	known, err := servicesReadHost(procRoot)
	if err != nil {
		return projectProcesses{}
	}
	pids, err := procPIDs(procRoot)
	if err != nil {
		return projectProcesses{}
	}
	all := projectProcesses{complete: true, unplaced: map[string]bool{}}
	boot := projectBootTime(procRoot)
	stuck, started := 0, time.Now()
	for _, pid := range pids {
		if ctx.Err() != nil || stuck >= servicesMaxStuck || time.Since(started) > projectProcessesTime {
			all.complete = false
			break
		}
		var process projectProcess
		err := finishInTime(servicesProcessTime, func() (err error) {
			process, err = projectExamine(procRoot, pid, known, host, boot, containers)
			return err
		})
		switch {
		case errors.Is(err, errServicesStuck):
			all.complete = false
			stuck++
		case err != nil:
			all.complete = all.complete && procGone(err)
		case process.foreign:
			all.foreign++
		case process.cwd != "" && process.cwd != "/":
			all.list = append(all.list, process)
		case process.stack != "": // a systemd service without WorkingDirectory runs in "/"
			all.unplaced[process.stack] = true
		}
	}
	return all
}

// projectExamine returns an empty result for all other programs.
func projectExamine(procRoot string, pid int, known servicesHost, host *projectSpace, boot time.Time, containers []string) (projectProcess, error) {
	process, err := procOpen(procRoot, pid)
	if err != nil {
		return projectProcess{}, err
	}
	defer process.close()
	exe, err := process.dir.Readlink("exe")
	if err != nil {
		return projectProcess{}, err // also kernel threads, which have no program file
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	comm, err := process.name()
	found := projectProcess{stack: projectStack(path.Base(exe), comm)}
	if err != nil || found.stack == "" {
		return projectProcess{}, err
	}
	cgroup, err := process.cgroup()
	if err != nil {
		return projectProcess{}, err
	}
	onHost, err := known.runs(process, cgroup)
	if err != nil {
		return projectProcess{}, err
	}
	if !onHost {
		for _, id := range containers {
			if strings.Contains(cgroup, id) {
				return projectProcess{}, nil
			}
		}
		return projectProcess{foreign: true}, nil
	}
	if found.env.uid, err = projectUID(process); err != nil {
		return projectProcess{}, err
	}
	if found.cwd, err = projectWorkingFolder(procRoot, process, known, host); err != nil {
		return projectProcess{}, err
	}
	found.started = projectStarted(process, boot)
	if found.stack == "python" {
		found.env.path = projectEnvironment(process, exe, host)
	}
	return found, nil
}

// projectUID returns the user of a process. The owner of /proc/PID is not used:
// it is root for every process that asks the kernel to be hidden from others.
func projectUID(process procProcess) (string, error) {
	status, err := process.readSmall("status")
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(status) {
		if text, ok := strings.CutPrefix(line, "Uid:"); ok {
			// Real, effective, saved and file system user. A program that has
			// more than one is not trusted as any of them.
			ids := strings.Fields(text)
			if len(ids) == 4 && ids[0] == ids[1] && ids[1] == ids[2] && ids[2] == ids[3] {
				return ids[0], nil
			}
			return "several", nil
		}
	}
	return "", errors.New("status has no user")
}

func projectStack(names ...string) string {
	for _, name := range names {
		for _, program := range projectPrograms {
			if program.names.MatchString(name) {
				return program.stack
			}
		}
	}
	return ""
}

// projectWorkingFolder returns the path as it is on the host.
func projectWorkingFolder(procRoot string, process procProcess, known servicesHost, host *projectSpace) (string, error) {
	// Only the text: the folder may be on a file system that blocks us.
	text, err := process.dir.Readlink("cwd")
	if err != nil {
		return "", err
	}
	// A deploy often replaces the whole folder. The old process still belongs to
	// the project there, and it is the one that needs a restart.
	cwd, deleted := strings.CutSuffix(text, " (deleted)")
	if !path.IsAbs(cwd) || strings.Count(cwd, "/") > projectMaxCwdDepth {
		return "", errors.New("unusual working folder")
	}
	mount, err := process.namespace("mnt")
	if err != nil || mount == known.mount || deleted || cwd == "/" || host.check(cwd) != nil {
		return cwd, err
	}
	// A service with its own mounts (PrivateTmp, BindPaths) can have another
	// folder under the same path.
	dir, err := host.open(cwd)
	if err != nil {
		return "", errProjectChanged
	}
	defer dir.Close()
	ours, ourErr := dir.Stat(".")
	theirs, theirErr := os.Stat(filepath.Join(procRoot, strconv.Itoa(process.pid), "cwd"))
	if ourErr != nil || theirErr != nil || !os.SameFile(ours, theirs) {
		return "", errProjectChanged
	}
	return cwd, nil
}

// projectBootTime returns the zero time when it is not known.
func projectBootTime(procRoot string) time.Time {
	content, err := os.ReadFile(filepath.Join(procRoot, "stat"))
	if err != nil {
		return time.Time{}
	}
	for line := range strings.Lines(string(content)) {
		if text, ok := strings.CutPrefix(line, "btime "); ok {
			if seconds, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64); err == nil {
				return time.Unix(seconds, 0).UTC()
			}
		}
	}
	return time.Time{}
}

func projectStarted(process procProcess, boot time.Time) time.Time {
	stat, err := process.readSmall("stat")
	ticks, ok := projectStartTicks(stat)
	if err != nil || !ok || boot.IsZero() {
		return time.Time{}
	}
	// The kernel shows this in hundredths of a second on every platform we build for.
	return boot.Add(time.Duration(ticks) * (time.Second / projectTicks))
}

// projectStartTicks returns field 22 of /proc/PID/stat. Fields are counted from
// the last ")", because the process chooses its name and may put anything in it.
func projectStartTicks(stat string) (int64, bool) {
	end := strings.LastIndex(stat, ")")
	fields := strings.Fields(stat[end+1:]) // the first one is field 3
	if end < 0 || len(fields) < 20 {
		return 0, false
	}
	ticks, err := strconv.ParseInt(fields[19], 10, 64)
	const century = 100 * 366 * 24 * 3600 * projectTicks // more would overflow a Duration
	return ticks, err == nil && ticks >= 0 && ticks < century
}

// projectEnvironment finds the Python environment that a process uses.
//
// The program itself seldom tells: venv/bin/python is a symlink, and the kernel
// shows where it leads, /usr/bin/python3. The command line would tell, but we
// never read it, as it may contain passwords. So the loaded libraries come first.
func projectEnvironment(process procProcess, exe string, host *projectSpace) string {
	if env := projectMappedEnvironment(process); env != "" {
		return env
	}
	env := path.Dir(path.Dir(exe)) // of .../bin/python
	dir, err := host.open(env)
	if err != nil {
		return ""
	}
	defer dir.Close()
	if host.has(dir, env, "pyvenv.cfg", "conda-meta/history") {
		return env
	}
	return ""
}

// projectMappedEnvironment returns the folder whose site-packages the process
// has loaded a library from, or "". It is the first by name when there are
// several, as their order in memory is random.
//
// shortcut: an application without a single compiled package is not found this
// way, its versions then come from the project's lock file or stay unknown.
func projectMappedEnvironment(process procProcess) string {
	file, err := process.dir.Open("maps")
	if err != nil {
		return ""
	}
	defer file.Close()
	env := ""
	lines := bufio.NewScanner(io.LimitReader(file, servicesMaxMaps))
	for lines.Scan() {
		if !strings.Contains(lines.Text(), "/site-packages/") {
			continue
		}
		fields := strings.SplitN(lines.Text(), " ", 6) // the path may contain spaces
		if len(fields) < 6 {
			continue
		}
		match := projectSitePackages.FindStringSubmatch(strings.TrimLeft(fields[5], " "))
		// Packages in /usr belong to the system and are checked with it.
		if match != nil && match[1] != "/usr" && (env == "" || match[1] < env) {
			env = match[1]
		}
	}
	return env
}
