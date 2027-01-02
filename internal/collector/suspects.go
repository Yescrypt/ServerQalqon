package collector

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"golang.org/x/sys/unix"
)

// suspectAge: a site may start a shell for a moment, for example to shrink a
// picture, and container engines start themselves from memory.
const suspectAge = 2 * time.Minute

var suspectFolders = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

// suspectTools run from there on a healthy server: "go run" and "go test", and
// AppImage. Only people who have logged in use them, so the name alone is no
// excuse for a program of a web server.
var suspectTools = []string{"/tmp/go-build", "/tmp/.mount_"}

// suspectWebUnit: PHP of a distribution is "php8.4-fpm", of others "php84-php-fpm".
var suspectWebUnit = regexp.MustCompile(`^(php.*-fpm|apache2|httpd|nginx|caddy|lighttpd)(@.*)?\.service$`)

// suspect notes a program from a folder for temporary files, where a web server
// can write, and a shell that a web server has started and that stays.
func (s *shellScan) suspect(process procProcess, exe string, isShell bool) error {
	kind := suspectByPath(exe)
	if kind != "" && suspectTool(exe) {
		cgroup, err := process.cgroup()
		if err != nil {
			return err
		}
		if strings.Contains(cgroup, "/user.slice/") {
			return nil
		}
	}
	if kind == "" && isShell {
		cgroup, err := process.cgroup()
		if err != nil {
			return err
		}
		if suspectWebUnit.MatchString(servicesUnit(cgroup)) {
			kind = model.SuspectWebShell
		}
	}
	if kind == "" {
		return nil
	}
	if kind == model.SuspectWebShell || strings.HasPrefix(exe, "/memfd:") {
		stat, err := process.readSmall("stat")
		if err != nil {
			return err
		}
		ticks, ok := projectStartTicks(stat)
		if !ok || s.sinceBoot == 0 {
			return errors.New("the age of a process is not known")
		}
		if s.sinceBoot-time.Duration(ticks)*(time.Second/projectTicks) < suspectAge {
			return nil
		}
	}
	owner, err := portsDescribe(process)
	if err != nil {
		return err
	}
	who := kind + "\n" + owner.user + "\n" + owner.unit
	if s.perSuspect[who]++; s.perSuspect[who] <= shellsPerUser {
		s.suspects = append(s.suspects, model.Suspect{Kind: kind, User: owner.user, Unit: owner.unit,
			Process: model.CleanName(path.Base(exe)), PID: process.pid})
	}
	return nil
}

func suspectTool(exe string) bool {
	return slices.ContainsFunc(suspectTools, func(tool string) bool { return strings.HasPrefix(exe, tool) })
}

func suspectByPath(exe string) string {
	for _, folder := range append([]string{"/memfd:"}, suspectFolders...) {
		if strings.HasPrefix(exe, folder) {
			return model.SuspectTmp
		}
	}
	return ""
}

// sinceBoot is the clock that the start times in /proc count with. It is 0 when
// it is not known. /proc/uptime is not used: LXC shows another one there.
func sinceBoot() time.Duration {
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &now) != nil {
		return 0
	}
	return time.Duration(now.Nano())
}
