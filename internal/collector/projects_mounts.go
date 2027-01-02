package collector

import (
	"bufio"
	"errors"
	"io"
	"path"
	"strconv"
	"strings"
)

// Enough for tens of thousands of mounts. Without the whole list we would not
// know which folders are dangerous.
const (
	projectMaxMountinfo = 32 << 20
	projectMaxMountLine = 256 << 10
)

// projectLocalDisks are the file systems we read. Everything else is left
// alone: a dead network disk or a hostile FUSE program blocks even lstat for
// ever, and proc, sysfs and the like contain no projects. An unknown type is
// better reported as not read than tried out.
var projectLocalDisks = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "bcachefs": true,
	"f2fs": true, "jfs": true, "reiserfs": true, "overlay": true, "aufs": true, "ecryptfs": true,
	"tmpfs": true, "devtmpfs": true, "ramfs": true, "vfat": true, "exfat": true, "ntfs3": true, "squashfs": true, "erofs": true,
}

type projectMount struct {
	id, parent int
	device     string // "259:2"
	root       string // the folder of the device that is mounted, "/" unless it is a bind mount
	point      string // where it is mounted
	kind       string // "ext4", "nfs4", "fuse.sshfs"
}

type projectMountKey struct {
	parent int
	point  string
}

// projectMounts answers questions about paths from /proc/PID/mountinfo alone,
// without touching the disk.
type projectMounts struct {
	root  projectMount
	above map[projectMountKey]projectMount // by the mount it was mounted on
}

// projectLocation is the same for one folder in all places where it can be
// seen: bind mounts and containers show a part of the same device.
type projectLocation struct{ device, path string }

func projectReadMounts(process procProcess) (projectMounts, error) {
	file, err := process.dir.Open("mountinfo")
	if err != nil {
		return projectMounts{}, err
	}
	defer file.Close()
	return projectParseMounts(file)
}

func projectParseMounts(source io.Reader) (projectMounts, error) {
	limited := &io.LimitedReader{R: source, N: projectMaxMountinfo}
	lines := bufio.NewScanner(limited)
	lines.Buffer(nil, projectMaxMountLine)
	mounts := projectMounts{above: map[projectMountKey]projectMount{}}
	isRoot := map[int]bool{} // everything mounted on "/", one on top of the other
	var roots []projectMount
	for lines.Scan() {
		mount, ok := projectParseMount(lines.Text())
		if !ok {
			return projectMounts{}, errors.New("mountinfo is not understood")
		}
		mounts.above[projectMountKey{mount.parent, mount.point}] = mount
		if mount.point == "/" {
			isRoot[mount.id] = true
			roots = append(roots, mount)
		}
	}
	if err := lines.Err(); err != nil {
		return projectMounts{}, err
	}
	if limited.N <= 0 {
		return projectMounts{}, errors.New("mountinfo is too long")
	}
	for _, mount := range roots {
		if mount.parent == mount.id || !isRoot[mount.parent] {
			mounts.root = mount
			return mounts, nil
		}
	}
	return projectMounts{}, errors.New("mountinfo has no root")
}

// The kernel writes these characters as octal numbers.
var projectMountText = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\043`, "#", `\134`, `\`)

// projectParseMount reads one line:
//
//	36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw
//
// The number of fields before "-" varies.
func projectParseMount(line string) (projectMount, bool) {
	before, after, found := strings.Cut(line, " - ")
	fields := strings.Split(before, " ") // the kernel does not escape other kinds of space
	if !found || len(fields) < 6 {
		return projectMount{}, false
	}
	id, idErr := strconv.Atoi(fields[0])
	parent, parentErr := strconv.Atoi(fields[1])
	kind, _, _ := strings.Cut(after, " ")
	return projectMount{
		id: id, parent: parent, device: fields[2],
		root: projectMountText.Replace(fields[3]), point: projectMountText.Replace(fields[4]), kind: kind,
	}, idErr == nil && parentErr == nil
}

// find follows a clean absolute path from "/" and returns the mount it ends
// in. unread is the type of the first file system on the way that we do not
// read, or "". The way matters: reaching a local disk mounted below a dead
// network disk would block as well.
func (m projectMounts) find(name string) (mount projectMount, unread string) {
	mount = m.root
	for end := 1; ; {
		// One folder can have several mounts on top of each other. The bound is
		// for a list that changed while the kernel printed it.
		for range 100 {
			next, ok := m.above[projectMountKey{mount.id, name[:end]}]
			if !ok || next.id == mount.id {
				break
			}
			mount = next
		}
		if unread == "" && !projectLocalDisks[mount.kind] {
			unread = mount.kind
		}
		if end == len(name) {
			return mount, unread
		}
		if end > 1 {
			end++ // over the slash
		}
		if slash := strings.IndexByte(name[end:], '/'); slash >= 0 {
			end += slash
		} else {
			end = len(name)
		}
	}
}

func (m projectMounts) locate(name string) projectLocation {
	mount, _ := m.find(name)
	inside := strings.TrimPrefix(name, strings.TrimSuffix(mount.point, "/"))
	return projectLocation{mount.device, path.Join("/", mount.root, inside)}
}

// projectInside tells whether name is folder or something below it.
func projectInside(name, folder string) bool {
	return name == folder || strings.HasPrefix(name, strings.TrimSuffix(folder, "/")+"/")
}
