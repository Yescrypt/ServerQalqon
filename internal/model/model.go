// Package model holds the types that several packages share.
// The collector fills them, the client decodes them on the bot side, so the
// JSON names here are the protocol between the two processes.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// Package is one installed dependency of a project.
type Package struct {
	Ecosystem string `json:"ecosystem"` // "npm", "Packagist", "PyPI": the names that OSV uses
	Name      string `json:"name"`
	Version   string `json:"version"`
	Dev       bool   `json:"dev"` // only needed for development
	// Uncomparable: a version like "dev-main" that cannot be called older or
	// newer than another. It must be shown as "unknown", not as safe.
	Uncomparable bool `json:"uncomparable"`
	// Indirect: the project does not ask for it itself, another package brought
	// it. False can also mean that this is not known.
	Indirect bool `json:"indirect"`
}

// Where the versions of a project were read from.
const (
	SourceInstalled = "installed" // the packages on the disk
	SourceLock      = "lock"      // a lock file: the disk may hold something else
	SourceNone      = ""          // versions are unknown
)

// Project is one application on the server. A folder with two technologies
// (Laravel and npm) gives two projects.
type Project struct {
	ID          string    `json:"id"`           // stable hash of the location
	Name        string    `json:"name"`         // folder or container name, shown to the user
	Path        string    `json:"path"`         // full path, inside the container when there is one
	ContainerID string    `json:"container_id"` // empty when not in Docker
	Stack       string    `json:"stack"`        // "node", "php", "python"
	Manager     string    `json:"manager"`      // "npm", "pnpm", "yarn", "composer", "pip", "poetry", "uv", or "" when not clear
	Source      string    `json:"source"`
	Packages    []Package `json:"packages"`
	Running     string    `json:"running"`     // "yes", "no", "unknown"
	StartedAt   time.Time `json:"started_at"`  // zero when unknown
	ManifestAt  time.Time `json:"manifest_at"` // when the installed packages last changed
	// Incomplete: some packages may be missing in the list, so a package that
	// is not there may still be installed.
	Incomplete bool `json:"incomplete"`
	// OnlyRunning: found only because a process runs there. When the process
	// stops, the project is not in the list any more, but it still exists.
	OnlyRunning bool `json:"only_running"`
	// Owner is the user ID that the folder belongs to. He can invent any number
	// of projects, and that must not hide those of others.
	Owner string `json:"owner"`
}

// EveryContainer in Unchecked.Container stands for all containers, but not for
// the host. Docker does not allow this name for a real one.
const EveryContainer = "*"

// Unchecked is a place that the search for projects did not see completely. A
// project that was there before may still exist. Path has the form of
// Project.Path. A project whose Path is empty can be in any place of its
// container or of the host.
type Unchecked struct {
	Container string `json:"container"` // name, empty for the host, or EveryContainer
	Path      string `json:"path"`      // with everything below it, "/" for all
}

// Severity tells how urgent a finding is.
type Severity string

const (
	Red    Severity = "red"
	Yellow Severity = "yellow"
	Grey   Severity = "grey"
)

// Rank makes severities comparable: a higher one is more urgent.
func (s Severity) Rank() int {
	switch s {
	case Red:
		return 3
	case Yellow:
		return 2
	case Grey:
		return 1
	}
	return 0
}

// KindPackage is the Kind of a finding about a package.
const KindPackage = "package"

// Finding is one problem that the owner can solve. All vulnerabilities of one
// package in one project are one finding.
type Finding struct {
	Fingerprint string    `json:"fingerprint"` // same problem -> same value on every scan
	Kind        string    `json:"kind"`
	Severity    Severity  `json:"severity"`
	ProjectID   string    `json:"project_id"`
	Subject     string    `json:"subject"`    // package, port or file name
	Current     string    `json:"current"`    // several versions are separated by ", "
	Target      string    `json:"target"`     // recommended version, may be empty
	BreakRisk   string    `json:"break_risk"` // "low", "medium", "high", ""
	Reasons     []string  `json:"reasons"`    // rule codes, the most important first
	VulnIDs     []string  `json:"vuln_ids"`
	Port        int       `json:"port,omitempty"`   // of a finding about a port
	Names       []string  `json:"names,omitempty"`  // packages or units that it is about, may be shortened
	EndsAt      time.Time `json:"ends_at,omitzero"` // end of support
	// Unsure: a source did not answer, so it may be worse. The store then keeps
	// an older, higher severity.
	Unsure bool `json:"-"`

	// Where the project is, to tell whether that place was checked later.
	ProjectName string `json:"project_name"`
	Container   string `json:"container"`    // name, empty for the host
	Path        string `json:"path"`         // empty when it cannot be shown
	OnlyRunning bool   `json:"only_running"` // see Project
	Stack       string `json:"stack"`        // see Project
	Manager     string `json:"manager"`      // see Project
	// Owner is the user ID behind a project or behind a port that was opened in
	// a user's session. It is empty for the server itself.
	Owner string `json:"owner,omitempty"`
	// What the most urgent vulnerabilities are about. Summary is the English
	// text of the database, for when no CWE is known.
	CWEs    []string `json:"cwes,omitempty"`
	Summary string   `json:"summary,omitempty"`
	// Fixes has one entry for every version in Current.
	Fixes []Fix `json:"fixes"`
}

// ByUser tells that an ordinary user can make up such a finding, as often as he
// likes.
func (f Finding) ByUser() bool { return f.ProjectID != "" || f.Owner != "" }

// Fix is the recommendation for one installed version.
type Fix struct {
	Current   string    `json:"current"`
	Target    string    `json:"target"` // empty: see Notes
	BreakRisk string    `json:"break_risk"`
	WaitUntil time.Time `json:"wait_until"` // zero: the target can be installed now
	Notes     []string  `json:"notes"`      // codes about the target, e.g. "no_fix"
}

// Fingerprint does not contain versions or vulnerability IDs: a new CVE in the
// same package must not look like a new problem.
func Fingerprint(kind, projectID, subject string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + projectID + "\x00" + subject))
	return hex.EncodeToString(sum[:])
}

// Port is one listening socket on the host.
type Port struct {
	Proto   string `json:"proto"` // "tcp", "tcp6", "udp", "udp6"
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process"` // empty when the owner was not found
	PID     int    `json:"pid"`     // 0 when the owner was not found
	User    string `json:"user"`
	Unit    string `json:"unit"` // systemd unit, "user-1000.slice" for a user's session, or empty
}

// ClosedPort is a port that the owner has closed for the outside.
type ClosedPort struct {
	Port  int    `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"` // "tcp" or "udp"
}

// SSHConfig is the configuration that sshd really uses.
type SSHConfig struct {
	Installed bool `json:"installed"`
	// Known is false when sshd could not tell its settings. The other
	// fields then mean nothing and must be shown as "unknown", not as safe.
	Known bool  `json:"known"`
	Ports []int `json:"ports"`
	// Values as sshd prints them, e.g. "yes", "no", "prohibit-password".
	PasswordAuthentication       string `json:"password_authentication"`
	KbdInteractiveAuthentication string `json:"kbd_interactive_authentication"`
	PermitRootLogin              string `json:"permit_root_login"`
	PermitEmptyPasswords         string `json:"permit_empty_passwords"`
	PubkeyAuthentication         string `json:"pubkey_authentication"`
	// HasMatch: a Match block may change these values for some users.
	HasMatch bool `json:"has_match"`
	// MatchUsers are the users for whom a Match block does change them, when
	// they come from an unknown address.
	MatchUsers []SSHMatchUser `json:"match_users,omitempty"`
	// ReloadPending: the files are newer than the running sshd, which may
	// still use the old values. A problem is not solved until this is false.
	ReloadPending bool `json:"reload_pending"`
}

// SSHMatchUser has the settings of one user, with the values of SSHConfig.
type SSHMatchUser struct {
	User                         string `json:"user"`
	PasswordAuthentication       string `json:"password_authentication"`
	KbdInteractiveAuthentication string `json:"kbd_interactive_authentication"`
	PermitRootLogin              string `json:"permit_root_login"`
	PermitEmptyPasswords         string `json:"permit_empty_passwords"`
}

// The values of AccessItem.Kind.
const (
	AccessSSHKey  = "sshkey"
	AccessSudoers = "sudoers"
	AccessCrontab = "crontab"
)

// AccessUnread is the Mark for a file that is made so that it cannot be read
// completely. Something may be hidden in it.
const AccessUnread = "unread"

// Access is what lets somebody in again, or makes him root.
type Access struct {
	Items []AccessItem `json:"items"`
}

// AccessItem is one key of an account, one file of sudo or one crontab. Its
// content is left out: Mark only tells whether it is still the same.
type AccessItem struct {
	Kind string `json:"kind"`
	Name string `json:"name"` // the account, or the path of a sudoers file
	Mark string `json:"mark"` // "SHA256:..." as ssh-keygen shows it, or a part of a hash
}

// Logins is what was written about the logins of the last days, and the
// programs that run now and look like those of an intruder.
type Logins struct {
	Accepted []Login        `json:"accepted"` // the newest first
	Failed   []FailedLogins `json:"failed"`   // the most active first
	// Guesses and Guessers count the wrong passwords of the last day and the
	// networks they came from, also of those that are too many for Failed.
	Guesses  int           `json:"guesses"`
	Guessers int           `json:"guessers"`
	Shells   []RemoteShell `json:"shells"`
	Suspects []Suspect     `json:"suspects"`
}

// The values of Suspect.Kind.
const (
	SuspectTmp      = "tmp"      // a program in a folder for temporary files, or only in memory
	SuspectWebShell = "webshell" // a shell that a web server started and that stays
)

// Suspect is a program that seldom runs on a healthy server.
type Suspect struct {
	Kind    string `json:"kind"`
	User    string `json:"user"`
	Unit    string `json:"unit"`
	Process string `json:"process"` // the name of its file, without the folder
	PID     int    `json:"pid"`
}

// RemoteShell is a shell that somebody outside types into, past sshd. The
// command line is left out: it can contain a password.
type RemoteShell struct {
	User    string `json:"user"`
	Process string `json:"process"`
	PID     int    `json:"pid"`
	Unit    string `json:"unit"` // the service that it came from
	IP      string `json:"ip"`
	Port    int    `json:"port"`    // of this server when Inbound, else of the other side
	Inbound bool   `json:"inbound"` // through a port that still listens
	Via     string `json:"via"`     // the program that holds the connection, such as "socat", or empty
}

// Network is the /64 of an IPv6 address, because one customer has a whole one,
// and the address itself otherwise.
func Network(address string) string {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is6() {
		return address
	}
	network, _ := ip.Prefix(64)
	return network.String()
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// Outside tells whether an address belongs to the internet, and not to an
// inside network.
func Outside(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierNAT.Contains(ip)
}

// Login is one successful login with SSH or at the console.
type Login struct {
	At     time.Time `json:"at"`
	User   string    `json:"user"`   // empty when the line was not understood
	IP     string    `json:"ip"`     // the same, and at the console
	Method string    `json:"method"` // "password", "publickey", ..., "console"
	// Unverified: the kernel could not say any more which program wrote it.
	Unverified bool `json:"unverified"`
}

// FailedLogins counts the tries from one address in the last day. The names
// are left out: people type their password there by mistake.
type FailedLogins struct {
	IP    string `json:"ip"` // of IPv6 the last one, the others in its /64 count as well
	Count int    `json:"count"`
	// Passwords are only the wrong passwords: a program with an old key also
	// fails again and again, and guesses nothing.
	Passwords int       `json:"passwords"`
	Last      time.Time `json:"last"`
}

// Container is one container of Docker or of the Podman of root.
type Container struct {
	ID         string            `json:"id"`
	Podman     bool              `json:"podman,omitempty"`
	Name       string            `json:"name"`
	Image      string            `json:"image"`
	State      string            `json:"state"` // "running", "exited", ...
	PID        int               `json:"pid"`   // main process on the host, 0 when stopped
	StartedAt  time.Time         `json:"started_at"`
	WorkingDir string            `json:"working_dir"` // full path, shorten it before showing
	Ports      []PublishedPort   `json:"ports"`
	Privileged bool              `json:"privileged"`
	DockerSock bool              `json:"docker_sock"` // docker.sock is mounted inside: equal to root
	Versions   map[string]string `json:"versions"`    // only the allowed names, e.g. NODE_VERSION
}

// PublishedPort is a container port opened on the host.
type PublishedPort struct {
	Proto         string `json:"proto"`
	HostAddress   string `json:"host_address"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
}

// Service is a running unit that still uses files replaced by an update.
type Service struct {
	Unit  string   `json:"unit"`
	Files []string `json:"files"` // replaced files still in use
}

const maxNameLength = 80

// CleanName makes a file, process, container or user name safe to show and log.
// Such names are chosen by others: control characters could fake terminal
// output, and a very long name could push a message over Telegram's limit.
// HTML escaping is separate and comes later, in i18n.
func CleanName(name string) string {
	clean := strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, "?"))
	if runes := []rune(clean); len(runes) > maxNameLength {
		return string(runes[:maxNameLength-1]) + "…"
	}
	return clean
}
