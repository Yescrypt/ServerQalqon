# Security model

ServerQalqon is two processes. The part that talks to the internet is not root,
and the part that is root does not talk to the internet. A third one is off until you
switch it on: see [Blocking addresses](#blocking-addresses).

| | `serverqalqon-bot` | `serverqalqon-collector` |
|---|---|---|
| User | `serverqalqon`, no login, no groups | root with two capabilities |
| Internet | outgoing HTTPS only | none |
| Listens on | nothing | `/run/serverqalqon/collector.sock` |
| Writes to | `/var/lib/serverqalqon` | nothing |
| `systemd-analyze security` (Ubuntu 24.04, systemd 255) | 1.5 | 2.1 |

## Why the collector needs root

| Privilege | Needed for |
|---|---|
| UID 0 | `sshd -T`, connecting to `docker.sock` and the socket of Podman |
| `CAP_SYS_PTRACE` | reading `/proc/PID/fd`, `exe`, `maps` and `ns` of other users' processes |
| `CAP_DAC_READ_SEARCH` | reading files that belong to other users |

It does not get `CAP_DAC_OVERRIDE`, `CAP_SYS_ADMIN`, `CAP_NET_ADMIN` or any other capability.

## The socket between them

- The socket is `root:serverqalqon`, mode 0660. The collector also asks the kernel who
  connected: only the UID of `serverqalqon` and root are served. Another user who was added
  to the group is cut off.
- There are seven fixed requests and no parameters. The bot cannot name a path, a process
  or a container. A request with any other field is refused.
- One request runs at a time, four may wait. Time and size are limited. A request that
  hangs in the kernel ends the collector, and systemd starts it again at the next one.
- Any local user can create thousands of processes, sockets or open files to slow the
  collector down. The answer then arrives incomplete, with a warning.
- Errors say `internal error`. Details go only to the collector's log.
- Command lines are never read. From a container's environment only nine version
  variables are kept, the rest is dropped while decoding.

## Reading project folders

A project folder may belong to an attacker, and the collector reads it as root. So:

- Nothing from a project is ever run: no `npm`, `composer`, `pip`, `php`, `node`, `go` or `ruby`.
- Only package names, versions, folder paths, file times and whether the project itself asks
  for a package leave the collector. A name or version with unexpected characters is dropped. File contents never appear in errors or logs.
- A symlink that leads out of the project is not followed. FIFOs, devices and sockets are
  not opened. A file may have 50 MB.
- Network disks and FUSE are not entered, because they can block forever. If somebody hides
  one deep inside a project behind a symlink, or mounts one during the scan, reading that
  project is given up after 10 seconds with a warning.
- The lists of npm and Composer are compared with the packages directly in `node_modules` and
  `vendor`. If one is missing there, the folders or the lock file are used, with a warning.
- A Python environment outside the project is only read when the process that uses it belongs
  to root or to the owner of the project. Otherwise there is a warning.
- A folder that is mounted into a container is read in both places. It is one project if the
  packages are the same, or if one place has only a lock file and surely runs nothing.
- `projects.exclude` also applies to a folder that is mounted into a container. If
  `config.toml` is not valid, nothing is scanned, as we would not know what is excluded.
- One scan has 60 seconds, 100,000 files and folders, 500 projects and 200,000 packages.
  Every home and every folder in `/var/www`, `/srv`, `/opt` and `projects.paths` has its own
  turns, and the one that has used the least goes next. So one user with a million files
  cannot hide the projects of others. A reached limit gives a warning.

## What leaves the server

The bot asks public databases about what it found. It talks only to a fixed list of hosts, with
HTTPS, and follows a redirect only on the same host.

| Source | What is sent |
|---|---|
| OSV | package name, version and ecosystem |
| npm, PyPI, Packagist, RubyGems, proxy.golang.org | name of the package whose new version is recommended, PyPI also gets that version |
| api.wordpress.org | the folder names of plugins and themes |
| EPSS | CVE numbers |
| CISA KEV, endoflife.date | nothing |
| RIPEstat (stat.ripe.net) | the address whose button the owner pressed or who is guessing SSH passwords (at most 3 a day), never one of an inside network |
| Shodan InternetDB (internetdb.shodan.io) | the same address, only with `shodan = true` under `[lookup]`; off at first, because it is free only for non-commercial use |
| GitHub (releases of ServerQalqon, once a day) | nothing; `new_version = false` turns it off |

Names that match `private_scopes`, and versions that are not plain versions (they can hold a git
address), are never sent. Such packages are reported as not checked. A Go module of your own
(`git.example.com/team/app`) and the folder of a WordPress theme made for you can hold the name of a
company or a domain: put them into `private_scopes`, too.

Answers are not trusted: their size and number of elements are limited, IDs are checked before they
go into an address, texts lose their control characters, and a broken or suddenly much shorter list
does not replace the saved one. When OSV suddenly knows no vulnerability of a version that had some,
the saved list stays for 30 hours, and the report says that not everything could be checked.

## `sudo serverqalqon scan`

The scan is started by root, but reads answers from the internet. So the root process only
starts the same program again as the user `serverqalqon` and passes its output on.

- The second process has no capabilities, no groups, an environment of its own and no access
  to the terminal, so it cannot type commands into the shell of root.
- It works on a private copy of the database in a temporary folder with mode 0700, which is
  deleted at the end. The database of the bot is only read. SQLite may touch its own `-shm`
  file next to it, as every reader does while the bot runs.
- It does not have the other limits that systemd sets for the bot, such as the memory limit.

## Checking the server itself

The bot does this without root rights. Only the settings of SSH, the ports, the containers and
the services that need a restart come from the collector.

- `dpkg-query`, `apt-get -s`, `apt-cache` and `apt-config` are started with their full path, a
  fixed list of arguments and an empty environment. `apt update` is never called.
- The search for open secret files (`/.env`, `/.git/HEAD` and others) connects only to addresses
  of this server, uses no DNS and follows no redirects. At most 10 requests go to one domain.
  What a file contains is compared with a pattern and forgotten: it is in no finding, log or error.
- The settings of Nginx, Apache and Caddy can be written by the owner of a site, so reading them has
  limits for files, folders, names and size. A site that lets in only some addresses gets a yellow
  finding: the server itself may be one of them, so the bot cannot know what a stranger gets.
- A check that fails is told as "could not be checked" and solves no older finding.

## The talk in Telegram

- The bot answers one person in a private chat. Everybody else gets no answer, not even an error.
- The owner is linked with a code that only root can see on the server. It works for 10 minutes,
  once, and 5 wrong tries cancel it. Later the owner can only be changed with `owner_id` in
  `config.toml`.
- Nothing that comes from Telegram is run or used as a name. A button holds only a random ID.
  The only values taken from a message are the code and the address after `/ip`, which must
  be one valid IP address.
- Telegram gets the alias of the server, names of projects, containers and programs, folders of
  projects inside commands, package names and versions, and port numbers. It also gets
  the names and addresses of those who logged in with SSH, the addresses of those who failed, and
  of shells that are connected outside. It never gets the
  server's address, the domain of a site with an open secret file, passwords or file contents.
  If a project folder is named like a domain, that name is sent.
- The commands to copy are built from checked names in quotes. With an unusual name there is no
  command. They run the package manager as the owner of the folder, without access to the terminal of
  root, and stop in a folder of root.
- Any user can invent projects and open ports. So the urgent findings of the server itself come first,
  then one of every user in turn: nobody can push those of another user out of the messages.
- Names that look like an address are shown as code, so that Telegram makes no link of them.
- A message waits in the database until Telegram takes it. An urgent one is never dropped. If the
  disk is full and nothing can be saved, the bot says so directly.
- When systemd stops the bot, it says so. After a crash or a power cut it says how long it was away.
  A server that stays off, or an attacker who kills the bot, causes only silence: if the weekly
  message does not come, look at the server.
- `sudo serverqalqon setup` writes only to `/etc/serverqalqon`, never to the folder of the bot. The
  token is typed without echo, belongs to root, and reaches the bot through systemd.

## The package

- The installation scripts download nothing and start nothing before `serverqalqon setup`.
- If a user `serverqalqon` exists that is not ours, or a folder of that name belongs to somebody else,
  the installation stops before anything is unpacked, and `purge` leaves them alone.
- `remove` keeps the settings and the database, `purge` deletes them.
- `install.sh` does nothing if its download was cut. It checks the signature of the list, then the
  hash of the package. Root makes its own copy and checks it again, so the file cannot be swapped
  in between. The version is fixed in the script: an old release with a correct signature is refused.
- The key that checks the signature is in the same repository as the script. Somebody who takes over
  the repository can change both. Installing by hand has the same limit, unless you have kept the
  key from an earlier time.
- ServerQalqon never updates itself. It only tells that there is a new version.
- A release is built twice, by CI and by the maintainer, and is signed only if both files are the
  same. The key is not in CI. See [RELEASE.md](RELEASE.md).

## If the bot is broken into

The attacker **gets**: the bot token, the database, the answers to the seven requests
(open ports, SSH settings, containers, outdated services, projects with their packages, who logged
in and from where, whose SSH keys, `sudoers` files and crontabs exist, as fingerprints), and
outgoing internet access.
With the token they can read what you write to the bot, hide alerts, or send you a fake
message with a harmful command. **Read a command before you run it as root.**

The attacker **does not get** root through ServerQalqon, and cannot change your projects,
packages or services.

What to do: revoke the token with `/revoke` in @BotFather, then run
`sudo serverqalqon setup --new-token`.

## If the collector is broken into

**Treat it as root on the server.** The systemd limits make an attack harder, they do not
contain it. Measured in a VM with a shell in the same sandbox:

| Can it... | |
|---|---|
| write to `/etc`, `/usr`, `/var` directly | no |
| open an internet connection directly | no |
| write to `/run` | yes |
| read `/etc/shadow` | yes |
| read the memory of other processes (`/proc/PID/mem`) | yes |
| use `docker.sock` | yes, this equals root |
| talk to systemd over D-Bus | yes, this equals root |

This is why the collector is small, takes no parameters, never opens a file for writing,
and starts only two other programs, with a full path and fixed arguments:
`/usr/sbin/sshd -T` and `/usr/bin/journalctl`. With a `Match User` or `Match Group` block `sshd -T` is
asked again for users of `/etc/passwd`; their names are checked first. When the journal is too long, addresses that were
read from it and checked are added to the arguments of `journalctl`.

## Logins and shells

Every two minutes the bot asks who logged in with SSH and whether a shell is connected to
an address outside. `logins = false` under `[checks]` turns both off.

- A client chooses its user name freely, for example `x from 8.8.8.8 port 1 ssh2`. So only
  whole lines of `sshd` count, and only those that the journal says root has written.
- The user names of failed logins never leave the collector: people type their password there
  by mistake.
- The country and the city of an address are a guess of a public database. With a VPN they
  are those of the VPN.
- Password guessing is told at once only when it is news: at least 30 wrong passwords from one
  address, or 100 from at least 4 addresses, and the last one a few minutes ago. Within an hour of
  such a message another address is only in `/who`. After 3 days
  the middle day of the last 7 is "usual", and only three times as much is told. So somebody who
  guesses a little more every day gets no message of his own. **A login is always judged for
  itself**, whatever is usual. The collector reads at most 10,000 failed lines a day.
- A login with a key from a new address is not told when the user came from the same large network
  (/16, IPv6 /32) before. A user who has come from 5 such networks gets one message a day, for the
  first new place, and `/who` shows the rest. So a stolen key of such a user can go unnoticed there.
  A login with a password from a new address is always told.
- With `UseDNS yes` and keyboard-interactive, `sshd` writes a host name instead of the address for the
  first wrong passwords of a connection, and those are not counted.
- A login with a key is never called a guessed password. Wrong passwords before it are mentioned
  when the place is new.
- When sshd surely takes no passwords (no `Match` block, no unread settings), guessing is not told.
- The command line of a shell is not read: it can contain a password.
- Each user has a limit of 5 messages a day, and 5 red ones. What is over it comes in one message
  with the number for each user, so a guest cannot hide a login of root.
- When the journal cannot be read or has too much, the owner is told: silence would look like
  nobody came.
- An address of the server's own network cards is shown as "this server itself".

## Programs that should not run

- A program that runs from `/tmp`, `/var/tmp`, `/dev/shm` or only from memory, and a shell that a
  web server has started and that stays for 2 minutes, are told. They must be there in two looks. A
  web shell that runs one command and ends, and a program in another folder, are not seen.
- PHP that runs as a program of a panel, or a web server under an unusual service name, is not
  known as a web server.
- Each user of each service has a limit of 5 such programs a day. The same program is told again
  after 30 days, a shell of the web server after one day.

## New users, services, keys and cron files

Every two minutes the bot reads `/etc/passwd`, `/etc/group`, `/etc/ld.so.preload`,
`/etc/systemd/system` and `/etc/cron.*`, which everybody may read. SSH keys, `sudoers` files and the
crontabs of users come from the collector, which sends the name and a hash, never the content. What was there at the first look is known. `logins = false` turns this off, too.

- A key with other options (`command=`, `from=`) counts as a new one. The message names the user, not
  the key. Some clouds write the keys of their users again and again, which can cause messages.
- A key file that is too large to read is told with the name of its user: a key could hide in it.
- Everybody can change his own keys and crontab, so each user has a limit of 5 messages a day.
- Not seen: keys from `AuthorizedKeysCommand` or a key file named in a `Match` block, files that
  `sudoers` includes from other folders, changes inside a known service or cron file, users of LDAP, system users below 1000 without admin rights, and links.
- A file that belongs to a package is not told. dpkg answers that, and root could lie to it.
- The path of a new service or cron file is told, also when the file is named like a domain. So is
  the folder of a disk that is nearly full.
- Somebody who is root can also change the database of the bot. This finds what scripts and
  careless people leave, not an attacker who knows ServerQalqon.

## Disks and certificates

- Full disks are read with `statfs`. A `/home` on a disk of its own is hidden from the bot by
  systemd and is not checked.
- Certificates are read by connecting to the sites of Nginx, Apache and Caddy on this server. Those
  of containers, self-signed ones, and those for another name are not judged. Telegram gets the
  date, not the domain.

## Blocking addresses

Off until root runs `serverqalqon setup --blocking on`; Telegram cannot switch it on.

- A third process does it, `serverqalqon-blocker`. It is not root: systemd makes a user for
  it that exists only while it runs, with one capability, `CAP_NET_ADMIN`, and only unix and
  netlink sockets. It runs one program, `/usr/sbin/nft`, and writes only its own folder.
- It takes requests from root and from the user of the bot, and the kernel says who asks.
  A request has one address and one of three lengths, or one port and tcp or udp. Nothing of its text reaches `nft`:
  the address is parsed and written again.
- It refuses by itself, whatever the bot says: addresses that are not public, those on the
  network interfaces of this server (behind the NAT of a cloud it does not know the public one), those that root has pinned, blocks longer than 7 days or made longer, more than
  1000 blocks, more than 20 new ones in an hour. IPv6 is blocked as a /64.
- Open connections are not cut, and the server can still connect to a blocked address, so
  the bot cannot be silenced by blocking Telegram or a DNS server. On a server without any
  firewall the kernel does not follow connections while nobody is blocked, so the next block
  can cut open ones of the blocked address.
- A closed port stays closed until the owner opens it. The rules drop new connections to that
  port of this server, before Docker passes them on. The server itself, private addresses on a
  bridge (containers, and with a bridged network card also neighbours), pinned addresses and
  answers of DHCP still get in. "Open" only takes back a close and opens nothing else.
- The blocker never closes 22/tcp. The bot does not close the port that sshd really uses, a
  port where systemd listens, or any port of the host when the settings of sshd are not known.
- A closed port is no finding. For that the scan asks the blocker each time, which first
  writes its rules again; without an answer the port counts as open.
- From the start of the server until the blocker runs, and for up to a minute after another
  program empties nftables, closed ports are open. With Docker before version 28 a neighbour in
  the same network may reach the address of a container directly; we have not tested that.
- The rules are written again every minute while somebody is blocked: another program may
  have emptied them. A block ends in the kernel by itself, even when the blocker is dead.
  The bot checks the blocker every 10 minutes and tells you when it does not work.
- `serverqalqon blocking clear` and `--blocking off` need neither the blocker nor the bot.
- `/blocks` sends both lists of addresses to your Telegram, also the pinned ones.

What is left: whoever has taken over the bot or your Telegram can close any port but 22 for
everybody that is not pinned, which stops your sites, and with a taken-over bot also an SSH
port other than 22. `blocking clear` undoes it. They can block 20 addresses an
hour that you have not pinned, such as a customer or a proxy in front of your sites, and can
unblock an attacker. By unblocking and blocking again they can keep an address closed for
longer than a week, and they can put an attacker on the list of those that are never blocked:
`clear` keeps that list, `--blocking off` deletes it. Whoever has taken over the blocker itself
has all of `CAP_NET_ADMIN`: firewall rules in any table, routes, addresses of interfaces. Such
changes stay after blocking is switched off. It reads no files of others and is not root.

## What we do not protect against

- Someone who is already root. They can stop the bot or feed it false data.
- Other members of the `docker` group. They are root already, with or without ServerQalqon.
- A program that hides from the kernel's own lists (a rootkit).
- Telegram itself: bot chats are not end-to-end encrypted.

## What the collector may miss

These cases give a warning or an "unknown" value, never "safe":

- `sshd -T` fails, for example because `/run/sshd` does not exist yet.
- SSH settings inside `Match` blocks for addresses or hosts. Those for users and groups are read.
- The sshd files were changed, but sshd was not reloaded: it may still use the old ones.
- A process that blocks reading, or too many processes, sockets or open files.
- Docker is not running, or the socket of Podman is not active.
- Projects in stopped containers, in containers of Podman that do not belong to root, on
  network disks, Java projects, and projects without installed packages or a lock file.

These cases are silent:

- Logins with Dropbear, Docker or a hosting panel, and at the console those that the journal does
  not have (Debian 12 writes only those of root).
- A shell that is led through a program other than `socat` and `nc`, or an encrypted tunnel, one that is
  connected to an inside address, one with a program file of another name, one that
  uses UDP or holds its connection only on another descriptor than 0, 1 and 2, and one that ended
  between two looks.
- Root in a container that has `/dev/log` of the host can write false lines of `sshd`.
- An `sshd` that was started with its own `-f` or `-o` options.
- `Include` files outside `/etc/ssh/sshd_config.d` that changed without a reload.
- Services with their own PID namespace (`PrivatePIDs=yes`): taken for containers.
- A container that reaches `docker.sock` through a symlink on the host.
- Outdated programs inside virtual machines, containers, and user services that have
  their own mount namespace.
- A `podman --pid=host` container inside a systemd unit is reported as that unit.
- A `cron` or `at` job of a user can fake an "outdated `cron.service`" line. It cannot hide a real one.
- Only the first 20 outdated files of a unit are listed.
- Projects more than 5 folders below a start folder, or outside `/var/www`, `/srv`, `/opt`,
  `/home`, `/root` and `projects.paths`, unless a running process works in them.
- A folder of `projects.exclude` that lies inside a project: the name and version of a
  package there are read when `node_modules` has a link to it.
- Projects behind a symlink that lies inside a start folder, unless a process works in them.
- A Python environment outside the project folder, when its program has loaded no compiled
  package from it. The versions then come from the lock file.
- Any user can create a false project in a folder of their own. It cannot hide a real one.
- Any user can start a process in a folder that they may enter. The project there is then
  shown as running.
- Someone who can write to a project can also change what its files say about versions.
