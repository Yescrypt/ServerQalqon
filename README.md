<!--
  ServerQalqon: https://github.com/Yescrypt/ServerQalqon
  Copyright (c) 2026/2027 Omadbek Xusanboyev (oultris). MIT License.
-->
<img src="assets/en/banner.png" alt="ServerQalqon: a shield for your Linux server, in Telegram" width="100%">

<h1 align="center">ServerQalqon: never outdated, never unwatched</h1>

<p align="center"><b>English</b> · <a href="README.uz.md">O&#39;zbekcha</a></p>

<p align="center">
  <b>Old versions, open ports, strangers inside: you hear about it first.</b><br>
  ServerQalqon watches your Linux server and explains every problem in Telegram,<br>in plain words, with a ready command.
</p>

<p align="center">
  <a href="https://github.com/Yescrypt/ServerQalqon/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Yescrypt/ServerQalqon/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=0B1220"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-38BDF8?style=for-the-badge&labelColor=0B1220"></a>
  <img alt="Ubuntu 22.04+, Debian 12+" src="https://img.shields.io/badge/Ubuntu%2022.04%2B%20·%20Debian%2012%2B-supported-22C55E?style=for-the-badge&labelColor=0B1220">
  <a href="https://github.com/Yescrypt/ServerQalqon/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/Yescrypt/ServerQalqon?style=for-the-badge&color=10B981&labelColor=0B1220"></a>
</p>

<p align="center">
  <img alt="Go" src="https://img.shields.io/badge/Go-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white">
  <img alt="Telegram" src="https://img.shields.io/badge/Telegram%20bot-26A5E4?style=flat-square&logo=telegram&logoColor=white">
  <img alt="systemd" src="https://img.shields.io/badge/systemd-30D475?style=flat-square&logo=systemd&logoColor=white">
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#features">Features</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#blocking">Blocking</a> ·
  <a href="#security">Security</a> ·
  <a href="#faq">FAQ</a>
</p>

---

**ServerQalqon (SQ)** watches your Linux server and writes to your own Telegram bot when something is outdated, open or broken into. Each message says what it is, why it matters and which command fixes it. You fix it, press **Done**, and it checks again.

## Installation

You need Ubuntu 22.04+ or Debian 12+ with systemd, on amd64 or arm64. It takes about five minutes.

**Step 1. Make a bot.** In Telegram, write `/newbot` to [@BotFather](https://t.me/BotFather) and copy the token it gives you.

**Step 2. Install the program.** Run this on the server:

```sh
curl -fsSL https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh | sh
```

> [!IMPORTANT]
> This line works from the first release on, and **there is no release yet**. Today, install it from the source instead. You need git, jq and Go (the version in `go.mod`):
>
> ```sh
> git clone https://github.com/Yescrypt/ServerQalqon.git
> cd ServerQalqon
> packaging/build-deb.sh 0.0.0 amd64 dist     # or arm64
> sudo apt install ./dist/serverqalqon_0.0.0_amd64.deb
> sudo serverqalqon setup
> ```

**Step 3. Paste the token.** You see only stars, then it asks for a short name of the server:

```text
Bot token
SQ> **********************************************
```

**Step 4. Link your Telegram.** Press `/start` in your bot and send it the code from the screen. From now on it answers only you.

**Done.** The first report comes in a few minutes, and everything starts by itself after a reboot. To see that it runs:

```sh
systemctl status serverqalqon-bot
```

<p align="center">
  <img src="assets/en/demo.gif" alt="Installing ServerQalqon and its first messages in Telegram" width="100%">
</p>
<p align="center"><sub>The pictures are drawn from the texts of the program, with example data.</sub></p>

To install by hand, to update or to remove it, see [More about the installation](#more-about-the-installation).

## Features

### 🔄 No version is left behind
- Finds outdated packages with known holes in Node.js, PHP (Composer), Python, Go and Ruby projects and in plugins of WordPress, also inside running Docker and Podman containers.
- Finds waiting security updates of Ubuntu and Debian, and tells when automatic security updates are off or have stopped working.
- Tells when support ends: for the system, PHP, Node.js, databases and frameworks.
- Notices what was updated but still runs the old code: services, and a kernel that waits for a restart.
- Names the safe version, the risk of breaking something, and a command to copy. You run it, press **Done**, and it checks again.

### 🛡 Warns about attacks
- 🔴 A login after many wrong tries: a password may have been guessed.
- 🔴 A reverse or bind shell that is connected to an address outside.
- 🔴 A vulnerability in your packages that attackers use right now.

### 👥 Who is on your server
- A message about every SSH login from a new place, with user, address, method and time.
- `/who` shows who got in during the last 3 days, and who tried and failed.
- One button shows country, city, provider, network and whois data of an address.

### 🚨 Who attacks it
- A message while somebody is guessing SSH passwords: address, country, city, provider, number of tries, and whether they got in.
- Many addresses together are one attack and one message, also when each of them tries only a few times.
- No flood of messages: in 3 days it learns how many tries are usual on your server, then it writes only when there are far more. The weekly report counts the rest. When SSH takes only keys, guessing is harmless and it stays quiet.
- Buttons: map, whois, kind of device (Shodan), reports of others (AbuseIPDB), and block. With `shodan = true` in the settings the message itself says whether it looks like a router, a camera, a server or a VPN.

### 🕵️ Signs that somebody got in
- A new user who can log in, new admin rights, a second user equal to root.
- A new SSH key, or a changed `sudoers` file or crontab.
- A program that runs from `/tmp`, and a shell that your web server has started.
- A login at the console of the server, past SSH.
- A new service or cron file that no package brought, and a library that is loaded into every program (`/etc/ld.so.preload`).

### ⛔ Blocking from Telegram
- Block an address for an hour, a day or a week with one button, and unblock it the same way.
- Close an open port with a button or by sending its number, and open it again. The program keeps running, and the port of SSH is never closed.
- Your own addresses are on a list that can never be blocked.
- Off until you switch it on at the server.

### 🔌 Control of ports
- Shows which ports are open to everybody, to the inner network or only to the server, and which program opened them.
- Tells when a new port opens, also when Docker opens it behind the back of UFW.
- Warns about databases, panels, AI services and the Docker API that everybody can reach.

### 🔑 SSH and secret files
- Logins with a password, for root too, and accounts without one.
- `/.env`, `/.git` and backups that your Nginx, Apache or Caddy sites give to everybody.

### 💾 Before the site stops
- A disk that is nearly full, by space or by number of files. A large disk with many free gigabytes makes no noise.
- A certificate of your sites (Nginx, Apache, Caddy) that was not renewed in time.

### 💬 Clear messages
- Uzbek or English. 🔴 today, 🟡 this week, ⚪ no hurry.
- A score from 0 to 100, news every day, a report every week and every month.
- Buttons to get the commands, to be reminded tomorrow, or to hide what does not matter to you.
- What could not be checked is called unknown, never fine.

<p>
  <img src="assets/en/screenshots/login.png" alt="Login after many wrong tries" width="49%">
  <img src="assets/en/screenshots/address.png" alt="What is known about an address" width="49%">
  <img src="assets/en/screenshots/package.png" alt="A dangerous package" width="49%">
  <img src="assets/en/screenshots/ports.png" alt="Open ports" width="49%">
  <img src="assets/en/screenshots/report.png" alt="The report" width="49%">
  <img src="assets/en/screenshots/block.png" alt="Blocking an address" width="49%">
</p>

## Commands

| In Telegram | What it does |
|---|---|
| `/status` | score and open jobs |
| `/scan` | check now |
| `/ports` | open ports and who opened them, close and open them |
| `/who` | who logged in with SSH, and who tried |
| `/ip 203.0.113.5` | all about one address |
| `/blocks` | blocked addresses, and those that never will be |
| `/hidden` | findings that you have hidden |
| `/language` | Uzbek or English |

| On the server | What it does |
|---|---|
| `sudo serverqalqon scan` | one check, shown in the terminal |
| `sudo serverqalqon setup --new-code` | a new code to link the owner |
| `sudo serverqalqon setup --new-token` | another bot token |
| `sudo serverqalqon setup --blocking on` | switch blocking on, or `off` |
| `sudo serverqalqon blocking clear` | unblock everybody and open all closed ports |

<a id="blocking"></a>

## Blocking an address, closing a port

Off at first. To switch it on, at the server (it needs `nftables`):

```sh
sudo serverqalqon setup --blocking on
```

It asks for the addresses that you work from; those can never be blocked. Then the card
of an address in Telegram has buttons: block it for an hour, a day or a week, unblock
it, never block it. `/blocks` shows both lists, `/ip 203.0.113.5` opens any address.

- A block closes all ports, also those of Docker, for new connections from there. Who is
  already inside stays inside; the message says how to throw them out.
- `/ports` has a button for every port that is open to everybody. `/ports 6379`, or only the
  number, asks about one. A closed port stays closed until you open it; the server itself,
  its containers and your own addresses still get in.
- It uses a table of its own in nftables and does not touch UFW, Docker or fail2ban.
- If you locked somebody out by mistake: `sudo serverqalqon blocking clear`, or
  `--blocking off`. Without SSH, use the console of your provider.

## What it does not see

- It will sometimes warn for nothing and sometimes miss something. We can make that
  rarer, not zero.
- Mistakes in your own code, such as an SQL injection, are not found. This does not
  replace a pentest.
- A score of 100 does not mean "the server is secure". It means "nothing was found
  where we looked".
- An attacker who is root can switch the bot off or lie to it. Logins through
  Docker or a hosting panel, and shells inside an encrypted tunnel, are not seen.
- Bot chats in Telegram are not end-to-end encrypted.
- Not checked: Java projects, stopped containers, containers of Podman that do not belong to
  root, and web sites inside containers for secret files. The full list is in
  [the security model](docs/SECURITY-MODEL.md#what-the-collector-may-miss).
- ServerQalqon has no certificate. In Uzbekistan, state bodies and critical information
  infrastructure must use certified protection tools (law O'RQ-764, article 19), so
  it is not meant for them.

## What it does not do

- It changes nothing: no updates, no edits of your settings or services. Blocking is the one exception, and it is off at first.
- No cloud and no central server: your own bot, on your own server.
- No open port: nobody can connect to ServerQalqon from outside.
- Commands sent in Telegram are never run.

## What leaves your server

| Where | What is sent |
|---|---|
| Your Telegram bot | the name you gave the server, names of projects, packages and containers, folders, port numbers, user names and addresses of those who logged in or tried to |
| OSV (osv.dev) | package names and versions |
| npm, PyPI, Packagist, RubyGems, proxy.golang.org | the name of a package that needs an update, PyPI also its new version |
| api.wordpress.org | names of your WordPress plugins and themes |
| EPSS (first.org) | CVE numbers |
| RIPEstat (ripe.net) | an address, when you press its button or it is guessing your SSH passwords |
| Shodan InternetDB (shodan.io) | the same address, only when you switch it on with `shodan = true` under `[lookup]`; it is free for non-commercial use |
| CISA KEV, endoflife.date, GitHub | nothing, a list is downloaded |

Names of private packages can be kept at home with `private_scopes` in the settings.
Never written into a message or a request: passwords, file contents, the server's
address. But like every website, these services see where a request comes from, and
if a project folder is named like your domain, that name goes to your Telegram.

## Security

Two processes: the one that uses the internet is not root, and the one that is root
does not use the internet, takes no parameters and only reads. Blocking, when you switch
it on, is a third one that is not root either. What an attacker gets
from each of them is written in [the security model](docs/SECURITY-MODEL.md).
Found a hole? See [SECURITY.md](SECURITY.md).

## FAQ

**Does it replace fail2ban?** No. ServerQalqon blocks nobody by itself. fail2ban stops the noise, ServerQalqon tells you who got in and what is open.

**Does it update my packages?** No. It shows the command and you decide: an update can break a site.

**Is it heavy?** In our test it used about 22 MB of memory between checks. systemd keeps each part below 300 MB and the bot below a quarter of one CPU.

**Can several people use one bot?** One bot belongs to one owner and one server. Strangers get no answer.

**What if somebody steals my Telegram?** They see your findings and, if blocking is on, can block addresses that you have not pinned and close ports other than 22. They cannot run anything. Switch on two-step verification in Telegram.

## More about the installation

### What the script does

It shows what it will install and asks before it changes anything. It checks the
signature and the hash of the package, installs it with apt and starts
`serverqalqon setup`. It asks for `sudo` only for that. The public key is in the
script itself, so the signature protects you from a changed release file, but
not from somebody who has taken over this repository. To read it first:

```sh
curl -fsSLO https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh
less install.sh
sh install.sh
```

### By hand

From a [release](https://github.com/Yescrypt/ServerQalqon/releases), download
`serverqalqon_VERSION_ARCH.deb`, `SHA256SUMS` and `SHA256SUMS.sig`, and take
`serverqalqon-release.pub` from this repository. Check the signature first, then the
file:

```sh
openssl pkeyutl -verify -pubin -inkey serverqalqon-release.pub -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS
```

Go on only if both say it is fine. Write the exact name that got the "OK":

```sh
sudo apt install ./serverqalqon_VERSION_ARCH.deb
sudo serverqalqon setup
```

### Update

Run the one line again, or download the new version, check it the same way and
install it with apt. Settings, token and data are kept.

### Removal

```sh
sudo apt remove serverqalqon   # stops the services, keeps settings and data
sudo apt purge serverqalqon    # deletes settings, token, database and the user
```

The token still works in Telegram after a purge: revoke it in @BotFather with
`/revoke`.

## Contributing

[How to contribute](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [The test lab](lab/README.md) · [Security policy](SECURITY.md)

## License

[MIT](LICENSE) © 2026/2027 Omadbek Xusanboyev (oultris)

---

Author: **oultris** · [GitHub](https://github.com/Yescrypt) · [LinkedIn](https://www.linkedin.com/in/oultris) · [Telegram](https://t.me/oultris_agent) · [Telegram channel](https://t.me/CyberVakansiya)
