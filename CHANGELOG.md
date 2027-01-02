# Changelog

## Unreleased: v0.1.0

The first release. What it can do:

- Checks packages of Node.js, PHP, Python, Go and Ruby projects and plugins of WordPress, also in containers
  of Docker and Podman.
- Checks system updates, programs without support, open ports, SSH settings and secret files.
- Tells about SSH logins from new places, logins after many wrong tries, and shells that are
  connected to an address outside.
- Tells who is guessing SSH passwords and where from, alone or from many addresses, and learns what is
  usual on the server, so that it writes only about more than that.
- Tells about logins at the console, programs that run from `/tmp`, and shells that a web server has started.
- Tells about new users, admin rights, SSH keys, `sudoers` files, services and cron files.
- Warns before a disk is full and before the certificate of a site ends (Nginx, Apache, Caddy).
- Can ask Shodan what kind of device an attacker has. Off until the owner switches it on.
- Shows who an address belongs to, can block it, and can close and open ports. Blocking is off until the owner switches
  it on at the server.
- Every message says what happened, why it matters and what to do, with commands to copy.
- Talks in Uzbek and English. Installs with one line, and updates the same way.
