# tunnel

A computer's traffic past network blocks, on Linux and Windows. One program, used from the terminal.

- `tunnel dpi` sends it over the computer's own connection, in a form a DPI filter cannot read the sites of. No
  server is needed.
- `tunnel on <link>` sends all of it through a server of your own. `tunnel server` makes any Linux or Windows computer
  that server.

## Install

Linux:

```
curl -fsSL https://raw.githubusercontent.com/matrixdurden/tunnel/main/install.sh | sh
```

Windows, in PowerShell:

```
irm https://raw.githubusercontent.com/matrixdurden/tunnel/main/install.ps1 | iex
```

Each asks for administrator permission by itself and installs the latest release, checked against its checksum (`/usr/local/bin/tunnel`, or `C:\Program Files\tunnel`
on the PATH). Run again, it updates. `tunnel remove` takes everything away.

## Commands

```
tunnel                    a screen in a terminal: what is on, the speed, the log; the mode is chosen with the arrows
tunnel dpi                over this computer's own connection, past DPI filters: no server
tunnel on <link>          all traffic through your server; the link is kept, later `tunnel on` is enough
tunnel off                back to the normal connection (stops the server too)
tunnel server [address]   makes this computer a server and prints its link
tunnel server off         stops the server alone
tunnel server ssh         a way to the server through SSH (Linux); `ssh off` takes it away
tunnel server share <port>  shares SSH's port with the server (Linux); `share off` undoes it
tunnel status             what is on, in a line
tunnel update             installs the latest release, and starts again what was running
tunnel report             writes tunnel-report.txt here, to send when something does not work
tunnel remove             removes tunnel and everything it added
tunnel version            which tunnel this is
```

Every command but `tunnel`, `tunnel status` and `tunnel version` needs administrator rights and asks for them by itself:
sudo on Linux, Windows' own prompt on Windows. The tunnel runs in the background: the terminal can be closed.

What is on when the computer shuts down is on again when it starts, in the same mode; `tunnel off` leaves it off. A
small step when the computer starts (`tunnel-cleanup`: a systemd unit, or a Windows task) first gives the network back
from a tunnel that did not end well, the power cut while it was on, then turns on what was on. In the `on` mode the
client tries the server for a minute and a half, while the network comes up.

## The screen

In a terminal, `tunnel` alone shows the version and a newer release when there is one, what is on and since when, the
speed each way over the last minute, what was carried and the connections open, the server and the last log lines,
refreshed every second. The mode is chosen in a list with the arrows and Enter: off, dpi, on (the link is asked for
the first time) and the server; `u` updates, `r` writes the report, `q` quits.

WSL goes through the Windows tunnel, DNS included: run tunnel on Windows, not inside WSL.

## A server

```
tunnel server              # finds this computer's public address by itself
tunnel server vpn.example  # or the address clients dial
```

It makes a key, a certificate and a token once, opens TCP port 443 in the firewall (ufw or firewalld on Linux,
Windows Firewall on Windows), starts the server and prints the link. Running it again prints the same link. A computer
behind a router needs the router to forward TCP 443 to it: the command says so, with the address to forward to.

### Through SSH, when the router lets only SSH in

`tunnel server ssh` (Linux), when the computer's OpenSSH lets the person who runs it forward to `127.0.0.1`, makes a
second link, through SSH's port; `tunnel server ssh off` takes it away. That link carries a key of its own, which
`tunnel server ssh` writes to the person's `~/.ssh/authorized_keys2`, beside `authorized_keys` (left untouched), with
what it may do: nothing but reach the tunnel's server inside the computer
(`restrict,port-forwarding,permitopen="127.0.0.1:443",command="/bin/false"`). It opens no shell and runs no command.
The client logs in with it, opens a channel to the server, and goes through it with the same TLS as ever. `tunnel
server ssh off`, `tunnel server off` and `tunnel remove` take the key away.

To the network in between, this way looks like SSH, not HTTPS: a network that blocks SSH blocks it.

### Sharing SSH's port, when the router lets only SSH in and the network blocks SSH

`tunnel server share <ssh port>` (Linux) makes the server answer on SSH's port too. What comes to that port from the
internet goes to the server first: a connection that begins as TLS is the tunnel's, any other (SSH, which says who it
is first, or a client that waits for the server) goes on to SSH as it came. SSH's settings and port stay as they are,
connections already open are not cut, and the home network reaches SSH straight. SSH sees each outside address as one
of its own loopback addresses (`a.b.c.d` as `127.b.c.d`), so that it can still count the failures of each. When the
server stops, however it stops, SSH has its port back at once. The link to use then is the one through that port;
`tunnel server share off` undoes it.

A client of the server reaches the internet and the server's own programs: a connection to the server's address
reaches the server itself (`127.0.0.1`).

## How it works

- **The interface.** The client makes a network interface (`tunnel`: TUN on Linux, Wintun on Windows) and routes all
  IPv4 traffic into it. A TCP/IP stack in the program turns the packets back into the computer's connections and UDP
  flows. The program's own connections leave by the real network: on Linux they carry a mark the routing rules send
  past the tunnel, on Windows they are bound to the interface of the computer's default route, looked for anew when
  the computer moves to another network. The local network never enters the tunnel.
- **DNS.** Every DNS question, to whatever resolver it was sent, is answered by the tunnel over HTTPS (Cloudflare,
  Google, Quad9, the first the network lets through), or by the server's resolver in `on` mode. IPv6 addresses are not
  given: sites open over IPv4, inside the tunnel.
- **Past the filter (`dpi`).** A filter reads the site's name from the first message of a connection: the TLS
  ClientHello or an HTTP request's `Host` line. The client sends that message cut in the middle of the name: a
  ClientHello as two TLS records, an HTTP request as two TCP segments. QUIC (UDP 443) is refused, so browsers fall back
  to TCP, where this works.
- **Sites that refuse the cut.** The firewalls in front of many state sites, banks and universities refuse a
  ClientHello in two records. A connection a site refuses is opened again with its first message whole, and the site
  is remembered: its later connections go whole from the start. The public sector's domains (`gov.tr`, `bel.tr`,
  `edu.tr`, `k12.tr`, `tsk.tr`, `pol.tr`, `mil.tr`, `kep.tr`), which the filter does not block, always go whole.
- **Through the server (`on`).** One TLS connection carries HTTP/2; each of the computer's connections is one stream
  of it. To the network in between it is HTTPS to the site the link names (`www.microsoft.com` by default). The client
  trusts only the certificate the link pins, and the server takes only requests with the link's token: anyone else
  gets an ordinary web server's 404 page. The server cuts its own first messages too, for a server in a filtered
  country.
- **Public sites.** DNS over HTTPS, updates and the report check public sites against the well-known authorities and
  those the computer itself trusts, as its browsers do: an antivirus or a network that opens HTTPS adds its own there.
  The way to the server trusts only the certificate its link pins.
- **When it fails.** A link is tried before anything changes. If the client crashes, the routes go with its interface
  and traffic takes the normal way, and the DNS settings come back: on Linux in the service's last step, on Windows
  after two restarts that did not hold.

## When something does not work

Each service keeps a log (`/var/log/tunnel/`, or `C:\ProgramData\tunnel\logs\`), kept between starts, at most two
megabytes. `tunnel report` writes one file to send, `tunnel-report.txt`, in the folder it runs in (on the desktop when
that is a system folder): the program and the system, what is on, checks made now over the computer's own connection
(DNS over HTTPS; a blocked site and a state site, each opened whole and cut; the link's server), the routes and DNS
settings, and the last log lines. It holds no key, token or password.

## What it does not do

- It hides which sites you open from the network, not who you are from the sites: they see the server's address.
- A filter that probes servers actively, or reads TLS fingerprints, can tell the server is not the site it names. The
  filters it is made for read site names and DNS.
- On Linux, connections that come in from outside are answered past the tunnel (`nft`); on Windows they are not.

## Releases

A version tag (`git tag v0.2.0 && git push origin v0.2.0`) makes a release: GitHub Actions checks and tests the code,
builds the program for Linux (x86-64, ARM) and Windows, publishes it with its checksums, and then tries the install
commands on a Linux and a Windows machine: install, `tunnel dpi`, a site, `tunnel report`, `tunnel off`,
`tunnel remove`.

## Building

```
cargo build --release                                   # Linux
cargo build --release --target x86_64-pc-windows-gnu    # Windows, from Linux (gcc-mingw-w64-x86-64)
cargo test
```

`wintun/` is Wintun 0.14.1 from wintun.net, carried inside the Windows program and installed beside it with its
licence (`wintun/LICENSE.txt`): it may be distributed only with software that uses it through its API, as this does.

## Licence

MIT (`LICENSE`). Wintun keeps its own licence (`wintun/LICENSE.txt`).
