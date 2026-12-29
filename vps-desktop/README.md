# A desktop on your own server

For someone who has a server and wants its own desktop in the browser: no Docker, no abrdesk
account. The script finds out which system it is on and installs what that system needs.

| System | Script | What you get |
|---|---|---|
| Ubuntu 22.04+, Debian 12+, Fedora, Rocky/AlmaLinux/CentOS Stream 9, Arch | `install.sh` | Xfce in the browser over HTTPS |
| Windows Server 2016+ with Desktop Experience | `install.ps1` | the built-in Remote Desktop, turned on safely |

Not supported yet: version 10 of Rocky, AlmaLinux and CentOS Stream. It has no Xvnc and no xrdp;
its way is GNOME's own headless Remote Desktop, which needs a browser gateway on top.
CentOS 7 and 8 get no updates any more and are refused.

The guide for users: https://abrdesk.com/docs/server-desktop/ and https://abrdesk.com/docs/windows-server/.

## Design

- One TCP port (8443). The display server listens on a socket only, which one user can reach.
- Two secrets: 192 random bits in the address (after `#`, so a browser does not send it with the
  page), checked before the desktop is reached; then the desktop's password. VNC passwords have
  at most 8 characters, so the address is what stops guessing.
- websockify and noVNC are downloaded at a fixed version and checked by SHA-256.
- Everything is in `/opt/abrdesk-desktop`, `/etc/abrdesk-desktop` and two systemd services.
  A second run updates and keeps the address; `--uninstall` removes it.

- On Arch the script wants `--upgrade-system`: new packages there need a full upgrade.
- `--cert` and `--key` are copied. Run the script again with them after each renewal.
- Someone without the address can still keep the page busy with open connections; the service
  has a cap (64 tasks, 512 MB), so the rest of the server is not affected.

## Tests

Tested on 2026-12-29: containers of Ubuntu 22.04 and 24.04, Debian 12 and 13, Fedora 43, Rocky 9,
CentOS Stream 9 and Arch; whole virtual machines of Rocky 9 (SELinux enforcing, firewalld) and
Ubuntu 24.04 (ufw, the Firefox snap), with a reboot and removal; Windows Server 2022 (settings,
`-Only`, `-Undo`, a wrong address, sign-in from another machine).

Not tested: Windows Server 2016, 2019 and 2025, AlmaLinux, ARM servers, a server at a real provider.
