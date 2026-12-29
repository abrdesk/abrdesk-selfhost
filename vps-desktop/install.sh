#!/usr/bin/env bash
# abrdesk: a desktop on your own Linux server, in the browser. No Docker, no account.
#
#   sudo bash install.sh                 install, or update an install and keep its address
#   sudo bash install.sh --new-password  the same, with a new address and a new password
#   sudo bash install.sh --uninstall     remove it (keeps the desktop packages and your user)
#
# Options: --port N (8443)   --user NAME (who the desktop belongs to)
#          --cert FILE --key FILE (your own certificate, PEM; else a self-signed one is made.
#            They are copied: run this again with them when the certificate is renewed)
#          --upgrade-system (Arch only, and needed there: see below)
#
# What runs afterwards:
#   abrdesk-desktop.service      Xvnc and Xfce as your user. It opens no TCP port, only a socket
#                                that the web service can reach.
#   abrdesk-desktop-web.service  websockify and noVNC over HTTPS, as its own user without rights.
#                                It passes a connection on only with the secret in the address;
#                                the desktop then asks for its password.
set -Eeuo pipefail
umask 022

OPT=/opt/abrdesk-desktop
ETC=/etc/abrdesk-desktop
RUN=/run/abrdesk-desktop
WEB_USER=abrdesk-web
DISPLAY_NO=20
UNITS=/etc/systemd/system
PAM=/etc/pam.d/abrdesk-desktop
TMPFILES=/etc/tmpfiles.d/abrdesk-desktop.conf

NOVNC_URL=https://github.com/novnc/noVNC/archive/refs/tags/v1.6.0.tar.gz
NOVNC_SHA=5066103959ef4e9b10f37e5a148627360dd8414e4cf8a7db92bdbd022e728aaa
WEBSOCKIFY_URL=https://github.com/novnc/websockify/archive/refs/tags/v0.13.0.tar.gz
WEBSOCKIFY_SHA=b6413e364efd04f3c92ec8c17747e3c4adc20157c2ef1c5d019a26d944a46df8

say() { printf '\n==> %s\n' "$*"; }
warn() { printf 'note: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# family ID VERSION_ID ID_LIKE: prints apt, dnf-el, dnf-fedora or arch, or says why not.
family() {
  local id=$1 ver=$2 like=$3 major=${2%%.*}
  case "$major" in ''|*[!0-9]*) major=0 ;; esac
  case "$id" in
    ubuntu) [ "$major" -ge 22 ] || { echo "Ubuntu $ver is too old. Use 22.04 or newer."; return 1; }; echo apt ;;
    debian) [ "$major" -eq 0 ] || [ "$major" -ge 12 ] || { echo "Debian $ver is too old. Use 12 or newer."; return 1; }; echo apt ;;
    fedora) echo dnf-fedora ;;
    rocky|almalinux|centos)
      if [ "$major" -ge 10 ]; then
        echo "$id $ver is not supported yet: version 10 no longer has the X display server this needs. Use version 9."; return 1
      fi
      [ "$major" -eq 9 ] || { echo "$id $ver is not supported. Use version 9."; return 1; }
      echo dnf-el ;;
    arch) echo arch ;;
    *)
      case " $like " in
        *" ubuntu "*|*" debian "*) echo apt ;;
        *" arch "*) echo arch ;;
        *) echo "$id is not supported. Supported: Ubuntu, Debian, Fedora, Rocky, AlmaLinux, CentOS Stream and Arch."; return 1 ;;
      esac ;;
  esac
}

install_packages() {
  case "$1" in
    apt)
      export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
      # a new server is often still updating itself: wait for that lock
      local apt=(apt-get -y -q -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confold)
      "${apt[@]}" update
      "${apt[@]}" install --no-install-recommends tigervnc-standalone-server tigervnc-tools \
        xfce4 xfce4-terminal dbus-x11 dbus-user-session xdg-utils xauth x11-xserver-utils adwaita-icon-theme fonts-dejavu-core \
        fonts-noto-core libpam-systemd procps python3 python3-numpy openssl curl ca-certificates iproute2 sudo
      "${apt[@]}" install --no-install-recommends firefox-esr || "${apt[@]}" install firefox \
        || warn "no browser was installed; install one yourself when you need it"
      ;;
    dnf-el|dnf-fedora)
      if [ "$1" = dnf-el ]; then
        dnf -y install epel-release dnf-plugins-core
        dnf config-manager --set-enabled crb
      fi
      dnf -y install --setopt=install_weak_deps=False tigervnc-server xfce4-session xfwm4 xfdesktop \
        xfce4-panel xfce4-settings xfce4-terminal Thunar dbus-x11 xdg-utils xorg-x11-xauth adwaita-icon-theme \
        dejavu-sans-fonts dejavu-sans-mono-fonts procps-ng python3 python3-numpy openssl tar gzip iproute sudo shadow-utils
      command -v curl >/dev/null || dnf -y install curl
      dnf -y install --setopt=install_weak_deps=False firefox \
        || warn "no browser was installed; install one yourself when you need it"
      ;;
    arch)
      # Arch supports no partial upgrade: new packages need the whole system up to date
      pacman -Syu --noconfirm --needed tigervnc xfce4-session xfwm4 xfdesktop xfce4-panel \
        xfce4-settings xfce4-terminal thunar xdg-utils xorg-xauth adwaita-icon-theme ttf-dejavu noto-fonts \
        procps-ng python python-numpy openssl curl tar gzip iproute2 sudo firefox
      ;;
  esac
}

# fetch URL SHA256 NAME: unpack a pinned release in $WORK; a download that differs is never unpacked
fetch() {
  local tgz=$WORK/download.tgz new=$WORK/$3
  curl -fsSL --retry 3 --connect-timeout 20 --max-time 300 -o "$tgz" "$1" || die "could not download $1"
  echo "$2  $tgz" | sha256sum -c --quiet - || die "the download $1 is not the file we expect; nothing was installed from it"
  mkdir "$new"
  tar xzf "$tgz" -C "$new" --strip-components=1 --no-same-owner
  chmod -R a+rX "$new"
}

random() { # random LENGTH: letters and digits that are not mistaken for each other
  local s=''
  while [ "${#s}" -lt "$1" ]; do s+=$(openssl rand -base64 96 | tr -dc 'a-km-zA-HJ-NP-Z2-9'); done
  printf '%s' "${s:0:$1}"
}

address() { ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1; }

is_private() { case "$1" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|169.254.*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;; esac; return 1; }

ufw_on() { command -v ufw >/dev/null && ufw status 2>/dev/null | grep '^Status: active' >/dev/null; }
firewalld_on() { command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; }

# Only a rule this script added is noted, so only that one is removed again.
open_port() {
  if ufw_on && ! ufw status | grep -E "^$1/tcp +ALLOW" >/dev/null; then
    ufw allow "$1/tcp" comment abrdesk-desktop >/dev/null; echo "ufw $1" > "$ETC/firewall"
  elif firewalld_on && ! firewall-cmd -q --query-port="$1/tcp"; then
    firewall-cmd -q --permanent --add-port="$1/tcp"; firewall-cmd -q --add-port="$1/tcp"; echo "firewalld $1" > "$ETC/firewall"
  fi
}
close_port() {
  [ -f "$ETC/firewall" ] || return 0
  local kind port; read -r kind port < "$ETC/firewall"
  case "$kind" in
    ufw) ufw delete allow "$port/tcp" >/dev/null || true ;;
    firewalld) firewall-cmd -q --permanent --remove-port="$port/tcp" || true; firewall-cmd -q --remove-port="$port/tcp" || true ;;
  esac
  rm -f "$ETC/firewall"
}

uninstall() {
  systemctl disable --now abrdesk-desktop-web.service abrdesk-desktop.service 2>/dev/null || true
  close_port
  rm -f "$UNITS/abrdesk-desktop.service" "$UNITS/abrdesk-desktop-web.service" "$PAM" "$TMPFILES"
  systemctl daemon-reload
  local unknown=''; if [ -s "$ETC/unfinished" ]; then unknown=$(cat "$ETC/unfinished"); fi
  rm -rf "$OPT" "$ETC" "$RUN"
  if id "$WEB_USER" >/dev/null 2>&1; then userdel "$WEB_USER"; fi
  echo "Removed. The desktop packages, your user and your files were kept."
  if [ -n "$unknown" ]; then echo "The user $unknown has a password nobody was shown. Set one with: passwd $unknown"; fi
}

write_files() { # write_files USER PORT
  local home group; home=$(getent passwd "$1" | cut -d: -f6); group=$(id -gn "$1")
  cat > "$OPT/session" <<END
#!/usr/bin/env bash
# The desktop: Xvnc on a socket, then Xfce. Ends when either of them ends; systemd starts it again.
# this file name: Ubuntu's Firefox (a snap) may read no other in that folder
export DISPLAY=:$DISPLAY_NO XAUTHORITY="\$XDG_RUNTIME_DIR/.Xauthority"
export XDG_SESSION_TYPE=x11 XDG_CURRENT_DESKTOP=XFCE
umask 077
: > "\$XAUTHORITY"
xauth -q add "\$DISPLAY" . "\$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
Xvnc "\$DISPLAY" -auth "\$XAUTHORITY" -rfbport -1 -rfbunixpath $RUN/vnc.sock -rfbunixmode 0660 \\
  -SecurityTypes VncAuth -PasswordFile $ETC/vnc-password -geometry 1440x900 -depth 24 \\
  -AlwaysShared -desktop "\$(uname -n)" -nolisten tcp &
xvnc=\$!
trap 'kill "\$xvnc" 2>/dev/null; exit 1' TERM INT
trap 'kill "\$xvnc" 2>/dev/null' EXIT
i=0
while ! xauth -q list >/dev/null || [ ! -S $RUN/vnc.sock ] || [ ! -S /tmp/.X11-unix/X$DISPLAY_NO ]; do
  i=\$((i + 1)); [ "\$i" -gt 100 ] && { echo "Xvnc did not start" >&2; exit 1; }
  kill -0 "\$xvnc" || exit 1
  sleep 0.1
done
umask 022
# the user's own bus, which snap programs need; one of its own where there is none
if [ -S "\$XDG_RUNTIME_DIR/bus" ]; then
  export DBUS_SESSION_BUS_ADDRESS="unix:path=\$XDG_RUNTIME_DIR/bus"
  dbus-update-activation-environment --systemd DISPLAY XAUTHORITY XDG_CURRENT_DESKTOP XDG_SESSION_TYPE || true
  xfce4-session &
else
  dbus-run-session -- xfce4-session &
fi
wait -n
exit 1
END
  chmod 755 "$OPT/session"

  cat > "$OPT/web" <<END
# websockify, with a plain fork for each connection. Python 3.14 loads the whole program again
# for each one otherwise, which let 200 idle connections keep the server busy for half a minute.
import multiprocessing, sys
sys.path.insert(0, "$OPT/websockify")
multiprocessing.set_start_method("fork")
import websockify.websocketproxy
websockify.websocketproxy.websockify_init()
END

  cat > "$PAM" <<'END'
# A login session (own runtime folder, seen by loginctl) for abrdesk-desktop.service
auth     required pam_deny.so
account  required pam_unix.so
session  required pam_loginuid.so
session  optional pam_limits.so
session  required pam_systemd.so
END
  # setgid: the socket gets the web service's group; nobody else can enter the folder
  echo "d $RUN 2750 $1 $WEB_USER -" > "$TMPFILES"

  cat > "$UNITS/abrdesk-desktop.service" <<END
[Unit]
Description=abrdesk desktop for $1
After=network.target systemd-user-sessions.service
StartLimitIntervalSec=0

[Service]
User=$1
Group=$group
PAMName=abrdesk-desktop
WorkingDirectory=$home
ExecStartPre=-/bin/rm -f $RUN/vnc.sock
ExecStart=$OPT/session
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
END

  local cap=''
  [ "$2" -ge 1024 ] || cap=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\n'
  cat > "$UNITS/abrdesk-desktop-web.service" <<END
[Unit]
Description=abrdesk desktop in the browser
After=network.target abrdesk-desktop.service

[Service]
User=$WEB_USER
${cap}WorkingDirectory=$OPT/websockify
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 $OPT/web --web=$OPT/novnc --file-only --ssl-only --ssl-version=tlsv1_2 --cert=$ETC/tls.crt --key=$ETC/tls.key --token-plugin=TokenFile --token-source=$ETC/tokens --heartbeat=30 $2
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
TasksMax=64
MemoryMax=512M
OOMPolicy=continue
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
END
}

main() {
  local port='' user='' cert='' key='' new='' remove='' upgrade=''
  while [ $# -gt 0 ]; do
    case "$1" in
      --port|--user|--cert|--key) [ $# -ge 2 ] || die "$1 needs a value"; printf -v "${1#--}" %s "$2"; shift 2 ;;
      --new-password) new=1; shift ;;
      --upgrade-system) upgrade=1; shift ;;
      --uninstall) remove=1; shift ;;
      -h|--help) echo "usage: sudo bash install.sh [--port N] [--user NAME] [--cert FILE --key FILE] [--new-password] [--upgrade-system] | --uninstall"; return 0 ;;
      *) die "unknown option: $1" ;;
    esac
  done
  [ "$(id -u)" -eq 0 ] || die "this needs administrator rights. Run it with sudo."
  [ -d /run/systemd/system ] || die "this server does not run systemd, which the desktop needs."
  if [ -n "$remove" ]; then uninstall; return 0; fi

  # an update keeps what was chosen before
  local old_port='' old_user=''
  if [ -f "$ETC/settings" ]; then { read -r old_port; read -r old_user; } < "$ETC/settings"; fi
  port=${port:-${old_port:-8443}}; user=${user:-${old_user:-}}
  [[ $port =~ ^[1-9][0-9]{0,4}$ ]] && [ "$port" -le 65535 ] || die "--port must be a number from 1 to 65535"
  { [ -z "$cert" ] && [ -z "$key" ]; } || { [ -r "$cert" ] && [ -r "$key" ]; } || die "--cert and --key go together, and both files must be readable"
  if [ -z "$user" ]; then
    user=${SUDO_USER:-}; { [ -n "$user" ] && [ "$user" != root ]; } || user=abrdesk
  fi
  [[ $user =~ ^[a-z_][a-z0-9_-]{0,30}$ ]] || die "the user name $user cannot be used"
  [ "$user" != root ] || die "the desktop does not run as root; give another --user"

  local fam ID='' VERSION_ID='' ID_LIKE='' PRETTY_NAME=''
  # shellcheck disable=SC1091
  . /etc/os-release
  fam=$(family "$ID" "$VERSION_ID" "$ID_LIKE") || die "$fam"
  if [ "$fam" = arch ] && [ -z "$upgrade" ]; then
    die "Arch can install new packages only together with an upgrade of the whole system (kernel and databases too). If that is fine on this server, run this again with --upgrade-system."
  fi
  local free_mb mem_mb
  free_mb=$(df -Pm / | awk 'NR==2 {print $4}'); mem_mb=$(awk '/^MemTotal/ {print int($2/1024)}' /proc/meminfo)
  [ "$free_mb" -ge 3000 ] || die "a desktop needs 3 GB of free disk; this server has $free_mb MB"
  [ "$mem_mb" -ge 900 ] || warn "this server has $mem_mb MB of memory; a desktop with a browser needs 2 GB to be comfortable"

  say "${PRETTY_NAME:-$ID}: installing the desktop (some minutes)"
  install_packages "$fam"
  if [ "$port" != "$old_port" ] && ss -Hltn "sport = :$port" | grep . >/dev/null; then
    die "port $port is in use on this server; choose another with --port"
  fi

  say "Setting up the desktop"
  WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
  mkdir -p "$OPT" "$ETC"
  # closed until every secret in it has its own rights; an update leaves it open, or the running
  # desktop could not read its files, for good if the update fails
  [ -e "$ETC/settings" ] || chmod 700 "$ETC"
  # a run that ended before it showed the passwords: make new ones, nobody knows the old
  if [ -e "$ETC/unfinished" ]; then new=1; fi
  fetch "$NOVNC_URL" "$NOVNC_SHA" novnc
  fetch "$WEBSOCKIFY_URL" "$WEBSOCKIFY_SHA" websockify
  # websockify writes the address of each connection, with the secret in it, to the system log
  sed -i "/self.log_message(\"%s: Path: '%s'\", client_addr, self.path)/s/self.path)/urlparse(self.path).path)/; s/^from http.server import SimpleHTTPRequestHandler/&\nfrom urllib.parse import urlparse/" "$WORK/websockify/websockify/websockifyserver.py"
  grep -q 'client_addr, urlparse(self.path).path)' "$WORK/websockify/websockify/websockifyserver.py" || die "could not keep the secret out of the log"
  # both are here and right: only now the ones in use are replaced
  local part; for part in novnc websockify; do rm -rf "${OPT:?}/$part"; mv "$WORK/$part" "$OPT/$part"; done

  local user_password=''
  if ! id "$user" >/dev/null 2>&1; then
    echo "$user" > "$ETC/unfinished"
    useradd -m -s /bin/bash "$user"
    user_password=$(random 16); echo "$user:$user_password" | chpasswd
    if getent group sudo >/dev/null; then usermod -aG sudo "$user"; else
      usermod -aG wheel "$user"
      # Arch ships the wheel rule switched off
      [ "$fam" != arch ] || { echo "$user ALL=(ALL:ALL) ALL" > /etc/sudoers.d/abrdesk-desktop-user; chmod 440 /etc/sudoers.d/abrdesk-desktop-user; }
    fi
  elif [ "$(cat "$ETC/unfinished" 2>/dev/null)" = "$user" ]; then
    user_password=$(random 16); echo "$user:$user_password" | chpasswd
  fi
  id "$WEB_USER" >/dev/null 2>&1 || useradd -r -U -M -d / -s "$(command -v nologin || echo /bin/false)" "$WEB_USER"

  local password='' token
  if [ -n "$new" ] || [ ! -s "$ETC/vnc-password" ]; then
    [ -e "$ETC/unfinished" ] || : > "$ETC/unfinished"
    password=$(random 8)   # the VNC protocol uses no more than 8; the secret address is what stops guessing
    printf '%s\n' "$password" | vncpasswd -f > "$ETC/vnc-password"
    token=$(openssl rand -hex 24); echo "$token: unix_socket:$RUN/vnc.sock" > "$ETC/tokens"
  fi
  token=$(cut -d: -f1 "$ETC/tokens")
  local ip; ip=$(address) || ip=''; ip=${ip:-127.0.0.1}
  if [ -n "$cert" ]; then
    cat "$cert" > "$ETC/tls.crt"; cat "$key" > "$ETC/tls.key"; rm -f "$ETC/self-signed"
  elif [ ! -s "$ETC/tls.key" ]; then
    (umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$(uname -n | cut -c1-60)" \
      -addext "subjectAltName=IP:$ip" -keyout "$ETC/tls.key" -out "$ETC/tls.crt" 2>/dev/null)
    : > "$ETC/self-signed"
  fi
  chown "root:$(id -gn "$user")" "$ETC/vnc-password"; chown "$user" "$ETC/vnc-password"; chmod 400 "$ETC/vnc-password"
  chown "root:$WEB_USER" "$ETC/tokens" "$ETC/tls.key" "$ETC/tls.crt"; chmod 640 "$ETC/tokens" "$ETC/tls.key" "$ETC/tls.crt"
  chmod 755 "$ETC"
  write_files "$user" "$port"
  if [ "$port" != "$old_port" ]; then close_port; fi
  open_port "$port"
  printf '%s\n%s\n' "$port" "$user" > "$ETC/settings"

  systemctl daemon-reload
  systemctl stop abrdesk-desktop-web.service abrdesk-desktop.service 2>/dev/null || true
  rm -rf "$RUN"; systemd-tmpfiles --create "$TMPFILES"
  systemctl enable -q abrdesk-desktop.service abrdesk-desktop-web.service
  systemctl start abrdesk-desktop.service abrdesk-desktop-web.service

  local i=0
  until [ -S "$RUN/vnc.sock" ] && pgrep -u "$user" -x xfwm4 >/dev/null \
        && curl -ksf --max-time 3 -o /dev/null "https://127.0.0.1:$port/vnc.html"; do
    i=$((i + 1)); [ "$i" -le 60 ] || die "the desktop did not start. See: journalctl -u abrdesk-desktop -u abrdesk-desktop-web"
    sleep 1
  done

  local host=$ip
  if is_private "$ip" || [ "$ip" = 127.0.0.1 ]; then host=YOUR-SERVER-ADDRESS; fi
  say "Ready. Open this address in your browser:"
  printf '\n  https://%s:%s/vnc.html#autoconnect=1&resize=remote&path=websockify%%3Ftoken%%3D%s\n\n' "$host" "$port" "$token"
  if [ -n "$password" ]; then printf '  Desktop password:  %s\n' "$password"; else echo "  Desktop password:  unchanged (--new-password makes a new one)"; fi
  if [ -n "$user_password" ]; then printf '  User on the server: %s, password %s (sudo asks for it)\n' "$user" "$user_password"; fi
  rm -f "$ETC/unfinished"
  echo
  if [ "$host" != "$ip" ]; then echo "  Put the public address of your server in place of $host."; fi
  if [ -f "$ETC/self-signed" ]; then
    echo "  The browser warns about the certificate once: it is your server's own. Its fingerprint:"
    openssl x509 -in "$ETC/tls.crt" -noout -fingerprint -sha256 | sed 's/.*=/  /'
  fi
  echo "  Keep the address and the password secret. Together they open this server's desktop."
  echo "  If it does not open, allow TCP port $port in your provider's firewall."
}

# "main" is read last, so a download that was cut off runs nothing
if [ -z "${ABRDESK_TEST:-}" ]; then main "$@"; fi
