#!/bin/bash
set -e

# Desktop/RDP password comes from the environment (.env), never from the image
if [ -z "$UDESK_PASSWORD" ]; then
    echo "UDESK_PASSWORD must be set" >&2
    exit 1
fi

# The desktop user of this image (uid and gid 1000). It was `udesk` in images built before
# 2026-11-16 (desktop/plasma/Dockerfile).
DESKTOP_USER=abrdesk
OLD_USER=udesk
# The account files may not be this image's: a computer's kept system changes (lasting root,
# orchestrator/kube-templates.js) lie over /etc, and a disk that was used on an older image
# can hold that image's passwd, group or shadow, where uid 1000 is still `udesk`. Then the
# same account gets this image's name (its password, groups and files stay): without it the
# password below could not be set and the computer would not start. Nothing to do on a
# computer whose account files are the image's. No customer process runs yet.
desktop_account() {
    if ! getent group "$DESKTOP_USER" >/dev/null; then
        if [ "$(getent group "$OLD_USER" | cut -d: -f3)" = 1000 ]; then groupmod -n "$DESKTOP_USER" "$OLD_USER"
        else groupadd -o -g 1000 "$DESKTOP_USER"; fi
        echo "entrypoint: the group $DESKTOP_USER was missing from the kept system files: put back" >&2
    fi
    if ! getent passwd "$DESKTOP_USER" >/dev/null; then
        if [ "$(id -u "$OLD_USER" 2>/dev/null)" = 1000 ]; then usermod -l "$DESKTOP_USER" -d "/home/$DESKTOP_USER" "$OLD_USER"
        else useradd -M -o -u 1000 -g 1000 -G sudo -s /bin/bash -d "/home/$DESKTOP_USER" "$DESKTOP_USER"; fi
        echo "entrypoint: the user $DESKTOP_USER was missing from the kept system files: put back" >&2
    fi
    # A kept group file beside the image's passwd: the old name is no user any more, and its
    # places in the groups (sudo) are this user's
    if ! getent passwd "$OLD_USER" >/dev/null; then
        for f in /etc/group /etc/gshadow; do
            if [ -f "$f" ] && grep -qE "^([^:]*:){3}([^:]*,)?$OLD_USER(,|\$)" "$f"; then
                sed -i -E ":a; s/^(([^:]*:){3}([^:]*,)?)$OLD_USER(,|\$)/\\1$DESKTOP_USER\\4/; ta" "$f"
                echo "entrypoint: $f named $OLD_USER as a member: now $DESKTOP_USER" >&2
            fi
        done
        # ...and its ranges of ids for user namespaces (usermod -l leaves them under the old name)
        for f in /etc/subuid /etc/subgid; do
            if [ -f "$f" ] && ! grep -q "^$DESKTOP_USER:" "$f"; then sed -i "s/^$OLD_USER:/$DESKTOP_USER:/" "$f"; fi
        done
    fi
}
# --account-only: the account repair alone, then exit (the own-screen wrapper runs it before its own uid check,
# so an old disk's user is put back before that check; docs/cloud-own-screen.md review 3 C)
if [ "${1:-}" = "--account-only" ]; then
    desktop_account || echo "entrypoint: the desktop user could not be checked" >&2
    exit 0
fi
desktop_account || echo "entrypoint: the desktop user could not be checked" >&2
echo "$DESKTOP_USER:$UDESK_PASSWORD" | chpasswd

# The home folder is the user's. Root does one thing in it: give it all to the user (with
# -R, chown changes a link itself and never what it points to). Everything else there is
# done as the user (as_user), so a link put in the home folder cannot take root's mkdir,
# chown or a written file to a system folder (security review 2026-11-13: a link at
# ~/workspace to /etc made /etc the user's, and the user root). None of it stops the start.
chown -R 1000:1000 "/home/$DESKTOP_USER"
as_user() { su "$DESKTOP_USER" -s /bin/sh -c "$1"; }
as_user 'mkdir -p ~/.config' || echo "entrypoint: ~/.config could not be made" >&2
# The same password for VNC (x11vnc, started by xsession; VNC uses its first 8 characters)
as_user 'mkdir -p ~/.vnc && x11vnc -storepasswd "$UDESK_PASSWORD" ~/.vnc/passwd && chmod 600 ~/.vnc/passwd' >/dev/null 2>&1 \
    || echo "entrypoint: the VNC password could not be written" >&2
# The session file is kept in the home folder, so a computer made from an older image still has
# its first one, whose x11vnc listened on every address: inside the computer only, as xsession has now
as_user 'if [ -f ~/.xsession ]; then sed -i "/x11vnc .*-localhost/! s/ -rfbport 5900 / -localhost&/" ~/.xsession; fi' \
    || echo "entrypoint: the old session file could not be checked" >&2

# Clear stale locks
# (an older disk's ~/.xsession still uses /tmp/runtime-udesk)
rm -rf /var/run/xrdp/* /tmp/.X* /tmp/.xrdp* /tmp/runtime-udesk "/tmp/runtime-$DESKTOP_USER"
as_user 'find ~/.config/google-chrome/ -name "Singleton*" -delete' 2>/dev/null || true

# Configure xrdp
sed -i 's/security_layer=negotiate/security_layer=rdp/g' /etc/xrdp/xrdp.ini 2>/dev/null || true
sed -i 's/crypt_level=high/crypt_level=none/g' /etc/xrdp/xrdp.ini 2>/dev/null || true

# Start dbus system daemon
mkdir -p /var/run/dbus
dbus-daemon --system --fork 2>/dev/null || true

# Generate xrdp RSA keys if missing
if [ ! -f /etc/xrdp/rsakeys.ini ]; then
    xrdp-keygen xrdp /etc/xrdp/rsakeys.ini 2>/dev/null || true
fi

# code-server (VS Code in the browser). No password of its own, so it listens only inside the
# computer (127.0.0.1): the desktop's own Chrome opens it there, and on k3s the Files agent (the
# same pod) passes the gateway's /code/ to it. Restarted if it ever exits.
as_user 'mkdir -p ~/workspace ~/.local/share/code-server' || echo "entrypoint: the code-server folders could not be made" >&2
# Only when the computer has the VS Code add-on: the orchestrator sets UDESK_VSCODE (off = not started;
# unset = on, as before the add-on).
if [ "${UDESK_VSCODE:-on}" != "off" ]; then
su - "$DESKTOP_USER" -c 'while true; do code-server --bind-addr 127.0.0.1:8443 --auth none --disable-telemetry --disable-update-check "$HOME/workspace" >> /tmp/code-server.log 2>&1; sleep 2; done' &
fi

/usr/sbin/xrdp-sesman &
exec /usr/sbin/xrdp --nodaemon
