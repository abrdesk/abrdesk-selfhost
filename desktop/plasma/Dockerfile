# Debian 13: xrdp 0.10 + Plasma 6 + pipewire-module-xrdp from official repos.
# Ubuntu 24.04 has xrdp 0.9 / Plasma 5; Arch has xrdp only in AUR (not reproducible).
#
# Everything root downloads is pinned: Debian's and Google's packages by their repositories'
# signatures, every other file by a SHA-256 written here (as in box/Dockerfile). A new version is
# a new number and a new sum in this file. Two exceptions: Google's repository keeps only Chrome's
# newest version, so the image gets the one of the day it is built; and Codex comes from npm by its
# exact version, checked against the sum npm's registry gives, not one written here.
# The dated tag, held to its digest (a tag can be pushed again)
FROM debian:trixie-20261104@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.UTF-8

# Install minimal KDE Plasma desktop, xrdp, audio, vazirmatn, and tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    plasma-desktop \
    plasma-workspace \
    kwin-x11 \
    breeze \
    breeze-icon-theme \
    konsole \
    dolphin \
    xrdp \
    xorgxrdp \
    dbus-x11 \
    pipewire \
    pipewire-pulse \
    pipewire-bin \
    wireplumber \
    pipewire-module-xrdp \
    pulseaudio-utils \
    fonts-vazirmatn \
    fonts-noto-color-emoji \
    locales \
    ca-certificates \
    curl \
    gpg \
    wget \
    sudo \
    xinput \
    xclip \
    x11-utils \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && sed -i -e 's/^# *en_US.UTF-8/en_US.UTF-8/' -e 's/^# *fa_IR UTF-8/fa_IR UTF-8/' /etc/locale.gen \
    && locale-gen

# Chrome from Google's signed repository. Of the key file only the key with Google's published
# fingerprint is kept (https://www.google.com/linuxrepositories/), and it is trusted for this
# repository only. The package then writes its own list with the same address and key.
RUN export GNUPGHOME=/tmp/gnupg && install -d -m 0700 $GNUPGHOME \
    && wget -qO /tmp/google.pub https://dl.google.com/linux/linux_signing_key.pub \
    && gpg --batch --quiet --no-autostart --import /tmp/google.pub \
    && gpg --batch --no-autostart --export EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796 > /usr/share/keyrings/google-chrome.gpg \
    && test -s /usr/share/keyrings/google-chrome.gpg \
    && rm -rf /tmp/gnupg /tmp/google.pub \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome-stable/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list \
    && apt-get update && apt-get install -y google-chrome-stable \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    # Every Chrome launch (menu, desktop icons, xdg-open, --app) without smooth scrolling:
    # its animation turns one scroll into many frames. Scrolling a long page sent 7 MB
    # instead of 17 MB to the browser on the test desktop (with WebP).
    && printf '#!/bin/sh\nexec /opt/google/chrome/google-chrome --disable-smooth-scrolling "$@"\n' > /usr/local/bin/google-chrome-udesk \
    && chmod +x /usr/local/bin/google-chrome-udesk \
    # Opt-in agent-accessible Chrome launcher (local-only CDP on 127.0.0.1:9222 with its own
    # non-default profile dir per Chrome 136+, leaving existing users' default profile untouched).
    && printf '#!/bin/sh\nexec /opt/google/chrome/google-chrome --disable-smooth-scrolling --user-data-dir="$HOME/.config/google-chrome-agent" --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222 "$@"\n' > /usr/local/bin/google-chrome-agent \
    && chmod +x /usr/local/bin/google-chrome-agent \
    && ln -sf /usr/local/bin/google-chrome-udesk /usr/bin/google-chrome-stable \
    && ln -sf /usr/local/bin/google-chrome-udesk /usr/bin/google-chrome

# Agentic AI tools (SPEC phase 4): git, Python, Node, code-server, Codex CLI; Claude Code
# is added for the desktop user further down (it needs Node 22, Debian ships 20).
# xdotool is for agents that drive the desktop (screenshots/input inside the session).
# Packages are installed with Bun (project standard), not npm. Node stays: the Codex
# CLI launcher runs on it. code-server replaces VS Code desktop: it is reached in the
# browser at <gateway>/code/ (behind the same sign-in) and from the desktop launcher.
ARG BUN_VERSION=1.4.3
ARG BUN_SHA256=3e730528d89775f03f87f05c06787c4df4099d0a37f3f252e7b829cb23816e18
ARG CODEX_VERSION=0.169.0
ARG CODE_SERVER_VERSION=4.141.0
ARG CODE_SERVER_SHA256=f384beb4f3ba207e0bca27d0dbd36dd825d5aa909d78c6d4baa8703eaf6b77ba
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    nodejs \
    python3 \
    python3-pip \
    python3-venv \
    ripgrep \
    unzip \
    xdotool \
    && wget -qO /tmp/bun.zip https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/bun-linux-x64.zip \
    && echo "${BUN_SHA256}  /tmp/bun.zip" | sha256sum -c - \
    && unzip -q -j /tmp/bun.zip '*/bun' -d /usr/local/bin && rm /tmp/bun.zip \
    && ln -s /usr/local/bin/bun /usr/local/bin/bunx \
    && BUN_INSTALL=/usr/local bun add -g @openai/codex@${CODEX_VERSION} \
    && wget -qO /tmp/code-server.deb https://github.com/coder/code-server/releases/download/v${CODE_SERVER_VERSION}/code-server_${CODE_SERVER_VERSION}_amd64.deb \
    && echo "${CODE_SERVER_SHA256}  /tmp/code-server.deb" | sha256sum -c - \
    && apt-get install -y /tmp/code-server.deb && rm /tmp/code-server.deb \
    && apt-get clean && rm -rf /var/lib/apt/lists/* /root/.bun/install/cache

# The desktop user: abrdesk, uid and gid 1000 (its password is set at start from
# UDESK_PASSWORD, see entrypoint.sh). It was `udesk` (the project's old name) in images built
# before 2026-11-16, so:
# - whoever starts this image must know its user: the orchestrator's PLASMA_USER is set with
#   PLASMA_IMAGE (deploy/k3s/README.md 2a); the RDP sign-in and the home folder's mount use it;
# - /home/udesk stays, as a link to the home folder: a computer made on an older image has
#   that path inside its own files (Claude Code's link in ~/.local/bin, the launchers on its
#   Desktop, Chrome's download folder), and the customer's own scripts may too;
# - names a computer's own files hold stay as they were: the launchers (udesk-*.desktop: the
#   Desktop folder of an older disk has them under these names, new names would show each
#   icon twice) and the clipboard helpers (udesk-clipd, udesk-clipguard: an older disk's
#   ~/.xsession starts them by name). So do UDESK_PASSWORD and UDESK_VSCODE, which older
#   orchestrators send.
RUN useradd -m -s /bin/bash -u 1000 abrdesk && \
    usermod -aG sudo abrdesk && \
    ln -s /home/abrdesk /home/udesk

# Light Plasma for RDP: every animation, blur or redraw costs bandwidth and CPU.
# Persian layout lives in kxkbrc: Plasma resets any setxkbmap done before it starts.
# Non-systemd boot, no compositing, no animations, no file indexer, no kwallet prompts.
# xrdp audio modules are loaded from xsession, so drop the duplicate autostart entry.
RUN mkdir -p /home/abrdesk/.config && \
    printf "[General]\nsystemdBoot=false\n" > /home/abrdesk/.config/startkderc && \
    printf "[Compositing]\nEnabled=false\nBackend=XRender\n" > /home/abrdesk/.config/kwinrc && \
    printf "[KDE]\nAnimationDurationFactor=0\n" > /home/abrdesk/.config/kdeglobals && \
    printf "[Basic Settings]\nIndexing-Enabled=false\n" > /home/abrdesk/.config/baloofilerc && \
    printf "[Wallet]\nEnabled=false\n" > /home/abrdesk/.config/kwalletrc && \
    printf "[Daemon]\nAutolock=false\nLockOnResume=false\n" > /home/abrdesk/.config/kscreenlockerrc && \
    printf "[Layout]\nLayoutList=us,ir\nOptions=grp:switch\nResetOldOptions=true\nUse=true\nDisplayNames=EN,FA\n" > /home/abrdesk/.config/kxkbrc && \
    rm -f /etc/xdg/autostart/pipewire-xrdp.desktop && \
    chown -R abrdesk:abrdesk /home/abrdesk/.config

# xrdp re-applies the X keyboard layout from xrdp_keyboard.ini on every RDP connection,
# overriding setxkbmap/Plasma: map the US client layout to us,ir. The XKB
# option (grp:switch) is restored by reconnectwm.sh (xrdp ignores "options" in that ini).
RUN sed -i 's/^rdp_layout_us=us$/rdp_layout_us=us,ir/' /etc/xrdp/xrdp_keyboard.ini
# Claude Code for the desktop user, laid out as its native installer does (the version's file
# in ~/.local/share/claude/versions, a link at ~/.local/bin/claude), so it updates itself as
# before; and menu and desktop launchers that open the CLI agents in a terminal
ARG CLAUDE_CODE_VERSION=2.1.311
ARG CLAUDE_CODE_SHA256=86dc1fcc69498159eaf15f446613e847010f9036bfbbdffd4c49350be8489ada
RUN wget -qO /tmp/claude https://downloads.claude.ai/claude-code-releases/${CLAUDE_CODE_VERSION}/linux-x64/claude \
    && echo "${CLAUDE_CODE_SHA256}  /tmp/claude" | sha256sum -c - \
    && install -d -o abrdesk -g abrdesk /home/abrdesk/.local /home/abrdesk/.local/bin /home/abrdesk/.local/share \
        /home/abrdesk/.local/share/claude /home/abrdesk/.local/share/claude/versions \
    && install -m 0755 -o abrdesk -g abrdesk /tmp/claude /home/abrdesk/.local/share/claude/versions/${CLAUDE_CODE_VERSION} \
    && rm /tmp/claude \
    && su - abrdesk -c "ln -s ~/.local/share/claude/versions/${CLAUDE_CODE_VERSION} ~/.local/bin/claude && ~/.local/bin/claude --version" \
    && mkdir -p /home/abrdesk/Desktop \
    && for agent in "claude:Claude Code" "codex:Codex"; do \
         cmd="${agent%%:*}"; name="${agent#*:}"; \
         printf "[Desktop Entry]\nType=Application\nName=%s\nComment=AI coding agent in a terminal\nExec=konsole --workdir /home/abrdesk -e bash -lc %s\nIcon=utilities-terminal\nTerminal=false\nCategories=Development;\n" \
           "$name" "$cmd" > /usr/share/applications/udesk-$cmd.desktop; \
         cp /usr/share/applications/udesk-$cmd.desktop /home/abrdesk/Desktop/; \
       done \
    # VS Code = code-server (started by entrypoint.sh on 127.0.0.1:8443 inside the desktop)
    && printf "[Desktop Entry]\nType=Application\nName=VS Code\nComment=code-server in the browser\nExec=google-chrome --app=http://127.0.0.1:8443/?folder=/home/abrdesk/workspace\nIcon=code\nTerminal=false\nCategories=Development;\n" \
         > /usr/share/applications/udesk-code.desktop \
    && cp /usr/share/applications/udesk-code.desktop /home/abrdesk/Desktop/ \
    && chmod +x /home/abrdesk/Desktop/*.desktop \
    && chown -R abrdesk:abrdesk /home/abrdesk/Desktop

# VNC view of the same Plasma session (xsession starts x11vnc on the session's display):
# a VNC gateway shows the desktop that RDP shows (vnc.example.com did, until 2026-10-30). Own layer, so the ones above stay cached.
RUN apt-get update && apt-get install -y --no-install-recommends x11vnc \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Developer tools and three more coding agents (owner, 2026-11-11: "all five agents by
# default; Python, Bun, npm too"). Own layers below the old ones, so those stay cached.
# - Node from nodejs.org (Debian's has no npm and is older); it comes first in PATH, and
#   Debian's nodejs is removed so there is one node. build-essential lets pip and npm
#   build native modules. uv: the Python package manager.
ARG NODE_VERSION=24.22.3
ARG NODE_SHA256=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb
ARG UV_VERSION=0.13.7
ARG UV_SHA256=c5221ff41b7892bfc223543883600125f6a47fe845093e0f5bdff4f359196d83
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config xz-utils \
    && apt-get purge -y nodejs && apt-get autoremove -y \
    && wget -qO /tmp/node.tar.xz https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --exclude='*.md' --exclude=LICENSE \
    && rm /tmp/node.tar.xz \
    && wget -qO /tmp/uv.tar.gz https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz \
    && echo "${UV_SHA256}  /tmp/uv.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/uv.tar.gz -C /usr/local/bin --strip-components=1 \
    && rm /tmp/uv.tar.gz \
    && node --version && npm --version && uv --version \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
# OpenCode, Antigravity CLI (agy) and Cursor Agent: the files each maker's own installer
# takes, in the places it puts them, without running the installer. They go into the image (/opt/agents, linked from /usr/local/bin), not the home folder: the
# home folder is copied onto every computer's disk (HOME_INIT, orchestrator/kube-templates.js)
# and these three take about 1.1 GB there. Owned by the desktop user, so an agent can
# update itself in a session; a restart brings back the image's version (a new image
# brings new versions). One launcher each, as for Claude Code and Codex above.
ARG OPENCODE_VERSION=2.6.7
ARG OPENCODE_SHA256=fdde270813c51927d3b1344f91465c253b92141c476639b72048be7a4448a1ab
ARG AGY_VERSION=1.6.4-4620199824064512
ARG AGY_SHA256=67034c90fbd89a50bf474a1031c2aef8a4af9233ee9bab085a103636cd417ff0
ARG CURSOR_VERSION=2026.12.23-045d656
ARG CURSOR_SHA256=a3e30342107d18925ec8f0caaddfdaea187ea05b7d8498259c34e3bbb5635094
RUN wget -qO /tmp/opencode.tgz https://registry.npmjs.org/@opencode/cli-linux-x64/-/cli-linux-x64-${OPENCODE_VERSION}.tgz \
    && echo "${OPENCODE_SHA256}  /tmp/opencode.tgz" | sha256sum -c - \
    && wget -qO /tmp/agy.tgz https://storage.googleapis.com/antigravity-public/antigravity-cli/${AGY_VERSION}/linux-x64/cli_linux_x64.tar.gz \
    && echo "${AGY_SHA256}  /tmp/agy.tgz" | sha256sum -c - \
    && wget -qO /tmp/cursor.tgz https://downloads.cursor.com/lab/${CURSOR_VERSION}/linux/x64/agent-cli-package.tar.gz \
    && echo "${CURSOR_SHA256}  /tmp/cursor.tgz" | sha256sum -c - \
    && install -d -o abrdesk -g abrdesk /opt/agents \
    && V=/opt/agents/.local/share/cursor-agent/versions/${CURSOR_VERSION} \
    && su abrdesk -s /bin/bash -c "set -e; cd /opt/agents; mkdir -p .opencode/bin .local/bin $V; \
        tar -xzf /tmp/opencode.tgz -C .opencode/bin --strip-components=2 package/bin/opencode; \
        tar -xzf /tmp/agy.tgz -C .local/bin antigravity; mv .local/bin/antigravity .local/bin/agy; \
        tar -xzf /tmp/cursor.tgz -C $V --strip-components=1; \
        ln -s $V/cursor-agent .local/bin/agent; ln -s $V/cursor-agent .local/bin/cursor-agent; \
        chmod 0755 .opencode/bin/opencode .local/bin/agy" \
    && rm /tmp/opencode.tgz /tmp/agy.tgz /tmp/cursor.tgz \
    && ln -s /opt/agents/.opencode/bin/opencode /usr/local/bin/opencode \
    && ln -s /opt/agents/.local/bin/agy /usr/local/bin/agy \
    && ln -s "$(readlink -f /opt/agents/.local/bin/cursor-agent)" /usr/local/bin/cursor-agent \
    && su - abrdesk -c 'bash -lc "opencode --version && agy --version && cursor-agent --version"' \
    && for agent in "opencode:OpenCode" "agy:Antigravity" "cursor-agent:Cursor Agent"; do \
         cmd="${agent%%:*}"; name="${agent#*:}"; \
         printf "[Desktop Entry]\nType=Application\nName=%s\nComment=AI coding agent in a terminal\nExec=konsole --workdir /home/abrdesk -e bash -lc %s\nIcon=utilities-terminal\nTerminal=false\nCategories=Development;\n" \
           "$name" "$cmd" > /usr/share/applications/udesk-$cmd.desktop; \
         cp /usr/share/applications/udesk-$cmd.desktop /home/abrdesk/Desktop/; \
       done \
    && chmod +x /home/abrdesk/Desktop/*.desktop \
    && chown -R abrdesk:abrdesk /home/abrdesk/Desktop

COPY reconnectwm.sh /etc/xrdp/reconnectwm.sh

COPY entrypoint.sh /entrypoint.sh
COPY xsession /home/abrdesk/.xsession
COPY udesk-clipd udesk-clipguard /usr/local/bin/

RUN chmod +x /entrypoint.sh /home/abrdesk/.xsession /etc/xrdp/reconnectwm.sh /usr/local/bin/udesk-clipd /usr/local/bin/udesk-clipguard && chown abrdesk:abrdesk /home/abrdesk/.xsession

EXPOSE 3389

ENTRYPOINT ["/entrypoint.sh"]
