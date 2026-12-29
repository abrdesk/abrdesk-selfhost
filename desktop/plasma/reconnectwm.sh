#!/bin/sh
# Run by xrdp inside the session on every reconnect.
# xrdp reloads the X keymap from the RDP client on each connection and drops XKB
# options (xrdp_keyboard.ini gives the us,ir layout, but its "options" key is ignored),
# so restore grp:switch here: Right Alt held = Persian group. The web client holds it
# while sending Persian characters (see tools/gen-fa-keymap.py).
sleep 1
setxkbmap -layout us,ir -option -option grp:switch
