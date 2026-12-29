#!/usr/bin/env bash
# Runs the desktop app in the node VM (e2e/vm.sh) against the daemon there, as an ordinary user under a headless sway,
# and takes a screenshot of it: installed setgid and registered as a trusted client, the way its package installs it.
#
#   scripts/ui-vm.sh <output dir> [setup] [daemon.toml]
#
# setup: a shell snippet run as root in the VM once the app is up (to make history, or connections to prompt for). It
# can call `page <name>` (a sidebar entry: rules, devices, ...), `click <x> <y>`, `right_click <x> <y>` and `drag <x1> <y1> <x2> <y2>`, `scroll <x> <y> <steps> <ms>` (the virtual pointer, through
# snitchhiker-e2e), `type_text <text>` and `key <name>`
# (the virtual keyboard: `key Return`), and `shot <name>` (a screenshot, <name>.png in the output dir); a screenshot
# `final.png` is taken after it.
# daemon.toml: settings for the daemon meanwhile; the packaged file is put back afterwards.
# SNITCHHIKER_UI_PREFS: the app's ui.toml (`appearance = "dark"`), written before it starts.
# SNITCHHIKER_UI_BEFORE: a shell snippet run as root once the daemon is up, before the app starts.
# SNITCHHIKER_UI_PROMPTS=1: the prompt window is shown (in the bottom right corner); otherwise it is kept out of sight.
# SNITCHHIKER_UI_REMOTE=1: the node's remote access (snitchhiker-remote.service) runs meanwhile, with the packaged
# remote.toml.
#
# Nothing of this runs on the host but the build and the copies.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?usage: scripts/ui-vm.sh <output dir> [setup] [daemon.toml]}
setup=${2:-}
config=${3:-}
cargo build -q --release -p snitchhiker-daemon -p snitchhiker-ui -p snitchhiker-bridge -p snitchhiker-e2e
e2e/vm.sh node up >/dev/null
# The packages, as users get them, when the VM doesn't have them yet (one not kept from e2e/run.sh).
if ! e2e/vm.sh node ssh 'getent group snitchhiker-ui && getent passwd snitchhiker-remote' >/dev/null; then
  SNITCHHIKER_REMOTE=target/release/snitchhiker-remote \
    mise x nfpm -- scripts/package.sh x86_64 target/release/snitchhikerd target/ui-vm-packages >/dev/null
  e2e/vm.sh node put target/ui-vm-packages/snitchhiker-x86_64.pkg.tar.zst /tmp/snitchhiker.pkg.tar.zst
  e2e/vm.sh node put target/ui-vm-packages/snitchhiker-remote-x86_64.pkg.tar.zst /tmp/snitchhiker-remote.pkg.tar.zst
  e2e/vm.sh node ssh 'while pgrep -x pacman >/dev/null; do sleep 0.5; done; sudo rm -f /var/lib/pacman/db.lck;
    sudo pacman -U --noconfirm --overwrite "/usr/bin/snitchhiker*" /tmp/snitchhiker.pkg.tar.zst \
      /tmp/snitchhiker-remote.pkg.tar.zst >/dev/null'
fi
e2e/vm.sh node put target/release/snitchhiker-remote /tmp/snitchhiker-remote-ui
e2e/vm.sh node put target/release/snitchhiker-ui /tmp/snitchhiker-ui
e2e/vm.sh node put target/release/snitchhiker-e2e /tmp/snitchhiker-e2e-new
e2e/vm.sh node put target/release/snitchhikerd /tmp/snitchhikerd-ui
e2e/vm.sh node ssh "sudo bash -s" <<SCRIPT
set -euo pipefail
# The daemon of this tree too, over the packaged one (the rest of the package stays).
install -m 755 /tmp/snitchhikerd-ui /usr/bin/snitchhikerd
# Moved, not copied over: the one that holds the pointer of the session before still runs.
mv -f /tmp/snitchhiker-e2e-new /tmp/snitchhiker-e2e-ui
install -m 755 /tmp/snitchhiker-remote-ui /usr/bin/snitchhiker-remote
install -o root -g snitchhiker-ui -m 2755 /tmp/snitchhiker-ui /usr/bin/snitchhiker-ui
install -d -o root -g snitchhiker-ui -m 1770 /var/cache/snitchhiker-ui
install -d -o root -g snitchhiker-ui -m 1770 /var/lib/snitchhiker-ui
# Every run starts with this machine's node alone (a remote node added by an earlier run would add the node column).
rm -f /var/lib/snitchhiker-ui/*/nodes.toml
snitchhikerd trust-client /usr/bin/snitchhiker-ui >/dev/null
cp /etc/snitchhiker/daemon.toml /tmp/daemon.toml.packaged
if [ -n '${config}' ]; then printf '%s\n' '${config}' > /etc/snitchhiker/daemon.toml; fi
# The test user administers the node from the app: a group of its own for that, which grants nothing else.
groupadd -f e2e-admins
usermod -aG e2e-admins mallory
grep -q '^admin_groups' /etc/snitchhiker/daemon.toml || printf 'admin_groups = ["e2e-admins"]\n' >> /etc/snitchhiker/daemon.toml
# What an earlier run left connecting would be asked about again as the app starts.
pkill -x curl || true
pkill -f /opt/tool/versions || true
# The VM's clock is synchronized whenever its service gets to it: a prompt for that would come between what a scenario
# asks and answers, or move what it clicks.
systemctl stop systemd-timesyncd || true
systemctl restart snitchhikerd
if [ -n '${SNITCHHIKER_UI_REMOTE:-}' ]; then
  systemctl start snitchhiker-remote
  for _ in \$(seq 100); do grep -q '^this node' < <(snitchhiker devices) && break; sleep 0.1; done
fi
# Before the app starts (SNITCHHIKER_UI_BEFORE): history seeded into the node, rules made, for the app to load.
${SNITCHHIKER_UI_BEFORE:-}
uid=\$(id -u mallory)
# The app's own preferences (SNITCHHIKER_UI_PREFS, ui.toml's text): dark or light screenshots.
install -d -o mallory /home/mallory/.config/snitchhiker
if [ -n '${SNITCHHIKER_UI_PREFS:-}' ]; then
  printf '%s\n' '${SNITCHHIKER_UI_PREFS:-}' > /home/mallory/.config/snitchhiker/ui.toml
else
  rm -f /home/mallory/.config/snitchhiker/ui.toml
fi
install -d -o mallory -m 700 /run/user/\$uid
# until_true <seconds> <command>: runs it until it succeeds, so many seconds at most.
until_true() { local end=\$((SECONDS + \$1)); shift; until "\$@"; do [ \$SECONDS -lt \$end ] || return 0; sleep 0.2; done; }
# The session of an earlier run, and its socket: the app would be started in it, or its window taken for the new one's.
pkill -u mallory -x sway || true
pkill -u mallory -f snitchhiker-ui || true
pkill -u mallory -x mako || true
pkill -u mallory -x dbus-daemon || true
gone() { ! pgrep -u mallory -x "sway|mako|dbus-daemon" >/dev/null && ! pgrep -u mallory -f snitchhiker-ui >/dev/null; }
until_true 10 gone
rm -f /run/user/\$uid/wayland-1 /run/user/\$uid/wayland-1.lock
# The prompt window floats, as the documentation tells sway users to have it (sway tiles new windows otherwise). With
# SNITCHHIKER_UI_PROMPTS=1 it shows in the bottom right corner, without taking the keyboard; otherwise it is kept out
# of sight (the scratchpad), so that prompts for the VM's own traffic don't cover what scenarios about something
# else click.
if [ -n '${SNITCHHIKER_UI_PROMPTS:-}' ]; then
  printf '%s\n' 'for_window [app_id="snitchhiker-prompt"] floating enable, move position 616 354' \
    'no_focus [app_id="snitchhiker-prompt"]' > /tmp/sway.conf
else
  printf '%s\n' 'for_window [app_id="snitchhiker-prompt"] floating enable, move scratchpad' \
    'no_focus [app_id="snitchhiker-prompt"]' > /tmp/sway.conf
fi
chmod 644 /tmp/sway.conf
# One session bus for sway, the notification server (mako) and the app; its address is kept for makoctl.
runuser -u mallory -- env XDG_RUNTIME_DIR=/run/user/\$uid WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 \
  WLR_RENDERER=pixman dbus-run-session -- sh -c '
    echo "\$DBUS_SESSION_BUS_ADDRESS" > "\$XDG_RUNTIME_DIR/bus-address"
    sway -c /tmp/sway.conf >/tmp/sway.log 2>&1 &
    while [ ! -S "\$XDG_RUNTIME_DIR/wayland-1" ]; do sleep 0.1; done
    export WAYLAND_DISPLAY=wayland-1
    # A pointer that stays: a click is lost if it comes before the app has noticed that the session has a pointer.
    /tmp/snitchhiker-e2e-ui --hold-pointer >/tmp/pointer.log 2>&1 &
    mako >/tmp/mako.log 2>&1 &
    LANG=C.UTF-8 /usr/bin/snitchhiker-ui >/tmp/ui.log 2>&1
  ' </dev/null >/dev/null 2>&1 &
for _ in \$(seq 50); do [ -S /run/user/\$uid/wayland-1 ] && break; sleep 0.1; done
rm -rf /tmp/ui-shots && install -d -m 755 /tmp/ui-shots
session() { runuser -u mallory -- env XDG_RUNTIME_DIR=/run/user/\$uid WAYLAND_DISPLAY=wayland-1 "\$@"; }
# Whether the app's window is there: a click before that is lost.
window() {
  session env SWAYSOCK="/run/user/\$uid/sway-ipc.\$uid.\$(pgrep -n -u mallory -x sway).sock" swaymsg -t get_tree \
    | grep -c '"app_id": "snitchhiker"' >/dev/null
}
# Whether the screen stays the same for a moment: the page is drawn, with what the app was told by then.
still() { local before; before=\$(session grim - | sha256sum); sleep 0.3; [ "\$(session grim - | sha256sum)" = "\$before" ]; }
click() { session /tmp/snitchhiker-e2e-ui --click "\$1" "\$2"; sleep 1; }
until_true 60 window
until_true 20 still
# A page of the rail, by name: its entries are 30 pixels apart from Prompts down (at 109, under the node's name), with
# 12 more between the groups.
page() {
  local y=109 name
  for name in prompts proposals alerts - live events explorer containers connections - rules history firewall \
    blocklists - status devices settings; do
    if [ "\$name" = - ]; then y=\$((y + 12)); continue; fi
    if [ "\$name" = "\$1" ]; then click 100 \$y; return; fi
    y=\$((y + 30))
  done
  echo "no page \$1" >&2
  return 1
}
right_click() { session /tmp/snitchhiker-e2e-ui --click "\$1" "\$2" right; sleep 1; }
drag() { session /tmp/snitchhiker-e2e-ui --drag "\$1" "\$2" "\$3" "\$4"; sleep 1; }
# The wheel turned down over (x, y): <steps> notches, one every <ms> milliseconds.
scroll() { session /tmp/snitchhiker-e2e-ui --scroll "\$1" "\$2" "\$3" "\$4"; }
shot() { session grim - > "/tmp/ui-shots/\$1.png"; }
# A keyboard that stays from the first text or key on, for the same reason as the pointer. Not from the start: with a
# keyboard the windows are active, and the answers of the prompt window armed.
keyboard=
hold_keyboard() {
  [ -z "\$keyboard" ] || return 0
  session wtype -k Shift_L -s 120000 </dev/null >/dev/null 2>&1 &
  keyboard=\$!
  sleep 1
}
# Each wtype is a new virtual keyboard: keys sent before the compositor took its keymap are lost, hence the pause.
type_text() { hold_keyboard; session env LC_ALL=C.UTF-8 wtype -s 300 "\$1"; sleep 0.5; }
key() { hold_keyboard; session wtype -s 300 -k "\$1"; sleep 1; }
# The session's warnings (sway offers every client virtual input) dismissed, so pages start where the clicks expect
# them; where there is no banner, the click lands on the page's title.
click 1231 42
${setup}
sleep 2
shot final
cp /tmp/daemon.toml.packaged /etc/snitchhiker/daemon.toml
systemctl stop snitchhiker-remote
systemctl restart snitchhikerd
SCRIPT
mkdir -p "${out}"
for shot in $(e2e/vm.sh node ssh "ls /tmp/ui-shots"); do
  e2e/vm.sh node ssh "cat /tmp/ui-shots/${shot}" > "${out}/${shot}"
done
e2e/vm.sh node ssh "cat /tmp/ui.log" | tail -20 >&2
