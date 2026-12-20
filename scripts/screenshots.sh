#!/usr/bin/env bash
# The documentation's screenshots of the desktop app, taken in the node VM (scripts/ui-vm.sh): a week of synthetic
# history seeded into the node, a few rules, folders, alerts and the system firewall made, then every page shot at
# 1280x720 under a headless compositor. Written to site/src/assets/screenshots/<page>-<theme>.png.
#
#   scripts/screenshots.sh            light, as the documentation shows them
#   SCREENSHOT_THEMES="light dark" scripts/screenshots.sh
#
# The history is generated (snitchhiker-e2e --seed), deterministic but for its times, so screenshots change when the
# app does. Nothing of this runs on the host but the build and the copies.
set -euo pipefail
cd "$(dirname "$0")/.."
out=site/src/assets/screenshots
mkdir -p "${out}"

# As root in the VM, once the daemon is up and before the app starts.
before='
systemctl stop snitchhikerd
install -d -m 700 /var/lib/snitchhiker
rm -f /var/lib/snitchhiker/state.db /var/lib/snitchhiker/state.db-* /var/lib/snitchhiker/state.running
/tmp/snitchhiker-e2e-ui --seed /var/lib/snitchhiker/state.db 40000 7
systemctl start snitchhikerd
sleep 1
snitchhiker rules add allow --exe glob:/usr/lib/systemd/** --name "systemd" >/dev/null
apps=$(snitchhiker folders add Apps | sed "s/added folder //")
for app in Firefox Cargo Git; do snitchhiker folders add "$app" --parent "$apps" >/dev/null; done
snitchhiker rules add allow --exe /usr/lib/firefox/firefox --port 443 --name "Firefox on the web" >/dev/null
snitchhiker rules add allow --exe "glob:{home}/.cargo/bin/cargo" --host "*.crates.io" --port 443 --name "cargo to crates.io" >/dev/null
snitchhiker rules add allow --exe /usr/bin/git --host github.com --host gitlab.com --name "git forges" >/dev/null
snitchhiker rules add allow --exe /usr/bin/ssh --port 22 --name "ssh" >/dev/null
snitchhiker rules add allow --exe /usr/bin/curl --uid 0 --net 203.0.113.0/24 --name "curl to the lab" >/dev/null
snitchhiker rules add deny --host log.spotify.com --host "*.visualstudio.com" --tier override --name "telemetry" >/dev/null
snitchhiker alerts rules add "Anything to the metadata service" --query "ip:169.254.169.254" >/dev/null
snitchhiker alerts rules add "New programs" --first-program >/dev/null
mkdir -p /etc/snitchhiker/lists
printf "# trackers\n0.0.0.0 metrics.example.net telemetry.example.org\n||ads.example.com^\n198.51.100.0/24\n" >/etc/snitchhiker/lists/trackers.txt
snitchhiker lists add trackers /etc/snitchhiker/lists/trackers.txt >/dev/null
snitchhiker rules add deny --list trackers --any-context --name "trackers" >/dev/null
snitchhiker envelopes add "package registries" --project "glob:{home}/src/**" --host registry.npmjs.org --host crates.io --host "*.crates.io" --port 443 >/dev/null
nft delete table inet snitchhiker && sleep 11
snitchhiker system import-opensnitch /dev/stdin >/dev/null 2>&1 <<J || true
{"Enabled": true, "SystemRules": [{"Chains": [{"Name": "filter_input", "Family": "inet", "Type": "filter",
 "Hook": "input", "Policy": "drop", "Rules": [{"Enabled": true, "Description": "SSH",
 "Expressions": [{"Statement": {"Op": "", "Name": "tcp", "Values": [{"Key": "dport", "Value": "22"}]}}],
 "Target": "accept"}]}]}]}
J
'

# In the session, the app up: the pages, one shot each.
pages='
page events
sleep 2
shot events
click 485 160
sleep 2
shot explain
key Escape
page explorer
sleep 2
shot explorer
page containers
sleep 2
shot containers
page rules
sleep 2
shot rules
click 1232 89
sleep 2
shot rule-editor
key Escape
page alerts
sleep 2
shot alerts
page firewall
sleep 2
shot firewall
page blocklists
sleep 2
shot blocklists
page settings
sleep 2
shot settings
for i in $(seq 1 12); do
  for p in 80 443; do curl -s -m 1 http://203.0.113.$i:$p >/dev/null 2>&1 & done
  sleep 1
done &
traffic=$!
page live
sleep 10
shot live
kill $traffic 2>/dev/null || true
pkill -x curl || true
sleep 1
ip addr add 192.0.2.77/32 dev lo 2>/dev/null || true
install -d -o mallory /home/mallory/src/webshop
(cd /home/mallory/src/webshop && runuser -u mallory -- /tmp/snitchhiker-e2e-ui --agent 192.0.2.77 8077 >/dev/null 2>&1 &)
sleep 6
# The connection of the agent waits as a prompt: answered, so that its window is not over the proposals.
for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do
  snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true
done
sleep 1
runuser -u mallory -- env DBUS_SESSION_BUS_ADDRESS=$(cat /run/user/$uid/bus-address) makoctl dismiss -a || true
page proposals
# Its buttons are drawn armed only while the window has the keyboard: this session has none but wtype.
session wtype -k Shift_L -s 6000 -k Shift_L &
sleep 2
shot proposals
for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do
  snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true
done
sleep 7
# Two versions of a program, an old session still on the one before: one prompt, in the prompt window (floating in
# the bottom right corner, as the sway rule of scripts/ui-vm.sh says), its Program menu open.
# The address does not answer: a port other than 80 and 443, which wait for their first data to name them.
bus=$(cat /run/user/$uid/bus-address)
claude=/home/mallory/.local/share/claude/versions
install -d -o mallory "$claude"
for version in 2.1.330 2.1.332; do install -o mallory -m 755 /usr/bin/curl "$claude/$version"; done
runuser -u mallory -- "$claude/2.1.330" -s -m 60 http://203.0.113.50:8443 >/dev/null 2>&1 &
sleep 1
runuser -u mallory -- "$claude/2.1.332" -s -m 60 http://203.0.113.50:8443 >/dev/null 2>&1 &
sleep 2
runuser -u mallory -- env DBUS_SESSION_BUS_ADDRESS=$bus makoctl dismiss -a || true
page events
# Its buttons are drawn armed only while the window has the keyboard: this session has none but wtype.
session wtype -k Shift_L -s 6000 -k Shift_L &
sleep 1
click 948 418
sleep 1
click 706 575
sleep 1
runuser -u mallory -- env DBUS_SESSION_BUS_ADDRESS=$bus makoctl dismiss -a || true
shot prompts
'

ask='mode = "enforce"
no_match = "ask"
no_client = "allow"
prompt_timeout_secs = 120'

for theme in ${SCREENSHOT_THEMES:-light}; do
  shots=$(mktemp -d)
  SNITCHHIKER_UI_PROMPTS=1 SNITCHHIKER_UI_BEFORE="${before}" SNITCHHIKER_UI_PREFS="appearance = \"${theme}\"" \
    scripts/ui-vm.sh "${shots}" "${pages}" "${ask}" >/dev/null 2>&1
  for shot in "${shots}"/*.png; do
    name=$(basename "${shot}" .png)
    [[ ${name} == final ]] && continue
    # A blank or tiny image is a failed shot, not a screenshot.
    if [[ $(stat -c %s "${shot}") -lt 20000 ]]; then
      echo "the ${name} screenshot (${theme}) looks empty" >&2
      exit 1
    fi
    cp "${shot}" "${out}/${name}-${theme}.png"
  done
  rm -rf "${shots}"
done
ls "${out}"
