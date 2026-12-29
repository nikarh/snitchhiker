#!/usr/bin/env bash
# The desktop app's end-to-end scenarios: the app, installed setgid and registered, runs as an ordinary user under a
# headless sway in the node VM (scripts/ui-vm.sh), and is driven by clicks of a virtual pointer. Each scenario checks
# what the daemon then says, with the command line.
#
#   e2e/desktop.sh            all scenarios
#
# SNITCHHIKER_E2E_SHOTS: where the screenshots go (a new temporary directory by default).
set -euo pipefail
cd "$(dirname "$0")/.."
shots=${SNITCHHIKER_E2E_SHOTS:-$(mktemp -d)}
mkdir -p "${shots}"
failed=0
ask='mode = "enforce"
no_match = "ask"
no_client = "deny"
prompt_timeout_secs = 60'

result() { e2e/vm.sh node ssh "cat /tmp/desktop-result.txt" 2>/dev/null || true; }
# A scenario that couldn't run fails on its result, which is cleared first, rather than ending the run.
ui() {
  e2e/vm.sh node ssh "sudo rm -f /tmp/desktop-result.txt" >/dev/null 2>&1 || true
  scripts/ui-vm.sh "$@" || echo "ui-vm.sh exited $?" >&2
}
pass() { echo "ok    desktop/$1"; }
fail() { echo "FAIL  desktop/$1: $2"; echo "$3" | sed 's/^/      /'; failed=1; }

# 1. The prompt window, closed with Later, opens again from Prompts in the rail; Allow once there decides the
# connection and leaves no rule.
#
# The address prompted for doesn't answer, and connections to ports 80 and 443 wait for their first data to name them
# before they are decided (late names): the prompts here are for another port.
SNITCHHIKER_UI_PROMPTS=1 ui "${shots}/prompt" '
pkill -x curl || true
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
for id in $(snitchhiker folders | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker folders rm "$id" >/dev/null 2>&1 || true; done
# The own traffic of the VM (systemd) is allowed, and what of it waits answered: the prompt shown is the one here.
snitchhiker rules add allow --exe "glob:/usr/lib/systemd/**" --name "systemd" >/dev/null
snitchhiker rules add allow --exe /usr/bin/snitchhiker-remote --name "remote" >/dev/null
pkill -x curl || true
pkill -f /opt/tool/versions || true
sleep 1
for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true; done
runuser -u mallory -- curl -s -m 20 http://198.51.100.7:8443 >/dev/null 2>&1 &
sleep 2
shot asked
# The buttons arm only once the window has been active (has the keyboard) a moment. This headless session has no
# keyboard other than the one wtype makes, while it runs: one kept for a few seconds gives the seat a keyboard, and the
# focused window the keyboard focus.
session wtype -k Shift_L -s 8000 -k Shift_L &
sleep 1
# Later (the prompt window floats in the bottom right corner, as the sway rule here says), then Prompts in the rail.
click 645 704
sleep 1
shot later
page prompts
sleep 1
# It opens without the keyboard: a click on it gives it, and its answers arm a moment later.
click 948 418
click 1113 588
sleep 2
{ snitchhiker rules; snitchhiker events --limit 5; } > /tmp/desktop-result.txt' "${ask}" >/dev/null 2>&1
out=$(result)
if grep -q "allow  uid 1001   /usr/bin/curl -> 198.51.100.7:8443" <<<"${out}" && ! grep -q "Apps/curl" <<<"${out}"; then
  pass prompt-window-reopened-from-the-rail
else
  fail prompt-window-reopened-from-the-rail "the window didn't open again, or Allow once didn't decide (or left a rule)" "${out}"
fi

# 1b. The prompt window opens by itself; "any port" from its Port menu widens the rule, and Allow rule leaves that
# rule. Two versions of a program are one prompt, and the rule covers both.
SNITCHHIKER_UI_PROMPTS=1 ui "${shots}/prompt-window" '
pkill -x curl || true
pkill -f /opt/tool || true
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
for id in $(snitchhiker folders | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker folders rm "$id" >/dev/null 2>&1 || true; done
# The own traffic of the VM (systemd) is allowed, and what of it waits answered: the prompt shown is the one here.
snitchhiker rules add allow --exe "glob:/usr/lib/systemd/**" --name "systemd" >/dev/null
snitchhiker rules add allow --exe /usr/bin/snitchhiker-remote --name "remote" >/dev/null
pkill -x curl || true
pkill -f /opt/tool/versions || true
sleep 1
for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true; done
install -d /opt/tool/versions
rm -f /opt/tool/versions/1.0.0 /opt/tool/versions/1.0.1
cp /usr/bin/curl /opt/tool/versions/1.0.0
cp /usr/bin/curl /opt/tool/versions/1.0.1
runuser -u mallory -- /opt/tool/versions/1.0.0 -s -m 20 http://198.51.100.7:8443 >/dev/null 2>&1 &
sleep 1
runuser -u mallory -- /opt/tool/versions/1.0.1 -s -m 20 http://198.51.100.7:8443 >/dev/null 2>&1 &
sleep 2
shot window
session wtype -k Shift_L -s 6000 -k Shift_L &
sleep 1
click 943 551
click 950 604
click 679 588
sleep 2
shot answered
{ snitchhiker prompts; snitchhiker rules; snitchhiker events --limit 8; } > /tmp/desktop-result.txt' "${ask}" >/dev/null 2>&1
out=$(result)
if grep -q "Apps/tool/tool → 198.51.100.7, any port as mallory" <<<"${out}" \
  && [ "$(grep -c "allow  uid 1001   /opt/tool/versions/1.0.[01] -> 198.51.100.7:8443" <<<"${out}")" -ge 2 ]; then
  pass prompt-window-widens-and-answers
else
  fail prompt-window-widens-and-answers "the window's answer didn't leave the widened rule for both versions" "${out}"
fi

# 2. A rule edited in the app: Edit, Deny, Save.
ui "${shots}/edit" '
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
snitchhiker rules add allow --exe /usr/bin/curl --host api.example.com --port 443 --name "curl API" >/dev/null
# The own traffic of the VM (systemd) is allowed, and what of it waits answered: no prompt sign above the page moves
# what is clicked.
snitchhiker rules add allow --exe "glob:/usr/lib/systemd/**" --name "systemd" >/dev/null
snitchhiker rules add allow --exe /usr/bin/snitchhiker-remote --name "remote" >/dev/null
pkill -x curl || true
pkill -f /opt/tool/versions || true
sleep 1
for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true; done
sleep 1
page rules
click 1174 158
sleep 1
click 512 156
click 957 665
sleep 1
{ snitchhiker rules; snitchhiker history --limit 1; } > /tmp/desktop-result.txt' >/dev/null 2>&1
out=$(result)
if grep -q "deny    normal   curl API" <<<"${out}" && grep -q 'desktop  rule "curl API": action allow → deny' <<<"${out}"; then
  pass rule-edited-in-the-app
else
  fail rule-edited-in-the-app "the rule didn't change, or the history doesn't say the app changed it" "${out}"
fi

# 3. A notification's "Allow once": the waiting connection is allowed, and no rule is made.
ui "${shots}/notification" '
pkill -x curl || true
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
last=$(snitchhiker events --limit 1 | awk "{print \$1}")
runuser -u mallory -- curl -s -m 20 http://198.51.100.9:8443 >/dev/null 2>&1 &
bus=$(cat /run/user/$uid/bus-address)
notifications() { runuser -u mallory -- env DBUS_SESSION_BUS_ADDRESS=$bus makoctl "$@"; }
# The notification for curl, whatever else asks at the same time.
asked() { id=$(notifications list | sed -n "s/^Notification \([0-9]*\): curl .*/\1/p" | head -1); [ -n "$id" ]; }
until_true 15 asked
notifications invoke -n "$id" allow-once
# The events since then: an earlier one for the same address is no answer.
events() { snitchhiker events --limit 10 | awk -v last="$last" "\$1 > last+0"; }
decided() { events | grep -F 198.51.100.9 >/dev/null; }
until_true 10 decided
{ snitchhiker rules; events; } > /tmp/desktop-result.txt' "${ask}" >/dev/null 2>&1
out=$(result)
if grep -q "allow  uid 1001   /usr/bin/curl -> 198.51.100.9:8443" <<<"${out}" && ! grep -q "198.51.100.9" <<<"$(grep -v ' -> ' <<<"${out}")"; then
  pass notification-allows-once
else
  fail notification-allows-once "the connection wasn't allowed, or a rule was left" "${out}"
fi

# 4. The tray icon: it registers with a tray that starts after the app, and asks for attention while a prompt waits.
ui "${shots}/tray" '
pkill -x curl || true
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
# The VM'"'"'s own background traffic (NTP, the resolver) mustn'"'"'t be waiting too.
snitchhiker rules add allow --exe "glob:/usr/lib/systemd/**" --name "systemd" >/dev/null
systemctl restart snitchhikerd && sleep 6
# Whatever is waiting already (the VM'"'"'s own traffic) is answered, once.
for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true; done
sleep 1
bus=$(cat /run/user/$uid/bus-address)
rm -f /tmp/tray.log && install -m 666 /dev/null /tmp/tray.log
runuser -u mallory -- env DBUS_SESSION_BUS_ADDRESS=$bus /tmp/snitchhiker-e2e-ui --tray /tmp/tray.log </dev/null >/dev/null 2>&1 &
sleep 2
item=$(head -1 /tmp/tray.log)
property() { runuser -u mallory -- busctl --address="$bus" get-property "$item" /StatusNotifierItem org.kde.StatusNotifierItem "$1"; }
# Background traffic can still start waiting: answer it until the tray is quiet.
for _ in 1 2 3 4 5; do
  for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true; done
  sleep 1
  before=$(property Status)
  case "$before" in *Active*) break ;; esac
done
runuser -u mallory -- curl -s -m 20 http://198.51.100.10:8443 >/dev/null 2>&1 &
sleep 2
echo "item $item before $(echo $before) during $(property Status) title $(property Title)" > /tmp/desktop-result.txt
pkill -f "snitchhiker-e2e-ui --tray" || true' "${ask}" >/dev/null 2>&1
out=$(result)
if grep -q 'item org.kde.StatusNotifierItem-' <<<"${out}" && grep -q 'before s "Active" during s "NeedsAttention"' <<<"${out}" \
  && grep -Eq 'connections? (is|are) waiting' <<<"${out}"; then
  pass tray-shows-waiting-prompts
else
  fail tray-shows-waiting-prompts "the tray item didn't register, or didn't ask for attention" "${out}"
fi

# 4b. The tray goes away while the app is only in it, as on GNOME when the screen is locked: the app stays when its prompt
# window closes, and shows the next prompt. Without a tray, closing the main window still ends it.
#
# Each step waits until the app is as expected, up to a deadline, and the result has what was seen last.
SNITCHHIKER_UI_PROMPTS=1 ui "${shots}/tray-gone" '
pkill -x curl || true
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
snitchhiker rules add allow --exe "glob:/usr/lib/systemd/**" --name "systemd" >/dev/null
answer() { for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true; done; }
windows() { session env SWAYSOCK="/run/user/$uid/sway-ipc.$uid.$(pgrep -n -u mallory -x sway).sock" swaymsg "$@"; }
count() { windows -t get_tree | grep -c "\"app_id\": \"$1\"" || true; }
# The first process of the app: it is to run until its window is closed at the end.
pid=$(pgrep -o -u mallory -f ^/usr/bin/snitchhiker-ui || true)
state() {
  local app=ended prompts
  if kill -0 "$pid" 2>/dev/null; then app=runs; elif pgrep -u mallory -f ^/usr/bin/snitchhiker-ui >/dev/null; then app=replaced; fi
  prompts=$(snitchhiker prompts 2>&1 | grep -v "^ " | tr "\n" ";") || true
  echo "$app, windows $(count snitchhiker), prompt windows $(count snitchhiker-prompt), waiting: ${prompts:-none}"
}
# expect <step> <state> <command>: runs the command until the state begins as given (a pattern), 60 seconds at most, and
# notes the last state seen.
expect() {
  local step=$1 want=$2 end=$((SECONDS + 60)) now
  shift 2
  while :; do
    "$@"
    now=$(state)
    case "$now" in $want*) break ;; esac
    [ $SECONDS -lt $end ] || break
    sleep 0.2
  done
  echo "$step: $now" >> /tmp/desktop-result.txt
}
# A connection that is asked about, and the end of all of them. The program ends before its prompt is answered: "once"
# decides the packets held, and a program still connecting sends its SYN again, which opens a new prompt and its window.
ask() { runuser -u mallory -- curl -s -m 300 "http://198.51.100.11:$1" >/dev/null 2>&1 & }
drop() { pkill -x curl || true; answer; }
close() { windows "[app_id=\"^snitchhiker$\"] kill" >/dev/null || true; drop; }
bus=$(cat /run/user/$uid/bus-address)
rm -f /tmp/tray.log /tmp/signals.log && install -m 666 /dev/null /tmp/tray.log
expect "at first" "runs, windows 1" true
runuser -u mallory -- busctl --address="$bus" monitor --match "type=method_call,member=RegisterStatusNotifierItem" \
  --match "type=signal,member=NewStatus" </dev/null >/tmp/signals.log 2>&1 &
until_true 60 grep -q Monitoring /tmp/signals.log
runuser -u mallory -- env DBUS_SESSION_BUS_ADDRESS=$bus /tmp/snitchhiker-e2e-ui --tray /tmp/tray.log </dev/null >/dev/null 2>&1 &
until_true 60 test -s /tmp/tray.log
# The app tells its tray of a prompt only once it is done registering: from then on it knows that it has a tray.
ask 8441
until_true 60 awk "/Member=RegisterStatusNotifierItem/ {asked = 1} /Member=NewStatus/ {told = asked} END {exit !told}" /tmp/signals.log
expect "with a tray" "runs, windows 1, prompt windows 1" true
expect "answered" "runs, windows 1, prompt windows 0, waiting: none" drop
expect "in the tray" "runs, windows 0, prompt windows 0" close
ask 8442
expect "asked" "runs, windows 0, prompt windows 1" true
pkill -f "snitchhiker-e2e-ui --tray" || true
expect "tray gone" "runs, windows 0, prompt windows 0, waiting: none" drop
ask 8443
expect "asked again" "runs, windows 0, prompt windows 1" true
expect "answered again" "runs, windows 0, prompt windows 0, waiting: none" drop
runuser -u mallory -- env XDG_RUNTIME_DIR=/run/user/$uid WAYLAND_DISPLAY=wayland-1 DBUS_SESSION_BUS_ADDRESS=$bus /usr/bin/snitchhiker-ui </dev/null >/dev/null 2>&1 &
# The running app shows its window. If that takes it longer than the new process waits, the new one opens a window too,
# maybe only after the first was closed: whatever windows there are are closed until no process is left.
expect "started again" "runs, windows [1-9]" true
expect "window closed" "ended, windows 0, prompt windows 0" close
pkill -f "busctl .*monitor" || true' "${ask}" >/dev/null 2>&1
out=$(result)
if grep -q '^in the tray: runs, windows 0, prompt windows 0' <<<"${out}" \
  && grep -q '^asked: runs, windows 0, prompt windows 1' <<<"${out}" \
  && grep -q '^tray gone: runs, windows 0, prompt windows 0' <<<"${out}" \
  && grep -q '^asked again: runs, windows 0, prompt windows 1' <<<"${out}" \
  && grep -q '^started again: runs, windows [1-9]' <<<"${out}" \
  && grep -q '^window closed: ended, windows 0, prompt windows 0' <<<"${out}"; then
  pass the-app-outlives-its-tray
else
  fail the-app-outlives-its-tray "the app ended with its prompt window, or stayed without a window or a tray" "${out}"
fi

# 5. The session check: under the compositor, the virtual input and the window control it offers every client (sway does)
# but no proxy; through a proxy of its socket, the proxy; under X11, X11.
ui "${shots}/session" '
runtime=/run/user/$uid
rm -f $runtime/wayland-proxy
runuser -u mallory -- socat UNIX-LISTEN:$runtime/wayland-proxy,fork UNIX-CONNECT:$runtime/wayland-1 </dev/null >/dev/null 2>&1 &
sleep 1
direct=$(runuser -u mallory -- env XDG_RUNTIME_DIR=$runtime WAYLAND_DISPLAY=wayland-1 /usr/bin/snitchhiker-ui --session-warnings | tr "\n" "|")
proxied=$(runuser -u mallory -- env XDG_RUNTIME_DIR=$runtime WAYLAND_DISPLAY=wayland-proxy /usr/bin/snitchhiker-ui --session-warnings | tr "\n" "|")
x11=$(runuser -u mallory -- env XDG_RUNTIME_DIR=$runtime DISPLAY=:0 /usr/bin/snitchhiker-ui --session-warnings)
printf "direct[%s] proxied[%s] x11[%s]\n" "$direct" "$proxied" "$x11" > /tmp/desktop-result.txt
pkill -f wayland-proxy || true' >/dev/null 2>&1
out=$(result)
if grep -q 'direct\[Virtual input open to all: .*offers zwp_virtual_keyboard_manager_v1 and zwlr_virtual_pointer_manager_v1' <<<"${out}" \
  && grep -q 'direct\[[^]]*|Window control open to all: ' <<<"${out}" \
  && ! grep -q "direct\[[^]]*Unknown display server" <<<"${out}" \
  && grep -q 'proxied\[Unknown display server: .*leads to /usr/bin/socat' <<<"${out}" \
  && grep -q 'x11\[X11 session: ' <<<"${out}"; then
  pass session-weaknesses-are-warned-about
else
  fail session-weaknesses-are-warned-about "the session check didn't tell the compositor from a proxy, X11, or the virtual input and window control offered" "${out}"
fi

# 6. OpenSnitch imported in the app: the preview's Import adds the rules that convert; the system firewall stays.
ui "${shots}/import" '
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
for id in $(snitchhiker folders | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker folders rm "$id" >/dev/null 2>&1 || true; done
mkdir -p /etc/opensnitchd/rules && rm -f /etc/opensnitchd/rules/*.json
# The node'"'"'s own system firewall is off, and must stay so (Keep this node'"'"'s is the default).
snitchhiker system off >/dev/null
printf "%s" "{\"name\": \"000-allow-curl\", \"enabled\": true, \"action\": \"allow\", \"duration\": \"always\", \"operator\": {\"type\": \"simple\", \"operand\": \"process.path\", \"data\": \"/usr/bin/curl\"}}" > /etc/opensnitchd/rules/000-allow-curl.json
printf "%s" "{\"name\": \"002-lists\", \"enabled\": true, \"action\": \"deny\", \"duration\": \"always\", \"operator\": {\"type\": \"lists\", \"operand\": \"lists.domains\", \"data\": \"/x\"}}" > /etc/opensnitchd/rules/002-lists.json
# A system firewall too, which converts in part (the layout of the dialog depends on it).
printf "%s" "{\"Enabled\": true, \"SystemRules\": [{\"Chains\": [{\"Name\": \"nat_output\", \"Family\": \"inet\", \"Type\": \"natdest\", \"Hook\": \"output\", \"Policy\": \"accept\", \"Rules\": [{\"Enabled\": true, \"Description\": \"redirect\", \"Target\": \"redirect\"}]}]}]}" > /etc/opensnitchd/system-fw.json
# Root-only, as OpenSnitch keeps them: the app (running as the user) gets them from the node.
chmod 600 /etc/opensnitchd/rules/*.json /etc/opensnitchd/system-fw.json
# The own traffic of the VM (systemd) is allowed, and what of it waits answered: no prompt sign above the page moves
# what is clicked.
snitchhiker rules add allow --exe "glob:/usr/lib/systemd/**" --name "systemd" >/dev/null
snitchhiker rules add allow --exe /usr/bin/snitchhiker-remote --name "remote" >/dev/null
pkill -x curl || true
pkill -f /opt/tool/versions || true
sleep 1
for id in $(snitchhiker prompts | awk "/^prompt [0-9]+:/ {sub(\":\", \"\", \$2); print \$2}"); do snitchhiker prompts answer "$id" deny --duration once >/dev/null 2>&1 || true; done
sleep 1
page rules
sleep 1
click 977 89
sleep 2
shot preview
click 972 555
for _ in $(seq 20); do grep -q OpenSnitch/ < <(snitchhiker rules) && break; sleep 0.5; done
{ snitchhiker rules; snitchhiker system; } > /tmp/desktop-result.txt' >/dev/null 2>&1
out=$(result)
if grep -q "OpenSnitch/000-allow-curl" <<<"${out}" && ! grep -q "002-lists" <<<"${out}" && grep -q "system firewall off" <<<"${out}"; then
  pass opensnitch-imported-in-the-app
else
  fail opensnitch-imported-in-the-app "the preview's Import didn't add just the rules that convert" "${out}"
fi

# 7. A rule dragged onto a folder moves there.
ui "${shots}/drag" '
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
for id in $(snitchhiker folders | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker folders rm "$id" >/dev/null 2>&1 || true; done
snitchhiker folders add Bin >/dev/null
snitchhiker rules add allow --exe /usr/bin/curl --name "curl" >/dev/null
snitchhiker rules add allow --exe /usr/bin/wget --name "wget" >/dev/null
sleep 1
page rules
drag 700 157 300 211
sleep 1
snitchhiker rules > /tmp/desktop-result.txt' >/dev/null 2>&1
out=$(result)
if grep -q "Bin/curl" <<<"${out}" && grep -q "normal   wget" <<<"${out}"; then
  pass rule-dragged-onto-a-folder
else
  fail rule-dragged-onto-a-folder "the rule dragged didn't move into the folder" "${out}"
fi

# 8. The app keeps the history it was sent, where only the app can reach it.
ui "${shots}/cache" '
for i in 1 2 3; do curl -s -m 1 http://198.51.100.20:$((8000 + i)) >/dev/null 2>&1 || true; done
sleep 3
db=$(ls /var/cache/snitchhiker-ui/$uid/*.db | head -1)
kept=$(sqlite3 "$db" "select count(*) from events")
covered=$(sqlite3 "$db" "select count(*) from coverage where query = '"''"'")
modes=$(stat -c "%a %U:%G" /var/cache/snitchhiker-ui /var/cache/snitchhiker-ui/$uid "$db" | tr "\n" " ")
if runuser -u mallory -- ls /var/cache/snitchhiker-ui/$uid >/dev/null 2>&1; then reach=yes; else reach=no; fi
echo "kept $kept covered $covered modes $modes reach $reach" > /tmp/desktop-result.txt' >/dev/null 2>&1
out=$(result)
if grep -Eq "kept [1-9][0-9]* covered [1-9]" <<<"${out}" && grep -q "modes 1770 root:snitchhiker-ui 700 mallory:" <<<"${out}" \
  && grep -q "reach no" <<<"${out}"; then
  pass history-is-kept-privately
else
  fail history-is-kept-privately "the cache didn't keep history, or the user's other processes can reach it" "${out}"
fi

# 9. An agent's proposal approved in the app: the agent is told, and its connection then goes through.
ui "${shots}/proposal" '
ip addr add 192.0.2.77/32 dev lo 2>/dev/null || true
kill "$(cat /tmp/server.pid 2>/dev/null)" 2>/dev/null || true
# A bare listener (http.server would look its own address up in DNS, which the policy refuses).
python3 -c "import socket; s = socket.create_server((\"192.0.2.77\", 8077)); [s.accept() for _ in iter(int, 1)]" >/dev/null 2>&1 < /dev/null &
echo $! > /tmp/server.pid
sleep 1
rm -f /tmp/agent.out && install -m 666 /dev/null /tmp/agent.out
(cd /tmp && runuser -u mallory -- /tmp/snitchhiker-e2e-ui --agent 192.0.2.77 8077 > /tmp/agent.out 2>&1 &)
sleep 6
page proposals
sleep 2
shot proposals
session wtype -k Shift_L -s 5000 -k Shift_L &
sleep 2
# Below the banner that says unmatched connections are denied without asking.
click 277 505
sleep 4
shot approved
{ cat /tmp/agent.out; snitchhiker rules; } > /tmp/desktop-result.txt
kill "$(cat /tmp/server.pid)" || true' 'mode = "enforce"
no_match = "deny"' >/dev/null 2>&1
out=$(result)
if grep -q '"state": "approved"' <<<"${out}" && grep -q '"second": "connected"' <<<"${out}"; then
  pass proposal-approved-in-the-app
else
  fail proposal-approved-in-the-app "the proposal wasn't approved in the app, or its connection didn't go through" "${out}"
fi

# 10. A node added in the app by its pairing link (here this machine's own node, over the network): the app pairs,
# keeps the node, and shows it beside this machine's.
SNITCHHIKER_UI_REMOTE=1 ui "${shots}/node" '
for id in $(snitchhiker devices | awk "NR > 1 {print \$1}"); do snitchhiker devices rm "$id" >/dev/null; done
link=$(snitchhiker pair | grep "^snitchhiker://")
page devices
sleep 2
click 265 267
sleep 2
click 320 153
type_text "$link"
sleep 1
click 43 259
sleep 10
{ snitchhiker devices; cat /var/lib/snitchhiker-ui/$uid/nodes.toml; } > /tmp/desktop-result.txt 2>&1' 'mode = "monitor"' \
  >/dev/null 2>&1
out=$(result)
if grep -Eq "snitchhiker-e2e +admin +connected" <<<"${out}" && grep -q '^id = "' <<<"${out}"; then
  pass node-added-in-the-app
else
  fail node-added-in-the-app "the app didn't pair with the node by its link, or didn't connect to it" "${out}"
fi

# 11. Text and the clipboard in the setgid app: a rule named with non-ASCII text typed in its editor is saved as
# typed, and the events table Copy CSV copies is on the Wayland clipboard.
ui "${shots}/clipboard" '
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
page rules
click 1229 89
sleep 1
click 712 123
type_text "café rule"
click 712 278
type_text "/usr/bin/curl"
shot typed
click 957 665
saved() { snitchhiker rules | grep "café rule" >/dev/null; }
until_true 20 saved
snitchhiker rules > /tmp/desktop-result.txt
page events
click 1225 89
copied() { session wl-paste -n | grep "^time," >/dev/null; }
until_true 20 copied
{ session wl-paste -n || true; } | head -1 >> /tmp/desktop-result.txt' >/dev/null 2>&1
out=$(result)
if grep -q "café rule" <<<"${out}" && grep -q "^time,action,program" <<<"${out}"; then
  pass text-and-clipboard
else
  fail text-and-clipboard "the typed rule name or the copied table didn't come through" "${out}"
fi

# 12. Rules selected as on a desktop and deleted together: a click, Shift+click for a range, Ctrl+click to take one out,
# then the Delete key and the dialog's Delete. Shift and Ctrl are held by a virtual keyboard while the pointer clicks.
ui "${shots}/select" '
for id in $(snitchhiker rules | awk "\$1 ~ /^[0-9]+\$/ {print \$1}"); do snitchhiker rules rm "$id" >/dev/null; done
for name in alpha bravo charlie delta; do snitchhiker rules add allow --exe /usr/bin/$name --name $name >/dev/null; done
sleep 1
page rules
click 700 157
(session wtype -M shift -s 2500 -m shift) & sleep 0.8; click 700 250; wait $!
(session wtype -M ctrl -s 2500 -m ctrl) & sleep 0.8; click 700 218; wait $!
shot selected
key Delete
shot asked
click 803 187
sleep 1
snitchhiker rules > /tmp/desktop-result.txt' >/dev/null 2>&1
out=$(result)
if grep -q "bravo" <<<"${out}" && grep -q "delta" <<<"${out}" && ! grep -q "alpha" <<<"${out}" \
  && ! grep -q "charlie" <<<"${out}"; then
  pass rules-selected-and-deleted-together
else
  fail rules-selected-and-deleted-together "the rules clicked, Shift- and Ctrl-clicked weren't the ones deleted" "${out}"
fi

echo "screenshots in ${shots}"
exit "${failed}"
