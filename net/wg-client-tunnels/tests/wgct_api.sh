#!/bin/sh

# Copyright (C) 2026 cayossarian
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
# INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
# OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.
#
# VM tests for the plugin's API guards and the one-at-a-time MTU measurement. Root on the disposable test VM only,
# never on a firewall.
#
# It creates two throw-away users through core's own User model and gives each an API key: one with access
# to the plugin page plus core's user-config-readonly privilege (what throwReadOnly() checks), and a control
# with the page privilege only. It calls the installed plugin's API with curl against the GUI on this
# machine, so the controllers under test are the ones the GUI serves (the test machine's setup puts the working
# tree there); the CLI case runs the copy of the scripts in /tmp/wgct. At exit, even on
# failure, it removes both users, and with them their keys.
#
# Case 1: the read-only user's measure_mtu POST is refused. core's throwReadOnly() raises a UserException, which
#         core's API front controller answers as HTTP 500 with the message "User NAME denied for write access
#         (user-config-readonly set)" (UserBaseException::getHttpCode() is 500), so "refused" means that pair.
# Case 2: its dry=1 POSTs to edit, remove, rebind, adopt, set_rules, stop_managing and the sentinel are refused, and
#         configd's log shows no plugin action in that window. The control user's dry sentinel preview answers 200 and
#         does appear in the log, so the check can see what it looks for.
# Case 2a: the service controller guards all four stock actions as it guards its own sentinel action: the
#         read-only user's POSTs to service/stop, start, restart and reconfigure are refused the same way, configd's
#         log shows no plugin action in that window, and the plugin's status is as before. The control user's Apply
#         (service/reconfigure) is case 7.
# Case 2b: every request the plugin refuses answers status failed: a GET to create and to stop_managing, an empty
#         create form, edit and stop_managing with a value that is not a uuid, both with dry=yes, remove with a value
#         that is not a uuid, measure_mtu without a WAN and the sentinel with dry=yes. So do a GET to set_rules, set_rules
#         with a value that is not a uuid, with dry=yes, with a word that is none of block, log and off, with `keep`, which
#         the controller passes on itself, and with rules that are no list, adopt with such a word, and rebind with
#         dry=yes. configd's log shows no plugin action in that window.
# Case 2c: a value that reaches a command line is never read as an option. The control user's measure_mtu with the
#         WAN `--selftest`, and with a WAN followed by a line break, and its rebind to the WAN `--selftest` are
#         refused by the controller, and configd logs neither a measurement nor a rebind. The request
#         `wgclienttunnels apply --selftest`, sent as `configctl -- wgclienttunnels apply --selftest` (configctl
#         takes a word that starts with "-" as its own option unless "--" stands before the command), reaches the
#         action as its parameter, which configd's log shows, and answers the JSON refusal "not a uuid" without one
#         self-test line.
# Case 3: two concurrent measure-mtu runs give one measurement and one refusal.
# Case 4: the control user's settings/set POST naming `managed` and `held` is
#         saved with no validation message and changes neither the settings node (its persisted_at stamp aside,
#         which every save rewrites) nor the engine node: the settings model has no such fields. Should a change
#         get through, the old values are posted back so the VM keeps its managed list.
# Case 4b: while the installed lib/mirror.php cannot be read (pkg's rename window), the control user's settings/set
#         POST is refused with core's UserException (HTTP 500, "The plugin is being installed or upgraded") and
#         PHP's error log does not grow: no fatal reaches core's crash reporter. cron is stopped meanwhile, so no
#         tick runs without its library, and the file is put back at once (and at exit).
# Case 4c: the control user's Edit of rehearse with the peer label alone (no dry) answers HTTP 200, saved, with the
#         peer mode's three steps (template reload OPNsense/Wireguard, wireguard configure of rehearse's uuid alone,
#         filter reload), each OK.
#         The peer's old name, read from tunnels/edit_form first, is then posted back the same way, so the VM keeps
#         its peer as it was. Neither apply raises a gateway alarm: configd logs no "replaying gateway alarm" line
#         between two markers, and rehearse's dpinger keeps its pid. rehearse's endpoint is a dummy, so it reads down,
#         and core's 20-recover would restart its monitor on any alarm; the case first checks that it reads down and
#         its monitor runs, so the pid check cannot pass for want of a monitor. cron is stopped meanwhile.
# Case 4d: tunnels/rules answers a GET with rehearse's two rule rows, and one for a value that is not a uuid is refused. A
#         set_rules preview that names one rule type passes `keep` for the other: configd's log shows both words in their
#         places, the reply's row has that type's Enabled off and the other as before, and neither config node changes.
# Case 4e: a rebind preview of rehearse, which is bound, is refused by the plan: configd's log shows the preview with the
#         uuid and the WAN in their places and no rebind, and config.xml stays as it is.
#
# Case 5: an unmanaged WireGuard instance: apply refuses it and does nothing. The instance
#         is created through core's Server model with a synthetic key, a documentation-range address and
#         enabled=0, so it has no device; the observables are configd's log (an apply would log its
#         `wireguard restart UUID`) and `wg show all latest-handshakes`. It is removed at exit.
#
# Case 6: the tunnel list's banners. This core matches what the plugin copies and a core fix is only logged, so
#         tunnels/lists's global findings hold no finding from the core contract. The installed page shows a banner
#         as the finding's detail and fix, without its code, and a grid cell's core object as its name in text with
#         a small link to its page, as core's rule grid shows an alias.
#
# Case 7: the service's Apply (service/reconfigure) runs core's reconfigure flow, with the soft reload. The base has
#         IPv6 routes off and no IPv6 on rehearse, so nothing would be watched: the cases turn IPv6 routes on in the
#         settings, and each case that watches rehearse's line turns rehearse's IPv6 on through the plugin's Edit
#         and off again at its end. cron is stopped meanwhile, so no tick saves config under the reads.
#         - Enabled and running, the Apply reloads the route set: configd logs the reload and no stop; the enabled
#           marker (stop removes it, start creates it) and footprint.json keep their inodes, footprint.json its at,
#           and every record line's address, next-hop route and monitor route stay on its device, with no
#           `removed` or `stopped` line in the plugin's log.
#         - Disabled, the Apply stops the plugin: not running, and no record.
#         - Enabled again and stopped (the save's queued reconcile has already run the route set), a hook and a
#           reconcile add nothing back and the plugin stays stopped, with one log line saying so; the Apply starts
#           it: configd logs the start, and it runs with rehearse's line in the record.
#         - IPv6 routes off on the enabled plugin, a start leaves it running as core's service status reads it, so
#           the Apply reloads it: configd logs the reload, and no start or stop.
#         At the end the settings are put back, stop and start rebuild the route set they give, and a filter reload
#         records the footprint again (also at exit, should the suite end inside the case).
# Case 8: tunnels/lists and tunnels/choices answer; tunnels/search and tunnels/options are gone. The unmanaged
#         instances grid's tunnels/search_unmanaged finds case 5's instance, still there, by its name, with its uuid
#         and as disabled, and searches only its text columns: its uuid finds nothing.
#
# The dummy tunnel `rehearse` (bound to the second VM WAN, endpoint 192.0.2.10) provides the uuid; the first
# VM WAN is never touched.
#
# Usage: wgct_api.sh /path/to/wgct.sh   (tunnel.php beside it)

set -u
SRC="$1"
TUNNEL="$(dirname "$SRC")/tunnel.php"
PHP="/usr/local/bin/php -d log_errors=0"
API=https://127.0.0.1/api/wgclienttunnels
PAGE_PRIV=page-vpn-wgclienttunnels
RO_USER=wgct-api-readonly
CTL_USER=wgct-api-control
WAN=WAN_B
ENDPOINT=192.0.2.10
T=$(mktemp -d /tmp/wgct-api.XXXXXX)
PASS=0
FAIL=0

check() {
    if [ "$2" = "$3" ]; then
        PASS=$((PASS + 1))
        echo "[PASS] $1"
    else
        FAIL=$((FAIL + 1))
        echo "[FAIL] $1 (expected '$3', got '$2')"
    fi
}

. "$(dirname "$0")/wgct_marks.sh"
. "$(dirname "$0")/wgct_settle.sh"
. "$(dirname "$0")/wgct_exact.sh"
MIRROR_LIB=/usr/local/opnsense/scripts/OPNsense/WGClientTunnels/lib/mirror.php
RECORD=/var/run/wgclienttunnels/active_gateways
FOOTPRINT=/var/db/wgclienttunnels/footprint.json
# rehearse's IPv6 tunnel address and monitor while case 7 turns its IPv6 on
R6=2001:db8:0:99::2
M6=2001:db8:ffff::99

USERS="$(dirname "$0")/wgct_user.php"
EDIT_REQUEST="$(dirname "$0")/wgct_edit_request.php"

UNMANAGED_NAME=wgct-api-unmanaged

cat > "$T/instance.php" <<'PHPEOF'
<?php
require_once 'config.inc';
require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Core\Config;
use OPNsense\Wireguard\Server;

/* instance.php create NAME PRIVKEY => its uuid; instance.php delete NAME */
[, $mode, $name] = $argv;
Config::getInstance()->lock();
$model = new Server();
if ($mode === 'create') {
    $server = $model->servers->server->Add();
    $uuid = $server->getAttribute('uuid');
    $server->enabled = '0';
    $server->name = $name;
    $server->instance = '9';
    $server->privkey = $argv[3];
    $server->port = '51899';
    $server->tunneladdress = '198.51.100.9/32';
    foreach ($model->performValidation() as $msg) {
        fwrite(STDERR, $msg->getMessage() . "\n");
        Config::getInstance()->unlock();
        exit(1);
    }
    $model->serializeToConfig(false, true);
    Config::getInstance()->save();
    echo $uuid, "\n";
    exit(0);
}
foreach ($model->servers->server->iterateItems() as $uuid => $node) {
    if ((string)$node->name === $name) {
        $model->servers->server->del($uuid);
    }
}
$model->serializeToConfig(false, true);
Config::getInstance()->save();
PHPEOF

remove_instance() {
    $PHP "$T/instance.php" delete "$UNMANAGED_NAME" > /dev/null 2>&1
}

remove_users() {
    for u in "$RO_USER" "$CTL_USER"; do
        $PHP "$USERS" delete "$u" > /dev/null 2>&1
        configctl auth sync user "$u" > /dev/null 2>&1
    done
}

cleanup() {
    [ -f "$T/mirror.php.off" ] && mv "$T/mirror.php.off" "$MIRROR_LIB"
    [ -f "$T/svc.settings" ] && svc_restore > /dev/null
    service cron status > /dev/null 2>&1 || service cron start > /dev/null 2>&1
    remove_users
    remove_instance
    rm -rf "$T"
}
trap cleanup EXIT

# a leftover from an interrupted run goes first
remove_users

make_user() {
    $PHP "$USERS" create "$1" "$2" || return 1
    configctl auth sync user "$1" > /dev/null 2>&1
}

RO_CRED=$(make_user "$RO_USER" "$PAGE_PRIV,user-config-readonly")
CTL_CRED=$(make_user "$CTL_USER" "$PAGE_PRIV")
[ -n "$RO_CRED" ] && [ -n "$CTL_CRED" ] || { echo "[FAIL] the test users could not be created"; exit 1; }

UUID=$($PHP "$TUNNEL" --json list | $PHP -r '
    $j = json_decode(stream_get_contents(STDIN), true);
    foreach ($j["tunnels"] as $t) { if ($t["name"] === "rehearse") { echo $t["uuid"]; } }')
[ -n "$UUID" ] || { echo "[FAIL] the rehearse tunnel is missing (the setup of the test machine makes it)"; exit 1; }

# call CREDENTIALS PATH [CURL ARGS]: prints the HTTP status, the body goes to $T/body
call() {
    cred="$1"; path="$2"; shift 2
    curl -sk -m 150 -o "$T/body" -w '%{http_code}' -u "$cred" -X POST "$@" "$API/$path"
}

# refused CREDENTIALS PATH [CURL ARGS]: "refused" when core's throwReadOnly() answered (core's UserException is
# HTTP 500 with the message "User NAME denied for write access (user-config-readonly set)"), else "answered HTTP n"
refused() {
    code=$(call "$@")
    if [ "$code" = 500 ] && grep -q 'denied for write access (user-config-readonly set)' "$T/body"; then
        echo refused
    else
        echo "answered HTTP $code"
    fi
}

# plugin actions configd logged after MARK (wgct_marks.sh): the lines that name one of the actions with a side
# effect or a preview
ACTIONS='previewing the (removal|rebinding|adoption|end of management|no-default)|ending the management|ensuring the no-default|removing WireGuard upstream|(setting|previewing) the firewall rules of|adopting WireGuard instance|measuring the tunnel MTU|applying WireGuard upstream tunnel [0-9a-f]|rebinding WireGuard|(reconfiguring|reloading|starting|stopping) WireGuard upstream tunnel IPv6 routes'
actions() {
    lcount configd "$1" -E -e "$ACTIONS"
}

# the control user may preview, and the preview shows in configd's log
mark=$(lmark configd)
check "control user (page privilege only): dry sentinel preview answers 200" \
    "$(call "$CTL_CRED" service/sentinel -d dry=1)" 200
check "control user: that preview is in configd's log" "$(actions "$mark")" 1

# case 1
check "read-only user: measure_mtu POST is refused" \
    "$(refused "$RO_CRED" tunnels/measure_mtu -d "wan=$WAN" -d "endpoint=$ENDPOINT")" refused

# case 2
mark=$(lmark configd)
for what in "tunnels/edit/$UUID" "tunnels/remove/$UUID" "tunnels/rebind/$UUID" "tunnels/adopt/$UUID" "tunnels/set_rules/$UUID" "tunnels/stop_managing/$UUID" service/sentinel; do
    check "read-only user: dry=1 POST to $(echo "$what" | sed "s/$UUID/<uuid>/") is refused" \
        "$(refused "$RO_CRED" "$what" -d dry=1)" refused
done
check "read-only user: no plugin action in configd's log" "$(actions "$mark")" 0

# case 2a
running=$(configctl wgclienttunnels status)
mark=$(lmark configd)
for what in service/stop service/start service/restart service/reconfigure; do
    check "read-only user: POST to $what is refused" "$(refused "$RO_CRED" "$what")" refused
done
check "read-only user: no plugin action in configd's log after the four service POSTs, and the plugin's status is as before" \
    "$(actions "$mark") $(configctl wgclienttunnels status)" "0 $running"

# case 2b: the reply's status, of the body the last request left
status_of() {
    $PHP -r '$j = json_decode((string)file_get_contents($argv[1]), true); echo is_array($j) ? ($j["status"] ?? "none") : "not-json";' "$T/body"
}
mark=$(lmark configd)
curl -sk -m 150 -o "$T/body" -u "$CTL_CRED" "$API/tunnels/create" > /dev/null
statuses="get-create=$(status_of)"
curl -sk -m 150 -o "$T/body" -u "$CTL_CRED" "$API/tunnels/stop_managing/$UUID" > /dev/null
statuses="$statuses get-stop=$(status_of)"
call "$CTL_CRED" tunnels/create > /dev/null
statuses="$statuses empty-create=$(status_of)"
call "$CTL_CRED" tunnels/edit/not-a-uuid > /dev/null
statuses="$statuses edit-not-a-uuid=$(status_of)"
call "$CTL_CRED" "tunnels/edit/$UUID" -d dry=yes > /dev/null
statuses="$statuses edit-dry-yes=$(status_of)"
call "$CTL_CRED" tunnels/remove/not-a-uuid > /dev/null
statuses="$statuses remove-not-a-uuid=$(status_of)"
call "$CTL_CRED" tunnels/stop_managing/not-a-uuid > /dev/null
statuses="$statuses stop-not-a-uuid=$(status_of)"
call "$CTL_CRED" "tunnels/stop_managing/$UUID" -d dry=yes > /dev/null
statuses="$statuses stop-dry-yes=$(status_of)"
call "$CTL_CRED" tunnels/measure_mtu -d "endpoint=$ENDPOINT" > /dev/null
statuses="$statuses measure-no-wan=$(status_of)"
call "$CTL_CRED" service/sentinel -d dry=yes > /dev/null
statuses="$statuses sentinel-dry-yes=$(status_of)"
curl -sk -m 150 -o "$T/body" -u "$CTL_CRED" "$API/tunnels/set_rules/$UUID" > /dev/null
statuses="$statuses get-set-rules=$(status_of)"
call "$CTL_CRED" tunnels/set_rules/not-a-uuid -d 'rules[wan_pins]=log' -d dry=1 > /dev/null
statuses="$statuses set-rules-not-a-uuid=$(status_of)"
call "$CTL_CRED" "tunnels/set_rules/$UUID" -d 'rules[wan_pins]=log' -d dry=yes > /dev/null
statuses="$statuses set-rules-dry-yes=$(status_of)"
call "$CTL_CRED" "tunnels/set_rules/$UUID" -d 'rules[wan_pins]=on' -d dry=1 > /dev/null
statuses="$statuses set-rules-word=$(status_of)"
call "$CTL_CRED" "tunnels/set_rules/$UUID" -d 'rules[wan_pins]=keep' -d dry=1 > /dev/null
statuses="$statuses set-rules-keep=$(status_of)"
call "$CTL_CRED" "tunnels/set_rules/$UUID" -d 'rules=log' -d dry=1 > /dev/null
statuses="$statuses set-rules-no-list=$(status_of)"
call "$CTL_CRED" "tunnels/adopt/$UUID" -d 'rules[inner_source]=on' -d dry=1 > /dev/null
statuses="$statuses adopt-word=$(status_of)"
call "$CTL_CRED" "tunnels/rebind/$UUID" -d "rebind[wan]=$WAN" -d dry=yes > /dev/null
statuses="$statuses rebind-dry-yes=$(status_of)"
check "api: every refused request answers status failed" "$statuses" \
    "get-create=failed get-stop=failed empty-create=failed edit-not-a-uuid=failed edit-dry-yes=failed remove-not-a-uuid=failed stop-not-a-uuid=failed stop-dry-yes=failed measure-no-wan=failed sentinel-dry-yes=failed get-set-rules=failed set-rules-not-a-uuid=failed set-rules-dry-yes=failed set-rules-word=failed set-rules-keep=failed set-rules-no-list=failed adopt-word=failed rebind-dry-yes=failed"
check "api: none of those refused requests reached configd" "$(actions "$mark")" 0

# case 2c: the controller's own refusal, by its message, of the body the last request left
refusal_of() {
    echo "$(status_of) $(grep -c -F -e "$1" "$T/body")"
}
mark=$(lmark configd)
call "$CTL_CRED" tunnels/measure_mtu -d 'wan=--selftest' -d "endpoint=$ENDPOINT" > /dev/null
option=$(refusal_of 'choose the WAN and paste a config')
call "$CTL_CRED" tunnels/measure_mtu -d "wan=$WAN%0A" -d "endpoint=$ENDPOINT" > /dev/null
linebreak=$(refusal_of 'choose the WAN and paste a config')
call "$CTL_CRED" "tunnels/rebind/$UUID" -d 'rebind[wan]=--selftest' > /dev/null
rebind=$(refusal_of 'choose a WAN')
check "api: measure_mtu with the WAN --selftest, measure_mtu with a WAN followed by a line break and rebind to the WAN --selftest are refused by the controller, and configd logs no measurement and no rebind" \
    "$option; $linebreak; $rebind; $(lcount configd "$mark" -E -e 'measuring the tunnel MTU|rebinding WireGuard')" \
    "failed 1; failed 1; failed 1; 0"
mark=$(lmark configd)
configctl -- wgclienttunnels apply --selftest > "$T/selftest.out" 2>&1
check "configd: \`wgclienttunnels apply --selftest\` reaches the action as its parameter (configd logs it once) and answers the JSON refusal 'not a uuid', with no self-test line" \
    "$(lcount configd "$mark" -F -e 'applying WireGuard upstream tunnel --selftest') $(grep -c '^\[PASS\]' "$T/selftest.out") $($PHP -r '
        $j = json_decode((string)file_get_contents($argv[1]), true);
        echo is_array($j) && ($j["ok"] ?? null) === false && str_contains(implode(" ", $j["errors"] ?? []), "not a uuid: --selftest") ? "refused: not a uuid" : "not that refusal";' "$T/selftest.out")" \
    "1 0 refused: not a uuid"

# case 3: two measurements at once; the loser is refused while the winner pings (about 3 s)
$PHP "$TUNNEL" --json measure-mtu "$WAN" "$ENDPOINT" > "$T/m1" &
P1=$!
$PHP "$TUNNEL" --json measure-mtu "$WAN" "$ENDPOINT" > "$T/m2" &
P2=$!
wait "$P1" "$P2"
oks=0
refusals=0
for f in "$T/m1" "$T/m2"; do
    case "$(cat "$f")" in
        *'"ok":true'*) oks=$((oks + 1)) ;;
        *'another MTU measurement is running'*) refusals=$((refusals + 1)) ;;
    esac
done
check "two concurrent measure-mtu: one measurement" "$oks" 1
check "two concurrent measure-mtu: one refusal" "$refusals" 1
# the lock is free again afterwards
$PHP "$TUNNEL" --json measure-mtu "$WAN" "$ENDPOINT" > "$T/m3"
check "a measurement after both: runs" "$(grep -c '"ok":true' "$T/m3")" 1

# case 4: the plugin's two config nodes, the settings node without its persisted_at stamp
nodes() {
    $PHP -r '
        $x = simplexml_load_file("/conf/config.xml");
        $s = $x->OPNsense->WGClientTunnels;
        unset($s["persisted_at"]);
        echo $s->asXML(), "\n", (string)$x->OPNsense->WGClientTunnelsEngine->asXML(), "\n";'
}
# the settings node's raw value of FIELD, as a 3.7_1 config holds it
raw_field() {
    $PHP -r 'echo (string)simplexml_load_file("/conf/config.xml")->OPNsense->WGClientTunnels->{$argv[1]};' "$1"
}
FOREIGN=00000000-0000-4000-8000-0000000000f5
OLD_MANAGED=$(raw_field managed)
OLD_HELD=$(raw_field held)
nodes > "$T/nodes.before"
check "control user: a settings/set POST naming managed and held answers 200" \
    "$(call "$CTL_CRED" settings/set -d "wgclienttunnels[managed]=$FOREIGN" -d "wgclienttunnels[held]=$FOREIGN")" 200
check "control user: that POST is saved with no validation message" "$(cat "$T/body")" '{"result":"saved"}'
nodes > "$T/nodes.after"
if cmp -s "$T/nodes.before" "$T/nodes.after"; then
    same=unchanged
else
    same=changed
    call "$CTL_CRED" settings/set -d "wgclienttunnels[managed]=$OLD_MANAGED" -d "wgclienttunnels[held]=$OLD_HELD" > /dev/null
fi
check "control user: that POST leaves the settings node and the engine node as they were" "$same" unchanged

# case 4b (PHP's error log as core's GUI crash reporter reads it)
PHPLOG=/var/lib/php/tmp/PHP_errors.log
log0=$(stat -f %z "$PHPLOG" 2> /dev/null || echo 0)
cq=$(cron_quiesce) && cq=cron-quiet
mv "$MIRROR_LIB" "$T/mirror.php.off"
code=$(call "$CTL_CRED" settings/set -d 'wgclienttunnels[enabled]=1')
mv "$T/mirror.php.off" "$MIRROR_LIB"
service cron start > /dev/null 2>&1
check "control user: a settings/set POST while lib/mirror.php cannot be read is refused (HTTP 500: the plugin is being installed or upgraded) and PHP's error log does not grow" \
    "$code $(grep -c 'The plugin is being installed or upgraded' "$T/body") $(stat -f %z "$PHPLOG" 2> /dev/null || echo 0) $cq" "500 1 $log0 cron-quiet"

# case 4d: the rule rows as TYPE=CREATE/ENABLED, of the body the last request left
rule_rows() {
    $PHP -r '$j = json_decode((string)file_get_contents($argv[1]), true); $s = [];
        foreach (is_array($j["rules"] ?? null) ? $j["rules"] : [] as $r) { $s[] = $r["type"] . "=" . (int)$r["create"] . "/" . (int)$r["enabled"]; }
        echo is_array($j) && ($j["ok"] ?? null) === true ? "ok" : "not-ok", " ", implode(" ", $s);' "$T/body"
}
curl -sk -m 150 -o "$T/body" -u "$CTL_CRED" "$API/tunnels/rules/not-a-uuid" > /dev/null
bad=$(status_of)
code=$(curl -sk -m 150 -o "$T/body" -w '%{http_code}' -u "$CTL_CRED" "$API/tunnels/rules/$UUID")
rows=$(rule_rows)
inner=${rows##* }
check "control user: tunnels/rules by GET answers 200 with rehearse's two rule rows; a value that is not a uuid is refused" \
    "$code $(echo "$rows" | sed 's,=[01]/[01],,g') $bad" "200 ok wan_pins inner_source failed"
nodes > "$T/nodes.before"
mark=$(lmark configd)
code=$(call "$CTL_CRED" "tunnels/set_rules/$UUID" -d 'rules[wan_pins]=log' -d dry=1)
nodes > "$T/nodes.after"
check "control user: a set_rules preview of WAN pins alone answers 200 with Enabled off for it and the other type as before, passes (log, keep) to configd and changes no config" \
    "$code $(rule_rows) $(lcount configd "$mark" -F -e "previewing the firewall rules of WireGuard upstream tunnel $UUID (log, keep)") $(cmp -s "$T/nodes.before" "$T/nodes.after" && echo unchanged || echo changed)" \
    "200 ok wan_pins=1/0 $inner 1 unchanged"

# case 4e
nodes > "$T/nodes.before"
routes() {
    $PHP -r 'echo simplexml_load_file("/conf/config.xml")->staticroutes->asXML();'
}
routes > "$T/routes.before"
mark=$(lmark configd)
call "$CTL_CRED" "tunnels/rebind/$UUID" -d "rebind[wan]=$WAN" -d dry=1 > /dev/null
bound=$(refusal_of "is not unbound")
nodes > "$T/nodes.after"
routes > "$T/routes.after"
check "control user: a rebind preview of the bound rehearse is refused by the plan, runs as a preview with the uuid and the WAN, and no rebind, and changes neither the static routes nor the plugin's config" \
    "$bound; $(lcount configd "$mark" -F -e "previewing the rebinding of WireGuard upstream tunnel $UUID to $WAN") $(lcount configd "$mark" -F -e 'rebinding WireGuard'); $(cmp -s "$T/nodes.before" "$T/nodes.after" && cmp -s "$T/routes.before" "$T/routes.after" && echo unchanged || echo changed)" \
    "failed 1; 1 0; unchanged"

# case 4c: the reply's result and its apply steps as ACTION=RESULT, of the body the last request left
edit_reply() {
    $PHP -r '$j = json_decode((string)file_get_contents($argv[1]), true); $s = [];
        foreach (is_array($j["apply"] ?? null) ? $j["apply"] : [] as $a) { $s[] = $a["action"] . "=" . $a["result"]; }
        echo is_array($j) ? ($j["result"] ?? "none") : "not-json", " ", implode(",", $s);' "$T/body"
}
# rehearse_gw: rehearse's gateway status; rehearse_dpinger: its monitor's pid, or absent
rehearse_gw() {
    $PHP /usr/local/opnsense/scripts/routes/gateway_status.php \
        | $PHP -r '$d = json_decode(stream_get_contents(STDIN), true); echo $d["rehearse"]["status"] ?? "absent";'
}
rehearse_dpinger() {
    rd_p=$(cat /var/run/dpinger_rehearse.pid 2> /dev/null)
    if [ -n "$rd_p" ] && kill -0 "$rd_p" 2> /dev/null; then echo "$rd_p"; else echo absent; fi
}
# peer_edit LABEL: the control user's Edit of rehearse with LABEL alone; prints the HTTP status, the reply's result
# and steps, the replay lines configd logged during it, and whether rehearse's dpinger kept its pid. When that is not
# what case 4c expects, configd's window and the gateway log's last lines follow on stderr, as evidence
peer_edit() {
    pe_pid=$(rehearse_dpinger)
    pe_mark=$(lmark configd)
    pe_code=$(call "$CTL_CRED" "tunnels/edit/$UUID" -d "edit[peer_label]=$1")
    pe_reply=$(edit_reply)
    pe_replays=$(lcount configd "$pe_mark" -F -e 'replaying gateway alarm for')
    pe_now=$(rehearse_dpinger)
    pe_out="$pe_code $pe_reply; replays $pe_replays; rehearse's dpinger $([ "$pe_now" = "$pe_pid" ] && echo kept || echo "$pe_pid -> $pe_now")"
    if [ "$pe_out" != "200 saved $PEER_STEPS; replays 0; rehearse's dpinger kept" ]; then
        {
            echo "      | configd since the marker:"
            lwindow configd "$pe_mark" | grep -v -e 'list gateways' -e 'table record count' -e 'dhcp.*options' -e 'list divert' \
                | sed -e 's/\[meta sequenceId="[0-9]*"\] //' -e 's/^/      |   /' | cut -c1-240
            echo "      | the gateway log's last lines:"
            cat "$(ls /var/log/gateways/gateways_*.log | tail -1)" | tail -8 | sed 's/^/      |   /' | cut -c1-240
        } >&2
    fi
    echo "$pe_out"
}
PEER_STEPS="template reload OPNsense/Wireguard=OK,wireguard configure $UUID=OK,filter reload=OK"
cq=$(cron_quiesce) && cq=cron-quiet
reconcile_drained 150
curl -sk -m 150 -o "$T/body" -u "$CTL_CRED" "$API/tunnels/edit_form/$UUID" > /dev/null
PEER_NAME=$($PHP -r '$j = json_decode((string)file_get_contents($argv[1]), true); echo $j["form"]["peer_name"] ?? "";' "$T/body")
check "peer label (precondition): cron is stopped, rehearse reads down (any gateway alarm would have core restart its monitor) and its monitor runs" \
    "$cq $(rehearse_gw) $([ "$(rehearse_dpinger)" = absent ] && echo no-monitor || echo monitor)" "cron-quiet down monitor"
check "control user: Edit with the peer label alone answers 200, saved, with the peer mode's three steps, each OK, and raises no gateway alarm (rehearse's monitor keeps its pid)" \
    "$(peer_edit rehearse-srv-x)" "200 saved $PEER_STEPS; replays 0; rehearse's dpinger kept"
check "control user: Edit with the peer's old name '$PEER_NAME' alone puts it back: 200, saved, with the peer mode's steps, and no gateway alarm" \
    "$(peer_edit "$PEER_NAME")" "200 saved $PEER_STEPS; replays 0; rehearse's dpinger kept"
service cron start > /dev/null 2>&1

# case 7: the service's Apply
svc_status() {
    configctl wgclienttunnels status
}
# settings FIELD=VALUE...: the control user's settings/set of those fields; prints the reply
settings() {
    for f in "$@"; do
        set -- "$@" -d "wgclienttunnels[${f%%=*}]=${f#*=}"
        shift
    done
    call "$CTL_CRED" settings/set "$@" > /dev/null
    cat "$T/body"
}
# reconfigure: the page's Apply; prints the reply's status
reconfigure() {
    call "$CTL_CRED" service/reconfigure > /dev/null
    status_of
}
# quiet: the reconcile a save queues has run, and the gateways are quiet
quiet() {
    reconcile_drained 150 && gw_quiet 120
}
# rehearse_ipv6 on|off: the plugin's Edit turns rehearse's IPv6 on or off; prints "ok" or what the reply said. "on" does
# nothing when rehearse already has an IPv6 address, and "off" turns off only what "on" turned on ($T/r6.set, a file
# so that a call in a command substitution keeps it).
rehearse_ipv6() {
    if [ "$1" = on ]; then
        if $PHP -r 'foreach (simplexml_load_file("/conf/config.xml")->OPNsense->wireguard->server->servers->server as $s) {
                if ((string)$s->name === "rehearse" && str_contains((string)$s->tunneladdress, ":")) { exit(0); } } exit(1);'; then
            echo ok
            return
        fi
        : > "$T/r6.set"
    elif [ ! -f "$T/r6.set" ]; then
        echo ok
        return
    else
        rm -f "$T/r6.set"
    fi
    $PHP "$EDIT_REQUEST" rehearse "$1" "$R6/128" "$M6" | $PHP "$TUNNEL" --json edit > "$T/edit.out"
    $PHP -r '$j = json_decode((string)file_get_contents($argv[1]), true);
        echo is_array($j) && ($j["ok"] ?? false) === true ? "ok" : "failed: " . json_encode($j);' "$T/edit.out"
}
# rehearse_routes: "in place" when the record holds rehearse's line, and its address is on its device and its
# next-hop and monitor routes leave by it; else what was read
rehearse_routes() {
    rr_line=$(awk -F'|' -v a="$R6" '{ split($2, p, "/") } p[1] == a' "$RECORD" 2> /dev/null)
    rr_dev=$(echo "$rr_line" | cut -d'|' -f1)
    rr_nh=$(echo "$rr_line" | cut -d'|' -f3)
    rr_mon=$(echo "$rr_line" | cut -d'|' -f5)
    if [ -n "$rr_dev" ] && [ -n "$rr_mon" ] && inet6_on "$rr_dev" "$R6" && [ "$(dev_of "$rr_nh")" = "$rr_dev" ] \
        && [ "$(dev_of "$rr_mon")" = "$rr_dev" ]; then
        echo "in place"
    else
        echo "not in place (record line '$rr_line': next hop via '$(dev_of "$rr_nh")', monitor via '$(dev_of "$rr_mon")')"
    fi
}
# route_state: what an Apply on an enabled plugin must leave as it is: the enabled marker's inode, footprint.json's
# inode and at, and for each record line whether its address is on its device and which devices its next-hop and
# monitor routes leave by
route_state() {
    echo "enabled marker inode $(stat -f %i /var/run/wgclienttunnels/enabled 2> /dev/null || echo absent)"
    echo "footprint.json inode $(stat -f %i "$FOOTPRINT" 2> /dev/null || echo absent) at $($PHP -r '
        $f = is_file($argv[1]) ? json_decode((string)file_get_contents($argv[1]), true) : null; echo $f["at"] ?? "absent";' "$FOOTPRINT")"
    [ -f "$RECORD" ] || { echo "no record"; return; }
    while IFS='|' read -r rs_dev rs_addr rs_nh rs_gw4 rs_mon; do
        [ -n "$rs_dev" ] || continue
        inet6_on "$rs_dev" "${rs_addr%/*}" && rs_on=on || rs_on=off
        echo "$rs_dev ($rs_gw4): $rs_addr $rs_on; next hop $rs_nh via '$(dev_of "$rs_nh")'; monitor '$rs_mon' via '$([ -n "$rs_mon" ] && dev_of "$rs_mon")'"
    done < "$RECORD"
}
# config_shape: the gateways' names and rehearse's tunnel addresses, which case 7's Edits change
config_shape() {
    $PHP -r '$x = simplexml_load_file("/conf/config.xml"); $n = [];
        foreach ($x->OPNsense->Gateways->gateway_item as $g) { $n[] = (string)$g->name; }
        foreach ($x->OPNsense->wireguard->server->servers->server as $s) {
            if ((string)$s->name === "rehearse") { echo "gateways ", implode(",", $n), "; rehearse ", (string)$s->tunneladdress; } }'
}
# svc_restore: the settings case 7 found ($T/svc.settings, removed once they are back), rehearse's IPv6 off, the
# route set and the footprint they give; prints "restored" or what was not
svc_restore() {
    sr_edit=$(rehearse_ipv6 off)
    sr_set=$(settings $(cat "$T/svc.settings"))
    quiet > /dev/null
    configctl wgclienttunnels stop > /dev/null
    configctl wgclienttunnels start > /dev/null
    configctl filter reload > /dev/null
    quiet > /dev/null
    rm -f "$T/svc.settings"
    if [ "$sr_edit $sr_set" = 'ok {"result":"saved"}' ]; then
        echo restored
    else
        echo "Edit: $sr_edit; settings/set: $sr_set"
    fi
}

svc0=$(svc_status)
shape0=$(config_shape)
settings0="enabled=$(raw_field enabled) ipv6_routes=$(raw_field ipv6_routes)"
echo "$settings0" > "$T/svc.settings"
cq=$(cron_quiesce) && cq=cron-quiet
check "service: cron is stopped for the case" "$cq" cron-quiet
check "service: the settings take the plugin and IPv6 routes on" "$(settings enabled=1 ipv6_routes=1)" '{"result":"saved"}'

# enabled and running: the Apply reloads the route set in place
check "service (in place): Edit turns rehearse's IPv6 on" "$(rehearse_ipv6 on)" ok
quiet
check "service (in place): before the Apply the plugin is running, and rehearse's address and routes are in place" \
    "$(svc_status); $(rehearse_routes)" "wgclienttunnels is running; in place"
route_state > "$T/state.before"
mark=$(lmark configd)
wmark=$(lmark wireguard)
check "api: reconfigure with the plugin enabled answers status ok" "$(reconfigure)" ok
settle 90
route_state > "$T/state.after"
check "api: reconfigure with the plugin enabled reloads the route set" \
    "reload $(lcount configd "$mark" -F -e 'reloading WireGuard upstream tunnel IPv6 routes') stop $(lcount configd "$mark" -F -e 'stopping WireGuard upstream tunnel IPv6 routes')" \
    "reload 1 stop 0"
if cmp -s "$T/state.before" "$T/state.after"; then
    moved=unchanged
else
    moved="changed: before [$(tr '\n' ' ' < "$T/state.before")] after [$(tr '\n' ' ' < "$T/state.after")]"
fi
check "api: an Apply on an enabled plugin leaves the tunnels in place (the enabled marker, footprint.json, each record line's address and routes; no removed or stopped line)" \
    "$moved; removed or stopped lines $(lcount wireguard "$wmark" -E -e '\[wgct-routes\] (removed|stopped)')" \
    "unchanged; removed or stopped lines 0"
check "service (in place): Edit turns rehearse's IPv6 off" "$(rehearse_ipv6 off)" ok

# disabled: the Apply stops it
check "service (disabled): the settings take the plugin off" "$(settings enabled=0)" '{"result":"saved"}'
quiet
check "service (disabled): before the Apply the plugin is running" "$(svc_status)" "wgclienttunnels is running"
check "api: reconfigure with the plugin disabled answers status ok" "$(reconfigure)" ok
check "api: reconfigure with the plugin disabled stops it" \
    "$(svc_status); record $([ -e "$RECORD" ] && echo present || echo absent)" "wgclienttunnels is not running; record absent"

# enabled again: the Apply leaves it running, with rehearse's line
check "service (enabled again): Edit turns rehearse's IPv6 on" "$(rehearse_ipv6 on)" ok
check "service (enabled again): the settings take the plugin on" "$(settings enabled=1)" '{"result":"saved"}'
quiet
# the save's queued reconcile has run the route set; stopped again, only the Apply can start it
configctl wgclienttunnels stop > /dev/null
check "service (enabled again): after a stop the plugin is not running" "$(svc_status)" "wgclienttunnels is not running"
# the stop holds against core's hooks and the reconcile, said once
wmark=$(lmark wireguard)
"$SRC" hook
configctl wgclienttunnels reconcile > /dev/null
quiet
stopped_routes=$(rehearse_routes)
check "service (stopped): a hook and a reconcile add nothing back, the plugin stays stopped, and that is logged once" \
    "$(svc_status); ${stopped_routes%% (*}; skipped lines $(lcount wireguard "$wmark" -F -e '[wgct-routes] route set skipped: the service is stopped')" \
    "wgclienttunnels is not running; not in place; skipped lines 1"
mark=$(lmark configd)
check "api: reconfigure after enabling answers status ok" "$(reconfigure)" ok
check "api: reconfigure after enabling starts it" \
    "start $(lcount configd "$mark" -F -e 'starting WireGuard upstream tunnel IPv6 routes'); $(svc_status); $(rehearse_routes)" \
    "start 1; wgclienttunnels is running; in place"
check "service (enabled again): Edit turns rehearse's IPv6 off" "$(rehearse_ipv6 off)" ok

# IPv6 routes off on the enabled plugin: it runs with no route set, so the Apply reloads it
check "service (IPv6 routes off): the settings take IPv6 routes off" "$(settings ipv6_routes=0)" '{"result":"saved"}'
quiet
configctl wgclienttunnels stop > /dev/null
configctl wgclienttunnels start > /dev/null
call "$CTL_CRED" service/status > /dev/null
check "service (IPv6 routes off): after a start the plugin is running, as core's service status reads it" \
    "$(svc_status); $(status_of)" "wgclienttunnels is running; running"
mark=$(lmark configd)
check "api: reconfigure with IPv6 routes off answers status ok" "$(reconfigure)" ok
check "api: reconfigure with IPv6 routes off reloads, and neither starts nor stops" \
    "reload $(lcount configd "$mark" -F -e 'reloading WireGuard upstream tunnel IPv6 routes') start $(lcount configd "$mark" -F -e 'starting WireGuard upstream tunnel IPv6 routes') stop $(lcount configd "$mark" -F -e 'stopping WireGuard upstream tunnel IPv6 routes')" \
    "reload 1 start 0 stop 0"

svc_restore > "$T/restore.out"
check "service: the settings, rehearse's IPv6, the route set and the footprint are put back" "$(cat "$T/restore.out")" restored
service cron start > /dev/null 2>&1
check "service: the plugin's status, its settings, the gateways and rehearse's addresses are as the case found them, and footprint.json is recorded" \
    "$(svc_status); enabled=$(raw_field enabled) ipv6_routes=$(raw_field ipv6_routes); $(config_shape); footprint.json $([ -f "$FOOTPRINT" ] && echo present || echo absent)" \
    "$svc0; $settings0; $shape0; footprint.json present"

# case 5
remove_instance
UNMANAGED=$($PHP "$T/instance.php" create "$UNMANAGED_NAME" "$(wg genkey)")
[ -n "$UNMANAGED" ] || { echo "[FAIL] the unmanaged instance could not be created"; exit 1; }
check "the throw-away instance is not on the managed list" \
    "$($PHP -r '$n = 0; foreach (simplexml_load_file("/conf/config.xml")->OPNsense->WGClientTunnelsEngine->tunnels as $r) { $n += (string)$r->instance === $argv[1] ? 1 : 0; } echo $n;' "$UNMANAGED")" 0
handshakes=$(wg show all latest-handshakes)
mark=$(lmark configd)
$PHP "$TUNNEL" --json apply "$UNMANAGED" > "$T/apply"
check "apply of an unmanaged instance: refused as not a managed tunnel" \
    "$($PHP -r '$j = json_decode(file_get_contents($argv[1]), true); echo $j["ok"] === false ? implode("|", $j["errors"]) : "ok";' "$T/apply")" \
    "not a managed tunnel"
check "apply of an unmanaged instance: configd's log never names it" \
    "$(lcount configd "$mark" -F -e "$UNMANAGED")" 0
check "apply of an unmanaged instance: every latest handshake is unchanged" "$(wg show all latest-handshakes)" "$handshakes"
$PHP "$TUNNEL" --json apply "$UNMANAGED" first > /dev/null
check "apply of an unmanaged instance with a mode: configd's log still never names it" \
    "$(lcount configd "$mark" -F -e "$UNMANAGED")" 0

# case 8
check "api: lists and choices answer; search and options are gone" \
    "lists $(call "$CTL_CRED" tunnels/lists) $(status_of), choices $(call "$CTL_CRED" tunnels/choices) $(status_of), search $(call "$CTL_CRED" tunnels/search), options $(call "$CTL_CRED" tunnels/options)" \
    "lists 200 ok, choices 200 ok, search 404, options 404"
check "api: search_unmanaged finds the unmanaged instance by name, with its uuid, as disabled" \
    "$(call "$CTL_CRED" tunnels/search_unmanaged -d "searchPhrase=$UNMANAGED_NAME") $($PHP -r '$j = json_decode((string)file_get_contents($argv[1]), true); $o = [];
        foreach ($j["rows"] ?? [] as $r) { $o[] = $r["name"] . " " . ($r["uuid"] === $argv[2] ? "uuid" : "another uuid") . " " . var_export($r["enabled"], true); }
        echo implode(", ", $o);' "$T/body" "$UNMANAGED")" \
    "200 $UNMANAGED_NAME uuid false"
check "api: search_unmanaged searches only the text columns: the instance's uuid finds nothing" \
    "$(call "$CTL_CRED" tunnels/search_unmanaged -d "searchPhrase=$UNMANAGED") $($PHP -r '$j = json_decode((string)file_get_contents($argv[1]), true);
        echo "rows ", is_array($j["rows"] ?? null) ? count($j["rows"]) : "none";' "$T/body")" \
    "200 rows 0"

# the banners: what tunnels/lists gives the page, and how the installed page renders it
check "control user: tunnels/lists answers 200" "$(call "$CTL_CRED" tunnels/lists)" 200
check "tunnels/lists: the core contract gives no finding on this core" \
    "$($PHP -r '$j = json_decode(file_get_contents($argv[1]), true); $o = [];
        foreach ($j["global"] ?? [] as $f) { if (str_starts_with($f["code"], "core-")) { $o[] = $f["code"]; } }
        echo "[", implode(" ", $o), "]";' "$T/body")" "[]"
PAGE=/usr/local/opnsense/mvc/app/views/OPNsense/WGClientTunnels/index.volt
check "page: a global finding's banner is its detail and fix, without its code; a grid cell links by a small icon" \
    "$(grep -c -F "banners.push(\$('<div class=\"alert alert-warning\"/>').text(plain(f.detail) + ' — ' + plain(f.fix)));" "$PAGE") $(grep -c -F "plain(f.code) + ': '" "$PAGE") $(grep -c -F "\$('<i class=\"fa fa-fw fa-arrow-right\"/>')" "$PAGE")" "1 0 1"

echo "api: $PASS/$((PASS + FAIL)) passed"
[ "$FAIL" -eq 0 ]
