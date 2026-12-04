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
# VM test of the settings model's 3.0.0 -> 3.1.0 migration (the models are at 3.2.0 and 1.2.0, which core brings the
# nodes to after it): the
# managed list and the mirror's holds move from the settings model into the engine model. Root on the disposable
# test VM only, never on a firewall, after the 3.8 tree has been put over the installed package.
#
# It rewrites /conf/config.xml for a few seconds, so run it last, after every suite that reads
# config. config.xml is backed up first and put back through core's Config::restoreBackup() at exit, even on
# failure or a dropped session. The whole run holds the mirror's health.lock, so no mirror tick acts on a
# 3.7_1-shaped config or releases the carried hold before it is checked.
#
# Each scenario writes the config 3.7_1 leaves, through core's Config, around the VM's own tunnel `rehearse`:
#   - the settings node at version 3.0.0, `managed` = rehearse's instance and a synthetic upper-case uuid, in that
#     order (case m1: a value the 3.7_1 mask accepted), `held` = rehearse's IPv4 gateway, set force_down=1 as the
#     3.7_1 mirror leaves a hold, and WAN_B's gateway (force_down=0, and no tunnel's gateway);
#   - an IPv6 gateway `rehearse-ipv6` on rehearse's interface (a synthetic uuid, monitoring off), force_down=1 as
#     the 3.7_1 mirror's pass 2 leaves it while the IPv4 tunnel is unhealthy, and in no `held` list;
#   - no engine node (scenarios A, B and D, a box that never ran 3.8), or an empty 3.8 one at 1.0.0 (scenario C);
#   - the plugin and its health mirror on, as the 3.7_1 mirror runs (A to C), or the health mirror off (D).
# The 3.7_1 tunnel.php, from the 3.7_1 package in pkg's cache, lists the tunnels on that config. Then:
#   A: run_migrations.php OPNsense/WGClientTunnels, as the package's +POST_INSTALL runs it (both models);
#   B: run_migrations.php OPNsense/WGClientTunnels/WGClientTunnels, the settings model alone: its migration first
#      brings the engine model to its own version, so the order core runs the two in does not matter;
#   C: as A, with an empty 3.8 engine node at 1.0.0, which its own migration (ENG1_1_0) brings to 1.1.0 (then 1.2.0) first;
#   D: as A, with the health mirror off: the 3.7_1 mirror never ran, so the forced IPv6 gateway is not
#      the plugin's.
# Each scenario then asserts: the settings node is at 3.2.0 with neither managed nor held; the engine node is at 1.2.0 with
# the managed list as its `tunnels` rows, in order and upper case kept, and its holds rows, each with the live
# kern.boot_id and taken during the run: rehearse's gateway on WAN_B, and (A to C) rehearse-ipv6 following rehearse;
# in D one line names rehearse-ipv6 as left forced down as manual; force_down is as it was; one "not held by this
# plugin" line names WAN_B's gateway in core's WireGuard log; the installed tunnel.php lists the same tunnels,
# findings and unmanaged instances as 3.7_1 did (beside the pins fields 3.8 adds), and its `held` keeps rehearse's gateways with a row (WAN_B's was dropped); boot.json, removed before the run,
# names the live boot (a reboot before the mirror's first tick still finds the carried rows its own). A second run
# changes nothing (A). boot.json is backed up first and put back at exit.
#
# Before scenario A's migration runs, the window between pkg installing 3.8's files and the migration, with cron stopped
# from then on (started again at exit) and the runs it already started waited out, so none of them logs a refusal before
# the checks look: the 3.8 list shows the tunnels and findings 3.7_1 lists, and the listing writes nothing (config.xml
# as it was, no marker, no log line); a mirror tick, apply, an action (adopt, and a dry remove), release-holds, the
# route set and the settings API's set each refuse, change nothing, and log the refusal once (each
# run twice where it repeats; --dry only says so). After the migration the first action logs that it runs again. The set
# runs as a temporary API user with the plugin's page privilege (tests/wgct_user.php), deleted again.
#
# The first VM WAN is never touched, and WAN_B's gateway is only named in `held`. Case m3 (kern.boot_id
# unreadable) is a unit case of M3_1_0::plan() in tunnel.php --selftest.
#
# Usage: wgct_migrate.sh

set -u
LOCK=/var/run/wgclienttunnels/health.lock
if [ "${1:-}" != --locked ]; then
    exec /usr/bin/lockf -k -t 60 "$LOCK" /bin/sh "$0" --locked
fi

PHP="/usr/local/bin/php -d log_errors=0"
MIGRATE=/usr/local/opnsense/mvc/script/run_migrations.php
TUNNEL=/usr/local/opnsense/scripts/OPNsense/WGClientTunnels/tunnel.php
PKG371=/var/cache/pkg/os-wg-client-tunnels-3.7_1.pkg
UPPER=ABCDEF00-0000-4000-8000-0000000000AB
GW6=0000a5a5-0000-4000-8000-00000000a5a5
T=$(mktemp -d /tmp/wgct-migrate.XXXXXX)
PASS=0
FAIL=0

. "$(dirname "$0")/wgct_marks.sh"
. "$(dirname "$0")/wgct_settle.sh"

check() {
    if [ "$2" = "$3" ]; then
        PASS=$((PASS + 1))
        echo "[PASS] $1"
    else
        FAIL=$((FAIL + 1))
        echo "[FAIL] $1 (expected '$3', got '$2')"
    fi
}

cp -p /conf/config.xml "$T/config.xml"
BOOTJSON=/var/db/wgclienttunnels/boot.json
[ -f "$BOOTJSON" ] && cp -p "$BOOTJSON" "$T/boot.json"
cat > "$T/restore.php" <<'PHPEOF'
<?php
require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';
exit(\OPNsense\Core\Config::getInstance()->restoreBackup($argv[1]) ? 0 : 1);
PHPEOF
remove_set_user() {
    $PHP "$(dirname "$0")/wgct_user.php" delete wgct-migrate-set > /dev/null 2>&1
    configctl auth sync user wgct-migrate-set > /dev/null 2>&1
}
# remove_lo93: the planted route set record of the restart case, its loopback and the record as it was
remove_lo93() {
    ifconfig lo93 destroy 2> /dev/null
    if [ -f "$T/record.orig" ]; then
        cp -p "$T/record.orig" "$RECORD"
    elif [ -n "${RECORD_PLANTED:-}" ]; then
        rm -f "$RECORD"
    fi
    RECORD_PLANTED=""
}
cleanup() {
    $PHP "$T/restore.php" "$T/config.xml" || echo "[FAIL] config.xml could not be restored from $T/config.xml"
    remove_set_user
    rm -f /var/run/wgclienttunnels/*.awaiting-migration
    remove_lo93
    service cron status > /dev/null 2>&1 || service cron start > /dev/null
    if [ -f "$T/boot.json" ]; then cp -p "$T/boot.json" "$BOOTJSON"; else rm -f "$BOOTJSON"; fi
    rm -rf "$T/pkg"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# shape.php ENGINE UPPER GW6 MIRROR: the config 3.7_1 leaves (see the header); ENGINE is none or empty, MIRROR on or
# off (the 3.0.0 health_mirror switch). Prints the uuids.
cat > "$T/shape.php" <<'PHPEOF'
<?php
require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Core\Config;

[, $engineMode, $upper, $gw6, $mirror] = $argv;
$cfg = Config::getInstance();
$cfg->lock();
$root = $cfg->object();
$ids = ['instance' => '', 'gw_rehearse' => '', 'gw_wanb' => ''];
foreach ($root->OPNsense->wireguard->server->servers->server as $s) {
    if ((string)$s->name === 'rehearse') {
        $ids['instance'] = (string)$s['uuid'];
    }
}
$opt = '';
$other6 = false;
foreach ($root->OPNsense->Gateways->gateway_item as $g) {
    if ((string)$g->name === 'rehearse') {
        $ids['gw_rehearse'] = (string)$g['uuid'];
        $g->force_down = '1';
        $opt = (string)$g->interface;
    } elseif ((string)$g->name === 'WAN_B') {
        $ids['gw_wanb'] = (string)$g['uuid'];
    } elseif ((string)$g->name === 'rehearse-ipv6' && (string)$g['uuid'] !== $gw6) {
        $other6 = true;
    }
}
if (in_array('', $ids, true) || $opt === '' || $other6) {
    $cfg->unlock();
    fwrite(STDERR, "rehearse or WAN_B is missing (the setup of the test machine makes them), or rehearse already has an IPv6 gateway of its own\n");
    exit(1);
}
/* the earlier scenario's staged IPv6 gateway goes; this scenario writes it again */
foreach ($root->xpath("//OPNsense/Gateways/gateway_item[@uuid='{$gw6}']") as $old6) {
    unset($old6[0]);
}
$g6 = $root->OPNsense->Gateways->addChild('gateway_item');
$g6->addAttribute('uuid', $gw6);
foreach (['disabled' => '0', 'name' => 'rehearse-ipv6', 'descr' => 'rehearse-ipv6 (IPv6 tunnel)', 'interface' => $opt,
          'ipprotocol' => 'inet6', 'gateway' => 'fd00::1:2', 'defaultgw' => '0', 'fargw' => '1', 'monitor_disable' => '1',
          'force_down' => '1', 'priority' => '255', 'weight' => '1'] as $field => $value) {
    $g6->addChild($field, $value);
}
$n = $root->OPNsense->WGClientTunnels;
$n['version'] = '3.0.0';
$n->enabled = '1';
$n->health_mirror = $mirror === 'on' ? '1' : '0';
$n->managed = "{$ids['instance']},{$upper}";
$n->held = "{$ids['gw_rehearse']},{$ids['gw_wanb']}";
unset($root->OPNsense->WGClientTunnelsEngine);
if ($engineMode === 'empty') {
    $e = $root->OPNsense->addChild('WGClientTunnelsEngine');
    $e->addAttribute('version', '1.0.0');
    $e->addChild('managed');
}
$cfg->save();
$cfg->unlock();
echo $ids['instance'], ' ', $ids['gw_rehearse'], ' ', $ids['gw_wanb'], "\n";
PHPEOF

# tweak.php WHAT: a change to the 3.7_1-shaped settings node through core's Config: mirror-off sets its health_mirror
# switch to 0; managed-unreadable puts an element inside its managed list, a shape 3.7_1's model never writes,
# so the legacy list cannot be read, and switches IPv6 routes on, so the route set's helper reads that list
cat > "$T/tweak.php" <<'PHPEOF'
<?php
require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Core\Config;

$cfg = Config::getInstance();
$cfg->lock();
$n = $cfg->object()->OPNsense->WGClientTunnels;
if ($argv[1] === 'mirror-off') {
    $n->health_mirror = '0';
} elseif ($argv[1] === 'managed-unreadable') {
    $n->managed->addChild('item', 'not a list');
    $n->ipv6_routes = '1';
}
$cfg->save();
$cfg->unlock();
PHPEOF

# fact.php WHAT [ARG]: one fact about /conf/config.xml as it is on disk
cat > "$T/fact.php" <<'PHPEOF'
<?php
$x = simplexml_load_file('/conf/config.xml');
$s = $x->OPNsense->WGClientTunnels;
$e = $x->OPNsense->WGClientTunnelsEngine;
$rows = [];
foreach ($e->holds as $h) {
    $rows[] = [(string)$h->gateway, (string)$h->boot, (string)$h->underlay, (string)$h->taken_at];
}
switch ($argv[1]) {
    case 'settings':
        echo (string)$s['version'], ' managed:', isset($s->managed) ? 'yes' : 'no', ' held:', isset($s->held) ? 'yes' : 'no';
        break;
    case 'engine_version':
        echo count($x->xpath('/opnsense/OPNsense/WGClientTunnelsEngine')) === 1 ? (string)$e['version'] : 'no engine node';
        break;
    case 'engine_managed':
        $instances = [];
        foreach ($e->tunnels as $r) {
            $instances[] = (string)$r->instance;
        }
        echo implode(',', $instances);
        break;
    case 'rows':
        echo count($rows);
        break;
    case 'row':
        foreach ($rows as $r) {
            if ($r[0] === $argv[2]) {
                echo implode(' ', $r);
            }
        }
        break;
    case 'force_down':
        foreach ($x->OPNsense->Gateways->gateway_item as $g) {
            if ((string)$g->name === $argv[2]) {
                echo (string)$g->force_down;
            }
        }
        break;
}
PHPEOF

# lists.php BEFORE AFTER: "same" when both lists match once `held` and the per-tunnel fields added since (`pins` and
# `pinned` by 3.8, `interface_enabled` by 3.15, `nat_unloaded` by 3.16) are set aside, with `nat` and the nat-missing
# findings, which follow what core loads since 3.16 and not the stored rules alone, the fix of instance-missing, which
# names Stop managing since 3.16, and from BEFORE, which 3.7_1's own code lists, its render-failed finding: it cannot
# read the render record 3.15 writes. Then each `held`
cat > "$T/lists.php" <<'PHPEOF'
<?php
$a = json_decode((string)file_get_contents($argv[1]), true);
$b = json_decode((string)file_get_contents($argv[2]), true);
if (!is_array($a) || !is_array($b)) {
    echo "unreadable\n";
    exit;
}
$ha = $a['held'] ?? null;
$hb = $b['held'] ?? null;
unset($a['held'], $b['held']);
$strip = function (array $list): array {
    foreach (array_keys($list['tunnels'] ?? []) as $i) {
        unset($list['tunnels'][$i]['pins'], $list['tunnels'][$i]['pinned'], $list['tunnels'][$i]['interface_enabled'],
            $list['tunnels'][$i]['nat'], $list['tunnels'][$i]['nat_unloaded']);
        $list['tunnels'][$i]['findings'] = array_values(array_filter($list['tunnels'][$i]['findings'] ?? [],
            fn (array $f): bool => ($f['code'] ?? '') !== 'nat-missing'));
        foreach ($list['tunnels'][$i]['findings'] as $j => $f) {
            if (($f['code'] ?? '') === 'instance-missing') {
                unset($list['tunnels'][$i]['findings'][$j]['fix']);
            }
        }
    }
    return $list;
};
$a['global'] = array_values(array_filter($a['global'] ?? [], fn (array $f): bool => ($f['code'] ?? '') !== 'render-failed'));
$a = $strip($a);
$b = $strip($b);
echo $a === $b && $a['tunnels'] !== [] ? 'same' : 'different', "\n", json_encode($ha), "\n", json_encode($hb), "\n";
PHPEOF

# the 3.7_1 package's own tunnel.php, its settings model loaded in place of the installed one
mkdir -p "$T/pkg"
tar -xf "$PKG371" -C "$T/pkg" 2> /dev/null
OLD="$T/pkg/usr/local/opnsense"
[ -f "$OLD/scripts/OPNsense/WGClientTunnels/tunnel.php" ] || { echo "[FAIL] the 3.7_1 package is not in pkg's cache"; exit 1; }
cat > "$T/list371.php" <<PHPEOF
<?php
require_once 'config.inc';
require_once 'util.inc';
require_once 'interfaces.inc';
require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';
require_once '$OLD/mvc/app/models/OPNsense/WGClientTunnels/WGClientTunnels.php';
\$argv = ['tunnel.php', '--json', 'list'];
require '$OLD/scripts/OPNsense/WGClientTunnels/tunnel.php';
PHPEOF

BOOT=$(/sbin/sysctl -x -n kern.boot_id | sed -n 's/.*Dump:0x\([0-9a-fA-F]*\).*/\1/p' | tr 'A-F' 'a-f')
[ -n "$BOOT" ] || { echo "[FAIL] kern.boot_id cannot be read on this VM"; exit 1; }

S=/usr/local/opnsense/scripts/OPNsense/WGClientTunnels
RUN=/var/run/wgclienttunnels
RECORD="$RUN/active_gateways"
# PHP's error log, as core's GUI crash reporter reads it
PHPLOG=/var/lib/php/tmp/PHP_errors.log
RECORD_PLANTED=""
USERS="$(dirname "$0")/wgct_user.php"
SET_USER=wgct-migrate-set
REFUSED="the plugin's stored data is not migrated to this version yet"

# drained WHEN: the reconcile a config save queued has ended (wgct_settle.sh reconcile_drained); a timeout is a FAIL
# of its own, with what still runs
drained() {
    reconcile_drained 150 || { FAIL=$((FAIL + 1)); echo "[FAIL] $1: a queued reconcile was still queued or running 150 s later"; }
}

# others MARK: the plugin's log lines since MARK other than the route set's, or -1 when MARK is missing
others() {
    o_all=$(lcount wireguard "$1" -e '\[wgct-')
    o_routes=$(lcount wireguard "$1" -e '\[wgct-routes\]')
    if [ "$o_all" -lt 0 ] || [ "$o_routes" -lt 0 ]; then
        echo -1
    else
        echo $((o_all - o_routes))
    fi
}

# pending INST: the checks of the window before the migration (see the header); config.xml is 3.7_1's
pending() {
    # the ticks and the reconcile cron started before it stopped: each would run the route set or the mirror, and log
    # its one refusal before the checks below mark the log; a round still asleep is ended (wgct_settle.sh)
    if ! n=$(cron_quiesce); then
        FAIL=$((FAIL + 1))
        echo "[FAIL] pending: cron stopped and its runs ended within 90 s"
    fi
    echo "    waited ${n} s for the runs cron started"
    check "pending: no run cron started is left" \
        "$(pgrep -f 'WGClientTunnels/((health_mirror|prime)[.]php|wgct[.]sh)|rc[.]routing_configure' > /dev/null && echo running || echo none)" none
    # the reconcile core's config hook queues for the 3.7_1 config's save runs the route set, which logs its refusal
    # and writes its marker: core has run the hooks of every save and that reconcile has ended before the markers go,
    # so no refusal is logged between their removal and the window's opening mark
    if ! q=$(hooks_drained 120); then
        FAIL=$((FAIL + 1))
        echo "[FAIL] pending: core ran the config hooks of every save and no reconcile runs or waits, within 120 s"
        printf '%s\n' "$q"
    fi
    rm -f "$RUN"/*.awaiting-migration
    cp /conf/config.xml "$T/pending.xml"
    mark=$(lmark wireguard)
    # the window opens: a gateway alarm from an earlier test (dpinger reports up to a minute late) can run the route
    # set through the plugin's hook at any point from here, and its one refusal is logged then; so the route set's
    # line is counted over the whole window, and the listing's own check leaves the route set's lines out
    open=$mark
    $PHP "$TUNNEL" --json list > "$T/pending-list.json"
    check "pending: the 3.8 list shows the tunnels, findings and unmanaged instances 3.7_1 lists (the managed list 3.7_1 stored)" \
        "$($PHP "$T/lists.php" "$T/before.json" "$T/pending-list.json" | sed -n 1p)" same
    $PHP "$S/health_mirror.php" --dry > "$T/dry.out" 2>&1
    check "pending: health_mirror.php --dry says the tick refuses" "$(grep -c "the tick refuses: $REFUSED" "$T/dry.out")" 1
    check "pending: the listing and --dry write nothing: config.xml as it was, no marker, no log line" \
        "$(cmp -s /conf/config.xml "$T/pending.xml" && echo same || echo changed) $(ls "$RUN" | grep '[.]awaiting-migration$' | grep -c -v '^routes[.]awaiting-migration$') $(others "$mark")" "same 0 0"
    mark=$(lmark wireguard)
    $PHP "$S/health_mirror.php"; t1=$?
    $PHP "$S/health_mirror.php"; t2=$?
    check "pending: two mirror ticks exit 0 and log one refusal" \
        "$t1 $t2 $(lcount wireguard "$mark" -e "wgct-health. tick refused: $REFUSED")" "0 0 1"
    mark=$(lmark wireguard)
    a1=$($PHP "$TUNNEL" --json apply "$1" filter)
    $PHP "$TUNNEL" --json apply "$1" filter > /dev/null
    check "pending: apply refuses with the reason, before any step, and logs it once" \
        "$(echo "$a1" | grep -c "\"errors\":\[\"$REFUSED") $(echo "$a1" | grep -c '"apply":\[\]') $(lcount wireguard "$mark" -e "apply refused: $REFUSED")" "1 1 1"
    mark=$(lmark wireguard)
    d1=$($PHP "$TUNNEL" --json adopt "$UPPER")
    d2=$($PHP "$TUNNEL" --json --dry remove "$1")
    check "pending: an action (adopt) and a dry remove refuse with the reason; one line" \
        "$(echo "$d1" | grep -c "$REFUSED") $(echo "$d2" | grep -c "$REFUSED") $(lcount wireguard "$mark" -e "action refused: $REFUSED")" "1 1 1"
    mark=$(lmark wireguard)
    r1=$($PHP "$TUNNEL" --json release-holds)
    $PHP "$TUNNEL" --json release-holds > /dev/null
    check "pending: release-holds refuses, releases nothing (rehearse stays force_down=1) and logs it once" \
        "$(echo "$r1" | grep -c "$REFUSED") $($PHP "$T/fact.php" force_down rehearse) $(lcount wireguard "$mark" -e "release-holds refused: $REFUSED")" "1 1 1"
    # a restart removes no route and no address: a recorded IPv6 address and route on a loopback of this test's
    # own (fd00::93:1 and fd00::93:2 on lo93) stay, and so does the record
    [ -f "$RECORD" ] && cp -p "$RECORD" "$T/record.orig"
    ifconfig lo93 create 2> /dev/null
    ifconfig lo93 inet6 -ifdisabled up
    ifconfig lo93 inet6 fd00::93:1/128 alias
    route -q -n add -6 fd00::93:2 -iface lo93
    RECORD_PLANTED=1
    printf 'lo93|fd00::93:1/128|fd00::93:2|t93|\n' >> "$RECORD"
    cp -p "$RECORD" "$T/record.planted"
    mark=$(lmark wireguard)
    "$S/wgct.sh" restart
    check "pending: wgct.sh restart removes no route and no address: the record, fd00::93:1 on lo93 and its route stay, no removed line" \
        "$(cmp -s "$RECORD" "$T/record.planted" && echo kept || echo changed) $(ifconfig lo93 | grep -c 'fd00::93:1 ') $(netstat -rn -f inet6 | grep -c '^fd00::93:2 .*lo93') $(lcount wireguard "$mark" -e 'wgct-routes. removed ')" \
        "kept 1 1 0"
    remove_lo93
    "$S/wgct.sh" configure_routes; "$S/wgct.sh" configure_routes
    rm1=$(lcount wireguard "$open" -e "wgct-routes. route set refused: $REFUSED")
    rm2=$([ -f "$RUN/routes.awaiting-migration" ] && echo marker || echo none)
    check "pending: the route set refuses, logged once" "$rm1 $rm2" "1 marker"
    # the window holds exactly one route-set line, the refusal: no other route-set line passes unseen
    routes_all=$(lcount wireguard "$open" -e '\[wgct-routes\]')
    check "pending: the window's only route-set line is that refusal" "$routes_all $rm1" "1 1"
    if [ "$rm1 $rm2 $routes_all" != "1 marker 1" ]; then
        echo "      | $RUN: $(ls "$RUN" | tr '\n' ' ')"
        lwindow wireguard "$open" | sed 's/^/      | /'
    fi
    check "pending: nothing refused changed config.xml" "$(cmp -s /conf/config.xml "$T/pending.xml" && echo same || echo changed)" same
    cred=$($PHP "$USERS" create "$SET_USER" page-vpn-wgclienttunnels) && configctl auth sync user "$SET_USER" > /dev/null 2>&1
    mark=$(lmark wireguard)
    code=$(curl -sk -m 60 -o "$T/set.body" -w '%{http_code}' -u "$cred" -X POST -d 'wgclienttunnels[enabled]=1' \
        https://127.0.0.1/api/wgclienttunnels/settings/set)
    curl -sk -m 60 -o /dev/null -u "$cred" -X POST -d 'wgclienttunnels[enabled]=1' https://127.0.0.1/api/wgclienttunnels/settings/set
    check "pending: the settings API's set refuses (core's UserException: HTTP 500 with the reason) and logs it once" \
        "$code $(grep -c "$REFUSED" "$T/set.body") $(lcount wireguard "$mark" -e "settings refused: $REFUSED")" "500 1 1"
    check "pending: the settings node keeps 3.7_1's managed list and holds for the migration" "$($PHP "$T/fact.php" settings)" "3.0.0 managed:yes held:yes"
    # each run that refused keeps its own marker, named after it, and none is named like wgct.sh's queued-reconcile
    # mark
    markers=""
    for r in tick apply action release-holds settings routes; do
        [ -f "$RUN/$r.awaiting-migration" ] || markers="$markers no-$r"
    done
    check "pending: every refusing run left its own marker <run>.awaiting-migration, and no *.pending but reconcile.pending" \
        "[${markers# }] $(ls "$RUN" | grep '[.]pending$' | grep -c -v '^reconcile[.]pending$')" "[] 0"
    remove_set_user
    # with the health mirror off in the 3.0.0 node, a tick ends quietly: a mirror that is off would not have run
    cp /conf/config.xml "$T/n.xml"
    rm -f "$RUN/tick.awaiting-migration"
    $PHP "$T/tweak.php" mirror-off
    mark=$(lmark wireguard)
    $PHP "$S/health_mirror.php"; t1=$?
    check "pending: with the health mirror off, a tick exits 0 and logs no refusal" \
        "$t1 $(lcount wireguard "$mark" -e 'tick refused')" "0 0"
    $PHP "$T/restore.php" "$T/n.xml"
    drained "after the mirror-off tick"
    # 3.7_1's managed list unreadable: the route set's helper and the prime tick end quietly. They run with the
    # production ini here (log_errors on), as wgct.sh and cron run them: nothing may reach PHP's error log. The window
    # opens before the config save: the reconcile its syshook queues runs the route set too, and may log the failure
    # first; parse_error keeps that at one line, whichever run logs it.
    log0=$(stat -f %z "$PHPLOG" 2> /dev/null || echo 0)
    [ -f "$RECORD" ] && cp -p "$RECORD" "$T/record.n1"
    rm -f "$RUN/parse_error"
    mark=$(lmark wireguard)
    $PHP "$T/tweak.php" managed-unreadable
    /usr/local/bin/php "$S/gateway_config.php" > "$T/gc.out" 2> /dev/null; gc=$?
    check "pending: with 3.7_1's managed list unreadable, gateway_config.php exits non-zero with nothing on stdout" \
        "$([ "$gc" -ne 0 ] && echo non-zero || echo 0) [$(cat "$T/gc.out")]" "non-zero []"
    "$S/wgct.sh" configure_routes; "$S/wgct.sh" configure_routes
    # the reconcile the save queued has ended before the route and log checks
    drain=$(reconcile_drained 150 && echo drained)
    check "pending: then wgct.sh configure_routes twice logs 'gateway_config.php failed' once and changes no route" \
        "$(lcount wireguard "$mark" -e 'wgct-routes. gateway_config.php failed') $(lcount wireguard "$mark" -e 'wgct-routes. added ' -e 'wgct-routes. removed ') $({ [ -f "$T/record.n1" ] && cmp -s "$RECORD" "$T/record.n1"; } || { [ ! -f "$T/record.n1" ] && [ ! -f "$RECORD" ]; } && echo kept || echo changed) $drain" \
        "1 0 kept drained"
    /usr/local/bin/php "$S/prime.php" > /dev/null 2>&1; pr=$?
    check "pending: then prime.php exits 0, and PHP's error log did not grow" \
        "$pr $(stat -f %z "$PHPLOG" 2> /dev/null || echo 0)" "0 $log0"
    $PHP "$T/restore.php" "$T/n.xml"
    drained "after the unreadable-list case"
    rm -f "$RUN/parse_error" "$T/record.n1"
    pend_mark=$(lmark wireguard)
}

# scenario NAME ENGINE PREFIX MIRROR [pending]
scenario() {
    name="$1"
    prefix="$3"
    mirror="$4"
    pend="${5:-}"
    ids=$($PHP "$T/shape.php" "$2" "$UPPER" "$GW6" "$mirror") || { echo "[FAIL] $name: the 3.7_1 config could not be written"; FAIL=$((FAIL + 1)); return; }
    set -- $ids
    inst="$1"; gwr="$2"; gwb="$3"
    if [ "$mirror" = on ]; then
        rows=2
        held38=$($PHP -r '$h = [$argv[1], $argv[2]]; sort($h); echo json_encode($h);' "$gwr" "$GW6")
    else
        rows=1
        held38="[\"$gwr\"]"
    fi
    $PHP "$T/list371.php" > "$T/before.json"
    [ "$pend" = pending ] && pending "$inst"
    rm -f "$BOOTJSON"
    mark=$(lmark wireguard)
    start=$(date +%s)
    $PHP "$MIGRATE" "$prefix" > "$T/migrate.out" 2>&1
    end=$(date +%s)
    echo "    $name: run_migrations.php said: $(tr '\n' ';' < "$T/migrate.out")"
    # whatever the migration's save set off has ended before the list is read
    settle 30 || { FAIL=$((FAIL + 1)); echo "[FAIL] $name: a run was still in flight 30 s after the migration"; }
    $PHP "$TUNNEL" --json list > "$T/after.json"

    check "$name: the settings node is at 3.2.0 with neither managed nor held" "$($PHP "$T/fact.php" settings)" "3.2.0 managed:no held:no"
    check "$name: the engine node is at 1.2.0" "$($PHP "$T/fact.php" engine_version)" 1.2.0
    check "$name: the engine holds the managed list as its rows (m1: order and upper case kept)" \
        "$($PHP "$T/fact.php" engine_managed)" "$inst,$UPPER"
    check "$name: exactly $rows holds rows" "$($PHP "$T/fact.php" rows)" "$rows"
    row=$($PHP "$T/fact.php" row "$gwr")
    check "$name: one row is rehearse's gateway, the live boot id, WAN_B" "${row% *}" "$gwr $BOOT WAN_B"
    taken="${row##* }"
    check "$name: that row was taken during the migration" \
        "$([ "$taken" -ge "$start" ] 2> /dev/null && [ "$taken" -le "$end" ] && echo yes || echo "no ($taken, run $start-$end)")" yes
    row6=$($PHP "$T/fact.php" row "$GW6")
    if [ "$mirror" = on ]; then
        check "$name: (3.5a) the other is rehearse-ipv6, forced down by the 3.7_1 pass 2: the live boot id, following rehearse" \
            "${row6% *}" "$GW6 $BOOT rehearse"
        taken="${row6##* }"
        check "$name: that row was taken during the migration" \
            "$([ "$taken" -ge "$start" ] 2> /dev/null && [ "$taken" -le "$end" ] && echo yes || echo "no ($taken, run $start-$end)")" yes
    else
        check "$name: rehearse-ipv6 has no row: the 3.7_1 mirror never ran, so its force_down is not the plugin's" "[$row6]" "[]"
        check "$name: one line names rehearse-ipv6 as left forced down as manual" \
            "$(lcount wireguard "$mark" -e "rehearse-ipv6 ($GW6) left forced down as manual: the 3.7_1 health mirror was off")" 1
    fi
    check "$name: boot.json, removed before the run, names the live boot" \
        "$($PHP -r '$r = json_decode((string)@file_get_contents($argv[1]), true); echo is_array($r) ? ($r["boot_id"] ?? "no boot_id") : "absent";' "$BOOTJSON")" "$BOOT"
    check "$name: rehearse and rehearse-ipv6 stay force_down=1, WAN_B force_down=0" \
        "$($PHP "$T/fact.php" force_down rehearse) $($PHP "$T/fact.php" force_down rehearse-ipv6) $($PHP "$T/fact.php" force_down WAN_B)" "1 1 0"
    check "$name: one 'not held by this plugin' line names WAN_B's gateway" \
        "$(lcount wireguard "$mark" -e "$gwb.*not held by this plugin" -e "not held by this plugin.*$gwb")" 1
    lists=$($PHP "$T/lists.php" "$T/before.json" "$T/after.json")
    check "$name: tunnel.php --json list shows the same tunnels, findings and unmanaged instances as 3.7_1" \
        "$(echo "$lists" | sed -n 1p)" same
    check "$name: 3.7_1 listed both held uuids" "$(echo "$lists" | sed -n 2p)" "[\"$gwr\",\"$gwb\"]"
    check "$name: 3.8 lists rehearse's gateways with a row as held, and only them" "$(echo "$lists" | sed -n 3p)" "$held38"
    if [ "$pend" = pending ]; then
        $PHP "$TUNNEL" --json adopt "$UPPER" > /dev/null
        check "pending: after the migration the first action logs that it runs again, and nothing refuses since" \
            "$(lcount wireguard "$pend_mark" -e "action runs again: the plugin's stored data is migrated") $(lcount wireguard "$mark" -e "refused: $REFUSED")" "1 0"
    fi
}

scenario "A (+POST_INSTALL, no engine node)" none OPNsense/WGClientTunnels on pending
cp /conf/config.xml "$T/after-a.xml"
$PHP "$MIGRATE" OPNsense/WGClientTunnels > "$T/again.out" 2>&1
check "A: a second run_migrations.php prints nothing" "$(cat "$T/again.out")" ""
check "A: a second run_migrations.php leaves config.xml as it was" \
    "$(cmp -s /conf/config.xml "$T/after-a.xml" && echo unchanged || echo changed)" unchanged
scenario "B (the settings model alone)" none OPNsense/WGClientTunnels/WGClientTunnels on
scenario "C (an empty 3.8 engine node at 1.0.0)" empty OPNsense/WGClientTunnels on
scenario "D (the health mirror off)" none OPNsense/WGClientTunnels off

echo "migrate: $PASS/$((PASS + FAIL)) passed"
[ "$FAIL" -eq 0 ]
