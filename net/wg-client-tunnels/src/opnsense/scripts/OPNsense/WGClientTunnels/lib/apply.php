<?php

/*
 * Copyright (C) 2026 cayossarian
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * The apply half of every action:
 *
 *   gateway lock -> commit (Config::lock, build, save once, unlock)
 *   -> hand-offs that are not config (route todo files, interface_reset)
 *   -> the configd apply steps -> release the gateway lock
 *   -> replay any gateway alarm routes.alarm dropped meanwhile -> reconcile.
 *
 * The gateway lock is /tmp/filter_reload_gateway.lock, opened close-on-exec
 * so nothing the apply starts inherits it; every step goes through configd,
 * never exec(). core's routes.alarm runs `flock -n` on the same lock, so any
 * alarm raised while it is held is dropped -- for our own new gateways and
 * for any WAN that changed state meanwhile -- and is replayed after release.
 */

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

require_once __DIR__ . '/tunnels.php';
require_once __DIR__ . '/actions.php';
require_once __DIR__ . '/mirror.php';
require_once __DIR__ . '/render.php';
require_once __DIR__ . '/selftest.php';

const WGCT_GATEWAY_LOCK_FILE = '/tmp/filter_reload_gateway.lock';
/* core files the contract check reads (wgct_core_contract) */
const WGCT_CORE_ACTIONS_INTERFACE = '/usr/local/opnsense/service/conf/actions.d/actions_interface.conf';
const WGCT_CORE_ROUTING_SCRIPT = '/usr/local/etc/rc.routing_configure';
/* 27.1's static route code; 26.7 has no such file */
const WGCT_CORE_STATIC_ROUTE = '/usr/local/opnsense/mvc/app/library/OPNsense/System/StaticRoute.php';
const WGCT_CORE_DPINGER_INC = '/usr/local/etc/inc/plugins.inc.d/dpinger.inc';
/* the line by which core reads a gateway's force_down with its status, whichever file holds it */
const WGCT_CORE_STATUS_LINE = "'status' => !empty(\$gwitem['force_down']) ? 'force_down' : \$gwstatus,";
const WGCT_CORE_PEER_MODEL = '/usr/local/opnsense/mvc/app/models/OPNsense/Wireguard/Client.xml';
/*
 * Every core internal the plugin copies, with the texts in core's file that show core still does what the copy
 * assumes, as 26.7.7 holds them: each the line the copy relies on, exact enough that a similar line elsewhere in the
 * file cannot stand in for it. A file that cannot be read, or that lacks a text, is drift. With a section, the
 * texts are looked for only in the command line of that ini section, and a missing section or command is drift too.
 * Where core moved the code between the releases the plugin supports, the item is a list of alternatives ('any'), each
 * a list of files that must all match: one alternative holding whole is no drift.
 */
const WGCT_CORE_COPIES = [
    /* replay_alarm and the config-write order take routes.alarm's lock and run its command */
    'routes_alarm' => [
        'path' => WGCT_CORE_ACTIONS_INTERFACE, 'section' => 'routes.alarm',
        'texts' => [WGCT_GATEWAY_LOCK_FILE, 'rc.routing_configure alarm'],
    ],
    /*
     * The plugin's kernel route deletes are core's own hand-off (wgct_write_route_todos()): on 26.7 a
     * /tmp/delete_route_<key>.todo file holding the network, on 27.1 a network claimed, which syncRoutes() deletes
     * when no configured route has it.
     * REMOVE WITH 26.7: the first alternative goes; the StaticRoute.php one stays, as a plain item (a 'path' and its 'texts').
     */
    'route_todo' => ['any' => [
        [['path' => WGCT_CORE_ROUTING_SCRIPT,
          'texts' => ['glob("/tmp/delete_route_*.todo")', 'trim(file_get_contents($filename))']]],
        [['path' => WGCT_CORE_STATIC_ROUTE,
          'texts' => ['public static function claim($network)', 'foreach (($fobj->readJson() ?? []) as $record) {',
                      '$planned[$net] = [];']]],
    ]],
    /*
     * the MSS clamp is a registered match rule (wgct_clamp_rules()) whose scrub core writes out as given. A core before
     * 26.7.9 drops it without a word, and the rule then does nothing
     */
    'clamp_scrub' => [
        'path' => '/usr/local/opnsense/mvc/app/library/OPNsense/Firewall/FilterRule.php',
        'texts' => ["'scrub' => 'parseScrub',", "return empty(\$value) ? '' : \"scrub ( {\$value} ) \";"],
    ],
    /* the prime and wgct.sh read dpinger's socket, and wgct.sh its pid file, by path */
    'dpinger_socket' => [
        'path' => WGCT_CORE_DPINGER_INC,
        'texts' => ['"/var/run/dpinger_{$name}.sock"', '"/var/run/dpinger_{$name}.pid"'],
    ],
    /*
     * Band 0, of both WGCT_CLAMP_PRIORITY and WGCT_PIN_PRIORITY, is the Rules page's first "Automatically generated
     * rules" group, and the page files a row under the band its sort_order's first digit names
     */
    'rules_band' => [
        'path' => '/usr/local/opnsense/mvc/app/views/OPNsense/Firewall/filter_rule.volt',
        'texts' => ['{ idx: 0, uuid: "auto0"', 'Number(sortOrder.charAt(0))'],
    ],
    /* the tunnel list's plain() undoes core's escaping of an array reply, which leaves quotes as they are */
    'reply_escape' => [
        'path' => '/usr/local/opnsense/mvc/app/library/OPNsense/Mvc/Response.php',
        'texts' => ['htmlspecialchars($result, ENT_NOQUOTES)'],
    ],
    /*
     * the no-default sentinels (wgct_plan_sentinel()) are one address-less gateway per family on a "Dynamic gateway
     * policy" loopback: getGateways() keeps each configured item's family there, and getDefaultGW() elects by exact
     * family. Core 26.7.8 (5b6ccdb592, core#10978) made that gateway family-less and the other family's defunct,
     * which neither sentinel survives
     */
    'sentinel_family' => [
        'path' => '/usr/local/opnsense/mvc/app/models/OPNsense/Routing/Gateways.php',
        'texts' => [
            "\$thisconf['gateway_interface'] = true;\n                        \$this->cached_gateways[\$gwkey] = \$thisconf;",
            "if (\$gateway['ipprotocol'] == \$ipproto) {",
        ],
    ],
    /*
     * A force_down the health mirror saves needs no monitor restart (wgct_force_down_resync()): core reads the flag
     * from the configuration whenever it reads a gateway's status, and its gateway watcher, the one long-running
     * reader, re-reads the configuration on the SIGHUP core itself sends it by this pid file
     */
    'watcher_reload' => [
        'path' => '/usr/local/opnsense/scripts/routes/gateway_watcher.php',
        'texts' => [
            "pcntl_signal(SIGHUP, 'signalhandler');", 'OPNsense\Core\Config::getInstance()->forceReload();',
            /* and writes each gateway's status as it then reads it, which wgct_watcher_cache() reads back */
            "\$cache_file = '/tmp/gateways.status';", '$cache_data = serialize($mode);',
        ],
    ],
    'watcher_signal' => [
        'path' => WGCT_CORE_DPINGER_INC, 'texts' => ["killbypid('/var/run/gateway_watcher.pid', 'HUP');"],
    ],
    /* the status read itself, which 27.1 moved out of dpinger.inc: there both the delegation and the line count.
     * REMOVE WITH 26.7: the first alternative goes; the second stays, as two plain items. With route_todo's gone too, so does
     * 'any' in wgct_core_copy_drift(). */
    'watcher_status' => ['any' => [
        [['path' => WGCT_CORE_DPINGER_INC, 'texts' => [WGCT_CORE_STATUS_LINE]]],
        [['path' => WGCT_CORE_DPINGER_INC, 'texts' => ['return (new OPNsense\System\StaticRoute())->getMonitorStatus();']],
         ['path' => WGCT_CORE_STATIC_ROUTE, 'texts' => [WGCT_CORE_STATUS_LINE]]],
    ]],
    /*
     * The DNS servers are read raw from the system section, as core reads them here: a monitor address that is one
     * (wgct_core_read_context()) and a gateway one leaves by (wgct_refs_from_tree()). Once core keeps them in a model
     * (opnsense/core#11246) both checks would find nothing, without an error
     */
    'dns_servers' => [
        'path' => '/usr/local/etc/inc/system.inc',
        'texts' => ["\$dns = \$syscfg['dnsserver'][\$dnscounter - 1] ?? null;", '$gwkey = "dns{$dnscounter}gw";'],
    ],
    /*
     * wgct_nat_mode() reads the outbound NAT mode raw, as core's filter reload does, and WGCT_NAT_RULE_MODES are the modes
     * it loads the rules in. Once core keeps the mode elsewhere every tunnel would read as one whose rules are not loaded
     */
    'nat_mode' => [
        'path' => '/usr/local/etc/inc/plugins.inc.d/pf.inc',
        'texts' => [
            "!empty(\$config['nat']['outbound']['mode']) &&\n        in_array(\$config['nat']['outbound']['mode'], ['advanced', 'hybrid'])",
        ],
    ],
    /*
     * A "do not NAT" rule on an interface group counts for the tunnels in it: the user's groups are read raw, as core reads
     * them here (wgct_interface_groups()), and core's own has every WireGuard device (wgct_groups_of()). Without either such a
     * rule would go unseen, and a tunnel it leaves without outbound NAT would read as covered
     */
    'interface_groups' => [
        'path' => '/usr/local/etc/inc/filter.inc',
        'texts' => ["foreach (\$config['ifgroups']['ifgroupentry'] as \$group) {", "foreach (preg_split('/[ |,]+/', \$group['members']) as \$member) {"],
    ],
    'wireguard_group' => [
        'path' => '/usr/local/opnsense/scripts/wireguard/wg-service-control.php',
        'texts' => ["mwexecf('/sbin/ifconfig %s group wireguard', [\$server->interface]);"],
    ],
    /*
     * wgct_peer_label_error() judges a peer label by core's peer-name mask. One text holds the name field's tag, its
     * Required line and the mask together, since Server.xml carries the same mask for the server's name
     */
    'peer_name_mask' => [
        'path' => WGCT_CORE_PEER_MODEL,
        'texts' => [
            "<name type=\"TextField\">\n                    <Required>Y</Required>\n"
            . '                    <Mask>/^([0-9a-zA-Z._\-]){1,64}$/u</Mask>',
        ],
    ],
    /* wgct_core_read_routes() reads the static routes raw, keeping the Routes model's view of them: enabled by default */
    'route_model' => [
        'path' => '/usr/local/opnsense/mvc/app/models/OPNsense/Routes/Route.xml',
        'texts' => [
            '<mount>//staticroutes</mount>', '<route type="ArrayField">', '<network type="NetworkField">', '<gateway type=',
            "<enabled type=\"BooleanField\">\n                <Default>1</Default>",
        ],
    ],
];
/*
 * The core defects a workaround of the plugin waits for, each with the texts of core's file before the fix. A
 * readable file that holds none of them may carry the fix: the note says the workaround is a backstop from then on.
 */
const WGCT_CORE_FIXES = [
    /*
     * The two 26.7.7 lines that skip inet6 far gateways: the far gateway host route skipped for inet6, and
     * system_interface_route()'s IPv4-only check, at its line start since the proposed fix (opnsense/core 060af78d31,
     * branch far_ipv6) keeps "} elseif (!is_ipaddrv4($gateway)) {". A fix that lands in another form may keep one;
     * the note says only what the file no longer holds.
     */
    'far_gw6' => [
        'path' => '/usr/local/etc/inc/system.inc',
        'unfixed' => ["if (!empty(\$gateway['fargw']) && \$gateway['ipprotocol'] != 'inet6') {", "\n    if (!is_ipaddrv4(\$gateway)) {"],
        'note' => "core's system.inc no longer holds the lines that skip inet6 far-gateway host routes (opnsense/core#10578),"
            . " so core may carry the fix: the plugin's IPv6 next-hop routes are a backstop",
    ],
];
/* core's gateway watcher writes each gateway's status here (dpinger.inc, gateway_watcher.php; the watcher_reload
 * contract item); how long a saved force_down may take to show in it, and how often it is looked for */
const WGCT_WATCHER_CACHE_FILE = '/tmp/gateways.status';
const WGCT_WATCHER_CONFIRM_MS = 15000;
const WGCT_WATCHER_POLL_MS = 250;
/* a restarted watcher reads nothing for 10 s, then needs two rounds a second apart before its record is whole; then the
 * gateway lock is kept a moment more, so core drops the alarm the second round raises for every gateway */
const WGCT_WATCHER_RESTART_MS = 20000;
const WGCT_WATCHER_ALARM_MS = 2000;
/* ModelRelationField's private option caches, which wgct_reset_field_caches() clears by reflection */
const WGCT_RELATION_STATICS = ['internalCacheModelStruct', 'internalCacheOptionList'];
/* as long as the replay action's `flock -w 120` waits */
const WGCT_GATEWAY_LOCK_WAIT_MS = 120000;
const WGCT_TIMEOUT = '/usr/bin/timeout';
const WGCT_CONFIGCTL = '/usr/local/sbin/configctl';
/*
 * How long the package removal waits on one core configd action: the gateway lock's own bound
 * (WGCT_GATEWAY_LOCK_WAIT_MS), which every routing writer of the plugin already waits. A routes configure or an
 * alarm takes seconds; the bound only ends the wait of a removal stuck behind a configd that accepted the
 * connection and never answered, while configd itself finishes the action it started.
 */
const WGCT_REMOVAL_CONFIGD_SECONDS = 120;
const WGCT_ACTION_LOG_TAG = 'wgct-action';
/*
 * Instances whose Create or Edit saved but whose apply has not completed, each with the apply mode it still needs. Kept
 * in /var/db, not /var/run, so it survives a reboot: boot runs only `wireguard configure`, never `template reload`, so
 * a tunnel whose apply never ran still has no current wgN.conf after a reboot, and nothing else re-applies a saved NAT
 * or monitor change; either way it still needs Apply.
 */
const WGCT_APPLY_PENDING_FILE = WGCT_DB_DIR . '/apply_pending.json';
/* the longest an update of that record waits for another one: its critical section is a read and a rename */
const WGCT_APPLY_PENDING_LOCK_WAIT_MS = 10000;
/*
 * Create's apply: what core's WireGuard, assignment and
 * routes applies do, with the routes applied once BEFORE the device exists.
 * WireGuard keeps the source address of its first path, core's force-gateway
 * rules keep that state alive and keepalive 25 refreshes it forever: a first
 * handshake sent before the endpoint /32 or /128 is in place leaves by the
 * default route's WAN and stays there. The complete list is also what clears
 * apply-pending (wgct_pending_outcome()).
 */
const WGCT_CREATE_APPLY_STEPS = [
    ['template reload', ['OPNsense/Wireguard']],   // writes wgN.conf; `wireguard configure` alone never does
    ['interface routes configure', []],            // the endpoint /32 or /128 via the bound WAN, before the first handshake
    ['wireguard configure', []],                   // creates wgN; a first start configures its interface
    ['interface invoke registration', []],         // the device appears on Interfaces > Assignments
    ['!interface list assign-opts', []],           // and the 60 s cached device list is refreshed
    ['interface routes configure', []],            // gateways and dpinger on the new device; consumes route todo files
    ['filter reload', []],                         // outbound NAT and the rendered pins
];
/*
 * Remove's apply: registering after `wireguard configure` has
 * destroyed the device is the order that leaves Assignments right.
 */
const WGCT_REMOVE_APPLY_STEPS = [
    ['template reload', ['OPNsense/Wireguard']],   // renders the remaining instances' confs only
    ['wireguard configure', []],                   // destroys wgN and removes its orphaned wgN.conf
    ['interface invoke registration', []],         // the device leaves Interfaces > Assignments
    ['!interface list assign-opts', []],           // and the 60 s cached device list is refreshed
    ['interface routes configure', []],            // gateways, dpinger; consumes the endpoint route todo files
    ['filter reload', []],                         // outbound NAT and the rendered pins
];

/**
 * Rebind's apply. `interface routes configure` installs the new endpoint /32
 * or /128 (and consumes the stale route's todo file); `wireguard restart` then
 * makes the tunnel handshake again on that route -- without it WireGuard keeps its
 * old source address, which core's force-gateway state and keepalive hold on
 * the old WAN. The restart (wg-service-control) destroys and recreates wgN,
 * then reconfigures its interface and routing (interfaces_restart_by_device());
 * the ruleset itself was reloaded by the routes configure before it. Pure.
 *
 * @param string $uuid the WireGuard instance (configd `wireguard restart %s`)
 * @return list<array{0: string, 1: list<string>}>
 */
function wgct_rebind_apply_steps(string $uuid): array {
    return [
        ['interface routes configure', []],
        ['wireguard restart', [$uuid]],
    ];
}

/*
 * The apply modes of `tunnel.php apply UUID [MODE]` and the configd action
 * apply_mode, weakest first: each mode's steps do what every
 * weaker mode's do (`interface routes configure` ends with a filter reload,
 * and the tunnel applies run both; routes rereads the tunnel's WireGuard file
 * as peer does), which is what lets a stronger apply settle a weaker pending record
 * (wgct_pending_settle()).
 */
const WGCT_APPLY_MODES = ['filter', 'peer', 'routes', 'first', 'tunnel'];

/**
 * The configd steps of an apply mode. Pure.
 * - filter: an Edit of the NAT sources alone;
 * - peer: an Edit of the peer label (with or without NAT): core's template writes it into wgN.conf as a comment,
 *   so the file is rewritten and `wireguard configure <uuid>` rereads it with a syncconf, not a restart, for a
 *   tunnel with disableroutes. The uuid keeps core on this instance: without one it walks every enabled instance,
 *   reloads any whose file hash differs from its stat file (core's interface prepare deletes that file whenever it
 *   applies the interface) and destroys the disabled ones. A label alone still holds the gateway lock and ends with
 *   a filter reload: peer must do all that filter does (the ladder below), and core flushes and reloads an adopted
 *   instance whose routes it manages, which changes routing;
 * - routes: an Edit of the monitor (with or without NAT: facts 1), which also rereads the tunnel's WireGuard file as
 *   peer does (a no-op when it did not change), so a label saved with a monitor change is covered;
 * - first: Create's steps, the API's apply right after its Create;
 * - tunnel: Create's steps, then `wireguard restart`: the re-run of Create's
 *   apply and an Edit of the tunnel itself. A re-run may find a device that
 *   already handshook by the wrong WAN (the step list carries on past a
 *   failed step), and an Edit moves the path, so both end with the restart.
 *
 * @param string $mode one of WGCT_APPLY_MODES
 * @param string $uuid the WireGuard instance
 * @return list<array{0: string, 1: list<string>}>
 * @throws \InvalidArgumentException for anything else, before anything runs
 */
function wgct_apply_mode_steps(string $mode, string $uuid): array {
    return match ($mode) {
        'first' => WGCT_CREATE_APPLY_STEPS,
        'tunnel' => array_merge(WGCT_CREATE_APPLY_STEPS, [['wireguard restart', [$uuid]]]),
        'routes' => [
            ['template reload', ['OPNsense/Wireguard']],
            ['wireguard configure', [$uuid]],
            ['interface routes configure', []],
        ],
        'peer' => [
            ['template reload', ['OPNsense/Wireguard']],
            ['wireguard configure', [$uuid]],
            ['filter reload', []],
        ],
        'filter' => [['filter reload', []]],
        default => throw new \InvalidArgumentException(
            'not an apply mode: ' . substr($mode, 0, 20) . ' (' . implode(', ', WGCT_APPLY_MODES) . ')'
        ),
    };
}

/**
 * @return bool whether the mode's apply changes routing, or can reload an interface (peer's `wireguard configure`),
 *              and so holds the gateway lock; filter and none do not. Pure.
 */
function wgct_apply_mode_locks(string $mode): bool {
    return in_array($mode, ['first', 'tunnel', 'routes', 'peer'], true);
}

/**
 * @return bool whether the mode's apply writes or restarts the tunnel's own gateways, so their alarm is replayed after
 *              it; peer only has WireGuard re-read its file, and an alarm for gateways whose status did not change
 *              would only have core's monitor hook restart every monitor that reads down. Gateways whose status changed
 *              during the hold are replayed for every mode that holds the gateway lock (wgct_apply_mode_locks());
 *              filter and none take no lock and replay nothing. Pure.
 */
function wgct_apply_mode_replays(string $mode): bool {
    return in_array($mode, ['first', 'tunnel', 'routes'], true);
}

/**
 * The mode the Apply button (`tunnel.php apply UUID` without a mode) runs for
 * a pending record: the recorded one, except that Create's first apply is
 * re-run as the tunnel apply, restart included; with nothing
 * recorded, the tunnel apply. Pure.
 */
function wgct_rerun_mode(?string $recorded): string {
    return $recorded === null || $recorded === 'first' ? 'tunnel' : $recorded;
}

/**
 * The apply an Edit runs: its own mode, or the apply the instance's pending record still needs -- the one the Apply
 * button would run (wgct_rerun_mode()) -- when that is stronger on WGCT_APPLY_MODES. An Edit's apply settles the record
 * only when it is at least as strong (wgct_pending_settle()), and the weaker one could run half of what is owed: the
 * WireGuard reread of a saved swap before its endpoint route exists. The same mode decides the gateway lock. An Edit
 * that changes nothing (none) saves nothing and runs nothing. Pure.
 *
 * @param string      $planned  wgct_plan_edit()'s mode from the changes alone: none or one of WGCT_APPLY_MODES
 * @param string|null $recorded the instance's pending mode, null when nothing is pending
 */
function wgct_edit_apply_mode(string $planned, ?string $recorded): string {
    if ($planned === 'none' || $recorded === null) {
        return $planned;
    }
    $owed = wgct_rerun_mode($recorded);
    return array_search($owed, WGCT_APPLY_MODES, true) > array_search($planned, WGCT_APPLY_MODES, true) ? $owed : $planned;
}

/**
 * The apply that keeps the interface MTU in effect: on a tunnel whose interface MTU overrides a set instance MTU, peer,
 * routes and first (Create's steps, no restart) run as tunnel. Their WireGuard reread of a changed file (core's
 * wg_start()) sets the instance MTU on the device and reapplies the interface's only when core reloads the instance,
 * so the device could run at the instance MTU while the MSS clamp follows the interface's; the tunnel apply's restart
 * reapplies the interface's. Create's own first apply is unaffected: a new interface has no MTU. Pure.
 *
 * @param string $mode       one of WGCT_APPLY_MODES
 * @param bool   $mtuOverride whether the interface MTU overrides a set instance MTU (wgct_mtu_overrides_instance())
 */
function wgct_mtu_safe_mode(string $mode, bool $mtuOverride): string {
    return $mtuOverride && in_array($mode, ['peer', 'routes', 'first'], true) ? 'tunnel' : $mode;
}

/**
 * @param string $instanceMtu  the instance MTU as core stores it, empty when unset (WireGuard's reread then sets none)
 * @param string $interfaceMtu the interface MTU as core stores it, empty when unset
 * @return bool whether the interface MTU overrides a set instance MTU. Pure.
 */
function wgct_mtu_overrides_instance(string $instanceMtu, string $interfaceMtu): bool {
    return $instanceMtu !== '' && $interfaceMtu !== '' && (int)$interfaceMtu !== (int)$instanceMtu;
}

/*
 * core's wg-service-control.php takes its argument as an instance only when
 * it matches this -- a lower-case v4 uuid -- and reads anything else as a
 * CARP vhid, for which start, stop, restart and configure act on every
 * instance (wg-service-control.php:212).
 */
const WGCT_CORE_INSTANCE_UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D';
const WGCT_WIREGUARD_INSTANCE_ACTIONS = ['wireguard start', 'wireguard stop', 'wireguard restart', 'wireguard configure'];

/**
 * Why a step must not be issued, or null when it may. Pure.
 *
 * @param string       $action a configd action
 * @param list<string> $params its parameters
 * @return string|null the failure result to record instead of running it
 */
function wgct_step_refusal(string $action, array $params): ?string {
    if ($params === [] || !in_array($action, WGCT_WIREGUARD_INSTANCE_ACTIONS, true)) {
        return null;
    }
    if (count($params) === 1 && preg_match(WGCT_CORE_INSTANCE_UUID, $params[0]) === 1) {
        return null;
    }
    return "refused: {$action} takes one lower-case v4 instance uuid; core reads anything else as a CARP vhid and acts on every instance";
}

/**
 * What an action's apply means for the apply-pending record of its instance. A complete apply mode -- its exact step
 * list for this instance (wgct_apply_mode_steps()), every step OK -- is that mode, which settles a record of the same or
 * a weaker mode (wgct_pending_settle()). A Rebind, a Sentinel repair, another instance's steps or a failed apply is null
 * and settles nothing. A saved Remove is 'forget' whatever its apply did: the instance is no longer in config, so the
 * record could never be shown or cleared again. Pure.
 *
 * @param list<array{0: string, 1: list<string>}> $steps  the action's configd steps
 * @param list<string>                            $failed wgct_failed_steps() of its apply
 * @param string                                  $uuid   the instance whose record it settles
 * @return string|null 'forget', one of WGCT_APPLY_MODES, or null
 */
function wgct_pending_outcome(array $steps, array $failed, string $uuid): ?string {
    if ($steps === WGCT_REMOVE_APPLY_STEPS) {
        return 'forget';
    }
    if ($failed !== []) {
        return null;
    }
    foreach (WGCT_APPLY_MODES as $mode) {
        if ($steps === wgct_apply_mode_steps($mode, $uuid)) {
            return $mode;
        }
    }
    return null;
}

/**
 * Record that an instance's saved change still needs a mode's apply: the
 * stronger of that mode and one already recorded is kept, with the new time
 * and a new mark, which tells this record apart from every earlier one
 * (wgct_pending_settle()). Pure.
 *
 * @param array<string, array{at: int, mode: string, mark: int}> $all wgct_read_apply_pending()
 * @return array<string, array{at: int, mode: string, mark: int}>
 */
function wgct_pending_mark(array $all, string $uuid, string $mode, int $at, int $mark): array {
    $recorded = $all[$uuid]['mode'] ?? null;
    if ($recorded !== null && array_search($recorded, WGCT_APPLY_MODES, true) > array_search($mode, WGCT_APPLY_MODES, true)) {
        $mode = $recorded;
    }
    $all[$uuid] = ['at' => $at, 'mode' => $mode, 'mark' => $mark];
    return $all;
}

/**
 * Apply an outcome (wgct_pending_outcome()) to the record: 'forget' drops it;
 * a completed mode drops it only when the record is still the one this apply
 * began against ($seen: a change saved while the apply ran marked a new one,
 * whose own apply it did not run) and that mode is at least as strong as the
 * one recorded. Pure.
 *
 * @param array<string, array{at: int, mode: string, mark: int}> $all  wgct_read_apply_pending()
 * @param array{at: int, mode: string, mark: int}|null         $seen the record just before the apply's first step
 * @return array<string, array{at: int, mode: string, mark: int}>
 */
function wgct_pending_settle(array $all, string $uuid, string $outcome, ?array $seen): array {
    if (!isset($all[$uuid])) {
        return $all;
    }
    if ($outcome === 'forget') {
        unset($all[$uuid]);
    } elseif ($all[$uuid] === $seen
        && array_search($outcome, WGCT_APPLY_MODES, true) >= array_search($all[$uuid]['mode'], WGCT_APPLY_MODES, true)) {
        unset($all[$uuid]);
    }
    return $all;
}

/**
 * Mark apply-pending after a save without letting a failed mark read as a
 * failed save: the change is in config either way, so the failure is noted
 * in the result (errors['pending']) and the apply still runs.
 *
 * @param array    $result wgct_result() of a saved action
 * @param callable(): void $mark the mark
 * @return array $result, with errors['pending'] when the mark failed
 */
function wgct_mark_after_save(array $result, callable $mark): array {
    try {
        $mark();
    } catch (\Throwable $e) {
        $result['errors']['pending'] = 'saved, but its apply-pending record could not be written (' . $e->getMessage()
            . '); if the apply does not complete, run `tunnel.php apply ' . $result['uuid'] . '`';
    }
    return $result;
}

/**
 * Drop the apply-pending record of a tunnel the plugin no longer manages, without letting a failure read as a failed
 * save or keep the apply from running: it is noted in the result (errors['pending']).
 *
 * @param array            $result wgct_result() of a saved action
 * @param callable(): void $forget the drop
 * @return array $result, with errors['pending'] when the drop failed
 */
function wgct_forget_after_save(array $result, callable $forget): array {
    try {
        $forget();
    } catch (\Throwable $e) {
        $result['errors']['pending'] = 'saved, but its apply-pending record could not be dropped (' . $e->getMessage()
            . '); should you adopt the tunnel again and it shows an apply as pending, Apply on its row clears it';
    }
    return $result;
}

/**
 * Settle the apply-pending record after a saved action's apply, without letting a failure take the result with it, its
 * steps and notices included: it is noted in errors['pending'], unless a failed mark or drop already speaks of the record
 * there. Nothing to settle: no instance, no outcome, or a mode when no record was there as the apply began
 * (wgct_pending_settle() would keep whatever came since).
 *
 * @param array                                        $result  wgct_result() of a saved action
 * @param ?string                                      $outcome wgct_pending_outcome()
 * @param array{at: int, mode: string, mark: int}|null $seen    the record just before the apply's first step
 * @param callable(): void                             $settle  the settle
 * @return array $result, with errors['pending'] when the settle failed
 */
function wgct_settle_after_apply(array $result, ?string $outcome, ?array $seen, callable $settle): array {
    if ($result['uuid'] === '' || $outcome === null || ($outcome !== 'forget' && $seen === null)) {
        return $result;
    }
    try {
        $settle();
    } catch (\Throwable $e) {
        $result['errors'] += ['pending' => 'saved, but its apply-pending record could not be '
            . ($outcome === 'forget' ? "dropped ({$e->getMessage()}); the tunnel is gone, so the record has no effect"
                : "cleared ({$e->getMessage()}); Apply on its row clears it")];
    }
    return $result;
}

/**
 * The end of a saved action's apply: its failed steps are named, with the advice, and what it completed is settled. Nothing
 * here throws once the steps have run, so the result that names them is never lost.
 *
 * @param array                                        $result wgct_result() of a saved action, with its steps run
 * @param array{at: int, mode: string, mark: int}|null $seen   the pending record just before the apply's first step
 * @param string                                       $advice what to do after a failed step
 * @param (callable(string, string, ?array): void)|null $settle default wgct_settle_apply_pending()
 * @return array $result, with errors['apply'] for a failed step and errors['pending'] for a failed settle
 */
function wgct_apply_result(array $result, ?array $seen, string $advice, ?callable $settle = null): array {
    $settle ??= wgct_settle_apply_pending(...);
    $failed = wgct_failed_steps($result['apply']);
    if ($failed !== []) {
        $result['errors']['apply'] = 'saved, but these apply steps failed: ' . implode(', ', $failed) . "; {$advice}";
    }
    $outcome = wgct_pending_outcome($result['steps'], $failed, $result['uuid']);
    return wgct_settle_after_apply($result, $outcome, $seen, fn () => $settle($result['uuid'], (string)$outcome, $seen));
}

/**
 * A result with the tunnel's rule rows. Once something is saved, a failure to read them is noted in errors['rules'], so it
 * takes neither the result with it nor reads as a failed save. A refused action gets none.
 *
 * @param array                   $result wgct_result()
 * @param callable(): list<array> $rows   the rows (wgct_rule_rows())
 * @return array $result with its rules
 * @throws \Throwable what $rows throws, when nothing is saved
 */
function wgct_with_rule_rows(array $result, callable $rows): array {
    if (!$result['ok']) {
        return $result;
    }
    try {
        $result['rules'] = $rows();
    } catch (\Throwable $e) {
        if (!$result['saved']) {
            throw $e;
        }
        $result['errors']['rules'] = 'saved, but the state of its firewall rules could not be read (' . $e->getMessage() . ')';
    }
    return $result;
}

/**
 * What a save of rule choices says when pf does not hold what it asked for after the filter reload. Only the types the save
 * changed count: another one may have been waiting before. Freshness asks for the next reload, but not for a leftover rule
 * while the plugin has no rule of its own (wgct_freshness_plan()), and no reload loads a rule while packet filtering is
 * off. Pure.
 *
 * @param list<array{type: string, state: string}> $rows wgct_rule_rows(), read after the reload
 * @param list<string>      $types    the rule types the save changed
 * @param list<string>|null $pfLines  the pf listing the rows were made from (wgct_pf_rule_lines())
 * @param bool              $repaired the plugin wants at least one rule in pf (wgct_enforces()), so freshness asks for a
 *                                    reload until pf holds what it should
 * @return ?string null when pf holds it
 */
function wgct_rules_unloaded(array $rows, array $types, ?array $pfLines, bool $repaired): ?string {
    $waiting = array_filter($rows, fn (array $row): bool => in_array($row['state'], WGCT_RULE_WAITING_STATES, true) && in_array($row['type'], $types, true));
    return match (true) {
        $waiting === [] => null,
        $pfLines === null => 'saved, but pf could not be read, so it is not known whether the new rules are loaded; show the rules again to see',
        $pfLines === [] => 'saved, but packet filtering is turned off (Firewall: Settings: Advanced), so no rule is loaded until it is on',
        $repaired => 'saved, but pf does not hold the new rules yet; the plugin asks for another reload by itself',
        default => 'saved, but pf still holds a rule that should be gone; use Apply on Firewall: Rules, as the plugin has no rule'
            . ' left for which it would ask for a reload',
    };
}

/**
 * The advice appended to a failure that may have happened after a save
 * (lib/cli.php and the API's Create). Only Create and Apply leave a tunnel
 * whose apply `tunnel.php apply` completes; for the other writers the list
 * and its findings show what the save changed and what is left. Commands that
 * never save get no advice. Pure.
 *
 * @param string $cmd  the command (the CLI's COMMAND word)
 * @param string $uuid the tunnel's instance uuid when known, else ''
 * @return string '' when there is nothing to advise
 */
function wgct_failure_footer(string $cmd, string $uuid): string {
    $apply = '`tunnel.php apply ' . ($uuid !== '' ? $uuid : 'UUID') . '`';
    $which = $uuid !== '' ? '' : ' (the new tunnel\'s uuid ends its line in `tunnel.php list`)';
    return match ($cmd) {
        'create' => 'If this happened after the save, the tunnel is in config and only its apply is incomplete: '
            . "run {$apply}{$which} and check `tunnel.php status`.",
        'apply' => "The tunnel's apply is incomplete: run {$apply} again and check `tunnel.php status`.",
        'edit' => 'If this happened after the save, the change is in config and its apply may be incomplete: '
            . "run {$apply}{$which} (it runs the apply the change still needs) and check `tunnel.php status`.",
        'remove', 'rebind', 'adopt', 'rules', 'stop-managing', 'ensure-sentinel' => 'If this happened after the save, the change is in config '
            . 'and its apply may be incomplete: check `tunnel.php status` and `tunnel.php list` for what is left.',
        default => '',
    };
}

/* the longest the read of core's automatic outbound NAT rules may take, and wait for configd's socket, in seconds */
const WGCT_AUTOMATIC_NAT_SECONDS = 5;
const WGCT_AUTOMATIC_NAT_CONNECT_SECONDS = 2;

/**
 * Core's automatic outbound NAT rules, for wgct_core_snapshot(): configd's `filter list automatic_source_nat`, which
 * prints what core recorded at the last filter reload. Not asked for in a mode without automatic rules. Only for what
 * shows outbound NAT or its findings, and only where no lock is held: never inside Config::lock() (a writer reads it
 * before and hands it in), never from the mirror, the prime, reconcile or the filter hook (tests/wgct_reads.php holds
 * the callers).
 *
 * @return mixed a JSON boundary, for wgct_nat_rows() to check; null when there is nothing to ask or no usable answer
 */
function wgct_automatic_nat_read(): mixed {
    if (!in_array(wgct_nat_mode(Config::getInstance()->object()), WGCT_NAT_AUTOMATIC_MODES, true)) {
        return null;
    }
    return json_decode((string)(new Backend())->configdRun('filter list automatic_source_nat', false,
        WGCT_AUTOMATIC_NAT_SECONDS, WGCT_AUTOMATIC_NAT_CONNECT_SECONDS), true);
}

/**
 * Run a configd action and decode its JSON boundary once, for every API
 * caller (both controllers). A reply that does not decode to an array --
 * Backend::configdRun()/configdpRun() return '' on a timeout, a dropped
 * socket or a stripped 'Execute error', which reads as nothing happened even
 * though the action may still be running on the box; the reply is a message naming the timeout used and telling
 * the caller to reload and check the log instead. `errors`, when the action
 * supplied one, is flattened to a plain list (array_values()): the GUI
 * reads one shape regardless of whether the underlying
 * wgct_result() keyed it by request field or apply step. `status` is 'ok'
 * when the action's `ok` is true and 'failed' otherwise, the no-reply
 * failure included.
 *
 * @param string       $action
 * @param list<string> $params  uuids, gateway names and addresses only (configd shows argv in ps)
 * @param int          $timeout
 * @return array the action's decoded JSON result with its status, or a failure of the same shape
 */
function wgct_configd_json(string $action, array $params, int $timeout): array {
    $backend = new Backend();
    $raw = (string)($params === []
        ? $backend->configdRun($action, false, $timeout)
        : $backend->configdpRun($action, $params, false, $timeout));
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        return ['status' => 'failed', 'ok' => false, 'errors' => [
            "no reply from the backend within {$timeout} s (timeout or configd error); "
            . 'the action may still be running — reload the list and check ' . WGCT_LOG_PAGE,
        ]];
    }
    if (isset($data['errors']) && is_array($data['errors'])) {
        $data['errors'] = array_values($data['errors']);
    }
    return ['status' => ($data['ok'] ?? false) === true ? 'ok' : 'failed'] + $data;
}

/**
 * The API's {dry: ...} flag. ajaxCall posts JSON, so a bool or int can arrive
 * where a form-encoded post only ever carried '0'/'1' strings: absent, '',
 * '0', 0 (int) and false all mean "run for real"; '1', 1 (int) and true all
 * mean "preview only"; anything else -- a stray float, a string like 'yes',
 * an array -- is refused rather than silently defaulting to either side, so a
 * malformed value can never fall through into a real Remove/Adopt/Sentinel.
 *
 * @param mixed $value the raw {dry: ...} POST value -- a JSON boundary, hence mixed
 * @return bool|null true for dry, false for real, null when the caller must refuse
 */
function wgct_dry_flag(mixed $value): ?bool {
    if ($value === null || $value === '' || $value === '0' || $value === 0 || $value === false) {
        return false;
    }
    if ($value === '1' || $value === 1 || $value === true) {
        return true;
    }
    return null;
}

/* the package removal's marker (+PRE_DEINSTALL.pre); entry.php checks the same file before any library loads */
const WGCT_REMOVING_FILE = WGCT_RUN_DIR . '/removing';

/**
 * A gateway-locked writer found the package removal's marker once it had the lock: it saved nothing.
 */
final class WgctRemovingException extends \RuntimeException
{
}

/**
 * @return bool whether the package removal's marker exists
 */
function wgct_removing(): bool {
    return is_file(WGCT_REMOVING_FILE);
}

/**
 * Core's gateway lock, for a writer that changes routing. The removal marker is checked again once the lock is
 * held: the removal writes it before its release-holds takes this lock, so a writer that was waiting here (up to
 * WGCT_GATEWAY_LOCK_WAIT_MS, longer than the removal waits for the mirror's lock) can never re-take a hold the
 * removal released, whatever the timing. Only release-holds passes $removal.
 *
 * @param bool $removal the caller is the package removal's own release-holds
 * @return \SplFileObject the gateway lock, held until LOCK_UN or the object is released
 * @throws WgctRemovingException when the removal marker exists (the lock is released again)
 * @throws \RuntimeException when it is still held elsewhere after WGCT_GATEWAY_LOCK_WAIT_MS
 */
function wgct_gateway_lock(bool $removal = false): \SplFileObject {
    $file = wgct_poll_lock(WGCT_GATEWAY_LOCK_FILE, WGCT_GATEWAY_LOCK_WAIT_MS, 200);
    if ($file === null) {
        $seconds = intdiv(WGCT_GATEWAY_LOCK_WAIT_MS, 1000);
        throw new \RuntimeException(
            WGCT_GATEWAY_LOCK_FILE . " is still held after {$seconds} s (fstat -f " . WGCT_GATEWAY_LOCK_FILE . ' names the holder); nothing was changed'
        );
    }
    if (!$removal && wgct_removing()) {
        $file->flock(LOCK_UN);
        throw new WgctRemovingException('the package is being removed; nothing was changed');
    }
    return $file;
}

/**
 * @param mixed $data json_decode() of the pending file -- a JSON boundary, hence mixed
 * @return array<string, array{at: int, mode: string, mark: int}> instance uuid => when its
 *         apply was requested and the mode it needs; a bare time (a 3.0 record,
 *         always Create's) reads as mode first; anything malformed reads as
 *         nothing pending
 */
function wgct_pending_from_json(mixed $data): array {
    $out = [];
    if (!is_array($data)) {
        return $out;
    }
    foreach ($data as $uuid => $record) {
        if (!wgct_valid_uuid($uuid)) {
            continue;
        }
        if (is_int($record)) {
            $out[$uuid] = ['at' => $record, 'mode' => 'first', 'mark' => 0];
        } elseif (is_array($record) && is_int($record['at'] ?? null) && in_array($record['mode'] ?? null, WGCT_APPLY_MODES, true)) {
            $mark = $record['mark'] ?? 0;
            $out[$uuid] = ['at' => $record['at'], 'mode' => (string)$record['mode'], 'mark' => is_int($mark) ? $mark : 0];
        }
    }
    return $out;
}

/**
 * @return array<string, array{at: int, mode: string, mark: int}> wgct_pending_from_json() of the file, [] when there is none
 */
function wgct_read_pending_file(string $path): array {
    $raw = wgct_read_state_file($path, WGCT_STATE_MAX_BYTES);
    return wgct_pending_from_json($raw === null ? null : json_decode($raw, true));
}

/**
 * @return array<string, array{at: int, mode: string, mark: int}> instance uuid => when its apply was requested, and the mode it needs
 */
function wgct_read_apply_pending(): array {
    return wgct_read_pending_file(WGCT_APPLY_PENDING_FILE);
}

/**
 * The pending record's lock: close-on-exec, beside the file, waited for at most $timeoutMs (every wait the plugin
 * makes is bounded; Config::lock() is core's).
 *
 * @param string $path      the lock file
 * @param int    $timeoutMs WGCT_APPLY_PENDING_LOCK_WAIT_MS (the self-test's shorter wait)
 * @return \SplFileObject the lock, held until LOCK_UN or the object is released
 * @throws \RuntimeException when it is still held elsewhere after $timeoutMs, or cannot be opened
 */
function wgct_apply_pending_lock(string $path, int $timeoutMs): \SplFileObject {
    $lock = wgct_poll_lock($path, $timeoutMs, 50);
    if ($lock === null) {
        throw new \RuntimeException("{$path} is still held after {$timeoutMs} ms; the apply-pending record was not changed");
    }
    return $lock;
}

/**
 * Change the pending record read-modify-write, serialized on its lock
 * (wgct_apply_pending_lock(), so a mark and a settle never lose each other's write, and
 * a settle never clears a mark it did not see: wgct_pending_settle()); written
 * atomically, and only when the change changed something. A lock still held after
 * WGCT_APPLY_PENDING_LOCK_WAIT_MS throws, as every other bounded wait does: a mark's
 * caller notes it in its result (wgct_mark_after_save()), as a routing action's settle does
 * (wgct_settle_after_apply()); any other settle's fails its command. The record then still
 * says apply-pending, so the next apply settles it.
 *
 * @param callable(array<string, array{at: int, mode: string, mark: int}>): array<string, array{at: int, mode: string, mark: int}> $change
 * @throws \RuntimeException when the record's directory cannot be made, its lock is still held, or it cannot be written
 */
function wgct_update_apply_pending(callable $change): void {
    $dir = dirname(WGCT_APPLY_PENDING_FILE);
    if (!wgct_state_dir($dir)) {
        throw new \RuntimeException("could not create {$dir}");
    }
    $lock = wgct_apply_pending_lock(WGCT_APPLY_PENDING_FILE . '.lock', WGCT_APPLY_PENDING_LOCK_WAIT_MS);
    try {
        $all = wgct_read_apply_pending();
        $after = $change($all);
        if ($after === $all) {
            return;
        }
        if (!wgct_write_file_atomic(WGCT_APPLY_PENDING_FILE, (string)json_encode($after))) {
            throw new \RuntimeException('could not write ' . WGCT_APPLY_PENDING_FILE);
        }
    } finally {
        $lock->flock(LOCK_UN);
    }
}

/**
 * Record "saved, but its <mode> apply has not completed" (wgct_pending_mark()).
 */
function wgct_mark_apply_pending(string $uuid, string $mode): void {
    if (!in_array($mode, WGCT_APPLY_MODES, true)) {
        /* never InvalidArgumentException: this runs after a save, and the CLI reads that one as a pre-write input error */
        throw new \LogicException('not an apply mode: ' . substr($mode, 0, 20));
    }
    wgct_update_apply_pending(fn (array $all): array => wgct_pending_mark($all, $uuid, $mode, time(), hrtime(true)));
}

/**
 * @return array{at: int, mode: string, mark: int}|null the instance's pending record, as an apply sees it before its first step
 */
function wgct_apply_pending_record(string $uuid): ?array {
    return wgct_read_apply_pending()[$uuid] ?? null;
}

/**
 * Settle the record with an apply's outcome (wgct_pending_outcome(), wgct_pending_settle()).
 */
function wgct_settle_apply_pending(string $uuid, string $outcome, ?array $seen): void {
    wgct_update_apply_pending(fn (array $all): array => wgct_pending_settle($all, $uuid, $outcome, $seen));
}

/**
 * @param string $out a configd reply
 * @return string one short line for the result list
 */
function wgct_step_summary(string $out): string {
    $out = trim($out);
    if ($out === '') {
        return '(no output)';
    }
    if ($out[0] === '{' || $out[0] === '[') {
        return 'OK';
    }
    $first = strtok($out, "\n");
    return substr($first === false ? $out : $first, 0, 120);
}

/**
 * @param list<array{action: string, result: string}> $apply wgct_run_steps()
 * @return list<string> the actions configd reported as failed
 */
function wgct_failed_steps(array $apply): array {
    $out = [];
    foreach ($apply as $step) {
        /*
         * Success-only: wgct_step_summary() maps a JSON reply to 'OK', and every step in the tunnel apply lists and
         * every writer's 'steps' list answers exactly 'OK' on success, so a step failed iff its summarized result
         * is anything else. No fixed list of failure prefixes covers it: template.reload can reply 'ERR',
         * script.py can surface an arbitrary str(e), and Backend returns '' (summarized as '(no output)') on a
         * timeout, a dropped socket or an 'Execute error' reply.
         */
        if ($step['result'] !== 'OK') {
            $out[] = $step['action'];
        }
    }
    return $out;
}

/**
 * @param list<array{0: string, 1: list<string>}> $steps configd actions and their parameters
 * @return list<array{action: string, result: string}> a refused step (wgct_step_refusal()) is never issued
 */
function wgct_run_steps(array $steps): array {
    $backend = new Backend();
    $results = [];
    foreach ($steps as [$action, $params]) {
        $name = trim($action . ' ' . implode(' ', $params));
        $refusal = wgct_step_refusal($action, $params);
        if ($refusal !== null) {
            $results[] = ['action' => $name, 'result' => $refusal];
            continue;
        }
        $out = $params === []
            ? $backend->configdRun($action, false, 300)
            : $backend->configdpRun($action, $params, false, 300);
        $results[] = ['action' => $name, 'result' => wgct_step_summary((string)$out)];
    }
    return $results;
}

/**
 * The todo key for a kernel route that has no static route of its own (Edit's
 * old monitor host route): rc.routing_configure consumes every
 * /tmp/delete_route_*.todo, so any 36-character key works. Derived from the
 * gateway and the address, so the same hand-off is idempotent and two pending
 * ones for one gateway never overwrite each other. Pure.
 */
function wgct_route_todo_key(string $gatewayUuid, string $ip): string {
    $h = md5("{$gatewayUuid}|{$ip}");
    return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20, 12);
}

/**
 * REMOVE WITH 26.7: this function goes, and wgct_write_route_todos() calls StaticRoute::claim() itself.
 *
 * @return ?callable core's StaticRoute::claim(string $network), null on a core without it (26.7)
 */
function wgct_core_route_claim(): ?callable {
    $claim = ['\\OPNsense\\System\\StaticRoute', 'claim'];
    return is_callable($claim) ? $claim : null;
}

/**
 * Core's own "delete this kernel route" hand-off (RoutesController::delrouteAction), which the next
 * `interface routes configure` consumes: the network claimed where core has claim() (27.1), else a
 * /tmp/delete_route_<uuid>.todo file. Core finds a claimed network among the installed routes by its text, which
 * always has a prefix length, so one without it is refused rather than silently kept.
 *
 * REMOVE WITH 26.7: the files go, from the first return on, with wgct_route_todo_key(); the check of the prefix length and the
 * claims stay.
 *
 * @param array<string, string> $todos route uuid => network
 * @param callable|null         $claim (string $network): void; null for this core's, wgct_core_route_claim()
 */
function wgct_write_route_todos(array $todos, ?callable $claim = null): void {
    foreach ($todos as $uuid => $network) {
        if (preg_match('/^[0-9a-fA-F-]{36}$/D', (string)$uuid) !== 1) {
            throw new \RuntimeException("not a route uuid: {$uuid}");
        }
        if (preg_match('~^[0-9a-fA-F:.]+/[0-9]{1,3}$~D', $network) !== 1) {
            throw new \RuntimeException("not a network with a prefix length: {$network}");
        }
    }
    $claim ??= wgct_core_route_claim();
    if ($claim !== null) {
        foreach ($todos as $network) {
            $claim($network);
        }
        return;
    }
    foreach ($todos as $uuid => $network) {
        /* 'x' never opens a path that exists, a symlink included: /tmp is world-writable and
         * rc.routing_configure acts on whatever these files say */
        $path = "/tmp/delete_route_{$uuid}.todo";
        $fh = @fopen($path, 'x');
        if ($fh === false) {
            throw new \RuntimeException(file_exists($path) || is_link($path)
                ? "route hand-off file already exists: {$path}"
                : "could not write the route todo for {$network}");
        }
        $written = fwrite($fh, $network);
        fclose($fh);
        if ($written !== strlen($network)) {
            throw new \RuntimeException("could not write the route todo for {$network}");
        }
    }
}

/**
 * After the gateway lock is released: replay the alarms routes.alarm dropped
 * while it was held (wgct_replay_set()).
 *
 * @param list<string>               $ours   gateway names the action wrote
 * @param array<string, string>|null $before gateway status taken before the lock
 * @return list<string> the gateways replayed
 */
function wgct_replay_after_hold(array $ours, ?array $before): array {
    $set = wgct_replay_set_now($ours, $before);
    if ($set !== []) {
        wgct_replay_alarm($set, WGCT_ACTION_LOG_TAG);
    }
    return array_map('strval', array_keys($set));
}

/**
 * The replay set once the gateway lock is released (wgct_replay_set()), from config as saved and status as it is now.
 * Only the gateways are read (wgct_core_tunnel_snapshot()): the rest of the snapshot asks configd while it loads.
 *
 * @param list<string>               $ours   gateway names the action wrote
 * @param array<string, string>|null $before gateway status taken before the lock
 * @return array<string, bool> name => expected force_down, sorted by name
 */
function wgct_replay_set_now(array $ours, ?array $before): array {
    Config::getInstance()->forceReload();
    $forceDown = [];
    foreach (wgct_core_tunnel_snapshot()['gateways'] as $name => $g) {
        $forceDown[(string)$name] = $g['force_down'];
    }
    return wgct_replay_set($ours, $before, wgct_gateway_status(), $forceDown);
}

/**
 * One core configd action through configctl, bounded by timeout(1), for a caller that cannot count on the plugin's
 * own configd actions (the package removal). configd answers a script action that ran with "OK";
 * no socket, no connection, "Execute error" or no answer within $seconds all count as configd not answering. When
 * the bound runs out only this wait ends: configd finishes the action it started. configctl inherits this
 * process's open files, a held lock included, but lives only as long as the call: it starts no daemon.
 *
 * @param list<string> $words   the action and its parameters, each one argument
 * @param int          $seconds the bound
 * @return bool whether configd answered OK in time
 */
function wgct_configctl_bounded(array $words, int $seconds): bool {
    $command = WGCT_TIMEOUT . ' ' . $seconds . ' ' . WGCT_CONFIGCTL . ' ' . implode(' ', array_map('escapeshellarg', $words));
    exec($command . ' 2> /dev/null', $out, $rc);
    return $rc === 0 && trim(implode("\n", $out)) === 'OK';
}

/**
 * After the gateway lock is released: replay swallowed alarms, then reconcile.
 *
 * @param list<string>               $ours   gateway names the action wrote
 * @param array<string, string>|null $before gateway status taken before the lock
 * @return array{replayed: list<string>, reconcile: string}
 */
function wgct_after_apply(array $ours, ?array $before): array {
    $replayed = wgct_replay_after_hold($ours, $before);
    $out = (new Backend())->configdRun('wgclienttunnels reconcile', false, 300);
    return ['replayed' => $replayed, 'reconcile' => wgct_step_summary((string)$out)];
}

/**
 * A config write that holds the gateway lock but applies nothing itself: the
 * API's in-process Create, whose apply then runs as the
 * configd action `wgclienttunnels apply`, which takes the lock on its own -- so
 * the lock is released before this returns, never held across that call.
 * Lock order stays gateway lock, then Config::lock() (inside $commit). Any
 * gateway alarm dropped during the hold is replayed after release, as every
 * gateway-locked action does; the tunnel's own gateways are not
 * running yet, and the apply replays them.
 *
 * @param callable(): array $commit a writer from writer.php, returning wgct_result()
 * @return array its result
 * @throws \RuntimeException when the gateway lock is still held elsewhere after WGCT_GATEWAY_LOCK_WAIT_MS
 */
function wgct_gateway_locked_commit(callable $commit): array {
    $before = wgct_gateway_status();
    $lock = wgct_gateway_lock();
    $pending = null;
    $result = wgct_result();
    try {
        try {
            $result = $commit();
        } finally {
            $lock->flock(LOCK_UN);
        }
    } catch (\Throwable $e) {
        $pending = $e;
    }
    /* Always replay once released; a replay failure never hides the commit's own (see wgct_routing_action()). */
    try {
        wgct_replay_after_hold([], $before);
    } catch (\Throwable $replayError) {
        if ($pending === null) {
            throw $replayError;
        }
        logMsg(WGCT_ACTION_LOG_TAG, 'alarm replay failed while unwinding ' . get_class($pending) . ': ' . $replayError->getMessage(), LOG_WARNING);
    }
    if ($pending !== null) {
        throw $pending;
    }
    return $result;
}

/* what a result says after a failed apply step: of a managed tunnel, and of one the plugin has just stopped managing */
const WGCT_APPLY_ADVICE = 'the reconcile repairs what it can and the findings show the rest';
const WGCT_STOP_APPLY_ADVICE = 'use Apply on System: Gateways, which sets up the routes again and then reloads the firewall rules';

/**
 * The gateway-lock order for an action that changes routing. A dry run takes no gateway
 * lock and applies nothing.
 *
 * @param callable(): array $commit a writer from writer.php, returning wgct_result()
 * @param bool              $dry
 * @param string            $advice what to do after a failed apply step
 * @return array wgct_result() with 'apply' and 'after' filled once saved
 */
function wgct_routing_action(callable $commit, bool $dry, string $advice = WGCT_APPLY_ADVICE): array {
    if ($dry) {
        return $commit();
    }
    $before = wgct_gateway_status();
    $lock = wgct_gateway_lock();
    $result = wgct_result();
    $ours = [];
    $seen = null;
    $pending = null;
    try {
        try {
            $result = $commit();
            if ($result['ok'] && $result['saved']) {
                $ours = $result['gateways'];
                $seen = $result['uuid'] !== '' ? wgct_apply_pending_record($result['uuid']) : null;
                wgct_write_route_todos($result['route_todos']);
                if ($result['reset_interface'] !== null) {
                    if (!function_exists('interface_reset')) {
                        throw new \RuntimeException('interface_reset() needs interfaces.inc; run Remove through tunnel.php');
                    }
                    /* reads the legacy $config loaded when this process started, which still holds the interface */
                    interface_reset($result['reset_interface']);
                }
                $result['apply'] = wgct_run_steps($result['steps']);
            }
        } finally {
            $lock->flock(LOCK_UN);
        }
    } catch (\Throwable $e) {
        $pending = $e;
    }
    /*
     * Always replay, once the lock is released, whether the commit refused to save, something above threw, or
     * everything succeeded: routes.alarm (flock -n) silently drops any alarm raised while we held it, for our own
     * gateways and for any other gateway whose status changed meanwhile.
     *
     * When $pending is set we are already unwinding a real failure, so a second failure out of wgct_after_apply()
     * must not replace it as the exception the caller sees: it is caught, logged as a warning (nothing replayed
     * here carries key material) and the original is rethrown. With nothing pending, an after_apply failure is the only error
     * and propagates as from a direct call.
     */
    if ($pending !== null) {
        try {
            wgct_after_apply($ours, $before);
        } catch (\Throwable $afterError) {
            logMsg(WGCT_ACTION_LOG_TAG, 'after_apply failed while unwinding ' . get_class($pending) . ': ' . $afterError->getMessage(), LOG_WARNING);
        }
        throw $pending;
    }
    $result['after'] = wgct_after_apply($ours, $before);
    if (!$result['ok'] || !$result['saved']) {
        return $result;
    }
    return wgct_apply_result($result, $seen, $advice);
}

/**
 * An action that changes only the plugin's own config (Adopt): no gateway
 * lock; after the save, the reconcile renders whatever follows from it.
 *
 * @param callable(): array $commit returns wgct_result()
 * @return array wgct_result()
 */
function wgct_config_action(callable $commit, bool $dry): array {
    $result = $commit();
    if (!$dry && $result['ok'] && $result['saved']) {
        $out = (new Backend())->configdRun('wgclienttunnels reconcile', false, 300);
        $result['after'] = ['replayed' => [], 'reconcile' => wgct_step_summary((string)$out)];
    }
    return $result;
}

/**
 * A write whose apply is a filter reload alone (an Edit of the NAT sources, the rule choices):
 * no gateway lock, then the reconcile. Anything but a filter
 * reload in its steps is a bug upstream: it is not run, and the change stays
 * apply-pending.
 *
 * @param callable(): array $commit a writer, returning wgct_result()
 * @return array wgct_result() with 'apply' and 'after' filled once saved
 */
function wgct_filter_action(callable $commit): array {
    $result = $commit();
    if (!$result['ok'] || !$result['saved']) {
        return $result;
    }
    foreach ($result['steps'] as [$action]) {
        if ($action !== 'filter reload') {
            throw new \LogicException("a filter-only action may not run {$action} without the gateway lock");
        }
    }
    $seen = $result['uuid'] !== '' ? wgct_apply_pending_record($result['uuid']) : null;
    $result['apply'] = wgct_run_steps($result['steps']);
    $result['after'] = wgct_after_apply([], null);
    return wgct_apply_result($result, $seen, WGCT_APPLY_ADVICE);
}

/**
 * An apply on its own, as the keyless configd actions `wgclienttunnels apply
 * <uuid>` and `apply_mode <uuid> <mode>` run it: the API's in-process Create
 * (first) and Edit (its plan's mode) hand off here, and the Apply button of an
 * apply-pending tunnel runs it again -- without a mode, the mode its record
 * still needs (wgct_rerun_mode()). The modes are wgct_apply_mode_steps()'s;
 * peer, routes and first run as tunnel under an interface MTU override
 * (wgct_mtu_safe_mode()); filter takes no gateway lock. Only a complete run of at least the recorded
 * mode settles apply-pending. An instance missing from the engine model's
 * managed list is refused ("not a managed tunnel") before any lock or step.
 *
 * @param string      $uuid the WireGuard instance; its gateways (for the replay) are derived here
 * @param string|null $mode one of WGCT_APPLY_MODES, or null for the recorded one
 * @return array wgct_result()
 * @throws \InvalidArgumentException for an unknown mode, before anything runs
 */
function wgct_apply_only(string $uuid, ?string $mode = null): array {
    /* No apply while a migration is pending, before any lock or step. */
    if (wgct_pending_refuses('apply', WGCT_ACTION_LOG_TAG)) {
        return wgct_result(['errors' => [WGCT_MIGRATION_PENDING], 'uuid' => $uuid, 'apply_mode' => $mode ?? '']);
    }
    /* Before any lock or step, an instance the engine model does not list is not the plugin's to apply. */
    if (!in_array($uuid, wgct_managed(), true)) {
        return wgct_result(['errors' => ['not a managed tunnel'], 'uuid' => $uuid, 'apply_mode' => $mode ?? '']);
    }
    $seen = wgct_apply_pending_record($uuid);
    $mode ??= wgct_rerun_mode($seen['mode'] ?? null);
    /* the mode an Edit planned or the record holds, made safe against an interface MTU override at apply time:
     * the override may have appeared after the save */
    $core = wgct_core_snapshot();
    $t = wgct_derive($core, [$uuid])['tunnels'][0];
    $mode = wgct_mtu_safe_mode($mode, wgct_mtu_overrides_instance(
        $core['instances'][$uuid]['mtu'] ?? '', $core['interfaces'][(string)$t['interface']]['mtu'] ?? ''
    ));
    $steps = wgct_apply_mode_steps($mode, $uuid);
    if (in_array('instance-missing', array_column($t['findings'], 'code'), true)) {
        return wgct_result(['errors' => ['no WireGuard instance with this uuid'], 'uuid' => $uuid, 'apply_mode' => $mode]);
    }
    $locks = wgct_apply_mode_locks($mode);
    $gatewayNames = wgct_apply_mode_replays($mode) ? array_values(array_filter([$t['gw4'], $t['gw6']], fn (?string $g): bool => $g !== null)) : [];
    $before = $locks ? wgct_gateway_status() : null;
    $lock = $locks ? wgct_gateway_lock() : null;
    $apply = [];
    $pending = null;
    try {
        try {
            $apply = wgct_run_steps($steps);
        } finally {
            $lock?->flock(LOCK_UN);
        }
    } catch (\Throwable $e) {
        $pending = $e;
    }
    /* Always replay, once the lock is released; see wgct_routing_action(). */
    if ($pending !== null) {
        try {
            wgct_after_apply($gatewayNames, $before);
        } catch (\Throwable $afterError) {
            logMsg(WGCT_ACTION_LOG_TAG, 'after_apply failed while unwinding ' . get_class($pending) . ': ' . $afterError->getMessage(), LOG_WARNING);
        }
        throw $pending;
    }
    $after = wgct_after_apply($gatewayNames, $before);
    $result = wgct_result([
        'ok' => true, 'saved' => true, 'uuid' => $uuid, 'gateways' => $gatewayNames, 'steps' => $steps,
        'apply' => $apply, 'after' => $after, 'apply_mode' => $mode,
    ]);
    $failed = wgct_failed_steps($apply);
    if ($failed !== []) {
        $result['errors']['apply'] = 'these apply steps failed: ' . implode(', ', $failed)
            . '; the reconcile repairs what it can and the findings show the rest';
    }
    $outcome = wgct_pending_outcome($steps, $failed, $uuid);
    if ($outcome !== null) {
        wgct_settle_apply_pending($uuid, $outcome, $seen);
    }
    return $result;
}

/**
 * What no longer matches in core among the internals the plugin copies, and the fixes core may now carry for the
 * defects a workaround waits for. Reads files only.
 *
 * @param array<string, array> $copies WGCT_CORE_COPIES
 * @param array<string, array{path: string, unfixed: list<string>, note: string}>   $fixes  WGCT_CORE_FIXES
 * @param string $relationClass the class whose WGCT_RELATION_STATICS the writer clears (item relation_cache)
 * @return array{drift: list<string>, fixed: list<string>} one line per drifted item and per note, each starting
 *                                                          "<item>: "; drift empty when core matches
 */
function wgct_core_contract(array $copies = WGCT_CORE_COPIES, array $fixes = WGCT_CORE_FIXES,
    string $relationClass = \OPNsense\Base\FieldTypes\ModelRelationField::class): array {
    $drift = [];
    foreach ($copies as $item => $copy) {
        $problem = wgct_core_copy_drift($copy);
        if ($problem !== null) {
            $drift[] = "{$item}: {$problem}";
        }
    }
    $relation = wgct_relation_cache_drift($relationClass);
    if ($relation !== null) {
        $drift[] = $relation;
    }
    $fixed = [];
    foreach ($fixes as $item => $fix) {
        $text = wgct_core_file_text($fix['path']);
        if ($text !== null && array_filter($fix['unfixed'], fn (string $u): bool => str_contains($text, $u)) === []) {
            $fixed[] = "{$item}: {$fix['note']}";
        }
    }
    return ['drift' => $drift, 'fixed' => $fixed];
}

/**
 * The relation_cache drift line: the class missing, or without WGCT_RELATION_STATICS as statics.
 *
 * @param string $relationClass ModelRelationField, or a stand-in in a test
 * @return ?string "relation_cache: ..." when it drifted, null when the class has them
 */
function wgct_relation_cache_drift(string $relationClass = \OPNsense\Base\FieldTypes\ModelRelationField::class): ?string {
    if (!class_exists($relationClass)) {
        return "relation_cache: {$relationClass} is missing";
    }
    $class = new \ReflectionClass($relationClass);
    $gone = array_values(array_filter(WGCT_RELATION_STATICS,
        fn (string $p): bool => !$class->hasProperty($p) || !$class->getProperty($p)->isStatic()));
    return $gone === [] ? null : "relation_cache: {$relationClass} no longer has the statics " . implode(', ', $gone);
}

/**
 * The refusal of a config write when core's relation class no longer has the caches the writer clears after each
 * model it writes (wgct_reset_field_caches()); null when it has them.
 *
 * @param string $relationClass ModelRelationField, or a stand-in in a test
 * @return ?string the refusal, naming the drift
 */
function wgct_relation_cache_refusal(string $relationClass = \OPNsense\Base\FieldTypes\ModelRelationField::class): ?string {
    $drift = wgct_relation_cache_drift($relationClass);
    return $drift === null ? null : "core changed an internal the plugin's config writes rely on ({$drift}), so nothing was"
        . ' changed; install a plugin update that matches this core';
}

/**
 * The drift of the core code wgct_force_down_resync() relies on (the watcher_reload, watcher_signal and
 * watcher_status items), null when core matches.
 *
 * @param array<string, array> $copies WGCT_CORE_COPIES
 */
function wgct_watcher_reload_drift(array $copies = WGCT_CORE_COPIES): ?string {
    foreach (['watcher_reload', 'watcher_signal', 'watcher_status'] as $item) {
        $problem = wgct_core_copy_drift($copies[$item]);
        if ($problem !== null) {
            return "{$item}: {$problem}";
        }
    }
    return null;
}

/**
 * The status the gateway watcher last recorded for each gateway (core's dpinger_watcher(), read without core's
 * legacy includes): its cache file, a regular file of root's and no link (it lies in /tmp, where another user can
 * make a file of their own but not replace root's), unserialized as data only. An absent, foreign or unreadable
 * file is no status at all, and the most a false one could do is end the wait early or run it out.
 *
 * @return array<string, string> gateway name => status
 */
function wgct_watcher_cache(string $path = WGCT_WATCHER_CACHE_FILE): array {
    $text = wgct_read_state_file($path, WGCT_STATE_MAX_BYTES);
    if ($text === null) {
        return [];
    }
    $seen = @unserialize($text, ['allowed_classes' => false]);
    if (!is_array($seen)) {
        return [];
    }
    $out = [];
    foreach ($seen as $name => $status) {
        if (is_string($status)) {
            $out[(string)$name] = $status;
        }
    }
    return $out;
}

/**
 * What the watcher can be waited for after a save of force_down, from each changed gateway's monitor
 * (wgct_monitor_state()). Pure.
 *  - wait: the changes of gateways whose monitor has data: the watcher records their status, so its record shows
 *    the change once it has re-read the configuration.
 *  - absent: the monitored gateways no dpinger answers for: nothing can show the change, and only core's full
 *    routing reconfigure starts their monitor again.
 *  - nodata: the gateways forced down that have no reading: no dpinger answers, it is silent (just started, or its
 *    sends fail, as on a link that is down), or monitoring is off. The watcher skips these and keeps what it last
 *    recorded, and core takes that record over the saved flag (wgct_watcher_forget()).
 * A gateway whose monitoring is off, or whose monitor is silent, is in neither wait nor absent: the watcher has
 * nothing to show for it.
 *
 * @param array<string, bool>   $changes  gateway name => the force_down saved
 * @param array<string, array>  $gateways wgct_collect_config()'s gateway rows
 * @param array<string, string> $states   gateway name => wgct_monitor_state(), of the changed gateways
 * @return array{wait: array<string, bool>, absent: list<string>, nodata: list<string>}
 */
function wgct_watcher_plan(array $changes, array $gateways, array $states): array {
    $wait = [];
    $absent = [];
    $nodata = [];
    foreach ($changes as $name => $down) {
        if ($down && ($states[$name] ?? 'absent') !== 'data') {
            $nodata[] = (string)$name;
        }
        if (!empty($gateways[$name]['monitor_disable'])) {
            continue;
        }
        $state = $states[$name] ?? 'absent';
        if ($state === 'data') {
            $wait[(string)$name] = (bool)$down;
        } elseif ($state !== 'silent') {
            $absent[] = (string)$name;
        }
    }
    return ['wait' => $wait, 'absent' => $absent, 'nodata' => $nodata];
}

/**
 * The gateways of $held the watcher still has as up. Pure.
 *
 * @param list<string>          $held gateways forced down
 * @param array<string, string> $seen wgct_watcher_cache()
 * @return list<string>
 */
function wgct_watcher_up(array $held, array $seen): array {
    return array_values(array_filter($held, fn (string $n): bool => isset($seen[$n]) && !str_contains($seen[$n], 'down')));
}

/**
 * Make core's gateway watcher forget what it last recorded for a gateway forced down that has no reading. For such a
 * gateway return_gateways_status() answers the watcher's record, not the saved flag, so one whose monitor went before it
 * read any loss stays up to the gateway groups, and their rules keep sending new connections to it. Nothing but a
 * restart clears a record, so the watcher, and no monitor, is restarted through core's own service action; without a
 * record core reads the flag.
 *
 * The caller holds the gateway lock, and it is kept until the new record is whole: the restarted watcher takes every
 * gateway for down, then finds it up and raises one alarm for all of them, which must be dropped, as core's alarm hook
 * may kill states of gateways that never changed. The caller's replay then applies what did.
 *
 * @param callable(string): string $configd runs a configd action and returns its reply
 * @param callable(string, int): void $log a line and its syslog priority
 * @param callable(): array<string, string> $cache wgct_watcher_cache()
 * @param callable(): ?array<string, string> $status wgct_gateway_status()
 * @param callable(): void $pause waits WGCT_WATCHER_POLL_MS
 * @param list<string> $held the gateways that may have such a record; nothing is done when none has
 */
function wgct_watcher_forget(callable $configd, callable $log, callable $cache, callable $status, callable $pause, array $held): void {
    $up = $held === [] ? [] : wgct_watcher_up($held, $cache());
    if ($up === []) {
        return;
    }
    $names = implode(',', $up);
    $log("core's gateway watcher still has {$names} as up: it is restarted, so the gateway groups leave {$names}", LOG_NOTICE);
    $configd('service restart dpinger :watcher:');
    for ($i = 0; ; $i++) {
        $seen = $cache();
        if ($seen !== [] && wgct_watcher_up($up, $seen) === []) {
            /* its first round has every gateway it can read as down, whatever core reads */
            $first = array_filter($status() ?? [], fn (string $st, string $n): bool
                => ($seen[$n] ?? '') === 'down' && !str_contains($st, 'down'), ARRAY_FILTER_USE_BOTH);
            if ($first === []) {
                break;
            }
        }
        if ($i >= intdiv(WGCT_WATCHER_RESTART_MS, WGCT_WATCHER_POLL_MS)) {
            $log("core's gateway watcher did not record every gateway within " . intdiv(WGCT_WATCHER_RESTART_MS, 1000)
                . " s of its restart: the gateway groups may keep {$names}", LOG_WARNING);
            break;
        }
        $pause();
    }
    for ($i = 0; $i < intdiv(WGCT_WATCHER_ALARM_MS, WGCT_WATCHER_POLL_MS); $i++) {
        $pause();
    }
}

/**
 * The gateways of $changes the watcher does not show as saved: forced down exactly where the save forced it. Pure.
 *
 * @param array<string, bool>   $changes gateway name => the force_down saved
 * @param array<string, string> $seen    wgct_watcher_cache()
 * @return list<string>
 */
function wgct_watcher_pending(array $changes, array $seen): array {
    $pending = [];
    foreach ($changes as $name => $down) {
        if (!isset($seen[$name]) || ($seen[$name] === 'force_down') !== (bool)$down) {
            $pending[] = (string)$name;
        }
    }
    return $pending;
}

/**
 * Bring core in step with a save that changed nothing but force_down on gateways, under the gateway lock, before
 * the alarm replay: core's gateway watcher is told to re-read the configuration (the plugin's watcher_reload
 * action) and is waited for, at most WGCT_WATCHER_CONFIRM_MS, until its own record shows every change it can show
 * ($plan's wait) as saved. No monitor is restarted, so every other gateway keeps its reading. The alarm the
 * watcher raises for the change is dropped when it finds the lock still held, and the replay applies routing and
 * the filter once the lock is released. Core's full "interface routes configure", which restarts every monitor
 * and starts the watcher, runs instead, with one line at notice saying why, when the watcher cannot be told (it is
 * not running, or core's code is no longer what the plugin pins), when it does not show the change in time, or when
 * a changed gateway has no running monitor ($plan's absent). Before either ends, a gateway forced down that the
 * watcher cannot show is cleared from its record (wgct_watcher_forget()): before the full reconfigure, because that
 * restarts every monitor, and a watcher started after it would have no record for any of them. A full reconfigure that does not answer OK is logged as
 * a warning naming its reply and the changed gateways; nothing repeats it, and the alarm replay that follows applies
 * routing and the filter from the saved flag.
 *
 * @param callable(string): string $configd runs a configd action and returns its reply
 * @param callable(string, int): void $log a line and its syslog priority
 * @param ?string $drift wgct_watcher_reload_drift()
 * @param array{wait: array<string, bool>, absent: list<string>, nodata: list<string>} $plan wgct_watcher_plan()
 * @param callable(): array<string, string> $cache wgct_watcher_cache()
 * @param callable(): ?array<string, string> $status wgct_gateway_status()
 * @param callable(): void $pause waits WGCT_WATCHER_POLL_MS
 * @param list<string> $changed every gateway whose force_down the save changed
 * @return string 'watcher' or 'configure', the step that ran; 'failed' when the full reconfigure did not answer OK
 */
function wgct_force_down_resync(callable $configd, callable $log, ?string $drift, array $plan, callable $cache,
    callable $status, callable $pause, array $changed): string {
    $why = null;
    $unshown = $plan['nodata'];
    if ($drift !== null) {
        $why = "core changed what the watcher reload relies on ({$drift})";
    } elseif ($plan['absent'] !== []) {
        $why = implode(',', $plan['absent']) . ' has no running monitor';
    } else {
        $reply = trim($configd('wgclienttunnels watcher_reload'));
        if ($reply === 'OK') {
            $tries = intdiv(WGCT_WATCHER_CONFIRM_MS, WGCT_WATCHER_POLL_MS);
            for ($i = 0; ; $i++) {
                $pending = wgct_watcher_pending($plan['wait'], $cache());
                if ($pending === [] || $i >= $tries) {
                    break;
                }
                $pause();
            }
            if ($pending !== []) {
                $why = 'the gateway watcher did not show ' . implode(',', $pending) . ' as saved within '
                    . intdiv(WGCT_WATCHER_CONFIRM_MS, 1000) . ' s';
                $unshown = array_merge($unshown, array_filter($pending, fn (string $n): bool => $plan['wait'][$n]));
            }
        } else {
            $why = 'gateway watcher not reloaded (' . ($reply === '' ? 'no reply' : $reply) . ')';
        }
    }
    wgct_watcher_forget($configd, $log, $cache, $status, $pause, $unshown);
    if ($why === null) {
        return 'watcher';
    }
    $log("{$why}: full routing reconfigure instead", LOG_NOTICE);
    $reply = trim($configd('interface routes configure'));
    if ($reply !== 'OK') {
        $log('full routing reconfigure failed (' . ($reply === '' ? 'no reply' : $reply)
            . '): routing and the filter may not show the change for ' . implode(',', $changed), LOG_WARNING);
        return 'failed';
    }
    return 'configure';
}

/**
 * One copied internal's drift: its file unreadable, its section or command gone, or the texts it no longer holds. An
 * item with alternatives has drifted only when none holds whole, and then names each one's first problem.
 *
 * @param array $copy a WGCT_CORE_COPIES item: array{path: string, texts: list<string>, section?: string}, or
 *                    array{any: list<list<array{path: string, texts: list<string>, section?: string}>>}
 * @return ?string what drifted, null when core matches
 */
function wgct_core_copy_drift(array $copy): ?string {
    if (isset($copy['any'])) {
        $problems = [];
        foreach ($copy['any'] as $files) {
            $problem = null;
            foreach ($files as $file) {
                $problem ??= wgct_core_copy_drift($file);
            }
            if ($problem === null) {
                return null;
            }
            $problems[] = $problem;
        }
        return implode('; nor the other form: ', $problems);
    }
    $text = wgct_core_file_text($copy['path']);
    if ($text === null) {
        return "{$copy['path']} cannot be read";
    }
    $where = $copy['path'];
    if (isset($copy['section'])) {
        if (!preg_match('/^\[' . preg_quote($copy['section'], '/') . '\]\s*$(.*?)(?=^\[|\z)/ms', $text, $section)
            || !preg_match('/^command:(.*)$/m', $section[1], $command)) {
            return "{$copy['path']} has no [{$copy['section']}] command";
        }
        $text = $command[1];
        $where = "the [{$copy['section']}] command in {$copy['path']}";
    }
    $gone = array_values(array_filter($copy['texts'], fn (string $s): bool => !str_contains($text, $s)));
    /* a text spanning lines is shown on one */
    return $gone === [] ? null : "{$where} no longer holds "
        . implode(', ', array_map(fn (string $s): string => '"' . preg_replace('/\s+/', ' ', $s) . '"', $gone));
}

/**
 * @return ?string a core file's text, null when it is not a readable file
 */
function wgct_core_file_text(string $path): ?string {
    if (!is_file($path) || !is_readable($path)) {
        return null;
    }
    $text = file_get_contents($path);
    return $text === false ? null : $text;
}

/**
 * Log a contract result once per change: the drift when it first appears or changes, and the return to a match, at
 * warning and notice; each note once, at notice, when it appears and when it clears (a core downgrade that removes a
 * fix). A note an older release kept for an item this release no longer checks (its workaround retired) is dropped
 * without a line. The last result is kept in $file as JSON; an older release kept its drift lines there, one per line.
 *
 * @param array{drift: list<string>, fixed: list<string>} $result wgct_core_contract()
 * @param callable(int, string): mixed                    $log    syslog-shaped
 * @param ?list<string>                                   $items  the items checked for a fix; null: WGCT_CORE_FIXES's
 */
function wgct_core_contract_log(array $result, string $file, callable $log, ?array $items = null): void {
    $items ??= array_keys(WGCT_CORE_FIXES);
    $now = (string)json_encode($result);
    $last = (string)wgct_read_state_file($file, WGCT_STATE_MAX_BYTES);
    if ($now === $last) {
        return;
    }
    $decoded = json_decode($last, true);
    $before = is_array($decoded) && is_array($decoded['drift'] ?? null) && is_array($decoded['fixed'] ?? null)
        ? ['drift' => $decoded['drift'], 'fixed' => $decoded['fixed']]
        : ['drift' => $last === '' ? [] : explode("\n", $last), 'fixed' => []];
    if ($result['drift'] !== $before['drift']) {
        if ($result['drift'] !== []) {
            $log(LOG_WARNING, '[wgct-contract] core changed what the plugin copies: ' . implode('; ', $result['drift']));
        } else {
            $log(LOG_NOTICE, '[wgct-contract] core matches again');
        }
    }
    $added = array_values(array_diff($result['fixed'], $before['fixed']));
    if ($added !== []) {
        $log(LOG_NOTICE, '[wgct-contract] ' . implode('; ', $added));
    }
    $cleared = array_values(array_filter(array_diff($before['fixed'], $result['fixed']),
        fn (mixed $line): bool => is_string($line) && in_array(explode(': ', $line, 2)[0], $items, true)));
    if ($cleared !== []) {
        $log(LOG_NOTICE, '[wgct-contract] no longer noted (core holds the unfixed text again, or its file cannot be read): '
            . implode('; ', $cleared));
    }
    file_put_contents($file, $now);
}

/**
 * Self-tests for the pure parts of the apply. No configd, no locks; its files lie in fixture directories of its own.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_apply_selftest(): int {
    $t = ['fail' => 0, 'total' => 0];
    wgct_check($t, 'apply: empty output => (no output)', wgct_step_summary("  \n") === '(no output)');
    wgct_check($t, 'apply: OK => OK', wgct_step_summary("OK\n") === 'OK');
    wgct_check($t, 'apply: JSON output (assign-opts) => OK', wgct_step_summary('{"igc0": "igc0"}') === 'OK');
    wgct_check($t, 'apply: first line only', wgct_step_summary("Error (1)\nmore") === 'Error (1)');
    wgct_check($t, 'apply: long output cut at 120', strlen(wgct_step_summary(str_repeat('a', 200))) === 120);
    wgct_check($t, 'apply: only an exact OK passes; (no output), ERR, an Error prefix and an arbitrary message all fail',
        wgct_failed_steps([
            ['action' => 'a', 'result' => 'OK'], ['action' => 'b', 'result' => '(no output)'],
            ['action' => 'c', 'result' => 'ERR'], ['action' => 'd', 'result' => 'Error (1)'],
            ['action' => 'e', 'result' => 'unexpected widget failure'],
        ]) === ['b', 'c', 'd', 'e']);
    wgct_check($t, "apply: step_summary()'d replies feed the same rule -- OK and JSON pass, an empty reply fails",
        wgct_failed_steps([['action' => 'x', 'result' => wgct_step_summary("OK\n")]]) === []
        && wgct_failed_steps([['action' => 'x', 'result' => wgct_step_summary('{"igc0": "igc0"}')]]) === []
        && wgct_failed_steps([['action' => 'x', 'result' => wgct_step_summary('')]]) === ['x']);
    $forceDown = ['WAN_A' => false, 'tun_c' => false, 'tun_c-ipv6' => true, 'tun_a' => false];
    wgct_check($t, 'apply: replay covers our gateways plus any whose status changed during the hold',
        wgct_replay_set(['tun_c', 'tun_c-ipv6'], ['WAN_A' => 'none', 'tun_a' => 'none'], ['WAN_A' => 'down', 'tun_a' => 'none'], $forceDown)
        === ['WAN_A' => false, 'tun_c' => false, 'tun_c-ipv6' => true]);
    wgct_check($t, 'apply: no status before the lock => our gateways only',
        wgct_replay_set(['tun_c'], null, ['WAN_A' => 'down'], $forceDown) === ['tun_c' => false]);
    wgct_check($t, 'apply: a removed gateway and one missing from config are skipped',
        wgct_replay_set(['tun_gone'], ['X' => 'none'], ['X' => 'down'], $forceDown) === []);
    wgct_check($t, 'apply: nothing ours, nothing changed => no replay',
        wgct_replay_set([], ['WAN_A' => 'none'], ['WAN_A' => 'none'], $forceDown) === []);
    wgct_check($t, 'apply: a refused/failed commit leaves ours empty, but a gateway that changed meanwhile is still replayed',
        wgct_replay_set([], ['WAN_A' => 'none'], ['WAN_A' => 'down'], $forceDown) === ['WAN_A' => false]);
    $u1 = '00000000-0000-4000-8000-000000000001';
    $u2 = '00000000-0000-4000-8000-000000000002';
    wgct_check($t, 'apply: the pending record keeps only uuid entries with a time (and a mode, once written by 3.1)',
        wgct_pending_from_json([$u1 => 1700000000, 'not-a-uuid' => 1, '00000000-0000-4000-8000-000000000002' => 'soon'])
            === [$u1 => ['at' => 1700000000, 'mode' => 'first', 'mark' => 0]]);
    wgct_check($t, 'apply: a malformed pending record reads as nothing pending',
        wgct_pending_from_json('garbage') === [] && wgct_pending_from_json(null) === []);
    wgct_check($t, 'apply: dry flag -- absent, empty, "0", 0 and false all mean real',
        wgct_dry_flag(null) === false && wgct_dry_flag('') === false && wgct_dry_flag('0') === false
        && wgct_dry_flag(0) === false && wgct_dry_flag(false) === false);
    wgct_check($t, 'apply: dry flag -- "1", 1 and true all mean dry',
        wgct_dry_flag('1') === true && wgct_dry_flag(1) === true && wgct_dry_flag(true) === true);
    wgct_check($t, 'apply: dry flag -- anything else (a stray float, string, array) is refused, not defaulted',
        wgct_dry_flag('yes') === null && wgct_dry_flag(2) === null && wgct_dry_flag(1.0) === null && wgct_dry_flag([]) === null);

    /* step lists: Create routes the endpoint before the device first sends; Remove registers after the destroy */
    $actions = fn (array $steps): array => array_map(fn (array $s): string => trim($s[0] . ' ' . implode(' ', $s[1])), $steps);
    wgct_check($t, 'apply: Create runs template reload, routes, wireguard configure, registration, assign-opts, routes, filter reload',
        $actions(WGCT_CREATE_APPLY_STEPS) === [
            'template reload OPNsense/Wireguard', 'interface routes configure', 'wireguard configure', 'interface invoke registration',
            '!interface list assign-opts', 'interface routes configure', 'filter reload',
        ]);
    $create = $actions(WGCT_CREATE_APPLY_STEPS);
    wgct_check($t, 'apply: Create installs the endpoint route before wireguard configure first starts the device',
        array_search('interface routes configure', $create, true) < array_search('wireguard configure', $create, true));
    wgct_check($t, 'apply: Remove keeps its order -- wireguard configure destroys the device before registration',
        $actions(WGCT_REMOVE_APPLY_STEPS) === [
            'template reload OPNsense/Wireguard', 'wireguard configure', 'interface invoke registration',
            '!interface list assign-opts', 'interface routes configure', 'filter reload',
        ]);
    wgct_check($t, 'apply: Rebind routes the new endpoint, then restarts the instance so it handshakes on that route',
        wgct_rebind_apply_steps($u1) === [['interface routes configure', []], ['wireguard restart', [$u1]]]);

    /* core reads anything but a lower-case v4 uuid as a CARP vhid and acts on every instance;
     * $v4 carries hex letters, so its upper-case form really differs */
    $v4 = 'a0000000-0000-4000-8000-00000000000b';
    wgct_check($t, 'apply: a WireGuard restart of a lower-case v4 instance uuid is issued',
        wgct_step_refusal('wireguard restart', [$u1]) === null && wgct_step_refusal('wireguard restart', [$v4]) === null);
    wgct_check($t, 'apply: an upper-case, v1, bad-variant or non-uuid id, or two parameters, is refused and counts as a failed step',
        wgct_step_refusal('wireguard restart', [strtoupper($v4)]) !== null
        && wgct_step_refusal('wireguard restart', ['00000000-0000-1000-8000-000000000001']) !== null
        && wgct_step_refusal('wireguard restart', ['00000000-0000-4000-7000-000000000001']) !== null
        && wgct_step_refusal('wireguard restart', ['1']) !== null
        && wgct_step_refusal('wireguard restart', [$u1, $u1]) !== null
        && wgct_step_refusal('wireguard stop', ['vhid1']) !== null
        && wgct_failed_steps([['action' => 'x', 'result' => (string)wgct_step_refusal('wireguard restart', ['1'])]]) === ['x']);
    wgct_check($t, 'apply: steps without parameters, and other actions, are never refused',
        wgct_step_refusal('wireguard configure', []) === null && wgct_step_refusal('interface routes configure', []) === null
        && wgct_step_refusal('wgclienttunnels replay_alarm', ['a,b']) === null);

    /* apply modes: tunnel is the re-run and Edit's full apply */
    wgct_check($t, 'apply: modes -- first is Create\'s steps, tunnel adds wireguard restart <uuid>, routes and peer reread the WireGuard files, filter is one step',
        wgct_apply_mode_steps('first', $u1) === WGCT_CREATE_APPLY_STEPS
        && wgct_apply_mode_steps('tunnel', $u1) === array_merge(WGCT_CREATE_APPLY_STEPS, [['wireguard restart', [$u1]]])
        && wgct_apply_mode_steps('routes', $u1) === [['template reload', ['OPNsense/Wireguard']], ['wireguard configure', [$u1]], ['interface routes configure', []]]
        && wgct_apply_mode_steps('peer', $u1) === [['template reload', ['OPNsense/Wireguard']], ['wireguard configure', [$u1]], ['filter reload', []]]
        && wgct_apply_mode_steps('filter', $u1) === [['filter reload', []]]);
    wgct_check($t, 'apply: peer and routes configure the tunnel\'s own instance alone, a uuid core reads as one instance (never the all-instance walk)',
        wgct_apply_mode_steps('peer', $u1)[1] === ['wireguard configure', [$u1]] && wgct_step_refusal('wireguard configure', [$u1]) === null
        && wgct_apply_mode_steps('routes', $u1)[1] === ['wireguard configure', [$u1]]);
    $refusedMode = false;
    try {
        wgct_apply_mode_steps('none', $u1);
    } catch (\InvalidArgumentException) {
        $refusedMode = true;
    }
    wgct_check($t, 'apply: only filter runs without the gateway lock (peer holds it: wireguard configure can reload an interface); none and an unknown mode have no steps',
        wgct_apply_mode_locks('first') && wgct_apply_mode_locks('tunnel') && wgct_apply_mode_locks('routes')
        && wgct_apply_mode_locks('peer')
        && !wgct_apply_mode_locks('filter') && !wgct_apply_mode_locks('none') && $refusedMode);
    wgct_check($t, 'apply: first, tunnel and routes replay the tunnel\'s own gateways; peer replays only what changed during its hold; filter and none take no lock and replay nothing',
        wgct_apply_mode_replays('first') && wgct_apply_mode_replays('tunnel') && wgct_apply_mode_replays('routes')
        && !wgct_apply_mode_replays('peer') && !wgct_apply_mode_replays('filter') && !wgct_apply_mode_replays('none'));

    /* apply-pending: each complete mode is its outcome; a saved Remove forgets the record */
    $sentinelSteps = [['interface loopback configure', []], ['interface routes configure', []]];
    wgct_check($t, 'apply: pending outcome -- each mode\'s complete step list for the instance, with every step OK, is that mode',
        wgct_pending_outcome(WGCT_CREATE_APPLY_STEPS, [], $u1) === 'first'
        && wgct_pending_outcome(wgct_apply_mode_steps('tunnel', $u1), [], $u1) === 'tunnel'
        && wgct_pending_outcome(wgct_apply_mode_steps('routes', $u1), [], $u1) === 'routes'
        && wgct_pending_outcome(wgct_apply_mode_steps('peer', $u1), [], $u1) === 'peer'
        && wgct_pending_outcome(wgct_apply_mode_steps('filter', $u1), [], $u1) === 'filter');
    wgct_check($t, 'apply: pending outcome -- another instance\'s step list is no mode of this one',
        wgct_pending_outcome(wgct_apply_mode_steps('peer', $u2), [], $u1) === null
        && wgct_pending_outcome(wgct_apply_mode_steps('routes', $u2), [], $u1) === null
        && wgct_pending_outcome(wgct_apply_mode_steps('tunnel', $u2), [], $u1) === null);
    wgct_check($t, 'apply: pending outcome -- none for a failed step, a Rebind, a Sentinel apply or a partial list',
        wgct_pending_outcome(WGCT_CREATE_APPLY_STEPS, ['wireguard configure'], $u1) === null
        && wgct_pending_outcome(wgct_apply_mode_steps('tunnel', $u1), ['wireguard restart ' . $u1], $u1) === null
        && wgct_pending_outcome(wgct_apply_mode_steps('filter', $u1), ['filter reload'], $u1) === null
        && wgct_pending_outcome(wgct_rebind_apply_steps($u1), [], $u1) === null
        && wgct_pending_outcome($sentinelSteps, [], $u1) === null
        && wgct_pending_outcome(array_slice(WGCT_CREATE_APPLY_STEPS, 1), [], $u1) === null);
    wgct_check($t, 'apply: a saved Remove forgets the record even when its apply failed (the instance is gone from config)',
        wgct_pending_outcome(WGCT_REMOVE_APPLY_STEPS, ['filter reload'], $u1) === 'forget');
    wgct_check($t, 'apply: an Edit runs the stronger of its own mode and the one its pending record still needs, as the Apply button would run it',
        wgct_edit_apply_mode('peer', null) === 'peer'
        && wgct_edit_apply_mode('peer', 'routes') === 'routes'
        && wgct_edit_apply_mode('filter', 'peer') === 'peer'
        && wgct_edit_apply_mode('routes', 'peer') === 'routes'
        && wgct_edit_apply_mode('peer', 'first') === 'tunnel'
        && wgct_edit_apply_mode('tunnel', 'filter') === 'tunnel'
        && wgct_edit_apply_mode('filter', 'filter') === 'filter');
    wgct_check($t, 'apply: an Edit that changes nothing runs nothing, whatever its pending record needs (the Apply button runs that)',
        wgct_edit_apply_mode('none', 'routes') === 'none' && wgct_edit_apply_mode('none', null) === 'none');
    $rec = wgct_pending_mark([], $u1, 'filter', 100, 1);
    wgct_check($t, 'apply: pending mark -- the stronger of the recorded and the new mode is kept, with the new time and mark',
        $rec === [$u1 => ['at' => 100, 'mode' => 'filter', 'mark' => 1]]
        && wgct_pending_mark($rec, $u1, 'tunnel', 200, 2) === [$u1 => ['at' => 200, 'mode' => 'tunnel', 'mark' => 2]]
        && wgct_pending_mark(wgct_pending_mark($rec, $u1, 'tunnel', 200, 2), $u1, 'routes', 300, 3) === [$u1 => ['at' => 300, 'mode' => 'tunnel', 'mark' => 3]]);
    $routes = wgct_pending_mark([], $u1, 'routes', 100, 1);
    $seen = $routes[$u1];
    $tunnelRec = wgct_pending_mark([], $u1, 'tunnel', 1, 1);
    $firstRec = wgct_pending_mark([], $u1, 'first', 1, 1);
    wgct_check($t, 'apply: pending settle -- a complete mode at least as strong as the record it began against clears it; a weaker one keeps it',
        wgct_pending_settle($routes, $u1, 'filter', $seen) === $routes
        && wgct_pending_settle($routes, $u1, 'routes', $seen) === []
        && wgct_pending_settle($routes, $u1, 'tunnel', $seen) === []
        && wgct_pending_settle($tunnelRec, $u1, 'first', $tunnelRec[$u1]) !== []
        && wgct_pending_settle($firstRec, $u1, 'first', $firstRec[$u1]) === []
        && wgct_pending_settle($tunnelRec, $u1, 'forget', null) === []
        && wgct_pending_settle([], $u1, 'tunnel', null) === []);
    $peerRec = wgct_pending_mark([], $u1, 'peer', 1, 1);
    wgct_check($t, 'apply: pending settle -- a recorded peer is settled by a complete routes and kept by filter',
        wgct_pending_settle($peerRec, $u1, 'routes', $peerRec[$u1]) === []
        && wgct_pending_settle($peerRec, $u1, 'peer', $peerRec[$u1]) === []
        && wgct_pending_settle($peerRec, $u1, 'filter', $peerRec[$u1]) === $peerRec);
    $ladder = true;
    for ($i = 1; $i < count(WGCT_APPLY_MODES); $i++) {
        $stronger = array_column(wgct_apply_mode_steps(WGCT_APPLY_MODES[$i], $u1), 0);
        foreach (array_column(wgct_apply_mode_steps(WGCT_APPLY_MODES[$i - 1], $u1), 0) as $action) {
            $covered = in_array($action, $stronger, true)
                || ($action === 'filter reload' && in_array('interface routes configure', $stronger, true));
            $ladder = $ladder && $covered;
        }
    }
    wgct_check($t, 'apply: ladder -- every action of a mode is in the next stronger mode (a filter reload counts as covered by interface routes configure)',
        WGCT_APPLY_MODES === ['filter', 'peer', 'routes', 'first', 'tunnel'] && $ladder);
    $remarked = wgct_pending_mark(wgct_pending_mark([], $u1, 'tunnel', 100, 1), $u1, 'filter', 100, 2);
    wgct_check($t, 'apply: pending settle -- a record re-marked (or first marked) while the apply ran is kept, even by a stronger complete apply',
        wgct_pending_settle($remarked, $u1, 'tunnel', ['at' => 100, 'mode' => 'tunnel', 'mark' => 1]) === $remarked
        && wgct_pending_settle($remarked, $u1, 'tunnel', null) === $remarked);
    $saved = wgct_result(['ok' => true, 'saved' => true, 'uuid' => $u1]);
    $failedMark = wgct_mark_after_save($saved, function (): void { throw new \RuntimeException('disk full'); });
    wgct_check($t, 'apply: a mark that fails after the save is noted in the result (saved stays true), never thrown',
        $failedMark['saved'] === true && $failedMark['ok'] === true && str_contains($failedMark['errors']['pending'] ?? '', 'disk full')
        && wgct_mark_after_save($saved, function (): void {}) === $saved);
    $failedForget = wgct_forget_after_save($saved, function (): void { throw new \RuntimeException('still held'); });
    wgct_check($t, 'apply: a pending record that cannot be dropped after the save is noted in the result, never thrown, so the apply still runs',
        $failedForget['saved'] === true && $failedForget['ok'] === true && str_contains($failedForget['errors']['pending'] ?? '', 'still held')
        && wgct_forget_after_save($saved, function (): void {}) === $saved);
    $throws = function (): void { throw new \RuntimeException('not created'); };
    $runs = 0;
    $counted = function () use (&$runs): void { $runs++; };
    $seenRec = ['at' => 1, 'mode' => 'filter', 'mark' => 1];
    $unsettled = wgct_settle_after_apply($saved, 'filter', $seenRec, $throws);
    wgct_check($t, 'apply: a settle that fails after the apply is noted in the result, never thrown: the notices and the steps stay',
        $unsettled['saved'] === true && $unsettled['ok'] === true && str_contains($unsettled['errors']['pending'] ?? '', 'not created')
        && str_contains($unsettled['errors']['pending'] ?? '', 'Apply on its row')
        && str_contains(wgct_settle_after_apply($saved, 'forget', null, $throws)['errors']['pending'] ?? '', 'not created'));
    $filtered = ['steps' => [['filter reload', []]], 'apply' => [['action' => 'filter reload', 'result' => 'OK']]] + $saved;
    $ended = wgct_apply_result($filtered, $seenRec, WGCT_APPLY_ADVICE, $throws);
    wgct_check($t, 'apply: the end of every saved action: a settle that fails is noted beside the steps it ran, never thrown',
        $ended['apply'] === $filtered['apply'] && $ended['saved'] === true && str_contains($ended['errors']['pending'] ?? '', 'not created')
        && !isset($ended['errors']['apply']));
    $settledWith = [];
    $recorder = function (string $uuid, string $outcome, ?array $seen) use (&$settledWith): void { $settledWith[] = [$uuid, $outcome, $seen]; };
    $failedStep = wgct_apply_result(['apply' => [['action' => 'filter reload', 'result' => 'Execute error']]] + $filtered, $seenRec, WGCT_APPLY_ADVICE, $recorder);
    wgct_check($t, 'apply: a failed step is named with the advice and settles nothing; a complete apply settles its mode against the record it began with',
        ($failedStep['errors']['apply'] ?? '') === 'saved, but these apply steps failed: filter reload; ' . WGCT_APPLY_ADVICE && $settledWith === []
        && wgct_apply_result($filtered, $seenRec, WGCT_APPLY_ADVICE, $recorder) === $filtered && $settledWith === [[$u1, 'filter', $seenRec]]);

    /* what a save of the rule boxes says once the filter has been reloaded */
    $inState = fn (string $pins, string $inner): array => [['type' => 'wan_pins', 'state' => $pins], ['type' => 'inner_source', 'state' => $inner]];
    $says = fn (array $rows, array $types, ?array $pf, bool $repaired = true): ?string => wgct_rules_unloaded($rows, $types, $pf, $repaired);
    $lines = ['block drop all'];
    wgct_check($t, 'rules: a saved type pf does not hold after the reload => said, with the plugin\'s own next reload',
        $says($inState('pending', 'log'), ['wan_pins'], $lines)
            === 'saved, but pf does not hold the new rules yet; the plugin asks for another reload by itself');
    wgct_check($t, 'rules: every saved type is as it should be => nothing said, also when the type the save did not touch is pending',
        $says($inState('blocking', 'none'), ['wan_pins', 'inner_source'], $lines) === null && $says($inState('blocking', 'pending'), ['wan_pins'], $lines) === null
        && $says($inState('pending', 'pending'), [], $lines) === null);
    $left = $says($inState('pending', 'none'), ['wan_pins'], $lines, false);
    wgct_check($t, 'rules: a rule that should be gone while the plugin has none of its own to ask a reload for => what to do, and no promise',
        $left !== null && str_contains($left, 'Firewall: Rules') && !str_contains($left, 'by itself'));
    $off = $says($inState('pending', 'pending'), ['wan_pins'], []);
    wgct_check($t, 'rules: packet filtering turned off => said, as no reload can load a rule then', $off !== null && str_contains($off, 'packet filtering is turned off')
        && !str_contains($off, 'by itself') && $says($inState('none', 'none'), ['wan_pins'], []) === null);
    $unread = $says($inState('unknown', 'unknown'), ['inner_source'], null);
    wgct_check($t, 'rules: pf could not be read => not known whether the rules are loaded, and no claim that they are not',
        $unread !== null && str_contains($unread, 'could not be read') && !str_contains($unread, 'does not hold'));
    wgct_check($t, 'rules: the rows join a result; a failure to read them after a save is noted and the result stays, before a save it fails the command',
        wgct_with_rule_rows($saved, fn (): array => $inState('log', 'log'))['rules'] === $inState('log', 'log')
        && wgct_with_rule_rows(['ok' => false] + $saved, $throws)['rules'] === []
        && str_contains(wgct_with_rule_rows($saved, $throws)['errors']['rules'] ?? '', 'not created')
        && (function () use ($saved, $throws): bool {
            try {
                wgct_with_rule_rows(['saved' => false] + $saved, $throws);
                return false;
            } catch (\RuntimeException $e) {
                return true;
            }
        })());
    wgct_check($t, 'apply: what a failed drop or mark already said of the record is kept when the settle fails too',
        wgct_settle_after_apply($failedForget, 'filter', $seenRec, $throws)['errors'] === $failedForget['errors']);
    $noop = wgct_settle_after_apply($saved, null, $seenRec, $throws) === $saved && wgct_settle_after_apply($saved, 'filter', null, $throws) === $saved
        && wgct_settle_after_apply(['uuid' => ''] + $saved, 'forget', null, $throws) === ['uuid' => ''] + $saved;
    wgct_check($t, 'apply: settled only for an instance, with an outcome, and a mode only against a record that was there when the apply began',
        $noop && wgct_settle_after_apply($saved, 'filter', $seenRec, $counted) === $saved
        && wgct_settle_after_apply($saved, 'forget', null, $counted) === $saved && $runs === 2);
    wgct_check($t, 'apply: the Apply button re-runs the recorded mode; Create\'s first apply and no record re-run as the tunnel apply',
        wgct_rerun_mode('filter') === 'filter' && wgct_rerun_mode('routes') === 'routes'
        && wgct_rerun_mode('first') === 'tunnel' && wgct_rerun_mode('tunnel') === 'tunnel' && wgct_rerun_mode(null) === 'tunnel');
    wgct_check($t, 'apply: under an interface MTU override peer, routes and first run as tunnel; filter and tunnel are unchanged',
        wgct_mtu_safe_mode('peer', true) === 'tunnel' && wgct_mtu_safe_mode('routes', true) === 'tunnel'
        && wgct_mtu_safe_mode('first', true) === 'tunnel' && wgct_mtu_safe_mode('filter', true) === 'filter'
        && wgct_mtu_safe_mode('tunnel', true) === 'tunnel');
    wgct_check($t, 'apply: without the override every mode is its own',
        wgct_mtu_safe_mode('peer', false) === 'peer' && wgct_mtu_safe_mode('routes', false) === 'routes'
        && wgct_mtu_safe_mode('first', false) === 'first' && wgct_mtu_safe_mode('filter', false) === 'filter');
    wgct_check($t, 'apply: the override is an interface MTU differing from a set instance MTU; an unset one on either side is none',
        wgct_mtu_overrides_instance('1420', '1300') && !wgct_mtu_overrides_instance('1300', '1300')
        && !wgct_mtu_overrides_instance('', '1300') && !wgct_mtu_overrides_instance('1420', ''));
    /* `tunnel.php apply UUID` hands on no MODE (null); `apply UUID ''` hands on an empty one */
    $emptyMode = null;
    try {
        wgct_apply_mode_steps('', $u1);
    } catch (\InvalidArgumentException $e) {
        $emptyMode = $e->getMessage();
    }
    wgct_check($t, 'apply: an absent MODE takes the mode the pending record still needs; an empty MODE is refused as no apply mode, before anything runs',
        wgct_apply_mode_steps(wgct_rerun_mode(null), $u1) === wgct_apply_mode_steps('tunnel', $u1)
        && wgct_apply_mode_steps(wgct_rerun_mode('filter'), $u1) === [['filter reload', []]]
        && $emptyMode === 'not an apply mode:  (filter, peer, routes, first, tunnel)');
    wgct_check($t, 'apply: pending file -- a 3.0 bare time reads as Create\'s (first); a malformed mode or uuid reads as nothing',
        wgct_pending_from_json([$u1 => 7]) === [$u1 => ['at' => 7, 'mode' => 'first', 'mark' => 0]]
        && wgct_pending_from_json([$u1 => ['at' => 7, 'mode' => 'routes', 'mark' => 5]]) === [$u1 => ['at' => 7, 'mode' => 'routes', 'mark' => 5]]
        && wgct_pending_from_json([$u1 => ['at' => 7, 'mode' => 'none']]) === []
        && wgct_pending_from_json([$u1 => ['at' => '7', 'mode' => 'filter']]) === []
        && wgct_pending_from_json(['x' => 7]) === [] && wgct_pending_from_json('x') === []);
    wgct_check($t, 'apply: the pending record lives in /var/db/wgclienttunnels (survives a reboot)',
        WGCT_APPLY_PENDING_FILE === '/var/db/wgclienttunnels/apply_pending.json');

    /* the failure footer, per command */
    $createFooter = wgct_failure_footer('create', $u1);
    wgct_check($t, 'apply: create footer names `tunnel.php apply <uuid>` when the uuid is known',
        str_contains($createFooter, "`tunnel.php apply {$u1}`") && str_contains($createFooter, 'tunnel.php status'));
    wgct_check($t, 'apply: create footer without a uuid says where to find it',
        str_contains(wgct_failure_footer('create', ''), '`tunnel.php apply UUID`')
        && str_contains(wgct_failure_footer('create', ''), 'tunnel.php list'));
    wgct_check($t, 'apply: apply footer names `tunnel.php apply <uuid>` again',
        str_contains(wgct_failure_footer('apply', $u1), "`tunnel.php apply {$u1}` again"));
    wgct_check($t, 'apply: edit footer names `tunnel.php apply <uuid>` and status',
        str_contains(wgct_failure_footer('edit', $u1), "`tunnel.php apply {$u1}`")
        && str_contains(wgct_failure_footer('edit', $u1), '`tunnel.php status`'));
    $others = array_map(fn (string $c): string => wgct_failure_footer($c, $u1), ['remove', 'rebind', 'adopt', 'stop-managing', 'ensure-sentinel']);
    wgct_check($t, 'apply: remove, rebind, adopt, stop-managing and ensure-sentinel footers point to status and the list, never to apply',
        array_filter($others, fn (string $f): bool => str_contains($f, 'tunnel.php apply') || !str_contains($f, '`tunnel.php status`')
            || !str_contains($f, '`tunnel.php list`')) === []);
    wgct_check($t, 'apply: commands that never save get no footer',
        wgct_failure_footer('list', '') === '' && wgct_failure_footer('status', '') === ''
        && wgct_failure_footer('reconcile', '') === '' && wgct_failure_footer('measure-mtu', '') === '');

    /* the route hand-off: core's claim where this core has it, else the todo files (tests/wgct_state.sh writes those) */
    $claimed = [];
    $claim = function (string $network) use (&$claimed): void {
        $claimed[] = $network;
    };
    $refusedTodos = function (array $todos) use ($claim, &$claimed): string {
        $claimed = [];
        try {
            wgct_write_route_todos($todos, $claim);
        } catch (\RuntimeException $e) {
            return $e->getMessage() . ($claimed === [] ? '' : ' after a claim');
        }
        return '';
    };
    $todos = [$u1 => '203.0.113.9/32', wgct_route_todo_key($u1, '2001:db8::9') => '2001:db8::9/128'];
    $todoFiles = glob('/tmp/delete_route_*.todo');
    wgct_write_route_todos($todos, $claim);
    wgct_check($t, 'route hand-off: each network is claimed once core has claim, and no todo file is written',
        $claimed === ['203.0.113.9/32', '2001:db8::9/128'] && glob('/tmp/delete_route_*.todo') === $todoFiles);
    wgct_write_route_todos($todos, $claim);
    wgct_check($t, 'route hand-off: the same todos again are claimed again, with no exception', count($claimed) === 4);
    wgct_check($t, 'route hand-off: a key that is not a route uuid is refused before anything is claimed',
        $refusedTodos([$u1 => '203.0.113.9/32', 'x' => '203.0.113.10/32']) === 'not a route uuid: x');
    wgct_check($t, 'route hand-off: a network without a prefix length is refused before anything is claimed',
        $refusedTodos([$u1 => '203.0.113.9/32', wgct_route_todo_key($u1, 'b') => '203.0.113.10'])
            === 'not a network with a prefix length: 203.0.113.10');
    $staticRoute = is_file(WGCT_CORE_STATIC_ROUTE) ? (string)file_get_contents(WGCT_CORE_STATIC_ROUTE) : '';
    wgct_check($t, "route hand-off: core's claim is used exactly when this core has it",
        (wgct_core_route_claim() !== null) === str_contains($staticRoute, 'public static function claim('));

    /* the core contract, against this core's own files and copies of them in a fixture */
    $dir = wgct_selftest_dir('apply-contract');
    file_put_contents("{$dir}/new.a", "one two\n");
    file_put_contents("{$dir}/new.b", "three\n");
    $either = fn (string $second): array => ['any' => [
        [['path' => "{$dir}/old", 'texts' => ['zero']]],
        [['path' => "{$dir}/new.a", 'texts' => ['one', 'two']], ['path' => "{$dir}/new.b", 'texts' => [$second]]],
    ]];
    wgct_check($t, 'contract: an item with alternatives has no drift when one holds whole, and names both when none does',
        wgct_core_copy_drift($either('three')) === null
        && wgct_core_copy_drift($either('four'))
            === "{$dir}/old cannot be read; nor the other form: {$dir}/new.b no longer holds \"four\"");
    wgct_check($t, 'contract: this core has no drift', (wgct_core_contract()['drift'] ?? null) === []);
    /* $copy(path, search, replace): a copy of core's file at path with search replaced, by its path */
    $copies = 0;
    $copy = function (string $path, string $search, string $replace) use ($dir, &$copies): string {
        $copies++;
        $to = "{$dir}/copy.{$copies}";
        file_put_contents($to, str_replace($search, $replace, (string)file_get_contents($path)));
        return $to;
    };
    $drift = fn (array $copied): ?array => wgct_core_contract($copied, [])['drift'] ?? null;
    $alarm = WGCT_CORE_COPIES['routes_alarm'];
    $actions = (string)file_get_contents($alarm['path']);
    /* the lock gone from [routes.alarm]'s command, yet still in the file: another section's command holds it */
    $noLock = preg_replace('/^(\[routes\.alarm\]\s*\ncommand:[^\n]*?)' . preg_quote(WGCT_GATEWAY_LOCK_FILE, '/') . '/m',
        '$1/var/run/other.lock', $actions, -1, $replaced) . "\n[routes.elsewhere]\ncommand:/usr/local/bin/flock " . WGCT_GATEWAY_LOCK_FILE . " true\n";
    file_put_contents("{$dir}/nolock.conf", $noLock);
    $lockDrift = $drift(['routes_alarm' => ['path' => "{$dir}/nolock.conf"] + $alarm]);
    /* the section renamed: its command, lock and all, is still in the file */
    $sectionDrift = $drift(['routes_alarm' => ['path' => $copy($alarm['path'], '[routes.alarm]', '[routes.alarm_retired]')] + $alarm]);
    wgct_check($t, 'contract: routes_alarm drift is named when the lock or the command leaves its section',
        $replaced === 1 && $lockDrift === ["routes_alarm: the [routes.alarm] command in {$dir}/nolock.conf no longer holds \"" . WGCT_GATEWAY_LOCK_FILE . '"']
        && $sectionDrift !== null && count($sectionDrift) === 1 && str_starts_with($sectionDrift[0], 'routes_alarm: ')
        && str_ends_with($sectionDrift[0], ' has no [routes.alarm] command'));
    /* $held(item): the index of the alternative this core holds (0 for an item without alternatives) and its files */
    $held = function (string $item): array {
        $alternatives = WGCT_CORE_COPIES[$item]['any'] ?? [[WGCT_CORE_COPIES[$item]]];
        foreach ($alternatives as $a => $files) {
            if (array_filter($files, fn (array $f): bool => wgct_core_copy_drift($f) !== null) === []) {
                return [$a, $files];
            }
        }
        return [0, $alternatives[0]];
    };
    /* $with(item, file index, path): the item, its held alternative's file read from path instead */
    $with = function (string $item, int $file, string $path) use ($held): array {
        $entry = WGCT_CORE_COPIES[$item];
        if (!isset($entry['any'])) {
            return ['path' => $path] + $entry;
        }
        $entry['any'][$held($item)[0]][$file]['path'] = $path;
        return $entry;
    };
    /* $names(drift, item, path, text): one line, the item's, which says that path no longer holds text */
    $names = fn (?array $gone, string $item, string $path, string $text): bool => $gone !== null && count($gone) === 1
        && str_starts_with($gone[0], "{$item}: ")
        && str_contains($gone[0], "{$path} no longer holds \"" . preg_replace('/\s+/', ' ', $text) . '"');
    foreach (array_keys(WGCT_CORE_COPIES) as $item) {
        $named = true;
        foreach ($held($item)[1] as $i => $file) {
            foreach ($file['texts'] as $text) {
                $blanked = $copy($file['path'], $text, '');
                $named = $named && $names($drift([$item => $with($item, $i, $blanked)]), $item, $blanked, $text);
            }
        }
        wgct_check($t, "contract: {$item} drift is named when its text is gone", $named);
    }
    /* a force_down save: the watcher reload and its confirmation, and the full reconfigure whenever the watcher
     * cannot be told or does not show the change */
    /* $resync(...): the step, the configd actions run, the lines logged as [priority, line] and the number of waits.
     * A line logged without a priority is recorded with -1, which no expected line carries. */
    $resync = function (array $replies, ?string $pinDrift, array $changes, array $caches, array $absent = [], array $nodata = []): array {
        $ran = [];
        $lines = [];
        $pauses = 0;
        $reads = 0;
        $step = wgct_force_down_resync(function (string $action) use (&$ran, $replies): string {
            $ran[] = $action;
            return $replies[$action] ?? '';
        }, function (string $line, int $priority = -1) use (&$lines): void {
            $lines[] = [$priority, $line];
        }, $pinDrift, ['wait' => $changes, 'absent' => $absent, 'nodata' => $nodata], function () use (&$reads, $caches): array {
            $seen = $caches[min($reads, count($caches) - 1)];
            $reads++;
            return $seen;
        }, fn (): array => ['WAN_A' => 'none', 'tun_a' => 'force_down'], function () use (&$pauses): void {
            $pauses++;
        }, array_merge(array_map('strval', array_keys($changes)), $absent));
        return [$step, $ran, $lines, $pauses];
    };
    $hold = ['tun_a' => true];
    $okReply = ['wgclienttunnels watcher_reload' => "OK\n", 'interface routes configure' => "OK\n"];
    $shown = ['WAN_A' => 'none', 'tun_a' => 'force_down'];
    $stale = ['WAN_A' => 'none', 'tun_a' => 'down'];
    wgct_check($t, 'force_down resync: the watcher reload alone once its record shows the hold, with no line; it is waited for',
        $resync($okReply, null, $hold, [$shown]) === ['watcher', ['wgclienttunnels watcher_reload'], [], 0]
        && $resync($okReply, null, $hold, [$stale, $stale, $shown]) === ['watcher', ['wgclienttunnels watcher_reload'], [], 2]);
    wgct_check($t, 'force_down resync: a release is shown once the record no longer says force_down; several changes need every one shown',
        $resync($okReply, null, ['tun_a' => false], [$shown, $stale]) === ['watcher', ['wgclienttunnels watcher_reload'], [], 1]
        && wgct_watcher_pending(['tun_a' => true, 'tun_b' => false], ['tun_a' => 'force_down', 'tun_b' => 'force_down']) === ['tun_b']
        && wgct_watcher_pending(['tun_a' => true, 'tun_b' => false], ['tun_a' => 'force_down', 'tun_b' => 'loss']) === []
        && wgct_watcher_pending(['tun_a' => true], []) === ['tun_a'] && wgct_watcher_pending([], $stale) === []);
    $rows = ['tun_a' => ['monitor_disable' => false], 'tun_a-ipv6' => ['monitor_disable' => true],
             'tun_b' => ['monitor_disable' => false], 'tun_c' => ['monitor_disable' => false]];
    wgct_check($t, 'force_down resync: only a gateway whose monitor has data is waited for; one with monitoring off or a silent '
        . 'monitor (its sends fail, as on a link that is down) is not; one no dpinger answers for is absent',
        wgct_watcher_plan(['tun_a' => true, 'tun_a-ipv6' => true, 'tun_b' => false, 'tun_c' => true, 'gone' => false], $rows,
            ['tun_a' => 'data', 'tun_a-ipv6' => 'absent', 'tun_b' => 'silent', 'tun_c' => 'absent'])
            === ['wait' => ['tun_a' => true], 'absent' => ['tun_c', 'gone'], 'nodata' => ['tun_a-ipv6', 'tun_c']]
        && wgct_watcher_plan(['tun_a' => true], $rows, []) === ['wait' => [], 'absent' => ['tun_a'], 'nodata' => ['tun_a']]
        && wgct_watcher_plan(['tun_a' => true], $rows, ['tun_a' => 'silent']) === ['wait' => [], 'absent' => [], 'nodata' => ['tun_a']]
        && wgct_monitor_state("tun_a 21345 1022 0\n") === 'data' && wgct_monitor_state("tun_a 0 0 100\n") === 'data'
        && wgct_monitor_state("tun_a 0 0 0\n") === 'silent' && wgct_monitor_state(null) === 'absent');
    wgct_check($t, 'force_down resync: with nothing to wait for (a silent monitor, monitoring off) the save is in step as soon '
        . 'as the watcher is told, with no wait',
        $resync($okReply, null, [], [[]]) === ['watcher', ['wgclienttunnels watcher_reload'], [], 0]);
    wgct_check($t, 'force_down resync: a changed gateway no dpinger answers for: the full reconfigure at once, naming it at '
        . 'notice, the watcher never signalled or waited for',
        $resync($okReply, null, $hold, [$shown], ['tun_c', 'tun_d']) === ['configure', ['interface routes configure'],
            [[LOG_NOTICE, 'tun_c,tun_d has no running monitor: full routing reconfigure instead']], 0]);
    /* the record still has the held gateway as up, its monitor gone before it read any loss: core takes the record over the
     * saved flag, so the gateway groups would keep the gateway until the watcher is restarted. The records: before the
     * restart (the wait's, the look at it), the old file once more, none yet, the first round ("down"), the second */
    $up = ['WAN_A' => 'none', 'tun_a' => 'none'];
    $rounds = [$up, $up, $up, [], ['WAN_A' => 'down'], ['WAN_A' => 'none']];
    $restart = 'service restart dpinger :watcher:';
    $restarted = [LOG_NOTICE, "core's gateway watcher still has tun_a as up: it is restarted, so the gateway groups leave tun_a"];
    $kept = intdiv(WGCT_WATCHER_ALARM_MS, WGCT_WATCHER_POLL_MS);
    wgct_check($t, 'force_down resync: a hold of a gateway with a silent monitor that the watcher has as up: the watcher is restarted '
        . 'and waited for until it has read every gateway twice, and a moment more, so core drops the alarm the restart raises',
        WGCT_WATCHER_ALARM_MS === 2000
        && $resync($okReply, null, [], $rounds, [], ['tun_a']) === ['watcher', ['wgclienttunnels watcher_reload', $restart], [$restarted], 3 + $kept]
        && $resync($okReply, null, [], [$stale], [], ['tun_a']) === ['watcher', ['wgclienttunnels watcher_reload'], [], 0]);
    wgct_check($t, 'force_down resync: one no dpinger answers for: the watcher is restarted before the full reconfigure, which restarts '
        . 'every monitor, so the other gateways are in its record by then',
        $resync($okReply, null, [], array_slice($rounds, 1), ['tun_a'], ['tun_a']) === ['configure', [$restart, 'interface routes configure'],
            [$restarted, [LOG_NOTICE, 'tun_a has no running monitor: full routing reconfigure instead']], 3 + $kept]);
    $slow = intdiv(WGCT_WATCHER_RESTART_MS, WGCT_WATCHER_POLL_MS);
    wgct_check($t, 'force_down resync: a watcher that does not come back within 20 s of its restart is one warning, and the hold goes on',
        WGCT_WATCHER_RESTART_MS === 20000
        && $resync($okReply, null, [], [$up], [], ['tun_a']) === ['watcher', ['wgclienttunnels watcher_reload', $restart], [$restarted,
            [LOG_WARNING, "core's gateway watcher did not record every gateway within 20 s of its restart: the gateway groups may keep tun_a"]],
            $slow + $kept]);
    $tries = intdiv(WGCT_WATCHER_CONFIRM_MS, WGCT_WATCHER_POLL_MS);
    wgct_check($t, 'force_down resync: a hold the watcher never showed, its monitor gone meanwhile: the same, before the full '
        . 'reconfigure; a release never',
        $resync($okReply, null, $hold, array_merge(array_fill(0, $tries + 2, $up), [['WAN_A' => 'none']]))[1]
            === ['wgclienttunnels watcher_reload', $restart, 'interface routes configure']
        && $resync($okReply, null, ['tun_a' => false], [['tun_a' => 'force_down']])[1]
            === ['wgclienttunnels watcher_reload', 'interface routes configure']);
    wgct_check($t, 'force_down resync: a record that never shows the change (a stalled watcher, a gateway with no monitor data): '
        . 'the full reconfigure after 15 s of looking, naming the gateway at notice',
        WGCT_WATCHER_CONFIRM_MS === 15000 && WGCT_WATCHER_POLL_MS === 250
        && $resync($okReply, null, $hold, [$stale]) === ['configure',
            ['wgclienttunnels watcher_reload', 'interface routes configure'],
            [[LOG_NOTICE, 'the gateway watcher did not show tun_a as saved within 15 s: full routing reconfigure instead']], $tries]
        && $resync($okReply, null, $hold, [[]])[0] === 'configure');
    $notReloaded = function (string $reply) use ($resync, $hold, $shown): bool {
        return $resync(['wgclienttunnels watcher_reload' => $reply, 'interface routes configure' => 'OK'], null, $hold, [$shown])
            === ['configure', ['wgclienttunnels watcher_reload', 'interface routes configure'],
                [[LOG_NOTICE, 'gateway watcher not reloaded (' . ($reply === '' ? 'no reply' : $reply) . '): full routing reconfigure instead']], 0];
    };
    wgct_check($t, 'force_down resync: no watcher (the action exits non-zero), an unknown action or no reply: the full reconfigure, '
        . 'with the reason at notice, and the record is not looked at',
        $notReloaded('Error (1)') && $notReloaded('Error (3)') && $notReloaded('Action not allowed or missing') && $notReloaded(''));
    wgct_check($t, 'force_down resync: core drifted from the pinned watcher code: the full reconfigure, the watcher never signalled, '
        . 'the reason at notice',
        $resync($okReply, 'watcher_reload: x no longer holds "y"', $hold, [$shown]) === ['configure',
            ['interface routes configure'],
            [[LOG_NOTICE, 'core changed what the watcher reload relies on (watcher_reload: x no longer holds "y"): full routing reconfigure instead']], 0]);
    /* $fallbackFails(reply, shown): the watcher is not running and the full reconfigure answers reply */
    $fallbackFails = function (string $reply, string $shownReply) use ($resync, $shown): bool {
        return $resync(['wgclienttunnels watcher_reload' => 'Error (1)', 'interface routes configure' => $reply], null,
            ['tun_a' => true, 'tun_a-ipv6' => true], [$shown]) === ['failed',
                ['wgclienttunnels watcher_reload', 'interface routes configure'],
                [[LOG_NOTICE, 'gateway watcher not reloaded (Error (1)): full routing reconfigure instead'],
                 [LOG_WARNING, "full routing reconfigure failed ({$shownReply}): routing and the filter may not show the change for tun_a,tun_a-ipv6"]],
                0];
    };
    wgct_check($t, 'force_down resync: a full reconfigure that does not answer OK (it exits non-zero, a refused action, no reply) is '
        . 'one warning naming the reply and the changed gateways, and the step reads failed',
        $fallbackFails("Error (1)\n", 'Error (1)') && $fallbackFails('Action not allowed or missing', 'Action not allowed or missing')
        && $fallbackFails('', 'no reply'));
    $cacheFile = "{$dir}/gateways.status";
    file_put_contents($cacheFile, serialize(['WAN_A' => 'none', 'tun_a' => 'force_down', 7 => 'loss', 'odd' => ['x']]));
    $read = wgct_watcher_cache($cacheFile);
    file_put_contents($cacheFile, 'O:8:"stdClass":0:{}');
    $object = wgct_watcher_cache($cacheFile);
    file_put_contents($cacheFile, 'not serialized');
    wgct_check($t, 'force_down resync: the watcher\'s record is read as data only: its statuses by name; an object, other text or no file is no status',
        $read === ['WAN_A' => 'none', 'tun_a' => 'force_down', '7' => 'loss'] && $object === []
        && wgct_watcher_cache($cacheFile) === [] && wgct_watcher_cache("{$dir}/absent.status") === []
        && WGCT_WATCHER_CACHE_FILE === '/tmp/gateways.status');
    $noHup = ['watcher_signal' => $with('watcher_signal', 0, $copy(WGCT_CORE_DPINGER_INC, "'HUP'", "'TERM'"))] + WGCT_CORE_COPIES;
    wgct_check($t, 'force_down resync: this core has no watcher drift; a core that signals its watcher otherwise has',
        wgct_watcher_reload_drift() === null
        && str_starts_with((string)wgct_watcher_reload_drift($noHup), 'watcher_signal: ')
        && str_ends_with((string)wgct_watcher_reload_drift($noHup), " no longer holds \"killbypid('/var/run/gateway_watcher.pid', 'HUP');\""));
    /* $statusDrift(dpinger.inc's text, StaticRoute.php's or null when there is no such file): watcher drift of that core */
    $statusDrift = function (string $inc, ?string $static) use ($dir, &$copies): ?string {
        $copies++;
        $paths = [WGCT_CORE_DPINGER_INC => "{$dir}/status.{$copies}.inc", WGCT_CORE_STATIC_ROUTE => "{$dir}/status.{$copies}.php"];
        file_put_contents($paths[WGCT_CORE_DPINGER_INC], $inc);
        if ($static !== null) {
            file_put_contents($paths[WGCT_CORE_STATIC_ROUTE], $static);
        }
        $entry = WGCT_CORE_COPIES['watcher_status'];
        foreach ($entry['any'] as &$files) {
            foreach ($files as &$file) {
                $file['path'] = $paths[$file['path']];
            }
            unset($file);
        }
        unset($files);
        return wgct_watcher_reload_drift(['watcher_status' => $entry] + WGCT_CORE_COPIES);
    };
    /* REMOVE WITH 26.7: the case of the core that reads the flag in dpinger.inc goes */
    $reads = "'status' => !empty(\$gwitem['force_down']) ? 'force_down' : \$gwstatus,\n";
    $delegates = "return (new OPNsense\\System\\StaticRoute())->getMonitorStatus();\n";
    wgct_check($t, 'force_down resync: a core that reads the flag in dpinger.inc (26.7), or delegates to a StaticRoute.php that does (27.1), has no watcher drift',
        $statusDrift($reads, null) === null && $statusDrift($delegates, $reads) === null);
    wgct_check($t, 'force_down resync: a core whose StaticRoute.php no longer reads the flag, or is gone, has watcher drift, though dpinger.inc still delegates to it',
        str_starts_with((string)$statusDrift($delegates, "'status' => \$gwstatus,\n"), 'watcher_status: ')
        && str_starts_with((string)$statusDrift($delegates, null), 'watcher_status: '));
    wgct_check($t, 'force_down resync: a core whose dpinger.inc neither reads the flag nor delegates has watcher drift',
        str_starts_with((string)$statusDrift("\n", $reads), 'watcher_status: '));
    $actionsFile = (string)file_get_contents('/usr/local/opnsense/service/conf/actions.d/actions_wgclienttunnels.conf');
    $entry = (string)file_get_contents(dirname(__DIR__) . '/wgct.sh');
    wgct_check($t, 'force_down resync: the watcher_reload action is a script action of wgct.sh, which signals by pid file and command line together',
        preg_match('/^\[watcher_reload\]\s*$(.*?)(?=^\[|\z)/ms', $actionsFile, $section) === 1
        && preg_match('/^command:(.*)$/m', $section[1], $command) === 1
        && trim($command[1]) === '/usr/local/opnsense/scripts/OPNsense/WGClientTunnels/wgct.sh watcher_reload'
        && preg_match('/^type:script$/m', $section[1]) === 1
        && str_contains($entry, "    watcher_reload)\n        exec /bin/pkill -HUP -F /var/run/gateway_watcher.pid -f gateway_watcher.php\n"));
    /* the page files a row under the band its sort_order's first digit names, so band 0 needs that rule as well */
    $band = WGCT_CORE_COPIES['rules_band'];
    $bandDrift = $drift(['rules_band' => ['path' => $copy($band['path'], 'sortOrder.charAt(0)', 'sortOrder.charAt(1)')] + $band]);
    wgct_check($t, 'contract: rules_band drift is named when the band no longer comes from the first digit of sort_order',
        $bandDrift === ["rules_band: {$dir}/copy.{$copies} no longer holds \"Number(sortOrder.charAt(0))\""]);
    /* core changes a looser text would still match: each must be named */
    $moved = [
        'route_todo' => wgct_core_route_claim() === null
            ? ['glob("/tmp/delete_route_*.todo")', 'glob("/var/run/delete_route_*.todo")']
            : ['public static function claim($network)', 'public static function claims($network)'],
        'dpinger_socket' => ['"/var/run/dpinger_{$name}.sock"', '"/var/run/dpinger/{$name}.sock"'],
        'reply_escape' => ['htmlspecialchars($result, ENT_NOQUOTES)', 'htmlspecialchars($result, ENT_QUOTES)'],
        'dns_servers' => ['$dns = $syscfg[\'dnsserver\'][$dnscounter - 1] ?? null;', '$dns = $servers[\'dnsserver\'][$dnscounter - 1] ?? null;'],
    ];
    foreach ($moved as $item => [$from, $to]) {
        $path = $copy($held($item)[1][0]['path'], $from, $to);
        wgct_check($t, "contract: {$item} drift is named when core changes the line the plugin relies on, though similar text stays",
            $names($drift([$item => $with($item, 0, $path)]), $item, $path, $from));
    }
    /* core 26.7.8: the family cleared between the two lines the sentinel relies on, each line still in the file */
    $sentinel = WGCT_CORE_COPIES['sentinel_family'];
    $kept = $sentinel['texts'][0];
    $familyLess = $copy($sentinel['path'], $kept,
        str_replace("\n", "\n                        \$thisconf['ipprotocol'] = '';\n", $kept));
    $familyDrift = $drift(['sentinel_family' => ['path' => $familyLess] + $sentinel]);
    $familyText = (string)file_get_contents($familyLess);
    wgct_check($t, 'contract: sentinel_family drift is named when core makes the dynamic gateway family-less',
        str_contains($familyText, "\$thisconf['gateway_interface'] = true;") && str_contains($familyText, "\$this->cached_gateways[\$gwkey] = \$thisconf;")
        && $familyDrift !== null && count($familyDrift) === 1
        && str_ends_with($familyDrift[0], ' no longer holds "' . preg_replace('/\s+/', ' ', $kept) . '"'));
    $routeModel = WGCT_CORE_COPIES['route_model'];
    /* enabled's default turned 0 while another field gains a Default 1 */
    $otherDefault = $copy($routeModel['path'], '<Default>1</Default>', '<Default>0</Default>');
    file_put_contents($otherDefault, str_replace('<descr type="DescriptionField"/>',
        "<descr type=\"DescriptionField\">\n                <Default>1</Default>\n            </descr>", (string)file_get_contents($otherDefault)));
    $defaultDrift = $drift(['route_model' => ['path' => $otherDefault] + $routeModel]);
    wgct_check($t, "contract: route_model drift is named when enabled's Default 1 goes, though another field has one",
        str_contains((string)file_get_contents($otherDefault), '<Default>1</Default>') && $defaultDrift !== null && count($defaultDrift) === 1
        && str_contains($defaultDrift[0], '<enabled type="BooleanField"> <Default>1</Default>'));
    wgct_check($t, 'contract: an unreadable file is drift',
        $drift([
            'dpinger_socket' => ['path' => "{$dir}/absent"] + WGCT_CORE_COPIES['dpinger_socket'],
            'routes_alarm' => ['path' => "{$dir}/absent.conf"] + $alarm,
        ]) === ["dpinger_socket: {$dir}/absent cannot be read", "routes_alarm: {$dir}/absent.conf cannot be read"]);
    $bare = get_class(new class {
    });
    $half = get_class(new class {
        private static array $internalCacheModelStruct = [];
        public array $internalCacheOptionList = [];
    });
    $relation = fn (string $class): ?array => wgct_core_contract([], [], $class)['drift'] ?? null;
    wgct_check($t, 'contract: a relation class without the statics is drift',
        $relation($bare) === ["relation_cache: {$bare} no longer has the statics internalCacheModelStruct, internalCacheOptionList"]
        && $relation($half) === ["relation_cache: {$half} no longer has the statics internalCacheOptionList"]
        && $relation('OPNsense\\Base\\FieldTypes\\NoSuchRelationField') === ['relation_cache: OPNsense\\Base\\FieldTypes\\NoSuchRelationField is missing']);
    $notes = fn (array $fixes): ?array => wgct_core_contract([], $fixes)['fixed'] ?? null;
    $farGw6 = WGCT_CORE_FIXES['far_gw6'];
    $systemInc = (string)file_get_contents($farGw6['path']);
    $unfixed = str_contains($systemInc, $farGw6['unfixed'][0]) || str_contains($systemInc, $farGw6['unfixed'][1]);
    wgct_check($t, 'contract: far_gw6 has a note exactly when this core holds neither unfixed line, and none when its file is absent',
        $notes(['far_gw6' => $farGw6]) === ($unfixed ? [] : ['far_gw6: ' . $farGw6['note']]) && $notes(['far_gw6' => ['path' => "{$dir}/absent"] + $farGw6]) === []);
    /* the two edits of the proposed fix's diff (opnsense/core 060af78d31) */
    $fixedV6 = $copy($farGw6['path'], "\n    if (!is_ipaddrv4(\$gateway)) {",
        "\n    if (is_ipaddrv6(\$gateway)) {\n        \$family = 'inet6';\n    } elseif (!is_ipaddrv4(\$gateway)) {");
    file_put_contents($fixedV6, str_replace($farGw6['unfixed'][0], "if (!empty(\$gateway['fargw'])) {", (string)file_get_contents($fixedV6)));
    wgct_check($t, 'contract: the far_gw6 note shows on a core with the proposed fix applied',
        $notes(['far_gw6' => ['path' => $fixedV6] + $farGw6]) === ['far_gw6: ' . $farGw6['note']]);

    $logged = [];
    $log = function (int $prio, string $msg) use (&$logged): void {
        $logged[] = [$prio, $msg];
    };
    $state = "$dir/logged";
    $items = ['fix_a', 'fix_b'];
    $both = ['drift' => ['route_todo: x changed'], 'fixed' => ['fix_a: y fixed']];
    wgct_core_contract_log($both, $state, $log, $items);
    wgct_core_contract_log($both, $state, $log, $items);
    wgct_check($t, 'contract: drift and notes are logged once each', $logged === [
        [LOG_WARNING, '[wgct-contract] core changed what the plugin copies: route_todo: x changed'],
        [LOG_NOTICE, '[wgct-contract] fix_a: y fixed'],
    ]);
    $noted = ['drift' => [], 'fixed' => ['fix_a: y fixed']];
    wgct_core_contract_log($noted, $state, $log, $items);
    wgct_core_contract_log($noted, $state, $log, $items);
    wgct_check($t, 'contract: the return to a match is logged once, and a note already logged is not logged again',
        count($logged) === 3 && $logged[2] === [LOG_NOTICE, '[wgct-contract] core matches again']);
    wgct_core_contract_log(['drift' => [], 'fixed' => []], "$dir/fresh", $log, $items);
    wgct_check($t, 'contract: a match on a fresh state logs nothing', count($logged) === 3);
    /* an older release kept its drift lines, one per line */
    file_put_contents("$dir/older", '[routes.alarm] no longer takes ' . WGCT_GATEWAY_LOCK_FILE);
    wgct_core_contract_log(['drift' => [], 'fixed' => []], "$dir/older", $log, $items);
    wgct_core_contract_log(['drift' => [], 'fixed' => []], "$dir/older", $log, $items);
    wgct_check($t, 'contract: a drift an older release recorded returns to a match once',
        count($logged) === 4 && $logged[3] === [LOG_NOTICE, '[wgct-contract] core matches again']);
    /* the notes: a second note logs only itself; a note that clears is logged once */
    $notesState = "$dir/notes";
    wgct_core_contract_log(['drift' => [], 'fixed' => ['fix_a: y fixed']], $notesState, $log, $items);
    wgct_core_contract_log(['drift' => [], 'fixed' => ['fix_a: y fixed', 'fix_b: z fixed']], $notesState, $log, $items);
    wgct_check($t, 'contract: a second note logs only itself, not the note already logged',
        count($logged) === 6 && $logged[5] === [LOG_NOTICE, '[wgct-contract] fix_b: z fixed']);
    wgct_core_contract_log(['drift' => [], 'fixed' => ['fix_b: z fixed']], $notesState, $log, $items);
    wgct_core_contract_log(['drift' => [], 'fixed' => ['fix_b: z fixed']], $notesState, $log, $items);
    wgct_check($t, 'contract: a note that clears is logged once, at notice, naming it',
        count($logged) === 7 && $logged[6][0] === LOG_NOTICE && str_starts_with($logged[6][1], '[wgct-contract] no longer noted')
        && str_ends_with($logged[6][1], ': fix_a: y fixed'));
    /* a note kept for an item no longer checked (a retired workaround) goes without a line; the rest is logged as ever */
    $retired = "$dir/retired";
    wgct_core_contract_log(['drift' => [], 'fixed' => ['fix_a: y fixed', 'fix_b: z fixed']], $retired, $log, $items);
    $count = count($logged);
    wgct_core_contract_log(['drift' => [], 'fixed' => ['fix_b: z fixed']], $retired, $log, ['fix_b']);
    wgct_core_contract_log(['drift' => [], 'fixed' => []], $retired, $log, ['fix_b']);
    wgct_check($t, 'contract: a retired item\'s note is dropped without a line; a checked item\'s note still clears once',
        count($logged) === $count + 1 && str_ends_with($logged[$count][1], ': fix_b: z fixed'));

    $cmd = wgct_log_command(LOG_ERR, '[wgct-x] boom');
    wgct_check($t, 'log: a line goes to logger under the program name core\'s WireGuard log matches, at its level',
        str_starts_with($cmd, '/usr/bin/logger -t wireguard -p user.err -- '));
    wgct_check($t, 'log: the message is one shell-quoted argument, never expanded',
        str_ends_with(wgct_log_command(LOG_NOTICE, "[wgct-x] it's \$(id)"), ' -- ' . escapeshellarg("[wgct-x] it's \$(id)")));
    wgct_check($t, 'log: newlines fold into "; " so a message stays one line',
        str_ends_with(wgct_log_command(LOG_NOTICE, "[wgct-x] first\n  second\r\nthird"), escapeshellarg('[wgct-x] first; second; third')));
    wgct_check($t, 'log: an unknown priority logs at notice', str_contains(wgct_log_command(99, 'x'), ' -p user.notice '));
    wgct_check($t, 'log: warning and info map to their names',
        str_contains(wgct_log_command(LOG_WARNING, 'x'), ' -p user.warning ') && str_contains(wgct_log_command(LOG_INFO, 'x'), ' -p user.info '));
    /* the apply-pending record's lock is waited for a bounded time: a lock file in a fixture, held by a second open */
    $lockPath = wgct_selftest_dir('apply-pending') . '/apply_pending.json.lock';
    $holder = new \SplFileObject($lockPath, 'c');
    $holder->flock(LOCK_EX);
    $started = hrtime(true);
    $timedOut = null;
    try {
        wgct_apply_pending_lock($lockPath, 200);
    } catch (\RuntimeException $e) {
        $timedOut = $e->getMessage();
    }
    $waitedMs = intdiv(hrtime(true) - $started, 1000000);
    wgct_check($t, 'apply: the apply-pending lock held elsewhere => a RuntimeException naming it after the bounded wait, not a wait forever',
        $timedOut === "{$lockPath} is still held after 200 ms; the apply-pending record was not changed" && $waitedMs >= 200 && $waitedMs < 5000);
    $holder->flock(LOCK_UN);
    $taken = wgct_apply_pending_lock($lockPath, 200);
    wgct_check($t, 'apply: the lock free => taken at once', $taken->flock(LOCK_EX | LOCK_NB));
    $taken->flock(LOCK_UN);
    unset($holder, $taken);
    $entry = (string)@file_get_contents(dirname(__DIR__) . '/entry.php');
    $shell = (string)@file_get_contents(dirname(__DIR__) . '/wgct.sh');
    wgct_check($t, 'apply: entry.php and wgct.sh name the removal marker WGCT_REMOVING_FILE names',
        WGCT_REMOVING_FILE === WGCT_RUN_DIR . '/removing' && str_contains($entry, "\$dir . '/removing'")
        && str_contains($entry, "const WGCT_ENTRY_RUN_DIR = '" . WGCT_RUN_DIR . "';")
        && str_contains($shell, 'STATE_DIR="' . WGCT_RUN_DIR . '"') && str_contains($shell, '"${STATE_DIR}/removing"'));
    return wgct_tally_report('apply', $t);
}
