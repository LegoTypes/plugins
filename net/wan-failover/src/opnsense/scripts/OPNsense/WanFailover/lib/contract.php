<?php

declare(strict_types=1);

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
 */

/*
 * Core contract, by class. Judging (without it no WAN can be read): a drift blocks new holds, and one that persists
 * releases every hold and stops planning. Command (copied or invoked core internals): blocks new holds only. Failback
 * (the pf rule listing failback reads, the gateway groups' tiers): suspends failback, blocks nothing else. Tailscale
 * (its [restart] action): turns Tailscale restarts off. Removal (the package removal's fallbacks when configd does not
 * answer): blocks nothing; after a [routes.configure] drift the removal leaves core's routing command unrun. Names
 * (core's gateway-name mask, copied as WF_GATEWAY_NAME_MASK): blocks nothing, as a name the copy refuses only reads as
 * unresolved. Watcher (core's gateway watcher and its record): every change then restarts all monitors. IPv6 (the
 * monitors of the IPv6 gateways): IPv6 is never refused, and no IPv4 hold is touched. Pure, except
 * wf_contract_groups_read(), the one guarded call into core.
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/pfstate.php';

const WF_GATEWAY_LOCK = '/tmp/filter_reload_gateway.lock';
const WF_DRIFT_ROUTES_CONFIGURE = '[routes.configure] changed';
const WF_DRIFT_CRON_RESTART = 'actions_cron.conf [restart] changed';
const WF_INSTANCE_KEYS = ['current_losslow', 'current_losshigh', 'current_time_period', 'current_interval', 'current_loss_interval'];
const WF_DRIFT_RULES_FORMAT = 'pfctl -vvsr no longer prints rule labels or route-to targets as the failback parser reads them';
/* a pf listing pfctl did not give whole on two tries (wf_pf_listing()): it tells no drift */
const WF_UNREAD_RULES = 'pfctl -vvsr could not be read';
const WF_UNREAD_STATES = 'pfctl -vvss could not be read';
/* the evaluations in a row that cannot read the rule listing before it stands as a failback drift (wf_contract_kept()),
 * which must also span WF_UNKNOWN_MAX_SECONDS from the first */
const WF_UNREAD_MAX_EVALUATIONS = 3;
/* the said keys that count them and hold the first one's time, each as decimal text */
const WF_SAID_UNREAD_COUNT = 'rules_unread_count';
const WF_SAID_UNREAD_SINCE = 'rules_unread_since';

function wf_ini_section(string $text, string $name): ?string
{
    return preg_match('/^\[' . preg_quote($name, '/') . '\]\s*$(.*?)(?=^\[|\z)/ms', $text, $m) === 1 ? $m[1] : null;
}

/** A configd action section's command: line, trimmed; null when it has none. */
function wf_ini_command(string $section): ?string
{
    return preg_match('/^command:(.*)$/m', $section, $m) === 1 ? trim($m[1]) : null;
}

/**
 * @return list<string>
 */
function wf_contract_commands(?string $interfaceActions, ?string $filterActions, ?string $rc): array
{
    $p = [];
    $alarm = $interfaceActions === null ? null : wf_ini_section($interfaceActions, 'routes.alarm');
    if ($alarm === null) {
        $p[] = 'actions_interface.conf [routes.alarm] missing or unreadable';
    } elseif (!str_contains($alarm, WF_GATEWAY_LOCK) || !str_contains($alarm, 'rc.routing_configure alarm')) {
        $p[] = '[routes.alarm] no longer takes ' . WF_GATEWAY_LOCK . ' and runs rc.routing_configure alarm';
    }
    if ($filterActions === null) {
        $p[] = 'actions_filter.conf unreadable';
    } else {
        /* failback kills through kill.state; a hold's kill runs the same pfctl form itself */
        $state = wf_ini_section($filterActions, 'kill.state');
        if ($state === null || !str_contains($state, '-k id -k %s/%s')) {
            $p[] = '[kill.state] changed';
        }
    }
    $early = $rc === null ? false : strpos($rc, 'rc.syshook early');
    $bootup = $rc === null ? false : strpos($rc, 'rc.bootup');
    if ($early === false || $bootup === false || $early > $bootup) {
        $p[] = '/usr/local/etc/rc no longer runs rc.syshook early before rc.bootup';
    }
    return $p;
}

/**
 * The two core commands the package removal runs itself when configd does not answer: [routes.configure]'s
 * (WF_CORE_ROUTES_CONFIGURE), and actions_cron.conf's [restart] (WF_CORE_CRON_RESTART), which +POST_DEINSTALL.post
 * runs. After a routing drift the removal leaves that command unrun (wf_contract_routes_fallback()). Evaluations run
 * neither, so no drift here blocks a hold. An unreadable actions_cron.conf is reported here, an unreadable
 * actions_interface.conf by the command contract.
 *
 * @return list<string>
 */
function wf_contract_removal(?string $interfaceActions, ?string $cronActions): array
{
    $p = [];
    $configure = $interfaceActions === null ? null : wf_ini_section($interfaceActions, 'routes.configure');
    if ($interfaceActions !== null && ($configure === null || wf_ini_command($configure) !== WF_CORE_ROUTES_CONFIGURE)) {
        $p[] = WF_DRIFT_ROUTES_CONFIGURE;
    }
    $restart = $cronActions === null ? null : wf_ini_section($cronActions, 'restart');
    if ($restart === null || wf_ini_command($restart) !== WF_CORE_CRON_RESTART) {
        $p[] = WF_DRIFT_CRON_RESTART;
    }
    return $p;
}

/**
 * Whether the package removal may run core's routing command itself, from the removal drifts wf_contract_removal()
 * reported: not once that command drifted; a drift of the cron command does not stop it.
 *
 * @param list<string> $removal
 */
function wf_contract_routes_fallback(array $removal): bool
{
    return !in_array(WF_DRIFT_ROUTES_CONFIGURE, $removal, true);
}

/**
 * What a hold or release relies on to bring core in step without restarting a monitor (wf_force_down_resync()):
 * core's gateway watcher re-reads the configuration on SIGHUP and records each gateway's status as it then reads
 * it, core itself signals it so by its pid file, and core reads force_down from the configuration whenever it reads
 * a gateway's status: in dpinger.inc itself up to 26.7, in StaticRoute.php, which dpinger.inc asks, from 27.1. A
 * drift here blocks nothing: the apply then runs core's full routing reconfigure, which
 * restarts every monitor.
 * REMOVE WITH 26.7: dpinger.inc's own status line is no longer looked for; the delegation to StaticRoute.php and that file's line
 * stay.
 *
 * @param ?string $watcherScript core's gateway_watcher.php (WF_CORE_WATCHER_SCRIPT), null when unreadable
 * @param ?string $dpingerInc core's dpinger.inc (WF_CORE_DPINGER_INC), null when unreadable
 * @param ?string $staticRoute core's StaticRoute.php (WF_CORE_STATIC_ROUTE), null when unreadable or not there
 * @return list<string>
 */
function wf_contract_watcher(?string $watcherScript, ?string $dpingerInc, ?string $staticRoute): array
{
    $statusLine = "'status' => !empty(\$gwitem['force_down']) ? 'force_down' : \$gwstatus,";
    $p = [];
    if ($watcherScript === null) {
        $p[] = 'gateway_watcher.php unreadable';
    } else {
        if (!str_contains($watcherScript, "pcntl_signal(SIGHUP, 'signalhandler');")
            || !str_contains($watcherScript, 'OPNsense\Core\Config::getInstance()->forceReload();')) {
            $p[] = 'gateway_watcher.php no longer re-reads the configuration on SIGHUP';
        }
        /* the record the apply waits on (core's dpinger_watcher() reads it back) */
        if (!str_contains($watcherScript, '$cache_data = serialize($mode);')) {
            $p[] = 'gateway_watcher.php no longer records each gateway\'s status as it reads it';
        }
    }
    if ($dpingerInc === null) {
        $p[] = 'dpinger.inc unreadable';
    } else {
        if (!str_contains($dpingerInc, "killbypid('/var/run/gateway_watcher.pid', 'HUP');")) {
            $p[] = 'dpinger.inc no longer signals the gateway watcher with HUP by /var/run/gateway_watcher.pid';
        }
        if (!str_contains($dpingerInc, $statusLine)) {
            if (!str_contains($dpingerInc, 'return (new OPNsense\System\StaticRoute())->getMonitorStatus();')) {
                $p[] = 'dpinger.inc no longer reads force_down from the configuration at each status read';
            } elseif ($staticRoute === null) {
                $p[] = 'StaticRoute.php unreadable';
            } elseif (!str_contains($staticRoute, $statusLine)) {
                $p[] = 'StaticRoute.php no longer reads force_down from the configuration at each status read';
            }
        }
    }
    return $p;
}

/**
 * Tailscale is optional: no actions file means it is not installed, and a missing [restart] only turns
 * Tailscale restarts off; neither touches holds.
 *
 * @return list<string>
 */
function wf_contract_tailscale(?string $tailscaleActions): array
{
    if ($tailscaleActions === null || wf_ini_section($tailscaleActions, 'restart') !== null) {
        return [];
    }
    return ['actions_tailscale.conf has no [restart]'];
}

/**
 * Does core run a dpinger for this WAN right now? Only for a monitored, enabled gateway whose interface
 * has carrier and an IPv4 address: dpinger binds the interface's address, and core stops it when the
 * link or the address goes. The judge reads such a WAN as unavailable; the contract must not read it as drift.
 *
 * @param array{carrier: bool, has_ipv4: bool} $link wf_parse_ifconfig()
 */
function wf_dpinger_expected(bool $monitored, array $link): bool
{
    return $monitored && $link['carrier'] && $link['has_ipv4'];
}

/**
 * The reads the judge rests on: `route -n get`'s format, which the live default and every route lookup parse; and,
 * for a WAN core runs a dpinger for, its dpinger_instances() row (WF_INSTANCE_KEYS), its dpinger_status() row (status
 * and loss), its socket (WF_DPINGER_SOCK), and its pid file (WF_DPINGER_PID) and that pid's `ps -o etimes=`, which
 * the window age is read from. Without the socket the pid and age go unchecked: the socket's line already says it.
 *
 * @param array<string, string|int|float>|null $instanceRow one dpinger_instances() row
 * @param array<string, string>|null $statusRow the same gateway's dpinger_status() row
 * @param bool $socketFound the WAN's WF_DPINGER_SOCK exists
 * @param bool $dpingerExpected wf_dpinger_expected(): core runs a dpinger for this WAN
 * @param bool $pidFound the WAN's WF_DPINGER_PID names a pid
 * @param bool $ageFound ps gives that pid an age
 * @return list<string>
 */
function wf_contract_judging(?array $instanceRow, ?array $statusRow, ?string $routeOut, bool $socketFound,
                             bool $dpingerExpected, bool $pidFound, bool $ageFound): array
{
    $p = [];
    if ($routeOut === null || preg_match('/^\s*(gateway|destination):\s*\S+/m', $routeOut) !== 1) {
        $p[] = 'route -n get output no longer parses';
    }
    /* without a dpinger (an unmonitored or disabled gateway, or a WAN without carrier or an address) there is
     * no instance, status row or socket to check, by design */
    if (!$dpingerExpected) {
        return $p;
    }
    return array_merge($p, wf_contract_dpinger($instanceRow, $statusRow, $socketFound, $pidFound, $ageFound, 'WAN'));
}

/**
 * What the judge reads of one gateway whose dpinger core runs (wf_contract_judging() has the list).
 *
 * @param array<string, string|int|float>|null $instanceRow
 * @param array<string, string>|null $statusRow
 * @param string $what what the lines call the gateway: WAN or IPv6 gateway
 * @return list<string>
 */
function wf_contract_dpinger(?array $instanceRow, ?array $statusRow, bool $socketFound, bool $pidFound, bool $ageFound,
                             string $what): array
{
    $p = [];
    $missing = $instanceRow === null ? WF_INSTANCE_KEYS : array_values(array_diff(WF_INSTANCE_KEYS, array_keys($instanceRow)));
    if ($missing !== []) {
        $p[] = 'dpinger_instances() rows lack ' . implode(', ', $missing);
    }
    if ($statusRow === null || !array_key_exists('status', $statusRow) || !array_key_exists('loss', $statusRow)) {
        $p[] = 'dpinger_status() rows lack status or loss';
    }
    if (!$socketFound) {
        $p[] = 'no dpinger socket at ' . sprintf(WF_DPINGER_SOCK, '<name>') . " for a monitored {$what}";
    } elseif (!$pidFound) {
        $p[] = 'no dpinger pid at ' . sprintf(WF_DPINGER_PID, '<name>') . " for a monitored {$what}";
    } elseif (!$ageFound) {
        $p[] = "ps -o etimes= gives no age for a monitored {$what}'s dpinger";
    }
    return $p;
}

/**
 * The monitor checks of both families, each in its own class, so that nothing read for an IPv6 gateway can touch an IPv4
 * hold. Each line is named once per class.
 *
 * For an IPv6 gateway a monitor is expected only when its socket or its pid file is there. Core runs none while the
 * interface has no IPv6 address, as after a lost prefix, and that is no drift: the gateway then reads unknown.
 *
 * @param array<array-key, array{instance: array<string, string|int|float>|null, status: array<string, string>|null,
 *                               read: array{socket: bool, pid: bool, age: bool, link: array{carrier: bool, has_ipv4: bool}},
 *                               monitored: bool}> $ipv4 by gateway name: its dpinger_instances() and dpinger_status() rows,
 *     wf_gateway_read()'s answer, and whether the engine can judge it at all (wf_unjudgeable())
 * @param array<array-key, array{instance: array<string, string|int|float>|null, status: array<string, string>|null,
 *                               read: array{socket: bool, pid: bool, age: bool, link: array{carrier: bool, has_ipv4: bool}},
 *                               monitored: bool}> $ipv6
 * @return array{judging: list<string>, ipv6: list<string>}
 */
function wf_contract_monitors(array $ipv4, array $ipv6, string $loopbackOut): array
{
    $judging = [];
    foreach ($ipv4 as $m) {
        $r = $m['read'];
        $judging = array_merge($judging, wf_contract_judging($m['instance'], $m['status'], $loopbackOut, $r['socket'],
            wf_dpinger_expected($m['monitored'], $r['link']), $r['pid'], $r['age']));
    }
    $drift6 = [];
    foreach ($ipv6 as $m) {
        $r = $m['read'];
        if ($m['monitored'] && $r['link']['carrier'] && ($r['socket'] || $r['pid'])) {
            $drift6 = array_merge($drift6, wf_contract_dpinger($m['instance'], $m['status'], $r['socket'], $r['pid'], $r['age'],
                'IPv6 gateway'));
        }
    }
    return ['judging' => array_values(array_unique($judging)), 'ipv6' => array_values(array_unique($drift6))];
}

/**
 * Core's mask for a gateway name, the Mask of the name field in Gateways.xml, against WF_GATEWAY_NAME_MASK without
 * its D flag. Compared as text, so a respelled but equal regex reads as changed.
 *
 * @return list<string>
 */
function wf_contract_name_mask(?string $gatewaysXml): array
{
    if ($gatewaysXml === null) {
        return ['Gateways.xml unreadable'];
    }
    $internal = libxml_use_internal_errors(true);
    $xml = simplexml_load_string($gatewaysXml, 'SimpleXMLElement', LIBXML_NONET);
    libxml_clear_errors();
    libxml_use_internal_errors($internal);
    if ($xml === false) {
        return ['Gateways.xml unreadable'];
    }
    $mask = $xml->items->gateway_item->name->Mask ?? null;
    return $mask !== null && (string)$mask === substr(WF_GATEWAY_NAME_MASK, 0, -1) ? [] : ['Gateways.xml gateway name Mask changed'];
}

/**
 * The shape the failback gate reads from GatewayGroups::getGroupsConfig() (wf_first_tier()): every row an array whose
 * tiers is an array of lists of gateway names.
 *
 * @param array<array-key, mixed> $groups getGroupsConfig()'s raw return, whose shape is what this tests
 * @return list<string>
 */
function wf_contract_groups(array $groups): array
{
    foreach ($groups as $row) {
        $tiers = is_array($row) ? ($row['tiers'] ?? null) : null;
        $ok = is_array($tiers);
        foreach ($ok ? $tiers : [] as $tier) {
            $ok = $ok && is_array($tier) && array_is_list($tier) && count(array_filter($tier, 'is_string')) === count($tier);
        }
        if (!$ok) {
            return ['GatewayGroups::getGroupsConfig() rows no longer carry tiers as lists of gateway names'];
        }
    }
    return [];
}

/**
 * Core's gateway groups, read so that no change of core's API can throw past this: the class or the method gone, the
 * call throwing, or a return that is not an array leaves groups null (unreadable) and is a drift naming it. A return
 * that is an array is checked for its shape (wf_contract_groups()). Every snapshot reads the groups through this, so
 * a groups drift reaches failback only.
 *
 * @param string $class WF_CORE_GROUPS_CLASS
 * @param string $method WF_CORE_GROUPS_METHOD
 * @return array{groups: ?array<array-key, mixed>, drift: list<string>} groups: the method's raw return
 */
function wf_contract_groups_read(string $class, string $method): array
{
    $short = substr((string)strrchr('\\' . $class, '\\'), 1);
    $unread = fn (string $why): array => ['groups' => null, 'drift' => [$why]];
    try {
        if (!class_exists($class)) {
            return $unread("{$short} no longer exists");
        }
        if (!method_exists($class, $method)) {
            return $unread("{$short}::{$method}() no longer exists");
        }
        $groups = (new $class())->$method();
    } catch (\Throwable $e) {
        return $unread("{$short}::{$method}() threw " . get_class($e));
    }
    if (!is_array($groups)) {
        return $unread("{$short}::{$method}() no longer returns an array");
    }
    return ['groups' => $groups, 'drift' => wf_contract_groups($groups)];
}

/**
 * The reads failback rests on: `pfctl -vvsr`'s format (wf_rules_selfcheck()), whose labels and route-to targets tell
 * whether a rule renders its preferred WAN yet, and the groups (wf_contract_groups_read()), whose tiers give that
 * preference. Null, or a blank listing, is one that could not be read (wf_pf_listing()): it says so (WF_UNREAD_RULES),
 * not that the format moved, and wf_contract_kept() keeps the last reading in its place.
 *
 * @param array{groups: ?array<array-key, mixed>, drift: list<string>} $groups wf_contract_groups_read()
 * @return list<string>
 */
function wf_contract_failback(?string $rawRules, array $groups): array
{
    return wf_contract_failback_drift(wf_rules_drift($rawRules), $groups);
}

/**
 * A rule listing's drift for the failback contract: null when it is whole and clean, WF_UNREAD_RULES when it could not
 * be read, WF_DRIFT_RULES_FORMAT when its format moved.
 */
function wf_rules_drift(?string $rawRules): ?string
{
    if ($rawRules === null || trim($rawRules) === '') {
        return WF_UNREAD_RULES;
    }
    return wf_rules_selfcheck($rawRules) ? null : WF_DRIFT_RULES_FORMAT;
}

/**
 * The failback contract from the rule listing's drift (wf_rules_drift() or wf_rules_gate()) and the groups' read.
 *
 * @param array{groups: ?array<array-key, mixed>, drift: list<string>} $groups wf_contract_groups_read()
 * @return list<string>
 */
function wf_contract_failback_drift(?string $rulesDrift, array $groups): array
{
    return array_merge($rulesDrift === null ? [] : [$rulesDrift], $groups['drift']);
}

/**
 * The failback contract's rule drift, listing pf's rules only when they may have changed. $record is the last clean
 * listing's key: pf's ruleset checksum, the hash of /sbin/pfctl, the hash of the plugin's own check
 * (wf_rules_check_hash()) and kern.boot_id. While all four match, the clean verdict stands without a listing; pfctl's
 * hash and the boot cover a pfctl or kernel update under an unchanged checksum, and the check's hash an upgrade whose
 * check reads the listing otherwise. Otherwise the rules are listed and their drift is the answer. Only a clean verdict is recorded, and only
 * when the checksum read before the listing is the one read after it (no load during it) and every part of the key is
 * known: a drift or an unread listing is listed again while it stands, so it clears or counts as before
 * (wf_contract_kept()). A record returned is the caller's to save; null means nothing new to save.
 *
 * @param ?array{checksum: string, pfctl: string, check: string, boot_id: string} $record the saved record, or null
 * @param callable(): ?string $checksum pf's ruleset checksum (wf_pf_checksum()), null when unreadable
 * @param callable(): ?string $listing the rule listing (wf_pf_listing()), null when unread
 * @return array{drift: ?string, record: ?array{checksum: string, pfctl: string, check: string, boot_id: string}}
 */
function wf_rules_gate(?array $record, string $pfctl, string $check, string $bootId, callable $checksum,
    callable $listing): array
{
    $before = $checksum();
    $key = ['checksum' => $before, 'pfctl' => $pfctl, 'check' => $check, 'boot_id' => $bootId];
    if ($before !== null && $record === $key) {
        return ['drift' => null, 'record' => null];
    }
    $drift = wf_rules_drift($listing());
    $known = $before !== null && $pfctl !== '' && $check !== '' && $bootId !== '';
    return ['drift' => $drift, 'record' => $drift === null && $known && $checksum() === $before ? $key : null];
}

/**
 * The contract as an evaluation acts on it, and as the page and --dry show it. A rule listing that could not be read
 * (WF_UNREAD_RULES in the failback class) tells no drift at first: the class keeps the rule-format drift as the last
 * evaluation read it ($last, wf_contract_log()'s), present or not, and wf_contract_log() logs nothing new for it. The
 * evaluations in a row that could not read it are counted in $said (WF_SAID_UNREAD_COUNT), with the first one's time
 * (WF_SAID_UNREAD_SINCE). WF_UNREAD_RULES stands as the failback drift once WF_UNREAD_MAX_EVALUATIONS of them span
 * WF_UNKNOWN_MAX_SECONDS, so the hooks that one event runs within seconds, each beside core's own pf reload, never
 * reach it, and a listing that stays unreadable is logged and raised as a contract change. It also stands whenever the
 * last contract already held it, as after a reboot, which keeps contract_last and empties said (wf_boot_reset()), so a
 * standing drift is not cleared by a count that started again. A whole read clears the drift, the count and the time.
 * The groups' drift is read every time and stands as read.
 *
 * @param array{judging: list<string>, command: list<string>, failback: list<string>, tailscale: list<string>,
 *               removal: list<string>, names: list<string>, watcher: list<string>, ipv6: list<string>} $contract wf_snapshot()'s
 * @param array<string, string> $said the state's said map, as the last evaluation left it
 * @param int $now the snapshot's time
 * @return array{contract: array{judging: list<string>, command: list<string>, failback: list<string>,
 *                                tailscale: list<string>, removal: list<string>, names: list<string>,
 *                                watcher: list<string>, ipv6: list<string>}, line: ?string, said: array<string, string>}
 *     line: the notice while the last reading is kept, for the caller to log once (wf_once()); null otherwise;
 *     said: $said with this evaluation's count and time, which only an evaluation keeps
 */
function wf_contract_kept(array $contract, string $last, array $said, int $now): array
{
    $stored = $said[WF_SAID_UNREAD_COUNT] ?? '';
    $storedSince = $said[WF_SAID_UNREAD_SINCE] ?? '';
    unset($said[WF_SAID_UNREAD_COUNT], $said[WF_SAID_UNREAD_SINCE]);
    if (!in_array(WF_UNREAD_RULES, $contract['failback'], true)) {
        return ['contract' => $contract, 'line' => null, 'said' => $said];
    }
    $counted = preg_match('/\A\d{1,9}\z/', $stored) === 1 ? (int)$stored : 0;
    $since = $counted > 0 && preg_match('/\A\d{1,12}\z/', $storedSince) === 1 ? (int)$storedSince : $now;
    $said[WF_SAID_UNREAD_COUNT] = (string)($counted + 1);
    $said[WF_SAID_UNREAD_SINCE] = (string)$since;
    $standing = in_array(WF_UNREAD_RULES, explode("\n", $last), true);
    if ($standing || ($counted + 1 >= WF_UNREAD_MAX_EVALUATIONS && $now - $since >= WF_UNKNOWN_MAX_SECONDS)) {
        return ['contract' => $contract, 'line' => null, 'said' => $said];
    }
    $kept = in_array(WF_DRIFT_RULES_FORMAT, explode("\n", $last), true) ? [WF_DRIFT_RULES_FORMAT] : [];
    $contract['failback'] = array_merge($kept, array_values(array_diff($contract['failback'], [WF_UNREAD_RULES])));
    return ['contract' => $contract, 'line' => 'core-contract: ' . WF_UNREAD_RULES . ' on two tries; the failback check '
        . 'keeps its last result, and reports the listing as a drift once ' . WF_UNREAD_MAX_EVALUATIONS
        . ' evaluations in a row over ' . WF_UNKNOWN_MAX_SECONDS . ' s cannot read it', 'said' => $said];
}

/**
 * Log a drift once when it appears or changes, and once when it clears.
 *
 * @param array{judging: list<string>, command: list<string>, failback?: list<string>, tailscale?: list<string>,
 *               removal?: list<string>, names?: list<string>, watcher?: list<string>, ipv6?: list<string>} $contract
 * @return array{line: ?string, prio: int, last: string}
 */
function wf_contract_log(array $contract, string $last): array
{
    $all = array_merge($contract['judging'], $contract['command'], $contract['failback'] ?? [], $contract['tailscale'] ?? [],
        $contract['removal'] ?? [], $contract['names'] ?? [], $contract['watcher'] ?? [], $contract['ipv6'] ?? []);
    $now = implode("\n", $all);
    if ($now === $last) {
        return ['line' => null, 'prio' => LOG_NOTICE, 'last' => $last];
    }
    if ($all === []) {
        return ['line' => 'core-contract: core matches again', 'prio' => LOG_NOTICE, 'last' => $now];
    }
    $effect = $contract['judging'] !== [] ? 'releasing every hold if it persists for ' . WF_UNKNOWN_MAX_SECONDS . ' s'
        : ($contract['command'] !== [] ? 'no new holds'
        : (($contract['failback'] ?? []) !== [] ? 'failback suspended'
        : (($contract['tailscale'] ?? []) !== [] ? 'Tailscale restarts off'
        : (($contract['removal'] ?? []) !== [] ? 'only a package removal, when configd does not answer'
        : (($contract['names'] ?? []) !== [] ? 'a gateway name core now accepts may read as unresolved'
        : (($contract['watcher'] ?? []) !== [] ? 'every hold and release restarts all gateway monitors'
        : 'IPv6 is never refused'))))));
    return ['line' => "core-contract: core changed what the plugin relies on ({$effect}): " . implode('; ', $all),
            'prio' => LOG_WARNING, 'last' => $now];
}
