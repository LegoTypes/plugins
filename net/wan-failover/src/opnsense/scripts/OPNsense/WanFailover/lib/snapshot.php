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
 * Live collectors. Read-only: the plugin's settings and hold records, gateway config and status, dpinger socket
 * ages, link state, routes, pf, and the core files the contract checks. Only short-lived readers are exec'd.
 */

require_once 'config.inc';
require_once 'util.inc';
require_once 'interfaces.inc';
require_once 'plugins.inc.d/dpinger.inc';
require_once __DIR__ . '/judge.php';
require_once __DIR__ . '/parsers.php';
require_once __DIR__ . '/pfstate.php';
require_once __DIR__ . '/contract.php';
require_once __DIR__ . '/failback.php';
require_once __DIR__ . '/state.php';
require_once __DIR__ . '/ipv6rules.php';

function wf_boot_id(): string
{
    return wf_parse_boot_id((string)shell_exec('/sbin/sysctl -x -n kern.boot_id 2>/dev/null'));
}

/* product::__call() returns the value only when it is non-empty, so booting() is true or null */
function wf_booting(): bool
{
    return product::getInstance()->booting() === true;
}

function wf_route_get(string $dst): array
{
    return wf_parse_route_get((string)shell_exec('/sbin/route -n get -inet ' . escapeshellarg($dst) . ' 2>/dev/null'));
}

/**
 * /sbin/pfctl with $args and no shell: its stdout, its stderr kept apart, and its exit status. A pfctl that cannot be
 * started, or whose output cannot be read, is a failed run (rc -1). Every pf listing the snapshot and the failback gate
 * read comes through here (wf_pf_listing()).
 *
 * @param list<string> $args
 * @return array{out: string, err: string, rc: int}
 */
function wf_pfctl_run(array $args): array
{
    return wf_command_run(array_merge(['/sbin/pfctl'], $args));
}

/**
 * A command and its arguments, run without a shell and with an empty stdin. stdout and stderr have a pipe each, and what is
 * there is read from both until both are at their end, so a long output on one cannot block on a full pipe while the other is
 * waited for. No file is made, so it also runs with a full disk.
 *
 * When the pipes cannot be read to their end, the command is ended and the run is a failed one (rc -1): a short listing with
 * the exit status 0 would pass for a whole one.
 *
 * @param non-empty-list<string> $command
 * @param ?callable(array<int, resource>): ?array<int, resource> $wait null for wf_wait_readable()
 * @return array{out: string, err: string, rc: int} rc: the exit status, or the number of the signal that ended the command
 */
function wf_command_run(array $command, ?callable $wait = null): array
{
    $wait ??= 'wf_wait_readable';
    $name = basename($command[0]);
    $open = [];
    $proc = proc_open($command, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $open);
    if (!is_resource($proc)) {
        return ['out' => '', 'err' => "{$name}: could not be started", 'rc' => -1];
    }
    $text = [1 => '', 2 => ''];
    try {
        while ($open !== []) {
            $ready = $wait($open);
            if ($ready === null) {
                break;
            }
            foreach ($ready as $n => $pipe) {
                $part = fread($pipe, 65536);
                if ($part === false) {
                    break 2;
                }
                $text[$n] .= $part;
                if (feof($pipe)) {
                    fclose($pipe);
                    unset($open[$n]);
                }
            }
        }
    } finally {
        $whole = $open === [];
        if (!$whole) {
            /* SIGKILL, as proc_close() waits for its end */
            proc_terminate($proc, 9);
            array_map('fclose', $open);
        }
        $rc = proc_close($proc);
    }
    return $whole ? ['out' => $text[1], 'err' => $text[2], 'rc' => $rc]
        : ['out' => '', 'err' => "{$name}: its output could not be read", 'rc' => -1];
}

/**
 * Wait until one of the streams has something to read or is at its end. stream_select() says only in its warning why it
 * failed, so the warning is taken here and not logged.
 *
 * @param non-empty-array<int, resource> $streams
 * @return ?array<int, resource> those, under their keys; none when a signal interrupted the wait, null when it failed
 */
function wf_wait_readable(array $streams): ?array
{
    $warning = '';
    set_error_handler(function (int $level, string $message) use (&$warning): bool {
        $warning = $message;
        return true;
    });
    try {
        $write = null;
        $except = null;
        $count = stream_select($streams, $write, $except, null);
    } finally {
        restore_error_handler();
    }
    if ($count === false) {
        return wf_select_interrupted($warning) ? [] : null;
    }
    return $streams;
}

/** Whether stream_select()'s warning names a signal as the reason: errno 4, EINTR. */
function wf_select_interrupted(string $warning): bool
{
    return str_contains($warning, 'Unable to select [4]:');
}

/** pf's ruleset checksum (wf_pf_checksum()), or null when pfctl fails or prints none. */
function wf_pf_checksum_read(): ?string
{
    $r = wf_pfctl_run(['-si', '-v']);
    return $r['rc'] === 0 ? wf_pf_checksum($r['out']) : null;
}

/** The sha256 of /sbin/pfctl, part of the failback gate's record (wf_rules_gate()), or '' when it cannot be read. */
function wf_pfctl_hash(): string
{
    $hash = @hash_file('sha256', '/sbin/pfctl');
    return is_string($hash) ? $hash : '';
}

/**
 * The sha256 of the plugin's own rule-format check, the files that define it (wf_rules_drift() in contract.php,
 * wf_rules_selfcheck() and what it calls in pfstate.php), part of the failback gate's record (wf_rules_gate()), so a
 * version whose check changed lists once instead of inheriting the last verdict; '' when either cannot be read.
 */
function wf_rules_check_hash(): string
{
    $ctx = hash_init('sha256');
    foreach ([__DIR__ . '/contract.php', __DIR__ . '/pfstate.php'] as $file) {
        if (!is_readable($file) || !@hash_update_file($ctx, $file)) {
            return '';
        }
    }
    return hash_final($ctx);
}

/** The live IPv4 default route as a route target (gateway@interface), or null without one. */
function wf_live_default(): ?string
{
    return wf_route_get_target(wf_route_get('default'));
}

/**
 * 1.3_1's held list, read from the raw config (the settings model no longer has it): the node's text, or null when
 * the config has no such node. An upgrade's migration, or an evaluation's import, removes it.
 */
function wf_holds_legacy_csv(): ?string
{
    $root = \OPNsense\Core\Config::getInstance()->object();
    return isset($root->OPNsense->WanFailover->held) ? (string)$root->OPNsense->WanFailover->held : null;
}

/**
 * @return list<string>
 */
function wf_model_list(\OPNsense\Base\FieldTypes\BaseField $field): array
{
    $v = $field->getValue();
    return $v === '' ? [] : explode(',', $v);
}

/**
 * The reads of one gateway's monitor and link, live, for wf_gateway_read().
 *
 * @return array{socket: callable(string): bool, pid: callable(string): int, age: callable(int): ?int,
 *               ifconfig: callable(string): string}
 */
function wf_live_reads(): array
{
    return [
        'socket' => fn (string $path): bool => file_exists($path),
        'pid' => fn (string $path): int => is_readable($path) ? (int)trim((string)file_get_contents($path)) : 0,
        'age' => fn (int $pid): ?int => wf_parse_ps_etimes((string)shell_exec('/bin/ps -o pid= -o etimes= -p '
            . escapeshellarg((string)$pid) . ' 2>/dev/null'))[$pid] ?? null,
        'ifconfig' => fn (string $if): string => (string)shell_exec('/sbin/ifconfig ' . escapeshellarg($if) . ' 2>/dev/null'),
    ];
}

/**
 * One gateway as the judge and the contract read it. A window's age is its dpinger's process age: monotonic, so a clock
 * step cannot make it look settled. The socket, the pid file and the age are read together, so a dpinger restart can fall
 * between them only for this gateway.
 *
 * @param array<string, mixed> $g the gateway's record, as core's gatewaysIndexedByName(true) has it
 * @param ?array<string, string> $statusRow its dpinger_status() row
 * @param array{socket: callable(string): bool, pid: callable(string): int, age: callable(int): ?int,
 *              ifconfig: callable(string): string} $read the reads (wf_live_reads()): whether the socket is there, the pid in
 *     a pid file or 0, a process's age in seconds, an interface's ifconfig
 * @return array{row: array{uuid: string, gateway_ip: string, if: string, interface: string, route_target: string, rank: int,
 *                          disabled: bool, monitor_disable: bool, force_down: bool, status: string, present: bool, tilde: bool,
 *                          carrier: bool, has_ipv4: bool, loss: ?float, sock_age: ?int, losslow: float, losshigh: float,
 *                          time_period: int, interval: int, loss_interval: int},
 *               socket: bool, pid: bool, age: bool, link: array{carrier: bool, has_ipv4: bool}}
 *     row: rank is 0, for the caller to set; interface is core's key of the interface, if its device; socket, pid, age:
 *     whether each was found
 */
function wf_gateway_read(string $name, array $g, ?array $statusRow, array $read): array
{
    $device = (string)($g['if'] ?? '');
    $lossStr = (string)($statusRow['loss'] ?? '~');
    $sockFound = ($read['socket'])(sprintf(WF_DPINGER_SOCK, $name));
    $pid = ($read['pid'])(sprintf(WF_DPINGER_PID, $name));
    $age = $pid > 0 ? ($read['age'])($pid) : null;
    $link = wf_parse_ifconfig(($read['ifconfig'])($device));
    $row = [
        'uuid' => (string)($g['uuid'] ?? ''),
        'gateway_ip' => (string)($g['gateway'] ?? ''),
        'if' => $device,
        'interface' => (string)($g['interface'] ?? ''),
        'route_target' => wf_route_target((string)($g['gateway'] ?? ''), $device),
        'rank' => 0,
        'disabled' => !empty($g['disabled']),
        'monitor_disable' => !empty($g['monitor_disable']),
        'force_down' => !empty($g['force_down']),
        'status' => (string)($statusRow['status'] ?? 'none'),
        'present' => $statusRow !== null,
        'tilde' => $statusRow !== null && $lossStr === '~',
        'carrier' => $link['carrier'],
        'has_ipv4' => $link['has_ipv4'],
        'loss' => $lossStr === '~' ? null : (float)$lossStr,
        'sock_age' => $sockFound ? $age : null,
        'losslow' => (float)($g['current_losslow'] ?? 10),
        'losshigh' => (float)($g['current_losshigh'] ?? 20),
        'time_period' => (int)($g['current_time_period'] ?? 60),
        'interval' => (int)($g['current_interval'] ?? 1),
        'loss_interval' => (int)($g['current_loss_interval'] ?? 4),
    ];
    return ['row' => $row, 'socket' => $sockFound, 'pid' => $pid > 0, 'age' => $age !== null, 'link' => $link];
}

/**
 * The selected IPv6 gateways as the judge reads them, and the drift of their monitors. One per interface is read, as one set
 * of rules covers an interface. A name or a device that is not a plain token never reaches a path or a command: the gateway
 * is unresolved, as is a UUID that no saved IPv6 gateway has.
 *
 * @param list<string> $uuids the selection
 * @param 'off'|'log'|'block' $mode wf6_mode()'s
 * @param array<array-key, array<string, mixed>> $all core's gatewaysIndexedByName(true)
 * @param list<string> $on wf6_interfaces_on()
 * @param array<string, array<string, string>> $status dpinger_status()
 * @param array<string, array<string, string|int|float>> $instances dpinger_instances(true)
 * @param array{socket: callable(string): bool, pid: callable(string): int, age: callable(int): ?int,
 *              ifconfig: callable(string): string} $read wf_live_reads()
 * @return array{ipv6: array{mode: 'off'|'log'|'block', gateways: array<string, array>, duplicates: list<string>,
 *                           unresolved: list<string>, error: ?string}, drift: list<string>}
 *     gateways: wf_gateway_read()'s rows by name, each with interface_on, whether its interface is enabled; duplicates: the
 *     names of the others on their interfaces; unresolved: UUIDs
 */
function wf_ipv6_read(array $uuids, string $mode, array $all, array $on, array $status, array $instances, array $read): array
{
    $rows = wf6_rows($uuids, $all, $on);
    $uuidOf = fn (array $row): string => (string)$all[$row['name']]['uuid'];
    $unresolved = array_values(array_diff($uuids, array_map($uuidOf, $rows)));
    $picked = wf6_per_interface($rows);
    $gateways = [];
    $monitors = [];
    foreach ($picked['use'] as $row) {
        $name = $row['name'];
        if (!wf_name_ok($name) || !wf_if_ok($row['if'])) {
            $unresolved[] = $uuidOf($row);
            continue;
        }
        $st = $status[$name] ?? null;
        $r = wf_gateway_read($name, $all[$name], $st, $read);
        $gateways[$name] = $r['row'] + ['interface_on' => $row['interface_on']];
        $monitors[$name] = ['instance' => $instances[$name] ?? null, 'status' => $st, 'read' => $r,
                            'monitored' => wf_unjudgeable($r['row']) === null];
    }
    return ['ipv6' => ['mode' => $mode, 'gateways' => $gateways, 'duplicates' => $picked['duplicates'],
                       'unresolved' => $unresolved, 'error' => null],
            'drift' => wf_contract_monitors([], $monitors, '')['ipv6']];
}

/**
 * The IPv6 part of the snapshot. An error in it is kept in it, so that it never costs an IPv4 evaluation.
 *
 * @param callable(): array{ipv6: array, drift: list<string>} $part wf_ipv6_read() with the settings it needs
 * @return array{ipv6: array{mode: 'off'|'log'|'block', gateways: array<string, array>, duplicates: list<string>,
 *                           unresolved: list<string>, error: ?string}, drift: list<string>}
 *     error: in printable ASCII, as it goes into files; with one, nothing else in it is to be used
 */
function wf_ipv6_try(callable $part): array
{
    try {
        return $part();
    } catch (Throwable $e) {
        return ['ipv6' => ['mode' => WF6_OFF, 'gateways' => [], 'duplicates' => [], 'unresolved' => [],
                           'error' => (string)preg_replace('/[^\x20-\x7E]/', '?', $e->getMessage())], 'drift' => []];
    }
}

/**
 * @return array{now: int, boot_id: string, release: ?string, failback_now: bool, enabled: bool, dry: bool, failback: bool,
 *               failback_delay: int, tailscale_restart: bool,
 *               default_gw: ?string,
 *               wans: array<string, array{uuid: string, gateway_ip: string, if: string, interface: string,
 *                                         route_target: string, rank: int, disabled: bool, monitor_disable: bool,
 *                                         force_down: bool, status: string, present: bool, tilde: bool, carrier: bool,
 *                                         has_ipv4: bool, loss: ?float, sock_age: ?int, losslow: float, losshigh: float,
 *                                         time_period: int, interval: int, loss_interval: int}>,
 *               unresolved: list<string>,
 *               holds: array<string, array{boot: string, since: int}>, holds_stale: list<string>, holds_dupes: list<string>,
 *               legacy_held: list<string>, force_down: array<string, bool>,
 *               contract: array{judging: list<string>, command: list<string>, failback: list<string>, tailscale: list<string>,
 *                               removal: list<string>, names: list<string>, watcher: list<string>, ipv6: list<string>},
 *               ipv6: array{mode: 'off'|'log'|'block', gateways: array<string, array>, duplicates: list<string>,
 *                           unresolved: list<string>, error: ?string},
 *               rules_record: ?array{checksum: string, pfctl: string, check: string, boot_id: string}}
 *     wans: by gateway name; disabled and monitor_disable are the gateway's own settings, either of which means the
 *     engine can never judge it (wf_unjudgeable());
 *     holds: the hold records by gateway name, as found; whose they are is the planner's to prove (wf_reconcile());
 *     ipv6: wf_ipv6_read()'s, or its error (wf_ipv6_try());
 *     legacy_held: the gateways 1.3_1's held list names while it is still in the config;
 *     contract.failback: read only while failback is on, since its drift suspends failback alone; WF_UNREAD_RULES in it
 *     is a rule listing that could not be read, which wf_contract_kept() resolves before anything acts on it. The
 *     rules are listed only when pf's checksum, pfctl, the check or the boot differ from the last clean listing's;
 *     rules_record: that gate's new record, null when there is none; only an evaluation, under its lock, saves it
 */
function wf_snapshot(): array
{
    $now = time();
    $mdl = new \OPNsense\WanFailover\WanFailover();
    $all = (new \OPNsense\Routing\Gateways())->gatewaysIndexedByName(true);
    $nameByUuid = [];
    $forceDown = [];
    foreach ($all as $name => $g) {
        if (!empty($g['uuid'])) {
            $nameByUuid[(string)$g['uuid']] = (string)$name;
        }
        $forceDown[(string)$name] = !empty($g['force_down']);
    }
    $wansRes = wf_resolve_uuids(wf_model_list($mdl->wans), $nameByUuid);
    /* a name or interface that is not a plain token never reaches a path or a command: the WAN is unresolved */
    $usable = [];
    foreach ($wansRes['names'] as $name) {
        $g = $all[$name];
        if (wf_name_ok($name) && wf_if_ok((string)($g['if'] ?? ''))) {
            $usable[] = $name;
        } else {
            $wansRes['unresolved'][] = (string)($g['uuid'] ?? $name);
        }
    }
    $wansRes['names'] = $usable;
    $holds = wf_resolve_records((new \OPNsense\WanFailover\Holds())->records(), $nameByUuid);
    $legacyCsv = wf_holds_legacy_csv();
    $legacy = $legacyCsv === null ? [] : array_values(wf_legacy_entries($legacyCsv, $nameByUuid)['named']);
    $status = dpinger_status();
    $instances = dpinger_instances(true);
    $defaultOut = (string)shell_exec('/sbin/route -n get -inet default 2>/dev/null');
    /* the route-format check probes the loopback route, which always exists; the default route can be
     * missing for a moment while routing is reconfigured, which is not a format drift */
    $loopbackOut = (string)shell_exec('/sbin/route -n get -inet 127.0.0.1 2>/dev/null');
    $wans = [];
    $monitors = [];
    $reads = wf_live_reads();
    foreach ($wansRes['names'] as $name) {
        $g = $all[$name];
        if (($g['ipprotocol'] ?? '') !== 'inet') {
            $wansRes['unresolved'][] = (string)($g['uuid'] ?? $name);
            continue;
        }
        $st = $status[$name] ?? null;
        $r = wf_gateway_read($name, $g, $st, $reads);
        $wans[$name] = $r['row'];
        /* core runs a dpinger only for a gateway the engine can judge */
        $monitors[$name] = ['instance' => $instances[$name] ?? null, 'status' => $st, 'read' => $r,
                            'monitored' => wf_unjudgeable($r['row']) === null];
    }
    $drift = wf_contract_monitors($monitors, [], $loopbackOut);
    $ipv6 = wf_ipv6_try(fn (): array => wf_ipv6_read(wf_model_list($mdl->ipv6_gateways),
        wf6_mode($mdl->ipv6_create->isEqual('1'), $mdl->ipv6_enabled->isEqual('1')), $all,
        wf6_interfaces_on(\OPNsense\Core\Config::getInstance()->object()->interfaces), $status, $instances, $reads));
    foreach (wf_core_rank(array_map('strval', array_keys($all)), array_keys($wans)) as $name => $rank) {
        $wans[$name]['rank'] = $rank;
    }
    $read = fn (string $f): ?string => is_readable($f) ? (string)file_get_contents($f) : null;
    $a = '/usr/local/opnsense/service/conf/actions.d/';
    $interfaceActions = $read($a . 'actions_interface.conf');
    $command = wf_contract_commands($interfaceActions, $read($a . 'actions_filter.conf'), $read('/usr/local/etc/rc'));
    $bootId = wf_boot_id();
    if ($bootId === '') {
        $command[] = 'kern.boot_id unreadable (a reboot the early hook missed would go unnoticed)';
    }
    $tsActions = $read($a . 'actions_tailscale.conf');
    $tailscale = wf_contract_tailscale($tsActions);
    $names = wf_contract_name_mask($read(WF_CORE_GATEWAYS_XML));
    $failbackOn = $mdl->failback->isEqual('1');
    $rules = ['drift' => null, 'record' => null];
    if ($failbackOn) {
        $rules = wf_rules_gate(wf_rules_record_load(WF_RULES_READ), wf_pfctl_hash(), wf_rules_check_hash(), $bootId,
            'wf_pf_checksum_read', fn (): ?string => wf_pf_listing('wf_pfctl_run', ['-vvsr']));
    }
    $failback = $failbackOn ? wf_contract_failback_drift($rules['drift'],
        wf_contract_groups_read(WF_CORE_GROUPS_CLASS, WF_CORE_GROUPS_METHOD)) : [];
    return [
        'now' => $now, 'boot_id' => $bootId, 'release' => null,
        'enabled' => $mdl->enabled->isEqual('1'), 'dry' => $mdl->dry->isEqual('1'),
        'failback' => $failbackOn, 'failback_delay' => (int)$mdl->failback_delay->getValue() * 60,
        'failback_now' => false,
        'tailscale_restart' => $mdl->tailscale_restart->isEqual('1') && $tsActions !== null && $tailscale === [],
        'default_gw' => wf_route_get_target(wf_parse_route_get($defaultOut)),
        'wans' => $wans, 'unresolved' => $wansRes['unresolved'],
        'holds' => $holds['holds'], 'holds_stale' => $holds['stale'], 'holds_dupes' => $holds['dupes'],
        'legacy_held' => $legacy, 'force_down' => $forceDown,
        'contract' => ['judging' => $drift['judging'], 'command' => $command, 'failback' => $failback,
                       'tailscale' => $tailscale, 'removal' => wf_contract_removal($interfaceActions, $read($a . 'actions_cron.conf')),
                       'names' => $names,
                       'watcher' => wf_contract_watcher($read(WF_CORE_WATCHER_SCRIPT), $read(WF_CORE_DPINGER_INC),
                           $read(WF_CORE_STATIC_ROUTE)),
                       'ipv6' => $ipv6['drift']],
        'ipv6' => $ipv6['ipv6'],
        'rules_record' => $rules['record'],
    ];
}

/**
 * Both listings are read through wf_pf_listing(), once more when cut short. drift is the failback contract on this
 * read's own rule listing and groups (wf_contract_failback()), after WF_UNREAD_STATES when the state listing could not
 * be read; such a read never parses (selfcheck false). Groups that cannot be read, or a group whose shape drifted, give
 * no preference (wf_rule_pref()), so the read never throws on them.
 *
 * @param array<string, string> $wanTargets WAN name => route target
 * @return array{flows: list<array>, renderings: array<string, list<array>>, pinned: array<string, true>,
 *               rule_pref: array<string, list<string>>, default: ?string, selfcheck: bool, drift: list<string>,
 *               raw_states: string, raw_rules: string} raw_states, raw_rules: empty when unread
 */
function wf_snapshot_pf(array $wanTargets): array
{
    $readStates = wf_pf_listing('wf_pfctl_run', ['-vvss']);
    $readRules = wf_pf_listing('wf_pfctl_run', ['-vvsr']);
    $rawStates = $readStates ?? '';
    $rawRules = $readRules ?? '';
    $states = wf_parse_states($rawStates);
    $flows = wf_flows($states, array_flip($wanTargets));
    $pinned = wf_pinned_hosts($flows, function (string $host, array $f): bool {
        $r = wf_route_get($host);
        return $r['destination'] !== null && $r['destination'] !== 'default'
            && wf_route_get_target($r) === wf_route_target((string)$f['anchor']['route_to_gw'], (string)$f['anchor']['route_to_if']);
    }, 200);
    $groups = wf_contract_groups_read(WF_CORE_GROUPS_CLASS, WF_CORE_GROUPS_METHOD);
    $ruleGateways = [];
    foreach ((new \OPNsense\Firewall\Filter())->rules->rule->iterateItems() as $uuid => $rule) {
        $ruleGateways[(string)$uuid] = (string)$rule->gateway->getValue();
    }
    $pref = wf_rule_pref($ruleGateways, $groups['groups']);
    $default = array_search(wf_live_default(), $wanTargets, true);
    return ['flows' => $flows, 'renderings' => wf_parse_rules($rawRules), 'pinned' => $pinned, 'rule_pref' => $pref,
            'default' => $default === false ? null : $default,
            'selfcheck' => $readStates !== null && wf_pf_selfcheck($rawStates, $states),
            'drift' => array_merge($readStates === null ? [WF_UNREAD_STATES] : [], wf_contract_failback($readRules, $groups)),
            'raw_states' => $rawStates, 'raw_rules' => $rawRules];
}
