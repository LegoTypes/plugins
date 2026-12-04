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
 *
 * Live collectors. Read-only: the plugin model, gateway groups and records and
 * status, the dpinger processes' ages, Unbound's state, forwarders and generated configuration, the resolver's
 * route, one sysctl, the core hook files and configd actions files the contract checks, and pf (the
 * ruleset checksum, the counting table, and the ruleset listing only when an evaluation finds no verdict for the
 * live checksum). Builds the Snapshot uu_plan() consumes (planner.php). The parsers are pure; the collectors are not
 * and run only where core is installed.
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/address.php';
require_once __DIR__ . '/zone.php';
require_once __DIR__ . '/log.php';
require_once __DIR__ . '/pfobserve.php';
require_once __DIR__ . '/rulesview.php';
require_once __DIR__ . '/state.php';
require_once __DIR__ . '/rulesmode.php';
require_once __DIR__ . '/planner.php';
require_once __DIR__ . '/views.php';
require_once __DIR__ . '/control.php';

/** Core's PHP library, loaded when a collector needs it so the parsers load anywhere. */
function uu_load_core(): void
{
    require_once 'config.inc';
    require_once 'util.inc';
    require_once 'interfaces.inc';
    require_once 'plugins.inc';
    require_once 'legacy_bindings.inc';
    require_once 'plugins.inc.d/dpinger.inc';
}

/**
 * `route -n get <family> <resolver>`. Only a host route for the resolver itself counts: the answer's destination is the
 * address asked for and carries HOST. A default or other covering route (an answer for another destination) is
 * absent, and so is any output without a destination. route(8) prints nothing on stdout for no route, a bad address
 * or a wrong family argument (IPv4: "not in table", IPv6: "route has not been found", both on stderr, which the
 * collectors drop), so those reach this parser as ''. Absent is the safe reading of a failure: apply only adds over an
 * absent route, route(8) refuses an add over a route that is there, and apply never deletes a route it cannot see.
 * A REJECT host route prints no gateway.
 *
 * @return array{present: bool, gateway: string, interface: string, reject: bool}
 */
function uu_parse_route_get(string $out): array
{
    $absent = ['present' => false, 'gateway' => '', 'interface' => '', 'reject' => false];
    if (preg_match('/^\s*route to:\s*(\S+)/m', $out, $to) !== 1
        || preg_match('/^\s*destination:\s*(\S+)/m', $out, $d) !== 1 || $d[1] !== $to[1]) {
        return $absent;
    }
    $flags = preg_match('/^\s*flags:\s*<([^>]*)>/m', $out, $f) === 1 ? explode(',', $f[1]) : [];
    if (!in_array('HOST', $flags, true)) {
        return $absent;
    }
    return [
        'present' => true,
        'gateway' => preg_match('/^\s*gateway:\s*(\S+)/m', $out, $g) === 1 ? $g[1] : '',
        'interface' => preg_match('/^\s*interface:\s*(\S+)/m', $out, $i) === 1 ? $i[1] : '',
        'reject' => in_array('REJECT', $flags, true),
    ];
}

/**
 * `unbound-control forward`: a space-separated address list, "off (using root hints)" when nothing is forwarded
 * (the empty list; Unbound 1.26.1 prints it after `forward_remove .`), or an error or anything else (null: the
 * channel did not answer).
 *
 * @return ?list<string>
 */
function uu_parse_forward(string $out): ?array
{
    $text = trim($out);
    if ($text === '') {
        return null;
    }
    if (preg_match('/^off(\s+\(using root hints\))?$/', $text) === 1) {
        return [];
    }
    $addrs = preg_split('/\s+/', $text) ?: [];
    foreach ($addrs as $addr) {
        if (!uu_forward_addr_ok($addr)) {
            return null;
        }
    }
    return array_values($addrs);
}

/** `sysctl -n` of an integer; null for empty output or anything that is not a non-negative integer. */
function uu_parse_sysctl_int(string $out): ?int
{
    $text = trim($out);
    return preg_match('/^\d+$/', $text) === 1 ? (int)$text : null;
}

/**
 * The command: value of one section of a configd actions file (actions_<service>.conf), as configd's parser reads
 * it: the section's command option (":" or "="), trimmed. Null when the section or its command is missing.
 */
function uu_configd_action_command(string $conf, string $section): ?string
{
    $in = false;
    foreach (preg_split('/\r?\n/', $conf) ?: [] as $line) {
        if (preg_match('/^\[(.+)\]\s*$/', $line, $m) === 1) {
            if ($in) {
                return null;
            }
            $in = $m[1] === $section;
        } elseif ($in && preg_match('/^command\s*[:=](.*)$/i', $line, $m) === 1) {
            return trim($m[1]);
        }
    }
    return null;
}

/**
 * The names of core's commands the plugin falls back to when configd does not answer that core's actions files no
 * longer run as the plugin's constants say, so a core change is noted as drift; an unreadable file counts as
 * changed.
 *
 * @return list<string>
 */
function uu_core_commands_changed(string $dir = '/usr/local/opnsense/service/conf/actions.d'): array
{
    $changed = [];
    foreach ([
        'filter reload' => ['actions_filter.conf', 'reload', UU_CORE_FILTER_RELOAD],
        'cron restart' => ['actions_cron.conf', 'restart', UU_CORE_CRON_RESTART],
        'unbound restart' => ['actions_unbound.conf', 'restart', UU_CORE_UNBOUND_RESTART],
    ] as $name => [$file, $section, $command]) {
        $conf = @file_get_contents("$dir/$file");
        if (!is_string($conf) || uu_configd_action_command($conf, $section) !== $command) {
            $changed[] = $name;
        }
    }
    return $changed;
}

/**
 * The core files the snapshot reads that core no longer keeps where the plugin's constants say, each as the text of
 * its contract note, so a moved file is named instead of reading as no data. dpinger's count as moved only when every
 * member core reads a loss for lacks its pid or socket file, so one dpinger restarting never raises it, and a member
 * with no loss judges nothing. Unbound's pidfile is unbound.conf's; a null $confText judges nothing (the contract
 * already fails "unbound.conf unreadable"). Pure.
 *
 * @param array<string, array{loss: string, pid: bool, sock: bool}> $dpinger per member: the loss core reads, whether
 *     its UU_DPINGER_PID file is readable, and whether its UU_DPINGER_SOCK file exists
 * @param ?string $confText unbound.conf as uu_conf_expanded_text() reads it (null: unreadable)
 * @return list<string>
 */
function uu_core_paths_changed(array $dpinger, ?string $confText): array
{
    $changed = [];
    $reading = array_filter($dpinger, fn (array $d): bool => uu_loss_value($d['loss']) !== null);
    if ($reading !== [] && array_filter($reading, fn (array $d): bool => $d['pid'] && $d['sock']) === []) {
        $sock = sprintf(UU_DPINGER_SOCK, '<gateway>');
        $changed[] = "dpinger's pid or socket file is not at " . sprintf(UU_DPINGER_PID, '<gateway>')
            . ' or .' . pathinfo($sock, PATHINFO_EXTENSION) . ' while core reads a loss: no member can settle';
    }
    if ($confText !== null) {
        $pidfile = uu_unbound_conf_pidfile($confText);
        if ($pidfile !== UU_UNBOUND_PID) {
            $changed[] = "Unbound's pidfile is " . ($pidfile ?? 'unset') . ' in unbound.conf, not ' . UU_UNBOUND_PID
                . ': Unbound reads as not running';
        }
    }
    return $changed;
}

/**
 * `ps -o pid= -o etimes=`: seconds since each process started. Monotonic, so a clock step cannot make a young
 * dpinger window look settled.
 *
 * @return array<int, int> pid => elapsed seconds
 */
function uu_parse_ps_etimes(string $out): array
{
    $ages = [];
    foreach (preg_split('/\R/', trim($out)) ?: [] as $line) {
        if (preg_match('/^\s*(\d+)\s+(\d+)\s*$/', $line, $m) === 1) {
            $ages[(int)$m[1]] = (int)$m[2];
        }
    }
    return $ages;
}

/**
 * The group's tiers, best first: names per tier, unused tiers (core fills 1 to 5, an unused one as [""]) and empty
 * names dropped.
 *
 * @param array{tiers?: array<array-key, list<string>>} $group one entry of getGroupsConfig()
 * @return list<list<string>>
 */
function uu_group_tiers(array $group): array
{
    $byKey = $group['tiers'] ?? [];
    ksort($byKey, SORT_NUMERIC);
    $tiers = [];
    foreach ($byKey as $names) {
        $tier = array_values(array_filter($names, fn (string $name): bool => $name !== ''));
        if ($tier !== []) {
            $tiers[] = $tier;
        }
    }
    return $tiers;
}

/**
 * The names of the gateways whose monitor address is the resolver, compared in canonical form; none for an empty or
 * unusable resolver.
 *
 * @param array<array-key, array<string, mixed>> $records gatewaysIndexedByName()'s shape
 * @return list<string>
 */
function uu_resolver_monitors(array $records, string $resolver): array
{
    $names = [];
    foreach ($records as $name => $gw) {
        if ($resolver !== '' && uu_ip_same((string)($gw['monitor'] ?? ''), $resolver)) {
            $names[] = (string)$name;
        }
    }
    return $names;
}

/**
 * The gateways whose pings the setting's blocks would stop: each that has a setting address as its monitor, a member of
 * the group or not. Not one that is disabled or has its monitoring off, as core starts no monitor for it
 * (dpinger_instances()). None while the plugin is off or its group is not found, as there is no setting address then.
 * The contract's list is uu_resolver_monitors()'s own, with every gateway.
 *
 * @param list<string> $settingAddresses uu_setting_addresses()
 * @param array<array-key, array<string, mixed>> $records gatewaysIndexedByName(true)'s shape
 * @return list<array{gateway: string, address: string}>
 */
function uu_rules_monitors(array $settingAddresses, array $records): array
{
    $monitored = array_filter($records,
        fn (array $gw): bool => empty($gw['disabled']) && empty($gw['monitor_disable']));
    $monitors = [];
    foreach ($settingAddresses as $address) {
        foreach (uu_resolver_monitors($monitored, $address) as $gateway) {
            $monitors[] = ['gateway' => $gateway, 'address' => $address];
        }
    }
    return $monitors;
}

/**
 * Whether plugins_scan() visits unbound.inc before unboundupstream.inc. Either missing is a fault: on an
 * installed box unboundupstream.inc is always scanned.
 *
 * @param list<string> $scanned the plugin names plugins_scan() returns, in its order
 */
function uu_unbound_sorts_first(array $scanned): bool
{
    if (!in_array('unbound', $scanned, true)) {
        return false;
    }
    if (!in_array('unboundupstream', $scanned, true)) {
        return false;
    }
    return array_search('unbound', $scanned, true) < array_search('unboundupstream', $scanned, true);
}

/**
 * Whether the plugin made the resolver's route: the REJECT host route (route(8) prints it on lo0 with no gateway),
 * or a route through a member's next hop on that member's device.
 *
 * @param array{present: bool, gateway: string, interface: string, reject: bool} $route
 * @param array<string, array{next_hop: string, if: string}> $members
 */
function uu_route_ours(array $route, array $members): bool
{
    if (!$route['present']) {
        return false;
    }
    if ($route['reject']) {
        return $route['interface'] === 'lo0';
    }
    if ($route['gateway'] === '') {
        return false;
    }
    foreach ($members as $m) {
        if (uu_next_hop($m['next_hop']) === uu_next_hop($route['gateway']) && $m['if'] === $route['interface']) {
            return true;
        }
    }
    return false;
}

/**
 * The members the renderer gives pass rules: those whose gateway record names an interface and that have a
 * resolver, each with it in canonical form. Members sharing an interface and a resolver share its rules, so the
 * verdict asks each for them.
 *
 * @param array<string, array{name: string, interface: string, if: string, resolver: string, next_hop: string,
 *     disabled: bool, force_down: bool, monitor_disable: bool, monitor: string, time_period: int, interval: int,
 *     loss_interval: int, losshigh: int}> $members
 * @return list<array{name: string, interface: string, if: string, resolver: string}>
 */
function uu_ruled_members(array $members): array
{
    $ruled = [];
    foreach ($members as $m) {
        $resolver = uu_ip_canonical($m['resolver']);
        if ($m['interface'] !== '' && $resolver !== null) {
            $ruled[] = ['name' => $m['name'], 'interface' => $m['interface'], 'if' => $m['if'],
                        'resolver' => $resolver];
        }
    }
    return $ruled;
}

/**
 * What pf says about the plugin's rules and its counting table, through pfctl. The rules come from the record while
 * its checksum is live and it was made for these inputs (uu_rules_inputs(): the mode, the members' interfaces, devices
 * and resolvers, and the Default), except that in block an evaluation (listRules) never reuses a recorded fault: it
 * lists again while the fault stands, and a status call shows it. Otherwise an evaluation lists the ruleset (again when
 * a reload straddled the first listing or pfctl cut it short) and returns a record to save, and a status call answers
 * verifying. The table's addresses are read only while the table exists.
 *
 * The verdict depends on two things the inputs do not have: whether the setting's rules are rendered, and the recorded
 * footprints. In log and off a record is used whatever it found, so its lines are judged again here, which costs no
 * listing. In block the record's verdict stands as it is.
 *
 * @param string $mode a UU_RULES_* mode
 * @param bool $rendered whether the setting's rules are: the plugin is on and its group found
 * @param list<array{name: string, interface: string, if: string, resolver: string}> $members uu_ruled_members()
 * @param list<string> $settingAddresses uu_setting_addresses(), the addresses the backstops and the table go to
 * @param list<array{resolver: string, interface: string}> $footprints uu_footprints_from_state()'s
 * @param string $default the Default resolver, canonical, or ''
 * @param ?array{checksum: string, inputs: string, at: int, loaded: bool, problems: list<string>,
 *     leftovers: list<string>, lines: list<string>} $record the saved verification
 * @param callable(list<string>): array{out: string, err: string} $pfctl runs /sbin/pfctl with these arguments and
 *     returns its stdout and stderr apart (uu_pfctl_run()); stderr only decides whether a listing is whole
 * @return array{rules: array{state: string, problems: list<string>, leftovers: list<string>, lines: ?list<string>,
 *         verified_at: ?int, record: ?array{checksum: string, inputs: string, at: int, loaded: bool,
 *         problems: list<string>, leftovers: list<string>, lines: list<string>}, pf_enabled: ?bool,
 *         confs: list<array<string, string|bool>>},
 *     block_table: array{table: ?array{addresses: int, references: int, out_block: int}, addresses: list<string>}}
 */
function uu_pf_observe(string $mode, bool $rendered, array $members, array $settingAddresses, array $footprints,
    string $default, ?array $record, int $wall, bool $listRules, callable $pfctl): array
{
    $confs = uu_rule_confs($mode, $rendered ? $members : [], true, $settingAddresses, $footprints);
    $judge = function (array $lines) use ($mode, $rendered, $members, $settingAddresses, $footprints): array {
        $others = uu_rules_match(uu_rule_confs($mode, [], false, [], $footprints), $lines)['rest'];
        return uu_rules_verdict($mode, $rendered, $others, $members, $settingAddresses);
    };
    $labels = uu_rules_labels($confs, $members, $settingAddresses, $record['lines'] ?? []);
    $enabled = null;
    $rules = uu_rules_check(
        $record,
        uu_rules_inputs($mode, $members, $default),
        $mode,
        function () use ($pfctl, &$enabled): ?string {
            $status = $pfctl(['-si', '-v'])['out'];
            $enabled = uu_pf_enabled($status);
            return uu_pf_checksum($status);
        },
        function () use ($pfctl): ?string {
            $run = $pfctl(['-vsr']);
            return uu_pf_listing_usable($run['err']) ? $run['out'] : null;
        },
        function (string $listing) use ($judge, $labels): array {
            $lines = uu_rules_own_lines($listing, $labels);
            return $judge($lines) + ['lines' => $lines];
        },
        $wall,
        $listRules
    );
    if ($mode !== UU_RULES_BLOCK && $rules['lines'] !== null) {
        $verdict = $judge($rules['lines']);
        $rules['state'] = $verdict['loaded'] ? 'loaded' : 'missing';
        $rules['problems'] = $verdict['problems'];
        $rules['leftovers'] = $verdict['leftovers'];
    }
    $table = uu_pf_table($pfctl(['-vvsTables'])['out'], UU_BLOCK_TABLE);
    $addresses = $table === null ? [] : uu_pf_show_addresses($pfctl(['-t', UU_BLOCK_TABLE, '-T', 'show'])['out']);
    return ['rules' => $rules + ['pf_enabled' => $enabled, 'confs' => $confs],
            'block_table' => ['table' => $table, 'addresses' => $addresses]];
}

/**
 * The rules as the snapshot keeps them: what the hook would register for these settings and this state (confs), pf's
 * verdict on it, a row per rule and the summary (rulesview.php), and beside them the counting table and what the
 * contract is told. The contract's grace is uu_rules_grace()'s, from the mode the state records; live is a plugin that
 * is on and not in dry run; blocks_left is uu_rules_blocks_left()'s, and false while pf is off, as an old block then
 * stops nothing.
 *
 * When the ruleset changed, or pfctl cut the listing short, at every try, an evaluation keeps the record made for these
 * inputs (uu_rules_check()). The rows and the summary then come from that record's lines, so they speak for the ruleset
 * at verified_at and not for the one in pf now. A status call never lists, so it reads verifying there.
 *
 * monitors, in log only, are the gateways whose pings the blocks would stop (uu_rules_monitors()).
 *
 * The devices of the rows come from the members, then from the footprints' own routes, then from every gateway record.
 * An interface with 6rd or 6to4 has a second device for IPv6 (core's Util::getRealInterface()), so a record alone could
 * name the IPv4 one for an IPv6 footprint. The records name the interface of a footprint's rules once the state records
 * the footprint no more.
 *
 * @param array{enabled: bool, dry_run: bool, default: string, rules_mode: string, saved_at: ?int} $settings
 * @param array<string, array{name: string, interface: string, if: string, resolver: string, next_hop: string,
 *     disabled: bool, force_down: bool, monitor_disable: bool, monitor: string, time_period: int, interval: int,
 *     loss_interval: int, losshigh: int}> $members
 * @param array<array-key, array<string, mixed>> $records gatewaysIndexedByName(true)'s shape
 * @param array{version: int, mode: string, member: ?string,
 *     timers: array<string, array{usable_since: ?int, counted: int, last_at: ?int, resolver_failed_until: ?int,
 *     probe_failures: int,
 *         last_down: ?array{at: int, reason: string}, resolver: string}>, control_failures: int,
 *     control_silent_since: ?int,
 *     last_switch: ?array{at: int, from: string, to: string, reason: string},
 *     checks: array{direct: ?array{ok: bool, at: int, member: string}, unbound: ?array{ok: bool, at: int,
 *     member: string}}, tls_applied: ?bool, blocked: ?int,
 *     addresses: array<string, array{route: ?array{kind: string, next_hop: string, if: string},
 *         forwarded: bool, released_at: ?int}>,
 *     view: array{refuse: string, scope: string, nets: list<string>, problem: ?string,
 *         restarted: ?string, unwritable: int}, rules_mode: ?string} $st
 * @param ?array{checksum: string, inputs: string, at: int, loaded: bool, problems: list<string>,
 *     leftovers: list<string>, lines: list<string>} $record the saved verification
 * @param callable(list<string>): array{out: string, err: string} $pfctl
 * @return array{rules: array{state: string, problems: list<string>, leftovers: list<string>,
 *         lines: ?list<string>, verified_at: ?int, record: ?array{checksum: string, inputs: string, at: int,
 *         loaded: bool, problems: list<string>, leftovers: list<string>, lines: list<string>}, pf_enabled: ?bool,
 *         confs: list<array<string, string|bool>>, rows: list<array{kind: string, label: string, interface: string,
 *         to: string, family: string, state: string}>, summary: string,
 *         monitors: list<array{gateway: string, address: string}>},
 *     contract: array{state: string, problems: list<string>, leftovers: list<string>, mode: string, grace: bool,
 *         live: bool, blocks_left: bool},
 *     block_table: array{table: ?array{addresses: int, references: int, out_block: int}, addresses: list<string>}}
 */
function uu_rules_snapshot(array $settings, bool $groupFound, array $members, array $records, array $st, ?array $record,
    int $wall, bool $listRules, callable $pfctl): array
{
    $mode = $settings['rules_mode'];
    $setting = uu_setting_addresses(['settings' => $settings, 'contract_input' => ['group_found' => $groupFound],
        'members' => $members]);
    $footprints = uu_footprints_from_state($st, $records, $setting, $mode)['footprints'];
    $ruled = uu_ruled_members($members);
    $pf = uu_pf_observe($mode, $settings['enabled'] && $groupFound, $ruled, $setting, $footprints, $settings['default'],
        $record, $wall, $listRules, $pfctl);
    $rules = $pf['rules'];
    $devices = array_column($ruled, 'if', 'interface');
    foreach ($footprints as $footprint) {
        $route = uu_state_route_record($st, $footprint['resolver']);
        if ($footprint['interface'] !== '' && $route !== null) {
            $devices += [$footprint['interface'] => $route['if']];
        }
    }
    foreach ($records as $gateway) {
        $devices += [(string)($gateway['interface'] ?? '') => (string)($gateway['if'] ?? '')];
    }
    $checkState = $rules['state'] === 'missing' && $rules['lines'] === null ? 'unknown' : $rules['state'];
    $rows = uu_rules_rows($rules['confs'], $rules['lines'], $checkState, $devices);
    $summary = uu_rules_summary($mode, $settings['enabled'], $groupFound, $rules['pf_enabled'], $checkState, $rows);
    return [
        'rules' => $rules + ['rows' => $rows, 'summary' => $summary,
            'monitors' => $mode === UU_RULES_LOG ? uu_rules_monitors($setting, $records) : []],
        'contract' => ['state' => $rules['state'], 'problems' => $rules['problems'], 'leftovers' => $rules['leftovers'],
            'mode' => $mode, 'grace' => uu_rules_grace($st['rules_mode'], $mode, $settings['saved_at'], $wall),
            'live' => $settings['enabled'] && !$settings['dry_run'],
            'blocks_left' => $rules['pf_enabled'] !== false && uu_rules_blocks_left($rows)],
        'block_table' => $pf['block_table'],
    ];
}

/**
 * /sbin/pfctl with these arguments, no shell, its stdout and stderr apart: stderr goes to a temporary file, so a
 * long listing cannot block on a full pipe and no stderr line (pfctl's ALTQ notices on every call, or
 * `pfctl: DIOCGETRULE: Device busy` when a load cut a listing short) ever reaches a parser. A pfctl that cannot
 * be started, or that exits non-zero (a signal mid-listing too), gets a `pfctl:` line on stderr, so its listing
 * is unusable (uu_pf_listing_usable()); its stdout is kept, and nothing else reads stderr. The temporary file
 * lives in the root-only run directory, never in world-writable /tmp: tempnam() silently falls back to the
 * system temporary directory when runDir is unusable, so a file anywhere else is removed and pfctl is not run.
 * The temporary file goes in every case. $binary and $runDir are for the tests.
 *
 * @param list<string> $args
 * @return array{out: string, err: string}
 */
function uu_pfctl_run(array $args, string $binary = '/sbin/pfctl', string $runDir = UU_RUN_DIR): array
{
    /* @: the fallback's notice would reach PHP_errors.log; the dirname check below refuses that file */
    $errFile = @tempnam($runDir, 'uu_pfctl');
    if ($errFile !== false && dirname($errFile) !== $runDir) {
        unlink($errFile);
        $errFile = false;
    }
    if ($errFile === false) {
        return ['out' => '', 'err' => 'pfctl: no temporary file for its stderr'];
    }
    try {
        $pipes = [];
        $proc = proc_open(array_merge([$binary], $args),
            [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $errFile, 'w']], $pipes);
        if (!is_resource($proc)) {
            return ['out' => '', 'err' => 'pfctl: could not be started'];
        }
        $out = (string)stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $rc = proc_close($proc);
        $err = (string)file_get_contents($errFile);
        if ($rc !== 0) {
            $err .= ($err === '' || str_ends_with($err, "\n") ? '' : "\n") . 'pfctl: exit ' . $rc . "\n";
        }
        return ['out' => $out, 'err' => $err];
    } finally {
        if (is_file($errFile)) {
            unlink($errFile);
        }
    }
}

/**
 * A live route equal to the one the plugin last installed for that address (the route record of its entry in the
 * state's addresses, uu_state_route_record()) is the plugin's own even when no current member explains it, so a group
 * renamed or deleted in tunnel mode lets fallback and stop replace or delete the plugin's stale route instead of
 * reading it as foreign. Per address: each adopted address leaves contract_input.foreign. evaluate.php applies it to
 * every snapshot before planning; a route matching neither stays foreign.
 *
 * @param array{now: int, wall: int,
 *     settings: array{enabled: bool, dry_run: bool, group: string, default: string,
 *         rows: array<string, string>, failback_delay: int, fallback: bool,
 *         fail_closed: list<string>, fail_closed_networks: list<string>,
 *         rules_mode: string, saved_at: ?int},
 *     trigger: string, tiers: list<list<string>>, family: string,
 *     members: array<string, array{name: string, interface: string, if: string, ipprotocol: string,
 *         resolver: string, next_hop: string, disabled: bool, force_down: bool, monitor_disable: bool,
 *         monitor: string, time_period: int, interval: int, loss_interval: int, losshigh: int}>,
 *     probes: array<string, array{status: string, loss: string, sock_age: ?int, cached: ?string}>,
 *     named: list<string>, stop: ?string,
 *     unbound: array{enabled: bool, pid_alive: bool, control_ok: bool, live_root: ?list<string>},
 *     zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *     routes: array<string, array{present: bool, gateway: string, interface: string, reject: bool,
 *         ours: bool}>,
 *     route_flags: array<string, list<string>>,
 *     fib_sync_ms: ?int,
 *     contract_input: array{unbound_hooks_registered: bool, unbound_sorts_first: bool, groups_have_tiers: bool,
 *         status_fields: bool, monitors: array<string, list<string>>, statics: array<string, list<string>>,
 *         unmonitored_members: list<string>, foreign: list<string>, member_resolvers: array<string, string>,
 *         resolver_notes: list<string>, no_next_hop: list<string>,
 *         rules: array{state: string, problems: list<string>, leftovers: list<string>, mode: string,
 *             grace: bool, live: bool, blocks_left: bool},
 *         zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *         fib_sync_ms: ?int, cacheflush: bool, group_found: bool, members: int, core_commands: list<string>,
 *         core_paths: list<string>, unbound_conf: ?array{do_ip4: bool, do_ip6: bool, outgoing_interface: bool},
 *         group_family: string, mixed_family: bool, family_mismatch: list<string>},
 *     rules: array{state: string, problems: list<string>, leftovers: list<string>, lines: ?list<string>,
 *         verified_at: ?int, record: ?array{checksum: string, inputs: string, at: int, loaded: bool,
 *         problems: list<string>, leftovers: list<string>, lines: list<string>}, pf_enabled: ?bool,
 *         confs: list<array<string, string|bool>>, rows: list<array{kind: string, label: string,
 *         interface: string, to: string, family: string, state: string}>, summary: string,
 *         monitors: list<array{gateway: string, address: string}>},
 *     block_table: array{table: ?array{addresses: int, references: int, out_block: int}, addresses: list<string>},
 *     upgrade: bool,
 *     view: array{scope: string, nets: list<string>, notes: list<string>, acl: ?array{nodes: list<array{net: string,
 *         action: string}>, foreign: list<string>}, zones: ?array<string, string>, data: ?list<string>,
 *         loaded: string, view_zones: array<string, string>, view_data: list<string>, file: ?string,
 *         copy: ?string, file_present: bool}} $s
 * @param array<string, array{route: ?array{kind: string, next_hop: string, if: string}, forwarded: bool,
 *     released_at: ?int}> $addresses the saved state's map
 * @return array{now: int, wall: int,
 *     settings: array{enabled: bool, dry_run: bool, group: string, default: string,
 *         rows: array<string, string>, failback_delay: int, fallback: bool,
 *         fail_closed: list<string>, fail_closed_networks: list<string>,
 *         rules_mode: string, saved_at: ?int},
 *     trigger: string, tiers: list<list<string>>, family: string,
 *     members: array<string, array{name: string, interface: string, if: string, ipprotocol: string,
 *         resolver: string, next_hop: string, disabled: bool, force_down: bool, monitor_disable: bool,
 *         monitor: string, time_period: int, interval: int, loss_interval: int, losshigh: int}>,
 *     probes: array<string, array{status: string, loss: string, sock_age: ?int, cached: ?string}>,
 *     named: list<string>, stop: ?string,
 *     unbound: array{enabled: bool, pid_alive: bool, control_ok: bool, live_root: ?list<string>},
 *     zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *     routes: array<string, array{present: bool, gateway: string, interface: string, reject: bool,
 *         ours: bool}>,
 *     route_flags: array<string, list<string>>,
 *     fib_sync_ms: ?int,
 *     contract_input: array{unbound_hooks_registered: bool, unbound_sorts_first: bool, groups_have_tiers: bool,
 *         status_fields: bool, monitors: array<string, list<string>>, statics: array<string, list<string>>,
 *         unmonitored_members: list<string>, foreign: list<string>, member_resolvers: array<string, string>,
 *         resolver_notes: list<string>, no_next_hop: list<string>,
 *         rules: array{state: string, problems: list<string>, leftovers: list<string>, mode: string,
 *             grace: bool, live: bool, blocks_left: bool},
 *         zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *         fib_sync_ms: ?int, cacheflush: bool, group_found: bool, members: int, core_commands: list<string>,
 *         core_paths: list<string>, unbound_conf: ?array{do_ip4: bool, do_ip6: bool, outgoing_interface: bool},
 *         group_family: string, mixed_family: bool, family_mismatch: list<string>},
 *     rules: array{state: string, problems: list<string>, leftovers: list<string>, lines: ?list<string>,
 *         verified_at: ?int, record: ?array{checksum: string, inputs: string, at: int, loaded: bool,
 *         problems: list<string>, leftovers: list<string>, lines: list<string>}, pf_enabled: ?bool,
 *         confs: list<array<string, string|bool>>, rows: list<array{kind: string, label: string,
 *         interface: string, to: string, family: string, state: string}>, summary: string,
 *         monitors: list<array{gateway: string, address: string}>},
 *     block_table: array{table: ?array{addresses: int, references: int, out_block: int}, addresses: list<string>},
 *     upgrade: bool,
 *     view: array{scope: string, nets: list<string>, notes: list<string>, acl: ?array{nodes: list<array{net: string,
 *         action: string}>, foreign: list<string>}, zones: ?array<string, string>, data: ?list<string>,
 *         loaded: string, view_zones: array<string, string>, view_data: list<string>, file: ?string,
 *         copy: ?string, file_present: bool}}
 */
function uu_route_adopt(array $s, array $addresses): array
{
    $adopted = [];
    foreach ($s['routes'] as $address => $route) {
        $address = (string)$address;
        $installed = uu_state_route_record(['addresses' => $addresses], $address);
        if ($installed === null || !$route['present'] || $route['ours']) {
            continue;
        }
        $matches = $installed['kind'] === 'reject'
            ? $route['reject'] && $route['interface'] === $installed['if']
            : $installed['kind'] === 'member' && !$route['reject'] && $route['gateway'] !== ''
                && uu_next_hop($route['gateway']) === uu_next_hop($installed['next_hop'])
                && $route['interface'] === $installed['if'];
        if ($matches) {
            $s['routes'][$address]['ours'] = true;
            $adopted[] = $address;
        }
    }
    if ($adopted === []) {
        return $s;
    }
    $s['contract_input']['foreign'] = array_values(array_diff($s['contract_input']['foreign'], $adopted));
    return $s;
}

/**
 * The settings as the scripts use them, checked again where they are used: a restored configuration bypasses the
 * model's masks. A Default resolver (the model's resolver field) that is not an IPv4 or IPv6 address, or is one the
 * model refuses (link-local, multicast, loopback, unspecified), is '' (unset) and any other is its canonical form, the
 * per-member rows are uu_rows_clean()'s, a failback_delay is clamped to 60..UU_FAILBACK_DELAY_MAX, a group id that is
 * not a UUID is ''. One problem per substitution; none quotes the value.
 *
 * fallback is false only for "0"; fail_closed and fail_closed_networks are the model's comma lists, sorted with
 * duplicates removed, the networks in canonical form and a value that is no network dropped with its own problem.
 *
 * @param array{resolver: string, rows: list<array{gateway: string, address: string}>,
 *     failback_delay: string, group_uuid: string, fallback: string, fail_closed: string,
 *     fail_closed_networks: string} $raw
 * @return array{settings: array{default: string, rows: array<string, string>,
 *     failback_delay: int, group_uuid: string, fallback: bool, fail_closed: list<string>,
 *     fail_closed_networks: list<string>}, problems: list<string>}
 *   rows: gateway UUID => canonical address
 */
function uu_settings_clean(array $raw): array
{
    $problems = [];
    $resolver = $raw['resolver'];
    if ($resolver !== '') {
        $refused = uu_resolver_refusal($resolver);
        if ($refused !== null) {
            $problems[] = 'settings: the resolver is ' . $refused . '; evaluating as unset';
            $resolver = '';
        } else {
            $resolver = uu_ip_canonical($resolver) ?? '';
        }
    }
    $rows = uu_rows_clean($raw['rows']);
    array_push($problems, ...$rows['problems']);
    if (preg_match('/^\d+$/D', $raw['failback_delay']) !== 1) {
        $problems[] = 'settings: failback delay is not a number of seconds; using ' . UU_FAILBACK_DEFAULT;
        $delay = UU_FAILBACK_DEFAULT;
    } else {
        $delay = (int)$raw['failback_delay'];
        if ($delay < 60 || $delay > UU_FAILBACK_DELAY_MAX) {
            $problems[] = 'settings: failback delay is outside 60 to ' . UU_FAILBACK_DELAY_MAX . ' seconds; clamped';
            $delay = max(60, min(UU_FAILBACK_DELAY_MAX, $delay));
        }
    }
    $uuid = $raw['group_uuid'];
    if ($uuid !== '' && preg_match('/^[0-9a-f-]{36}$/D', $uuid) !== 1) {
        $problems[] = 'settings: gateway group is not an id; evaluating as none chosen';
        $uuid = '';
    }
    $interfaces = array_values(array_unique(array_filter(explode(',', $raw['fail_closed']), 'strlen')));
    sort($interfaces);
    $networks = [];
    foreach (array_filter(explode(',', $raw['fail_closed_networks']), 'strlen') as $entry) {
        $read = uu_net_entry($entry, UU_NET_LENGTH_DIGITS);
        $addr = $read === null ? null : uu_ip_canonical($read['addr']);
        if ($read === null || $addr === null || $read['len'] > (uu_ip_family($addr) === 'inet6' ? 128 : 32)) {
            $problems[] = 'settings: fail-closed network ' . $entry . ' is not a network; ignored';
            continue;
        }
        $networks[$addr . '/' . $read['len']] = true;
    }
    $networks = array_keys($networks);
    sort($networks);
    return ['settings' => ['default' => $resolver, 'rows' => $rows['rows'],
                           'failback_delay' => $delay, 'group_uuid' => $uuid, 'fallback' => $raw['fallback'] !== '0',
                           'fail_closed' => $interfaces, 'fail_closed_networks' => $networks],
            'problems' => $problems];
}

/**
 * The plugin's settings, cleaned by uu_settings_clean(). The group is the NAME of the gateway group the stored
 * UUID points at, '' when the group is gone or none is chosen. default is the Default resolver, rows the per-member
 * rows by gateway UUID. $warn logs each
 * substitution at LOG_WARNING: the evaluations pass it, status (polled every 30 s, so it would repeat the line) and
 * record do not. rules_mode is the firewall rules' mode (uu_rules_mode_stored()), whatever enabled and the group say.
 * saved_at is when the settings were last saved, in whole wall-clock seconds, null when the configuration does not say.
 *
 * @return array{enabled: bool, dry_run: bool, group: string, default: string,
 *     rows: array<string, string>, failback_delay: int, fallback: bool,
 *     fail_closed: list<string>, fail_closed_networks: list<string>,
 *     rules_mode: string, saved_at: ?int}
 */
function uu_settings(bool $warn = false): array
{
    uu_load_core();
    $mdl = new \OPNsense\UnboundUpstream\UnboundUpstream();
    $rows = [];
    foreach ($mdl->resolvers->resolver->iterateItems() as $row) {
        $rows[] = ['gateway' => $row->gateway->getValue(), 'address' => $row->address->getValue()];
    }
    $clean = uu_settings_clean([
        'resolver' => $mdl->resolver->getValue(),
        'rows' => $rows,
        'failback_delay' => $mdl->failback_delay->getValue(),
        'group_uuid' => $mdl->gateway_group->getValue(),
        'fallback' => $mdl->fallback->getValue(),
        'fail_closed' => $mdl->fail_closed->getValue(),
        'fail_closed_networks' => $mdl->fail_closed_networks->getValue(),
    ]);
    if ($warn) {
        foreach ($clean['problems'] as $problem) {
            uu_log($problem, LOG_WARNING);
        }
    }
    $uuid = $clean['settings']['group_uuid'];
    $group = '';
    foreach ((new \OPNsense\Routing\GatewayGroups())->gateway_group->iterateItems() as $key => $item) {
        if ($uuid !== '' && (string)$key === $uuid) {
            $group = $item->name->getValue();
        }
    }
    $savedAt = (int)\OPNsense\UnboundUpstream\UnboundUpstream::persistedAt();
    return [
        'enabled' => $mdl->enabled->isEqual('1'),
        'dry_run' => $mdl->dry_run->isEqual('1'),
        'group' => $group,
        'default' => $clean['settings']['default'],
        'rows' => $clean['settings']['rows'],
        'failback_delay' => $clean['settings']['failback_delay'],
        'fallback' => $clean['settings']['fallback'],
        'fail_closed' => $clean['settings']['fail_closed'],
        'fail_closed_networks' => $clean['settings']['fail_closed_networks'],
        'rules_mode' => uu_rules_mode_stored($mdl->rules_create->getValue(), $mdl->rules_enabled->getValue()),
        'saved_at' => $savedAt === 0 ? null : $savedAt,
    ];
}

/**
 * Unbound's live root forwarders through the control channel; null when it does not answer in time.
 *
 * @return ?list<string>
 */
function uu_live_root(): ?array
{
    $out = [];
    $rc = 0;
    exec('/usr/bin/timeout ' . UU_CONTROL_CALL_TIMEOUT_SECONDS
        . ' /usr/local/sbin/unbound-control -c /var/unbound/unbound.conf forward 2>&1', $out, $rc);
    return $rc === 0 ? uu_parse_forward(implode("\n", $out)) : null;
}

/**
 * Unbound's generated configuration files, in file-name order, as zone_read.py reads them: no path in the
 * directory is resolved through a link, so no device behind one is ever looked up (devfs clones tun and tap
 * interfaces on a lookup), and a file over UU_FILE_MAX_BYTES gives its first UU_FILE_MAX_BYTES up to the last line
 * end in them, so a large blocklist file still counts and a line the cut falls in (a forward-addr) is dropped whole.
 * The files are core's, written as root, but the directory belongs to Unbound's chroot, which uid unbound can write.
 * The helper runs from its argv (no shell) for at most $seconds. Null when the read failed, so the root zone reads
 * as unreadable and never as "no . zone", which would restore recursion over the WAN: a helper that cannot start,
 * runs past that (it is killed), exits non-zero (a DIR it cannot reach) or prints anything uu_zone_decode() refuses,
 * and a *.conf entry it skipped (a link, anything but a regular file, a file it cannot open or read), which may be
 * the one holding the root zone; never the empty list, which means no files. It logs nothing: status runs it every
 * 30 s, and the stop or contract that reads the zone names the problem. $dir, $helper and $seconds are for the
 * tests.
 *
 * @return ?list<string>
 */
function uu_zone_texts(string $dir = '/var/unbound/etc', string $helper = __DIR__ . '/../zone_read.py',
    int $seconds = UU_ZONE_READ_SECONDS): ?array
{
    $doc = uu_zone_read_run([$dir], $helper, $seconds);
    return $doc === null || $doc['skipped'] > 0 ? null : $doc['texts'];
}

/**
 * Unbound's configuration as Unbound reads it: $path's text with every "include:" line replaced, in place, by the
 * included files' text (zone_read.py --conf, which does it all in one process, so the directory core empties and
 * refills at every Unbound start is looked at once: a file a glob listed that is gone by the time it is opened is no
 * file). The last "do-ip6:" line over the whole text is the one Unbound keeps. The rules are the helper's: globs, a
 * relative include taken from the last "directory:" line, a link or a non-regular file refused. A file over
 * UU_FILE_MAX_BYTES is cut after its last line end, so an option past the cut is not seen. An "include:" whose path is
 * on the next line is not followed (core never writes it). Null when anything is unreadable or the files exceed
 * UU_CONF_MAX_FILES or UU_CONF_MAX_BYTES (which also ends a loop): "could not look" is never "no override".
 * $helper and $seconds are for the tests.
 */
function uu_conf_expanded_text(string $path = '/var/unbound/unbound.conf',
    string $helper = __DIR__ . '/../zone_read.py', int $seconds = UU_ZONE_READ_SECONDS): ?string
{
    $doc = uu_zone_read_run(['--conf', $path], $helper, $seconds,
        [(string)UU_CONF_MAX_FILES, (string)UU_CONF_MAX_BYTES]);
    return $doc === null || $doc['skipped'] > 0 || count($doc['texts']) !== 1 ? null : $doc['texts'][0];
}

/**
 * zone_read.py run with $args (a DIR, or --conf and a PATH), UU_FILE_MAX_BYTES and $tail, from its argv (no
 * shell), for at most $seconds, its stdout decoded (uu_zone_decode()); null for a helper that cannot start, runs
 * past that (it is killed), exits non-zero or prints what the decoder refuses.
 *
 * @param list<string> $args
 * @param list<string> $tail
 * @return ?array{texts: list<string>, skipped: int}
 */
function uu_zone_read_run(array $args, string $helper, int $seconds, array $tail = []): ?array
{
    $pipes = [];
    $proc = @proc_open([UU_PYTHON, '-I', $helper, ...$args, (string)UU_FILE_MAX_BYTES, ...$tail],
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
    if (!is_resource($proc)) {
        return null;
    }
    $deadline = hrtime(true) + $seconds * 1000000000;
    $out = '';
    $exit = null;
    try {
        stream_set_blocking($pipes[1], false);
        while (!feof($pipes[1])) {
            $left = $deadline - hrtime(true);
            $ready = [$pipes[1]];
            $none = null;
            if ($left <= 0
                || @stream_select($ready, $none, $none, intdiv($left, 1000000000), intdiv($left % 1000000000, 1000))
                === false) {
                return null;
            }
            $out .= (string)fread($pipes[1], 65536);
        }
        $status = proc_get_status($proc);
        while ($status['running'] && hrtime(true) < $deadline) {
            usleep(10000);
            $status = proc_get_status($proc);
        }
        if ($status['running']) {
            return null;
        }
        $exit = $status['exitcode'];
    } finally {
        fclose($pipes[1]);
        if ($exit === null) {
            proc_terminate($proc, 9);
        }
        proc_close($proc);
    }
    return $exit === 0 ? uu_zone_decode($out) : null;
}

/**
 * zone_read.py's stdout, strictly: a JSON object with exactly texts, a list of base64 strings, each a file's bytes,
 * and skipped, the number of *.conf entries it skipped, a whole number. Null for anything else (bad JSON, a list, a
 * missing or extra key, texts that is not a list or holds a non-string or an entry that is not base64, skipped that
 * is not a whole number). Pure.
 *
 * @return ?array{texts: list<string>, skipped: int}
 */
function uu_zone_decode(string $stdout): ?array
{
    try {
        $doc = json_decode($stdout, false, 3, JSON_THROW_ON_ERROR);
    } catch (\JsonException) {
        return null;
    }
    if (!$doc instanceof \stdClass) {
        return null;
    }
    $keys = array_keys(get_object_vars($doc));
    sort($keys);
    if ($keys !== ['skipped', 'texts'] || !is_array($doc->texts) || !is_int($doc->skipped) || $doc->skipped < 0) {
        return null;
    }
    $texts = [];
    foreach ($doc->texts as $entry) {
        $text = is_string($entry) ? base64_decode($entry, true) : false;
        if ($text === false) {
            return null;
        }
        $texts[] = $text;
    }
    return ['texts' => $texts, 'skipped' => $doc->skipped];
}

/**
 * The interface addresses and devices the selected interfaces' networks come from, as core has them: each interface
 * id's device from the MVC configuration object, as the settings model reads it (never the legacy global, which a
 * config.inc loaded inside a function leaves empty).
 *
 * @return array{details: array<string, array{ipv4: list<array{ipaddr: string, subnetbits: int}>,
 *     ipv6: list<array{ipaddr: string, subnetbits: int, link-local: bool}>}>, devices: array<string, string>}
 */
function uu_view_core_interfaces(): array
{
    uu_load_core();
    return ['details' => legacy_interfaces_details(),
            'devices' => \OPNsense\UnboundUpstream\UnboundUpstream::interfaceDevices()];
}

/**
 * Each interface's name by its key: the description as it was typed, or the key in upper case without one
 * (opt14 => WG_A). It can hold any character, so whoever shows it escapes it.
 *
 * @param ?\SimpleXMLElement $config for the tests; the configuration when null
 * @return array<string, string>
 */
function uu_interface_names(?\SimpleXMLElement $config = null): array
{
    if ($config === null) {
        uu_load_core();
        $config = \OPNsense\Core\Config::getInstance()->object();
    }
    $names = [];
    foreach ($config->interfaces->children() ?? [] as $key => $node) {
        $descr = (string)$node->descr;
        $names[(string)$key] = $descr !== '' ? $descr : strtoupper((string)$key);
    }
    return $names;
}

/**
 * What the view reads give: view_list_local_zones and view_list_local_data of the plugin's view (loaded zones, absent,
 * unsupported, silent when either got no answer, or unreadable when the daemon answered in none of those shapes: never
 * acted on, like silence, but named apart, since the daemon did answer), and with $zones the four daemon lists the
 * mirror is built from (list_local_zones, list_forwards, list_stubs, list_local_data), read whenever the view answered
 * in a known shape, an absent or unsupported view included, since the file step needs the zones to render. Everything
 * else in the view is passed through.
 *
 * @param array{scope: string, nets: list<string>, notes: list<string>, acl: ?array{nodes: list<array{net: string,
 *     action: string}>, foreign: list<string>}, zones: ?array<string, string>, data: ?list<string>, loaded: string,
 *     view_zones: array<string, string>, view_data: list<string>, file: ?string, copy: ?string,
 *     file_present: bool} $view
 * @param callable(list<string>): ?string $uc
 * @return array{scope: string, nets: list<string>, notes: list<string>, acl: ?array{nodes: list<array{net: string,
 *     action: string}>, foreign: list<string>}, zones: ?array<string, string>, data: ?list<string>, loaded: string,
 *     view_zones: array<string, string>, view_data: list<string>, file: ?string, copy: ?string,
 *     file_present: bool}
 */
function uu_view_read(array $view, callable $uc, bool $zones = false): array
{
    $view['loaded'] = 'silent';
    $view['view_zones'] = [];
    $view['view_data'] = [];
    $view['zones'] = null;
    $view['data'] = null;
    $reply = $uc(['view_list_local_zones', UU_VIEW_NAME]);
    if ($reply === null) {
        return $view;
    }
    $head = ltrim($reply);
    if (str_starts_with($head, 'error unknown command')) {
        $view['loaded'] = 'unsupported';
    } elseif (str_starts_with($head, 'no view with name')) {
        $view['loaded'] = 'absent';
    } else {
        $listed = uu_view_parse_list($reply);
        $dataReply = $listed === null ? null : $uc(['view_list_local_data', UU_VIEW_NAME]);
        $records = $dataReply === null ? null : uu_view_data_list($dataReply);
        if ($listed !== null && $records !== null) {
            $view['loaded'] = 'zones';
            $view['view_zones'] = $listed;
            $view['view_data'] = $records;
        } elseif ($listed === null || $dataReply !== null) {
            $view['loaded'] = 'unreadable';
        }
    }
    if ($zones && !in_array($view['loaded'], ['silent', 'unreadable'], true)) {
        $view['zones'] = uu_view_zone_list($uc(['list_local_zones']), $uc(['list_forwards']), $uc(['list_stubs']));
        $view['data'] = uu_view_data_list($uc(['list_local_data']));
    }
    return $view;
}

/**
 * The fail-closed view as the snapshot keeps it: the set (the selected interfaces' networks, the listed ones), core's
 * ACL nodes and the plugin's copy from the expanded configuration, the rendered file, and what the view reads give
 * (uu_view_read()). file_present says whether anything is at the file's path (its lstat): a file that cannot be read
 * (too large, not a regular file) has no text but is still on disk, for the view read and for the delete. With an
 * empty set and neither a file nor a copy, or with Unbound not running, no view command runs: loaded is skipped.
 *
 * @param array{fallback: bool, fail_closed: list<string>, fail_closed_networks: list<string>} $settings
 * @param callable(list<string>): ?string $uc
 * @param callable(): array{details: array<string, array{ipv4: list<array{ipaddr: string, subnetbits: int}>,
 *     ipv6: list<array{ipaddr: string, subnetbits: int, link-local: bool}>}>, devices: array<string, string>} $details
 *     legacy_interfaces_details() by device, and each interface id's device; read only for a selected interface
 * @param ?string $expanded uu_conf_expanded_text()
 * @param callable(string): array{text: ?string, problem: ?string} $readFile uu_read_regular_file()
 * @return array{scope: string, nets: list<string>, notes: list<string>, acl: ?array{nodes: list<array{net: string,
 *     action: string}>, foreign: list<string>}, zones: ?array<string, string>, data: ?list<string>, loaded: string,
 *     view_zones: array<string, string>, view_data: list<string>, file: ?string, copy: ?string,
 *     file_present: bool}
 */
function uu_view_snapshot(array $settings, bool $zones, callable $uc, callable $details, ?string $expanded,
    callable $readFile, bool $pidAlive = true): array
{
    $selected = $settings['fail_closed'];
    $ifaceNets = ['nets' => [], 'notes' => []];
    if ($selected !== []) {
        $core = $details();
        $ifaceNets = uu_view_iface_nets($core['details'], $selected, $core['devices']);
    }
    $set = uu_view_set($settings['fallback'], $selected, $ifaceNets['nets'],
        $settings['fail_closed_networks']);
    $acl = $expanded === null ? null : uu_view_acl_parse($expanded);
    $file = $readFile(UU_VIEW_FILE);
    $view = [
        'scope' => $set['scope'],
        'nets' => $set['nets'],
        'notes' => $ifaceNets['notes'],
        'acl' => $acl,
        'zones' => null,
        'data' => null,
        'loaded' => 'skipped',
        'view_zones' => [],
        'view_data' => [],
        'file' => $file['text'],
        'copy' => $expanded === null ? null : uu_view_block($expanded),
        /* uu_read_regular_file() gives neither text nor problem only for nothing at the path */
        'file_present' => $file['text'] !== null || $file['problem'] !== null,
    ];
    if (!$pidAlive || ($set['scope'] === 'none' && !$view['file_present'] && $view['copy'] === null)) {
        return $view;
    }
    return uu_view_read($view, $uc, $zones);
}

/**
 * Right after a start Unbound's control socket accepts before its workers serve it, so a silent
 * channel with a live pid is retried for up to UU_CONTROL_WAIT_SECONDS before the planner sees it as silent. Not
 * while the run is a stop (uu_plan_stop_reason) and has nothing live to undo. A channel that answers after the wait
 * gets the view read again (uu_view_read(), with the daemon lists), unless the snapshot ran no view command: the
 * evaluation an Unbound start queues must see the view as loaded.
 * $liveRoot, $uc and $sleep are for the tests.
 *
 * @param array{now: int, wall: int,
 *     settings: array{enabled: bool, dry_run: bool, group: string, default: string,
 *         rows: array<string, string>, failback_delay: int, fallback: bool,
 *         fail_closed: list<string>, fail_closed_networks: list<string>,
 *         rules_mode: string, saved_at: ?int},
 *     trigger: string, tiers: list<list<string>>, family: string,
 *     members: array<string, array{name: string, interface: string, if: string, ipprotocol: string,
 *         resolver: string, next_hop: string, disabled: bool, force_down: bool, monitor_disable: bool,
 *         monitor: string, time_period: int, interval: int, loss_interval: int, losshigh: int}>,
 *     probes: array<string, array{status: string, loss: string, sock_age: ?int, cached: ?string}>,
 *     named: list<string>, stop: ?string,
 *     unbound: array{enabled: bool, pid_alive: bool, control_ok: bool, live_root: ?list<string>},
 *     zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *     routes: array<string, array{present: bool, gateway: string, interface: string, reject: bool,
 *         ours: bool}>,
 *     route_flags: array<string, list<string>>,
 *     fib_sync_ms: ?int,
 *     contract_input: array{unbound_hooks_registered: bool, unbound_sorts_first: bool, groups_have_tiers: bool,
 *         status_fields: bool, monitors: array<string, list<string>>, statics: array<string, list<string>>,
 *         unmonitored_members: list<string>, foreign: list<string>, member_resolvers: array<string, string>,
 *         resolver_notes: list<string>, no_next_hop: list<string>,
 *         rules: array{state: string, problems: list<string>, leftovers: list<string>, mode: string,
 *             grace: bool, live: bool, blocks_left: bool},
 *         zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *         fib_sync_ms: ?int, cacheflush: bool, group_found: bool, members: int, core_commands: list<string>,
 *         core_paths: list<string>, unbound_conf: ?array{do_ip4: bool, do_ip6: bool, outgoing_interface: bool},
 *         group_family: string, mixed_family: bool, family_mismatch: list<string>},
 *     rules: array{state: string, problems: list<string>, leftovers: list<string>, lines: ?list<string>,
 *         verified_at: ?int, record: ?array{checksum: string, inputs: string, at: int, loaded: bool,
 *         problems: list<string>, leftovers: list<string>, lines: list<string>}, pf_enabled: ?bool,
 *         confs: list<array<string, string|bool>>, rows: list<array{kind: string, label: string,
 *         interface: string, to: string, family: string, state: string}>, summary: string,
 *         monitors: list<array{gateway: string, address: string}>},
 *     block_table: array{table: ?array{addresses: int, references: int, out_block: int}, addresses: list<string>},
 *     upgrade: bool,
 *     view: array{scope: string, nets: list<string>, notes: list<string>, acl: ?array{nodes: list<array{net: string,
 *         action: string}>, foreign: list<string>}, zones: ?array<string, string>, data: ?list<string>,
 *         loaded: string, view_zones: array<string, string>, view_data: list<string>, file: ?string,
 *         copy: ?string, file_present: bool}} $s
 * @param string $mode the saved state's mode
 * @return array{now: int, wall: int,
 *     settings: array{enabled: bool, dry_run: bool, group: string, default: string,
 *         rows: array<string, string>, failback_delay: int, fallback: bool,
 *         fail_closed: list<string>, fail_closed_networks: list<string>,
 *         rules_mode: string, saved_at: ?int},
 *     trigger: string, tiers: list<list<string>>, family: string,
 *     members: array<string, array{name: string, interface: string, if: string, ipprotocol: string,
 *         resolver: string, next_hop: string, disabled: bool, force_down: bool, monitor_disable: bool,
 *         monitor: string, time_period: int, interval: int, loss_interval: int, losshigh: int}>,
 *     probes: array<string, array{status: string, loss: string, sock_age: ?int, cached: ?string}>,
 *     named: list<string>, stop: ?string,
 *     unbound: array{enabled: bool, pid_alive: bool, control_ok: bool, live_root: ?list<string>},
 *     zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *     routes: array<string, array{present: bool, gateway: string, interface: string, reject: bool,
 *         ours: bool}>,
 *     route_flags: array<string, list<string>>,
 *     fib_sync_ms: ?int,
 *     contract_input: array{unbound_hooks_registered: bool, unbound_sorts_first: bool, groups_have_tiers: bool,
 *         status_fields: bool, monitors: array<string, list<string>>, statics: array<string, list<string>>,
 *         unmonitored_members: list<string>, foreign: list<string>, member_resolvers: array<string, string>,
 *         resolver_notes: list<string>, no_next_hop: list<string>,
 *         rules: array{state: string, problems: list<string>, leftovers: list<string>, mode: string,
 *             grace: bool, live: bool, blocks_left: bool},
 *         zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *         fib_sync_ms: ?int, cacheflush: bool, group_found: bool, members: int, core_commands: list<string>,
 *         core_paths: list<string>, unbound_conf: ?array{do_ip4: bool, do_ip6: bool, outgoing_interface: bool},
 *         group_family: string, mixed_family: bool, family_mismatch: list<string>},
 *     rules: array{state: string, problems: list<string>, leftovers: list<string>, lines: ?list<string>,
 *         verified_at: ?int, record: ?array{checksum: string, inputs: string, at: int, loaded: bool,
 *         problems: list<string>, leftovers: list<string>, lines: list<string>}, pf_enabled: ?bool,
 *         confs: list<array<string, string|bool>>, rows: list<array{kind: string, label: string,
 *         interface: string, to: string, family: string, state: string}>, summary: string,
 *         monitors: list<array{gateway: string, address: string}>},
 *     block_table: array{table: ?array{addresses: int, references: int, out_block: int}, addresses: list<string>},
 *     upgrade: bool,
 *     view: array{scope: string, nets: list<string>, notes: list<string>, acl: ?array{nodes: list<array{net: string,
 *         action: string}>, foreign: list<string>}, zones: ?array<string, string>, data: ?list<string>,
 *         loaded: string, view_zones: array<string, string>, view_data: list<string>, file: ?string,
 *         copy: ?string, file_present: bool}}
 */
function uu_wait_control(array $s, string $mode, ?callable $liveRoot = null, ?callable $uc = null,
    ?callable $sleep = null): array
{
    $u = $s['unbound'];
    if ($u['control_ok'] || !$u['pid_alive'] || (uu_plan_stop_reason($s) !== null && $mode !== 'tunnel')) {
        return $s;
    }
    $liveRoot ??= 'uu_live_root';
    $uc ??= 'uu_uc_run';
    $sleep ??= 'sleep';
    $deadline = hrtime(true) + UU_CONTROL_WAIT_SECONDS * 1000000000;
    while (hrtime(true) < $deadline) {
        $sleep(1);
        $live = $liveRoot();
        if ($live !== null) {
            $s['unbound']['control_ok'] = true;
            $s['unbound']['live_root'] = $live;
            if ($s['view']['loaded'] !== 'skipped') {
                $s['view'] = uu_view_read($s['view'], $uc, true);
            }
            break;
        }
    }
    return $s;
}

/**
 * A snapshot evaluate.php record wrote, in this version's shape for replay: a recording made before 1.3 has no
 * contract_input.core_commands, which reads as nothing drifted, since that version did not check; an earlier 1.4
 * recording has no route_flags, which reads as no flags read (only the status shows them), placed right after routes
 * so the top-level order is this version's; one made before 1.5 has no view and no upgrade, which read as no view
 * command run and no upgrade, last; one made before 1.6 has no contract_input.core_paths, which reads as no path
 * changed, since that version did not check; one made before 1.9 has no settings.rules_mode and no settings.saved_at,
 * which read as block, since that version's rules always blocked, and as not known; nor has its contract_input.rules a
 * mode, a grace or leftovers, which read as block and none, or its rules pf's lines, the confs and the rows, which read
 * as no verdict per rule, so the summary claims nothing. A recording made before 1.4 (a route and no routes) is
 * refused: it has one resolver's route and none of the per-member fields, and a recording is a diagnostic of one box at
 * one time, so it is recorded again rather than converted. Anything else is as recorded; replay checks the top-level
 * shape.
 *
 * @param array<string, mixed> $snapshot
 * @param string $path the recording's file, which the refusal names
 * @return array<string, mixed>
 */
function uu_snapshot_recorded(array $snapshot, string $path): array
{
    if (!array_key_exists('routes', $snapshot)) {
        throw new RuntimeException("$path was recorded before 1.4: record it again");
    }
    if (is_array($snapshot['contract_input'] ?? null)
        && !array_key_exists('core_commands', $snapshot['contract_input'])) {
        $snapshot['contract_input']['core_commands'] = [];
    }
    if (is_array($snapshot['contract_input'] ?? null)
        && !array_key_exists('core_paths', $snapshot['contract_input'])) {
        $snapshot['contract_input']['core_paths'] = [];
    }
    if (!array_key_exists('route_flags', $snapshot)) {
        $after = (int)array_search('routes', array_keys($snapshot), true) + 1;
        $snapshot = array_slice($snapshot, 0, $after, true) + ['route_flags' => []]
            + array_slice($snapshot, $after, null, true);
    }
    if (!array_key_exists('view', $snapshot)) {
        $snapshot += ['upgrade' => false, 'view' => ['scope' => 'none', 'nets' => [], 'notes' => [], 'acl' => null,
            'zones' => null, 'data' => null, 'loaded' => 'skipped', 'view_zones' => [], 'view_data' => [],
            'file' => null, 'copy' => null, 'file_present' => false]];
    }
    if (is_array($snapshot['settings'] ?? null)) {
        $snapshot['settings'] += ['rules_mode' => UU_RULES_BLOCK, 'saved_at' => null];
    }
    if (is_array($snapshot['rules'] ?? null)) {
        $snapshot['rules'] += ['leftovers' => [], 'lines' => null, 'pf_enabled' => null, 'confs' => [], 'rows' => [],
            'summary' => 'unknown', 'monitors' => []];
    }
    if (is_array($snapshot['contract_input']['rules'] ?? null)) {
        $snapshot['contract_input']['rules'] += ['leftovers' => [], 'mode' => UU_RULES_BLOCK, 'grace' => false,
            'live' => ($snapshot['settings']['enabled'] ?? false) === true
                && ($snapshot['settings']['dry_run'] ?? true) === false, 'blocks_left' => false];
    }
    return $snapshot;
}

/**
 * The Snapshot (planner.php) for the given settings. now is monotonic seconds (every timer runs on it); wall is the wall clock, for display only.
 *
 * @param array{enabled: bool, dry_run: bool, group: string, default: string,
 *     rows: array<string, string>, failback_delay: int, fallback: bool,
 *     fail_closed: list<string>, fail_closed_networks: list<string>,
 *     rules_mode: string, saved_at: ?int} $settings uu_settings()
 * @param list<string> $named the gateways the monitor hook passed
 * @param ?string $stop why this run stops whatever the settings say (a UU_STOP_* cause), or null
 * @param bool $listRules whether the ruleset may be listed when no verification of the live checksum is saved, or
 *     the saved one is a fault (it is verified again), or a listing was cut short: an evaluation's snapshot, never
 *     a status call's
 * @param array{version: int, mode: string, member: ?string,
 *     timers: array<string, array{usable_since: ?int, counted: int, last_at: ?int, resolver_failed_until: ?int,
 *     probe_failures: int,
 *         last_down: ?array{at: int, reason: string}, resolver: string}>, control_failures: int,
 *     control_silent_since: ?int,
 *     last_switch: ?array{at: int, from: string, to: string, reason: string},
 *     checks: array{direct: ?array{ok: bool, at: int, member: string}, unbound: ?array{ok: bool, at: int,
 *     member: string}}, tls_applied: ?bool, blocked: ?int,
 *     addresses: array<string, array{route: ?array{kind: string, next_hop: string, if: string},
 *         forwarded: bool, released_at: ?int}>,
 *     view: array{refuse: string, scope: string, nets: list<string>, problem: ?string,
 *         restarted: ?string, unwritable: int}, rules_mode: ?string} $st the saved state: routes covers its addresses
 *     (uu_state_footprint()) beside the planner's (uu_plan_addresses()), so an address the plugin may still be routed
 *     to is read too, and the rules cover its footprints
 * @param bool $zones whether the view reads also list the daemon's zones and records (an evaluation's snapshot, never
 *     a status call's)
 * @param bool $upgrade whether this run is a package upgrade's deinstall (pkg's PKG_UPGRADE is set)
 * @return array{now: int, wall: int,
 *     settings: array{enabled: bool, dry_run: bool, group: string, default: string,
 *         rows: array<string, string>, failback_delay: int, fallback: bool,
 *         fail_closed: list<string>, fail_closed_networks: list<string>,
 *         rules_mode: string, saved_at: ?int},
 *     trigger: string, tiers: list<list<string>>, family: string,
 *     members: array<string, array{name: string, interface: string, if: string, ipprotocol: string,
 *         resolver: string, next_hop: string, disabled: bool, force_down: bool, monitor_disable: bool,
 *         monitor: string, time_period: int, interval: int, loss_interval: int, losshigh: int}>,
 *     probes: array<string, array{status: string, loss: string, sock_age: ?int, cached: ?string}>,
 *     named: list<string>, stop: ?string,
 *     unbound: array{enabled: bool, pid_alive: bool, control_ok: bool, live_root: ?list<string>},
 *     zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *     routes: array<string, array{present: bool, gateway: string, interface: string, reject: bool,
 *         ours: bool}>,
 *     route_flags: array<string, list<string>>,
 *     fib_sync_ms: ?int,
 *     contract_input: array{unbound_hooks_registered: bool, unbound_sorts_first: bool, groups_have_tiers: bool,
 *         status_fields: bool, monitors: array<string, list<string>>, statics: array<string, list<string>>,
 *         unmonitored_members: list<string>, foreign: list<string>, member_resolvers: array<string, string>,
 *         resolver_notes: list<string>, no_next_hop: list<string>,
 *         rules: array{state: string, problems: list<string>, leftovers: list<string>, mode: string,
 *             grace: bool, live: bool, blocks_left: bool},
 *         zone: array{shape: string, addrs: list<string>, tls: bool, problems: list<string>},
 *         fib_sync_ms: ?int, cacheflush: bool, group_found: bool, members: int, core_commands: list<string>,
 *         core_paths: list<string>, unbound_conf: ?array{do_ip4: bool, do_ip6: bool, outgoing_interface: bool},
 *         group_family: string, mixed_family: bool, family_mismatch: list<string>},
 *     rules: array{state: string, problems: list<string>, leftovers: list<string>, lines: ?list<string>,
 *         verified_at: ?int, record: ?array{checksum: string, inputs: string, at: int, loaded: bool,
 *         problems: list<string>, leftovers: list<string>, lines: list<string>}, pf_enabled: ?bool,
 *         confs: list<array<string, string|bool>>, rows: list<array{kind: string, label: string,
 *         interface: string, to: string, family: string, state: string}>, summary: string,
 *         monitors: list<array{gateway: string, address: string}>},
 *     block_table: array{table: ?array{addresses: int, references: int, out_block: int}, addresses: list<string>},
 *     upgrade: bool,
 *     view: array{scope: string, nets: list<string>, notes: list<string>, acl: ?array{nodes: list<array{net: string,
 *         action: string}>, foreign: list<string>}, zones: ?array<string, string>, data: ?list<string>,
 *         loaded: string, view_zones: array<string, string>, view_data: list<string>, file: ?string,
 *         copy: ?string, file_present: bool}}
 */
function uu_snapshot(array $settings, array $named, ?string $stop, bool $listRules, array $st,
    bool $zones = false, bool $upgrade = false): array
{
    /* pfctl's stderr file goes in the run directory, and a status after a boot runs before any evaluation made it */
    uu_run_dir();
    uu_load_core();
    $now = intdiv(hrtime(true), 1000000000);
    $wall = time();

    /* the group: tiers and trigger */
    $groups = (new \OPNsense\Routing\GatewayGroups())->getGroupsConfig();
    $group = $settings['group'] !== '' ? ($groups[$settings['group']] ?? null) : null;
    $tiers = $group === null ? [] : uu_group_tiers($group);
    $trigger = $group === null ? '' : (string)($group['trigger'] ?? '');
    $groupsHaveTiers = true;
    foreach ($groups as $g) {
        if (!isset($g['tiers']) || !is_array($g['tiers'])) {
            $groupsHaveTiers = false;
        }
    }

    /* gateway records: members of the group, and the monitor addresses of every gateway */
    $all = (new \OPNsense\Routing\Gateways())->gatewaysIndexedByName(true);
    $members = [];
    $unmonitored = [];
    foreach ($tiers as $tier) {
        foreach ($tier as $name) {
            $gw = $all[$name] ?? null;
            if ($gw === null || isset($members[$name])) {
                continue;
            }
            $members[$name] = [
                'name' => $name,
                'interface' => (string)($gw['interface'] ?? ''),
                'if' => (string)($gw['if'] ?? ''),
                'ipprotocol' => (string)($gw['ipprotocol'] ?? ''),
                'resolver' => '',
                'next_hop' => (string)($gw['gateway'] ?? ''),
                'disabled' => !empty($gw['disabled']),
                'force_down' => !empty($gw['force_down']),
                'monitor_disable' => !empty($gw['monitor_disable']),
                'monitor' => (string)($gw['monitor'] ?? ''),
                'time_period' => (int)($gw['current_time_period'] ?? 60),
                'interval' => (int)($gw['current_interval'] ?? 1),
                'loss_interval' => (int)($gw['current_loss_interval'] ?? 4),
                'losshigh' => (int)($gw['current_losshigh'] ?? 20),
            ];
            if ($members[$name]['monitor_disable']) {
                $unmonitored[] = $name;
            }
        }
    }

    /* each member's effective resolver: its row (by the gateway's UUID; a dynamic gateway has none) else the
     * Default */
    $effective = uu_member_resolvers(array_map('strval', array_keys($members)), $settings['rows'],
        uu_gateway_names($all), $settings['default']);
    $noNextHop = [];
    foreach ($members as $name => $m) {
        $members[$name]['resolver'] = $effective['resolvers'][$name] ?? '';
        if (!uu_next_hop_routable($m['next_hop'])) {
            $noNextHop[] = (string)$name;
        }
    }
    /* the planner's addresses: the effective resolvers, or the Default when the group has no member */
    $addresses = uu_plan_addresses(['settings' => $settings, 'members' => $members]);
    /* the group's family, and the effective resolvers of the other one (the family of an address is its own) */
    $groupFamily = uu_group_family($members, $tiers);
    $mismatch = uu_family_mismatch($groupFamily, $addresses);
    $monitors = [];
    foreach ($addresses as $address) {
        $monitoring = uu_resolver_monitors($all, $address);
        if ($monitoring !== []) {
            $monitors[$address] = $monitoring;
        }
    }

    /* dpinger: status and loss with the watcher cache substituted for a window with no data, the raw cache, and
     * the age of each member's dpinger process (null without a process or its socket); and, for the contract, each
     * member's loss beside whether its pid and socket files are where the plugin reads them */
    $status = return_gateways_status();
    $watcher = dpinger_watcher();
    $statusFields = true;
    foreach ($status as $reading) {
        if (!isset($reading['status'], $reading['loss'])) {
            $statusFields = false;
        }
    }
    $pids = [];
    foreach (array_keys($members) as $name) {
        $pidFile = sprintf(UU_DPINGER_PID, $name);
        $pid = is_readable($pidFile) ? (int)trim((string)file_get_contents($pidFile)) : 0;
        if ($pid > 0) {
            $pids[$name] = $pid;
        }
    }
    $ages = $pids === [] ? [] : uu_parse_ps_etimes((string)shell_exec('/bin/ps -o pid= -o etimes= -p '
        . escapeshellarg(implode(',', $pids)) . ' 2>/dev/null'));
    $probes = [];
    $dpinger = [];
    foreach (array_keys($members) as $name) {
        $reading = $status[$name] ?? null;
        if ($reading === null) {
            continue;
        }
        $sock = file_exists(sprintf(UU_DPINGER_SOCK, $name));
        $age = isset($pids[$name]) && $sock ? ($ages[$pids[$name]] ?? null) : null;
        $probes[$name] = [
            'status' => (string)$reading['status'],
            'loss' => (string)$reading['loss'],
            'sock_age' => $age,
            'cached' => isset($watcher[$name]) ? (string)$watcher[$name] : null,
        ];
        $dpinger[(string)$name] = ['loss' => (string)$reading['loss'],
            'pid' => is_readable(sprintf(UU_DPINGER_PID, $name)), 'sock' => $sock];
    }

    /* Unbound */
    $unboundMdl = new \OPNsense\Unbound\Unbound();
    $pidAlive = isvalidpid(UU_UNBOUND_PID);
    $liveRoot = $pidAlive ? uu_live_root() : null;
    $zone = uu_root_zone(uu_zone_texts());
    $confText = uu_conf_expanded_text();
    $unboundConf = $confText === null ? null : uu_unbound_conf_facts($confText);
    $view = uu_view_snapshot($settings, $zones, 'uu_uc_run', 'uu_view_core_interfaces', $confText,
        'uu_read_regular_file', $pidAlive);

    /* the route of every planner address and every address the state's map holds; a foreign route is the contract's
     * only for a planner address (one the state alone holds excludes nobody) */
    $routed = [];
    foreach ($addresses as $address) {
        $routed[$address] = true;
    }
    foreach (uu_state_footprint($st) as $address) {
        $canonical = uu_ip_canonical($address);
        if ($canonical !== null) {
            $routed[$canonical] = true;
        }
    }
    /* each read's flags are kept as route(8) printed them, whatever route they describe: the status shows them for a
     * present route */
    $routeFlags = [];
    $read = function (string $address) use ($members, &$routeFlags): array {
        $route = ['present' => false, 'gateway' => '', 'interface' => '', 'reject' => false];
        $routeArgs = uu_route_get_args($address);
        if ($routeArgs !== null) {
            $out = (string)shell_exec('/sbin/route -n get ' . $routeArgs . ' 2>/dev/null');
            $route = uu_parse_route_get($out);
            $routeFlags[$address] = uu_status_route_flags($out);
        }
        return $route + ['ours' => uu_route_ours($route, $members)];
    };
    $routes = [];
    $foreign = [];
    $keys = array_map('strval', array_keys($routed));
    sort($keys, SORT_STRING);
    foreach ($keys as $address) {
        $routes[$address] = $read($address);
        if ($routes[$address]['present'] && !$routes[$address]['ours'] && in_array($address, $addresses, true)) {
            $foreign[] = $address;
        }
    }
    $fibSyncMs = uu_parse_sysctl_int((string)shell_exec('/sbin/sysctl -n net.route.algo.fib_max_sync_delay_ms 2>/dev/null'));

    /* static routes that cover a planner address */
    $statics = [];
    if ($addresses !== []) {
        foreach ((new \OPNsense\Routes\Route())->route->iterateItems() as $r) {
            $network = $r->network->getValue();
            foreach ($addresses as $address) {
                if ($r->enabled->isEqual('1') && uu_in_static($address, $network)) {
                    $statics[$address][] = $network;
                }
            }
        }
    }

    /* the hook-order contract: unbound_start is registered by unbound.inc and unbound.inc is scanned first */
    $hooks = false;
    if (stream_resolve_include_path('plugins.inc.d/unbound.inc') !== false) {
        require_once 'plugins.inc.d/unbound.inc';
        $hooks = function_exists('unbound_configure') && array_key_exists('unbound_start', unbound_configure());
    }

    /* pf: the rules' verdict for the live checksum, the rows and the counting table */
    $pf = uu_rules_snapshot($settings, $group !== null, $members, $all, $st, uu_rules_record_load(UU_RULES_PATH), $wall,
        $listRules, 'uu_pfctl_run');

    return [
        'now' => $now,
        'wall' => $wall,
        'settings' => $settings,
        'trigger' => $trigger,
        'tiers' => $tiers,
        'family' => $groupFamily['family'],
        'members' => $members,
        'probes' => $probes,
        'named' => $named,
        'stop' => $stop,
        'unbound' => [
            'enabled' => $unboundMdl->general->enabled->isEqual('1'),
            'pid_alive' => $pidAlive,
            'control_ok' => $liveRoot !== null,
            'live_root' => $liveRoot,
        ],
        'zone' => $zone,
        'routes' => $routes,
        'route_flags' => $routeFlags,
        'fib_sync_ms' => $fibSyncMs,
        'contract_input' => [
            'unbound_hooks_registered' => $hooks,
            'unbound_sorts_first' => uu_unbound_sorts_first(array_map('strval', array_keys(plugins_scan()))),
            'groups_have_tiers' => $groupsHaveTiers,
            'status_fields' => $statusFields,
            'monitors' => $monitors,
            'statics' => $statics,
            'unmonitored_members' => $unmonitored,
            'foreign' => $foreign,
            'member_resolvers' => $effective['resolvers'],
            'resolver_notes' => $effective['notes'],
            'no_next_hop' => $noNextHop,
            'rules' => $pf['contract'],
            'zone' => $zone,
            'fib_sync_ms' => $fibSyncMs,
            'cacheflush' => $unboundMdl->general->cacheflush->isEqual('1'),
            'group_found' => $group !== null,
            'members' => count($members),
            'core_commands' => uu_core_commands_changed(),
            'core_paths' => uu_core_paths_changed($dpinger, $confText),
            'unbound_conf' => $unboundConf,
            'group_family' => $groupFamily['family'],
            'mixed_family' => $groupFamily['mixed'],
            'family_mismatch' => $mismatch,
        ],
        'rules' => $pf['rules'],
        'block_table' => $pf['block_table'],
        'upgrade' => $upgrade,
        'view' => $view,
    ];
}
