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
 * The firewall rules as the status shows them (lib/rulesview.php): a row per rule, joined with the plugin's own lines
 * from pf's listing, and the summary. The probe at the end runs both, and the verdict, over every combination of a mode
 * and what pf holds, against what was put into the listing.
 */

require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/rulesview.php';
require_once __DIR__ . '/scratch.php';

/**
 * The two pass lines of an interface, a device and an address as pf prints them, without the counter lines.
 *
 * @return list<string>
 */
function uu_rulesview_passes(string $label, string $device, string $family, string $to): array
{
    $of = fn (string $proto, string $flags): string => "pass out quick on {$device} {$family} proto {$proto} from "
        . "({$device}) to {$to} port = domain {$flags}keep state (if-bound) label \"{$label}\"";
    return [$of('tcp', 'flags any '), $of('udp', '')];
}

function uu_rulesview_block(string $label, string $family, string $to): string
{
    return "block drop out log quick {$family} from any to {$to} label \"{$label}\"";
}

function uu_rulesview_log(string $label, string $family, string $to): string
{
    return "match out log {$family} from any to {$to} label \"{$label}\"";
}

/**
 * The probe. The truth is stated from what is put into the listing, never from the rows or the summary.
 *
 * The settings: one member on opt1/wg1 with the resolvers 10.2.0.1 and one on opt2/wg2 with 2001:db8:b::53, so there
 * are two counting blocks and two backstops. The footprint is 192.0.2.1, on opt1. In half of the combinations the
 * settings name no address (no member has a resolver), so they give no rule; the last record then had the rules of
 * before.
 *
 * @return array{combinations: int, summaries: array<string, int>, faults: int, shown: list<string>} shown: the first
 *     ten faults
 */
function uu_rulesview_probe(): array
{
    $a = '10.2.0.1';
    $b = '2001:db8:b::53';
    $fp = '192.0.2.1';
    $table = '<__unboundupstream_block>';
    $members = [['name' => 'wg-a', 'interface' => 'opt1', 'if' => 'wg1', 'resolver' => $a],
                ['name' => 'wg-b', 'interface' => 'opt2', 'if' => 'wg2', 'resolver' => $b]];
    $devices = ['opt1' => 'wg1', 'opt2' => 'wg2'];
    /* each part as pf prints it when it is right, when a half of it is there, and when it is there in a wrong shape */
    $passes = [...uu_rulesview_passes(md5("uu-pass-opt1-$a"), 'wg1', 'inet', $a),
               ...uu_rulesview_passes(md5("uu-pass-opt2-$b"), 'wg2', 'inet6', $b)];
    $count = [uu_rulesview_block(md5('uu-block'), 'inet', $table),
              uu_rulesview_block(md5('uu-block'), 'inet6', $table)];
    $backstop = [uu_rulesview_block(md5('uu-backstop'), 'inet', $a),
                 uu_rulesview_block(md5('uu-backstop'), 'inet6', $b)];
    $logs = [uu_rulesview_log(md5("uu-log-$a"), 'inet', $a), uu_rulesview_log(md5("uu-log-$b"), 'inet6', $b)];
    $fpBlock = [uu_rulesview_block(md5('uu-footprint'), 'inet', $fp)];
    $fpLog = [uu_rulesview_log(md5("uu-footprint-log-$fp"), 'inet', $fp)];
    $noQuick = fn (array $lines): array => str_replace(' quick', '', $lines);
    $noLog = fn (array $lines): array => str_replace(' log ', ' ', $lines);
    $parts = [
        'passes' => ['absent' => [], 'right' => $passes, 'wrong' => $noQuick($passes)],
        'count' => ['absent' => [], 'right' => $count, 'half' => [$count[0]], 'wrong' => $noQuick($count)],
        'backstop' => ['absent' => [], 'right' => $backstop, 'half' => [$backstop[1]], 'wrong' => $noLog($backstop)],
        'log' => ['absent' => [], 'right' => $logs, 'half' => [$logs[0]], 'wrong' => $noLog($logs)],
        'fpblock' => ['absent' => [], 'right' => $fpBlock, 'wrong' => $noQuick($fpBlock)],
        'fplog' => ['absent' => [], 'right' => $fpLog, 'wrong' => $noLog($fpLog)],
        /* the backstop of a resolver that the settings no longer name */
        'old' => ['absent' => [], 'right' => [uu_rulesview_block(md5('uu-backstop'), 'inet', '198.51.100.53')]],
    ];
    $sets = [[]];
    foreach ($parts as $part => $states) {
        $next = [];
        foreach ($sets as $set) {
            foreach (array_keys($states) as $state) {
                $next[] = $set + [$part => $state];
            }
        }
        $sets = $next;
    }
    $n = 0;
    $summaries = [];
    $faults = 0;
    $shown = [];
    $switches = [];
    foreach ([[true, true], [true, false], [false, true], [false, false]] as [$enabled, $found]) {
        $switches[] = [$enabled, $found, true];
        $switches[] = [$enabled, $found, false];
    }
    foreach ([UU_RULES_BLOCK, UU_RULES_LOG, UU_RULES_OFF] as $mode) {
        foreach ($switches as [$enabled, $found, $named]) {
            foreach ([false, true] as $footprint) {
                /* whether the setting has rules; with no address named it has none, though the plugin is on */
                $rendered = $enabled && $found && $named;
                $ruled = $named ? $members : [];
                $setting = $rendered ? [$a, $b] : [];
                $previous = $named ? $fpLog : [...$passes, ...$logs, ...$fpLog];
                $footprints = $footprint ? [['resolver' => $fp, 'interface' => 'opt1']] : [];
                $confs = uu_rule_confs($mode, $rendered ? $members : [], true, $setting, $footprints);
                foreach ($sets as $set) {
                    $listing = [];
                    foreach ($set as $part => $state) {
                        array_push($listing, ...$parts[$part][$state]);
                    }
                    /* the truth */
                    $blocks = preg_grep('/^block /', $listing) ?: [];
                    $asked = $mode !== UU_RULES_BLOCK ? [] : array_merge($rendered ? [...$count, ...$backstop] : [],
                        $footprint ? $fpBlock : []);
                    $allAsked = $asked !== [] && array_diff($asked, $listing) === [];
                    /* a block in a wrong shape is still the rule that was asked for, in its place */
                    $place = fn (string $line): string => (string)preg_replace('/^.* (inet6? from)/', '$1', $line);
                    $unasked = array_diff(array_map($place, $blocks), array_map($place, $asked));
                    $logsWhole = $rendered && $set['log'] === 'right' && $set['passes'] === 'right';

                    /* as uu_pf_observe() finds and judges them; the last record had the footprint's log-only rule */
                    $own = uu_rules_own_lines(implode("\n", $listing),
                        uu_rules_labels($confs, $ruled, $setting, $previous));
                    $others = uu_rules_match(uu_rule_confs($mode, [], false, [], $footprints), $own)['rest'];
                    $verdict = uu_rules_verdict($mode, $enabled && $found, $others, $ruled, $setting);
                    foreach ([$verdict['loaded'] ? 'loaded' : 'missing', 'verifying', 'unknown'] as $checkState) {
                        $live = in_array($checkState, ['loaded', 'missing'], true);
                        $rows = uu_rules_rows($confs, $live ? $own : null, $checkState, $devices);
                        $leftBlocks = array_filter($rows, fn (array $r): bool => $r['state'] === 'leftover'
                            && in_array($r['kind'], ['count', 'backstop', 'footprint_block'], true));
                        $leftTo = array_map(fn (array $r): string => $r['family'] . ' ' . $r['to'], $leftBlocks);
                        foreach ([true, false, null] as $pf) {
                            $n++;
                            $summary = uu_rules_summary($mode, $enabled, $found, $pf, $checkState, $rows);
                            $summaries[$summary] = ($summaries[$summary] ?? 0) + 1;
                            $checks = [
                                'pf_off exactly while pf is off' => ($summary === 'pf_off') === ($pf === false),
                                'blocking exactly while a block rule of the settings\' and every one asked for is in '
                                    . 'pf as written, with pf on' => ($summary === 'blocking')
                                    === ($pf === true && $live && $mode === UU_RULES_BLOCK && $rendered && $allAsked),
                                'none and log never with a block in pf' => !in_array($summary, ['none', 'log'], true)
                                    || $blocks === [],
                                'none only with no row, a verdict and nothing in pf' => $summary !== 'none'
                                    || ($rows === [] && $live && $listing === []),
                                'log only with the setting\'s rules in pf, so with a log-only rule of its own'
                                    => $summary !== 'log' || ($live && $mode === UU_RULES_LOG && $logsWhole),
                                'stale only without a block' => $summary !== 'stale' || $blocks === [],
                                'disabled and no_group never with a rule of the plugin\'s known to be in pf'
                                    => !in_array($summary, ['disabled', 'no_group'], true) || !$live
                                    || $listing === [],
                                'stale with the plugin off or no group, exactly while what is in pf is no block and '
                                    . 'no footprint asks for a rule' => ($enabled && $found) || ($summary === 'stale')
                                    === ($pf === true && $live && $listing !== [] && $blocks === [] && $confs === []),
                                'each block nobody asked for is a leftover row' => !$live || array_diff(array_map(
                                    fn (string $p): string => (string)preg_replace('/^(inet6?) from any to (\S+) .*$/',
                                        '$1 $2', $p), $unasked), $leftTo) === [],
                                'a leftover block row is a block nobody asked for' => !$live
                                    || ($leftBlocks === []) === ($unasked === []),
                                'leftover exactly while a block nobody asked for is in pf, with pf on, unless the '
                                    . 'setting\'s own blocks are rendered; so never footprint, pending, disabled or '
                                    . 'no_group then' => ($summary === 'leftover') === ($pf === true && $live
                                    && $unasked !== [] && !($mode === UU_RULES_BLOCK && $rendered)),
                                'loaded in log and off means no block' => !$verdict['loaded']
                                    || $mode === UU_RULES_BLOCK || $blocks === [],
                                'loaded in block means that every block of the settings\' is in pf'
                                    => !$verdict['loaded']
                                    || $mode !== UU_RULES_BLOCK || array_diff([...$count, ...$backstop], $listing)
                                    === [],
                            ];
                            foreach (array_keys($checks, false, true) as $check) {
                                if (++$faults > 10) {
                                    break;
                                }
                                $shown[] = "$check: $mode" . ($enabled ? ' enabled' : ' disabled')
                                    . ($found ? ' group' : ' no group') . ($named ? '' : ' no address')
                                    . ($footprint ? ' footprint' : '') . ' pf ' . json_encode($pf)
                                    . " $checkState " . json_encode($set) . " gave $summary";
                            }
                        }
                    }
                }
            }
        }
    }
    ksort($summaries);
    return ['combinations' => $n, 'summaries' => $summaries, 'faults' => $faults, 'shown' => $shown];
}

uu_register_suite('rulesview', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    $a = '10.2.0.1';
    $fp = '192.0.2.1';
    $table = '<__unboundupstream_block>';
    $members = [['name' => 'wg-a', 'interface' => 'opt1', 'if' => 'wg1', 'resolver' => $a],
                ['name' => 'wg-b', 'interface' => 'opt2', 'if' => 'wg2', 'resolver' => $a]];
    $devices = ['opt1' => 'wg1', 'opt2' => 'wg2'];
    $row = fn (string $kind, string $label, string $interface, string $to, string $state,
        string $family = 'inet'): array
        => ['kind' => $kind, 'label' => $label, 'interface' => $interface, 'to' => $to, 'family' => $family,
            'state' => $state];
    $passesOf = fn (string $opt, string $device, string $to = '10.2.0.1'): array
        => uu_rulesview_passes(md5("uu-pass-$opt-$to"), $device, 'inet', $to);
    $blocksOf = fn (string $to = '10.2.0.1'): array => [uu_rulesview_block(md5('uu-block'), 'inet', $table),
        uu_rulesview_block(md5('uu-backstop'), 'inet', $to)];
    $logOf = fn (string $to = '10.2.0.1'): string => uu_rulesview_log(md5("uu-log-$to"), 'inet', $to);
    $whole = [...$passesOf('opt1', 'wg1'), ...$passesOf('opt2', 'wg2'), ...$blocksOf()];
    $logWhole = [...$passesOf('opt1', 'wg1'), ...$passesOf('opt2', 'wg2'), $logOf()];
    $blockConfs = uu_rule_confs(UU_RULES_BLOCK, $members, true, [$a], []);
    $logConfs = uu_rule_confs(UU_RULES_LOG, $members, true, [$a], []);
    $fpOn1 = [['resolver' => $fp, 'interface' => 'opt1']];
    $states = fn (array $rows): array => array_column($rows, 'state');
    $pass1 = $row('pass', md5('uu-pass-opt1-10.2.0.1'), 'opt1', $a, 'pass');
    $pass2 = $row('pass', md5('uu-pass-opt2-10.2.0.1'), 'opt2', $a, 'pass');

    uu_check($t, 'rows, block: a row per rule in the order of the rules, the two members on one resolver sharing the '
        . 'blocks, each with its state from pf',
        uu_try_case(fn (): bool => uu_rules_rows($blockConfs, $whole, 'loaded', $devices) === [$pass1, $pass2,
            $row('count', md5('uu-block'), '', $table, 'blocking'),
            $row('backstop', md5('uu-backstop'), '', $a, 'blocking')]));
    uu_check($t, 'rows, log: the passes and one log-only row per address',
        uu_try_case(fn (): bool => uu_rules_rows($logConfs, $logWhole, 'loaded', $devices) === [$pass1, $pass2,
            $row('log', md5('uu-log-10.2.0.1'), '', $a, 'log')]));
    uu_check($t, 'rows: two members that share an interface and a resolver have one row',
        uu_try_case(function () use ($a, $members, $passesOf, $blocksOf, $logOf, $devices, $pass1): bool {
            $shared = [$members[0], ['name' => 'wg-c'] + $members[0]];
            $block = uu_rules_rows(uu_rule_confs(UU_RULES_BLOCK, $shared, true, [$a], []),
                [...$passesOf('opt1', 'wg1'), ...$blocksOf()], 'loaded', $devices);
            $log = uu_rules_rows(uu_rule_confs(UU_RULES_LOG, $shared, true, [$a], []),
                [...$passesOf('opt1', 'wg1'), $logOf()], 'loaded', $devices);
            return count($block) === 3 && $block[0] === $pass1 && count($log) === 2 && $log[0] === $pass1;
        }));
    uu_check($t, 'rows: two members on one interface with two resolvers have a pass row and a backstop row each',
        uu_try_case(function () use ($a, $members, $devices): bool {
            $two = [$members[0], ['name' => 'wg-c', 'resolver' => '10.2.0.9'] + $members[0]];
            $rows = uu_rules_rows(uu_rule_confs(UU_RULES_BLOCK, $two, true, [$a, '10.2.0.9'], []), [], 'missing',
                $devices);
            return array_column($rows, 'kind') === ['pass', 'pass', 'count', 'backstop', 'backstop']
                && array_column($rows, 'to') === [$a, '10.2.0.9', '<__unboundupstream_block>', $a, '10.2.0.9'];
        }));
    uu_check($t, 'rows: addresses of two families give two counting rows, one per family, and a backstop row each; a '
        . 'missing one is pending alone',
        uu_try_case(function () use ($a, $table, $devices, $row): bool {
            $b = '2001:db8:b::53';
            $confs = uu_rule_confs(UU_RULES_BLOCK, [], true, [$a, $b], []);
            $lines = [uu_rulesview_block(md5('uu-block'), 'inet6', $table),
                      uu_rulesview_block(md5('uu-backstop'), 'inet', $a),
                      uu_rulesview_block(md5('uu-backstop'), 'inet6', $b)];
            return uu_rules_rows($confs, $lines, 'missing', $devices) === [
                $row('count', md5('uu-block'), '', $table, 'pending'),
                $row('count', md5('uu-block'), '', $table, 'blocking', 'inet6'),
                $row('backstop', md5('uu-backstop'), '', $a, 'blocking'),
                $row('backstop', md5('uu-backstop'), '', $b, 'blocking', 'inet6')];
        }));
    uu_check($t, 'rows: no verdict gives every row that state, whatever the lines of before said, and no leftover',
        uu_try_case(fn (): bool
            => $states(uu_rules_rows($blockConfs, null, 'verifying', $devices)) === array_fill(0, 4, 'verifying')
            && $states(uu_rules_rows($blockConfs, null, 'unknown', $devices)) === array_fill(0, 4, 'unknown')
            && $states(uu_rules_rows($logConfs, $whole, 'verifying', $devices)) === array_fill(0, 3, 'verifying')
            && $states(uu_rules_rows($blockConfs, null, 'missing', $devices)) === array_fill(0, 4, 'unknown')
            && uu_rules_rows([], null, 'verifying', $devices) === []));
    uu_check($t, 'rows: nothing in pf is pending, every row',
        uu_try_case(fn (): bool => $states(uu_rules_rows($blockConfs, [], 'missing', $devices))
            === array_fill(0, 4, 'pending')));

    /* one line changed at a time: the row it belongs to is wrong, and the others are as they were */
    $wrong = [
        'a pass with one protocol only' => [$blockConfs, $whole, 0, 'proto udp from (wg1)', 'proto icmp from (wg1)'],
        'a pass without quick' => [$blockConfs, $whole, 0, 'pass out quick on wg1 inet proto tcp',
            'pass out on wg1 inet proto tcp'],
        'a pass on another device' => [$blockConfs, $whole, 1, 'quick on wg2 inet proto udp',
            'quick on wg20 inet proto udp'],
        'a pass to another port' => [$blockConfs, $whole, 1, 'from (wg2) to 10.2.0.1 port = domain keep',
            'from (wg2) to 10.2.0.1 port = 8053 keep'],
        'a pass whose states float' => [$logConfs, $logWhole, 1, 'port = domain keep state (if-bound) label "'
            . md5('uu-pass-opt2-10.2.0.1'), 'port = domain keep state label "' . md5('uu-pass-opt2-10.2.0.1')],
        'a counting block without quick' => [$blockConfs, $whole, 2, 'block drop out log quick inet from any to <',
            'block drop out log inet from any to <'],
        'a backstop that does not log' => [$blockConfs, $whole, 3, 'block drop out log quick inet from any to 1',
            'block drop out quick inet from any to 1'],
        'a backstop that passes' => [$blockConfs, $whole, 3, 'block drop out log quick inet from any to 1',
            'pass out log quick inet from any to 1'],
        'a log-only rule that is quick' => [$logConfs, $logWhole, 2, 'match out log', 'match out log quick'],
        'a log-only rule that does not log' => [$logConfs, $logWhole, 2, 'match out log', 'match out'],
        'a log-only rule that blocks' => [$logConfs, $logWhole, 2, 'match out log', 'block drop out log'],
    ];
    foreach ($wrong as $what => [$confs, $lines, $at, $from, $to]) {
        uu_check($t, "rows: $what is wrong, and no other row is",
            uu_try_case(function () use ($confs, $lines, $at, $from, $to, $devices, $states): bool {
                $edited = str_replace($from, $to, $lines);
                $right = $states(uu_rules_rows($confs, $lines, 'loaded', $devices));
                return $edited !== $lines && $states(uu_rules_rows($confs, $edited, 'missing', $devices))
                    === array_replace($right, [$at => 'wrong']);
            }));
    }
    uu_check($t, 'rows: a pass whose interface has no device is wrong, never right on any device',
        uu_try_case(fn (): bool => $states(uu_rules_rows($blockConfs, $whole, 'missing', ['opt2' => 'wg2']))
            === ['wrong', 'pass', 'blocking', 'blocking']));
    uu_check($t, 'rows, block, the resolver changed: the new backstop is pending, the old one is a leftover row '
        . 'under the same label, and the old passes are leftovers with their interface',
        uu_try_case(function () use ($members, $devices, $whole, $a, $table, $row): bool {
            $new = '10.2.0.9';
            $moved = array_map(fn (array $m): array => ['resolver' => $new] + $m, $members);
            return uu_rules_rows(uu_rule_confs(UU_RULES_BLOCK, $moved, true, [$new], []), $whole, 'missing',
                $devices) === [
                $row('pass', md5("uu-pass-opt1-$new"), 'opt1', $new, 'pending'),
                $row('pass', md5("uu-pass-opt2-$new"), 'opt2', $new, 'pending'),
                $row('count', md5('uu-block'), '', $table, 'blocking'),
                $row('backstop', md5('uu-backstop'), '', $new, 'pending'),
                $row('pass', md5('uu-pass-opt1-10.2.0.1'), 'opt1', $a, 'leftover'),
                $row('pass', md5('uu-pass-opt2-10.2.0.1'), 'opt2', $a, 'leftover'),
                $row('backstop', md5('uu-backstop'), '', $a, 'leftover')];
        }));
    uu_check($t, 'rows: a backstop to 10.2.0.10, or to a network, is no backstop to 10.2.0.1',
        uu_try_case(fn (): bool => $states(uu_rules_rows(uu_rule_confs(UU_RULES_BLOCK, [], false, [$a], []),
            [uu_rulesview_block(md5('uu-backstop'), 'inet', '10.2.0.10'),
             uu_rulesview_block(md5('uu-backstop'), 'inet', '10.2.0.1/24')], 'missing', $devices))
            === ['pending', 'leftover', 'leftover']));
    uu_check($t, 'rows, log with the blocks of before: they are leftover rows of a block kind, in pf\'s order',
        uu_try_case(fn (): bool => array_slice(uu_rules_rows($logConfs, [...$logWhole, ...$blocksOf(),
            uu_rulesview_block(md5('uu-footprint'), 'inet', $fp)], 'missing', $devices), 3) === [
                $row('count', md5('uu-block'), '', $table, 'leftover'),
                $row('backstop', md5('uu-backstop'), '', $a, 'leftover'),
                $row('footprint_block', md5('uu-footprint'), '', $fp, 'leftover')]));
    uu_check($t, 'rows, off: every line of the plugin\'s is a leftover row, a pass once, its kind read from the '
        . 'line: a block under a log-only rule\'s label is a block',
        uu_try_case(fn (): bool => uu_rules_rows([], [...$passesOf('opt1', 'wg1'), $logOf(),
            ...uu_rulesview_passes(md5('uu-footprint-pass-opt1-192.0.2.1'), 'wg1', 'inet', $fp),
            uu_rulesview_log(md5('uu-footprint-log-192.0.2.1'), 'inet', $fp),
            uu_rulesview_block(md5('uu-log-192.0.2.9'), 'inet', '192.0.2.9')], 'missing', $devices) === [
                array_replace($pass1, ['state' => 'leftover']),
                $row('log', md5('uu-log-10.2.0.1'), '', $a, 'leftover'),
                $row('footprint_pass', md5('uu-footprint-pass-opt1-192.0.2.1'), 'opt1', $fp, 'leftover'),
                $row('footprint_log', md5('uu-footprint-log-192.0.2.1'), '', $fp, 'leftover'),
                $row('backstop', md5('uu-log-192.0.2.9'), '', '192.0.2.9', 'leftover')]));
    uu_check($t, 'rows: a leftover pass on a device of no known interface shows the device',
        uu_try_case(fn (): bool => uu_rules_rows([], $passesOf('opt7', 'wg7'), 'missing', $devices)
            === [$row('pass', md5('uu-pass-opt7-10.2.0.1'), 'wg7', $a, 'leftover')]));
    uu_check($t, 'rows: a leftover block is on no interface, also while a member has no device',
        uu_try_case(fn (): bool => array_column(uu_rules_rows([], $blocksOf(), 'missing', ['opt1' => ''] + $devices),
            'interface') === ['', '']));
    uu_check($t, 'rows: a footprint has rows of its own in block and in log',
        uu_try_case(function () use ($fpOn1, $fp, $devices, $row): bool {
            $pass = uu_rulesview_passes(md5('uu-footprint-pass-opt1-192.0.2.1'), 'wg1', 'inet', $fp);
            $passRow = $row('footprint_pass', md5('uu-footprint-pass-opt1-192.0.2.1'), 'opt1', $fp, 'pass');
            return uu_rules_rows(uu_rule_confs(UU_RULES_BLOCK, [], true, [], $fpOn1),
                    [...$pass, uu_rulesview_block(md5('uu-footprint'), 'inet', $fp)], 'missing', $devices)
                    === [$passRow, $row('footprint_block', md5('uu-footprint'), '', $fp, 'blocking')]
                && uu_rules_rows(uu_rule_confs(UU_RULES_LOG, [], true, [], $fpOn1),
                    [...$pass, uu_rulesview_log(md5('uu-footprint-log-192.0.2.1'), 'inet', $fp)], 'loaded', $devices)
                    === [$passRow, $row('footprint_log', md5('uu-footprint-log-192.0.2.1'), '', $fp, 'log')];
        }));

    /* the summary, from rows given here by kind and state */
    $r = fn (string ...$kinds): array => array_map(function (string $of) use ($row): array {
        [$kind, $state] = explode(' ', $of);
        return $row($kind, 'x', '', 'y', $state);
    }, $kinds);
    $blockRows = $r('pass pass', 'count blocking', 'backstop blocking');
    $logRows = $r('pass pass', 'log log');
    $cases = [
        /* spec section 5's table */
        'every block row blocking' => ['block', true, true, true, 'loaded', $blockRows, 'blocking'],
        'blocking with a wrong pass' => ['block', true, true, true, 'missing',
            $r('pass wrong', 'count blocking', 'backstop blocking'), 'blocking'],
        'log, its rules in pf and no block' => ['log', true, true, true, 'loaded', $logRows, 'log'],
        'off, and no rule in pf' => ['off', true, true, true, 'loaded', [], 'none'],
        'log, blocks still in pf' => ['log', true, true, true, 'missing', [...$logRows, ...$r('backstop leftover')],
            'leftover'],
        'off, blocks still in pf' => ['off', true, true, true, 'missing', $r('count leftover'), 'leftover'],
        'the plugin off, its blocks still in pf' => ['block', false, true, true, 'missing', $r('backstop leftover'),
            'leftover'],
        'no group, the blocks still in pf' => ['block', true, false, true, 'missing', $r('count leftover'), 'leftover'],
        'the plugin off, a footprint in pf and the setting\'s blocks still there' => ['block', false, true, true,
            'missing', $r('footprint_pass pass', 'footprint_block blocking', 'count leftover', 'backstop leftover'),
            'leftover'],
        'the plugin off, a footprint not in pf yet and the setting\'s blocks still there' => ['block', false, true,
            true, 'missing', $r('footprint_pass pending', 'footprint_block pending', 'count leftover',
            'backstop leftover'), 'leftover'],
        'off, a footprint block still in pf' => ['off', true, true, true, 'missing', $r('footprint_block leftover'),
            'leftover'],
        'log, a log-only rule of before in pf' => ['log', true, true, true, 'missing',
            [...$logRows, ...$r('log leftover')],
            'stale'],
        'off with only a leftover pass' => ['off', true, true, true, 'missing', $r('pass leftover'), 'stale'],
        'block, a block row missing' => ['block', true, true, true, 'missing', $r('pass pass', 'count blocking',
            'backstop pending'), 'pending'],
        'block, a block row wrong' => ['block', true, true, true, 'missing', $r('pass pass', 'count wrong',
            'backstop blocking'), 'pending'],
        'block, the footprint\'s block missing' => ['block', true, true, true, 'loaded', [...$blockRows,
            ...$r('footprint_block pending')], 'pending'],
        'block, the rules being verified' => ['block', true, true, true, 'verifying', $r('pass verifying',
            'count verifying', 'backstop verifying'), 'verifying'],
        'log, pf could not be read' => ['log', true, true, null, 'unknown', $r('pass unknown', 'log unknown'),
            'unknown'],
        'the plugin off' => ['block', false, true, true, 'missing', [], 'disabled'],
        'the plugin off, the mode off' => ['off', false, true, true, 'loaded', [], 'disabled'],
        'no group, or not found' => ['log', true, false, true, 'loaded', [], 'no_group'],
        /* the rules' own words, beside the table */
        'log, its rules not in pf yet' => ['log', true, true, true, 'missing', $r('pass pass', 'log pending'),
            'pending'],
        'log, a wrong log-only rule' => ['log', true, true, true, 'missing', $r('pass pass', 'log wrong'), 'pending'],
        'the plugin off, a footprint in pf' => ['block', false, true, true, 'missing', $r('footprint_pass pass',
            'footprint_block blocking'), 'footprint'],
        'the plugin off, a footprint in pf in part' => ['log', false, true, true, 'loaded', $r('footprint_pass pending',
            'footprint_log log'), 'footprint'],
        'the plugin off, a footprint not in pf yet' => ['block', false, true, true, 'missing',
            $r('footprint_pass pending', 'footprint_block pending'), 'pending'],
        'block with no address to block' => ['block', true, true, true, 'loaded', [], 'pending'],
        'log with no address to log' => ['log', true, true, true, 'loaded', [], 'pending'],
        'log with no address to log, and a rule of before in pf' => ['log', true, true, true, 'missing',
            $r('log leftover'), 'stale'],
        /* each adjacent pair of rules, by an input that meets both */
        '1 before 2: pf is off and its ruleset not known' => ['block', true, true, false, 'unknown',
            $r('count unknown'), 'pf_off'],
        '1 over all: pf is off and every block is in it' => ['block', true, true, false, 'loaded', $blockRows,
            'pf_off'],
        '2 before 3: pf not read, a block of before known' => ['log', true, true, null, 'missing',
            $r('log pending', 'backstop leftover'), 'unknown'],
        '2: the check state alone is enough' => ['off', true, true, true, 'unknown', [], 'unknown'],
        '3 before 4: the plugin off, a block still there' => ['log', false, true, true, 'missing', $r('count leftover'),
            'leftover'],
        '4 before 5: plugin off and verifying' => ['block', false, true, true, 'verifying', [], 'disabled'],
        '4 before 5: no group and verifying' => ['off', true, false, true, 'verifying', [], 'no_group'],
        '4: off in both ways is the plugin off' => ['block', false, false, true, 'missing', [], 'disabled'],
        '5 before 6: only a footprint, being verified' => ['block', false, true, true, 'verifying',
            $r('footprint_block verifying'), 'verifying'],
        '5 before 9: off, verifying and no rows' => ['off', true, true, true, 'verifying', [], 'verifying'],
        '6 before 7: only a footprint\'s block, and it blocks' => ['block', true, true, true, 'missing',
            $r('footprint_block blocking'), 'footprint'],
        '6 before 8: only a footprint\'s rule, in log' => ['log', true, true, true, 'loaded', $r('footprint_log log'),
            'footprint'],
        '7: block with a changed resolver' => ['block', true, true, true, 'missing', $r('pass pending',
            'count blocking', 'backstop pending', 'backstop leftover'), 'pending'],
        '7: block, whole, with an old address\'s block' => ['block', true, true, true, 'missing', [...$blockRows,
            ...$r('backstop leftover')], 'blocking'],
        '8: a rule missing before one of before' => ['log', true, true, true, 'missing', $r('log pending',
            'log leftover'), 'pending'],
        '8 before 4: the plugin off, its passes and log-only rule still in pf' => ['log', false, true, true, 'missing',
            $r('pass leftover', 'pass leftover', 'log leftover'), 'stale'],
        '8 before 4: no group, its passes and log-only rule still in pf' => ['log', true, false, true, 'missing',
            $r('pass leftover', 'pass leftover', 'log leftover'), 'stale'],
        '8 before 4: the plugin off, in block only its passes still in pf' => ['block', false, true, true, 'missing',
            $r('pass leftover'), 'stale'],
        '8 before 4: the plugin and the mode off, a pass still in pf' => ['off', false, true, true, 'missing',
            $r('pass leftover'), 'stale'],
        '3 before 8: the plugin off, a block and the passes still in pf' => ['log', false, true, true, 'missing',
            $r('pass leftover', 'log leftover', 'backstop leftover'), 'leftover'],
        '3 before 8: no group, a block and the passes still in pf' => ['log', true, false, true, 'missing',
            $r('pass leftover', 'log leftover', 'backstop leftover'), 'leftover'],
    ];
    foreach ($cases as $what => [$mode, $enabled, $found, $pf, $checkState, $rows, $want]) {
        uu_check($t, "summary, $what: $want",
            uu_try_case(function () use ($mode, $enabled, $found, $pf, $checkState, $rows, $want): bool {
                $got = uu_rules_summary($mode, $enabled, $found, $pf, $checkState, $rows);
                if ($got !== $want) {
                    printf("  got %s\n", $got);
                }
                return $got === $want;
            }));
    }

    uu_check($t, 'blocks left: a leftover of any kind that blocks; not a block that is asked for, nor a leftover pass '
        . 'or log-only rule',
        uu_try_case(fn (): bool => uu_rules_blocks_left($r('log log', 'count leftover'))
            && uu_rules_blocks_left($r('backstop leftover')) && uu_rules_blocks_left($r('footprint_block leftover'))
            && !uu_rules_blocks_left([]) && !uu_rules_blocks_left($r('count blocking', 'backstop wrong',
                'footprint_block pending', 'pass leftover', 'log leftover', 'footprint_log leftover'))));

    $probe = ['combinations' => 0, 'summaries' => [], 'faults' => 0, 'shown' => []];
    $ran = uu_try_case(function () use (&$probe): bool {
        $probe = uu_rulesview_probe();
        return true;
    });
    printf("  probe: %d combinations, %d faults, %s\n", $probe['combinations'], $probe['faults'],
        json_encode($probe['summaries']));
    foreach ($probe['shown'] as $fault) {
        printf("  %s\n", $fault);
    }
    uu_check($t, 'probe: over every mode, setting, pf state and content of the listing, the summary and the rows say '
        . 'what was put in', $ran && $probe['combinations'] > 0 && $probe['faults'] === 0);
    uu_check($t, 'probe: every summary came up', array_keys($probe['summaries']) === ['blocking',
        'disabled', 'footprint',
        'leftover', 'log', 'no_group', 'none', 'pending', 'pf_off', 'stale', 'unknown', 'verifying']);

    return uu_tally_report('rulesview', $t);
});
