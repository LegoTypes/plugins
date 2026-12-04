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
 * The plugin's firewall rules as the status shows them: a row per rule with its state in pf, and one word for them all.
 * Both come from pf's own lines, which the saved verdict keeps (pfobserve.php), never from the saved settings alone.
 * Pure.
 *
 * Row = array{kind: string, label: string, interface: string, to: string, family: string, state: string}
 *   kind: pass, count (a counting block), backstop, log, footprint_pass, footprint_block or footprint_log
 *   interface: the interface's key, '' for a rule on any; the device where no known interface has it
 *   state: pass, blocking or log (in pf as written), wrong (in pf, but not as written), pending (not in pf), leftover
 *     (in pf, and the settings no longer ask for it), verifying or unknown (no verdict for what pf holds now)
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/render.php';
require_once __DIR__ . '/pfobserve.php';

/** The kinds of row that block. */
const UU_RULES_BLOCK_KINDS = ['count', 'backstop', 'footprint_block'];

/**
 * The kind of a rule from what it does and its label. A block under a label that is no block's is still a block, and
 * counts as a backstop.
 *
 * @param string $action uu_rules_action()
 * @param string $interface the key of a pass's interface
 */
function uu_rules_kind(string $action, string $label, string $interface, string $to): string
{
    return match ($action) {
        'pass' => $label === uu_label_footprint_pass($interface, $to) ? 'footprint_pass' : 'pass',
        'match' => $label === uu_label_footprint_log($to) ? 'footprint_log' : 'log',
        default => [uu_label_block() => 'count', uu_label_footprint() => 'footprint_block'][$label] ?? 'backstop',
    };
}

/**
 * The state of a rule from the lines that are its own (uu_rules_match()), each judged as the verdict judges it. A pass
 * is in pf as written only with both protocols.
 *
 * @param array<string, string|bool> $conf
 * @param list<string> $lines
 * @param array<string, string> $devices
 */
function uu_rules_row_state(array $conf, array $lines, array $devices): string
{
    if ($lines === []) {
        return 'pending';
    }
    $to = (string)$conf['to'];
    $protocols = [];
    foreach ($lines as $line) {
        if ($conf['type'] === 'pass') {
            $proto = preg_match('/\bproto (tcp|udp)\b/', $line, $m) === 1 ? $m[1] : null;
            $faults = $proto === null ? ['wrong protocol']
                : uu_rules_pass_faults($line, $proto, $devices[(string)$conf['interface']] ?? '', $to);
            $protocols[(string)$proto] = true;
        } else {
            $faults = $conf['type'] === 'match' ? uu_rules_log_faults($line, $to) : uu_rules_block_faults($line, [$to]);
        }
        if ($faults !== []) {
            return 'wrong';
        }
    }
    if ($conf['type'] === 'pass') {
        return count($protocols) === 2 ? 'pass' : 'wrong';
    }
    return $conf['type'] === 'match' ? 'log' : 'blocking';
}

/**
 * The rows: one per rule the hook would register, in its order, then one per rule that pf holds beside them, in pf's
 * order (the two protocols of a pass are one). Without a verdict no leftover is known, and every row has the same
 * state.
 *
 * @param list<array<string, string|bool>> $confs uu_rule_confs()
 * @param ?list<string> $lines uu_rules_own_lines(); null: no verdict for what pf holds now
 * @param string $checkState loaded, missing, verifying or unknown
 * @param array<string, string> $devices interface key to device (opt14 => wg1), from the members, the footprints'
 *     routes and the gateway records
 * @return list<array{kind: string, label: string, interface: string, to: string, family: string, state: string}>
 */
function uu_rules_rows(array $confs, ?array $lines, string $checkState, array $devices): array
{
    $none = match (true) {
        $checkState === 'verifying' => 'verifying',
        $checkState === 'unknown' || $lines === null => 'unknown',
        default => null,
    };
    $match = uu_rules_match($confs, $none === null ? $lines ?? [] : []);
    $rows = [];
    foreach ($confs as $n => $conf) {
        $interface = (string)($conf['interface'] ?? '');
        $rows[] = [
            'kind' => uu_rules_kind((string)$conf['type'], (string)$conf['label'], $interface, (string)$conf['to']),
            'label' => (string)$conf['label'],
            'interface' => $interface,
            'to' => (string)$conf['to'],
            'family' => (string)$conf['ipprotocol'],
            'state' => $none ?? uu_rules_row_state($conf, $match['of'][$n], $devices),
        ];
    }
    foreach ($match['rest'] as $line) {
        $device = preg_match('/\bon (\S+)/', $line, $m) === 1 ? $m[1] : '';
        $interface = $device === '' ? '' : (string)(array_search($device, $devices, true) ?: $device);
        $label = uu_rules_line_labels($line)[0] ?? '';
        $to = uu_rules_target($line);
        $row = [
            'kind' => uu_rules_kind(uu_rules_action($line), $label, $interface, $to),
            'label' => $label,
            'interface' => $interface,
            'to' => $to,
            'family' => uu_rules_family($line, 'inet6') ? 'inet6' : 'inet',
            'state' => 'leftover',
        ];
        if (!in_array($row, $rows, true)) {
            $rows[] = $row;
        }
    }
    return $rows;
}

/**
 * Whether a block of the plugin's is in pf that the settings do not ask for.
 *
 * @param list<array{kind: string, label: string, interface: string, to: string, family: string, state: string}> $rows
 *     uu_rules_rows()
 */
function uu_rules_blocks_left(array $rows): bool
{
    return array_filter($rows, fn (array $row): bool => $row['state'] === 'leftover'
        && in_array($row['kind'], UU_RULES_BLOCK_KINDS, true)) !== [];
}

/**
 * One word for the rules, the first that fits. It never says that they block unless every block is in pf as written and
 * pf is on, never that there is none, or only log-only rules, while pf holds a block of the plugin's, and never that
 * they log while pf holds no log-only rule of the setting.
 *
 *   pf_off     packet filtering is off, so no rule does anything, whatever pf lists
 *   unknown    pf could not be read
 *   leftover   blocks are in pf that the mode, or a plugin that is off or has no group, does not ask for, whatever
 *              rules a footprint has beside them
 *   stale      a pass or a log-only rule is in pf that a plugin that is off or has no group does not ask for
 *   disabled   no rule, as the plugin is off; before verifying, as a plugin that is off never lists again
 *   no_group   no rule, as there is no gateway group, or it was not found
 *   verifying  the ruleset changed since the last verdict
 *   footprint  the only rules are those of an address the plugin last used
 *   blocking   in block, every block is in pf as written
 *   log        in log, the rules are in pf as written, and nothing else of the plugin's is
 *   stale      also, in log or off, a pass or a log-only rule that the settings no longer ask for is in pf
 *   none       in off, no rule of the plugin's is in pf
 *   pending    a rule is not in pf, or not as written; or, in block and log, the settings name no address, so there is
 *              no rule to write
 *
 * @param string $mode a UU_RULES_* mode
 * @param ?bool $pfEnabled uu_pf_enabled()
 * @param string $checkState loaded, missing or verifying, or unknown: uu_rules_check()'s missing without lines
 * @param list<array{kind: string, label: string, interface: string, to: string, family: string, state: string}> $rows
 *     uu_rules_rows()
 */
function uu_rules_summary(string $mode, bool $enabled, bool $groupFound, ?bool $pfEnabled, string $checkState,
    array $rows): string
{
    if ($pfEnabled === false) {
        return 'pf_off';
    }
    if ($pfEnabled === null || $checkState === 'unknown') {
        return 'unknown';
    }
    $isBlock = fn (array $row): bool => in_array($row['kind'], UU_RULES_BLOCK_KINDS, true);
    $leftovers = array_filter($rows, fn (array $row): bool => $row['state'] === 'leftover');
    $rendered = array_filter($rows, fn (array $row): bool => $row['state'] !== 'leftover');
    $setting = array_filter($rendered, fn (array $row): bool => !str_starts_with($row['kind'], 'footprint_'));
    if (uu_rules_blocks_left($rows) && ($mode !== UU_RULES_BLOCK || $setting === [])) {
        return 'leftover';
    }
    if ($rendered === [] && (!$enabled || !$groupFound)) {
        if ($leftovers !== []) {
            return 'stale';
        }
        return $enabled ? 'no_group' : 'disabled';
    }
    if ($checkState === 'verifying') {
        return 'verifying';
    }
    if ($rendered !== [] && $setting === []) {
        $inPf = array_filter($rendered, fn (array $row): bool => $row['state'] !== 'pending');
        return $inPf !== [] ? 'footprint' : 'pending';
    }
    $written = fn (array $row): bool => in_array($row['state'], ['pass', 'blocking', 'log'], true);
    if ($mode === UU_RULES_BLOCK) {
        $blocks = array_filter($rendered, $isBlock);
        return $blocks !== [] && array_filter($blocks, $written) === $blocks ? 'blocking' : 'pending';
    }
    if (array_filter($rendered, $written) !== $rendered) {
        return 'pending';
    }
    if ($leftovers !== []) {
        return 'stale';
    }
    if ($mode === UU_RULES_LOG) {
        return $rendered === [] ? 'pending' : 'log';
    }
    return 'none';
}
