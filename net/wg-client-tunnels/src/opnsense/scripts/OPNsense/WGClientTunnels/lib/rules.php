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
 */

/*
 * Per tunnel and rule type (WAN pins, inner-source blocks) the plugin stores two choices: Create (the rule exists) and
 * Enabled (it blocks rather than only logs). The settings hold Enabled once more per type. This file turns them into
 * the mode a rule is rendered in. It asks configd for nothing: the filter hook's chain reads it.
 */

/* every require in the filter hook's chain checks its file first and throws (render.php) */
if (!is_readable(__DIR__ . '/tunnels.php')) {
    throw new \RuntimeException('plugin library file tunnels.php missing');
}
require_once __DIR__ . '/tunnels.php';

/* the rule types, as the engine rows and the settings name them */
const WGCT_RULE_TYPES = ['wan_pins', 'inner_source'];

/* the words a page or the CLI sets a type to */
const WGCT_RULE_WORDS = ['block', 'log', 'off'];

/**
 * The choice of a tunnel nothing was set for: every rule on. Pure.
 *
 * @return array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}
 */
function wgct_rule_default(): array {
    return ['wan_pins' => ['create' => true, 'enabled' => true], 'inner_source' => ['create' => true, 'enabled' => true]];
}

/**
 * A choice with one type set to a word: block sets Create and Enabled, log sets Create and clears Enabled, off clears
 * Create and keeps Enabled. Pure.
 *
 * @param array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}} $choice
 * @param string $type one of WGCT_RULE_TYPES
 * @param string $word one of WGCT_RULE_WORDS
 * @return array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}
 * @throws \InvalidArgumentException for a type or word that is not one
 */
function wgct_rule_with(array $choice, string $type, string $word): array {
    if ($type !== 'wan_pins' && $type !== 'inner_source') {
        throw new \InvalidArgumentException("unknown rule type {$type}");
    }
    $choice[$type] = match ($word) {
        'block' => ['create' => true, 'enabled' => true],
        'log' => ['create' => true, 'enabled' => false],
        'off' => ['create' => false, 'enabled' => $choice[$type]['enabled']],
        default => throw new \InvalidArgumentException("unknown rule word {$word}"),
    };
    return $choice;
}

/**
 * The mode one rule is rendered in. Pure.
 *
 * @param bool $option        the plugin is enabled and the type's option is on
 * @param bool $optionEnabled the settings' Enabled for the type
 * @param array{create: bool, enabled: bool} $typeChoice the tunnel's choice for the type
 * @return string block (drops), log (matches and logs, passes) or none (no rule)
 */
function wgct_rule_mode(bool $option, bool $optionEnabled, array $typeChoice): string {
    if (!$option || !$typeChoice['create']) {
        return 'none';
    }
    return $optionEnabled && $typeChoice['enabled'] ? 'block' : 'log';
}

/**
 * Who holds a rule in log mode: the settings' Enabled, the tunnel's, or both. Pure.
 *
 * @param bool $optionEnabled the settings' Enabled for the type
 * @param array{create: bool, enabled: bool} $typeChoice the tunnel's choice for the type
 * @return list<string> settings and tunnel, in that order
 */
function wgct_rule_held_by(bool $optionEnabled, array $typeChoice): array {
    $by = [];
    if (!$optionEnabled) {
        $by[] = 'settings';
    }
    if (!$typeChoice['enabled']) {
        $by[] = 'tunnel';
    }
    return $by;
}

/**
 * The settings' switches per rule type. While the plugin is disabled no option is on.
 *
 * @return array<string, array{option: bool, enabled: bool}> by rule type
 */
function wgct_rule_switches(\OPNsense\WGClientTunnels\WGClientTunnels $mdl): array {
    $on = $mdl->enabled->isEqual('1');
    return [
        'wan_pins' => ['option' => $on && $mdl->wan_pins->isEqual('1'), 'enabled' => $mdl->wan_pins_enabled->isEqual('1')],
        'inner_source' => ['option' => $on && $mdl->inner_source->isEqual('1'),
            'enabled' => $mdl->inner_source_enabled->isEqual('1')],
    ];
}

/**
 * The engine's stored choices. While a migration is pending the engine node does not hold this version's rows, and
 * a tunnel with no choice has every rule on (wgct_rule_modes()).
 *
 * @return array<string, array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}>
 *         by instance uuid
 */
function wgct_rule_choices(): array {
    if (wgct_migration_pending()) {
        return [];
    }
    return (new \OPNsense\WGClientTunnels\Engine())->ruleChoices();
}

/**
 * The mode of every rule of the given tunnels. A tunnel with no stored choice has the default. Pure.
 *
 * @param array<string, array{option: bool, enabled: bool}> $switches wgct_rule_switches()
 * @param array<string, array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}> $choices
 * @param list<string> $uuids instance uuids
 * @return array<string, array<string, string>> instance uuid => rule type => mode
 */
function wgct_rule_modes(array $switches, array $choices, array $uuids): array {
    $modes = [];
    foreach ($uuids as $uuid) {
        $choice = $choices[$uuid] ?? wgct_rule_default();
        foreach (WGCT_RULE_TYPES as $type) {
            $modes[$uuid][$type] = wgct_rule_mode($switches[$type]['option'], $switches[$type]['enabled'], $choice[$type]);
        }
    }
    return $modes;
}

/**
 * The endpoints a rule conf's `to` names, in canonical text: none for a rule without one. What is no IP address is
 * kept as it stands. Pure.
 *
 * @param array $rule a rule conf, as wgct_rules() returns it
 * @return list<string>
 */
function wgct_rule_endpoints(array $rule): array {
    $to = (string)($rule['to'] ?? '');
    return $to === '' ? [] : array_map(fn (string $ip): string => wgct_canon_ip($ip) ?? $ip, explode(',', $to));
}

/**
 * Whether pf holds a rule with this label to this endpoint. The plugin's block rule of a WAN has one label for every
 * tunnel bound to it, so the label alone does not say that a tunnel's endpoint is in it. pf prints one line per
 * endpoint, however many the rule was written with, and the endpoint in its own notation:
 *
 *     block drop out log quick on ! igc2 inet6 proto udp from any to 2001:db8::10 label "<32 hex>"
 *
 * so the addresses are compared by value, whole. Pure.
 *
 * @param list<string> $ruleLines `pfctl -sr` lines
 * @param string       $label     a rule's label
 * @param string       $endpoint  an IP address in any notation; what is none is in no line
 * @return bool
 */
function wgct_pf_holds_endpoint(array $ruleLines, string $label, string $endpoint): bool {
    $want = wgct_canon_ip($endpoint);
    if ($want === null) {
        return false;
    }
    foreach ($ruleLines as $line) {
        if (str_contains($line, 'label "' . $label . '"') && preg_match('/ to (\S+) /', $line, $m) === 1
            && wgct_canon_ip($m[1]) === $want) {
            return true;
        }
    }
    return false;
}

/**
 * Self-tests for the rule choices and for what pf holds of a rule.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_rules_selftest(): int {
    $t = ['fail' => 0, 'total' => 0];
    $on = ['create' => true, 'enabled' => true];
    $log = ['create' => true, 'enabled' => false];
    $off = ['create' => false, 'enabled' => true];
    foreach ([
        [false, true, $on, 'none'], [false, false, $log, 'none'],
        [true, true, $off, 'none'], [true, false, $off, 'none'],
        [true, true, $on, 'block'],
        [true, false, $on, 'log'], [true, false, $log, 'log'],
        [true, true, $log, 'log'],
    ] as [$option, $enabled, $choice, $want]) {
        wgct_check($t, "rules: mode {$want}", wgct_rule_mode($option, $enabled, $choice) === $want);
    }
    wgct_check($t, 'rules: held by both', wgct_rule_held_by(false, $log) === ['settings', 'tunnel']);
    $c = wgct_rule_with(wgct_rule_with(wgct_rule_default(), 'wan_pins', 'log'), 'wan_pins', 'off');
    wgct_check($t, 'rules: off keeps Enabled as it was', $c['wan_pins'] === ['create' => false, 'enabled' => false]
        && $c['inner_source'] === $on);
    wgct_check($t, 'rules: a tunnel without a stored choice blocks',
        wgct_rule_modes(['wan_pins' => $sw = ['option' => true, 'enabled' => true], 'inner_source' => $sw], [], ['i-a'])
        === ['i-a' => ['wan_pins' => 'block', 'inner_source' => 'block']]);

    /* the lines are pf's own, as pfctl -sr prints them */
    $wan = str_repeat('a1', 16);
    $other = str_repeat('b2', 16);
    $logs = str_repeat('c3', 16);
    $lines = [
        'scrub on igc2 all fragment reassemble',
        'block drop out log quick on ! igc2 inet proto udp from any to 198.51.100.10 label "' . $wan . '"',
        'block drop out log quick on ! igc2 inet proto udp from any to 198.51.100.20 label "' . $wan . '"',
        'block drop out log quick on ! igc2 inet6 proto udp from any to 2001:db8::ab label "' . $wan . '"',
        'block drop out log quick on ! igc3 inet proto udp from any to 198.51.100.30 label "' . $other . '"',
        'block drop out log quick on wg1 inet from ! (wg1) to any label "' . $other . '"',
        'match out log inet proto udp from any to 198.51.100.40 label "' . $logs . '"',
        'match on wg1 inet proto tcp all scrub( max-mss 1340) label "' . $logs . '"',
    ];
    $holds = fn (string $label, string $endpoint): bool => wgct_pf_holds_endpoint($lines, $label, $endpoint);
    wgct_check($t, 'pf holds an endpoint: each one has its own line under the label, blocking or log only',
        $holds($wan, '198.51.100.10') && $holds($wan, '198.51.100.20') && $holds($logs, '198.51.100.40'));
    wgct_check($t, 'pf holds an endpoint: an IPv6 address matches in any notation',
        $holds($wan, '2001:db8::ab') && $holds($wan, '2001:DB8:0:0:0:0:0:AB') && $holds($wan, '2001:0db8:0::00ab'));
    wgct_check($t, 'pf holds an endpoint: not by the first part of another address',
        !$holds($wan, '198.51.100.1') && !$holds($wan, '98.51.100.10') && !$holds($wan, '2001:db8::a')
        && !$holds($wan, '2001:db8::'));
    wgct_check($t, 'pf holds an endpoint: not under another rule\'s label, nor without a line',
        !$holds($other, '198.51.100.10') && !$holds($wan, '198.51.100.30') && !$holds(str_repeat('d4', 16), '198.51.100.10')
        && !wgct_pf_holds_endpoint([], $wan, '198.51.100.10'));
    wgct_check($t, 'pf holds an endpoint: text that is no address is in no line',
        !$holds($other, 'any') && !$holds($wan, '') && !$holds($wan, '198.51.100.10,198.51.100.20'));
    wgct_check($t, 'rule endpoints: those of `to`, canonical; none without one',
        wgct_rule_endpoints(['to' => '2001:DB8:0::10,198.51.100.1']) === ['2001:db8::10', '198.51.100.1']
        && wgct_rule_endpoints(['from' => 'opt11ip']) === [] && wgct_rule_endpoints(['to' => '']) === []);
    return wgct_tally_report('rules', $t);
}
