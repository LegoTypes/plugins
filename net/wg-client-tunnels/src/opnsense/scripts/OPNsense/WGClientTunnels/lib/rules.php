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
 * Self-tests for the rule choices.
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
    return wgct_tally_report('rules', $t);
}
