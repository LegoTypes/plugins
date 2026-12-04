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
 * the mode a rule is rendered in, and says what pf holds for a tunnel from a listing it is given (wgct_rule_rows()). It
 * asks configd for nothing and runs no process: the filter hook's chain reads it.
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

/* a request's word for a type that stays as it is stored; it is no word of a choice (wgct_rule_with()) */
const WGCT_RULE_KEEP = 'keep';

/* the states of a row (wgct_rule_rows()) that do not say pf holds what was asked for */
const WGCT_RULE_WAITING_STATES = ['pending', 'unknown'];

/* the rule types as the settings page labels their options */
const WGCT_RULE_LABELS = ['wan_pins' => 'WAN pins', 'inner_source' => 'Only NATed traffic into tunnels'];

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
 * A choice with the words of a request: keep, and a type without a word, leave the type as it is. Pure.
 *
 * @param array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}} $choice
 * @param array<string, string> $words rule type => one of WGCT_RULE_WORDS or WGCT_RULE_KEEP
 * @return array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}
 * @throws \InvalidArgumentException for a type or word that is not one
 */
function wgct_rule_with_words(array $choice, array $words): array {
    foreach ($words as $type => $word) {
        if ($word !== WGCT_RULE_KEEP) {
            $choice = wgct_rule_with($choice, (string)$type, $word);
        }
    }
    return $choice;
}

/**
 * The words of the API's rules[wan_pins] and rules[inner_source] fields, both always, so that no parameter of the configd
 * action is left out. Pure.
 *
 * @param mixed  $raw    the posted field -- a form boundary, hence mixed; null when absent
 * @param string $absent the word for a type that is not posted: WGCT_RULE_KEEP or one of WGCT_RULE_WORDS
 * @return array{words: array<string, string>, error: ?string} words by rule type, in WGCT_RULE_TYPES order, none with an
 *         error
 */
function wgct_rule_request(mixed $raw, string $absent): array {
    $words = array_fill_keys(WGCT_RULE_TYPES, $absent);
    $valid = $raw === null || is_array($raw);
    foreach (is_array($raw) ? $raw : [] as $type => $word) {
        if (isset($words[$type]) && in_array($word, WGCT_RULE_WORDS, true)) {
            $words[$type] = $word;
        } else {
            $valid = false;
        }
    }
    return $valid ? ['words' => $words, 'error' => null]
        : ['words' => [], 'error' => 'rules takes wan_pins and inner_source, each ' . wgct_rule_word_list(WGCT_RULE_WORDS)];
}

/**
 * @param list<string> $words at least two
 * @return string the words as a sentence lists them, "block, log or off". Pure.
 */
function wgct_rule_word_list(array $words): string {
    return implode(', ', array_slice($words, 0, -1)) . ' or ' . $words[count($words) - 1];
}

/**
 * A type's two boxes as a change list says them. Enabled decides nothing while Create is off, but it is kept. Pure.
 *
 * @param array{create: bool, enabled: bool} $typeChoice the tunnel's choice for the type
 */
function wgct_rule_boxes_text(array $typeChoice): string {
    return 'Create ' . ($typeChoice['create'] ? 'on' : 'off') . ', Enabled ' . ($typeChoice['enabled'] ? 'on' : 'off');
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
 * @return array<string, array{plugin: bool, option: bool, enabled: bool}> by rule type: the plugin is enabled, the
 *         type's option is on with it, and the type's Enabled
 */
function wgct_rule_switches(\OPNsense\WGClientTunnels\WGClientTunnels $mdl): array {
    $on = $mdl->enabled->isEqual('1');
    return [
        'wan_pins' => ['plugin' => $on, 'option' => $on && $mdl->wan_pins->isEqual('1'),
            'enabled' => $mdl->wan_pins_enabled->isEqual('1')],
        'inner_source' => ['plugin' => $on, 'option' => $on && $mdl->inner_source->isEqual('1'),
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
 * What a set of rule confs is made of as pf lists it: a label with each endpoint, or the label alone for a rule without
 * endpoints. Pure.
 *
 * @param list<array> $rules rule confs, as wgct_rules() returns them
 * @return array<string, array{label: string, endpoint: string}> by "label endpoint"; endpoint is '' for a rule without one
 */
function wgct_rule_parts(array $rules): array {
    $parts = [];
    foreach ($rules as $rule) {
        foreach (wgct_rule_endpoints($rule) ?: [''] as $endpoint) {
            $parts["{$rule['label']} {$endpoint}"] = ['label' => $rule['label'], 'endpoint' => $endpoint];
        }
    }
    return $parts;
}

/**
 * Whether pf holds a rule with this label, whatever its endpoints. Pure.
 *
 * @param list<string> $ruleLines `pfctl -sr` lines
 * @param string       $label     a rule's label
 * @return bool
 */
function wgct_pf_holds_label(array $ruleLines, string $label): bool {
    foreach ($ruleLines as $line) {
        if (str_contains($line, 'label "' . $label . '"')) {
            return true;
        }
    }
    return false;
}

/**
 * The parts pf holds. Pure.
 *
 * @param list<string> $ruleLines `pfctl -sr` lines
 * @param array<string, array{label: string, endpoint: string}> $parts wgct_rule_parts()
 * @return array<string, array{label: string, endpoint: string}> those of $parts that are in pf
 */
function wgct_parts_in_pf(array $ruleLines, array $parts): array {
    return array_filter($parts, fn (array $p): bool => $p['endpoint'] === ''
        ? wgct_pf_holds_label($ruleLines, $p['label'])
        : wgct_pf_holds_endpoint($ruleLines, $p['label'], $p['endpoint']));
}

/**
 * The rules the render writes for one type of one tunnel in a mode: none while the derivation gives it nothing to
 * pin. Pure.
 *
 * @param array  $t    derived record
 * @param string $type one of WGCT_RULE_TYPES
 * @param string $mode block, log or none
 * @return list<array> rule confs
 */
function wgct_tunnel_rules(array $t, string $type, string $mode): array {
    $modes = [$type => $mode] + array_fill_keys(WGCT_RULE_TYPES, 'none');
    return wgct_rules(wgct_pin_set(['tunnels' => [$t]], [$t['uuid'] => $modes]), []);
}

/**
 * The tunnel with every pin an earlier render can have put in pf for it, whatever its state now: the endpoint of each of
 * its peers on every interface of the configuration and on none, and its own interface. What it gives
 * wgct_tunnel_rules() is what to look for when a rule should be gone. Pure.
 *
 * @param array $derived wgct_derive()
 * @param array $t       one of its records
 * @return array the record with those pins
 */
function wgct_tunnel_any_pins(array $derived, array $t): array {
    $t['pins']['wan'] = [];
    foreach (array_column($t['pins']['peers'], 'endpoint') as $endpoint) {
        foreach ($endpoint !== null ? ['', ...$derived['interfaces']] : [] as $interface) {
            $t['pins']['wan'][] = [$endpoint, $interface];
        }
    }
    $t['pins']['inner'] = $t['interface'] !== null;
    return $t;
}

/**
 * Why the render writes no rule of a type for a tunnel: the first that applies. The WAN pin needs a bound endpoint and
 * a wgN device, and no interface assignment; the NAT-only rule needs the interface too. A tunnel without a bound
 * endpoint is unbound only with that finding, which is Rebind's own condition (wgct_plan_rebind()); else the finding that
 * keeps Rebind from binding it is the reason. Pure.
 *
 * @param array  $t      derived record, for which wgct_tunnel_rules() is empty
 * @param array{plugin: bool, option: bool, enabled: bool} $switch the type's, from wgct_rule_switches()
 * @param bool   $create the tunnel's Create for the type
 * @return string plugin-off, option-off, left-to-you, tunnel-off (also a deleted instance), unbound,
 *                endpoint-unsupported, not-single-peer, not-assigned (also an instance without a number, so without a
 *                device) or interface-off
 */
function wgct_no_rule_reason(array $t, array $switch, bool $create): string {
    $binding = $t['pins']['wan'] === [] ? array_values(array_intersect(['unbound', 'endpoint-unsupported', 'not-single-peer'],
        array_column($t['findings'], 'code'))) : [];
    return match (true) {
        !$switch['plugin'] => 'plugin-off',
        !$switch['option'] => 'option-off',
        !$create => 'left-to-you',
        !$t['enabled'] => 'tunnel-off',
        $binding !== [] => $binding[0],
        $t['interface'] === null => 'not-assigned',
        default => 'interface-off',
    };
}

/**
 * What a tunnel's two rule types are set to, and what pf holds of them. `mode` is what the boxes and the settings ask
 * for (wgct_rule_modes()); `state` is pf's:
 *   - blocking: every peer's endpoint is in its WAN's shared block rule (the NAT-only block is there), and no log-only
 *     rule of the tunnel is. Also a WAN pin that is set to log only, or that the tunnel should not have, whose every
 *     endpoint the block rule holds for another tunnel that has it too and blocks: reason shared-endpoint.
 *   - partial: as blocking for every endpoint that has a pin, but the instance has a peer without one
 *     (wgct_peer_endpoints()). The NAT-only rule is never partial.
 *   - log: its log-only rules are there with their endpoints, and no block rule of the plugin's holds one of them, but
 *     for another tunnel that blocks, which the reason shared-endpoint then says;
 *   - none: it should have no rule (reason says why) and pf holds none of either form, but perhaps a block of some of its
 *     endpoints for another tunnel, which the reason shared-endpoint then says instead;
 *   - pending: anything else, so also a rule that should be gone, whose reason says why;
 *   - unknown: pf could not be read, so nothing is said of what it holds, whatever the tunnel should have. The reason
 *     still says why it should have no rule.
 * Only the plugin's labels count, never a rule the user wrote for the same endpoint.
 * A label names an interface by its key, and only what the configuration still has can be looked for. Until the filter
 * reload these leftovers are therefore not seen:
 *   - the rule on the old device of an interface that was moved to another one: it reads as if it were on the new;
 *   - the rule of an interface whose assignment was removed: the NAT-only rule of the tunnel's, the WAN pin of a WAN's;
 *   - a WAN pin for an address that no peer of the instance has any more.
 * Pure.
 *
 * @param array $derived wgct_derive() of every managed tunnel: the WAN pin rule is shared
 * @param string $uuid   the tunnel's instance uuid
 * @param array<string, array{plugin: bool, option: bool, enabled: bool}> $switches wgct_rule_switches()
 * @param array<string, array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}> $choices
 *        wgct_rule_choices()
 * @param list<string>|null $pfLines `pfctl -sr` lines (wgct_pf_rule_lines()), null when pf could not be read
 * @return list<array{type: string, create: bool, enabled: bool, mode: string, held_by: list<string>, state: string, reason: string, ids: list<array{id: string, loaded: bool, shared: bool, everywhere: bool}>}>
 *         in WGCT_RULE_TYPES order. held_by is empty unless the mode is log. ids are the labels of the rules the tunnel
 *         should have, loaded when pf holds one with every endpoint the tunnel has in it, shared for the WAN pin that
 *         blocks, and everywhere for the one of those that blocks on every interface, because the WAN cannot be used
 *         (wgct_anywhere_label()). With shared-endpoint the rule that blocks for the other tunnel comes first, and is
 *         the only one when the tunnel should have none. state is blocking, partial, log, none, pending or unknown
 * @throws \InvalidArgumentException when $derived has no such tunnel
 */
function wgct_rule_rows(array $derived, string $uuid, array $switches, array $choices, ?array $pfLines): array {
    $records = array_column($derived['tunnels'], null, 'uuid');
    $t = $records[$uuid] ?? throw new \InvalidArgumentException("instance {$uuid} is not managed");
    $modes = wgct_rule_modes($switches, $choices, array_keys($records));
    unset($records[$uuid]);
    $others = wgct_rule_parts(wgct_pin_rules(wgct_pin_set(['tunnels' => $records], $modes)));
    $choice = $choices[$uuid] ?? wgct_rule_default();
    $any = wgct_tunnel_any_pins($derived, $t);
    $lines = $pfLines ?? [];
    $unpinned = in_array(false, array_column($t['pins']['peers'], 'pinned'), true);
    $rows = [];
    foreach (WGCT_RULE_TYPES as $type) {
        $mode = $modes[$uuid][$type];
        $rules = wgct_tunnel_rules($t, $type, $mode);
        $ids = [];
        foreach ($rules as $rule) {
            $parts = wgct_rule_parts([$rule]);
            $ids[] = wgct_rule_id($rule['label'], wgct_parts_in_pf($lines, $parts) === $parts, $type === 'wan_pins' && $mode === 'block');
        }
        $loaded = !in_array(false, array_column($ids, 'loaded'), true);
        $logs = array_filter(wgct_tunnel_rules($any, $type, 'log'),
            fn (array $r): bool => wgct_pf_holds_label($lines, $r['label'])) !== [];
        $blocks = wgct_parts_in_pf($lines, wgct_rule_parts(wgct_tunnel_rules($any, $type, 'block')));
        $forOthers = array_intersect_key($blocks, $others);
        $blocksOwn = array_diff_key($blocks, $others) !== [];
        /* what the row reads once pf blocks everything that has a pin */
        $whole = $type === 'wan_pins' && $unpinned ? 'partial' : 'blocking';
        $reason = '';
        if ($rules === []) {
            $reason = wgct_no_rule_reason($t, $switches[$type], $choice[$type]['create']);
            /* a peer without an address is in no rule, so it counts as one that passes */
            $passing = array_diff(array_map('strval', array_column($t['pins']['peers'], 'endpoint')), array_column($forOthers, 'endpoint'));
            $state = match (true) {
                $logs || $blocksOwn => 'pending',
                $forOthers !== [] && $passing === [] => 'blocking',
                default => 'none',
            };
        } elseif ($mode === 'block') {
            $state = $loaded && !$logs ? $whole : 'pending';
        } else {
            $passing = array_diff(array_column(wgct_rule_parts($rules), 'endpoint'), array_column($forOthers, 'endpoint'));
            $state = match (true) {
                $passing === [] => $whole,
                $loaded && !$blocksOwn => 'log',
                default => 'pending',
            };
        }
        /* a disabled tunnel can be set to block and have no rule */
        if (($rules === [] || $mode !== 'block') && $forOthers !== [] && $state !== 'pending') {
            $reason = 'shared-endpoint';
            $ids = [...array_map(fn (string $label): array => wgct_rule_id($label, true, true),
                array_values(array_unique(array_column($forOthers, 'label')))), ...$ids];
        }
        $rows[] = ['type' => $type, 'create' => $choice[$type]['create'], 'enabled' => $choice[$type]['enabled'], 'mode' => $mode,
            'held_by' => $mode === 'log' ? wgct_rule_held_by($switches[$type]['enabled'], $choice[$type]) : [],
            'state' => $pfLines === null ? 'unknown' : $state, 'reason' => $reason, 'ids' => $ids];
    }
    return $rows;
}

/**
 * A rule's ID as a row lists it. Pure.
 *
 * @param string $label  the rule's label
 * @param bool   $loaded pf holds it, with every endpoint the tunnel has in it
 * @param bool   $shared it is the WAN pin that blocks, which is one rule for several tunnels
 * @return array{id: string, loaded: bool, shared: bool, everywhere: bool}
 */
function wgct_rule_id(string $label, bool $loaded, bool $shared): array {
    return ['id' => $label, 'loaded' => $loaded, 'shared' => $shared,
        'everywhere' => in_array($label, [wgct_anywhere_label('inet'), wgct_anywhere_label('inet6')], true)];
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
    $logPins = wgct_rule_with(wgct_rule_default(), 'wan_pins', 'log');
    wgct_check($t, 'rules: words set both types at once; keep, or a type that is not named, leaves the choice as it was',
        wgct_rule_with_words($logPins, ['wan_pins' => 'keep', 'inner_source' => 'off']) === ['wan_pins' => $log, 'inner_source' => $off]
        && wgct_rule_with_words($logPins, ['wan_pins' => 'block', 'inner_source' => 'log']) === ['wan_pins' => $on, 'inner_source' => $log]
        && wgct_rule_with_words($logPins, []) === $logPins);
    $refused = function (callable $case): bool {
        try {
            $case();
            return false;
        } catch (\InvalidArgumentException $e) {
            return true;
        }
    };
    wgct_check($t, 'rules: keep is no word of a choice, and an unknown word is refused',
        !in_array('keep', WGCT_RULE_WORDS, true) && $refused(fn (): array => wgct_rule_with($logPins, 'wan_pins', 'keep'))
        && $refused(fn (): array => wgct_rule_with_words($logPins, ['wan_pins' => 'maybe'])));
    /* the words of the API's rules[...] field */
    $req = fn (mixed $raw, string $absent): array => wgct_rule_request($raw, $absent);
    wgct_check($t, 'rules request: a type that is not posted gets the word for an absent one, so both words always go on',
        $req(['wan_pins' => 'log'], 'keep') === ['words' => ['wan_pins' => 'log', 'inner_source' => 'keep'], 'error' => null]
        && $req(['inner_source' => 'off'], 'block') === ['words' => ['wan_pins' => 'block', 'inner_source' => 'off'], 'error' => null]
        && $req(null, 'block')['words'] === ['wan_pins' => 'block', 'inner_source' => 'block']);
    wgct_check($t, 'rules request: a word outside the three (keep too), a value that is no word, an unknown type and a field that is no form => refused',
        array_filter([['wan_pins' => 'maybe'], ['wan_pins' => 'keep'], ['wan_pins' => ''], ['wan_pins' => '--dry'], ['wan_pins' => "log\n"],
            ['inner_source' => ['log']], ['inner_source' => true], ['inner_source' => null], ['mss_clamp' => 'log'], ['log'], 'log', 1, true, ''],
            fn (mixed $raw): bool => $req($raw, 'keep')['error'] === null || $req($raw, 'keep')['words'] !== []) === []);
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

    /* what pf holds for a tunnel. $pf is the ruleset a render of a core snapshot and choices loads, between rules of the
     * user's; i-a and i-b share WAN_A's pin rule, and i-a's endpoint is the first part of i-b's */
    $block = wgct_rule_default();
    $logPins = wgct_rule_with($block, 'wan_pins', 'log');
    $logInner = wgct_rule_with($block, 'inner_source', 'log');
    $noPins = wgct_rule_with($block, 'wan_pins', 'off');
    $noInner = wgct_rule_with($block, 'inner_source', 'off');
    $switch = ['plugin' => true, 'option' => true, 'enabled' => true];
    $allOn = ['wan_pins' => $switch, 'inner_source' => $switch];
    $core = wgct_selftest_core();
    $both = ['i-a', 'i-b'];
    $set = fn (array $core, array $choices, ?array $switches = null): array
        => wgct_pin_set(wgct_derive($core, $both), wgct_rule_modes($switches ?? $allOn, $choices, $both));
    $pf = function (array $core, array $choices, ?array $switches = null) use ($set, $both): array {
        $derived = wgct_derive($core, $both);
        return array_merge(['scrub on igc2 all fragment reassemble'],
            wgct_selftest_pf_lines(wgct_rules($set($core, $choices, $switches), wgct_mss_set($derived, true))),
            ['pass out log quick on igc2 inet proto udp from any to 198.51.100.1 label "' . str_repeat('e5', 16) . '"']);
    };
    $rows = fn (array $core, array $choices, ?array $lines, ?array $switches = null, string $uuid = 'i-a'): array
        => array_column(wgct_rule_rows(wgct_derive($core, $both), $uuid, $switches ?? $allOn, $choices, $lines), null, 'type');
    /* [state, reason] of one type */
    $state = function (string $type, array $core, array $choices, ?array $lines, ?array $switches = null,
        string $uuid = 'i-a') use ($rows): array {
        $row = $rows($core, $choices, $lines, $switches, $uuid)[$type];
        return [$row['state'], $row['reason']];
    };
    $blockLabel = fn (string $type): string => array_values(array_filter(wgct_pin_rules($set($core, [])),
        fn (array $r): bool => isset($r['to']) === ($type === 'wan_pins')))[0]['label'];
    $logLabel = fn (array $choice): string => wgct_log_rules($set($core, ['i-a' => $choice])['log'])[0]['label'];
    $wanLabel = $blockLabel('wan_pins');
    $innerLabel = $blockLabel('inner_source');

    wgct_check($t, 'rows: one per type in order, with the stored boxes, the mode and the rules as pf holds them; only the WAN pin is shared',
        wgct_rule_rows(wgct_derive($core, $both), 'i-a', $allOn, [], $pf($core, [])) === [
            ['type' => 'wan_pins', 'create' => true, 'enabled' => true, 'mode' => 'block', 'held_by' => [], 'state' => 'blocking',
             'reason' => '', 'ids' => [['id' => $wanLabel, 'loaded' => true, 'shared' => true, 'everywhere' => false]]],
            ['type' => 'inner_source', 'create' => true, 'enabled' => true, 'mode' => 'block', 'held_by' => [], 'state' => 'blocking',
             'reason' => '', 'ids' => [['id' => $innerLabel, 'loaded' => true, 'shared' => false, 'everywhere' => false]]],
        ]);
    $logged = ['i-a' => wgct_rule_with($logPins, 'inner_source', 'log')];
    wgct_check($t, 'rows: log only, loaded => log, each rule under its own label and none shared',
        array_map(fn (array $r): array => [$r['mode'], $r['held_by'], $r['state'], $r['reason'], $r['ids']],
            $rows($core, $logged, $pf($core, $logged))) === [
                'wan_pins' => ['log', ['tunnel'], 'log', '', [['id' => $logLabel($logPins), 'loaded' => true, 'shared' => false, 'everywhere' => false]]],
                'inner_source' => ['log', ['tunnel'], 'log', '', [['id' => $logLabel($logInner), 'loaded' => true, 'shared' => false, 'everywhere' => false]]],
            ]);
    $settingsLog = array_fill_keys(WGCT_RULE_TYPES, ['plugin' => true, 'option' => true, 'enabled' => false]);
    wgct_check($t, 'rows: log only is held by the settings, the tunnel or both; a rule that is not log only is held by none',
        $rows($core, [], null, $settingsLog)['wan_pins']['held_by'] === ['settings']
        && $rows($core, $logged, null, $settingsLog)['inner_source']['held_by'] === ['settings', 'tunnel']
        && $rows($core, ['i-a' => wgct_rule_with($logPins, 'wan_pins', 'off')], null, $settingsLog)['wan_pins']['held_by'] === []);

    foreach (['wan_pins' => [$logPins, $noPins], 'inner_source' => [$logInner, $noInner]] as $type => [$log1, $off1]) {
        [$b, $l, $o] = [[], ['i-a' => $log1], ['i-a' => $off1]];
        wgct_check($t, "rows: {$type}: wanted block, pf still with the log-only rule, or with none => pending",
            $state($type, $core, $b, $pf($core, $l)) === ['pending', ''] && $state($type, $core, $b, $pf($core, $o)) === ['pending', '']);
        wgct_check($t, "rows: {$type}: wanted log, pf still with the block rule, or with none => pending",
            $state($type, $core, $l, $pf($core, $b)) === ['pending', ''] && $state($type, $core, $l, $pf($core, $o)) === ['pending', '']);
        wgct_check($t, "rows: {$type}: Create off => none, left to the user; pf still with the block or the log-only rule => pending",
            $state($type, $core, $o, $pf($core, $o)) === ['none', 'left-to-you']
            && $state($type, $core, $o, $pf($core, $b)) === ['pending', 'left-to-you']
            && $state($type, $core, $o, $pf($core, $l)) === ['pending', 'left-to-you']);
        wgct_check($t, "rows: {$type}: both forms in pf is neither blocking nor log only",
            $state($type, $core, $b, array_merge($pf($core, $b), $pf($core, $l)))[0] === 'pending'
            && $state($type, $core, $l, array_merge($pf($core, $b), $pf($core, $l)))[0] === 'pending');
        wgct_check($t, "rows: {$type}: pf not read => unknown and no id loaded, whatever is wanted; pf disabled => pending or none, as it holds nothing",
            $state($type, $core, $b, null) === ['unknown', ''] && $state($type, $core, $l, null) === ['unknown', '']
            && $state($type, $core, $o, null) === ['unknown', 'left-to-you']
            && array_column($rows($core, $b, null)[$type]['ids'], 'loaded') === [false]
            && array_column($rows($core, $l, null)[$type]['ids'], 'loaded') === [false] && $rows($core, $o, null)[$type]['ids'] === []
            && $state($type, $core, $b, []) === ['pending', ''] && $state($type, $core, $l, []) === ['pending', '']
            && $state($type, $core, $o, []) === ['none', 'left-to-you']);
    }

    /* the shared WAN pin rule: its label alone says nothing of one tunnel */
    $joining = $pf($core, ['i-a' => $logPins]);
    $row = $rows($core, [], $joining)['wan_pins'];
    wgct_check($t, 'rows: the shared WAN pin with only the other tunnel\'s endpoint, the old log-only rule still there => pending, and not loaded',
        str_contains(implode("\n", $joining), $wanLabel) && $row['state'] === 'pending'
        && $row['ids'] === [['id' => $wanLabel, 'loaded' => false, 'shared' => true, 'everywhere' => false]]
        && $state('wan_pins', $core, [], $joining, null, 'i-b') === ['blocking', '']);
    wgct_check($t, 'rows: 198.51.100.1 is not found in the line for 198.51.100.10',
        $state('wan_pins', $core, [], $pf($core, ['i-a' => $noPins])) === ['pending', '']
        && $state('wan_pins', $core, ['i-a' => $noPins], $pf($core, ['i-a' => $noPins])) === ['none', 'left-to-you']);
    $moved = $core;
    $moved['peers']['p-a']['serveraddress'] = '198.51.100.2';
    $moved['routes']['r-a']['network'] = '198.51.100.2/32';
    wgct_check($t, 'rows: the endpoint changed and pf has the old one => pending, blocking or log only, though the label is there',
        $state('wan_pins', $moved, [], $pf($core, [])) === ['pending', '']
        && $state('wan_pins', $moved, ['i-a' => $logPins], $pf($core, ['i-a' => $logPins])) === ['pending', '']);
    $rebound = $core;
    $rebound['routes']['r-a']['gateway'] = 'WAN_B';
    wgct_check($t, 'rows: bound to another WAN and pf has the old rule => pending; loaded => blocking',
        $state('wan_pins', $rebound, [], $pf($core, [])) === ['pending', '']
        && $state('wan_pins', $rebound, [], $pf($rebound, [])) === ['blocking', '']);
    $down = $core;
    $down['interfaces']['opt1']['enable'] = false;
    wgct_check($t, 'rows: the bound WAN is unavailable => the rule on every interface is the one looked for',
        $state('wan_pins', $down, [], $pf($down, [])) === ['blocking', ''] && $state('wan_pins', $down, [], $pf($core, [])) === ['pending', '']);
    $unsaved = $core;
    $unsaved['routes']['r-a']['gateway'] = 'WAN_DHCP';
    $ids = fn (array $core, array $choices, array $lines): array => array_map(fn (array $id): array => [$id['loaded'], $id['shared'], $id['everywhere']],
        $rows($core, $choices, $lines)['wan_pins']['ids']);
    wgct_check($t, 'rows: the WAN pin of a tunnel whose WAN cannot be used is marked as the one on every interface, loaded or not; its log-only rule is not',
        $ids($down, [], $pf($down, [])) === [[true, true, true]] && $ids($unsaved, [], $pf($unsaved, [])) === [[true, true, true]]
        && $ids($unsaved, [], $pf($core, [])) === [[false, true, true]]
        && $ids($unsaved, ['i-a' => $logPins], $pf($unsaved, ['i-a' => $logPins])) === [[true, false, false]]);
    $sameDown = $down;
    $sameDown['peers']['p-b']['serveraddress'] = '198.51.100.1';
    wgct_check($t, 'rows: log only with the endpoint of a tunnel that blocks, on a WAN that cannot be used => the rule that blocks is marked so too',
        $ids($sameDown, ['i-a' => $logPins], $pf($sameDown, ['i-a' => $logPins])) === [[true, true, true], [true, false, false]]);
    $onB = $core;
    $onB['routes']['r-b']['gateway'] = 'WAN_B';
    $bothOnB = $onB;
    $bothOnB['routes']['r-a']['gateway'] = 'WAN_B';
    wgct_check($t, 'rows: Create off, and pf still has the rule of the WAN it was bound to, or of an unavailable one => pending',
        $state('wan_pins', $onB, ['i-a' => $noPins], $pf($bothOnB, [])) === ['pending', 'left-to-you']
        && $state('wan_pins', $onB, ['i-a' => $noPins], $pf($bothOnB, ['i-a' => $logPins])) === ['pending', 'left-to-you']
        && $state('wan_pins', $core, ['i-a' => $noPins], $pf($down, [])) === ['pending', 'left-to-you']);

    /* a hand-built pair with one endpoint: a block rule for one of them blocks the other */
    $same = $core;
    $same['peers']['p-b']['serveraddress'] = '198.51.100.1';
    $row = $rows($same, ['i-a' => $logPins], $pf($same, ['i-a' => $logPins]))['wan_pins'];
    wgct_check($t, 'rows: log only with the endpoint of a tunnel that blocks => blocking, shared-endpoint, and the rule that blocks is named first',
        [$row['mode'], $row['state'], $row['reason']] === ['log', 'blocking', 'shared-endpoint']
        && $row['ids'] === [['id' => $wanLabel, 'loaded' => true, 'shared' => true, 'everywhere' => false],
                            ['id' => $logLabel($logPins), 'loaded' => true, 'shared' => false, 'everywhere' => false]]);
    $bothLog = ['i-a' => $logPins, 'i-b' => $logPins];
    wgct_check($t, 'rows: the same endpoint and neither blocks => log; pf still with a block rule for it => pending',
        $state('wan_pins', $same, $bothLog, $pf($same, $bothLog)) === ['log', '']
        && $state('wan_pins', $same, $bothLog, $pf($same, ['i-a' => $logPins])) === ['pending', '']);
    /* no rule of its own: what another tunnel's rule blocks for it is said all the same, whatever the reason */
    $theirs = [['id' => $wanLabel, 'loaded' => true, 'shared' => true, 'everywhere' => false]];
    $noRule = function (array $core, array $choices, ?array $lines = null) use ($rows, $pf): array {
        $row = $rows($core, $choices, $lines ?? $pf($core, $choices))['wan_pins'];
        return [$row['mode'], $row['state'], $row['reason'], $row['ids']];
    };
    $sameOff = $same;
    $sameOff['instances']['i-a']['enabled'] = false;
    $sameNoDevice = $same;
    $sameNoDevice['instances']['i-a']['instance'] = '';
    wgct_check($t, 'rows: no rule of its own and the other tunnel blocks its only endpoint => blocking, shared-endpoint, with the rule that blocks: Create off, tunnel disabled, no device',
        $noRule($same, ['i-a' => $noPins]) === ['none', 'blocking', 'shared-endpoint', $theirs]
        && array_slice($noRule($sameOff, []), 1) === ['blocking', 'shared-endpoint', $theirs]
        && array_slice($noRule($sameNoDevice, []), 1) === ['blocking', 'shared-endpoint', $theirs]);
    wgct_check($t, 'rows: the same endpoint, Create off here: the other tunnel only logs, or has none either => none, left to the user',
        $noRule($same, ['i-a' => $noPins, 'i-b' => $logPins]) === ['none', 'none', 'left-to-you', []]
        && $noRule($same, ['i-a' => $noPins, 'i-b' => $noPins]) === ['none', 'none', 'left-to-you', []]);
    wgct_check($t, 'rows: the same endpoint, Create off here, and pf still with its own log-only rule, or with a block no tunnel wants now => pending',
        $noRule($same, ['i-a' => $noPins], $pf($same, ['i-a' => $logPins])) === ['none', 'pending', 'left-to-you', []]
        && $noRule($same, ['i-a' => $noPins, 'i-b' => $noPins], $pf($same, ['i-a' => $noPins])) === ['none', 'pending', 'left-to-you', []]);
    wgct_check($t, 'rows: the same endpoint, Create off here, and pf not read => unknown, and no rule is named',
        $rows($same, ['i-a' => $noPins], null)['wan_pins']['state'] === 'unknown' && $rows($same, ['i-a' => $noPins], null)['wan_pins']['ids'] === []);
    $sameDownRow = $rows($sameDown, ['i-a' => $noPins], $pf($sameDown, ['i-a' => $noPins]))['wan_pins'];
    wgct_check($t, 'rows: Create off, and the other tunnel\'s rule blocks on every interface => that rule is marked so',
        [$sameDownRow['state'], array_column($sameDownRow['ids'], 'everywhere')] === ['blocking', [true]]);

    /* an IPv4 and an IPv6 endpoint: a rule for each */
    $two = $core;
    $two['instances']['i-a']['peers'] = ['p-a', 'p-a6'];
    $two['peers']['p-a6'] = ['name' => 'tun_a6', 'serveraddress' => '2001:DB8:0::10', 'serverport' => '51820'];
    $two['routes']['r-a6'] = ['network' => '2001:db8::10/128', 'gateway' => 'WAN_A6', 'enabled' => true];
    $row = $rows($two, [], $pf($two, []))['wan_pins'];
    $half = $rows($two, [], $pf($core, []))['wan_pins'];
    wgct_check($t, 'rows: an IPv4 and an IPv6 endpoint => two ids, and blocking only with both loaded',
        $row['state'] === 'blocking' && array_column($row['ids'], 'loaded') === [true, true]
        && count(array_unique(array_column($row['ids'], 'id'))) === 2
        && $half['state'] === 'pending' && array_column($half['ids'], 'loaded') === [true, false]);
    $two['peers']['p-b']['serveraddress'] = '198.51.100.1';
    $row = $rows($two, ['i-a' => $logPins], $pf($two, ['i-a' => $logPins]))['wan_pins'];
    wgct_check($t, 'rows: log only with two endpoints and one of them blocked for another tunnel => log, shared-endpoint, never blocking',
        [$row['state'], $row['reason']] === ['log', 'shared-endpoint'] && array_column($row['ids'], 'shared') === [true, false, false]
        && $row['ids'][0]['id'] === $wanLabel
        && $state('wan_pins', $two, ['i-a' => $logPins], $pf($same, ['i-a' => $logPins])) === ['pending', '']);
    wgct_check($t, 'rows: Create off with two endpoints and one of them blocked for another tunnel => none, shared-endpoint, with the rule that blocks',
        $noRule($two, ['i-a' => $noPins]) === ['none', 'none', 'shared-endpoint', $theirs]);

    /* a peer without a pin: no binding route, or no address */
    $second = function (string $endpoint) use ($core): array {
        $core['instances']['i-a']['peers'] = ['p-a', 'p-x'];
        $core['peers']['p-x'] = ['name' => 'tun_x', 'serveraddress' => $endpoint, 'serverport' => '51820'];
        return $core;
    };
    foreach (['without a route' => '198.51.100.77', 'with a hostname' => 'vpn.example.net', 'without an endpoint' => ''] as $what => $endpoint) {
        $c = $second($endpoint);
        wgct_check($t, "rows: a second peer {$what} => the WAN pin is partial once the first is in pf, pending before; the NAT-only rule is blocking",
            $state('wan_pins', $c, [], $pf($c, [])) === ['partial', ''] && $state('wan_pins', $c, [], $pf($c, ['i-a' => $noPins])) === ['pending', '']
            && $state('wan_pins', $c, [], $pf($c, ['i-a' => $logPins])) === ['pending', '']
            && $state('inner_source', $c, [], $pf($c, [])) === ['blocking', '']);
        wgct_check($t, "rows: a second peer {$what}, log only => log, as nothing is said to block",
            $state('wan_pins', $c, ['i-a' => $logPins], $pf($c, ['i-a' => $logPins])) === ['log', '']);
        $c['peers']['p-b']['serveraddress'] = '198.51.100.1';
        wgct_check($t, "rows: a second peer {$what}, log only, the first blocked for another tunnel => partial, shared-endpoint",
            $state('wan_pins', $c, ['i-a' => $logPins], $pf($c, ['i-a' => $logPins])) === ['partial', 'shared-endpoint']);
        wgct_check($t, "rows: a second peer {$what}, Create off, the first blocked for another tunnel => none, shared-endpoint, as not every peer is blocked",
            $noRule($c, ['i-a' => $noPins]) === ['none', 'none', 'shared-endpoint', $theirs]);
    }
    $gone = $second('198.51.100.77');
    unset($gone['peers']['p-x']);
    wgct_check($t, 'rows: an instance that still names a deleted peer => blocking: there is no such peer to pin',
        $state('wan_pins', $gone, [], $pf($gone, [])) === ['blocking', '']);

    /* why there is no rule, from the derivation */
    $with = function (callable $change) use ($core): array {
        $change($core);
        return $core;
    };
    $tunnelOff = $with(function (array &$c): void { $c['instances']['i-a']['enabled'] = false; });
    $unbound = $with(function (array &$c): void { $c['routes']['r-a']['enabled'] = false; });
    $unassigned = $with(function (array &$c): void { unset($c['interfaces']['opt11']); });
    $ifOff = $with(function (array &$c): void { $c['interfaces']['opt11']['enable'] = false; });
    $reason = fn (array $core, array $choices = [], ?array $switches = null): array
        => array_values(array_map(fn (array $r): array => [$r['state'], $r['reason']],
            $rows($core, $choices, $pf($core, $choices, $switches), $switches)));
    $none = fn (string $why): array => ['none', $why];
    $blocking = ['blocking', ''];
    $pluginOff = array_fill_keys(WGCT_RULE_TYPES, ['plugin' => false, 'option' => false, 'enabled' => true]);
    $optionOff = ['wan_pins' => ['option' => false] + $switch] + $allOn;
    wgct_check($t, 'rows: the reasons plugin-off, option-off, tunnel-off and unbound, for each type they apply to',
        $reason($core, [], $pluginOff) === [$none('plugin-off'), $none('plugin-off')]
        && $reason($core, [], $optionOff) === [$none('option-off'), $blocking]
        && $reason($tunnelOff) === [$none('tunnel-off'), $none('tunnel-off')]
        && $reason($unbound) === [$none('unbound'), $none('unbound')]);
    wgct_check($t, 'rows: the WAN pin needs no interface, so not-assigned and interface-off are the NAT-only rule\'s alone',
        $reason($unassigned) === [$blocking, $none('not-assigned')] && $reason($ifOff) === [$blocking, $none('interface-off')]);
    $noDevice = $with(function (array &$c): void { $c['instances']['i-a']['instance'] = ''; });
    wgct_check($t, 'rows: a bound instance without a wgN device has neither rule => not-assigned; a deleted one => tunnel-off',
        $reason($noDevice) === [$none('not-assigned'), $none('not-assigned')]
        && $reason($with(function (array &$c): void { unset($c['instances']['i-a']); })) === [$none('tunnel-off'), $none('tunnel-off')]);
    /* Rebind binds only a tunnel with the unbound finding; the others are named by what stops it */
    $noPeer = $with(function (array &$c): void { $c['instances']['i-a']['peers'] = []; });
    $twoUnrouted = $second('198.51.100.77');
    $twoUnrouted['routes']['r-a']['enabled'] = false;
    foreach ([
        'a hostname endpoint' => [$with(function (array &$c): void { $c['peers']['p-a']['serveraddress'] = 'vpn.example.net'; }), 'endpoint-unsupported'],
        'no endpoint' => [$with(function (array &$c): void { $c['peers']['p-a']['serveraddress'] = ''; }), 'endpoint-unsupported'],
        'no peer' => [$noPeer, 'not-single-peer'],
        'two peers without routes' => [$twoUnrouted, 'not-single-peer'],
        'one peer without a route' => [$unbound, 'unbound'],
    ] as $what => [$c, $why]) {
        $cOff = $c;
        $cOff['instances']['i-a']['enabled'] = false;
        $cUnassigned = $c;
        unset($cUnassigned['interfaces']['opt11']);
        wgct_check($t, "rows: {$what} => {$why} for both types, after a disabled tunnel and before a missing interface",
            $reason($c) === [$none($why), $none($why)] && $reason($cOff) === [$none('tunnel-off'), $none('tunnel-off')]
            && $reason($cUnassigned) === [$none($why), $none($why)]);
    }
    wgct_check($t, 'rows: two peers, one of them bound, on a disabled interface => interface-off, as the interface is what stops the NAT-only rule',
        $reason($with(function (array &$c) use ($second): void {
            $c = $second('198.51.100.77');
            $c['interfaces']['opt11']['enable'] = false;
        })) === [['partial', ''], $none('interface-off')]);

    /* every reason at once, then one less each time */
    $all = $with(function (array &$c): void {
        $c['instances']['i-a']['enabled'] = false;
        $c['routes']['r-a']['enabled'] = false;
        $c['interfaces']['opt11']['enable'] = false;
    });
    $allBound = $all;
    $allBound['instances']['i-a']['enabled'] = true;
    $innerOff = ['inner_source' => ['option' => false] + $switch] + $allOn;
    $unboundUnassigned = $unassigned;
    $unboundUnassigned['routes']['r-a']['enabled'] = false;
    wgct_check($t, 'rows: of several reasons the first counts: plugin, option, Create, tunnel, WAN, then the interface',
        $reason($all, ['i-a' => $noInner], $pluginOff)[1] === $none('plugin-off')
        && $reason($all, ['i-a' => $noInner], $innerOff)[1] === $none('option-off')
        && $reason($all, ['i-a' => $noInner])[1] === $none('left-to-you')
        && $reason($all)[1] === $none('tunnel-off') && $reason($allBound)[1] === $none('unbound')
        && $reason($unboundUnassigned)[1] === $none('unbound'));
    wgct_check($t, 'rows: a rule that is no longer wanted and is still in pf => pending, whatever the reason',
        $state('wan_pins', $core, [], $pf($core, []), $pluginOff) === ['pending', 'plugin-off']
        && $state('wan_pins', $tunnelOff, [], $pf($core, [])) === ['pending', 'tunnel-off']
        && $state('wan_pins', $unbound, [], $pf($core, [])) === ['pending', 'unbound']
        && $state('inner_source', $unbound, [], $pf($core, [])) === ['pending', 'unbound']
        && $state('inner_source', $ifOff, [], $pf($core, [])) === ['pending', 'interface-off']);

    /* the only managed tunnel: no other one names the WAN whose rule is left over */
    $alone = fn (array $core, array $choices): array => wgct_selftest_pf_lines(wgct_rules(
        wgct_pin_set(wgct_derive($core, ['i-a']), wgct_rule_modes($allOn, $choices, ['i-a'])), []));
    $aloneState = function (array $core, array $choices, array $lines) use ($allOn): array {
        $row = wgct_rule_rows(wgct_derive($core, ['i-a']), 'i-a', $allOn, $choices, $lines)[0];
        return [$row['state'], $row['reason']];
    };
    $twoOff = $second('198.51.100.77');
    $twoOff['routes']['r-x'] = ['network' => '198.51.100.77/32', 'gateway' => 'WAN_A', 'enabled' => true];
    $twoOn = $twoOff;
    $twoOff['instances']['i-a']['enabled'] = false;
    foreach ([
        'its route is disabled' => [$core, $unbound, [], 'unbound'],
        'moved to another WAN with Create off' => [$core, $rebound, ['i-a' => $noPins], 'left-to-you'],
        'disabled, with two peers' => [$twoOn, $twoOff, [], 'tunnel-off'],
    ] as $what => [$before, $after, $choices, $why]) {
        wgct_check($t, "rows: the only tunnel of its WAN, {$what}, and pf not reloaded => pending, from blocking and from log only; then none",
            $aloneState($after, $choices, $alone($before, [])) === ['pending', $why]
            && $aloneState($after, $choices, $alone($before, ['i-a' => $logPins])) === ['pending', $why]
            && $aloneState($after, $choices, $alone($after, $choices)) === ['none', $why]);
    }
    $secondLeft = wgct_selftest_pf_lines(array_map(fn (array $r): array => ['to' => '198.51.100.77'] + $r,
        wgct_pin_rules(wgct_pin_set(wgct_derive($core, ['i-a']), wgct_selftest_modes(true, false)))));
    wgct_check($t, 'rows: a disabled tunnel with two peers => the endpoint of each is looked for',
        $aloneState($twoOff, [], $secondLeft) === ['pending', 'tunnel-off']);

    /* the same endpoint in a rule the user wrote is not the plugin's */
    $users = ['block drop out log quick on ! igc2 inet proto udp from any to 198.51.100.1 label "' . str_repeat('f6', 16) . '"'];
    wgct_check($t, 'rows: a block rule of the user\'s with the tunnel\'s endpoint counts for nothing',
        $state('wan_pins', $core, ['i-a' => $noPins], array_merge($pf($core, ['i-a' => $noPins]), $users)) === ['none', 'left-to-you']
        && $state('wan_pins', $core, ['i-a' => $logPins], array_merge($pf($core, ['i-a' => $logPins]), $users)) === ['log', '']
        && $state('wan_pins', $core, [], array_merge($pf($core, ['i-a' => $noPins]), $users)) === ['pending', '']);
    $refused = false;
    try {
        wgct_rule_rows(wgct_derive($core, ['i-b']), 'i-a', $allOn, [], []);
    } catch (\InvalidArgumentException) {
        $refused = true;
    }
    wgct_check($t, 'rows: a tunnel that is not managed is refused', $refused);

    $switchesOf = fn (string $enabled, array $want): bool => wgct_selftest_config(
        "<WGClientTunnels version=\"3.2.0\"><enabled>{$enabled}</enabled><wan_pins>1</wan_pins><inner_source>0</inner_source></WGClientTunnels>",
        fn (): bool => wgct_rule_switches(new \OPNsense\WGClientTunnels\WGClientTunnels()) === $want);
    wgct_check($t, 'rules: the switches tell a disabled plugin from an option that is off',
        $switchesOf('0', $pluginOff)
        && $switchesOf('1', ['wan_pins' => $switch, 'inner_source' => array_replace($switch, ['option' => false])]));
    return wgct_tally_report('rules', $t);
}
