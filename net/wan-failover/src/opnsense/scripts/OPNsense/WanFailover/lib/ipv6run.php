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
 * The evaluation's IPv6 step: it decides what is refused, puts pf's tables in line with that, ends the connections that
 * a new refusal turns away, and remembers what the next run needs. It comes after the IPv4 part is done and saved, and
 * changes nothing of it. It writes no configuration and takes no gateway lock. The page's IPv6 part is here too
 * (wf6_status()), as it says what the step left in pf and in its file.
 *
 * Two rules hold everywhere here. A table is emptied without waiting for a listing, and filled only on one. Connections are
 * ended only when pf has the rule that refuses the next ones, with its table filled.
 *
 * The state is in a file of its own (WF6_STATE). One that does not load only means that the next run starts from what it
 * reads. wf6_live_io() binds the real pf, log and filter reload; it calls snapshot.php, which evaluate.php loads first.
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/judge.php';
require_once __DIR__ . '/state.php';
require_once __DIR__ . '/log.php';
require_once __DIR__ . '/pfstate.php';
require_once __DIR__ . '/ipv6rules.php';
require_once __DIR__ . '/ipv6.php';
require_once __DIR__ . '/ipv6pf.php';

const WF6_STATE_VERSION = 1;
const WF6_DRIFT_TABLES = 'pfctl -vvsTables no longer parses';
const WF6_DRIFT_UNREAD = 'pf cannot be read';
/* what is done with a gateway that is out (wf6_action()) */
const WF6_REFUSE = 'refuse';
const WF6_DRY = 'dry';
const WF6_LOGGED = 'log';
const WF6_WATCH = 'watch';

/**
 * Maps are by gateway name, or by interface key where it says so.
 *
 * @return array{version: int, boot_id: string, judgements: array<string, array>, out: array<string, int>,
 *               action: array<string, string>, decided: array<string, array{state: string, via: ?string}>,
 *               excluded: array<string, true>, returned: array<string, true>, refusing: array<string, true>,
 *               kill_pending: array<string, true>, reset_until: array<string, int>,
 *               rules: ?array{checksum: string, boot_id: string, asked: list<string>, found: list<string>},
 *               reload: ?array{hash: string, at: int, window: int}, bad_since: ?int, unread_since: ?int,
 *               said: array<string, string>}
 *     out: since when it is out; action: what is done with one that is out; decided: wf6_decide()'s last answer, for the page;
 *     excluded, returned: as wf6_decide() has them;
 *     refusing (interface): pf refuses there, by the last run that could read it; kill_pending (interface): connections still
 *     to be ended; reset_until (interface): when the reset table is emptied after a recovery;
 *     rules: wf6_rules_verdict()'s record; reload: the last filter reload asked for; bad_since: since when the settings or core
 *     cannot be trusted; unread_since: since when pf cannot be read; said: wf_once()'s map
 */
function wf6_state_new(string $bootId): array
{
    return ['version' => WF6_STATE_VERSION, 'boot_id' => $bootId, 'judgements' => [], 'out' => [], 'action' => [],
            'decided' => [], 'excluded' => [], 'returned' => [], 'refusing' => [], 'kill_pending' => [], 'reset_until' => [],
            'rules' => null, 'reload' => null, 'bad_since' => null, 'unread_since' => null, 'said' => []];
}

/**
 * The shape of wf6_state_new(), for wf_shape_ok(). Every field is in a file that this version wrote.
 *
 * @return array<string, string|array>
 */
function wf6_state_spec(): array
{
    $flags = ['*' => ['=' => [true]]];
    return [
        'version' => ['=' => [WF6_STATE_VERSION]], 'boot_id' => 'string',
        'judgements' => wf_state_spec()['judgements'],
        'out' => ['*' => 'int'],
        'action' => ['*' => ['=' => [WF6_REFUSE, WF6_DRY, WF6_LOGGED, WF6_WATCH]]],
        'decided' => ['*' => ['state' => ['=' => ['in_service', 'out', 'no_ipv4', 'same_link', 'excluded']], 'via' => 'string|null']],
        'excluded' => $flags, 'returned' => $flags, 'refusing' => $flags, 'kill_pending' => $flags,
        'reset_until' => ['*' => 'int'],
        'rules' => 'array|null', 'reload' => 'array|null', 'bad_since' => 'int|null', 'unread_since' => 'int|null',
        'said' => ['*' => 'string'],
    ];
}

/**
 * The state file. A missing one, a link, another boot's, another version's or one in a wrong shape gives a new state, never
 * an error: what is refused then follows from the next readings, and the tables are put right by them.
 *
 * @param ?string $bootId null: whichever boot the file is of
 * @return array the shape returned by wf6_state_new()
 */
function wf6_state_load(string $path, ?string $bootId): array
{
    $state = json_decode((string)wf_read_regular_file($path)['text'], true, 64);
    $bootId ??= is_string($state['boot_id'] ?? null) ? $state['boot_id'] : '';
    $record = ['checksum' => 'string', 'boot_id' => 'string', 'asked' => ['#' => 'string'], 'found' => ['#' => 'string']];
    if (!wf_shape_ok($state, wf6_state_spec()) || $state['boot_id'] !== $bootId
        || ($state['rules'] !== null && !wf_shape_ok($state['rules'], $record))
        || ($state['reload'] !== null && !wf_shape_ok($state['reload'], ['hash' => 'string', 'at' => 'int', 'window' => 'int']))) {
        return wf6_state_new($bootId);
    }
    return $state;
}

/**
 * Whether a state has nothing left to do or to remember: no map has an entry, the last look at pf found none of the plugin's
 * rules, and pf could be read. With no gateway selected its file can then go.
 *
 * @param array $state the shape returned by wf6_state_new()
 */
function wf6_state_idle(array $state): bool
{
    foreach (['judgements', 'out', 'action', 'decided', 'excluded', 'returned', 'refusing', 'kill_pending', 'reset_until', 'said'] as $map) {
        if ($state[$map] !== []) {
            return false;
        }
    }
    return ($state['rules']['found'] ?? []) === [] && $state['unread_since'] === null;
}

/**
 * The state with no time in the future, as after the clock was set back. Every wait then starts again and none gets longer.
 *
 * @param array $state the shape returned by wf6_state_new()
 * @return array the same shape
 */
function wf6_state_clock(array $state, int $now): array
{
    $past = fn (?int $at): ?int => $at === null ? null : min($at, $now);
    foreach ($state['judgements'] as $name => $j) {
        foreach (['since', 'last_settled_at', 'unknown_since'] as $key) {
            $state['judgements'][$name][$key] = $past($j[$key]);
        }
    }
    $state['out'] = array_map($past, $state['out']);
    $state['reset_until'] = array_map(fn (int $at): int => min($at, $now + WF6_RESET_KEEP_SECONDS), $state['reset_until']);
    $state['bad_since'] = $past($state['bad_since']);
    $state['unread_since'] = $past($state['unread_since']);
    if ($state['reload'] !== null) {
        $state['reload']['at'] = min($state['reload']['at'], $now);
    }
    return $state;
}

/**
 * Log a condition once when it appears or changes (wf_once()), as a warning.
 *
 * @param array<string, string> $said the state's said map
 * @param ?string $line null while the condition does not hold
 * @param array{log: callable(string, int): void} $io
 */
function wf6_warn_once(array &$said, string $key, ?string $line, array $io): void
{
    $new = wf_once($said, $key, $line);
    if ($new !== null) {
        ($io['log'])($new, LOG_WARNING);
    }
}

/**
 * What is done with a gateway while it is out.
 *
 * @param 'off'|'log'|'block' $mode wf6_mode()'s
 * @param bool $ruled whether it gets rules at all (wf6_rule_gateways())
 * @return 'refuse'|'dry'|'log'|'watch'
 */
function wf6_action(string $mode, bool $dry, bool $ruled): string
{
    if (!$ruled || $mode === WF6_OFF) {
        return WF6_WATCH;
    }
    if ($mode === WF6_LOG) {
        return WF6_LOGGED;
    }
    return $dry ? WF6_DRY : WF6_REFUSE;
}

/**
 * Why nothing may be out in this run, whatever the gateways read, or null.
 *
 * @param array{now: int, enabled: bool, dry: bool, release: bool, ipv4_broken: bool, ipv6: array{error: ?string}} $in
 * @param array{bad_since: ?int, unread_since: ?int} $state
 * @param bool $moved the table listing no longer parses
 */
function wf6_end_reason(array $in, array $state, bool $moved): ?string
{
    if (!$in['enabled']) {
        return 'plugin off';
    }
    if ($in['release']) {
        return 'release requested';
    }
    $lasted = fn (?int $since): bool => $since !== null && $in['now'] - $since >= WF_UNKNOWN_MAX_SECONDS;
    if ($in['ipv6']['error'] !== null && $in['dry']) {
        return 'dry run is on';
    }
    if ($in['ipv6']['error'] !== null && $lasted($state['bad_since'])) {
        return 'its settings cannot be read';
    }
    return $in['ipv4_broken'] || $moved || $lasted($state['bad_since']) || $lasted($state['unread_since']) ? 'core changed' : null;
}

/**
 * The state without what it has of gateways that are not selected.
 *
 * @param array $state the shape returned by wf6_state_new()
 * @param array<array-key, array> $gateways the selected ones
 * @return array the same shape
 */
function wf6_forget(array $state, array $gateways): array
{
    foreach (['judgements', 'out', 'action', 'decided', 'excluded', 'returned'] as $map) {
        $state[$map] = array_intersect_key($state[$map], $gateways);
    }
    $state['said'] = array_filter($state['said'], fn (string $key): bool => !str_starts_with($key, 'decided ')
        || isset($gateways[substr($key, strlen('decided '))]), ARRAY_FILTER_USE_KEY);
    return $state;
}

/**
 * Judge each gateway and decide whether it is out.
 *
 * With $trouble (a drift) no reading counts: each is taken as unknown, which starts nothing and ends no refusal. One still
 * ends when no IPv4 is left or the gateway is disabled, as neither depends on the reading.
 *
 * @param array{now: int, release: bool, ipv4: array<string, array>} $in
 * @param array $state the shape returned by wf6_state_new()
 * @param array<array-key, array> $gateways the selected ones' rows
 * @param array<array-key, string> $actions wf6_action() by name
 * @param ?string $end wf6_end_reason()
 * @return array the state's shape
 */
function wf6_decide_all(array $in, array $state, array $gateways, array $actions, ?string $end, bool $trouble): array
{
    $now = $in['now'];
    foreach ($gateways as $name => $g) {
        $reading = $trouble ? WF_UNKNOWN : wf6_reading($g, WF_DEAD_MIN_SECONDS);
        if (!$trouble) {
            $state['judgements'][$name] = wf_judge($state['judgements'][$name] ?? wf_judgement_new($now), $reading, wf_settled($g),
                $g['loss'], $now, WF_UNKNOWN_MAX_SECONDS);
        }
        $out = isset($state['out'][$name]);
        if ($in['release']) {
            if ($out) {
                $state['excluded'][$name] = true;
            }
        } elseif ($reading === WF_CLEAN || $reading === WF_MARGINAL) {
            unset($state['excluded'][$name]);
        }
        $excluded = isset($state['excluded'][$name]);
        if ($end !== null) {
            $d = ['out' => false, 'state' => $excluded ? 'excluded' : 'in_service', 'via' => null];
        } else {
            /* a refusal that starts now is a start, also when the loss began while it was only logged */
            $wasOut = $out && ($actions[$name] !== WF6_REFUSE || ($state['action'][$name] ?? null) === WF6_REFUSE);
            $d = wf6_decide($g, $reading, $wasOut, $excluded, isset($state['returned'][$name]), $in['ipv4'], $now, WF_FRESH_SECONDS);
            if ($wasOut && $d['state'] === 'no_ipv4') {
                $state['returned'][$name] = true;
            }
        }
        if ($d['out'] || $reading === WF_CLEAN) {
            unset($state['returned'][$name]);
        }
        if ($d['out']) {
            $state['out'][$name] ??= $now;
            $state['action'][$name] = $actions[$name];
        } else {
            unset($state['out'][$name], $state['action'][$name]);
        }
        $state['decided'][$name] = ['state' => $d['state'], 'via' => $d['via']];
    }
    return $state;
}

/**
 * Nothing is out any more, while the settings cannot be read. What is known of the gateways stays for when they can be.
 *
 * @param array $state the shape returned by wf6_state_new()
 * @param bool $release the Release holds button: what was out is excluded, as in wf6_decide_all()
 * @return array the same shape
 */
function wf6_end_unseen(array $state, bool $release): array
{
    if ($release) {
        $state['excluded'] += array_fill_keys(array_keys($state['out']), true);
    }
    $state['out'] = [];
    $state['action'] = [];
    return $state;
}

/**
 * An interface whose refusal ends keeps its reset table filled for a while, for connections that were quiet meanwhile.
 *
 * @param array $state the shape returned by wf6_state_new(), after the decision
 * @param array<string, string> $selected gateway name by interface
 * @return array the same shape
 */
function wf6_keep_reset(array $state, array $selected, int $now): array
{
    foreach (array_keys($state['refusing']) as $interface) {
        if (($state['action'][$selected[$interface] ?? ''] ?? null) !== WF6_REFUSE) {
            $state['reset_until'][$interface] ??= $now + WF6_RESET_KEEP_SECONDS;
        }
    }
    return $state;
}

/**
 * The labels of every kind of rule on the given interfaces, each with what it is, for the log.
 *
 * @param list<string> $interfaces
 * @return array<string, string>
 */
function wf6_label_names(array $interfaces): array
{
    $names = [];
    foreach ($interfaces as $interface) {
        foreach (array_merge(wf6_kinds(WF6_LOG), wf6_kinds(WF6_BLOCK)) as $kind) {
            $names[wf6_label($kind, $interface)] = "{$kind} on {$interface}";
        }
    }
    return $names;
}

/**
 * Which of the plugin's rules pf has. Those that the last look found are looked for too, so one of a gateway that is no
 * longer selected is not forgotten while it is there. With no label to look for pf is not asked.
 *
 * @param ?array{checksum: string, boot_id: string, asked: list<string>, found: list<string>} $record the state's rules
 * @param list<array-key> $labels
 * @param array{pfctl: callable(list<string>): array{out: string, err: string, rc: int}, checksum: callable(): ?string} $io
 * @return array{found: ?list<string>, record: ?array{checksum: string, boot_id: string, asked: list<string>, found: list<string>}}
 *     as wf6_rules_verdict()
 */
function wf6_look_for_rules(?array $record, array $labels, string $bootId, array $io): array
{
    $asked = array_merge(array_map('strval', $labels), $record['found'] ?? []);
    if ($asked === []) {
        return ['found' => [], 'record' => null];
    }
    return wf6_rules_verdict($record, $asked, $bootId, $io['checksum'], fn (): ?string => wf_pf_listing($io['pfctl'], ['-sr']));
}

/**
 * The tables to look after, by name: those of every interface that is selected or that the state names, and every other one
 * in the listing. Those are from an interface that nothing names any more, and are only ever emptied, as are those of a gateway
 * that can have no rule.
 *
 * @param array{enabled: bool, dry: bool, now: int, ipv6: array{error: ?string}} $in
 * @param array $state the shape returned by wf6_state_new(), after wf6_decide_all()
 * @param array<string, string> $ruled the names of the gateways that can have rules (wf6_rule_gateways()), by interface
 * @param list<string> $interfaces
 * @param ?array<string, array{addresses: int}> $tables wf6_tables()
 * @return array<string, array{fill: ?bool, label: ?string}> fill: whether it should be filled, or null to leave it as it is;
 *     label: its rule's
 */
function wf6_want(array $in, array $state, string $mode, array $ruled, array $interfaces, ?array $tables): array
{
    $want = [];
    foreach ($interfaces as $interface) {
        $name = $ruled[$interface] ?? null;
        $fill = $name === null || !$in['enabled'] ? ['block' => false, 'reset' => false, 'log' => false]
            : wf6_fill($mode, $in['dry'], isset($state['out'][$name]), $state['reset_until'][$interface] ?? null, $in['now']);
        foreach ($fill as $kind => $filled) {
            $want[wf6_table($kind, $interface)] = ['fill' => $filled, 'label' => wf6_label($kind, $interface)];
        }
        /* with the settings unread the reset table stays: it refuses no new connection, and quiet ones still need it */
        if ($in['ipv6']['error'] !== null && $in['enabled'] && !$in['dry']) {
            $want[wf6_table('reset', $interface)]['fill'] = null;
        }
    }
    return $want + array_map(fn (array $table): array => ['fill' => false, 'label' => null], $tables ?? []);
}

/**
 * Make the tables what they should be.
 *
 * One that should be empty is emptied by its name whenever it is not known to be empty, also while pf cannot be read. That
 * counts for a table without its rule too, as the rule could come back with it filled. One that should be filled is filled
 * only when pf has its rule and the listing has the table, as pf would otherwise make a lasting table of that name. While
 * either listing is unread, it is left as it is.
 *
 * @param array<string, array{fill: ?bool, label: ?string}> $want wf6_want()
 * @param ?list<string> $found the labels in pf, or null when unread
 * @param ?array<string, array{addresses: int}> $tables the listing, or null when unread
 * @param array{pfctl: callable(list<string>): array{out: string, err: string, rc: int}} $io
 * @return array{full: array<string, true>, filled: array<string, true>, emptied: array<string, true>, failed: list<string>}
 *     full: the listed tables that have their one address now; filled, emptied: those that this run filled or emptied; failed:
 *     the listed tables that pfctl could not change
 */
function wf6_set_tables(array $want, ?array $found, ?array $tables, array $io): array
{
    $r = ['full' => [], 'filled' => [], 'emptied' => [], 'failed' => []];
    foreach ($want as $table => $w) {
        $addresses = $tables[$table]['addresses'] ?? null; /* null: not listed */
        $ruled = $w['label'] !== null && in_array($w['label'], $found ?? [], true);
        $command = null;
        if ($w['fill'] === true && ($found === null || $tables === null)) {
            continue;
        }
        if ($w['fill'] === true && $ruled) {
            $command = $addresses !== null && $addresses !== 1 ? ['replace', WF6_NET] : null;
        } elseif ($w['fill'] !== null) {
            $absent = $addresses === null && $tables !== null && $found !== null && !$ruled;
            $command = $addresses === 0 || $absent ? null : ['flush'];
        }
        $ok = $command === null || ($io['pfctl'])(array_merge(['-t', $table, '-T'], $command))['rc'] === 0;
        if (!$ok && $addresses !== null) {
            $r['failed'][] = $table;
        }
        $changed = $ok ? $command[0] ?? null : null;
        if ($changed === 'replace') {
            $r['filled'][$table] = true;
        } elseif ($changed === 'flush') {
            $r['emptied'][$table] = true;
        }
        if ($changed === 'replace' || ($changed === null && $addresses === 1)) {
            $r['full'][$table] = true;
        }
    }
    return $r;
}

/**
 * Ask for a filter reload when pf lacks a rule it should have or has one it should not, as nothing else brings a rule back
 * that a reload left out. For the same rules it is asked again only after a while, which doubles each time, so a rule that
 * pf never takes does not reload the filter for ever. Once pf has had the right rules for that while, it starts anew, and
 * also when the plugin is started (wf6_evaluate()).
 *
 * With the plugin off and pf unread it is asked for too, as no later run may come, and a reload drops the rules.
 *
 * @param array{now: int, rules_enabled: bool, ipv6: array{error: ?string}} $in
 * @param ?array{hash: string, at: int, window: int} $last the state's reload
 * @param list<string> $wanted the labels pf should have
 * @param ?list<string> $found those of the plugin's that it has, or null when unread
 * @param array<string, string> $names what each label is, for the log
 * @param array{log: callable(string, int): void, reload: callable(): bool} $io
 * @return ?array{hash: string, at: int, window: int} the state's reload after this run
 */
function wf6_reload(array $in, ?array $last, array $wanted, ?array $found, array $names, array $io): ?array
{
    /* settings that cannot be read do not tell which rules are wanted */
    if ($in['rules_enabled'] && ($found === null || $in['ipv6']['error'] !== null)) {
        return $last;
    }
    $list = fn (array $labels): string => implode(', ', array_map(fn (string $l): string => $names[$l] ?? $l, $labels));
    $lacks = $found === null ? [] : array_diff($wanted, $found);
    $extra = $found === null ? [] : array_diff($found, $wanted);
    $problems = array_merge($found === null ? ['cannot be read'] : [], $lacks === [] ? [] : ['lacks ' . $list($lacks)],
        $extra === [] ? [] : ['still has ' . $list($extra)]);
    $due = $last === null || $in['now'] - $last['at'] >= $last['window'];
    if ($problems === []) {
        return $due ? null : $last;
    }
    $hash = md5(implode(' ', $wanted));
    $same = $last !== null && $last['hash'] === $hash;
    if ($same && !$due) {
        return $last;
    }
    $asked = ($io['reload'])();
    ($io['log'])('IPv6 rules: pf ' . implode(' and ', $problems) . '; filter reload ' . ($asked ? 'requested' : 'could not be requested'),
        $asked ? LOG_NOTICE : LOG_WARNING);
    return ['hash' => $hash, 'at' => $in['now'],
            'window' => $same ? min(2 * $last['window'], WF6_RELOAD_MAX_SECONDS) : WF6_RELOAD_SECONDS];
}

/**
 * End the open connections that the block rule on an interface refuses a successor. pf's checksum and the block table are
 * read once more just before, so that none is ended when a new one would get through. It stops when $seconds are over. What
 * is left is ended by the next run, which lists only the connections that are still there.
 *
 * @param string $device the interface's device
 * @param string $checksum pf's when the rule was found
 * @param float $seconds how long it may end connections, more than 0
 * @param array{pfctl: callable(list<string>): array{out: string, err: string, rc: int}, checksum: callable(): ?string,
 *              ifconfig: callable(): ?string, clock: callable(): float} $io
 * @return array{ended: int, seconds: float, problem: ?string} seconds: how long it took; problem: why it did not work in full,
 *     so it has to be done again; null otherwise
 */
function wf6_end_connections(string $interface, string $device, string $checksum, float $seconds, array $io): array
{
    $problem = fn (string $why): array => ['ended' => 0, 'seconds' => 0.0, 'problem' => $why];
    if (($io['checksum'])() !== $checksum) {
        return $problem('pf has another ruleset by now');
    }
    $listing = wf_pf_listing($io['pfctl'], ['-vvsTables']);
    $tables = $listing === null ? null : wf6_tables($listing);
    if (($tables[wf6_table('block', $interface)]['addresses'] ?? null) !== 1) {
        return $problem('the block table is not filled any more');
    }
    $raw = wf_pf_listing($io['pfctl'], ['-vvss']);
    $states = wf_parse_states((string)$raw);
    if ($raw === null || !wf_pf_selfcheck($raw, $states)) {
        return $problem('pfctl -vvss could not be read');
    }
    $own = wf6_own_addresses((string)($io['ifconfig'])());
    if ($own === []) {
        return $problem("the firewall's own addresses could not be read");
    }
    $end = wf6_states_to_end($states, $device, $own);
    $tried = 0;
    $ended = 0;
    $took = 0.0;
    $start = ($io['clock'])();
    foreach ($end as $s) {
        if ($took >= $seconds) {
            break;
        }
        $tried++;
        $ended += ($io['pfctl'])(['-k', 'id', '-k', "{$s['id']}/{$s['creatorid']}"])['rc'] === 0 ? 1 : 0;
        $took = ($io['clock'])() - $start;
    }
    $left = count($end) - $ended;
    return ['ended' => $ended, 'seconds' => $took, 'problem' => match (true) {
        $left === 0 => null,
        $tried < count($end) => sprintf('%d ended, %d left when the time for this run was used up', $ended, $left),
        default => sprintf('%d of %d could not be ended', $left, count($end)),
    }];
}

/**
 * Why a gateway that was out is not refused, logged or watched any more.
 *
 * @param ?array $g its row, null when it is not selected
 * @param array{out: array<string, int>, decided: array<string, array{state: string}>} $after the state after the decision
 * @param ?string $end wf6_end_reason()
 * @param array<array-key, string> $actions wf6_action() by name
 */
function wf6_ended_reason(string $name, ?array $g, array $after, ?string $end, array $actions, string $mode, bool $trouble): string
{
    if ($end !== null || $g === null) {
        return $end ?? 'no longer selected';
    }
    if (isset($after['out'][$name])) {
        return match ($actions[$name]) {
            WF6_DRY => 'dry run is on',
            WF6_LOGGED => 'Enabled is off',
            default => $mode === WF6_OFF ? 'Create is off' : 'it can have no rule',
        };
    }
    if ($after['decided'][$name]['state'] === 'excluded') {
        return 'the gateway is ' . match (wf_unjudgeable($g)) {
            'disabled' => 'disabled',
            'monitor_disable' => 'no longer monitored',
            null => 'marked as down',
        };
    }
    if ($after['decided'][$name]['state'] === 'no_ipv4') {
        return 'no IPv4 WAN works';
    }
    if ($trouble) {
        return 'core changed';
    }
    return match (wf6_reading($g, WF_DEAD_MIN_SECONDS)) {
        WF_CLEAN => 'loss-free',
        WF_MARGINAL => 'back under its threshold',
        default => 'its monitor has no data',
    };
}

/**
 * Log what changed for one gateway, by whether it is out and what is done with it.
 *
 * @param ?array $g its row, null when it is not selected
 * @param ?string $was what was done with it before this run, null when it was not out
 * @param ?string $is what is done with it now, null when it is not out
 * @param ?string $via the IPv4 WAN that backs a start
 * @param string $why wf6_ended_reason(), when $was is not null
 * @return ?string the line, or null when there is nothing to say
 */
function wf6_change_line(string $name, ?array $g, ?string $was, ?string $is, ?string $via, string $why): ?string
{
    if ($was === $is) {
        return null;
    }
    if ($was === WF6_REFUSE) {
        return "allow IPv6 {$name}: {$why}";
    }
    if ($is === null) {
        return match ($was) {
            WF6_DRY => "[dry] would allow IPv6 {$name}: {$why}",
            WF6_LOGGED => "allow IPv6 {$name}: {$why} (it was only logged)",
            default => "allow IPv6 {$name}: {$why} (it was only watched)",
        };
    }
    $because = $via === null || $g === null ? 'not loss-free yet' : wf6_reading($g, WF_DEAD_MIN_SECONDS) . ", IPv4 goes on over {$via}";
    return match ($is) {
        WF6_REFUSE => "refuse IPv6 {$name}: {$because}",
        WF6_DRY => "[dry] would refuse IPv6 {$name}: {$because}",
        WF6_LOGGED => "IPv6 {$name} is lossy: logged only",
        default => "IPv6 {$name} is lossy: watching only",
    };
}

/**
 * Say what the decision changed. A gateway that is lossy and not out for want of a better IPv4 is said once, and not at all
 * when the line of its return says the same.
 *
 * @param array $before the state before the decision
 * @param array $state the state after it
 * @param array<array-key, array> $gateways the selected ones' rows
 * @param array<array-key, string> $actions wf6_action() by name
 * @param ?string $end wf6_end_reason()
 * @param array{log: callable(string, int): void} $io
 * @return array{state: array, refuse: list<string>, allow: list<string>} refuse, allow: the real changes
 */
function wf6_say(array $before, array $state, array $gateways, array $actions, string $mode, ?string $end, bool $trouble, array $io): array
{
    $refuse = [];
    $allow = [];
    foreach ($before['action'] + $state['action'] + $gateways as $key => $_) {
        $name = (string)$key;
        $g = $gateways[$name] ?? null;
        $was = $before['action'][$name] ?? null;
        $is = $state['action'][$name] ?? null;
        $why = $was === null ? '' : wf6_ended_reason($name, $g, $state, $end, $actions, $mode, $trouble);
        $line = wf6_change_line($name, $g, $was, $is, $state['decided'][$name]['via'] ?? null, $why);
        $stays = match ($end === null && $g !== null ? $state['decided'][$name]['state'] : null) {
            'no_ipv4' => "IPv6 {$name} is lossy, and no IPv4 WAN is good enough to use instead: not refused",
            'same_link' => "IPv6 {$name} is lossy, and so is IPv4 on the same link: not refused",
            default => null,
        };
        $once = wf_once($state['said'], "decided {$name}", $stays);
        if ($once !== null && $was !== WF6_REFUSE) {
            $line = $once;
        }
        if ($line !== null) {
            ($io['log'])($line, LOG_NOTICE);
        }
        if ($was !== WF6_REFUSE && $is === WF6_REFUSE) {
            $refuse[] = $name;
        } elseif ($was === WF6_REFUSE && $is !== WF6_REFUSE) {
            $allow[] = $name;
        }
    }
    return ['state' => $state, 'refuse' => $refuse, 'allow' => $allow];
}

/**
 * Who refuses now, and where connections are still to be ended: on an interface that began to refuse, or whose block table
 * this run filled, as new connections got through while it was empty.
 *
 * Both stay as they are where it is not known: with pf unread, and with a listing that lacks the block table of a rule that pf
 * has. A block table that this run emptied refuses nothing, whatever could be read.
 *
 * @param array $state the shape returned by wf6_state_new()
 * @param list<string> $interfaces
 * @param array<string, array{fill: ?bool, label: ?string}> $want wf6_want()
 * @param ?list<string> $found
 * @param ?array<string, array{addresses: int}> $tables
 * @param array{full: array<string, true>, filled: array<string, true>, emptied: array<string, true>} $set wf6_set_tables()
 * @return array the state's shape
 */
function wf6_who_refuses(array $state, array $interfaces, array $want, ?array $found, ?array $tables, array $set): array
{
    $was = $state;
    $state['refusing'] = [];
    $state['kill_pending'] = [];
    foreach ($interfaces as $interface) {
        $table = wf6_table('block', $interface);
        if (isset($set['emptied'][$table])) {
            continue;
        }
        $ruled = in_array($want[$table]['label'], $found ?? [], true);
        if ($found === null || $tables === null || ($ruled && !isset($tables[$table]))) {
            foreach (['refusing', 'kill_pending'] as $map) {
                $state[$map] += array_intersect_key($was[$map], [$interface => true]);
            }
            continue;
        }
        if (!$ruled || !isset($set['full'][$table])) {
            continue;
        }
        $state['refusing'][$interface] = true;
        /* one that should be empty and could not be emptied refuses too, but ends nothing */
        if ($want[$table]['fill'] !== true) {
            continue;
        }
        if (isset($was['kill_pending'][$interface]) || !isset($was['refusing'][$interface]) || isset($set['filled'][$table])) {
            $state['kill_pending'][$interface] = true;
        }
        /* the day after the recovery counts from the end of this refusal */
        unset($state['reset_until'][$interface]);
    }
    return $state;
}

/**
 * The connections of every interface that has some to be ended and should refuse. It stays to be done until it has worked in
 * full. All interfaces together have WF6_END_SECONDS for it in a run.
 *
 * @param array $state the shape returned by wf6_state_new(), after wf6_who_refuses()
 * @param array<array-key, array> $gateways the selected ones' rows
 * @param array<string, string> $selected gateway name by interface
 * @param array<string, array{fill: ?bool, label: ?string}> $want wf6_want()
 * @param array $io wf6_run()'s
 * @return array the state's shape
 */
function wf6_end_pending(array $state, array $gateways, array $selected, array $want, array $io): array
{
    $seconds = (float)WF6_END_SECONDS;
    foreach (array_keys($state['kill_pending']) as $interface) {
        if ($want[wf6_table('block', $interface)]['fill'] !== true) {
            continue;
        }
        $name = $selected[$interface];
        $r = $seconds > 0 ? wf6_end_connections($interface, $gateways[$name]['if'], $state['rules']['checksum'], $seconds, $io)
            : ['ended' => 0, 'seconds' => 0.0, 'problem' => 'the time for this run is used up'];
        $seconds -= $r['seconds'];
        if ($r['problem'] === null) {
            unset($state['kill_pending'][$interface]);
            ($io['log'])(sprintf('refuse IPv6 %s: %d connection%s ended', $name, $r['ended'], $r['ended'] === 1 ? '' : 's'), LOG_NOTICE);
        }
        wf6_warn_once($state['said'], "connections {$interface}", $r['problem'] === null ? null
            : "IPv6 {$name}: open connections not ended yet ({$r['problem']}); the next evaluation tries again", $io);
    }
    foreach (array_keys($state['said']) as $key) {
        if (str_starts_with((string)$key, 'connections ') && !isset($state['kill_pending'][substr((string)$key, strlen('connections '))])) {
            unset($state['said'][$key]);
        }
    }
    return $state;
}

/**
 * One run. $in:
 *  - now, boot_id;
 *  - enabled: false while the plugin is off and on a stop; rules_enabled: the saved Enable, which decides whether the firewall
 *    hook writes rules;
 *  - dry: the saved setting; release: only for the Release holds button;
 *  - ipv4_broken: the IPv4 readings have been unreadable for WF_UNKNOWN_MAX_SECONDS, so the IPv4 judgements do not move;
 *  - ipv6, drift: wf_snapshot()'s ipv6 and contract.ipv6; ipv4: wf6_ipv4_view().
 *
 * @param array{now: int, boot_id: string, enabled: bool, rules_enabled: bool, dry: bool, release: bool, ipv4_broken: bool,
 *              ipv6: array{mode: 'off'|'log'|'block', gateways: array<array-key, array>, duplicates: list<string>,
 *                          unresolved: list<string>, error: ?string},
 *              drift: list<string>, ipv4: array<string, array>} $in
 * @param array $state the shape returned by wf6_state_new()
 * @param array{pfctl: callable(list<string>): array{out: string, err: string, rc: int}, checksum: callable(): ?string,
 *              ifconfig: callable(): ?string, clock: callable(): float, log: callable(string, int): void,
 *              reload: callable(): bool} $io wf6_live_io()
 * @return array{state: array, refuse: list<string>, allow: list<string>, drift: list<string>} refuse, allow: the gateways whose
 *     refusal really began or ended, for the event; drift: the given one and what this run found
 */
function wf6_run(array $in, array $state, array $io): array
{
    $now = $in['now'];
    $error = $in['ipv6']['error'];
    /* with an error nothing else of the IPv6 settings is to be used */
    $gateways = $error === null ? $in['ipv6']['gateways'] : [];
    $mode = $error === null ? $in['ipv6']['mode'] : WF6_OFF;
    if ($error === null && $gateways === [] && wf6_state_idle($state)) {
        return ['state' => $state, 'refuse' => [], 'allow' => [], 'drift' => $in['drift']];
    }
    $state = wf6_state_clock($state, $now);
    wf6_warn_once($state['said'], 'settings', $error === null ? null : "IPv6: the settings or gateways cannot be read ({$error}); "
        . 'nothing is changed for ' . WF_UNKNOWN_MAX_SECONDS . ' s, then IPv6 is no longer refused', $io);
    if ($error !== null) {
        $state['bad_since'] ??= $now;
        if (wf6_end_reason($in, $state, false) === null) {
            return ['state' => $state, 'refuse' => [], 'allow' => [], 'drift' => $in['drift']];
        }
    }

    $listing = wf_pf_listing($io['pfctl'], ['-vvsTables']);
    $tables = $listing === null ? null : wf6_tables($listing);
    $moved = $listing !== null && $tables === null;
    $trouble = $in['drift'] !== [] || $moved;
    $state['bad_since'] = $trouble || $error !== null ? $state['bad_since'] ?? $now : null;
    $unread = $state['unread_since'] !== null && $now - $state['unread_since'] >= WF_UNKNOWN_MAX_SECONDS;
    $pf = array_merge($moved ? [WF6_DRIFT_TABLES] : [], $unread ? [WF6_DRIFT_UNREAD] : []);
    $drift = array_merge($in['drift'], $pf);
    wf6_warn_once($state['said'], 'pf', $pf === [] ? null
        : 'IPv6: ' . implode('; ', $pf) . '; IPv6 is not refused while that lasts', $io);

    $rows = [];
    $selected = []; /* gateway name by interface */
    foreach ($gateways as $name => $g) {
        $rows[] = ['name' => (string)$name] + $g;
        $selected[$g['interface']] = (string)$name;
    }
    $ruled = wf6_rule_gateways($rows);
    $hasRules = array_fill_keys(array_column($ruled, 'name'), true);
    $actions = [];
    foreach (array_keys($gateways) as $name) {
        $actions[$name] = wf6_action($mode, $in['dry'], isset($hasRules[$name]));
    }
    $end = wf6_end_reason($in, $state, $moved);
    $before = $state;
    $state = $error === null ? wf6_decide_all($in, wf6_forget($state, $gateways), $gateways, $actions, $end, $trouble)
        : wf6_end_unseen($state, $in['release']);
    $state = wf6_keep_reset($state, $selected, $now);

    $interfaces = array_map('strval', array_keys($selected + $state['refusing'] + $state['kill_pending'] + $state['reset_until']));
    $names = wf6_label_names($interfaces);
    $wanted = $in['rules_enabled'] ? array_column(wf6_rule_confs($mode, $ruled), 'label') : [];
    $look = wf6_look_for_rules($state['rules'], array_keys($names), $in['boot_id'], $io);
    $labels = $look['found'];
    $state['rules'] = $look['record'];

    /* the tables before the reload, so that a refusal that ends does not wait for anything */
    $want = wf6_want($in, $state, $mode, array_column($ruled, 'name', 'interface'), $interfaces, $tables);
    $set = wf6_set_tables($want, $labels, $tables, $io);
    $state = wf6_who_refuses($state, $interfaces, $want, $labels, $tables, $set);
    $said = wf6_say($before, $state, $gateways, $actions, $mode, $end, $trouble, $io);
    $state = $said['state'];
    wf6_warn_once($state['said'], 'tables', $set['failed'] === [] ? null
        : 'IPv6: pfctl could not change ' . implode(', ', $set['failed']) . '; the next evaluation tries again', $io);
    $state['reload'] = wf6_reload($in, $state['reload'], $wanted, $labels, $names, $io);
    if ($labels !== null && $tables !== null) {
        $state = wf6_end_pending($state, $gateways, $selected, $want, $io);
    }

    foreach ($state['reset_until'] as $interface => $until) {
        if ($until <= $now || ($error === null && !in_array(wf6_label('reset', (string)$interface), $wanted, true))) {
            unset($state['reset_until'][$interface]);
        }
    }
    $state['unread_since'] = $labels === null || $tables === null ? $state['unread_since'] ?? $now : null;
    return ['state' => $state, 'refuse' => $said['refuse'], 'allow' => $said['allow'], 'drift' => $drift];
}

/**
 * The real pf, log and filter reload. The reload goes through configd, and through core's own command when configd does not
 * answer, all in a process of its own: the caller holds the evaluate lock and never waits for it. The lock's file is closed
 * in it, as it was opened close-on-exec.
 *
 * @return array{pfctl: callable(list<string>): array{out: string, err: string, rc: int}, checksum: callable(): ?string,
 *               ifconfig: callable(): ?string, clock: callable(): float, log: callable(string, int): void,
 *               reload: callable(): bool}
 *     ifconfig: null unless it exited 0, as a list cut short would make the firewall's own connections look like others';
 *     clock: in seconds, from a clock that nobody can set
 */
function wf6_live_io(): array
{
    return [
        'pfctl' => fn (array $args): array => wf_pfctl_run($args),
        'checksum' => fn (): ?string => wf_pf_checksum_read(),
        'ifconfig' => function (): ?string {
            $lines = [];
            $rc = 0;
            exec('/sbin/ifconfig -a inet6 2>/dev/null', $lines, $rc);
            return $rc === 0 ? implode("\n", $lines) . "\n" : null;
        },
        'clock' => fn (): float => hrtime(true) / 1e9,
        'log' => function (string $line, int $prio): void {
            wf_log($line, $prio);
        },
        'reload' => function (): bool {
            $lines = [];
            $rc = 0;
            exec('/usr/sbin/daemon -f /bin/sh -c ' . escapeshellarg(WF6_RELOAD_CMD) . ' > /dev/null 2>&1', $lines, $rc);
            return $rc === 0;
        },
    ];
}

/**
 * Empty every table of the plugin's, found by name in pfctl's plain list of tables. It names what a list that was cut short
 * still has, and one table that fails does not keep the others. Never throws.
 *
 * @param array{pfctl: callable(list<string>): array{out: string, err: string, rc: int}, log: callable(string, int): void} $io
 * @return bool whether all are empty now; if not, it is logged
 */
function wf6_empty_all(array $io): bool
{
    try {
        $problems = [];
        $names = [];
        for ($i = 0; $i < 2; $i++) {
            $list = ($io['pfctl'])(['-sTables']);
            preg_match_all('/^' . WF6_TABLE_PREFIX . '\w+$/m', $list['out'], $m);
            $names = array_merge($names, $m[0]);
            if (wf_pf_whole($list)) {
                break;
            }
        }
        if ($i === 2) {
            $problems[] = 'pfctl -sTables could not be read';
        }
        foreach (array_unique($names) as $table) {
            if (($io['pfctl'])(['-t', $table, '-T', 'flush'])['rc'] !== 0) {
                $problems[] = "{$table} not emptied";
            }
        }
        if ($problems !== []) {
            ($io['log'])('IPv6: the plugin\'s pf tables could not all be emptied: ' . implode('; ', $problems), LOG_ERR);
        }
        return $problems === [];
    } catch (\Throwable $e) {
        try {
            ($io['log'])('IPv6: the plugin\'s pf tables could not all be emptied: ' . $e->getMessage(), LOG_ERR);
        } catch (\Throwable) {
            /* nothing is left to say it with */
        }
        return false;
    }
}

/**
 * End the refusals after an error, when no run could finish: empty every table, and take what pf does no longer out of the file
 * (refusing and kill_pending). The rest of it stays. A refusal that ends here keeps its reset table for a while, as any other
 * does (wf6_keep_reset()). While a table could not be emptied the file stays as it is. Never throws.
 *
 * @param array{pfctl: callable(list<string>): array{out: string, err: string, rc: int}, log: callable(string, int): void} $io
 */
function wf6_end_failed(string $path, int $now, array $io): void
{
    if (!wf6_empty_all($io)) {
        return;
    }
    try {
        $state = wf6_state_load($path, null);
        if ($state['refusing'] === [] && $state['kill_pending'] === []) {
            return;
        }
        foreach (array_keys($state['refusing']) as $interface) {
            $state['reset_until'][$interface] ??= $now + WF6_RESET_KEEP_SECONDS;
        }
        $state['refusing'] = [];
        $state['kill_pending'] = [];
        wf_state_save($path, $state);
    } catch (\Throwable $e) {
        ($io['log'])('IPv6: the tables were emptied, and the state still names what was refused: ' . $e->getMessage(), LOG_WARNING);
    }
}

/**
 * The IPv6 step of an evaluation, with its file. Without a selected gateway and without a file there is nothing to do.
 *
 * The file is written once before pf is touched. If it cannot be, the step fails there: a refusal that is not remembered
 * would end the same connections again each minute. With nothing selected the file goes once pf is clean.
 *
 * A start forgets the last filter reload that was asked for, so it asks for a missing rule at once. The stop before it can have
 * dropped the rules and left the file (wf6_end_outside()). No job and no alarm starts the plugin, so this does not repeat by itself.
 *
 * @param array $in wf6_run()'s
 * @param bool $removing the package is being removed: the tables are emptied, and nothing else is done
 * @param array $io wf6_live_io()
 * @param bool $starting the plugin is being started (configd's start and restart)
 * @return array{refuse: list<string>, allow: list<string>} the gateways whose refusal really began or ended
 */
function wf6_evaluate(array $in, string $path, bool $removing, array $io, bool $starting = false): array
{
    $none = ['refuse' => [], 'allow' => []];
    $selected = $in['ipv6']['gateways'] !== [] || $in['ipv6']['error'] !== null;
    clearstatcache(true, $path);
    if (!$selected && @lstat($path) === false) {
        return $none;
    }
    if ($removing) {
        wf6_empty_all($io);
        return $none;
    }
    $state = wf6_state_load($path, $in['boot_id']);
    if ($starting) {
        $state['reload'] = null;
    }
    wf_state_save($path, $state);
    $r = wf6_run($in, $state, $io);
    if ($selected || !wf6_state_idle($r['state'])) {
        wf_state_save($path, $r['state']);
    } else {
        /* a file that did not load named no table, so all are emptied before it goes */
        wf6_empty_all($io);
        unlink($path);
    }
    return ['refuse' => $r['refuse'], 'allow' => $r['allow']];
}

/**
 * End the refusals from outside a run, when none could do it.
 *
 * A stop that failed or did not get the lock empties the tables and asks for a filter reload. With the plugin off the hook
 * writes no rule, so the reload ends the refusal also when the evaluation that has the lock fills a table after this. One line
 * says what was done. With the lock the file goes too, and the next start begins anew.
 *
 * Any other failure ends them once no run has finished for WF_UNKNOWN_MAX_SECONDS, by the age of the file that each run writes
 * (wf6_end_failed()).
 *
 * Without the evaluate lock the tables are emptied all the same, and the file is left to the run that has the lock. It can then
 * name a reload that loaded the rules which the stop has dropped, so a start does not go by it (wf6_evaluate()).
 *
 * @param bool $selected whether a gateway is selected; with neither that nor a file nothing is done
 * @param bool $locked whether the caller has the evaluate lock
 * @param array $io wf6_live_io()
 */
function wf6_end_outside(string $path, bool $selected, bool $stopping, bool $locked, array $io): void
{
    clearstatcache(true, $path);
    $file = @lstat($path);
    if ($file === false && !$selected) {
        return;
    }
    if ($stopping) {
        $emptied = wf6_empty_all($io);
        $asked = ($io['reload'])();
        ($io['log'])(sprintf('IPv6: the plugin is stopping; its pf tables %s, filter reload %s',
            $emptied ? 'were emptied' : 'could not all be emptied', $asked ? 'requested' : 'could not be requested'),
            $emptied && $asked ? LOG_NOTICE : LOG_WARNING);
        /* what it remembers of the rules and the refusals is no longer so */
        if ($locked) {
            @unlink($path);
        }
    } elseif ($file !== false && time() - $file['mtime'] >= WF_UNKNOWN_MAX_SECONDS) {
        if ($locked) {
            wf6_end_failed($path, time(), $io);
        } else {
            wf6_empty_all($io);
        }
    }
}

/**
 * Whether pf has a rule, by the last evaluation's verdict. Null when that does not tell: the verdict is of another ruleset than
 * pf's, or did not look for this rule.
 *
 * @param ?array{checksum: string, boot_id: string, asked: list<string>, found: list<string>} $record the state's rules
 * @param ?string $checksum pf's now, null when it could not be read
 */
function wf6_status_in_pf(?array $record, string $label, ?string $checksum): ?bool
{
    if ($record === null || $checksum === null || $record['checksum'] !== $checksum || !in_array($label, $record['asked'], true)) {
        return null;
    }
    return in_array($label, $record['found'], true);
}

/**
 * What the page says of a rule that pf has and that is wanted. Only a block rule refuses new connections: the reset rule meets
 * packets of connections that pf no longer knows, so it is ready whatever its table has.
 *
 * @param 'log'|'block'|'reset' $kind
 * @param ?int $addresses in the rule's table, null when it was not listed
 * @param ?bool $pfOn null when not known
 * @return 'log'|'ready'|'refusing'|'unknown'
 */
function wf6_status_loaded(string $kind, ?int $addresses, ?bool $pfOn): string
{
    if ($kind !== 'block') {
        return $kind === 'log' ? 'log' : 'ready';
    }
    if ($addresses === 0 || ($addresses !== null && $pfOn === false)) {
        return 'ready';
    }
    return $addresses === null || $pfOn === null ? 'unknown' : 'refusing';
}

/**
 * The rules of one gateway's interface for the page: those that are wanted, in pf's order, and then those that pf still has.
 *
 * While the verdict does not tell, a rule that is not wanted is there only when the last look found it. With the plugin off it
 * is left out then: no run follows that could verify it, and each ruleset that is loaded from then on is without it. A block rule
 * that is not wanted is said to be still in pf only when it is known whether it refuses.
 *
 * @param list<string> $wanted the kinds that are wanted
 * @param ?array{checksum: string, boot_id: string, asked: list<string>, found: list<string>} $record the state's rules
 * @param bool $enabled the plugin is on
 * @param ?array<string, array{addresses: int, out_block: int}> $tables wf6_tables()
 * @return list<array{kind: 'log'|'block'|'reset', label: string,
 *                    state: 'ready'|'refusing'|'log'|'pending'|'leftover'|'verifying'|'unknown'}>
 */
function wf6_status_rules(array $wanted, string $interface, ?array $record, bool $enabled, ?string $checksum, ?bool $pfOn,
    ?array $tables): array
{
    $rules = [];
    foreach (array_unique(array_merge($wanted, wf6_kinds(WF6_BLOCK), wf6_kinds(WF6_LOG))) as $kind) {
        $label = wf6_label($kind, $interface);
        $inPf = wf6_status_in_pf($record, $label, $checksum);
        $isWanted = in_array($kind, $wanted, true);
        if (!$isWanted && $inPf !== true && ($inPf === false || !$enabled || !in_array($label, $record['found'] ?? [], true))) {
            continue;
        }
        $loaded = wf6_status_loaded($kind, $tables[wf6_table($kind, $interface)]['addresses'] ?? null, $pfOn);
        $rules[] = ['kind' => $kind, 'label' => $label, 'state' => match (true) {
            $inPf === null => $checksum === null ? 'unknown' : 'verifying',
            !$isWanted => $loaded === 'unknown' ? 'unknown' : 'leftover',
            !$inPf => 'pending',
            default => $loaded,
        }];
    }
    return $rules;
}

/**
 * Why it is not known whether a gateway is refused: its block rule's state, or null when it is known. Without packet filtering
 * nothing is refused, and neither with an empty table, whether pf has the rule or not. A table that the listing lacks tells
 * nothing, as pfctl can leave one out without an error.
 *
 * @param list<array{kind: string, label: string, state: string}> $rules wf6_status_rules()
 * @param ?bool $pfOn null when not known
 * @param ?array<string, array{addresses: int, out_block: int}> $tables wf6_tables()
 * @return 'verifying'|'unknown'|null
 */
function wf6_status_unsure(array $rules, string $interface, ?bool $pfOn, ?array $tables): ?string
{
    $state = array_column($rules, 'state', 'kind')['block'] ?? null;
    $empty = ($tables[wf6_table('block', $interface)]['addresses'] ?? null) === 0;
    return $pfOn === false || $empty || !in_array($state, ['verifying', 'unknown'], true) ? null : $state;
}

/**
 * Whether pf still has rules of a gateway that is no longer selected: those on an interface that no selected gateway has.
 *
 * A refusal there that the last run saw is enough, as it must not go unsaid. For the rules, the last look's word counts only with
 * pf's checksum. Without a selected gateway pf is not asked, and the file alone tells. With the plugin off what only the file tells
 * does not count, as no run follows that would change it.
 *
 * @param list<string> $interfaces the selected gateways'
 * @param array $state the shape returned by wf6_state_new()
 * @param bool $enabled the plugin is on
 */
function wf6_status_deselected(array $interfaces, array $state, bool $enabled, ?string $checksum): bool
{
    if ($enabled && array_diff_key($state['refusing'], array_fill_keys($interfaces, true)) !== []) {
        return true;
    }
    if ($interfaces === []) {
        return $enabled && ($state['rules']['found'] ?? []) !== [];
    }
    $others = array_diff($state['rules']['found'] ?? [], array_map('strval', array_keys(wf6_label_names($interfaces))));
    return array_filter($others, fn (string $label): bool => wf6_status_in_pf($state['rules'], $label, $checksum) === true) !== [];
}

/**
 * The page's IPv6 part. Reads nothing: which rules pf has is the last evaluation's verdict, which counts while pf has the
 * ruleset it was made for. That a gateway is refused is said only of what pf does, never of what was decided: pf is on and has
 * the block rule, and its table is filled.
 *
 * @param array{mode: 'off'|'log'|'block', gateways: array<array-key, array>, duplicates: list<string>, unresolved: list<string>,
 *              error: ?string} $ipv6 wf_snapshot()'s
 * @param array $state the shape returned by wf6_state_new(), as the last evaluation left it
 * @param bool $enabled the saved Enable
 * @param bool $dry the saved dry run setting
 * @param ?string $checksum pf's ruleset checksum, null when it could not be read
 * @param ?bool $pfOn wf6_pf_on()
 * @param ?array<string, array{addresses: int, out_block: int}> $tables wf6_tables(), null when they could not be read
 * @return array{mode: 'off'|'log'|'block', pf_on: ?bool, error: ?string, duplicates: list<string>, unresolved: list<string>,
 *               deselected: bool,
 *               rows: list<array{name: string,
 *                                state: 'in_service'|'refused'|'lossy_dry'|'lossy_log'|'lossy_watch'|'lossy_pending'|'no_ipv4'|'same_link',
 *                                unsure: 'verifying'|'unknown'|null, status: string, loss: ?float, judgement: ?string,
 *                                unjudgeable: ?string, not_internet: 'vpn'|'loopback'|null,
 *                                no_rule: 'disabled'|'interface'|'name'|null, since: ?int,
 *                                refused: ?int, rules: list<array{kind: string, label: string, state: string}>}>}
 *     deselected: wf6_status_deselected(); unsure: wf6_status_unsure(); no_rule: wf6_no_rule(); since: of the judgement;
 *     refused: the packets that the block rule refused, null when pf is not known to have that rule
 */
function wf6_status(array $ipv6, array $state, bool $enabled, bool $dry, ?string $checksum, ?bool $pfOn, ?array $tables): array
{
    $gateways = $ipv6['error'] === null ? $ipv6['gateways'] : [];
    $named = array_map(fn (int|string $name, array $g): array => ['name' => (string)$name] + $g, array_keys($gateways), $gateways);
    $ruled = array_fill_keys(array_column(wf6_rule_gateways($named), 'name'), true);
    $rows = [];
    foreach ($named as $g) {
        $name = $g['name'];
        $block = wf6_status_in_pf($state['rules'], wf6_label('block', $g['interface']), $checksum) === true
            ? $tables[wf6_table('block', $g['interface'])] ?? null : null;
        $decided = $enabled ? $state['decided'][$name]['state'] ?? null : null;
        $judgement = $state['judgements'][$name] ?? null;
        $rules = wf6_status_rules($enabled && isset($ruled[$name]) ? wf6_kinds($ipv6['mode']) : [], $g['interface'], $state['rules'],
            $enabled, $checksum, $pfOn, $tables);
        $rows[] = [
            'name' => $name,
            'state' => match (true) {
                $pfOn === true && ($block['addresses'] ?? 0) > 0 => 'refused',
                $enabled && isset($state['out'][$name]) => match (wf6_action($ipv6['mode'], $dry, isset($ruled[$name]))) {
                    WF6_REFUSE => 'lossy_pending',
                    WF6_DRY => 'lossy_dry',
                    WF6_LOGGED => 'lossy_log',
                    WF6_WATCH => 'lossy_watch',
                },
                $decided === 'no_ipv4', $decided === 'same_link' => $decided,
                default => 'in_service',
            },
            'unsure' => wf6_status_unsure($rules, $g['interface'], $pfOn, $tables),
            'status' => $g['status'], 'loss' => $g['loss'],
            'judgement' => $judgement['value'] ?? null, 'unjudgeable' => wf_unjudgeable($g),
            'not_internet' => wf_not_internet($g['if']), 'no_rule' => wf6_no_rule($g),
            'since' => $judgement['since'] ?? null, 'refused' => $block['out_block'] ?? null, 'rules' => $rules,
        ];
    }
    return ['mode' => $ipv6['mode'], 'pf_on' => $pfOn, 'error' => $ipv6['error'], 'duplicates' => $ipv6['duplicates'],
            'unresolved' => $ipv6['unresolved'],
            /* a gateway that cannot be resolved is selected, and its interface is not known */
            'deselected' => $ipv6['error'] === null && $ipv6['unresolved'] === []
                && wf6_status_deselected(array_column($named, 'interface'), $state, $enabled, $checksum),
            'rows' => $rows];
}

/**
 * The page's IPv6 part, read live: the last evaluation's file, and pf's tables, checksum and status, never the ruleset. It
 * writes nothing and takes no lock. With no gateway to show pf is not asked. Never throws: an error costs only this part.
 *
 * @param array{mode: 'off'|'log'|'block', gateways: array<array-key, array>, duplicates: list<string>, unresolved: list<string>,
 *              error: ?string} $ipv6 wf_snapshot()'s
 * @param callable(list<string>): array{out: string, err: string, rc: int} $pfctl
 * @return array{ipv6: array, drift: list<string>} ipv6: wf6_status()'s shape, with error in printable ASCII, as it goes into the
 *     document; drift: what this read found changed in core, for the contract's ipv6
 */
function wf6_status_read(array $ipv6, bool $enabled, bool $dry, string $path, string $bootId, callable $pfctl): array
{
    try {
        $state = wf6_state_load($path, $bootId);
        if ($ipv6['error'] !== null || $ipv6['gateways'] === []) {
            return ['ipv6' => wf6_status($ipv6, $state, $enabled, $dry, null, null, null), 'drift' => []];
        }
        $listing = wf_pf_listing($pfctl, ['-vvsTables']);
        $info = $pfctl(['-si', '-v']);
        $text = $info['rc'] === 0 ? $info['out'] : '';
        $tables = $listing === null ? null : wf6_tables($listing);
        return ['ipv6' => wf6_status($ipv6, $state, $enabled, $dry, wf_pf_checksum($text), wf6_pf_on($text), $tables),
                'drift' => $listing !== null && $tables === null ? [WF6_DRIFT_TABLES] : []];
    } catch (\Throwable $e) {
        return ['ipv6' => ['mode' => WF6_OFF, 'pf_on' => null,
                           'error' => (string)preg_replace('/[^\x20-\x7E]/', '?', $e->getMessage()),
                           'duplicates' => [], 'unresolved' => [], 'deselected' => false, 'rows' => []], 'drift' => []];
    }
}
