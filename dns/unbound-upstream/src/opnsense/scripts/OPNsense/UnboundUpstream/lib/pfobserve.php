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
 * Observing pf: whether it is on, the ruleset checksum, a table's counters, the verdict on the
 * plugin's rules read from the kernel's own listing by keyword, and that verdict kept once per checksum so the
 * 2.5 s ruleset listing is only paid after the ruleset changed; and the counting table's upkeep (its view and its
 * fill). Pure apart from the record file and the fill, which runs and logs through its callables.
 *
 * The verdict follows the rules' mode (rulesmode.php). Its problems are what the mode asks for and pf does not hold as
 * it was written. Its leftovers are rules of the plugin's that pf holds and the settings no longer ask for. The record
 * keeps the plugin's own lines as pf printed them, so the status has a state per rule (rulesview.php) without a
 * listing.
 *
 * Record = array{checksum: string, inputs: string, at: int, loaded: bool, problems: list<string>,
 *     leftovers: list<string>, lines: list<string>}
 *   inputs is uu_rules_inputs() of what the verdict was made for; a record holds only for its checksum AND inputs
 * Verdict = array{loaded: bool, problems: list<string>, leftovers: list<string>}
 * RulesCheck = array{state: string, problems: list<string>, leftovers: list<string>, lines: ?list<string>,
 *     verified_at: ?int, record: ?Record}  (uu_rules_check())
 * TableFacts = array{addresses: int, references: int, out_block: int}  (uu_pf_table())
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/address.php';
require_once __DIR__ . '/render.php';
require_once __DIR__ . '/state.php';

/** The ruleset checksum `pfctl -si -v` prints ("Checksum: 0x..."), or null when it prints none. */
function uu_pf_checksum(string $siOut): ?string
{
    return preg_match('/^Checksum:\s+(0x[0-9a-f]+)\s*$/mi', $siOut, $m) === 1 ? $m[1] : null;
}

/** Whether pf is on, from the "Status: Enabled" or "Status: Disabled" `pfctl -si -v` prints; null for neither. */
function uu_pf_enabled(string $siOut): ?bool
{
    return preg_match('/^Status:\s+(Enabled|Disabled)\b/m', $siOut, $m) === 1 ? $m[1] === 'Enabled' : null;
}

/**
 * One table's facts from `pfctl -vvsTables`: its address count, the rules that reference it and its Out/Block
 * packets. Null when the table is not listed (or its block does not read).
 *
 * @return ?array{addresses: int, references: int, out_block: int}
 */
function uu_pf_table(string $vvsTablesOut, string $name): ?array
{
    $found = false;
    $block = [];
    foreach (preg_split('/\R/', $vvsTablesOut) ?: [] as $line) {
        if ($line !== '' && $line[0] !== "\t" && $line[0] !== ' ') {
            if ($found) {
                break;
            }
            $found = preg_match('/^\S+\s+' . preg_quote($name, '/') . '\s*$/', $line) === 1;
            continue;
        }
        if ($found) {
            $block[] = $line;
        }
    }
    $text = implode("\n", $block);
    if (!$found
        || preg_match('/^\s*Addresses:\s+(\d+)/m', $text, $addresses) !== 1
        || preg_match('/^\s*References:\s+\[\s*Anchors:\s*\d+\s+Rules:\s*(\d+)/m', $text, $references) !== 1
        || preg_match('/^\s*Out\/Block:\s+\[\s*Packets:\s*(\d+)/m', $text, $outBlock) !== 1) {
        return null;
    }
    return ['addresses' => (int)$addresses[1], 'references' => (int)$references[1], 'out_block' => (int)$outBlock[1]];
}

/**
 * The addresses `pfctl -t <table> -T show` lists, one per line.
 *
 * @return list<string>
 */
function uu_pf_show_addresses(string $showOut): array
{
    $addresses = [];
    foreach (preg_split('/\R/', $showOut) ?: [] as $line) {
        $address = trim($line);
        if ($address !== '') {
            $addresses[] = uu_ip_canonical($address) ?? $address;
        }
    }
    return $addresses;
}

/**
 * Whether a `pfctl -vsr` listing is whole, from its stderr. Every pf load advances pf's ticket, an identical one
 * too (it keeps the checksum), and pfctl then stops mid-listing with `pfctl: DIOCGETRULE: Device busy` and exit 0,
 * so any line beginning `pfctl:` makes the listing unusable. pf's ALTQ notices, printed on every call, do not.
 */
function uu_pf_listing_usable(string $stderr): bool
{
    foreach (preg_split('/\R/', $stderr) ?: [] as $line) {
        if (str_starts_with(ltrim($line), 'pfctl:')) {
            return false;
        }
    }
    return true;
}

/**
 * The labels of a rule line, as pf prints them.
 *
 * @return list<string>
 */
function uu_rules_line_labels(string $line): array
{
    preg_match_all('/\blabel "([^"]+)"/', $line, $m);
    return $m[1];
}

/**
 * The labels to look for in a listing: the three constant block labels, so a block of the plugin's is always found;
 * every label of the rules the hook would register; the pass and log-only labels of the current settings whatever the
 * mode, with the members' resolvers even while the plugin is off; and the labels of the last record's lines, which is
 * how the rules of an address that the settings no longer name are found.
 *
 * @param list<array<string, string|bool>> $confs uu_rule_confs()
 * @param list<array{name: string, interface: string, if: string, resolver: string}> $members uu_ruled_members()
 * @param list<string> $settingAddresses uu_setting_addresses()
 * @param list<string> $previous the last record's lines
 * @return list<string>
 */
function uu_rules_labels(array $confs, array $members, array $settingAddresses, array $previous): array
{
    $labels = [uu_label_block(), uu_label_backstop(), uu_label_footprint()];
    foreach ($confs as $conf) {
        $labels[] = (string)$conf['label'];
    }
    foreach ($members as $member) {
        $resolver = uu_ip_canonical($member['resolver']) ?? $member['resolver'];
        $labels[] = uu_label_pass($member['interface'], $resolver);
        $labels[] = uu_label_log($resolver);
    }
    foreach ($settingAddresses as $address) {
        $labels[] = uu_label_log(uu_ip_canonical($address) ?? $address);
    }
    foreach ($previous as $line) {
        array_push($labels, ...uu_rules_line_labels($line));
    }
    return array_values(array_unique($labels));
}

/**
 * The rule lines of a `pfctl -vsr` listing that carry one of the labels, in pf's order (the counter lines under each
 * rule start with blanks).
 *
 * @param list<string> $labels uu_rules_labels()
 * @return list<string>
 */
function uu_rules_own_lines(string $vsrOut, array $labels): array
{
    $lines = [];
    foreach (preg_split('/\R/', $vsrOut) ?: [] as $line) {
        if ($line !== '' && $line[0] !== ' ' && $line[0] !== "\t"
            && array_intersect(uu_rules_line_labels($line), $labels) !== []) {
            $lines[] = $line;
        }
    }
    return $lines;
}

/**
 * Of some rule lines, those that carry a label.
 *
 * @param list<string> $lines
 * @return list<string>
 */
function uu_rules_lines(array $lines, string $label): array
{
    return array_values(array_filter($lines,
        fn (string $line): bool => in_array($label, uu_rules_line_labels($line), true)));
}

/**
 * Whether a rule line has a keyword; the listing is pf's own text, so only words are looked for, never layout.
 */
function uu_rules_has(string $line, string $pattern): bool
{
    return preg_match('/' . $pattern . '/', $line) === 1;
}

/**
 * Whether a rule line goes to an address or table: "to" and the target, bounded like a word that may not continue with
 * a word character, a dot, a colon or a slash, so 10.2.0.1 is not 10.2.0.10 and 2001:db8::2:1 is not 2001:db8::2:1:5
 * or 2001:db8::2:1/64.
 */
function uu_rules_to(string $line, string $target): bool
{
    return uu_rules_has($line, '\bto ' . preg_quote($target, '/') . '(?![\w.:\/])');
}

/** Whether a rule line is in a family: the word inet or inet6 (inet is not the start of inet6). */
function uu_rules_family(string $line, string $family): bool
{
    return uu_rules_has($line, '\b' . $family . '\b');
}

/**
 * What a rule line does: pass, match (a log-only rule) or block. Anything that is neither a pass nor a match counts as
 * a block, so nothing that may stop a packet is taken for a rule that cannot.
 */
function uu_rules_action(string $line): string
{
    return preg_match('/^(pass|match)\b/', $line, $m) === 1 ? $m[1] : 'block';
}

/** The target of a rule line as pf prints it: an address, a table in its brackets, or any. */
function uu_rules_target(string $line): string
{
    return preg_match('/\bto (\S+)/', $line, $m) === 1 ? $m[1] : 'any';
}

/**
 * What is wrong with a line of a pass, tcp or udp, empty when it is as rendered: a pass out, quick, if-bound (and for
 * tcp with any flags), on the device, in the address's family, to it, port 53. A device is bounded like a word that may
 * not continue with a word character or a dot (wg1 is not wg10 or wg1.65). The verdict and the rows both judge a line
 * by it.
 *
 * @param string $device the interface's device, '' when it has none
 * @param string $address canonical
 * @return list<string>
 */
function uu_rules_pass_faults(string $line, string $proto, string $device, string $address): array
{
    $checks = [
        'pass' => '\bpass\b', 'out' => '\bout\b', 'quick' => '\bquick\b',
        'if-bound' => '\bkeep state \([^)]*\bif-bound\b',
    ];
    if ($proto === 'tcp') {
        $checks['flags any'] = '\bflags any\b';
    }
    $faults = [];
    foreach ($checks as $word => $pattern) {
        if (!uu_rules_has($line, $pattern)) {
            $faults[] = 'missing ' . $word;
        }
    }
    if ($device === '') {
        $faults[] = 'no device';
    } elseif (!uu_rules_has($line, '\bon ' . preg_quote($device, '/') . '(?![\w.])')) {
        $faults[] = 'not on ' . $device;
    }
    if (!uu_rules_family($line, uu_ip_family($address) ?? 'inet')) {
        $faults[] = 'wrong family';
    }
    if (!uu_rules_to($line, $address)) {
        $faults[] = 'wrong address';
    }
    if (!uu_rules_has($line, '\bport = (domain|53)\b')) {
        $faults[] = 'wrong port';
    }
    return $faults;
}

/**
 * What is wrong with a line of a block, empty when it is as rendered: a quick logged out block to one of $targets, in
 * that target's family when it is an address. The verdict and the rows both judge a line by it.
 *
 * @param list<string> $targets
 * @return list<string>
 */
function uu_rules_block_faults(string $line, array $targets): array
{
    $faults = [];
    foreach (['block', 'out', 'log', 'quick'] as $word) {
        if (!uu_rules_has($line, '\b' . $word . '\b')) {
            $faults[] = 'missing ' . $word;
        }
    }
    $to = array_values(array_filter($targets, fn (string $target): bool => uu_rules_to($line, $target)));
    $family = $to === [] ? null : uu_ip_family($to[0]);
    if ($to === []) {
        $faults[] = 'wrong target';
    } elseif ($family !== null && !uu_rules_family($line, $family)) {
        $faults[] = 'wrong family';
    }
    return $faults;
}

/**
 * What is wrong with a line of a log-only rule, empty when it is as rendered: a logged out match, never quick, in the
 * address's family, to it. The verdict and the rows both judge a line by it.
 *
 * @param string $address canonical
 * @return list<string>
 */
function uu_rules_log_faults(string $line, string $address): array
{
    $faults = [];
    foreach (['match', 'out', 'log'] as $word) {
        if (!uu_rules_has($line, '\b' . $word . '\b')) {
            $faults[] = 'missing ' . $word;
        }
    }
    if (uu_rules_has($line, '\bquick\b')) {
        $faults[] = 'it is quick';
    }
    if (!uu_rules_family($line, uu_ip_family($address) ?? 'inet')) {
        $faults[] = 'wrong family';
    }
    if (!uu_rules_to($line, $address)) {
        $faults[] = 'wrong address';
    }
    return $faults;
}

/**
 * Which lines are which rule's. A line is a rule's when it carries the rule's label and has its target and its family,
 * whatever else is wrong with it. rest holds the lines that are no rule's, in pf's order: what is left of other
 * settings.
 *
 * @param list<array<string, string|bool>> $confs uu_rule_confs()
 * @param list<string> $lines uu_rules_own_lines()
 * @return array{of: list<list<string>>, rest: list<string>} of: per rule, in the rules' order
 */
function uu_rules_match(array $confs, array $lines): array
{
    $of = array_fill(0, count($confs), []);
    $rest = [];
    foreach ($lines as $line) {
        $labels = uu_rules_line_labels($line);
        foreach ($confs as $n => $conf) {
            if (in_array($conf['label'], $labels, true) && uu_rules_to($line, (string)$conf['to'])
                && uu_rules_family($line, (string)$conf['ipprotocol'])) {
                $of[$n][] = $line;
                continue 2;
            }
        }
        $rest[] = $line;
    }
    return ['of' => $of, 'rest' => $rest];
}

/**
 * The leftovers as the notes name them, each once (the two protocols of a pass are one).
 *
 * @param list<string> $lines
 * @return list<string>
 */
function uu_rules_leftovers(array $lines): array
{
    $what = ['block' => 'a block', 'match' => 'a log-only rule', 'pass' => 'a pass'];
    return array_values(array_unique(array_map(fn (string $line): string => 'still in pf: '
        . $what[uu_rules_action($line)] . ' to ' . uu_rules_target($line), $lines)));
}

/**
 * The problems of the members' passes, member by member: tcp and udp pass, by the label of the member's interface and
 * resolver.
 *
 * @param list<string> $lines
 * @param list<array{name: string, interface: string, if: string, resolver: string}> $members
 * @return list<string>
 */
function uu_rules_pass_problems(array $lines, array $members): array
{
    $problems = [];
    foreach ($members as $member) {
        $resolver = uu_ip_canonical($member['resolver']) ?? $member['resolver'];
        $own = uu_rules_lines($lines, uu_label_pass($member['interface'], $resolver));
        if ($own === []) {
            $problems[] = 'no pass rule for ' . $member['name'] . ' (' . $member['interface'] . ')';
            continue;
        }
        foreach (['tcp', 'udp'] as $proto) {
            $protoLines = array_filter($own,
                fn (string $line): bool => uu_rules_has($line, '\bproto ' . $proto . '\b'));
            if ($protoLines === []) {
                $problems[] = $member['name'] . ': no ' . $proto . ' pass';
            }
            foreach ($protoLines as $line) {
                foreach (uu_rules_pass_faults($line, $proto, $member['if'], $resolver) as $fault) {
                    $problems[] = $member['name'] . ' pass: ' . $fault;
                }
            }
        }
    }
    return $problems;
}

/**
 * The problems of the lines under one block label (the counting blocks or the backstops), empty when each is as
 * rendered (uu_rules_block_faults()).
 *
 * @param list<string> $lines
 * @param list<string> $targets
 * @return list<string>
 */
function uu_rules_block_problems(array $lines, string $what, array $targets): array
{
    if ($lines === []) {
        return [$what . ' missing'];
    }
    $problems = [];
    foreach ($lines as $line) {
        foreach (uu_rules_block_faults($line, $targets) as $fault) {
            $problems[] = $what . ': ' . $fault;
        }
    }
    return array_values(array_unique($problems));
}

/**
 * The problems of the setting's blocks: a counting block for each family of the setting's addresses, on the table; a
 * backstop to each setting address, in its family, and to nothing else (with no backstop at all, the one problem is
 * that it is missing).
 *
 * @param list<string> $lines
 * @param list<string> $setting canonical
 * @return list<string>
 */
function uu_rules_blocks_problems(array $lines, array $setting): array
{
    $counting = uu_rules_lines($lines, uu_label_block());
    $problems = uu_rules_block_problems($counting, 'counting block', ['<' . UU_BLOCK_TABLE . '>']);
    foreach (['inet', 'inet6'] as $family) {
        $needed = array_filter($setting, fn (string $address): bool => uu_ip_family($address) === $family);
        $has = array_filter($counting, fn (string $line): bool => uu_rules_family($line, $family));
        if ($counting !== [] && $needed !== [] && $has === []) {
            $problems[] = 'counting block: no ' . $family . ' rule';
        }
    }
    /* a setting address no backstop goes to is named only while every backstop goes to a setting address: a backstop
     * to another address is the wrong target, which already says the set is wrong */
    $backstops = uu_rules_lines($lines, uu_label_backstop());
    $backstopProblems = uu_rules_block_problems($backstops, 'backstop block', $setting);
    array_push($problems, ...$backstopProblems);
    $named = $backstops !== [] && !in_array('backstop block: wrong target', $backstopProblems, true);
    foreach ($named ? $setting : [] as $address) {
        if (array_filter($backstops, fn (string $line): bool => uu_rules_to($line, $address)) === []) {
            $problems[] = 'backstop block for ' . $address . ' missing';
        }
    }
    return $problems;
}

/**
 * The problems of the setting's log-only rules, one per setting address.
 *
 * @param list<string> $lines
 * @param list<string> $setting canonical
 * @return list<string>
 */
function uu_rules_log_problems(array $lines, array $setting): array
{
    $problems = [];
    foreach ($setting as $address) {
        $own = uu_rules_lines($lines, uu_label_log($address));
        if ($own === []) {
            $problems[] = 'log rule for ' . $address . ' missing';
        }
        foreach ($own as $line) {
            foreach (uu_rules_log_faults($line, $address) as $fault) {
                $problems[] = 'log rule for ' . $address . ': ' . $fault;
            }
        }
    }
    return $problems;
}

/**
 * Whether pf holds what the mode asks for, from the plugin's own lines without those of a recorded footprint
 * (uu_pf_observe() takes them out: they are never a problem, and no leftover while the hook would register them). Every
 * address is compared in canonical form, as pf prints it.
 *
 * block: the passes and the blocks, judged the same whether or not the setting's rules are rendered, and loaded without
 * a problem. Only a log-only rule is a leftover: another address's block is already a problem.
 * log: the passes and the log-only rules, when the setting's rules are rendered. off: nothing. In both, whatever the
 * mode does not ask for is a leftover, and the set is loaded with neither a problem nor a leftover.
 *
 * @param string $mode a UU_RULES_* mode
 * @param bool $rendered whether the setting's rules are: the plugin is on and its group found
 * @param list<string> $lines uu_rules_own_lines()
 * @param list<array{name: string, interface: string, if: string, resolver: string}> $members uu_ruled_members()
 * @param list<string> $settingAddresses uu_setting_addresses()
 * @return array{loaded: bool, problems: list<string>, leftovers: list<string>}
 */
function uu_rules_verdict(string $mode, bool $rendered, array $lines, array $members, array $settingAddresses): array
{
    $setting = array_map(fn (string $address): string => uu_ip_canonical($address) ?? $address, $settingAddresses);
    $rest = uu_rules_match($rendered ? uu_rule_confs($mode, $members, true, $setting, []) : [], $lines)['rest'];
    if ($mode === UU_RULES_BLOCK) {
        $problems = array_values(array_unique([...uu_rules_pass_problems($lines, $members),
            ...uu_rules_blocks_problems($lines, $setting)]));
        $logs = array_filter($rest, fn (string $line): bool => uu_rules_action($line) === 'match');
        return ['loaded' => $problems === [], 'problems' => $problems, 'leftovers' => uu_rules_leftovers($logs)];
    }
    $problems = $mode === UU_RULES_LOG && $rendered ? array_values(array_unique([
        ...uu_rules_pass_problems($lines, $members), ...uu_rules_log_problems($lines, $setting)])) : [];
    $leftovers = uu_rules_leftovers($rest);
    return ['loaded' => $problems === [] && $leftovers === [], 'problems' => $problems, 'leftovers' => $leftovers];
}

/**
 * What a verdict depends on besides the ruleset: the mode, each ruled member's interface, device and resolver, as a
 * set, and the Default. Order-independent over the members. Between a Save and its filter reload the checksum is
 * unchanged while the settings already differ, so a record is reused only for the same inputs.
 *
 * @param string $mode a UU_RULES_* mode
 * @param list<array{interface: string, if: string, resolver: string}> $members
 */
function uu_rules_inputs(string $mode, array $members, string $default): string
{
    $triples = array_map(fn (array $m): array => [$m['interface'], $m['if'],
        uu_ip_canonical($m['resolver']) ?? $m['resolver']], $members);
    sort($triples);
    return md5(json_encode([$mode, $triples, $default], JSON_THROW_ON_ERROR));
}

/**
 * Whether the plugin's rules are loaded, verified once per ruleset checksum and inputs. A record whose checksum is
 * live and whose inputs are these is used with no listing, except, in block, a recorded fault (loaded false) by an
 * evaluation: the plugin acts on that fault (fallback), so every evaluation lists again while it stands; a status
 * call shows it. In log and off nothing acts on a fault, so it is used like a clean verdict. Otherwise, when listing is
 * allowed, the checksum is read, the ruleset listed once and the checksum read again; the verdict is used and recorded
 * (under these inputs) only when both reads agree and the listing is whole (listing returns null when pfctl cut it
 * short, uu_pf_listing_usable()). When the reads differ or the listing was cut, a reload ran during it, so its verdict
 * is never judged: the pair is tried again, up to UU_RULES_LIST_PAIRS pairs. When no pair agrees, a record made for
 * these inputs keeps its verdict (none, or one made for other inputs: not loaded) and nothing is recorded, so the next
 * evaluation lists again. When listing is not allowed (a status call) the answer is 'verifying'. state is 'loaded',
 * 'missing' or 'verifying'; lines is null when there is no verdict, so a missing without lines is not known; record is
 * the new record to save, or null.
 *
 * @param ?array{checksum: string, inputs: string, at: int, loaded: bool, problems: list<string>,
 *     leftovers: list<string>, lines: list<string>} $record
 * @param string $inputs uu_rules_inputs() of the verdict's inputs
 * @param string $mode a UU_RULES_* mode
 * @param callable(): ?string $checksum
 * @param callable(): ?string $listing the ruleset listing, or null when it is not whole
 * @param callable(string): array{loaded: bool, problems: list<string>, leftovers: list<string>,
 *     lines: list<string>} $verdictOf
 * @return array{state: string, problems: list<string>, leftovers: list<string>, lines: ?list<string>,
 *     verified_at: ?int, record: ?array{checksum: string, inputs: string, at: int, loaded: bool,
 *     problems: list<string>, leftovers: list<string>, lines: list<string>}}
 */
function uu_rules_check(?array $record, string $inputs, string $mode, callable $checksum, callable $listing,
    callable $verdictOf, int $wall, bool $mayList): array
{
    $none = fn (string $state, string ...$problems): array => ['state' => $state, 'problems' => $problems,
        'leftovers' => [], 'lines' => null, 'verified_at' => null, 'record' => null];
    $from = fn (array $verdict, ?array $new): array => ['state' => $verdict['loaded'] ? 'loaded' : 'missing',
        'problems' => $verdict['problems'], 'leftovers' => $verdict['leftovers'], 'lines' => $verdict['lines'],
        'verified_at' => $verdict['at'], 'record' => $new];
    $live = $checksum();
    if ($live === null) {
        return $none('missing', 'pf status unreadable');
    }
    if ($record !== null && $record['checksum'] === $live && $record['inputs'] === $inputs
        && ($record['loaded'] || !$mayList || $mode !== UU_RULES_BLOCK)) {
        return $from($record, null);
    }
    if (!$mayList) {
        return $none('verifying');
    }
    $unreadable = false;
    for ($pair = 1; $pair <= UU_RULES_LIST_PAIRS; $pair++) {
        $before = $pair === 1 ? $live : $checksum();
        if ($before === null) {
            $unreadable = true;
            continue;
        }
        $text = $listing();
        $after = $checksum();
        if ($after !== $before || $text === null) {
            $unreadable = $unreadable || $after === null;
            continue;
        }
        $verdict = $verdictOf($text);
        $new = ['checksum' => $before, 'inputs' => $inputs, 'at' => $wall, 'loaded' => $verdict['loaded'],
                'problems' => $verdict['problems'], 'leftovers' => $verdict['leftovers'], 'lines' => $verdict['lines']];
        return $from($new, $new);
    }
    if ($record !== null && $record['inputs'] === $inputs) {
        return $from($record, null);
    }
    return $none('missing', $unreadable ? 'pf status unreadable' : 'the ruleset changed during every listing');
}

/**
 * The saved record, or null when the file is missing, not a regular file within the limit (never read through a link),
 * truncated or not exactly the Record shape (a record of an earlier version, with fewer keys, is null too: the next
 * evaluation lists once).
 *
 * @return ?array{checksum: string, inputs: string, at: int, loaded: bool, problems: list<string>,
 *     leftovers: list<string>, lines: list<string>}
 */
function uu_rules_record_load(string $path): ?array
{
    $read = uu_read_regular_file($path);
    if ($read['text'] === null) {
        return null;
    }
    $doc = json_decode($read['text'], true);
    if (!is_array($doc) || count($doc) !== 7
        || !isset($doc['checksum']) || !is_string($doc['checksum'])
        || !isset($doc['inputs']) || !is_string($doc['inputs'])
        || !isset($doc['at']) || !is_int($doc['at'])
        || !isset($doc['loaded']) || !is_bool($doc['loaded'])) {
        return null;
    }
    $texts = [];
    foreach (['problems', 'leftovers', 'lines'] as $key) {
        $list = $doc[$key] ?? null;
        if (!is_array($list) || !array_is_list($list) || array_filter($list, 'is_string') !== $list) {
            return null;
        }
        $texts[$key] = $list;
    }
    return ['checksum' => $doc['checksum'], 'inputs' => $doc['inputs'], 'at' => $doc['at'],
            'loaded' => $doc['loaded']] + $texts;
}

/**
 * Write the record to path.tmp and rename it over path, like the state file. The directory is created 0700.
 *
 * @param array{checksum: string, inputs: string, at: int, loaded: bool, problems: list<string>,
 *     leftovers: list<string>, lines: list<string>} $record
 */
function uu_rules_record_save(string $path, array $record): void
{
    $dir = dirname($path);
    if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException("cannot create $dir");
    }
    $tmp = $path . '.tmp';
    if (file_put_contents($tmp, json_encode($record, JSON_THROW_ON_ERROR)) === false || !rename($tmp, $path)) {
        throw new RuntimeException("cannot write $path");
    }
}

/**
 * The counting blocks' table as the status reads it. armed: the table holds exactly the setting's addresses ($want,
 * uu_setting_addresses()), compared as canonical sets, and the set is not empty; a footprint is never in it (its
 * literal block covers it), so an orphan in its hold neither arms nor stops the fill. fill: the table is referenced by
 * a rule but is not armed, so the evaluation fills it; never for an unreferenced table or with no setting address.
 * blocked: the table's Out/Block packets, null without the table. In log and off there is no counting block, and pf may
 * keep the table for a while after its rules are gone, so it is neither armed nor filled, and nothing is counted.
 *
 * @param ?array{addresses: int, references: int, out_block: int} $table
 * @param list<string> $addresses what `pfctl -T show` listed (uu_pf_show_addresses())
 * @param list<string> $want
 * @param string $mode a UU_RULES_* mode
 * @return array{armed: bool, fill: bool, blocked: ?int}
 */
function uu_block_table_view(?array $table, array $addresses, array $want, string $mode): array
{
    if ($table === null || $mode !== UU_RULES_BLOCK) {
        return ['armed' => false, 'fill' => false, 'blocked' => null];
    }
    $set = function (array $list): array {
        $canonical = array_values(array_unique(array_map(fn (string $a): string => uu_ip_canonical($a) ?? $a, $list)));
        sort($canonical, SORT_STRING);
        return $canonical;
    };
    $armed = $want !== [] && $set($addresses) === $set($want);
    $fill = $table['references'] >= 1 && !$armed && $want !== [];
    return ['armed' => $armed, 'fill' => $fill, 'blocked' => $table['out_block']];
}

/**
 * Put the setting's addresses back into the counting table, which the rules reference but which does not hold exactly
 * them (a boot, a flush from Diagnostics, the first reload after enabling, a changed address): `pfctl -T replace`
 * with the whole set, so a footprint's address leaves it. The plugin's only pf write, and in dry run too: the table is
 * the counting blocks' upkeep, and the rules are rendered in dry run. Nothing for an empty list or one holding
 * anything that is no address.
 *
 * @param list<string> $addresses canonical
 * @param callable(string): array{rc: int, out: string} $run the command line through sh (uu_core_shell())
 * @param callable(string, int): void $log
 */
function uu_block_table_fill(array $addresses, callable $run, callable $log): void
{
    if ($addresses === [] || in_array(null, array_map('uu_ip_family', $addresses), true)) {
        return;
    }
    $list = implode(' ', $addresses);
    $rc = $run('/sbin/pfctl -t ' . escapeshellarg(UU_BLOCK_TABLE) . ' -T replace '
        . implode(' ', array_map('escapeshellarg', $addresses)) . ' 2>/dev/null')['rc'];
    if ($rc === 0) {
        $log("rules: the counting table holds $list again", LOG_NOTICE);
    } else {
        $log("rules: the counting table could not be filled with $list (pfctl exit $rc): blocked packets are "
            . 'not counted until it is', LOG_WARNING);
    }
}
