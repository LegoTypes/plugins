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
 * What pf holds of the plugin's IPv6 rules and tables, and which connections end when IPv6 is refused. Pure: every
 * function takes text or callables and runs no command.
 *
 * What cannot be read is never taken for nothing. A listing that is cut short or in a form not known here gives null, so
 * the caller neither ends a connection nor takes a rule for gone because of it.
 *
 * A rule is in pf only when the ruleset listing has its label. The reference count that pf prints for a table is not
 * used, as pf keeps it for a while after the rule is gone.
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/pfstate.php';

/**
 * The plugin's own labels in a `pfctl -sr` listing: those of $labels that a rule has, in the order of $labels. pf prints
 * a label as label "...", and only the whole of it counts.
 *
 * @param list<string> $labels every label it may have
 * @return list<string>
 */
function wf6_labels_in(string $listing, array $labels): array
{
    return array_values(array_filter($labels, fn (string $label): bool => str_contains($listing, ' label "' . $label . '"')));
}

/** Whether pf is on, from the "Status: Enabled" or "Status: Disabled" that `pfctl -si -v` prints; null for neither. */
function wf6_pf_on(string $siOut): ?bool
{
    return preg_match('/^Status:\s+(Enabled|Disabled)\b/m', $siOut, $m) === 1 ? $m[1] === 'Enabled' : null;
}

/**
 * Which of $labels pf holds. The ruleset is listed only when pf's checksum, the boot or $labels changed since $record, as
 * the listing takes long on a large ruleset. A record made or read without a known boot never counts.
 *
 * A listing counts only when pf's checksum is the same before and after it, so no other ruleset was loaded meanwhile. One
 * in which no rule has a label is in a form not known here: core labels its own rules, so a firewall always has some.
 *
 * @param ?array{checksum: string, boot_id: string, asked: list<string>, found: list<string>} $record
 * @param list<string> $labels
 * @param callable(): ?string $checksum pf's ruleset checksum (wf_pf_checksum()), null when unreadable
 * @param callable(): ?string $listing the ruleset listing (wf_pf_listing()), null when it was not given whole
 * @return array{found: ?list<string>, record: ?array{checksum: string, boot_id: string, asked: list<string>, found: list<string>}}
 *     found null: pf could not be read, or was loaded during the listing; record: the one to keep (the old one when found
 *     is null)
 */
function wf6_rules_verdict(?array $record, array $labels, string $bootId, callable $checksum, callable $listing): array
{
    $labels = array_values(array_unique($labels));
    $unknown = ['found' => null, 'record' => $record];
    $before = $checksum();
    if ($before === null) {
        return $unknown;
    }
    if ($record !== null && $bootId !== '' && $record['checksum'] === $before && $record['boot_id'] === $bootId
        && $record['asked'] === $labels) {
        return ['found' => $record['found'], 'record' => $record];
    }
    $text = $listing();
    if ($text === null || $checksum() !== $before || preg_match('/ label "[^"]+"/', $text) !== 1) {
        return $unknown;
    }
    $found = wf6_labels_in($text, $labels);
    return ['found' => $found,
            'record' => ['checksum' => $before, 'boot_id' => $bootId, 'asked' => $labels, 'found' => $found]];
}

/**
 * The plugin's tables in `pfctl -vvsTables`: how many addresses each has, and how many outgoing packets its rule has
 * blocked. An unindented line with flags and a name starts a table, and Out/XPass is the last of its indented lines.
 *
 * Every table has to be whole, other tables too. A listing that ends inside another table may lack one of the plugin's,
 * and that must not read as a table that is not there. A listing without any table is not known either, as core's own
 * ruleset always has some.
 *
 * @return ?array<string, array{addresses: int, out_block: int}> by table name; null when the listing is cut short or a
 *     table of the plugin's does not parse
 */
function wf6_tables(string $listing): ?array
{
    $blocks = preg_split('/^(?=\S)/m', $listing, -1, PREG_SPLIT_NO_EMPTY) ?: [];
    if ($blocks === []) {
        return null;
    }
    $counter = fn (string $name): string => '/^\s+' . $name . ':\s+\[ Packets: (\d+)\s+Bytes: \d+\s+\]$/m';
    $tables = [];
    foreach ($blocks as $block) {
        /* a table of an anchor has the anchor's name after its own */
        if (preg_match('/^[a-zA-Z-]+\t(\S+)(\t\S+)?$/m', $block, $head) !== 1 || preg_match($counter('Out\/XPass'), $block) !== 1) {
            return null;
        }
        if (!str_starts_with($head[1], WF6_TABLE_PREFIX)) {
            continue;
        }
        if (isset($head[2]) || preg_match('/^\s+Addresses:\s+(\d+)$/m', $block, $addresses) !== 1
            || preg_match($counter('Out\/Block'), $block, $outBlock) !== 1) {
            return null;
        }
        $tables[$head[1]] = ['addresses' => (int)$addresses[1], 'out_block' => (int)$outBlock[1]];
    }
    return $tables;
}

/**
 * An IPv6 address packed, from the form pf or ifconfig prints: with or without a [port] and a %zone. Null for anything
 * else, an IPv4 address too. pf prints no port for a protocol that has none, and the last group is then part of the
 * address, so wf_addr_host() is asked only when there is a bracket.
 */
function wf6_packed(string $text): ?string
{
    $host = explode('%', str_contains($text, '[') ? wf_addr_host($text) : $text, 2)[0];
    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
        return null;
    }
    $packed = inet_pton($host);
    return $packed === false ? null : $packed;
}

/**
 * The firewall's own IPv6 addresses in `ifconfig -a inet6`, canonical, without zone, each once. A detached or deprecated
 * one counts, as pf's (self) has it too. One address that does not parse makes the whole list empty, which means not
 * known: with a gap in the list, the firewall's own connections would be taken for forwarded ones.
 *
 * @return list<string>
 */
function wf6_own_addresses(string $ifconfig): array
{
    preg_match_all('/^\s+inet6 (\S+)/m', $ifconfig, $m);
    $own = [];
    foreach ($m[1] as $address) {
        $packed = wf6_packed($address);
        if ($packed === null) {
            return [];
        }
        $own[] = (string)inet_ntop($packed);
    }
    return array_values(array_unique($own));
}

/**
 * The states to end: exactly those whose next connection the block rule refuses. They go out on $device (bound to it, or
 * floating with origif $device), are IPv6, go to WF6_NET, and have a source on the wire that is not in $own.
 *
 * The source on the wire is the one after translation, which wf_parse_states() has as src. A connection that is
 * translated to the firewall's own address is left alone, as the rule does not match it either. Its partner on the LAN
 * side is never in the list: the device gets its reset only while that one is still there.
 *
 * Without any own address nothing is ended, as the firewall always has one and the list is then not known.
 *
 * @param list<array{dir: string, src: string, dst: string, bound: ?string, id: ?string, creatorid: ?string, origif: ?string}> $states
 *     wf_parse_states() of a listing that passed wf_pf_selfcheck()
 * @param list<string> $own wf6_own_addresses()
 * @return list<array{id: string, creatorid: string}>
 */
function wf6_states_to_end(array $states, string $device, array $own): array
{
    if ($own === []) {
        return [];
    }
    $self = array_map('wf6_packed', $own);
    $end = [];
    foreach ($states as $s) {
        if ($s['dir'] !== 'out' || ($s['bound'] ?? $s['origif']) !== $device || $s['id'] === null || $s['creatorid'] === null) {
            continue;
        }
        $src = wf6_packed($s['src']);
        $dst = wf6_packed($s['dst']);
        /* WF6_NET is 2000::/3: the first three bits are 001 */
        if ($src !== null && $dst !== null && (ord($dst[0]) & 0xe0) === 0x20 && !in_array($src, $self, true)) {
            $end[] = ['id' => $s['id'], 'creatorid' => $s['creatorid']];
        }
    }
    return $end;
}
