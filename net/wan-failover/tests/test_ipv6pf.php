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
 * What pf holds of the IPv6 rules and tables, and which connections a refusal ends.
 */

require_once __DIR__ . '/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/pfstate.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/ipv6rules.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/ipv6pf.php';

/** One state as `pfctl -vvss` prints it. $head is its first line up to the destination. */
function wf_t_6state(string $head, string $id, string $origif): string
{
    return "{$head}       MULTIPLE:MULTIPLE\n"
        . "   age 00:00:02, expires in 00:00:58, 4:2 pkts, 318:155 bytes, rule 1, rlabel 0cc175b9c0f1b6a831c399e269772661\n"
        . "   id: {$id} creatorid: 2e71e27d\n   origif: {$origif}\n";
}

/**
 * The ids of the states to end in a listing.
 *
 * @param list<string> $own
 * @return list<string>
 */
function wf_t_6ended(string $listing, string $device, array $own): array
{
    return array_column(wf6_states_to_end(wf_parse_states($listing), $device, $own), 'id');
}

/**
 * One wf6_rules_verdict() with stand-ins that give the listed answers in order and count their calls.
 *
 * @param ?array{checksum: string, boot_id: string, asked: list<string>, found: list<string>} $record
 * @param list<string> $labels
 * @param list<?string> $sums
 * @param list<?string> $lists
 * @return array{found: ?list<string>, record: ?array{checksum: string, boot_id: string, asked: list<string>,
 *               found: list<string>}, sums: int, lists: int}
 */
function wf_t_6verdict(?array $record, array $labels, string $bootId, array $sums, array $lists): array
{
    $calls = ['sums' => 0, 'lists' => 0];
    $r = wf6_rules_verdict($record, $labels, $bootId,
        function () use (&$sums, &$calls): ?string {
            $calls['sums']++;
            return array_shift($sums);
        },
        function () use (&$lists, &$calls): ?string {
            $calls['lists']++;
            return array_shift($lists);
        });
    return $r + $calls;
}

wf_register_suite('ipv6pf', function (): int {
    $t = ['fail' => 0, 'total' => 0];

    /* the labels in a rule listing */
    $block = wf6_label('block', 'wan');
    $reset = wf6_label('reset', 'wan');
    $log = wf6_label('log', 'wan');
    $foreign = 'pass out on igc1 inet6 from any to any flags S/SA keep state label "0cc175b9c0f1b6a831c399e269772661"' . "\n";
    $blockLine = 'block return out log quick on igc1 inet6 from ! (self) to <__wanfailover6_block_wan> label "' . $block . "\"\n";
    $resetLine = 'block return out quick on igc1 inet6 proto tcp from ! (self) to <__wanfailover6_reset_wan> flags A/A label "'
        . $reset . "\"\n";
    $rules = $foreign . $blockLine . $resetLine;
    wf_check($t, 'labels: those asked for that the listing has, in the order asked, and no other rule\'s',
        wf6_labels_in($rules, [$log, $reset, $block]) === [$reset, $block]);
    wf_check($t, 'labels: a rule\'s second label is found, and a label on two rules is named once',
        wf6_labels_in('pass out all label "x" label "' . $block . "\"\n" . $blockLine, [$block]) === [$block]);
    wf_check($t, 'labels: only a whole quoted label counts: not a part of a longer one, one cut short, a bare word or an rlabel',
        wf6_labels_in("pass all label \"{$block}0\"\npass all label \"0{$block}\"\npass all label {$block}\n"
            . "pass all rlabel \"{$block}\"\npass all tag \"{$block}\"\npass all label \"{$block}", [$block]) === []);
    wf_check($t, 'labels: nothing asked or nothing listed finds nothing',
        wf6_labels_in($rules, []) === [] && wf6_labels_in('', [$block]) === []);

    /* the verdict on the rules, kept with pf's checksum */
    $asked = [$block, $reset, $log];
    $rec = ['checksum' => '0xaa', 'boot_id' => 'b', 'asked' => $asked, 'found' => [$block, $reset]];
    $v = wf_t_6verdict(null, $asked, 'b', ['0xaa', '0xaa'], [$rules]);
    wf_check($t, 'verdict: without a record the rules are listed once, between two reads of the checksum',
        $v === ['found' => [$block, $reset], 'record' => $rec, 'sums' => 2, 'lists' => 1]);
    $v = wf_t_6verdict($rec, $asked, 'b', ['0xaa'], []);
    wf_check($t, 'verdict: the same checksum, boot and labels need no listing',
        $v === ['found' => [$block, $reset], 'record' => $rec, 'sums' => 1, 'lists' => 0]);
    $v = wf_t_6verdict($rec, array_merge($asked, [$block]), 'b', ['0xaa'], []);
    wf_check($t, 'verdict: a label asked for twice is the same list', $v['lists'] === 0 && $v['record'] === $rec);
    $v = wf_t_6verdict($rec, $asked, 'b', ['0xbb', '0xbb'], [$foreign]);
    wf_check($t, 'verdict: another checksum lists again, and rules that are gone are not found',
        $v === ['found' => [], 'record' => ['checksum' => '0xbb', 'boot_id' => 'b', 'asked' => $asked, 'found' => []],
                'sums' => 2, 'lists' => 1]);
    $v = wf_t_6verdict($rec, $asked, 'b2', ['0xaa', '0xaa'], [$rules]);
    wf_check($t, 'verdict: another boot lists again', $v['lists'] === 1 && $v['record'] === ['checksum' => '0xaa',
        'boot_id' => 'b2', 'asked' => $asked, 'found' => [$block, $reset]]);
    $v = wf_t_6verdict($rec, [$block], 'b', ['0xaa', '0xaa'], [$rules]);
    wf_check($t, 'verdict: another list of labels lists again', $v['lists'] === 1 && $v['found'] === [$block]
        && $v['record'] === ['checksum' => '0xaa', 'boot_id' => 'b', 'asked' => [$block], 'found' => [$block]]);
    $noBoot = ['boot_id' => ''] + $rec;
    $v = wf_t_6verdict($noBoot, $asked, '', ['0xaa', '0xaa'], [$rules]);
    wf_check($t, 'verdict: with the boot unknown no record counts, and the listing still answers',
        $v['lists'] === 1 && $v['found'] === [$block, $reset]);

    $unread = fn (array $v, int $sums, int $lists): bool =>
        $v === ['found' => null, 'record' => $rec, 'sums' => $sums, 'lists' => $lists];
    wf_check($t, 'verdict: an unread checksum is not known and keeps the record, without a listing',
        $unread(wf_t_6verdict($rec, $asked, 'b', [null], [$rules]), 1, 0));
    wf_check($t, 'verdict: an unread listing is not known and keeps the record',
        wf_t_6verdict($rec, $asked, 'b', ['0xbb', '0xbb'], [null])['found'] === null
        && wf_t_6verdict($rec, $asked, 'b', ['0xbb', '0xbb'], [null])['record'] === $rec);
    wf_check($t, 'verdict: a checksum that changed or went unread during the listing is not known and keeps the record',
        $unread(wf_t_6verdict($rec, $asked, 'b', ['0xbb', '0xcc'], [$rules]), 2, 1)
        && $unread(wf_t_6verdict($rec, $asked, 'b', ['0xbb', null], [$rules]), 2, 1));
    $moved = str_replace('label "', 'label="', $rules);
    wf_check($t, 'verdict: a listing in which no rule has a label is not known, never "no rule there"',
        wf_t_6verdict($rec, $asked, 'b', ['0xbb', '0xbb'], [$moved])['found'] === null
        && wf_t_6verdict($rec, $asked, 'b', ['0xbb', '0xbb'], [$moved])['record'] === $rec
        && wf_t_6verdict($rec, $asked, 'b', ['0xbb', '0xbb'], [''])['found'] === null);
    wf_check($t, 'verdict: not known without a record leaves none',
        wf_t_6verdict(null, $asked, 'b', ['0xaa', '0xbb'], [$rules])['record'] === null);

    /* the tables */
    $raw = (string)file_get_contents(__DIR__ . '/fixtures/tables.txt');
    $blocks = preg_split('/^(?=\S)/m', $raw, -1, PREG_SPLIT_NO_EMPTY) ?: [];
    [$blockTable, $logTable, $bogons] = count($blocks) === 3 ? $blocks : ['', '', ''];
    $want = ['__wanfailover6_block_wan' => ['addresses' => 1, 'out_block' => 42],
             '__wanfailover6_log_wan' => ['addresses' => 0, 'out_block' => 0]];
    wf_check($t, 'tables: the plugin\'s own, with their addresses and the packets the rule has met', wf6_tables($raw) === $want);
    wf_check($t, 'tables: the order in the listing changes nothing', wf6_tables($bogons . $blockTable . $logTable) === $want);
    wf_check($t, 'tables: a listing with none of the plugin\'s is an empty list', wf6_tables($bogons) === []);
    wf_check($t, 'tables: the number of references changes nothing',
        wf6_tables((string)preg_replace('/Rules: 1 /', 'Rules: 0 ', $raw)) === $want);
    $without = fn (string $text, string $key): string =>
        (string)preg_replace('/^\t' . preg_quote($key, '/') . '.*\n/m', '', $text);
    wf_check($t, 'tables: one of the plugin\'s without Out/Block or without Addresses is not known',
        wf6_tables($without($blockTable, 'Out/Block:') . $logTable . $bogons) === null
        && wf6_tables($without($blockTable, 'Addresses:') . $logTable . $bogons) === null);
    wf_check($t, 'tables: a number that does not read is not known',
        wf6_tables(str_replace('Addresses:   1' . "\n", "Addresses:   many\n", $raw)) === null
        && wf6_tables(str_replace('Packets: 42 ', 'Packets: 4K ', $raw)) === null);
    wf_check($t, 'tables: a name of the plugin\'s in a line of another form is not known',
        wf6_tables(str_replace("--a-r--\t__wanfailover6_log_wan", 'table <__wanfailover6_log_wan>', $raw)) === null
        && wf6_tables(str_replace('__wanfailover6_log_wan', "__wanfailover6_log_wan\tanchor", $raw)) === null);
    /* pf prints an anchor's name after the table's, and a flag at its place or a dash */
    wf_check($t, 'tables: another program\'s table with an anchor\'s name, or with the flags c, h and C, changes nothing',
        wf6_tables($blockTable . str_replace("-pa-r--\tbogons", "--a-r--\tx\tanchor/sub", $bogons) . $logTable) === $want
        && wf6_tables(str_replace("-pa-r--\tbogons", "cpa-rhC\tbogonsv6", $bogons) . $blockTable . $logTable) === $want);
    wf_check($t, 'tables: a listing without any table is not known, as a firewall always has some',
        wf6_tables('') === null && wf6_tables("pf tables\n") === null);
    $cut = true;
    for ($n = 0; $n < strlen(rtrim($raw, "\n")); $n++) {
        $r = wf6_tables(substr($raw, 0, $n));
        /* a listing that ends where a table ends is whole as far as the text can tell */
        $cut = $cut && ($r === null || in_array($n, [strlen($blockTable), strlen($blockTable) - 1,
            strlen($blockTable . $logTable), strlen($blockTable . $logTable) - 1], true));
    }
    wf_check($t, 'tables: a listing cut short inside any table, also another\'s, is not known', $cut);

    /* the firewall's own addresses */
    $ifconfig = "igc1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n"
        . "\tdescription: WAN_A (wan)\n"
        . "\tinet6 fe80::1%igc1 prefixlen 64 scopeid 0x2\n"
        . "\tinet6 2001:DB8::0050 prefixlen 64 autoconf\n"
        . "\tinet6 2001:db8:9::1 prefixlen 64 detached autoconf pltime 600 vltime 1200\n"
        . "\tnd6 options=23<PERFORMNUD,ACCEPT_RTADV,AUTO_LINKLOCAL>\n"
        . "gif0: flags=1008051<UP,POINTOPOINT,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 1480\n"
        . "\tinet6 2001:db8:8::2 --> 2001:db8:8::1 prefixlen 128\n"
        . "\tinet6 fe80::1%gif0 prefixlen 64 scopeid 0x3\n";
    wf_check($t, 'own addresses: canonical, without zone, each once, detached ones too, and not a tunnel\'s other end',
        wf6_own_addresses($ifconfig) === ['fe80::1', '2001:db8::50', '2001:db8:9::1', '2001:db8:8::2']);
    wf_check($t, 'own addresses: one that does not read makes the whole list not known, which is empty',
        wf6_own_addresses($ifconfig . "\tinet6 2001:db8:zz::1 prefixlen 64\n") === [] && wf6_own_addresses('') === []);

    /* the connections to end */
    $states6 = (string)file_get_contents(__DIR__ . '/fixtures/states6.txt');
    $own = ['2001:db8:9::1'];
    $parsed = wf_parse_states($states6);
    wf_check($t, 'the state fixture has six states and passes the listing\'s format check',
        count($parsed) === 6 && wf_pf_selfcheck($states6, $parsed));
    wf_check($t, 'ended: the forwarded and the bound connection; not the firewall\'s own, a translated one, the LAN side or one to fd00::5',
        wf6_states_to_end($parsed, 'igc1', $own) === [['id' => '2a160f6b00000000', 'creatorid' => '2e71e27d'],
                                                     ['id' => '2a160f6b00000003', 'creatorid' => '2e71e27d']]);
    wf_check($t, 'ended: none on another device', wf6_states_to_end($parsed, 'igc3', $own) === []);
    wf_check($t, 'ended: a device is compared whole, and a state bound to another interface is not this one\'s',
        wf_t_6ended(wf_t_6state('all udp 2001:db8:1::2[5000] -> 2001:db8:2::2[443]', 'a1', 'igc10')
            . wf_t_6state('igc2 udp 2001:db8:1::2[5001] -> 2001:db8:2::2[443]', 'a2', 'igc1'), 'igc1', $own) === []);
    wf_check($t, 'ended: no connection from the internet to a device, which comes in on the same device',
        wf_t_6ended(wf_t_6state('all tcp 2001:db8:1::2[443] <- 2001:db8:2::2[50000]', 'a0', 'igc1')
            . wf_t_6state('igc1 tcp 2001:db8:1::2[443] <- 2001:db8:2::2[50001]', 'a9', 'igc1'), 'igc1', $own) === []);
    wf_check($t, 'ended: no IPv4 state',
        wf_t_6ended(wf_t_6state('all tcp 192.0.2.10:30010 -> 198.51.100.120:443', 'a3', 'igc1')
            . wf_t_6state('all icmp 192.0.2.10:8 -> 198.51.100.120:8', 'a4', 'igc1'), 'igc1', $own) === []);
    wf_check($t, 'ended: forwarded UDP and ICMPv6',
        wf_t_6ended(wf_t_6state('all udp 2001:db8:1::2[5000] -> 2001:db8:2::2[443]', 'a5', 'igc1')
            . wf_t_6state('all ipv6-icmp 2001:db8:1::2[4660] -> 2001:db8:2::2[128]', 'a6', 'igc1'), 'igc1', $own) === ['a5', 'a6']);
    /* without a port the last group is part of the address */
    wf_check($t, 'a state of a protocol without ports: forwarded is ended, the firewall\'s own is not',
        wf_t_6ended(wf_t_6state('all esp 2001:db8:1::2:7 -> 2001:db8:2::2:7', 'a7', 'igc1')
            . wf_t_6state('all esp 2001:db8:9::1:7 -> 2001:db8:2::2:7', 'a8', 'igc1'), 'igc1', ['2001:db8:9::1:7']) === ['a7']);
    /* the last address before the network, its first and its last one, and the first after it */
    $edges = [['1f', 'ff'], ['20', '00'], ['3f', 'ff'], ['40', '00']];
    $listing = '';
    foreach ($edges as $i => [$first, $rest]) {
        $listing .= wf_t_6state('all udp 2001:db8:1::2[5000] -> ' . inet_ntop((string)hex2bin($first . str_repeat($rest, 15))) . '[443]',
            'b' . $i, 'igc1');
    }
    wf_check($t, 'ended: the destination is in ' . WF6_NET . ', up to both its ends',
        count(wf_parse_states($listing)) === 4 && wf_t_6ended($listing, 'igc1', $own) === ['b1', 'b2']);
    wf_check($t, 'an own address is found whichever way it is written',
        wf_t_6ended(wf_t_6state('all udp 2001:db8:9::1[1] -> 2001:db8:2::2[443]', 'c1', 'igc1'), 'igc1', ['2001:DB8:9:0::0001']) === []);
    wf_check($t, 'with the own addresses not known, nothing is ended', wf6_states_to_end($parsed, 'igc1', []) === []);
    wf_check($t, 'a state without an id is left out',
        wf_t_6ended("all udp 2001:db8:1::2[1] -> 2001:db8:2::2[443]       SINGLE:MULTIPLE\n   origif: igc1\n", 'igc1', $own) === []);

    wf_check($t, 'whether pf is on is read from its status line, and nothing else tells',
        wf6_pf_on("Status: Enabled for 3 days 01:02:03           Debug: Urgent\n\nChecksum: 0x1f\n") === true
        && wf6_pf_on("Status: Disabled for 0 days 00:00:09          Debug: Urgent\n") === false
        && wf6_pf_on('') === null && wf6_pf_on("Status: Enabledish\n") === null && wf6_pf_on("Old Status: Enabled\n") === null);
    return wf_tally_report('ipv6pf', $t);
});
