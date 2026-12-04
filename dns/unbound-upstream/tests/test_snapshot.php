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
 * Live snapshot parsers: route get, unbound-control forward, sysctl, ps, group tiers; and the pf
 * observation the snapshot makes through an injected pfctl: what it reads, and that a status never
 * lists the ruleset; and the pfctl runner, whose stderr file lives in the root-only run directory; and which
 * moved core files the contract names.
 */

require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/snapshot.php';
require_once __DIR__ . '/test_verdict.php';
require_once __DIR__ . '/test_pfobserve.php';
require_once __DIR__ . '/scratch.php';

function uu_snapshot_fixture(string $name): string
{
    $text = file_get_contents(__DIR__ . '/fixtures/' . $name);
    return $text === false ? '' : $text;
}

uu_register_suite('snapshot', function (): int {
    $t = ['fail' => 0, 'total' => 0];

    $dpingerMoved = "dpinger's pid or socket file is not at /var/run/dpinger_<gateway>.pid or .sock while core reads a "
        . 'loss: no member can settle';
    uu_check($t, 'recorded: a recording without core_paths reads as nothing changed',
        uu_try_case(function () use ($dpingerMoved): bool {
            $old = uu_snapshot_recorded(['routes' => [], 'contract_input' => ['core_commands' => ['cron restart']]],
                '/root/r.json')['contract_input'];
            $kept = uu_snapshot_recorded(['routes' => [], 'contract_input' => ['core_commands' => [],
                'core_paths' => [$dpingerMoved]]], '/root/r.json')['contract_input'];
            return $old === ['core_commands' => ['cron restart'], 'core_paths' => []]
                && $kept === ['core_commands' => [], 'core_paths' => [$dpingerMoved]];
        }));

    $r = uu_parse_route_get(uu_snapshot_fixture('route_get_member.txt'));
    uu_check($t, 'route via a member: present, gateway and device as printed, no reject',
        $r === ['present' => true, 'gateway' => '10.2.0.4', 'interface' => 'wg1', 'reject' => false]);
    $r = uu_parse_route_get(uu_snapshot_fixture('route_get_reject.txt'));
    uu_check($t, 'REJECT route (real output): present, no gateway, on lo0, reject',
        $r === ['present' => true, 'gateway' => '', 'interface' => 'lo0', 'reject' => true]);
    uu_check($t, 'the real REJECT route is ours', uu_route_ours($r, []));
    $r = uu_parse_route_get(uu_snapshot_fixture('route_get_absent.txt'));
    uu_check($t, 'not in table: absent', $r['present'] === false && !$r['reject']);
    uu_check($t, 'empty output: absent', uu_parse_route_get('')['present'] === false);
    $absent = ['present' => false, 'gateway' => '', 'interface' => '', 'reject' => false];
    uu_check($t, '(t4) IPv4 not in table, as route(8) prints it: absent',
        uu_parse_route_get("route: writing to routing socket: No such process\n  not in table\n") === $absent);
    uu_check($t, '(t4) IPv6 "route has not been found", as route(8) prints it (real output): absent',
        uu_parse_route_get(uu_snapshot_fixture('route_get_absent6.txt')) === $absent
        && uu_parse_route_get("route: route has not been found\n") === $absent);
    uu_check($t, '(t4) any other route(8) complaint is absent too, never a route',
        uu_parse_route_get("route: bad address: dns.example\n") === $absent);
    $r = uu_parse_route_get(uu_snapshot_fixture('route_get_member6.txt'));
    uu_check($t, '(t4) IPv6 route via a member: present, gateway and device as printed, no reject',
        $r === ['present' => true, 'gateway' => 'fd00::3:2', 'interface' => 'wg3', 'reject' => false]);
    $r = uu_parse_route_get(uu_snapshot_fixture('route_get_reject6.txt'));
    uu_check($t, '(t4) IPv6 REJECT route (real output): present, no gateway, on lo0, reject, and ours',
        $r === ['present' => true, 'gateway' => '', 'interface' => 'lo0', 'reject' => true]
        && uu_route_ours($r, []));
    $r = uu_parse_route_get(uu_snapshot_fixture('route_get_default.txt'));
    uu_check($t, 'the default route (0.0.0.0/0) is not a route of the resolver: absent',
        $r['present'] === false && $r['gateway'] === '' && $r['interface'] === '');
    uu_check($t, 'the default route printed as "default" is absent too',
        uu_parse_route_get(uu_snapshot_fixture('route_get_default_word.txt'))['present'] === false);
    $r = uu_parse_route_get(uu_snapshot_fixture('route_get_connected.txt'));
    uu_check($t, 'a connected network route covering the resolver is not the resolver\'s host route: absent',
        uu_parse_route_get(uu_snapshot_fixture('route_get_connected.txt'))['present'] === false);
    uu_check($t, 'a 0.0.0.0/1 covering route is absent',
        uu_parse_route_get(uu_snapshot_fixture('route_get_covering.txt'))['present'] === false);

    uu_check($t, 'forward: addresses in order',
        uu_parse_forward("192.0.2.53 198.51.100.53 2001:db8::53\n") === ['192.0.2.53', '198.51.100.53', '2001:db8::53']);
    uu_check($t, 'forward: DoT form keeps port and name',
        uu_parse_forward("192.0.2.53@853#dns.example\n") === ['192.0.2.53@853#dns.example']);
    uu_check($t, 'forward: off is the empty list', uu_parse_forward("off\n") === []);
    uu_check($t, 'forward: Unbound 1.26.1\'s real "off (using root hints)" (no root forward) is the empty list',
        uu_parse_forward("off (using root hints)\n") === []);
    uu_check($t, 'forward: other text after off is null', uu_parse_forward("off and on\n") === null);
    uu_check($t, 'forward: an error line is null',
        uu_parse_forward("error: connect: Connection refused for 127.0.0.1 port 8953\n") === null);
    uu_check($t, 'forward: empty output (timeout) is null', uu_parse_forward('') === null && uu_parse_forward("\n") === null);
    uu_check($t, 'forward: text that is not an address list is null', uu_parse_forward("unknown command\n") === null);

    uu_check($t, '(f1) forward: a DoT answer with a port and an authentication name is kept, IPv4 and IPv6',
        uu_parse_forward("192.0.2.53@853#dns.example 2001:db8::53@853#dns.example\n")
        === ['192.0.2.53@853#dns.example', '2001:db8::53@853#dns.example']);
    uu_check($t, '(f1) forward: markup, a space in the name, a non-address and a port longer than five digits are null',
        uu_parse_forward("192.0.2.53#dns<b>\n") === null && uu_parse_forward("192.0.2.53#a b\n") === null
        && uu_parse_forward("999.1.1.1\n") === null && uu_parse_forward("192.0.2.53@99999999\n") === null);
    uu_check($t, '(f1) forward: a value with a trailing LF fails uu_forward_addr_ok(), and so do markup and a bad address',
        uu_try_case(fn (): bool => uu_forward_addr_ok('192.0.2.53@853#dns.example')
            && !uu_forward_addr_ok("192.0.2.53@853#dns.example\n") && !uu_forward_addr_ok("192.0.2.53\n")
            && !uu_forward_addr_ok('192.0.2.53#dns<b>') && !uu_forward_addr_ok('999.1.1.1')
            && !uu_forward_addr_ok('1.2.3')));

    uu_check($t, 'sysctl: 1000', uu_parse_sysctl_int("1000\n") === 1000);
    uu_check($t, 'sysctl: 0 is a value', uu_parse_sysctl_int("0\n") === 0);
    uu_check($t, 'sysctl: empty is null', uu_parse_sysctl_int('') === null && uu_parse_sysctl_int("\n") === null);
    uu_check($t, 'sysctl: not a number is null',
        uu_parse_sysctl_int("sysctl: unknown oid\n") === null && uu_parse_sysctl_int("-5\n") === null);

    uu_check($t, 'ps etimes: pid => seconds, junk skipped',
        uu_parse_ps_etimes("  101  86\n 202 3\nheader\n") === [101 => 86, 202 => 3]);

    $groups = ['name' => 'grp_test', 'trigger' => 'downloss',
               'tiers' => ['1' => ['wg-a'], '2' => ['wg-b', 'wg-c'], '3' => [''], '4' => [''], '5' => ['']]];
    uu_check($t, 'tiers: unused tiers ([""]) dropped, order kept',
        uu_group_tiers($groups) === [['wg-a'], ['wg-b', 'wg-c']]);
    uu_check($t, 'tiers: an empty name inside a tier is dropped, a hole in the numbering closes',
        uu_group_tiers(['tiers' => ['1' => ['wg-a'], '2' => [''], '3' => ['', 'wg-b']]]) === [['wg-a'], ['wg-b']]);
    uu_check($t, 'tiers: tiers listed out of key order sort by key',
        uu_group_tiers(['tiers' => ['2' => ['wg-b'], '1' => ['wg-a']]]) === [['wg-a'], ['wg-b']]);
    uu_check($t, 'tiers: a group without tiers is no tiers', uu_group_tiers(['name' => 'x']) === []);

    uu_check($t, 'hook order: unbound before unboundupstream',
        uu_unbound_sorts_first(['core', 'unbound', 'unboundupstream', 'wireguard']));
    uu_check($t, 'hook order: unboundupstream not listed is a fault',
        !uu_unbound_sorts_first(['core', 'unbound', 'wireguard']));
    uu_check($t, 'hook order: scan order putting unboundupstream first fails',
        !uu_unbound_sorts_first(['unboundupstream', 'unbound']));
    uu_check($t, 'hook order: no unbound plugin fails', !uu_unbound_sorts_first(['core', 'wireguard']));

    $a = uu_test_member();
    $a['next_hop'] = '10.2.0.4';
    $members = ['wg-a' => $a];
    $via = ['present' => true, 'gateway' => '10.2.0.4', 'interface' => 'wg1', 'reject' => false];
    uu_check($t, 'ours: gateway and device of a member', uu_route_ours($via, $members));
    uu_check($t, 'ours: right gateway, wrong device is not ours',
        !uu_route_ours(['interface' => 'wg9'] + $via, $members));
    uu_check($t, 'ours: a gateway no member has is not ours',
        !uu_route_ours(['gateway' => '10.9.9.9'] + $via, $members));
    uu_check($t, 'ours: a REJECT route on lo0 is the block route, whatever the gateway',
        uu_route_ours(['gateway' => '', 'interface' => 'lo0', 'reject' => true] + $via, $members));
    uu_check($t, 'ours: a REJECT route on another device is not ours',
        !uu_route_ours(['gateway' => '', 'interface' => 'wg1', 'reject' => true] + $via, $members));
    uu_check($t, 'ours: a route on lo0 without REJECT is not ours',
        !uu_route_ours(['gateway' => '127.0.0.1', 'interface' => 'lo0'] + $via, $members));
    $records = ['gw-a' => ['monitor' => '2001:DB8:A:0::53'], 'gw-b' => ['monitor' => '10.2.0.1'], 'gw-c' => [],
                'gw-d' => ['monitor' => '']];
    uu_check($t, '(t7) monitor match: the gateways whose monitor is the resolver, compared in canonical form, both families',
        uu_try_case(fn (): bool => uu_resolver_monitors($records, '2001:db8:a::53') === ['gw-a']
            && uu_resolver_monitors($records, '10.2.0.1') === ['gw-b'] && uu_resolver_monitors($records, '') === []
            && uu_resolver_monitors($records, '2001:db8:a::54') === []));
    $adopt = function (string $gateway, string $dev, string $hop, string $if): bool {
        $route = ['present' => true, 'gateway' => $gateway, 'interface' => $dev, 'reject' => false, 'ours' => false];
        $s = ['settings' => ['default' => '192.0.2.1'], 'routes' => ['192.0.2.1' => $route],
              'contract_input' => ['foreign' => ['192.0.2.1']]];
        $r = uu_route_adopt($s, ['192.0.2.1' => ['route' => ['kind' => 'member', 'next_hop' => $hop, 'if' => $if],
                                                 'forwarded' => true, 'released_at' => null]]);
        return $r['routes']['192.0.2.1']['ours'] === true && $r['contract_input']['foreign'] === [];
    };
    uu_check($t, '(t7) adopt: a recorded member route is ours again when route(8) prints the next hop scoped or in '
        . 'another spelling, and not when it is another hop',
        uu_try_case(fn (): bool => $adopt('fe80::1%gif0', 'gif0', 'fe80::1', 'gif0')
            && $adopt('FD00:0::3:2', 'wg3', 'fd00::3:2', 'wg3') && $adopt('10.2.0.4', 'wg1', '10.2.0.4', 'wg1')
            && !$adopt('fe80::2%gif0', 'gif0', 'fe80::1', 'gif0') && !$adopt('fe80::1%gif0', 'gif1', 'fe80::1', 'gif0')));
    $gif = ['next_hop' => 'fe80::1', 'if' => 'gif0'] + $a;
    $viaGif = ['present' => true, 'gateway' => 'fe80::1%gif0', 'interface' => 'gif0', 'reject' => false];
    uu_check($t, '(t7) ours: a link-local gateway printed with its device scope is the member\'s next hop',
        uu_try_case(fn (): bool => uu_route_ours($viaGif, ['wg-gif' => $gif])
            && uu_route_ours(['gateway' => 'fe80::1'] + $viaGif, ['wg-gif' => $gif])
            && !uu_route_ours(['gateway' => 'fe80::2%gif0'] + $viaGif, ['wg-gif' => $gif])
            && !uu_route_ours(['interface' => 'gif1'] + $viaGif, ['wg-gif' => $gif])));
    uu_check($t, '(t7) ours: a gateway written in capitals matches the next hop in its canonical form',
        uu_try_case(fn (): bool => uu_route_ours(['gateway' => 'FD00:0::3:2', 'interface' => 'wg3'] + $via,
            ['wg-a6' => ['next_hop' => 'fd00::3:2', 'if' => 'wg3'] + $a])));
    uu_check($t, 'ours: no route is not ours, and a connected route (no gateway) is not ours',
        !uu_route_ours(['present' => false, 'gateway' => '', 'interface' => '', 'reject' => false], $members)
        && !uu_route_ours(['gateway' => ''] + $via, ['wg-a' => ['next_hop' => ''] + $a]));

    /* the members the renderer gives pass rules: those with an interface */
    $b = uu_test_member();
    $b['name'] = 'wg-b';
    $b['interface'] = 'opt2';
    $b['if'] = 'wg2';
    $c = uu_test_member();
    $c['name'] = 'wg-c';
    $c['interface'] = '';
    $c['if'] = '';
    $ruledA = ['resolver' => '10.2.0.1'] + $a;
    $ruledB = ['resolver' => '10.2.0.1'] + $b;
    uu_check($t, 'ruled members: a member with no resolver gets no pass, so it is not asked for one; each '
        . 'resolver is in its canonical form',
        uu_try_case(fn (): bool => uu_ruled_members(['wg-a' => ['resolver' => '2001:DB8:A:0::53'] + $a,
            'wg-b' => ['resolver' => ''] + $b])
            === [['name' => 'wg-a', 'interface' => 'opt1', 'if' => 'wg1', 'resolver' => '2001:db8:a::53']]));
    $ruled = uu_ruled_members(['wg-a' => $ruledA, 'wg-c' => ['resolver' => '10.2.0.1'] + $c, 'wg-b' => $ruledB]);
    uu_check($t, 'ruled members: name, interface and device of each member with an interface, in order',
        $ruled === [['name' => 'wg-a', 'interface' => 'opt1', 'if' => 'wg1', 'resolver' => '10.2.0.1'],
                    ['name' => 'wg-b', 'interface' => 'opt2', 'if' => 'wg2', 'resolver' => '10.2.0.1']]);

    /* pf observation through a recording pfctl */
    $si = uu_snapshot_fixture('pfctl_si_v.txt');
    $sum = '0x86046332dac3627299e22fb166d0fef2';
    $outputs = ['-si -v' => $si, '-vsr' => uu_pfobserve_vsr12(),
                '-vvsTables' => uu_snapshot_fixture('pfctl_vvsTables.txt'),
                '-t ' . UU_BLOCK_TABLE . ' -T show' => "   10.2.0.1\n"];
    $observe = function (?array $record, bool $listRules, array $outputs) use ($ruled): array {
        $calls = [];
        $pfctl = function (array $args) use (&$calls, $outputs): array {
            $calls[] = implode(' ', $args);
            return ['out' => $outputs[implode(' ', $args)] ?? '', 'err' => "No ALTQ support in kernel\n"];
        };
        $o = uu_pf_observe(UU_RULES_BLOCK, true, $ruled, ['10.2.0.1'], [], '10.2.0.1', $record, 1792400000, $listRules,
            $pfctl);
        return [$o, $calls];
    };
    /* the runner returns stdout and stderr apart: stderr decides a listing's use and never reaches a parser */
    $observe2 = function (?array $record, array $vsr) use ($ruled, $si): array {
        $calls = [];
        $altq = "No ALTQ support in kernel\nALTQ related functions disabled\n";
        $pfctl = function (array $args) use (&$calls, &$vsr, $si, $altq): array {
            $key = implode(' ', $args);
            $calls[] = $key;
            return match ($key) {
                '-si -v' => ['out' => $si, 'err' => $altq],
                '-vsr' => array_shift($vsr) ?? ['out' => '', 'err' => ''],
                '-vvsTables' => ['out' => uu_snapshot_fixture('pfctl_vvsTables.txt'), 'err' => $altq],
                default => ['out' => "   10.2.0.1\n", 'err' => ''],
            };
        };
        return [uu_pf_observe(UU_RULES_BLOCK, true, $ruled, ['10.2.0.1'], [], '10.2.0.1', $record, 1792400000, true,
            $pfctl), $calls];
    };
    $whole = uu_pfobserve_vsr12();
    $half = implode("\n", array_slice(explode("\n", $whole), 0, 8)) . "\n";
    $try = function (callable $case): bool {
        try {
            return (bool)$case();
        } catch (\Throwable) {
            return false;
        }
    };
    uu_check($t, 'observe: a listing pfctl cut short (DIOCGETRULE: Device busy, exit 0, same checksum) is listed '
        . 'again and the whole one recorded',
        $try(function () use ($observe2, $half, $whole): bool {
            [$o, $calls] = $observe2(null, [['out' => $half, 'err' => "pfctl: DIOCGETRULE: Device busy\n"],
                ['out' => $whole, 'err' => "No ALTQ support in kernel\n"]]);
            return count(array_keys($calls, '-vsr', true)) === 2 && $o['rules']['state'] === 'loaded'
                && $o['rules']['record'] !== null && $o['rules']['record']['loaded'] === true;
        }));
    uu_check($t, 'observe: a listing with only the ALTQ notices on stderr is used at once',
        $try(function () use ($observe2, $whole): bool {
            [$o, $calls] = $observe2(null, [['out' => $whole,
                'err' => "No ALTQ support in kernel\nALTQ related functions disabled\n"]]);
            return count(array_keys($calls, '-vsr', true)) === 1 && $o['rules']['state'] === 'loaded'
                && $o['rules']['record'] !== null;
        }));
    /*
     * the runner on a stand-in binary: a pfctl that exits non-zero, or is killed mid-listing, keeps the stdout it
     * printed and gets a "pfctl: exit N" line on stderr, so its listing is unusable; each in a scratch run directory
     */
    uu_check($t, 'runner: a non-zero exit keeps stdout and adds "pfctl: exit 3" to stderr, so a listing is unusable',
        uu_scratch_case(function (string $dir): bool {
            $exit3 = uu_pfctl_run(['-c', 'printf partial; exit 3'], '/bin/sh', $dir);
            return $exit3['out'] === 'partial' && str_contains($exit3['err'], 'pfctl: exit 3')
                && !uu_pf_listing_usable($exit3['err']);
        }));
    uu_check($t, 'runner: a pfctl killed mid-listing makes the listing unusable',
        uu_scratch_case(function (string $dir): bool {
            $killed = uu_pfctl_run(['-c', 'printf partial; kill -9 $$'], '/bin/sh', $dir);
            return $killed['out'] === 'partial' && !uu_pf_listing_usable($killed['err']);
        }));
    uu_check($t, 'runner: exit 0 with only an ALTQ notice on stderr is a usable listing, the streams apart',
        uu_scratch_case(function (string $dir): bool {
            $clean = uu_pfctl_run(['-c', 'printf whole; echo "No ALTQ support in kernel" >&2'], '/bin/sh', $dir);
            return $clean === ['out' => 'whole', 'err' => "No ALTQ support in kernel\n"]
                && uu_pf_listing_usable($clean['err']);
        }));
    /* the stderr file lives in the run directory it is given, never in /tmp; tempnam() falls back
     * to the system temporary directory when that one is unusable, which is refused */
    $stub = function (string $dir): string {
        file_put_contents($dir . '/stub.sh', "#!/bin/sh\nls \"\$1\"\n");
        chmod($dir . '/stub.sh', 0700);
        return $dir . '/stub.sh';
    };
    uu_check($t, '(t1) runner: the stderr file is a uu_pfctl* file in the run directory while pfctl runs, gone after',
        uu_scratch_case(function (string $dir) use ($stub): bool {
            $run = uu_pfctl_run([$dir], $stub($dir), $dir);
            $listed = preg_grep('/^uu_pfctl/', explode("\n", $run['out'])) ?: [];
            return count($listed) === 1 && $run['err'] === '' && (glob($dir . '/uu_pfctl*') ?: []) === [];
        }));
    uu_check($t, '(t2) runner: a run directory that does not exist is "no temporary file for its stderr", and no '
        . 'uu_pfctl file is left in /tmp or the system temporary directory (tempnam()\'s fallback)',
        uu_scratch_case(function (string $dir) use ($stub): bool {
            $temps = fn (): array => array_values(array_unique(array_merge(glob('/tmp/uu_pfctl*') ?: [],
                glob(sys_get_temp_dir() . '/uu_pfctl*') ?: [])));
            $before = $temps();
            $run = uu_pfctl_run([], $stub($dir), '/nonexistent/uu');
            return $run === ['out' => '', 'err' => 'pfctl: no temporary file for its stderr'] && $temps() === $before;
        }));
    /* the plugin's own lines in that listing, and what the result carries besides the check's */
    $own = array_values(preg_grep('/^\S/', explode("\n", uu_pfobserve_vsr12())) ?: []);
    $carried = ['pf_enabled' => true, 'confs' => uu_rule_confs(UU_RULES_BLOCK, $ruled, true, ['10.2.0.1'], [])];
    [$o, $calls] = $observe(null, false, $outputs);
    uu_check($t, 'observe, status (no listing) without a record: verifying; the checksum and the table are read, '
        . 'the ruleset is never listed',
        $o['rules'] === ['state' => 'verifying', 'problems' => [], 'leftovers' => [], 'lines' => null,
            'verified_at' => null, 'record' => null] + $carried
        && $calls === ['-si -v', '-vvsTables', '-t ' . UU_BLOCK_TABLE . ' -T show']);
    uu_check($t, 'observe: the counting table\'s facts and addresses',
        $o['block_table'] === ['table' => ['addresses' => 1, 'references' => 1, 'out_block' => 6],
                               'addresses' => ['10.2.0.1']]);
    $in = uu_rules_inputs(UU_RULES_BLOCK, $ruled, '10.2.0.1');
    $record = ['checksum' => $sum, 'inputs' => $in, 'at' => 1792399000, 'loaded' => true, 'problems' => [],
               'leftovers' => [], 'lines' => $own];
    [$o, $calls] = $observe($record, false, $outputs);
    uu_check($t, 'observe, status with a record of the live checksum: its verdict and time, no listing',
        $o['rules'] === ['state' => 'loaded', 'problems' => [], 'leftovers' => [], 'lines' => $own,
            'verified_at' => 1792399000, 'record' => null] + $carried
        && !in_array('-vsr', $calls, true));
    [$o, $calls] = $observe(null, true, $outputs);
    uu_check($t, 'observe, evaluation without a record: lists once between two checksum reads and returns the record',
        $o['rules'] === ['state' => 'loaded', 'problems' => [], 'leftovers' => [], 'lines' => $own,
            'verified_at' => 1792400000, 'record' => array_replace($record, ['at' => 1792400000])] + $carried
        && array_slice($calls, 0, 3) === ['-si -v', '-vsr', '-si -v']
        && count(array_keys($calls, '-vsr', true)) === 1);
    [$o, $calls] = $observe(['checksum' => '0x1'] + $record, true, $outputs);
    uu_check($t, 'observe, evaluation with a stale record: lists again',
        in_array('-vsr', $calls, true) && $o['rules']['record'] !== null && $o['rules']['record']['checksum'] === $sum);
    [$o, $calls] = $observe($record, true, $outputs);
    uu_check($t, 'observe, evaluation with a record of the live checksum: no listing and nothing to save',
        !in_array('-vsr', $calls, true) && $o['rules']['state'] === 'loaded' && $o['rules']['record'] === null);
    $otherInputs = ['inputs' => uu_rules_inputs(UU_RULES_BLOCK, array_map(
        fn (array $m): array => ['resolver' => '10.2.0.9'] + $m,
        $ruled), '10.2.0.9')] + $record;
    [$o, $calls] = $observe($otherInputs, true, $outputs);
    uu_check($t, 'observe: the live checksum recorded for other inputs (another resolver) lists and records these',
        in_array('-vsr', $calls, true) && $o['rules']['record'] !== null && $o['rules']['record']['inputs'] === $in);
    [$o, $calls] = $observe($otherInputs, false, $outputs);
    uu_check($t, 'observe, status: the live checksum recorded for other inputs reads verifying, no listing',
        $o['rules']['state'] === 'verifying' && !in_array('-vsr', $calls, true));
    [$o, $calls] = $observe(null, true, ['-vvsTables' => ''] + $outputs);
    uu_check($t, 'observe: no table listed, so its addresses are not asked for',
        $o['block_table'] === ['table' => null, 'addresses' => []]
        && !in_array('-t ' . UU_BLOCK_TABLE . ' -T show', $calls, true));
    [$o, $calls] = $observe(null, true, ['-si -v' => ''] + $outputs);
    uu_check($t, 'observe: pf status unreadable is missing, named, and nothing is listed',
        $o['rules'] === ['state' => 'missing', 'problems' => ['pf status unreadable'], 'leftovers' => [],
            'lines' => null, 'verified_at' => null, 'record' => null, 'pf_enabled' => null] + $carried
        && !in_array('-vsr', $calls, true));

    /* the rules as the snapshot keeps them, from the settings, the group, the records, the state and what pf answers */
    $rulesOf = function (array $settings, array $over = []) use ($ruledA, $ruledB, $outputs): array {
        $calls = [];
        $listing = $over['listing'] ?? uu_pfobserve_vsr12();
        $outputs = ['-vsr' => $listing, '-si -v' => $over['si'] ?? $outputs['-si -v']] + $outputs;
        $r = uu_rules_snapshot($settings + ['enabled' => true, 'dry_run' => false, 'default' => '10.2.0.1',
                'rules_mode' => UU_RULES_BLOCK, 'saved_at' => null], $over['found'] ?? true,
            ['wg-a' => $ruledA, 'wg-b' => $ruledB],
            ['wg-a' => ['interface' => 'opt1', 'if' => 'wg1', 'gateway' => '10.2.0.5'],
             'wg-old' => ['interface' => 'opt9', 'if' => 'wg9', 'gateway' => '192.0.2.2']] + ($over['records'] ?? []),
            $over['state'] ?? uu_state_new(), $over['record'] ?? null, 1792400000, $over['list'] ?? true,
            function (array $args) use (&$calls, $outputs): array {
                $calls[] = implode(' ', $args);
                return ['out' => $outputs[implode(' ', $args)] ?? '', 'err' => ''];
            });
        return $r + ['lists' => count(array_keys($calls, '-vsr', true))];
    };
    $log = ['rules_mode' => UU_RULES_LOG];
    $blocks = implode("\n", preg_grep('/^block/', explode("\n", uu_pfobserve_vsr12())) ?: []) . "\n";
    uu_check($t, 'rules: in block with everything in pf, the rows, the summary, the confs and the contract\'s input',
        uu_try_case(function () use ($rulesOf, $ruled): bool {
            $r = $rulesOf([]);
            return array_column($r['rules']['rows'], 'state') === ['pass', 'pass', 'blocking', 'blocking']
                && $r['rules']['summary'] === 'blocking' && $r['rules']['pf_enabled'] === true
                && $r['rules']['confs'] === uu_rule_confs(UU_RULES_BLOCK, $ruled, true, ['10.2.0.1'], [])
                && array_keys($r['rules']) === ['state', 'problems', 'leftovers', 'lines', 'verified_at', 'record',
                    'pf_enabled', 'confs', 'rows', 'summary', 'monitors']
                && $r['contract'] === ['state' => 'loaded', 'problems' => [], 'leftovers' => [],
                    'mode' => UU_RULES_BLOCK, 'grace' => false, 'live' => true, 'blocks_left' => false]
                && $r['block_table']['addresses'] === ['10.2.0.1'];
        }));
    uu_check($t, 'rules: a status call never lists, in any mode, with a record, without one, or with one that has '
        . 'notes',
        uu_try_case(function () use ($rulesOf): bool {
            foreach ([UU_RULES_BLOCK, UU_RULES_LOG, UU_RULES_OFF] as $mode) {
                $bare = $rulesOf(['rules_mode' => $mode], ['list' => false]);
                $record = $rulesOf(['rules_mode' => $mode])['rules']['record'];
                $known = $rulesOf(['rules_mode' => $mode], ['list' => false, 'record' => $record]);
                if ($bare['lists'] !== 0 || $bare['rules']['summary'] !== 'verifying'
                    || $bare['rules']['lines'] !== null
                    || $known['lists'] !== 0 || $known['rules']['lines'] === null
                    || $known['rules']['summary'] === 'verifying') {
                    return false;
                }
            }
            return true;
        }));
    uu_check($t, 'rules: in log with the blocks of before in pf: the leftovers, one listing for any number of '
        . 'evaluations',
        uu_try_case(function () use ($rulesOf, $log, $blocks): bool {
            $listing = uu_pfobserve_vsr_log() . $blocks;
            $first = $rulesOf($log, ['listing' => $listing]);
            $next = $rulesOf($log, ['listing' => $listing, 'record' => $first['rules']['record']]);
            $left = ['still in pf: a block to <' . UU_BLOCK_TABLE . '>', 'still in pf: a block to 10.2.0.1'];
            return $first['lists'] === 1 && $next['lists'] === 0 && $first['rules']['leftovers'] === $left
                && $next['contract'] === ['state' => 'missing', 'problems' => [], 'leftovers' => $left,
                    'mode' => UU_RULES_LOG, 'grace' => false, 'live' => true, 'blocks_left' => true]
                && $first['rules']['summary'] === 'leftover' && $next['rules']['summary'] === 'leftover';
        }));
    uu_check($t, 'rules: in log and off with the blocks of before in pf and packet filtering off: the leftovers are '
        . 'named, and the contract is told of no old block, as it stops nothing',
        uu_try_case(function () use ($rulesOf, $blocks): bool {
            $listings = [UU_RULES_LOG => uu_pfobserve_vsr_log() . $blocks, UU_RULES_OFF => $blocks];
            foreach ($listings as $mode => $listing) {
                foreach (['Enabled' => true, 'Disabled' => false] as $status => $stops) {
                    $r = $rulesOf(['rules_mode' => $mode], ['listing' => $listing,
                        'si' => "Status: $status for 1 days 02:03:04\nChecksum: 0x00112233445566778899aabbccddeeff\n"]);
                    if (count($r['rules']['leftovers']) !== 2 || $r['contract']['blocks_left'] !== $stops
                        || $r['rules']['summary'] !== ($stops ? 'leftover' : 'pf_off')) {
                        return false;
                    }
                }
            }
            return true;
        }));
    uu_check($t, 'rules: the mode was saved and the filter has not reloaded: an evaluation lists once on the unchanged '
        . 'checksum, and log and off say that the blocks are still there',
        uu_try_case(function () use ($rulesOf): bool {
            $record = $rulesOf([])['rules']['record'];
            foreach ([UU_RULES_LOG, UU_RULES_OFF] as $mode) {
                $r = $rulesOf(['rules_mode' => $mode], ['record' => $record]);
                $again = $rulesOf(['rules_mode' => $mode], ['record' => $r['rules']['record']]);
                if ($r['lists'] !== 1 || $r['rules']['summary'] !== 'leftover' || $again['lists'] !== 0) {
                    return false;
                }
            }
            return true;
        }));
    uu_check($t, 'rules: in log after a changed resolver, the old address\'s log-only rule is found through the '
        . 'record of before, and is no block',
        uu_try_case(function () use ($rulesOf, $log): bool {
            $old = 'match out log inet from any to 192.0.2.1 label "' . uu_label_log('192.0.2.1') . '"';
            $record = ['checksum' => '0x1', 'inputs' => 'x', 'at' => 1, 'loaded' => true, 'problems' => [],
                       'leftovers' => [], 'lines' => [$old]];
            $r = $rulesOf($log, ['listing' => uu_pfobserve_vsr_log() . $old . "\n", 'record' => $record]);
            return $r['rules']['leftovers'] === ['still in pf: a log-only rule to 192.0.2.1']
                && $r['rules']['summary'] === 'stale' && in_array($old, $r['rules']['record']['lines'], true)
                && $r['contract']['blocks_left'] === false;
        }));
    uu_check($t, 'rules: the plugin was turned off and the filter has not reloaded: a status says that its blocks are '
        . 'still there; without a verdict it says only that the plugin is off',
        uu_try_case(function () use ($rulesOf): bool {
            $record = $rulesOf([])['rules']['record'];
            $off = $rulesOf(['enabled' => false], ['list' => false, 'record' => $record]);
            $gone = $rulesOf([], ['found' => false, 'list' => false, 'record' => $record]);
            $bare = $rulesOf(['enabled' => false], ['list' => false]);
            return $off['rules']['confs'] === [] && $off['rules']['summary'] === 'leftover'
                && $off['contract']['live'] === false && $gone['rules']['summary'] === 'leftover'
                && $bare['rules']['summary'] === 'disabled';
        }));
    uu_check($t, 'rules: in log, a record made while nothing was rendered is judged again by its lines: the missing '
        . 'rules are named, without a listing',
        uu_try_case(function () use ($rulesOf, $log): bool {
            $off = $rulesOf(['enabled' => false] + $log, ['listing' => '']);
            $on = $rulesOf($log, ['listing' => '', 'record' => $off['rules']['record']]);
            return $off['rules']['state'] === 'loaded' && $off['rules']['problems'] === [] && $on['lists'] === 0
                && $on['rules']['state'] === 'missing' && $on['rules']['record'] === null
                && $on['rules']['problems'] === ['no pass rule for wg-a (opt1)', 'no pass rule for wg-b (opt2)',
                    'log rule for 10.2.0.1 missing'] && $on['rules']['summary'] === 'pending';
        }));
    uu_check($t, 'rules: monitors are the gateways whose pings the blocks would stop, member or not: none with '
        . 'monitoring off, none that is disabled, and none outside log, with the plugin off or without a group',
        uu_try_case(function () use ($rulesOf, $log): bool {
            $gw = fn (array $over): array => $over + ['interface' => 'opt7', 'if' => 'wg7', 'gateway' => '192.0.2.7',
                'monitor' => '10.2.0.1', 'monitor_disable' => '0'];
            $over = ['records' => ['wg-x' => $gw([]), 'wg-quiet' => $gw(['monitor_disable' => '1']),
                'wg-off' => $gw(['disabled' => '1']), 'wg-on' => $gw(['disabled' => '0']),
                'wg-else' => $gw(['monitor' => '192.0.2.1']), 'wg-none' => $gw(['monitor' => ''])]];
            $of = fn (array $settings, array $more = []): array
                => $rulesOf($settings, $more + $over)['rules']['monitors'];
            return $of($log) === [['gateway' => 'wg-x', 'address' => '10.2.0.1'],
                    ['gateway' => 'wg-on', 'address' => '10.2.0.1']]
                && $of($log + ['dry_run' => true]) === $of($log) && $of($log, ['list' => false]) === $of($log)
                && $of([]) === [] && $of(['rules_mode' => UU_RULES_OFF]) === []
                && $of($log + ['enabled' => false]) === [] && $of($log, ['found' => false]) === [];
        }));
    $fpState = uu_state_new();
    $fpState['addresses']['192.0.2.1'] = ['route' => ['kind' => 'member', 'next_hop' => '192.0.2.2', 'if' => 'wg9'],
        'forwarded' => false, 'released_at' => null];
    $fpLines = function (string $last): string {
        $lines = [];
        foreach (['tcp', 'udp'] as $proto) {
            $lines[] = "pass out quick on wg9 inet proto {$proto} from (wg9) to 192.0.2.1 port = domain flags any keep "
                . 'state (if-bound) label "' . uu_label_footprint_pass('opt9', '192.0.2.1') . '"';
        }
        return implode("\n", [...$lines, $last]) . "\n";
    };
    uu_check($t, 'rules: a footprint\'s rules are rows on its route\'s interface and no leftover while the state '
        . 'records it, in block and in log; once it does not, they are, still of their kind and on that interface',
        uu_try_case(function () use ($rulesOf, $log, $fpState, $fpLines): bool {
            $blockLine = 'block drop out log quick inet from any to 192.0.2.1 label "' . uu_label_footprint() . '"';
            $logLine = 'match out log inet from any to 192.0.2.1 label "' . uu_label_footprint_log('192.0.2.1') . '"';
            $listing = uu_pfobserve_vsr_log() . $fpLines($logLine);
            $block = $rulesOf([], ['state' => $fpState, 'listing' => uu_pfobserve_vsr12() . $fpLines($blockLine)]);
            $logged = $rulesOf($log, ['state' => $fpState, 'listing' => $listing]);
            $cleared = $rulesOf($log, ['listing' => $listing, 'record' => $logged['rules']['record']]);
            $fpRows = fn (array $r): array => array_values(array_filter($r['rules']['rows'],
                fn (array $row): bool => str_starts_with($row['kind'], 'footprint')));
            return array_column($fpRows($block), 'state', 'kind') === ['footprint_pass' => 'pass',
                    'footprint_block' => 'blocking'] && $fpRows($block)[0]['interface'] === 'opt9'
                && $block['rules']['leftovers'] === [] && $block['rules']['summary'] === 'blocking'
                && array_column($fpRows($logged), 'state', 'kind') === ['footprint_pass' => 'pass',
                    'footprint_log' => 'log'] && $logged['rules']['state'] === 'loaded'
                && $logged['rules']['summary'] === 'log' && $cleared['lists'] === 0
                && $cleared['rules']['leftovers'] === ['still in pf: a pass to 192.0.2.1',
                    'still in pf: a log-only rule to 192.0.2.1'] && $cleared['rules']['summary'] === 'stale'
                && array_map(fn (array $row): array => [$row['kind'], $row['interface'], $row['state']],
                    array_slice($cleared['rules']['rows'], 3)) === [['footprint_pass', 'opt9', 'leftover'],
                        ['footprint_log', '', 'leftover']];
        }));
    /* core's Util::getRealInterface(): an interface with 6rd or 6to4 has its IPv6 on a device of its own */
    uu_check($t, 'rules: an IPv6 footprint on an interface whose IPv6 has a device of its own: its pass is judged '
        . 'on its route\'s device, not on that of the interface\'s IPv4 gateway',
        uu_try_case(function () use ($rulesOf): bool {
            $address = '2001:db8:9::53';
            $st = uu_state_new();
            $st['addresses'][$address] = ['route' => ['kind' => 'member', 'next_hop' => 'fd00::9:2',
                'if' => 'opt9_stf'], 'forwarded' => false, 'released_at' => null];
            $lines = ["block drop out log quick inet6 from any to {$address} label \"" . uu_label_footprint() . '"'];
            foreach (['tcp', 'udp'] as $proto) {
                $lines[] = "pass out quick on opt9_stf inet6 proto {$proto} from (opt9_stf) to {$address} port = "
                    . 'domain flags any keep state (if-bound) label "'
                    . uu_label_footprint_pass('opt9', $address) . '"';
            }
            $r = $rulesOf(['enabled' => false], ['state' => $st, 'listing' => implode("\n", $lines) . "\n",
                'records' => ['wg-old6' => ['interface' => 'opt9', 'if' => 'opt9_stf', 'gateway' => 'fd00::9:2']]]);
            return array_column($r['rules']['rows'], 'state', 'kind') === ['footprint_pass' => 'pass',
                    'footprint_block' => 'blocking'] && $r['rules']['rows'][0]['interface'] === 'opt9';
        }));
    uu_check($t, 'rules: only a footprint is rendered while the plugin is off',
        uu_try_case(function () use ($rulesOf, $fpState): bool {
            $line = 'block drop out log quick inet from any to 192.0.2.1 label "' . uu_label_footprint() . '"';
            $r = $rulesOf(['enabled' => false], ['state' => $fpState, 'listing' => $line . "\n"]);
            return array_column($r['rules']['rows'], 'state', 'kind') === ['footprint_pass' => 'pending',
                    'footprint_block' => 'blocking'] && $r['rules']['summary'] === 'footprint';
        }));
    uu_check($t, 'rules: pf switched off is read from its status; pf not readable is no verdict and no claim',
        uu_try_case(function () use ($rulesOf, $si): bool {
            $off = $rulesOf([], ['si' => str_replace('Status: Enabled', 'Status: Disabled', $si)]);
            $none = $rulesOf([], ['si' => '']);
            return $off['rules']['pf_enabled'] === false && $off['rules']['summary'] === 'pf_off'
                && $off['rules']['state'] === 'loaded' && $none['rules']['pf_enabled'] === null
                && $none['rules']['lines'] === null && $none['rules']['summary'] === 'unknown'
                && array_column($none['rules']['rows'], 'state') === array_fill(0, 4, 'unknown');
        }));
    uu_check($t, 'rules: the contract is told of the grace from the state\'s mode and the time of the save, and '
        . 'whether the plugin is live',
        uu_try_case(function () use ($rulesOf): bool {
            $was = fn (?string $mode): array => ['state' => ['rules_mode' => $mode] + uu_state_new()];
            $saved = ['saved_at' => 1792400000 - 10];
            return $rulesOf($saved, $was(UU_RULES_LOG))['contract']['grace'] === true
                && $rulesOf($saved, $was(UU_RULES_BLOCK))['contract']['grace'] === false
                && $rulesOf($saved, $was(null))['contract']['grace'] === false
                && $rulesOf(['saved_at' => 1792400000 - 60], $was(UU_RULES_LOG))['contract']['grace'] === false
                && $rulesOf($saved + ['rules_mode' => UU_RULES_LOG], $was(UU_RULES_OFF))['contract']['grace'] === false
                && $rulesOf(['dry_run' => true])['contract']['live'] === false;
        }));

    $good = ['resolver' => '192.0.2.1', 'rows' => [], 'failback_delay' => '120',
             'group_uuid' => '0b6a7f9e-5c1d-4e0a-9d2b-3f8a1c4e5d60', 'fallback' => '1', 'fail_closed' => '',
             'fail_closed_networks' => ''];
    $clean = fn (array $over): array => uu_settings_clean($over + $good);
    $one = function (array $over, string $key, string|int $want) use ($clean): bool {
        $r = $clean($over);
        return $r['settings'][$key] === $want && count($r['problems']) === 1;
    };
    uu_check($t, 'settings: uu_in_static completes a bare network from its parsed family',
        uu_try_case(fn (): bool => uu_in_static('2001:db8::50', '2001:DB8::0050')
            && uu_in_static('2001:db8::50', '2001:DB8::/64') && uu_in_static('192.0.2.1', '192.0.2.1')
            && uu_in_static('192.0.2.1', '192.0.2.0/24') && !uu_in_static('192.0.2.1', '2001:db8::/32')
            && !uu_in_static('2001:db8::50', '192.0.2.0/24') && !uu_in_static('192.0.2.1', '::ffff:192.0.2.1')
            && !uu_in_static('192.0.2.1', 'bogus') && !uu_in_static('192.0.2.1', '192.0.2.0/33')));
    uu_check($t, 'settings: a network\'s prefix bound comes from its parsed family',
        uu_try_case(function () use ($clean): bool {
            $r = $clean(['fail_closed_networks' => '2001:DB8::0050/128,192.0.2.0/24,192.0.2.0/33,2001:db8::/129']);
            return $r['settings']['fail_closed_networks'] === ['192.0.2.0/24', '2001:db8::50/128']
                && $r['problems'] === ['settings: fail-closed network 192.0.2.0/33 is not a network; ignored',
                                       'settings: fail-closed network 2001:db8::/129 is not a network; ignored'];
        }));
    uu_check($t, 'settings: a network\'s length is read as one to three digits, leading zeros included',
        uu_try_case(function () use ($clean): bool {
            $r = $clean(['fail_closed_networks' => '192.0.2.0/024,2001:db8::/064,198.51.100.0/0024']);
            return $r['settings']['fail_closed_networks'] === ['192.0.2.0/24', '2001:db8::/64']
                && $r['problems'] === ['settings: fail-closed network 198.51.100.0/0024 is not a network; ignored'];
        }));
    uu_check($t, 'settings: fail-closed lists cleaned',
        uu_try_case(fn (): bool => $clean(['fail_closed' => 'opt3,opt1,opt3'])['settings']['fail_closed']
                === ['opt1', 'opt3']
            && $clean(['fail_closed_networks' => '2001:DB8::/48,192.0.2.0/24'])['settings']['fail_closed_networks']
                === ['192.0.2.0/24', '2001:db8::/48']));
    uu_check($t, 'settings: an unparseable network is dropped with a problem line',
        uu_try_case(function () use ($clean): bool {
            $r = $clean(['fail_closed_networks' => 'bogus,192.0.2.0/24']);
            return $r['settings']['fail_closed_networks'] === ['192.0.2.0/24']
                && $r['problems'] === ['settings: fail-closed network bogus is not a network; ignored'];
        }));
    uu_check($t, 'settings: fallback "0" is false',
        uu_try_case(fn (): bool => $clean(['fallback' => '0'])['settings']['fallback'] === false
            && $clean(['fallback' => '1'])['settings']['fallback'] === true));
    /* each settings_clean case runs inside uu_try_case(), so on a version without it each fails on its own */
    uu_check($t, 'settings_clean: the defaults pass unchanged with no problem',
        uu_try_case(fn (): bool => uu_settings_clean($good) === ['settings' => [
            'default' => '192.0.2.1', 'rows' => [], 'failback_delay' => 120,
            'group_uuid' => '0b6a7f9e-5c1d-4e0a-9d2b-3f8a1c4e5d60', 'fallback' => true, 'fail_closed' => [],
            'fail_closed_networks' => []], 'problems' => []]));
    uu_check($t, 'settings_clean: a resolver with a prefix length or a host name is unset, one problem each',
        uu_try_case(fn (): bool => $one(['resolver' => '192.0.2.1/32'], 'default', '')
            && $one(['resolver' => 'resolver.example'], 'default', '')
            && $one(['resolver' => '::ffff:192.0.2.1'], 'default', '')));
    uu_check($t, '(t10) settings_clean: an IPv6 resolver is kept in its canonical form with no problem',
        uu_try_case(fn (): bool => $clean(['resolver' => '2001:DB8::53'])['settings']['default'] === '2001:db8::53'
            && $clean(['resolver' => '2001:DB8::53'])['problems'] === []
            && $clean(['resolver' => '2001:DB8:A:0::53'])['settings']['default'] === '2001:db8:a::53'
            && $clean(['resolver' => '192.0.2.1'])['problems'] === []));
    uu_check($t, '(t10) settings_clean: a link-local resolver is unset with one problem naming link-local, and a '
        . 'value that is no address says so',
        uu_try_case(function () use ($clean, $one): bool {
            $linkLocal = $clean(['resolver' => 'fe80::1']);
            $text = $clean(['resolver' => 'dns.example']);
            return $one(['resolver' => 'fe80::1'], 'default', '')
                && $linkLocal['problems'] === ['settings: the resolver is link-local; evaluating as unset']
                && $text['problems'] === ['settings: the resolver is not an IPv4 or IPv6 address; evaluating as unset']
                && $clean(['resolver' => '224.0.0.1'])['problems']
                    === ['settings: the resolver is multicast; evaluating as unset']
                && $clean(['resolver' => '::1'])['problems']
                    === ['settings: the resolver is loopback; evaluating as unset']
                && $clean(['resolver' => '0.0.0.0'])['problems']
                    === ['settings: the resolver is unspecified; evaluating as unset'];
        }));
    uu_check($t, 'settings_clean: failback_delay is clamped to 60..UU_FAILBACK_DELAY_MAX, one problem each',
        uu_try_case(fn (): bool => $one(['failback_delay' => '10'], 'failback_delay', 60)
            && $one(['failback_delay' => '99999'], 'failback_delay', UU_FAILBACK_DELAY_MAX)));
    uu_check($t, 'settings_clean: a group id that is not a UUID is none, one problem',
        uu_try_case(fn (): bool => $one(['group_uuid' => 'not-a-uuid'], 'group_uuid', '')));
    uu_check($t, 'settings_clean: an empty group id (none chosen) is not a problem',
        uu_try_case(fn (): bool => $clean(['group_uuid' => ''])['problems'] === []));
    uu_check($t,
        'settings_clean: a failback_delay that is not digits is the default 120, one problem, value not quoted',
        uu_try_case(fn (): bool => $one(['failback_delay' => '120abc'], 'failback_delay', 120)
            && $one(['failback_delay' => '1e2'], 'failback_delay', 120)
            && $one(['failback_delay' => ''], 'failback_delay', 120)
            && $one(['failback_delay' => '-5'], 'failback_delay', 120)
            && !str_contains(implode(' ', $clean(['failback_delay' => '120abc'])['problems']), '120abc')));
    uu_check($t, 'settings_clean: a trailing newline never passes the group id mask',
        uu_try_case(fn (): bool => $one(['group_uuid' => "0b6a7f9e-5c1d-4e0a-9d2b-3f8a1c4e5d60\n"], 'group_uuid', '')));
    uu_check($t, 'settings_clean: no problem quotes the value',
        uu_try_case(function () use ($clean): bool {
            $r = $clean(['resolver' => 'secret.example']);
            return count($r['problems']) === 1 && !str_contains(implode(' ', $r['problems']), 'secret');
        }));

    uu_check($t, '(g11) adopt per address: the Default\'s route and a row\'s address, each matching its record and '
        . 'explained by no member, are both the plugin\'s; foreign empties; each is adopted only by its own record',
        uu_try_case(function (): bool {
            $viaWg1 = ['present' => true, 'gateway' => '10.2.0.2', 'interface' => 'wg1', 'reject' => false,
                       'ours' => false];
            $viaWg4 = ['present' => true, 'gateway' => 'fd00::4:2', 'interface' => 'wg4', 'reject' => false,
                       'ours' => false];
            $s = ['settings' => ['default' => '10.2.0.1'],
                  'routes' => ['10.2.0.1' => $viaWg1, '2001:db8:b::53' => $viaWg4],
                  'contract_input' => ['foreign' => ['10.2.0.1', '2001:db8:b::53']]];
            $map = ['10.2.0.1' => ['route' => ['kind' => 'member', 'next_hop' => '10.2.0.2', 'if' => 'wg1'],
                                   'forwarded' => true, 'released_at' => null],
                    '2001:db8:b::53' => ['route' => ['kind' => 'member', 'next_hop' => 'fd00::4:2', 'if' => 'wg4'],
                                         'forwarded' => false, 'released_at' => null]];
            $both = uu_route_adopt($s, $map);
            $rowOnly = uu_route_adopt($s, ['2001:db8:b::53' => $map['2001:db8:b::53']]);
            return $both['routes']['10.2.0.1']['ours'] && $both['routes']['2001:db8:b::53']['ours']
                && $both['contract_input']['foreign'] === []
                && $rowOnly['routes']['2001:db8:b::53']['ours']
                && !$rowOnly['routes']['10.2.0.1']['ours'] && $rowOnly['contract_input']['foreign'] === ['10.2.0.1'];
        }));

    // The per-member rows, cleaned as the Default is.
    $gwA = '0b6a7f9e-5c1d-4e0a-9d2b-3f8a1c4e5d6a';
    $gwB = '0b6a7f9e-5c1d-4e0a-9d2b-3f8a1c4e5d6b';
    $badRow = 'settings: a per-member resolver row is not a gateway id and an IPv4 or IPv6 address; ignored';
    uu_check($t, 'settings_clean: the rows keyed by gateway id, each address canonical, the Default beside them',
        uu_try_case(function () use ($clean, $gwA, $gwB): bool {
            $r = $clean(['resolver' => '2001:DB8:A:0::53', 'rows' => [
                ['gateway' => $gwA, 'address' => '2001:0DB8:B::0053'], ['gateway' => $gwB, 'address' => '192.0.2.9']]]);
            return $r['problems'] === [] && $r['settings']['default'] === '2001:db8:a::53'
                && !array_key_exists('resolver', $r['settings'])
                && $r['settings']['rows'] === [$gwA => '2001:db8:b::53', $gwB => '192.0.2.9'];
        }));
    uu_check($t, 'settings_clean: a row whose gateway is no id, or whose address is no address or one the model '
        . 'refuses, is dropped with one problem each, the value never quoted',
        uu_try_case(function () use ($clean, $gwA, $badRow): bool {
            $r = $clean(['rows' => [['gateway' => 'wg-secret', 'address' => '192.0.2.9'],
                ['gateway' => $gwA, 'address' => 'secret.example'], ['gateway' => $gwA, 'address' => 'fe80::1'],
                ['gateway' => $gwA, 'address' => '192.0.2.0/24'], ['gateway' => '', 'address' => '192.0.2.9']]]);
            return $r['settings']['rows'] === [] && $r['problems'] === array_fill(0, 5, $badRow)
                && !str_contains(implode(' ', $r['problems']), 'secret');
        }));
    uu_check($t, 'settings_clean: a second row for one gateway is dropped with its problem, the first kept; a bad row '
        . 'before it does not count as the first',
        uu_try_case(function () use ($clean, $gwA, $badRow): bool {
            $r = $clean(['rows' => [['gateway' => $gwA, 'address' => 'nonsense'],
                ['gateway' => $gwA, 'address' => '192.0.2.9'], ['gateway' => $gwA, 'address' => '192.0.2.10']]]);
            return $r['settings']['rows'] === [$gwA => '192.0.2.9'] && $r['problems'] === [$badRow,
                'settings: two per-member resolver rows name one gateway; the second is ignored'];
        }));

    // A recording made before 1.4 is refused by name; this version's passes through.
    uu_check($t, '(p17) recorded: a recording with a route and no routes (made before 1.4) is refused, naming it',
        uu_try_case(function (): bool {
            try {
                uu_snapshot_recorded(['route' => ['present' => false], 'contract_input' => ['core_commands' => []]],
                    '/root/old.json');
            } catch (\RuntimeException $e) {
                return $e->getMessage() === '/root/old.json was recorded before 1.4: record it again';
            }
            return false;
        }));
    uu_check($t, '(p17) recorded: a recording with routes passes through unchanged',
        uu_try_case(function (): bool {
            $rec = ['routes' => [], 'route_flags' => ['10.2.0.1' => ['UP', 'HOST']],
                    'contract_input' => ['core_commands' => ['cron restart'], 'core_paths' => []]];
            $read = uu_snapshot_recorded($rec, '/root/new.json');
            return array_slice($read, 0, 3) === $rec
                && array_keys($read) === [...array_keys($rec), 'upgrade', 'view'];
        }));
    uu_check($t, 'recorded: an earlier 1.4 recording with no route_flags gains none read, right after routes',
        uu_try_case(function (): bool {
            $rec = ['now' => 10000, 'routes' => ['10.2.0.1' => ['present' => false]], 'fib_sync_ms' => 1000,
                    'contract_input' => ['core_commands' => []]];
            $read = uu_snapshot_recorded($rec, '/root/earlier.json');
            return array_keys($read) === ['now', 'routes', 'route_flags', 'fib_sync_ms', 'contract_input', 'upgrade',
                    'view']
                && $read['route_flags'] === [] && $read['routes'] === $rec['routes'];
        }));

    uu_check($t, 'recorded: the settings of a recording made before 1.9 read as rules that block, the time of the save '
        . 'not known; later ones are as recorded',
        uu_try_case(function (): bool {
            $old = ['enabled' => true, 'dry_run' => false, 'group' => 'g'];
            $now = $old + ['rules_mode' => 'log', 'saved_at' => 1792400000];
            $read = fn (array $settings): array => uu_snapshot_recorded(['settings' => $settings, 'routes' => []],
                '/root/rec.json')['settings'];
            return $read($old) === $old + ['rules_mode' => 'block', 'saved_at' => null] && $read($now) === $now;
        }));

    uu_check($t, 'recorded: the rules of a recording made before 1.9 read as block, with no grace, no leftovers, no '
        . 'lines and no confs, so nothing is claimed; later ones are as recorded',
        uu_try_case(function (): bool {
            $check = ['state' => 'loaded', 'problems' => [], 'verified_at' => 1792399000, 'record' => null];
            $of = fn (array $rules, array $input, bool $dry): array => uu_snapshot_recorded(['routes' => [],
                'settings' => ['enabled' => true, 'dry_run' => $dry], 'rules' => $rules,
                'contract_input' => ['rules' => $input]], '/root/rec.json');
            $old = $of($check, ['state' => 'loaded', 'problems' => []], false);
            $dry = $of($check, ['state' => 'loaded', 'problems' => []], true);
            $rules = ['leftovers' => ['x'], 'lines' => ['y'], 'pf_enabled' => true, 'confs' => [['label' => 'z']],
                      'rows' => [], 'summary' => 'log',
                      'monitors' => [['gateway' => 'wg-x', 'address' => '10.2.0.1']]] + $check;
            $input = ['leftovers' => ['x'], 'mode' => 'log', 'grace' => true, 'live' => false, 'blocks_left' => true]
                + $check;
            $now = $of($rules, $input, false);
            return $old['rules'] === $check + ['leftovers' => [], 'lines' => null, 'pf_enabled' => null, 'confs' => [],
                    'rows' => [], 'summary' => 'unknown', 'monitors' => []]
                && $old['contract_input']['rules'] === ['state' => 'loaded', 'problems' => [], 'leftovers' => [],
                    'mode' => 'block', 'grace' => false, 'live' => true, 'blocks_left' => false]
                && $dry['contract_input']['rules']['live'] === false
                && $now['rules'] === $rules && $now['contract_input']['rules'] === $input;
        }));

    /* the interfaces' names, from a configuration's own XML */
    uu_check($t, 'interface names: the description as it was typed, entities decoded; the key in upper case without '
        . 'one; none for a configuration with no interfaces',
        uu_try_case(function (): bool {
            $of = fn (string $xml): array => uu_interface_names(new \SimpleXMLElement($xml));
            return $of('<opnsense><interfaces><wan><if>em0</if><descr>WAN</descr></wan><lan><if>em1</if><descr/></lan>'
                    . '<opt14><if>wg1</if><descr>Bob\'s &quot;B&quot; &lt;&amp; co&gt; ' . "\u{e9}" . '</descr></opt14>'
                    . '<opt15><if>wg2</if></opt15><opt16><if>wg3</if><descr>0</descr></opt16></interfaces></opnsense>')
                    === ['wan' => 'WAN', 'lan' => 'LAN', 'opt14' => "Bob's \"B\" <& co> \u{e9}", 'opt15' => 'OPT15',
                        'opt16' => '0']
                && $of('<opnsense><interfaces/></opnsense>') === [] && $of('<opnsense/>') === [];
        }));

    /* the fail-closed view the snapshot reads */
    $viewSettings = fn (array $over = []): array => $over + ['fallback' => true, 'fail_closed' => ['lan'],
        'fail_closed_networks' => []];
    $viewDetails = fn (): array => ['details' => ['igc1' => [
        'ipv4' => [['ipaddr' => '192.0.2.1', 'subnetbits' => 24]], 'ipv6' => []]], 'devices' => ['lan' => 'igc1']];
    $noFile = fn (string $path): array => ['text' => null, 'problem' => null];
    $zonesReply = "localhost. transparent\n127.in-addr.arpa. nodefault\n. refuse\n";
    $dataReply = "host.example. 3600 IN A 192.0.2.9\n";
    $recorder = function (array $replies): array {
        $calls = new ArrayObject();
        $uc = function (array $args) use ($calls, $replies): ?string {
            $calls[] = implode(' ', $args);
            return $replies[$args[0]] ?? null;
        };
        return [$uc, $calls];
    };

    [$uc, $calls] = $recorder([]);
    $v = uu_view_snapshot($viewSettings(['fail_closed' => []]), true, $uc, $viewDetails, "server:\n", $noFile);
    uu_check($t, 'snapshot: an empty set with no file reads nothing',
        $v['loaded'] === 'skipped' && $calls->getArrayCopy() === [] && $v['scope'] === 'none' && $v['nets'] === []
        && $v['file'] === null && $v['copy'] === null && $v['zones'] === null && $v['data'] === null
        && $v['view_zones'] === [] && $v['view_data'] === []);

    [$uc, $calls] = $recorder(['view_list_local_zones' => "no view with name: unboundupstream\n"]);
    $v = uu_view_snapshot($viewSettings(), false, $uc, $viewDetails, "server:\n", $noFile);
    uu_check($t, 'snapshot: no view with name is absent',
        $v['loaded'] === 'absent' && $calls->getArrayCopy() === ['view_list_local_zones unboundupstream']
        && $v['nets'] === ['192.0.2.0/24'] && $v['scope'] === 'selected' && $v['view_zones'] === []);

    [$uc, $calls] = $recorder(['view_list_local_zones' => "error unknown command 'view_list_local_zones'\n"]);
    $v = uu_view_snapshot($viewSettings(), false, $uc, $viewDetails, null, $noFile);
    uu_check($t, 'snapshot: error unknown command is unsupported',
        $v['loaded'] === 'unsupported' && $v['acl'] === null && $v['copy'] === null);

    [$uc, $calls] = $recorder([]);
    $v = uu_view_snapshot($viewSettings(), true, $uc, $viewDetails, null, $noFile);
    uu_check($t, 'snapshot: silence is silent and lists nothing more',
        $v['loaded'] === 'silent' && $calls->getArrayCopy() === ['view_list_local_zones unboundupstream']
        && $v['zones'] === null);

    $unreadable = [];
    foreach ([['view_list_local_zones' => "error failed\n"],
              ['view_list_local_zones' => "a reply of three words\n"],
              ['view_list_local_zones' => $zonesReply, 'view_list_local_data' => "nas.example. 3600\n"]] as $replies) {
        [$uc, $calls] = $recorder($replies + ['list_local_zones' => "localhost. transparent\n"]);
        $v = uu_view_snapshot($viewSettings(), true, $uc, $viewDetails, null, $noFile);
        $unreadable[] = [$v['loaded'], count($calls), $v['zones'], $v['view_zones']];
    }
    [$uc, $calls] = $recorder(['view_list_local_zones' => $zonesReply]);
    $v = uu_view_snapshot($viewSettings(), true, $uc, $viewDetails, null, $noFile);
    uu_check($t, 'snapshot: a reply of no known shape is unreadable, not silent, and lists nothing more; no answer to '
        . 'the data list is silent',
        $unreadable === [['unreadable', 1, null, []], ['unreadable', 1, null, []], ['unreadable', 2, null, []]]
        && $v['loaded'] === 'silent' && count($calls) === 2);

    [$uc, $calls] = $recorder(['view_list_local_zones' => $zonesReply, 'view_list_local_data' => $dataReply]);
    $v = uu_view_snapshot($viewSettings(), false, $uc, $viewDetails, null, $noFile);
    uu_check($t, 'snapshot: zones false never lists',
        $v['loaded'] === 'zones' && $calls->getArrayCopy() === ['view_list_local_zones unboundupstream',
            'view_list_local_data unboundupstream'] && $v['zones'] === null && $v['data'] === null
        && $v['view_zones'] === ['localhost.' => 'transparent', '127.in-addr.arpa.' => 'nodefault', '.' => 'refuse']
        && $v['view_data'] === ['host.example. 3600 IN A 192.0.2.9']);

    [$uc, $calls] = $recorder(['view_list_local_zones' => $zonesReply, 'view_list_local_data' => $dataReply,
        'list_local_zones' => "localhost. transparent\n127.in-addr.arpa. nodefault\n",
        'list_forwards' => ". IN forward 192.0.2.53\n", 'list_stubs' => "\n",
        'list_local_data' => "nas.example. 3600 IN A 192.0.2.8\n"]);
    $v = uu_view_snapshot($viewSettings(), true, $uc, $viewDetails, null, $noFile);
    uu_check($t, 'snapshot: zones true reads the daemon lists too',
        $v['loaded'] === 'zones' && count($calls) === 6 && $v['data'] === ['nas.example. 3600 IN A 192.0.2.8']
        && $v['zones'] === ['127.in-addr.arpa.' => 'nodefault', 'localhost.' => 'transparent']);

    [$uc, $calls] = $recorder([]);
    $v = uu_view_snapshot($viewSettings(), true, $uc, $viewDetails, null, $noFile, false);
    uu_check($t, "snapshot: Unbound's pid not alive reads no view",
        $v['loaded'] === 'skipped' && $calls->getArrayCopy() === [] && $v['nets'] === ['192.0.2.0/24']);

    [$uc, $calls] = $recorder(['view_list_local_zones' => "no view with name: unboundupstream\n"]);
    $fileCopy = "server:\n    access-control: 0.0.0.0/0 allow\n    access-control: ::/0 allow\n"
        . UU_VIEW_BEGIN . "\nserver:\n" . UU_VIEW_END . "\n";
    $withFile = fn (string $path): array => ['text' => $path === UU_VIEW_FILE ? "rendered\n" : null,
        'problem' => null];
    $v = uu_view_snapshot($viewSettings(['fail_closed' => []]), false, $uc, $viewDetails, $fileCopy, $withFile);
    uu_check($t, 'snapshot: a file or copy on disk reads the view with an empty set; core\'s ACL and the copy are kept',
        $v['loaded'] === 'absent' && $v['file'] === "rendered\n" && $v['copy'] === UU_VIEW_BEGIN . "\nserver:\n"
            . UU_VIEW_END . "\n"
        && $v['acl'] === ['nodes' => [['net' => '0.0.0.0/0', 'action' => 'allow'],
            ['net' => '::/0', 'action' => 'allow']], 'foreign' => []]);

    $tooLarge = fn (string $path): array => $path === UU_VIEW_FILE ? ['text' => null, 'problem' => 'larger than 1 MiB']
        : ['text' => null, 'problem' => null];
    $results = [];
    foreach (['too large' => $tooLarge, 'missing' => $noFile, 'readable' => $withFile] as $what => $reader) {
        [$uc, $calls] = $recorder(['view_list_local_zones' => "no view with name: unboundupstream\n"]);
        $v = uu_view_snapshot($viewSettings(['fail_closed' => []]), false, $uc, $viewDetails, "server:\n", $reader);
        $results[$what] = [$v['file'], $v['file_present'], $v['loaded']];
    }
    uu_check($t, 'snapshot: a view file that cannot be read is still on disk: it has no text, counts as present, and '
        . 'the view is read with an empty set',
        $results === ['too large' => [null, true, 'absent'], 'missing' => [null, false, 'skipped'],
            'readable' => ["rendered\n", true, 'absent']]);

    $waitState = [
        'settings' => ['enabled' => true], 'stop' => null,
        'unbound' => ['enabled' => true, 'pid_alive' => true, 'control_ok' => false, 'live_root' => null],
        'view' => ['scope' => 'selected', 'nets' => ['192.0.2.0/24'], 'notes' => [], 'acl' => null, 'zones' => null,
            'data' => null, 'loaded' => 'silent', 'view_zones' => [], 'view_data' => [], 'file' => null,
            'copy' => null, 'file_present' => false]];
    [$uc, $calls] = $recorder(['view_list_local_zones' => $zonesReply, 'view_list_local_data' => $dataReply,
        'list_local_zones' => "localhost. transparent\n127.in-addr.arpa. nodefault\n",
        'list_forwards' => "\n", 'list_stubs' => "\n", 'list_local_data' => "\n"]);
    $answers = [null, null, ['192.0.2.53']];
    $liveRoot = function () use (&$answers): ?array {
        return array_shift($answers);
    };
    $w = uu_wait_control($waitState, 'fallback', $liveRoot, $uc, function (): void {
    });
    uu_check($t, 'snapshot: a channel that answers after the wait reads the view',
        $w['unbound']['control_ok'] && $w['view']['loaded'] === 'zones' && $w['view']['data'] === []
        && $w['view']['view_zones']['.'] === 'refuse' && count($calls) === 6);

    [$uc, $calls] = $recorder([]);
    $answers = [null, null, ['192.0.2.53']];
    $skipped = $waitState;
    $skipped['view']['loaded'] = 'skipped';
    $w = uu_wait_control($skipped, 'fallback', $liveRoot, $uc, function (): void {
    });
    uu_check($t, 'snapshot: a recovered channel with no view to read runs no view command',
        $w['unbound']['control_ok'] && $w['view']['loaded'] === 'skipped' && $calls->getArrayCopy() === []);

    $converted = uu_snapshot_recorded(['routes' => [], 'contract_input' => ['core_commands' => []]], '/root/r.json');
    uu_check($t, 'recorded: a 1.4 recording gains upgrade false and a skipped view with scope none, last',
        $converted['upgrade'] === false && $converted['view']['loaded'] === 'skipped'
        && $converted['view']['scope'] === 'none' && array_slice(array_keys($converted), -2) === ['upgrade', 'view']);

    /* the core paths the snapshot reads: dpinger's files count as moved only when no member with a loss has both */
    $coreConf = "server:\npidfile: /var/run/unbound.pid\n";
    $member = fn (string $loss, bool $pid, bool $sock): array => ['loss' => $loss, 'pid' => $pid, 'sock' => $sock];
    uu_check($t, 'paths: dpinger files missing beside a live loss on every member is drift',
        uu_try_case(fn (): bool => uu_core_paths_changed(['wg-a' => $member('0.0 %', false, true),
                'wg-b' => $member('5.0 %', true, false)], $coreConf) === [$dpingerMoved]
            && uu_core_paths_changed(['wg-a' => $member('0.0 %', false, false)], $coreConf) === [$dpingerMoved]
            && uu_core_paths_changed(['wg-a' => $member('100.0 %', false, false), 'wg-b' => $member('~', true, true)],
                $coreConf) === [$dpingerMoved]));
    uu_check($t, 'paths: one member without its files beside a member with them is no drift',
        uu_try_case(fn (): bool => uu_core_paths_changed(['wg-a' => $member('0.0 %', false, false),
                'wg-b' => $member('0.0 %', true, true)], $coreConf) === []
            && uu_core_paths_changed(['wg-a' => $member('0.0 %', true, true),
                'wg-b' => $member('0.0 %', true, false)], $coreConf) === []));
    uu_check($t, 'paths: no member with a loss is no drift',
        uu_try_case(fn (): bool => uu_core_paths_changed([], $coreConf) === []
            && uu_core_paths_changed(['wg-a' => $member('~', false, false), 'wg-b' => $member('', false, false)],
                $coreConf) === []));
    $pidfileMoved = fn (string $value): string => "Unbound's pidfile is $value in unbound.conf, not "
        . '/var/run/unbound.pid: Unbound reads as not running';
    uu_check($t, 'paths: a pidfile other than /var/run/unbound.pid is drift, as is none; an unreadable configuration '
        . 'is not judged',
        uu_try_case(fn (): bool => uu_core_paths_changed([], "server:\npidfile: /var/unbound/unbound.pid\n")
                === [$pidfileMoved('/var/unbound/unbound.pid')]
            && uu_core_paths_changed([], "server:\n") === [$pidfileMoved('unset')]
            && uu_core_paths_changed([], "pidfile: /var/run/unbound.pid\npidfile: \"\"\n") === [$pidfileMoved('unset')]
            && uu_core_paths_changed([], null) === []
            && uu_core_paths_changed(['wg-a' => $member('0.0 %', false, false)], "server:\n")
                === [$dpingerMoved, $pidfileMoved('unset')]
            && uu_core_paths_changed(['wg-a' => $member('0.0 %', false, false)], null) === [$dpingerMoved]));

    return uu_tally_report('snapshot', $t);
});
