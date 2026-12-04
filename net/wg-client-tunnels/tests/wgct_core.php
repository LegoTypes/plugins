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
 *
 * What the library gets from core's own classes, run against the core that is there: the models it reads instead of
 * the raw configuration, and the pf lines core makes of a clamp, of the log-only rules and of outbound NAT rules; and,
 * where there is a pf, that freshness finds every rule in the form pfctl prints it (pfctl -n: nothing is loaded). Reads only; it needs core's
 * tree and its configuration (the disposable test VM, or a container with both staged), so it is no part of `tunnel.php --selftest`.
 *
 * Usage: php wgct_core.php /path/to/scripts
 */

declare(strict_types=1);

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';
require_once rtrim((string)($argv[1] ?? ''), '/') . '/lib/writer.php';

$t = ['fail' => 0, 'total' => 0];
$raw = simplexml_load_file('/conf/config.xml');
if ($raw === false) {
    echo "[FAIL] core: /conf/config.xml cannot be read\n";
    exit(1);
}

$configured = [];
foreach ($raw->xpath('/opnsense/ifgroups/ifgroupentry/ifname') ?: [] as $name) {
    $configured[] = (string)$name;
}
$names = wgct_ifgroup_names();
wgct_check($t, 'core: the interface group names are the configured groups and core\'s built-in openvpn, enc0 and wireguard',
    array_diff($configured, $names) === [] && array_diff(['openvpn', 'enc0', 'wireguard'], $names) === []
    && count($names) === count($configured) + 3);
$enabled = $raw->xpath('/opnsense/OPNsense/wireguard/general/enabled') ?: [];
wgct_check($t, 'core: WireGuard\'s enable flag reads as the configuration holds it',
    wgct_wireguard_enabled() === ($enabled !== [] && (string)$enabled[0] === '1'));

/* a clamp rule through core's own rule class, as a filter reload builds it: wg1 is opt11's device, opt12 has none */
$map = ['opt11' => ['if' => 'wg1', 'descr' => 'TUNA'], 'lan' => ['if' => 'igc0', 'descr' => 'LAN']];
/* the groups, as wireguard.inc and pf.inc register them: the key and the device are the group's name */
foreach (['wireguard', 'TUNGRP', 'OTHERGRP'] as $group) {
    $map[$group] = ['if' => $group, 'descr' => $group, 'virtual' => true, 'type' => 'group'];
}
$gateways = [];
$clamp = function (string $opt, string $family, int $mss) use (&$map, &$gateways): array {
    $conf = wgct_clamp_rules([['interface' => $opt, 'family' => $family, 'max_mss' => $mss]])[0];
    return [(string)new \OPNsense\Firewall\FilterRule($map, $gateways, $conf), $conf];
};
[$line4, $conf4] = $clamp('opt11', 'inet', 1336);
[$line6, $conf6] = $clamp('opt11', 'inet6', 1316);
wgct_check($t, 'core: renders a clamp as one match rule on the tunnel device, with its scrub, label and description',
    $line4 === "match on wg1 inet proto tcp from {any} to {any} scrub ( max-mss 1336 ) label \"{$conf4['label']}\" # {$conf4['descr']}\n"
    && $line6 === "match on wg1 inet6 proto tcp from {any} to {any} scrub ( max-mss 1316 ) label \"{$conf6['label']}\" # {$conf6['descr']}\n");
[$none] = $clamp('opt12', 'inet', 1336);
wgct_check($t, 'core: comments out a clamp on an interface it does not map, as a disabled one is: no such rule may be wanted',
    $none !== '' && preg_match('/^(?!#)./m', $none) === 0);

/* the log-only rules of a tunnel on opt11, bound to opt1: the same lines as the block rules', but for match and quick */
$map['opt1'] = ['if' => 'igc2', 'descr' => 'WANA'];
$lines = function (array $rules) use (&$map, &$gateways): array {
    $out = [];
    foreach ($rules as $conf) {
        $out[] = (string)new \OPNsense\Firewall\FilterRule($map, $gateways, $conf);
    }
    return $out;
};
$entry = ['tunnel' => 'i-a', 'name' => 'tun_a', 'type' => 'wan_pins', 'interface' => 'opt1', 'family' => 'inet',
    'endpoints' => ['198.51.100.10']];
$log = wgct_log_rules([['type' => 'inner_source', 'interface' => 'opt11', 'family' => 'inet46', 'endpoints' => []] + $entry, $entry,
    ['interface' => ''] + $entry]);
$end = fn (int $i): string => "label \"{$log[$i]['label']}\" # {$log[$i]['descr']}\n";
wgct_check($t, 'core: renders the log-only rules as match out log, without quick, on what the block rules are on',
    $lines($log) === [
        'match out log on wg1 inet from {!(wg1)} to {any} ' . $end(0) . 'match out log on wg1 inet6 from {!(wg1)} to {any} ' . $end(0),
        'match out log on  ! igc2 inet proto udp from {any} to {198.51.100.10} ' . $end(1),
        'match out log inet proto udp from {any} to {198.51.100.10} ' . $end(2),
    ]);
$blocks = wgct_pin_rules(['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']],
    ['wan_if' => '', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []]);
$conditions = fn (array $text): array => array_map(
    fn (string $l): string => (string)preg_replace(['/^(match out log|block out log quick) /m', '/ label "[^\n]*$/m'], '', $l), $text);
[$logInner, $logWan, $logAnywhere] = $conditions($lines($log));
wgct_check($t, 'core: a log-only rule\'s line matches what its block rule\'s line does',
    $conditions($lines($blocks)) === [$logWan, $logAnywhere, $logInner]);

/* outbound NAT through core's own rule class and model, as a filter reload builds it: a rule has a row exactly when core
 * makes a line of it that is no comment, and the row says what the line does: nat or no nat, on the same device and for
 * the same IP version. A line without a version is for both, unless the addresses in it are of one ($literal) */
$natXml = new \SimpleXMLElement('<opnsense><nat><outbound><mode>hybrid</mode></outbound></nat></opnsense>');
$lineOf = fn (array $conf): string => trim((string)new \OPNsense\Firewall\SNatRule($map, $conf));
$agree = function (string $line, array $rows, ?string $literal = null): bool {
    if (preg_match('/^#/m', $line) === 1) {
        return $rows === [];
    }
    return preg_match('/^(no )?nat on wg1 (inet6? )?from /', $line, $m) === 1 && count($rows) === 1 && $rows[0]['loaded']
        && $rows[0]['nonat'] === (($m[1] ?? '') !== '')
        && $rows[0]['ipprotocol'] === (trim($m[2] ?? '') ?: ($literal ?? 'inet46'));
};
$legacyConf = fn (\SimpleXMLElement $rule): array => \OPNsense\Core\Config::getInstance()->toArray(null, $rule);
$legacyXml = fn (string $rule): \SimpleXMLElement => new \SimpleXMLElement(
    "<opnsense><nat><outbound><mode>hybrid</mode><rule><interface>opt11</interface>{$rule}</rule></outbound></nat></opnsense>");
$any = '<source><any>1</any></source><destination><any>1</any></destination>';
$wrong = [];
foreach ([$any => null, "{$any}<ipprotocol/>" => null, "{$any}<ipprotocol>inet</ipprotocol>" => null, "{$any}<ipprotocol>inet6</ipprotocol>" => null,
    "{$any}<disabled>1</disabled>" => null, "{$any}<disabled/>" => null, "{$any}<disabled>0</disabled>" => null,
    "{$any}<nonat>1</nonat>" => null, "{$any}<nonat/>" => null, "{$any}<nonat>0</nonat>" => null,
    "{$any}<nonat>1</nonat><target>192.0.2.2</target>" => null,
    '<source><network>lan</network></source><destination><any>1</any></destination>' => null,
    '<source><network>192.0.2.0/24</network></source><destination><any>1</any></destination>' => 'inet',
    '<source><network>2001:db8:5::/64</network></source><destination><any>1</any></destination>' => 'inet6',
    '<source><network>lan</network></source><destination><address>2001:db8::7</address></destination>' => 'inet6',
    "{$any}<target>192.0.2.2</target>" => 'inet',
    "{$any}<target>other-subnet</target><targetip>2001:db8::8</targetip><targetip_subnet>125</targetip_subnet>" => 'inet6'] as $rule => $literal) {
    $root = $legacyXml($rule);
    $line = $lineOf($legacyConf($root->nat->outbound->rule));
    if (!$agree($line, wgct_nat_rows($root, [], null)['rows'], $literal)) {
        $wrong[] = "{$rule}: {$line}";
    }
}
wgct_check($t, 'core: a legacy Outbound rule has a row exactly when core loads it, for the IP version of its line', $wrong === []);

/* a Source NAT rule in the model, and as the snapshot reads it. One model for every case, emptied in between: loading it
 * asks configd, and waits for it where there is none */
$snat = (new \OPNsense\Firewall\Filter())->snatrules->rule;
$fill = function (array $rules) use ($snat): void {
    foreach (array_keys(iterator_to_array($snat->iterateItems())) as $uuid) {
        $snat->del($uuid);
    }
    foreach ($rules as $uuid => $fields) {
        $snat->Add(is_string($uuid) ? $uuid : null)->setNodes($fields + ['interface' => 'opt11', 'source_net' => 'any']);
    }
};
$natFields = ['interface', 'ipprotocol', 'enabled', 'nonat', 'source_net', 'source_not', 'source_port', 'destination_net',
    'destination_not', 'destination_port', 'protocol', 'tagged', 'sequence'];
$asRead = function (iterable $nodes) use ($natFields): array {
    $rules = [];
    foreach ($nodes as $uuid => $node) {
        foreach ($natFields as $field) {
            $rules[$uuid][$field] = $node->$field->getValue();
        }
    }
    return $rules;
};
$stored = [];
foreach ([[], ['ipprotocol' => 'inet6'], ['enabled' => '0'], ['nonat' => '1'], ['nonat' => '1', 'ipprotocol' => 'inet6']] as $fields) {
    $fill([$fields]);
    $line = $lineOf($snat->sortedBy(['sequence'])[0]->serialize());
    if (!$agree($line, wgct_nat_rows($natXml, $asRead($snat->iterateItems()), null)['rows'])) {
        $stored[] = json_encode($fields) . ": {$line}";
    }
}
wgct_check($t, 'core: a Source NAT rule has a row exactly when core loads it, for the IP version of its line', $stored === []);

/* the order: core sorts the Source NAT rules by sequence, and those of one sequence by uuid. Then the first line that
 * takes a LAN's traffic decides, as in pf, and the plugin's verdict has to be the same */
$sequences = [];
foreach (['a0000000-0000-4000-8000-000000000001' => '100', '10000000-0000-4000-8000-000000000002' => '100',
    '9b000000-0000-4000-8000-000000000003' => '100', '1e500000-0000-4000-8000-000000000004' => '100',
    '00900000-0000-4000-8000-000000000005' => '100', '0a000000-0000-4000-8000-000000000006' => '1000',
    'ff000000-0000-4000-8000-000000000007' => '20', '00000000-0000-4000-8000-000000000008' => '999999',
    '20000000-0000-4000-8000-000000000009' => '9'] as $uuid => $sequence) {
    $sequences[$uuid] = ['sequence' => $sequence];
}
for ($i = 0; $i < 40; $i++) {
    $sequences[] = ['sequence' => (string)(100 * ($i % 3 + 1))];
}
$fill($sequences);
$cores = array_map(fn ($node): string => $node->getAttributes()['uuid'], $snat->sortedBy(['sequence']));
wgct_check($t, 'core: the Source NAT rules are in core\'s order, those of one sequence included',
    function_exists('wgct_source_nat_order')
    && count($cores) === 49 && array_map('strval', array_keys(wgct_source_nat_order($asRead($snat->iterateItems())))) === $cores);

$new = $snat->Add();
$new->setNodes(['interface' => 'opt11', 'source_net' => 'lan']);
$last = $snat->sortedBy(['sequence'])[49] ?? null;
wgct_check($t, 'core: a Source NAT rule added without a sequence, as Create and Edit add one, comes after all others',
    $last !== null && $last->getAttributes()['uuid'] === $new->getAttributes()['uuid']);

$automatic = ['pf' => ['opt11' => ['lan' => 'LAN networks', '127.0.0.0/8' => '127.0.0.0/8']]];
$legacyLan = '<source><network>lan</network></source><destination><any>1</any></destination><ipprotocol>inet</ipprotocol>';
$noNat = ['nonat' => '1', 'source_net' => 'any'];
$fromLan = ['source_net' => 'lan'];
$groupsOf = function_exists('wgct_groups_of') ? wgct_groups_of(['TUNGRP' => ['opt11'], 'OTHERGRP' => ['opt12']], 'opt11') : [];
$order = [];
/* description => [Source NAT rules by sequence, legacy rule or '', with the automatic rules] */
foreach ([
    'everything, then automatic (no nat decides)' => [[100 => $noNat], '', true],
    'everything, then Source NAT' => [[100 => $noNat, 200 => $fromLan], '', false],
    'Source NAT, then everything' => [[200 => $noNat, 100 => $fromLan], '', false],
    'everything, then legacy' => [[100 => $noNat], $legacyLan, false],
    'legacy everything, then automatic' => [[], "{$any}<nonat>1</nonat>", true],
    'legacy everything after Source NAT' => [[100 => $fromLan], "{$any}<nonat>1</nonat>", true],
    'the same source, then Source NAT' => [[100 => ['nonat' => '1'] + $fromLan, 200 => $fromLan], '', false],
    'the same source, then automatic' => [[100 => ['nonat' => '1'] + $fromLan], '', true],
    'disabled everything, then automatic' => [[100 => ['enabled' => '0'] + $noNat], '', true],
    'IPv6 everything, then automatic' => [[100 => ['ipprotocol' => 'inet6'] + $noNat], '', true],
    'negated any, then Source NAT' => [[100 => ['source_not' => '1', 'destination_not' => '1'] + $noNat, 200 => $fromLan], '', false],
    'TCP alone, then Source NAT' => [[100 => ['protocol' => 'TCP'] + $noNat, 200 => $fromLan], '', false],
    'one destination, then Source NAT' => [[100 => ['destination_net' => '192.0.2.0/24'] + $noNat, 200 => $fromLan], '', false],
    'one tag, then Source NAT' => [[100 => ['tagged' => 'voip'] + $noNat, 200 => $fromLan], '', false],
    'everything on wireguard, then automatic' => [[100 => ['interface' => 'wireguard'] + $noNat], '', true],
    'everything on wireguard, then Source NAT' => [[100 => ['interface' => 'wireguard'] + $noNat, 200 => $fromLan], '', false],
    'Source NAT, then everything on wireguard' => [[200 => ['interface' => 'wireguard'] + $noNat, 100 => $fromLan], '', false],
    'everything on a group with the tunnel, then Source NAT' => [[100 => ['interface' => 'TUNGRP'] + $noNat, 200 => $fromLan], '', false],
    'everything on a group without the tunnel, then Source NAT' => [[100 => ['interface' => 'OTHERGRP'] + $noNat, 200 => $fromLan], '', false],
    'TCP alone on wireguard, then Source NAT' => [[100 => ['interface' => 'wireguard', 'protocol' => 'TCP'] + $noNat, 200 => $fromLan], '', false],
] as $desc => [$rules, $legacyRule, $withAutomatic]) {
    $fill(array_map(fn (int $sequence, array $fields): array => $fields + ['sequence' => (string)$sequence], array_keys($rules), $rules));
    $root = $legacyRule === '' ? $natXml : $legacyXml($legacyRule);
    /* core's priorities: 50 the Source NAT rules (pf.inc), 100 the legacy ones, 200 the automatic ones (filter.inc) */
    $natLines = array_map(fn ($node): string => $lineOf($node->serialize()), $snat->sortedBy(['sequence']));
    if ($legacyRule !== '') {
        $natLines[] = $lineOf($legacyConf($root->nat->outbound->rule));
    }
    foreach ($withAutomatic ? array_keys($automatic['pf']['opt11']) : [] as $network) {
        $natLines[] = $lineOf(['destination' => ['any' => true], 'interface' => 'opt11', 'ipprotocol' => 'inet', 'source' => ['network' => $network]]);
    }
    /* the first line for IPv4 from the LAN to anywhere, in any protocol, on the tunnel's device or a group that has it */
    $first = array_values(preg_grep('/^(no )?nat on (wg1|wireguard|TUNGRP) (inet )?from (any|\(igc0:network\)) to any( ->|$)/', $natLines))[0] ?? 'no nat';
    $read = wgct_nat_rows($root, $asRead($snat->iterateItems()), $withAutomatic ? $automatic : null);
    $verdict = wgct_nat_on($read['rows'], 'opt11', $groupsOf, [])['loaded']['inet'] !== [];
    if ($verdict !== str_starts_with($first, 'nat ')) {
        $order[] = "{$desc}: the plugin says " . ($verdict ? 'covered' : 'not covered') . "\n      |   " . implode("\n      |   ", $natLines);
    }
}
wgct_check($t, 'core: a LAN\'s traffic is covered exactly when the first of core\'s lines that takes it is a nat line', $order === []);
foreach (array_merge($wrong, $stored, $order) as $line) {
    echo "      | {$line}\n";
}

/* a rule freshness never finds would be asked for again and again: several endpoints of each IP version, in other
 * notations than pf's, in both forms, with the rules that have none */
if (is_executable('/sbin/pfctl')) {
    $wan = ['inet' => array_map(fn (int $i): string => "198.51.100.{$i}", range(1, 12)),
        'inet6' => ['2001:db8:0:0::10', '2001:DB8:0:0:0:0:0:AB', '2001:0db8:0000::00cd', '2001:db8:0:1:1:1:1:1']];
    $set = ['wan' => [], 'inner' => ['opt11'], 'log' => [['type' => 'inner_source', 'interface' => 'opt11', 'family' => 'inet46',
        'endpoints' => []] + $entry]];
    foreach ($wan as $family => $endpoints) {
        $set['wan'][] = ['wan_if' => 'opt1', 'family' => $family, 'endpoints' => $endpoints];
        $set['wan'][] = ['wan_if' => '', 'family' => $family, 'endpoints' => $endpoints];
        $set['log'][] = ['family' => $family, 'endpoints' => $endpoints] + $entry;
    }
    $rules = wgct_rules($set, [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336]]);
    $file = (string)tempnam('/tmp', 'wgct-core.');
    file_put_contents($file, implode('', $lines($rules)));
    $run = wgct_pfctl_run(['-n', '-v', '-f', $file]);
    unlink($file);
    $one = fn (string $line): bool => wgct_missing_labels(array_diff($run['lines'], [$line]), $rules) === 1;
    $pinLines = array_filter($run['lines'], fn (string $line): bool => str_contains($line, ' proto udp '));
    $ok = $run['rc'] === 0 && count($pinLines) === 3 * (12 + 4) && wgct_missing_labels($run['lines'], $rules) === 0
        && array_filter($pinLines, fn (string $line): bool => !$one($line)) === [];
    wgct_check($t, 'core: freshness finds every rule as pf prints it, and misses one when any endpoint\'s line is gone', $ok);
    if (!$ok) {
        echo "      | pfctl exit {$run['rc']}, missing " . wgct_missing_labels($run['lines'], $rules) . ' of ' . count($rules) . "\n      | "
            . implode("\n      | ", array_merge($run['lines'], explode("\n", trim($run['err'])))) . "\n";
    }
}

printf("core: %d/%d passed\n", $t['total'] - $t['fail'], $t['total']);
exit($t['fail'] === 0 ? 0 : 1);
