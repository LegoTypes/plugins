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
 * Edit: the request check, the outbound NAT
 * as Edit sees it, the dialog's prefill and the planner. All pure. The
 * planner compares the requested values with the derived record and returns
 * only the differences, the apply mode they need (none < filter < peer < routes <
 * tunnel) raised to an apply still pending, or why it cannot proceed. A
 * replacement config's private and
 * preshared keys never reach this file: the planner sees the config's public
 * parts, our public key, and whether its preshared key equals the stored one.
 */

require_once __DIR__ . '/tunnels.php';
require_once __DIR__ . '/refs.php';
require_once __DIR__ . '/wgconf.php';
require_once __DIR__ . '/actions.php';
require_once __DIR__ . '/apply.php';
require_once __DIR__ . '/selftest.php';

/* the Edit request's keys: the API form's edit.<key> and the CLI's JSON (which adds uuid) */
const WGCT_EDIT_FIELDS = ['config', 'peer_label', 'wan', 'monitor', 'monitor6', 'mtu', 'ipv6', 'unique', 'nat4', 'nat6'];

/**
 * The typed Edit request. $raw is a form/JSON boundary, so every value is
 * type-checked here. An absent or null key keeps the tunnel's current value
 * (the CLI sends only what changes; the API form sends every field); an empty
 * wan keeps it too (an unbound tunnel's dialog offers none). A present
 * nat4/nat6 is the full wanted list, as a list of strings or a comma list;
 * empty means no sources. Pure.
 *
 * @param array  $raw  keys of WGCT_EDIT_FIELDS
 * @param string $uuid the managed instance
 * @return array{errors: array<string, string>, req: array{uuid: string, peer_label: ?string, wan: ?string, monitor: ?string, monitor6: ?string, mtu: ?int, ipv6: ?bool, unique: ?bool, nat: array{inet: ?list<string>, inet6: ?list<string>}}, text: string}
 */
function wgct_edit_request(#[\SensitiveParameter] array $raw, string $uuid): array {
    $errors = [];
    $given = fn (string $key): bool => ($raw[$key] ?? null) !== null;
    $str = function (string $key) use ($raw): string {
        $v = $raw[$key] ?? '';
        return is_string($v) ? trim($v) : '';
    };
    $list = function (string $key) use ($raw, &$errors): array {
        $v = $raw[$key];
        if (is_string($v)) {
            return array_values(array_unique(wgct_split_csv($v)));
        }
        if (!is_array($v)) {
            $errors[$key] = 'a list of interfaces and aliases';
            return [];
        }
        $out = [];
        foreach ($v as $item) {
            if (!is_string($item)) {
                $errors[$key] = 'a list of interfaces and aliases';
                return [];
            }
            if (trim($item) !== '') {
                $out[] = trim($item);
            }
        }
        return array_values(array_unique($out));
    };

    $wan = null;
    if ($given('wan')) {
        if (!is_string($raw['wan'])) {
            $errors['wan'] = 'a gateway name';
        } elseif ($str('wan') !== '') {
            $wan = $str('wan');
        }
    }
    /* the peer label's value is judged by the planner (wgct_peer_label_error()); '' is unchanged, as the GUI sends it for a tunnel with none */
    $peerLabel = null;
    if ($given('peer_label')) {
        if (!is_string($raw['peer_label'])) {
            $errors['peer_label'] = 'the peer label as text';
        } elseif ($str('peer_label') !== '') {
            $peerLabel = $str('peer_label');
        }
    }
    /* the monitor's and MTU's values are judged by the planner, and only when they differ from the
     * tunnel's (the GUI sends every field, an unchanged odd value included) */
    $monitor = null;
    if ($given('monitor')) {
        if (!is_string($raw['monitor'])) {
            $errors['monitor'] = 'an IPv4 address';
        } else {
            $monitor = $str('monitor');
        }
    }
    /* the IPv6 monitor: '' is unchanged too, since the GUI sends it empty for a tunnel with none */
    $monitor6 = null;
    if ($given('monitor6')) {
        if (!is_string($raw['monitor6'])) {
            $errors['monitor6'] = 'an IPv6 address';
        } elseif ($str('monitor6') !== '') {
            $monitor6 = $str('monitor6');
        }
    }
    $mtu = null;
    if ($given('mtu')) {
        $m = $raw['mtu'];
        if (is_int($m)) {
            $mtu = $m;
        } elseif (is_string($m) && ctype_digit(trim($m))) {
            $mtu = (int)trim($m);
        } else {
            $errors['mtu'] = is_string($m) && trim($m) === '' ? 'measure or enter the MTU' : 'a whole number';
        }
    }
    $flags = [];
    foreach (['ipv6', 'unique'] as $key) {
        [$valid, $value] = wgct_request_flag($raw[$key] ?? null);
        if (!$valid) {
            $errors[$key] = 'true or false (1 or 0), or leave it out to keep it';
        }
        $flags[$key] = $value;
    }
    if ($given('config') && !is_string($raw['config'])) {
        $errors['config'] = 'the wg-quick text';
    }
    $nat = ['inet' => $given('nat4') ? $list('nat4') : null, 'inet6' => $given('nat6') ? $list('nat6') : null];
    if (!wgct_valid_uuid($uuid)) {
        $errors['general'] = 'not a tunnel uuid';
    }
    return [
        'errors' => $errors,
        'req' => [
            'uuid' => $uuid, 'peer_label' => $peerLabel, 'wan' => $wan, 'monitor' => $monitor, 'monitor6' => $monitor6, 'mtu' => $mtu,
            'ipv6' => $flags['ipv6'], 'unique' => $flags['unique'], 'nat' => $nat,
        ],
        'text' => is_string($raw['config'] ?? null) ? $raw['config'] : '',
    ];
}

/**
 * @param array $snap the action snapshot
 * @return list<string> the NAT sources Edit offers: real interface keys and every alias. Pure.
 */
function wgct_edit_nat_known(array $snap): array {
    return array_values(array_unique(array_merge(
        array_values(array_filter(array_map('strval', array_keys($snap['core']['interfaces'])), 'wgct_is_nat_interface_key')),
        $snap['aliases']
    )));
}

/**
 * @param bool $narrow whether the rule matches only some of its sources' traffic (wgct_nat_row())
 * @return string what a "do not NAT" rule does, as the preview and the dialog list it. Pure.
 */
function wgct_edit_nonat_text(bool $narrow): string {
    return 'do not NAT' . ($narrow ? ', only some of this traffic' : '');
}

/**
 * @param array $r an action-snapshot snat rule
 * @return string the rule as the preview and the dialog list it. Pure.
 */
function wgct_edit_rule_text(array $r): string {
    $f = $r['fields'];
    $family = ['inet' => 'IPv4', 'inet6' => 'IPv6', 'inet46' => 'IPv4+IPv6'][$r['ipprotocol']] ?? $r['ipprotocol'];
    return sprintf(
        '%s on %s from %s%s to %s%s%s%s%s',
        $family, $r['interface'],
        ($f['source_not'] ?? '0') === '1' ? '!' : '', $f['source_net'] ?? 'any',
        ($f['destination_not'] ?? '0') === '1' ? '!' : '', $f['destination_net'] ?? 'any',
        ($f['nonat'] ?? '0') === '1' ? ' (' . wgct_edit_nonat_text(wgct_nat_row(['interface' => $r['interface']] + $f, true, 'source_nat')['narrow']) . ')' : '',
        $r['enabled'] === '1' ? '' : ' (disabled)',
        ($f['description'] ?? '') !== '' ? " \"{$f['description']}\"" : ''
    );
}

/**
 * @param array{interface: string, ipprotocol: string, source: string, loaded: bool, origin: string, nonat: bool, narrow: bool, from: list<string>} $row
 *              a legacy or automatic row of wgct_nat_rows()
 * @return string the rule as the dialog lists it. Pure.
 */
function wgct_edit_row_text(array $row): string {
    $family = ['inet' => 'IPv4', 'inet6' => 'IPv6', 'inet46' => 'IPv4+IPv6'][$row['ipprotocol']] ?? $row['ipprotocol'];
    return $row['origin'] === 'automatic'
        ? "{$family} on {$row['interface']} (automatic rules)"
        : "{$family} on {$row['interface']} from " . implode(',', $row['from']) . ' (legacy Outbound rule'
            . ($row['nonat'] ? ', ' . wgct_edit_nonat_text($row['narrow']) : '')
            . ($row['loaded'] ? ')' : ', not loaded)');
}

/**
 * The tunnel interface's outbound NAT as Edit sees it. A Source NAT rule is
 * plain when it translates, names only this interface, one family, a source Edit offers
 * and no negation: its source is ticked and unticked. Every other rule on
 * the interface, a legacy Outbound rule and core's automatic ones included, is kept exactly as it is, and listed. Pure.
 *
 * @param array  $snap the action snapshot
 * @param string $opt  the tunnel interface key
 * @return array{sources: array{inet: list<string>, inet6: list<string>}, rules: array{inet: array<string, list<string>>, inet6: array<string, list<string>>}, kept: list<string>}
 *         sources: those with an enabled plain rule, in config order;
 *         rules: source => every plain rule with it, enabled or not (an untick deletes them all)
 */
function wgct_edit_nat_state(array $snap, string $opt): array {
    $known = wgct_edit_nat_known($snap);
    $state = ['sources' => ['inet' => [], 'inet6' => []], 'rules' => ['inet' => [], 'inet6' => []], 'kept' => []];
    foreach ($snap['snat_rules'] as $ruleUuid => $r) {
        $ifs = wgct_split_csv($r['interface']);
        if (!in_array($opt, $ifs, true)) {
            continue;
        }
        $family = $r['ipprotocol'];
        $source = trim($r['fields']['source_net'] ?? '');
        if ($ifs === [$opt] && ($family === 'inet' || $family === 'inet6')
            && ($r['fields']['source_not'] ?? '0') !== '1' && ($r['fields']['nonat'] ?? '0') !== '1' && in_array($source, $known, true)) {
            $state['rules'][$family][$source][] = (string)$ruleUuid;
            if ($r['enabled'] === '1' && !in_array($source, $state['sources'][$family], true)) {
                $state['sources'][$family][] = $source;
            }
        } else {
            $state['kept'][] = wgct_edit_rule_text($r);
        }
    }
    foreach ($snap['core']['snat'] as $row) {
        if ($row['origin'] !== 'source_nat' && in_array($opt, wgct_split_csv($row['interface']), true)) {
            $state['kept'][] = wgct_edit_row_text($row);
        }
    }
    return $state;
}

/**
 * @param array  $derived wgct_derive()
 * @param string $uuid    a managed instance (the caller checked)
 * @return array its derived record
 */
function wgct_edit_find(array $derived, string $uuid): array {
    foreach ($derived['tunnels'] as $t) {
        if ($t['uuid'] === $uuid) {
            return $t;
        }
    }
    throw new \LogicException("{$uuid} is not among the derived tunnels");
}

/**
 * @param array $t    the derived tunnel
 * @param array $inst its wgct_core_snapshot() instance
 * @return bool whether it uses unique addressing now (its IPv6 tunnel address is fd00::N:1). Pure.
 */
function wgct_edit_unique_now(array $t, array $inst): bool {
    return $t['ipv6_address'] !== null && wgct_ip_equal(explode('/', $t['ipv6_address'])[0], "fd00::{$inst['instance']}:1");
}

/**
 * @param array $inst a wgct_core_snapshot() instance
 * @return int its MTU, WireGuard's default when unset
 */
function wgct_edit_instance_mtu(array $inst): int {
    return $inst['mtu'] !== '' ? (int)$inst['mtu'] : WGCT_DEFAULT_MTU;
}

/**
 * @param array  $core wgct_core_snapshot()
 * @param string $uuid the instance to leave out
 * @return array<string, string> canonical IPv6 tunnel address => name, of every other instance. Pure.
 */
function wgct_edit_other_ipv6(array $core, string $uuid): array {
    $out = [];
    foreach ($core['instances'] as $otherUuid => $inst) {
        if ((string)$otherUuid === $uuid) {
            continue;
        }
        foreach ($inst['tunneladdress'] as $address) {
            $ip = explode('/', $address)[0];
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                $out[wgct_canonical_ip($ip)] = $inst['name'];
            }
        }
    }
    return $out;
}

/**
 * @param list<string> $addresses tunnel addresses (CIDR)
 * @return list<string> canonical and sorted, so two spellings or orders compare equal. Pure.
 */
function wgct_edit_address_set(array $addresses): array {
    $out = [];
    foreach ($addresses as $a) {
        $parts = explode('/', $a, 2);
        $out[] = wgct_canonical_ip($parts[0]) . (isset($parts[1]) ? '/' . $parts[1] : '');
    }
    sort($out);
    return $out;
}

/**
 * The IPv6 tunnel address a swap config gives a tunnel: Create's
 * unique-addressing rule, with the tunnel's own instance left out
 * of "already on an instance". Pure.
 *
 * @param list<string> $configV6 the config's IPv6 Address entries (not empty)
 * @return array{address: string, why: string, error: ?string}
 */
function wgct_edit_ipv6_address(array $core, array $derived, string $uuid, string $n, array $configV6, ?bool $unique): array {
    $others = wgct_edit_other_ipv6($core, $uuid);
    $shared = null;
    foreach ($configV6 as $address) {
        $canonical = wgct_canonical_ip(explode('/', $address)[0]);
        if ($shared === null && isset($others[$canonical])) {
            $shared = [$address, $others[$canonical]];
        }
    }
    $convention = wgct_unique_convention($derived);
    if ($unique ?? ($shared !== null || $convention)) {
        $own = "fd00::{$n}:1";
        $holder = $others[wgct_canonical_ip($own)] ?? null;
        if ($holder !== null) {
            return ['address' => '', 'why' => '', 'error' => "{$own} is already on instance {$holder}"];
        }
        $why = $unique !== null ? 'as requested'
            : ($shared !== null ? "default: {$shared[0]} is already on instance {$shared[1]}" : 'default: the managed tunnels use the fd00::N:1 convention');
        return ['address' => "{$own}/128", 'why' => "unique addressing, {$why}; the provider must accept and translate it", 'error' => null];
    }
    if (count($configV6) !== 1) {
        return ['address' => '', 'why' => '', 'error' => 'the config has several IPv6 addresses; turn on unique addressing'];
    }
    if ($shared !== null) {
        return ['address' => '', 'why' => '', 'error' => "{$shared[0]} is already on instance {$shared[1]} (FreeBSD refuses one IPv6 address on two interfaces); turn on unique addressing"];
    }
    return ['address' => $configV6[0], 'why' => 'the config\'s IPv6 address, unique addressing ' . ($unique !== null ? 'off as requested' : 'off by default'), 'error' => null];
}

/**
 * The Edit dialog's starting values: the tunnel's current configuration.
 * ipv6 is ticked when any IPv6 piece exists. Pure.
 *
 * @param array  $snap the action snapshot
 * @param string $uuid the managed instance
 * @return array{errors: list<string>, form: array<string, string|int|bool|list<string>>}
 */
function wgct_edit_prefill(array $snap, string $uuid): array {
    if (!in_array($uuid, $snap['managed'], true)) {
        return ['errors' => ['not a managed tunnel'], 'form' => []];
    }
    $core = $snap['core'];
    $derived = wgct_derive($core, $snap['managed']);
    $t = wgct_edit_find($derived, $uuid);
    $inst = $core['instances'][$uuid] ?? null;
    if ($inst === null || $t['interface'] === null) {
        return ['errors' => [($t['name'] !== '' ? $t['name'] : $uuid) . ' has no WireGuard instance or interface assignment to edit ('
            . implode(', ', array_column($t['findings'], 'code')) . ')'], 'form' => []];
    }
    $nat = wgct_edit_nat_state($snap, $t['interface']);
    return ['errors' => [], 'form' => [
        'uuid' => $uuid, 'name' => $t['name'], 'device' => $t['device'], 'interface' => $t['interface'],
        'wan' => $t['bound_wan'] ?? '', 'monitor' => $t['monitor'], 'monitor6' => $t['monitor6'],
        'mtu' => wgct_edit_instance_mtu($inst), 'mtu_effective' => $t['mtu'],
        'ipv6' => $t['gw6'] !== null || $t['ipv6_address'] !== null,
        'unique' => wgct_edit_unique_now($t, $inst),
        'endpoint_ip' => $t['endpoint_ip'] ?? '',
        'endpoint_family' => $t['endpoint_family'] ?? '',
        'wan_family' => $t['bound_wan'] !== null ? ($core['gateways'][$t['bound_wan']]['ipprotocol'] ?? '') : '',
        'nat4' => $nat['sources']['inet'], 'nat6' => $nat['sources']['inet6'], 'nat_kept' => $nat['kept'],
        'ipv6_others' => array_map('strval', array_keys(wgct_edit_other_ipv6($core, $uuid))),
        'unique_convention' => wgct_unique_convention($derived),
        'findings' => array_values(array_column($t['findings'], 'code')),
        /* what Edit leaves to the core pages, for the dialog's links to them */
        'gw4' => $t['gw4'] ?? '', 'gw4_uuid' => $t['gw4'] !== null ? ($core['gateways'][$t['gw4']]['uuid'] ?? '') : '',
        'gw6' => $t['gw6'] ?? '', 'gw6_uuid' => $t['gw6'] !== null ? ($core['gateways'][$t['gw6']]['uuid'] ?? '') : '',
        'groups' => $t['groups'],
        'peer_name' => $core['peers'][$inst['peers'][0] ?? '']['name'] ?? '',
    ]];
}

/**
 * Everything Edit will write, or why it cannot. Pure.
 *
 * @param array      $snap the action snapshot (with peer_fields and instance_pubkeys)
 * @param array      $refs wgct_refs_snapshot(): what may reference the IPv6 gateway that IPv6 off deletes
 * @param array      $req  wgct_edit_request()['req']
 * @param array|null $swap null without a replacement config, else
 *                         ['public' => wgct_parse_wgquick()['public'], 'own_pubkey' => string, 'psk_same' => bool]
 * @param string|null $pending the mode the instance's apply-pending record still needs, null when none
 *                         (wgct_edit_apply_mode(): the plan's mode is never weaker than it)
 * @return array{errors: array<string, string>, changes: list<string>, mode: string, uuid: string, name: string, opt: string,
 *               instance: array<string, string>, peer_uuid: string, peer: array<string, string>, swap_keys: bool,
 *               gateways: array{update: array<string, array<string, string>>, add: list<array<string, string>>, delete: list<string>},
 *               routes: array{add: list<array<string, string>>, update: array<string, array<string, string>>, delete: array<string, string>},
 *               nat: array{add: list<array<string, string>>, delete: list<string>}, replay: list<string>}
 */
function wgct_plan_edit(array $snap, array $refs, array $req, ?array $swap, ?string $pending): array {
    $uuid = $req['uuid'];
    $plan = [
        'errors' => [], 'changes' => [], 'mode' => 'none', 'uuid' => $uuid, 'name' => '', 'opt' => '',
        'instance' => [], 'peer_uuid' => '', 'peer' => [], 'swap_keys' => false,
        'gateways' => ['update' => [], 'add' => [], 'delete' => []],
        'routes' => ['add' => [], 'update' => [], 'delete' => []],
        'nat' => ['add' => [], 'delete' => []], 'replay' => [], 'kernel_routes' => [], 'holds' => [],
    ];
    if (!in_array($uuid, $snap['managed'], true)) {
        $plan['errors']['general'] = 'not a managed tunnel';
        return $plan;
    }
    $core = $snap['core'];
    $derived = wgct_derive($core, $snap['managed']);
    $t = wgct_edit_find($derived, $uuid);
    $label = $t['name'] !== '' ? $t['name'] : $uuid;
    $plan['name'] = $t['name'];

    /* a blocking finding stops the edit, unless the edit resolves it: a swap gives a supported endpoint */
    $resolvable = $swap !== null ? ['endpoint-unsupported'] : [];
    $blocking = [];
    foreach ($t['findings'] as $f) {
        if ($f['blocking'] && !in_array($f['code'], $resolvable, true)) {
            $blocking[] = $f['code'];
        }
    }
    if ($blocking !== []) {
        $plan['errors']['general'] = "{$label} has the blocking finding(s) " . implode(', ', array_unique($blocking))
            . '; fix them on their core pages first (hover each finding)';
        return $plan;
    }
    $inst = $core['instances'][$uuid];
    $peerUuid = $inst['peers'][0];
    $peerCore = $core['peers'][$peerUuid] ?? null;
    if ($peerCore === null) {
        $plan['errors']['general'] = "{$label}'s peer {$peerUuid} is missing; fix it on VPN > WireGuard > Peers";
        return $plan;
    }
    $opt = (string)$t['interface'];
    $n = $inst['instance'];
    $peerNow = $snap['peer_fields'][$peerUuid] ?? ['tunneladdress' => '', 'pubkey' => ''];
    $pub = $swap['public'] ?? null;
    $plan['opt'] = $opt;
    $plan['peer_uuid'] = $peerUuid;
    $e = [];
    $c = [];
    $need = ['tunnel' => false, 'routes' => false, 'peer' => false, 'filter' => false];

    /* MTU */
    $mtuNow = wgct_edit_instance_mtu($inst);
    $ifMtu = $core['interfaces'][$opt]['mtu'];
    $mtuNote = "NOTE mtu-override: interface {$opt} sets its own MTU {$ifMtu}, which wins over the instance MTU; the finding stays until Interfaces > {$opt} clears it";
    if ($req['mtu'] !== null && $req['mtu'] !== $mtuNow
        && ($req['mtu'] < WGCT_TUNNEL_MTU_MIN || $req['mtu'] > WGCT_TUNNEL_MTU_MAX)) {
        $e['mtu'] = sprintf('%d to %d', WGCT_TUNNEL_MTU_MIN, WGCT_TUNNEL_MTU_MAX);
    } elseif ($req['mtu'] !== null && $req['mtu'] !== $mtuNow) {
        $plan['instance']['mtu'] = (string)$req['mtu'];
        $need['tunnel'] = true;
        $c[] = "instance {$label}: mtu {$mtuNow} -> {$req['mtu']}";
        if ($ifMtu !== '' && (int)$ifMtu !== $req['mtu']) {
            $c[] = $mtuNote;
        }
    }

    /* the other instances' peer endpoints, managed or not: endpoint => instance name */
    $theirs = [];
    foreach ($core['instances'] as $otherUuid => $other) {
        if ((string)$otherUuid === $uuid) {
            continue;
        }
        foreach ($other['peers'] as $otherPeer) {
            $address = $core['peers'][$otherPeer]['serveraddress'] ?? '';
            $canonical = $address !== '' ? (wgct_canon_ip($address) ?? $address) : '';
            if ($canonical !== '' && !isset($theirs[$canonical])) {
                $theirs[$canonical] = $other['name'] !== '' ? $other['name'] : (string)$otherUuid;
            }
        }
    }

    /* a server swap: keys and endpoint (the addresses follow below) */
    $endpointNow = $t['endpoint_ip'];
    $endpointAfter = $pub !== null ? $pub['endpoint_ip'] : $endpointNow;
    if ($pub !== null) {
        $keys = [];
        if ($swap['own_pubkey'] !== ($snap['instance_pubkeys'][$uuid] ?? '')) {
            $plan['instance']['pubkey'] = $swap['own_pubkey'];
            $keys[] = 'the instance key pair';
        }
        if ($pub['peer_pubkey'] !== $peerNow['pubkey']) {
            $plan['peer']['pubkey'] = $pub['peer_pubkey'];
            $keys[] = 'the peer public key';
        }
        if (!$swap['psk_same']) {
            $keys[] = $pub['has_psk'] ? 'the preshared key' : 'the preshared key (removed)';
        }
        if ($keys !== []) {
            $plan['swap_keys'] = true;
            $need['tunnel'] = true;
            $c[] = "keys of {$label}: " . implode(', ', $keys) . ' replaced';
        }
        $serveraddressNow = wgct_canon_ip($peerCore['serveraddress']) ?? $peerCore['serveraddress'];
        if ($pub['endpoint_ip'] !== $serveraddressNow || $pub['endpoint_port'] !== $peerCore['serverport']) {
            $plan['peer']['serveraddress'] = $pub['endpoint_ip'];
            $plan['peer']['serverport'] = $pub['endpoint_port'];
            $need['tunnel'] = true;
            $c[] = "peer {$label}: endpoint " . ($t['endpoint'] !== '' ? $t['endpoint'] : '(none)') . ' -> ' . wgct_format_endpoint($pub['endpoint_ip'], $pub['endpoint_port']);
        }
        /* a replacement endpoint only: new keys for the same server change no route */
        if ($pub['endpoint_ip'] !== $endpointNow && isset($theirs[$pub['endpoint_ip']])) {
            $e['config'] = "{$pub['endpoint_ip']} is already the endpoint of {$theirs[$pub['endpoint_ip']]}";
        }
        if ($pub['endpoint_ip'] !== $endpointNow && !isset($e['config'])) {
            /* an endpoint must not be a monitor IP: dpinger's host route to a monitor IP would capture the endpoint's
             * /32 or /128 */
            foreach ($core['gateways'] as $gwName => $g) {
                if ($g['monitor'] !== '' && wgct_ip_equal($g['monitor'], $pub['endpoint_ip'])) {
                    $e['config'] = "{$pub['endpoint_ip']} is the monitor of {$gwName}; a tunnel endpoint may not be a monitor IP";
                }
            }
        }
    }

    /* the peer's name: a label equal to the current name is no change, so a name core accepted earlier is not judged again */
    if ($req['peer_label'] !== null && $req['peer_label'] !== $peerCore['name']) {
        $labelError = wgct_peer_label_error($req['peer_label']);
        if ($labelError !== null) {
            $e['peer_label'] = $labelError;
        } else {
            foreach ($core['peers'] as $otherPeerUuid => $otherPeerCore) {
                if ((string)$otherPeerUuid !== $peerUuid && $otherPeerCore['name'] === $req['peer_label']) {
                    $e['peer_label'] = "a WireGuard peer named {$req['peer_label']} already exists";
                }
            }
        }
        if (!isset($e['peer_label'])) {
            $plan['peer']['name'] = $req['peer_label'];
            $need['peer'] = true;
            $c[] = "peer {$label}: name {$peerCore['name']} -> {$req['peer_label']}";
        }
    }

    /* IPv6: on, off, or as it is */
    $v6State = ($t['gw6'] !== null && $t['ipv6_address'] !== null) ? 'on'
        : (($t['gw6'] !== null || $t['ipv6_address'] !== null) ? 'partial' : 'off');
    $v6Change = 'none';
    if ($req['ipv6'] === false && $v6State !== 'off') {
        $v6Change = 'off';
    } elseif ($req['ipv6'] === true && $v6State === 'off') {
        $v6Change = 'on';
    }
    $ipv6After = $v6Change === 'on' || ($v6Change === 'none' && $v6State !== 'off');
    $name6 = $t['gw4'] !== null ? $t['gw4'] . '-ipv6' : '';
    $next6 = "fd00::{$n}:2";
    if ($v6Change === 'on') {
        if ($pub === null) {
            $e['ipv6'] = 'turning IPv6 on needs a replacement config whose Address has an IPv6 address (the provider assigns it with the key)';
        } elseif ($t['gw4'] === null) {
            $e['ipv6'] = "{$label} has no IPv4 gateway for an IPv6 gateway to follow";
        } elseif (!wgct_valid_gateway_name($name6) || isset($core['gateways'][$name6])) {
            $e['ipv6'] = "the IPv6 gateway would be named {$name6}, which is too long or already taken";
        } else {
            foreach ($core['gateways'] as $gwName => $g) {
                if ($g['gateway'] !== '' && wgct_ip_equal($g['gateway'], $next6)) {
                    $e['ipv6'] = "the IPv6 next hop {$next6} is already the address of {$gwName}";
                }
            }
        }
    }
    if ($pub !== null && $ipv6After && !isset($e['ipv6'])) {
        if ($v6State === 'partial' && $v6Change === 'none') {
            $e['ipv6'] = "{$label}'s IPv6 is incomplete (finding ipv6-incomplete): turn IPv6 off with the swap, or complete it on the core pages first";
        } elseif ($pub['addresses']['inet6'] === []) {
            $e['ipv6'] = 'the replacement config has no IPv6 Address, so the provider assigned this key none: turn IPv6 off with it';
        }
    }

    /* unique addressing picks the IPv6 address a replacement config gets; without one it changes nothing */
    if ($pub === null && $req['unique'] !== null && $req['unique'] !== wgct_edit_unique_now($t, $inst)) {
        $e['unique'] = 'unique addressing takes effect only with a replacement config';
    }

    /* the tunnel addresses: rewritten only by a swap or an IPv6 change */
    $unique6 = null;
    $noFamily = array_values(array_filter($inst['tunneladdress'], fn (string $a): bool => wgct_cidr_family($a) === null));
    if (($pub !== null || $v6Change !== 'none') && !isset($e['ipv6']) && $noFamily !== []) {
        $e['general'] = "tunnel address {$noFamily[0]} is not an IP address; correct it on VPN > WireGuard > Instances";
    } elseif (($pub !== null || $v6Change !== 'none') && !isset($e['ipv6'])) {
        $v4 = $pub !== null
            ? [$pub['addresses']['inet'][0]]
            : array_values(array_filter($inst['tunneladdress'], fn (string $a): bool => wgct_cidr_family($a) === 'inet'));
        $v6 = [];
        $why6 = '';
        if ($ipv6After && $pub === null) {
            $v6 = array_values(array_filter($inst['tunneladdress'], fn (string $a): bool => wgct_cidr_family($a) === 'inet6'));
        } elseif ($ipv6After) {
            $a6 = wgct_edit_ipv6_address($core, $derived, $uuid, $n, $pub['addresses']['inet6'], $req['unique']);
            if ($a6['error'] !== null) {
                $e['unique'] = $a6['error'];
            } else {
                $v6 = [$a6['address']];
                $why6 = $a6['why'];
                $unique6 = $a6['address'] === "fd00::{$n}:1/128" ? "fd00::{$n}:1" : null;
            }
        }
        $after = array_merge($v4, $v6);
        if (!isset($e['unique']) && wgct_edit_address_set($after) !== wgct_edit_address_set($inst['tunneladdress'])) {
            $plan['instance']['tunneladdress'] = implode(',', $after);
            $need['tunnel'] = true;
            $c[] = "instance {$label}: tunnel addresses " . implode(',', $inst['tunneladdress']) . ' -> ' . implode(',', $after)
                . ($why6 !== '' ? " ({$why6})" : '');
        }
    }

    /* turning IPv6 on writes fd00::N:2, and fd00::N:1 with unique addressing: checked against this firewall's networks
     * as Create checks them, refused by name; the saved IPv4 far gateway keeps its address and is not checked */
    if ($v6Change === 'on' && !isset($e['ipv6']) && !isset($e['unique'])) {
        if (!is_array($snap['clash_nets'] ?? null)) {
            $e['ipv6'] = "could not read this firewall's networks (configd interface list ifconfig); try again";
        } else {
            $clash = wgct_scheme_clash((int)$n, null, $next6, $unique6, $snap['clash_nets']);
            if ($clash !== null) {
                $e['ipv6'] = $clash;
            }
        }
    }

    /* the IPv6 monitor: the current value is a no-op unless the gateway needs Edit's repair;
     * a new one is checked as Create checks it. Turning IPv6 off drops the gateway and any monitor sent with it. */
    $monitor6 = null;
    if ($req['monitor6'] !== null && !$ipv6After) {
        if ($v6Change === 'none') {
            $e['monitor6'] = 'IPv6 is off; turn it on to give the tunnel an IPv6 monitor';
        }
    } elseif ($req['monitor6'] !== null) {
        $same = $t['monitor6'] !== '' && wgct_ip_equal($req['monitor6'], $t['monitor6']);
        $repair = $same && $t['gw6'] !== null && wgct_monitor6_repair_reasons($core, $t) !== [];
        if (($same && !$repair) && $v6Change !== 'on') {
            /* the GUI's unchanged value */
        } elseif ($t['gw6'] === null && $v6Change !== 'on') {
            $e['monitor6'] = "{$label} has no IPv6 gateway to monitor";
        } elseif (!is_array($snap['local6'] ?? null)) {
            $e['monitor6'] = "could not read this firewall's IPv6 addresses (configd interface list ifconfig); try again";
        } else {
            $why = wgct_monitor6_error($core, $snap['local6'], $req['monitor6'], $t['gw6'],
                $endpointAfter !== null ? [(string)$endpointAfter] : []);
            if ($why !== null) {
                $e['monitor6'] = $why;
            } else {
                $monitor6 = (string)wgct_canon_ip($req['monitor6']);
            }
        }
    }

    /* IPv6 objects: the gateway, the IPv6 NAT, the peer's allowed IPs */
    if ($v6Change === 'off') {
        if ($t['gw6'] !== null) {
            $refusals = wgct_remove_refusals($refs, [$t['gw6']], '', []);
            if ($refusals !== []) {
                $e['ipv6'] = implode('; ', $refusals) . "; take {$t['gw6']} out of those first";
            } else {
                $plan['gateways']['delete'][] = $core['gateways'][$t['gw6']]['uuid'];
                $c[] = "gateway {$t['gw6']}: deleted (IPv6 off); the tunnel restart removes its next-hop route";
            }
        }
        foreach ($snap['snat_rules'] as $ruleUuid => $r) {
            if ($r['interface'] === $opt && $r['ipprotocol'] === 'inet6') {
                $plan['nat']['delete'][] = (string)$ruleUuid;
                $c[] = 'outbound NAT ' . wgct_edit_rule_text($r) . ': deleted (IPv6 off)';
            } elseif (in_array($opt, wgct_split_csv($r['interface']), true) && $r['ipprotocol'] === 'inet46') {
                $c[] = 'NOTE outbound NAT ' . wgct_edit_rule_text($r) . ' covers both families and is kept';
            }
        }
        $need['tunnel'] = true;
    } elseif ($v6Change === 'on' && !isset($e['ipv6'])) {
        if ($monitor6 === null) {
            $e['monitor6'] ??= 'required when turning IPv6 on: an IPv6 address pinged through the tunnel';
        } else {
            $plan['gateways']['add'][] = array_merge([
                'disabled' => '0', 'name' => $name6, 'interface' => $opt, 'ipprotocol' => 'inet6',
                'gateway' => $next6, 'defaultgw' => '0', 'fargw' => '1', 'force_down' => '1',
            ], wgct_gw6_monitor_fields($name6, $monitor6, $snap['gateway_fields'][(string)$t['gw4']] ?? []));
            $plan['holds'] = wgct_gw6_start_holds($snap['boot_id'], $name6, (string)$t['gw4']);
            $c[] = "gateway {$name6} {$next6} on {$opt}, monitor {$monitor6}, " . wgct_gw6_start_text($plan['holds'], $name6);
            $need['tunnel'] = true;
        }
    }
    $allowed = wgct_split_csv($peerNow['tunneladdress']);
    $allowedNoFamily = array_values(array_filter($allowed, fn (string $a): bool => wgct_cidr_family($a) === null));
    if ($v6Change !== 'none' && !isset($e['ipv6']) && $allowedNoFamily !== []) {
        $e['general'] = "allowed IP {$allowedNoFamily[0]} of the peer is not an IP network; correct it on VPN > WireGuard > Peers";
    } elseif ($v6Change !== 'none' && !isset($e['ipv6'])) {
        $allowed6 = array_values(array_filter($allowed, fn (string $a): bool => wgct_cidr_family($a) === 'inet6'));
        $allowedAfter = $v6Change === 'off'
            ? array_values(array_diff($allowed, $allowed6))
            : ($allowed6 === [] ? array_merge($allowed, ['::/0']) : $allowed);
        if ($allowedAfter !== $allowed) {
            $plan['peer']['tunneladdress'] = implode(',', $allowedAfter);
            $c[] = "peer {$label}: allowed IPs " . implode(',', $allowed) . ' -> ' . implode(',', $allowedAfter);
        }
    }

    if ($monitor6 !== null && $v6Change === 'none' && $t['gw6'] !== null) {
        $plan['gateways']['update'][$t['gw6']] = wgct_gw6_monitor_fields($t['gw6'], $monitor6, $snap['gateway_fields'][(string)$t['gw4']] ?? []);
        $need['routes'] = true;
        $c[] = "gateway {$t['gw6']}: monitor " . ($t['monitor6'] !== '' ? $t['monitor6'] : '(none)') . " -> {$monitor6}"
            . " (its host route is the plugin's; thresholds from {$t['gw4']})";
        $c[] = 'NOTE routing is reconfigured: every gateway monitor restarts, and the health mirror waits one settle window before releasing anything';
    }

    /* monitor (as Create checks it; the tunnel's own monitor is no conflict) */
    if ($req['monitor'] !== null && $req['monitor'] !== $t['monitor'] && !wgct_ip_equal($req['monitor'], $t['monitor'])) {
        $monitor = $req['monitor'];
        if (filter_var($monitor, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            $e['monitor'] = $monitor === ''
                ? 'an IPv4 address; Edit does not clear a monitor (System > Gateways does)'
                : 'an IPv4 address';
        } elseif ($t['gw4'] === null) {
            $e['monitor'] = "{$label} has no IPv4 gateway to monitor";
        } else {
            $uses = [];
            foreach ($core['gateways'] as $gwName => $g) {
                if ((string)$gwName !== $t['gw4'] && $g['monitor'] !== '' && wgct_ip_equal($g['monitor'], $monitor)) {
                    $uses[] = "the monitor of {$gwName}";
                }
                if ($g['gateway'] !== '' && wgct_ip_equal($g['gateway'], $monitor)) {
                    $uses[] = "the address of {$gwName}";
                }
            }
            if (wgct_ip_in($monitor, array_merge($core['dns_servers'], $core['forwarders']))) {
                $uses[] = 'a system DNS server or Unbound forwarder';
            }
            $endpoints = array_column($core['peers'], 'serveraddress');
            if ($endpointAfter !== null) {
                $endpoints[] = $endpointAfter;
            }
            if (wgct_ip_in($monitor, $endpoints)) {
                $uses[] = 'a WireGuard endpoint';
            }
            if ($uses !== []) {
                $e['monitor'] = "{$monitor} is already " . implode(', ', array_unique($uses)) . '; a tunnel needs a monitor IP nothing else uses';
            } else {
                $plan['gateways']['update'][$t['gw4']] = ['monitor' => $monitor];
                $need['routes'] = true;
                $c[] = "gateway {$t['gw4']}: monitor " . ($t['monitor'] !== '' ? $t['monitor'] : '(none)') . " -> {$monitor}";
                if ($t['monitor'] !== '') {
                    /* dpinger adds the new monitor's host route but never deletes the old one */
                    $plan['kernel_routes'][wgct_route_todo_key($core['gateways'][$t['gw4']]['uuid'], $t['monitor'])] = $t['monitor'] . '/32';
                    $c[] = "kernel host route {$t['monitor']}/32 (the old monitor): deleted";
                }
            }
        }
    }

    /* the endpoint route: a WAN move, or a swap to a new endpoint */
    $wanNow = $t['bound_wan'];
    $familyAfter = wgct_ip_family((string)$endpointAfter) ?? 'inet';
    $wanAfter = $req['wan'] ?? $wanNow;
    /* the bound gateway must carry the new endpoint's family: infer it when the request names none */
    $wanNowFamily = $wanNow !== null ? ($core['gateways'][$wanNow]['ipprotocol'] ?? null) : null;
    if (($req['wan'] === null || $req['wan'] === $wanNow) && $endpointAfter !== $endpointNow && $wanNow !== null
        && $wanNowFamily !== null && $wanNowFamily !== $familyAfter && !isset($e['config'])) {
        $bindIf = $core['gateways'][$wanNow]['interface'] ?? '';
        $candidates = [];
        foreach ($core['gateways'] as $gwName => $g) {
            if ($g['interface'] === $bindIf && !$g['disabled'] && wgct_wan_error($core, (string)$gwName, $familyAfter) === null) {
                $candidates[] = (string)$gwName;
            }
        }
        if (count($candidates) === 1) {
            $wanAfter = $candidates[0];
            $ifDescr = ($core['interfaces'][$bindIf]['descr'] ?? '') !== '' ? $core['interfaces'][$bindIf]['descr'] : $bindIf;
            $c[] = "bound to {$wanAfter}, {$ifDescr}'s " . ($familyAfter === 'inet6' ? 'IPv6' : 'IPv4') . ' gateway';
        } else {
            $e['wan'] = $familyAfter === 'inet6' ? 'the new endpoint is IPv6: choose an IPv6 gateway' : 'the new endpoint is IPv4: choose an IPv4 gateway';
        }
    }
    /* a refused new endpoint plans no route work, and its refusal is the one reported on config */
    if (!isset($e['wan']) && ($wanAfter !== $wanNow || $endpointAfter !== $endpointNow) && !($endpointAfter !== $endpointNow && isset($e['config']))) {
        $wanError = $wanAfter === null ? "{$label} is unbound: choose the WAN the new endpoint is routed to" : wgct_wan_error($core, $wanAfter, $familyAfter);
        if ($wanError !== null) {
            $e['wan'] = $wanError;
        } elseif ($endpointAfter === $endpointNow) {
            if ($wanNow === null) {
                $e['wan'] = "{$label} is unbound: Rebind (the row's link button, or tunnel.php rebind) binds it to a WAN";
            } else {
                $binding = array_filter(wgct_binding_routes($core), fn (array $b): bool => $b['ip'] === $endpointNow);
                if (count($binding) !== 1) {
                    $e['wan'] = "several routes bind " . wgct_host_network((string)$endpointNow) . '; keep one on System > Routes first';
                } elseif (isset($theirs[$endpointNow])) {
                    $e['wan'] = "{$endpointNow} is also the endpoint of {$theirs[$endpointNow]}, so its route would move that tunnel too; "
                        . "give one of them another server first";
                } else {
                    $plan['routes']['update'][(string)array_key_first($binding)] = ['gateway' => $wanAfter];
                    $need['tunnel'] = true;
                    $c[] = 'static route ' . wgct_host_network((string)$endpointNow) . ": via {$wanNow} -> {$wanAfter}";
                }
            }
        } elseif ($endpointAfter !== null) {
            if ($endpointNow !== null) {
                foreach ($core['routes'] as $routeUuid => $r) {
                    if ((wgct_host_route($r['network'])['ip'] ?? null) !== $endpointNow) {
                        continue;
                    }
                    if (isset($theirs[$endpointNow])) {
                        $c[] = "KEEP static route {$r['network']}: {$theirs[$endpointNow]}'s peer uses {$endpointNow}";
                    } else {
                        $plan['routes']['delete'][(string)$routeUuid] = $r['network'];
                        $c[] = "static route {$r['network']} via {$r['gateway']}: deleted, and its kernel route";
                    }
                }
            }
            $network = wgct_host_network($endpointAfter);
            $same = array_filter($core['routes'], fn (array $r): bool => (wgct_host_route($r['network'])['ip'] ?? null) === $endpointAfter);
            if (count($same) > 1) {
                $e['wan'] = "several routes to {$network} exist; keep one on System > Routes first";
            } elseif (count($same) === 1) {
                $routeUuid = (string)array_key_first($same);
                $existing = $same[$routeUuid];
                if ($existing['enabled'] && $existing['gateway'] !== $wanAfter) {
                    $e['config'] = "{$network} is already routed via {$existing['gateway']}";
                } elseif ($existing['enabled']) {
                    $c[] = "static route {$network} via {$wanAfter} exists already; kept";
                } else {
                    $plan['routes']['update'][$routeUuid] = ['gateway' => $wanAfter, 'enabled' => '1'];
                    $c[] = "static route {$network}: enabled, via {$wanAfter}";
                }
            } else {
                $plan['routes']['add'][] = ['network' => $network, 'gateway' => $wanAfter, 'descr' => 'wireguard - ' . $t['name'], 'enabled' => '1'];
                $c[] = "static route {$network} via {$wanAfter}";
            }
            $need['tunnel'] = true;
        }
    }

    /* NAT sources: a ticked source adds one plain rule, an unticked one deletes its plain rules */
    $state = wgct_edit_nat_state($snap, $opt);
    $known = wgct_edit_nat_known($snap);
    $touched = ['inet' => false, 'inet6' => $v6Change !== 'none'];
    foreach (['inet' => 'nat4', 'inet6' => 'nat6'] as $family => $field) {
        $want = $req['nat'][$family];
        if ($want !== null && $family === 'inet6' && !$ipv6After && $v6Change === 'none') {
            $now = $state['sources']['inet6'];
            sort($now);
            $wanted = $want;
            sort($wanted);
            if ($wanted !== $now) {
                $e['nat6'] = "IPv6 is off on {$label}: turn it on (with a replacement config) to give it IPv6 NAT sources";
            }
            continue;
        }
        if ($want === null || ($family === 'inet6' && !$ipv6After)) {
            continue;
        }
        $unknown = array_values(array_diff($want, $known));
        if ($unknown !== []) {
            $e[$field] = 'not an interface or alias: ' . implode(', ', $unknown);
            continue;
        }
        $familyLabel = $family === 'inet' ? 'IPv4' : 'IPv6';
        foreach (array_values(array_diff($want, $state['sources'][$family])) as $source) {
            $plan['nat']['add'][] = [
                'enabled' => '1', 'ipprotocol' => $family, 'source_net' => $source, 'destination_net' => 'any',
                'target' => '', 'description' => "{$t['name']}: outbound NAT from {$source}",
            ];
            $c[] = "outbound NAT on {$opt} {$familyLabel} from {$source}: added";
            $touched[$family] = true;
        }
        foreach (array_values(array_diff($state['sources'][$family], $want)) as $source) {
            foreach ($state['rules'][$family][$source] as $ruleUuid) {
                $plan['nat']['delete'][] = $ruleUuid;
            }
            $c[] = "outbound NAT on {$opt} {$familyLabel} from {$source}: " . count($state['rules'][$family][$source]) . ' rule(s) deleted';
            $touched[$family] = true;
        }
    }
    if ($touched['inet'] || ($touched['inet6'] && $v6Change === 'none')) {
        $need['filter'] = true;
    }
    /* the outbound NAT the edit leaves. An added rule the mode does not load does nothing, whatever else covers the tunnel */
    $after = wgct_nat_after($snap, $opt, $plan['nat']['add'], $plan['nat']['delete']);
    array_push($c, ...$after['idle']);
    $unloaded = $after['unloaded'];
    $name = wgct_interface_name($core['interfaces'], $opt);
    foreach (['inet' => 'IPv4', 'inet6' => 'IPv6'] as $family => $familyLabel) {
        $wanted = $family === 'inet' ? $t['gw4'] !== null : $ipv6After;
        if (!$wanted || !$touched[$family] || $after['on']['loaded'][$family] !== []) {
            continue;
        }
        if ($after['on']['unloaded'][$family]) {
            $unloaded = true;
        } else {
            $c[] = wgct_nat_missing_warning("no {$familyLabel} outbound NAT is left on {$name}", $after['on']['behind'][$family], $core['nat_mode'],
                wgct_snapshot_modes($snap, $uuid)['inner_source'] === 'block');
        }
    }
    if ($unloaded) {
        $c[] = 'WARNING ' . wgct_nat_unloaded_text($core['nat_mode']);
    }

    $plan['changes'] = $c;
    if ($e !== []) {
        $plan['errors'] = $e;
        return $plan;
    }
    $own = match (true) {
        $need['tunnel'] => 'tunnel',
        $need['routes'] => 'routes',
        $need['peer'] => 'peer',
        $need['filter'] => 'filter',
        default => 'none',
    };
    if ($own === 'none') {
        $plan['changes'] = [];
        return $plan;
    }
    $plan['mode'] = wgct_edit_apply_mode($own, $pending);
    if ($plan['mode'] !== $own) {
        $c[] = "NOTE apply-pending: an earlier change to {$label} still needs the {$plan['mode']} apply, so this edit runs it instead of its own {$own} apply";
    }
    /* the apply wgct_apply_only() will run: an MTU change is the tunnel apply already, so the override is the current one */
    $safe = wgct_mtu_safe_mode($plan['mode'], wgct_mtu_overrides_instance($inst['mtu'], $ifMtu));
    if ($safe !== $plan['mode']) {
        $c[] = "{$mtuNote}; so this edit runs the tunnel apply instead of the {$plan['mode']} apply: WireGuard's reread alone"
            . " could set {$t['device']} to the instance MTU {$mtuNow}, and only the restart applies {$ifMtu} again";
        $plan['mode'] = $safe;
    } elseif ($need['peer'] && !isset($plan['instance']['mtu']) && $ifMtu !== '' && (int)$ifMtu !== $mtuNow) {
        /* a rename under the override that keeps its apply (an instance without an MTU, whose reread sets none, or the
         * tunnel apply already): the interface MTU stays in effect and the finding stays */
        $c[] = $mtuNote;
    }
    if ($plan['mode'] === 'tunnel' && !$snap['wireguard_enabled']) {
        $c[] = 'WARNING WireGuard is disabled (VPN > WireGuard > Settings); the tunnel starts once it is enabled';
    }
    $c[] = match ($plan['mode']) {
        'filter' => 'apply: filter reload',
        'peer' => "apply: WireGuard reads {$label}'s new configuration (template reload, wireguard configure {$label} only), then a filter reload;"
            . ' a tunnel the plugin created is not restarted, an instance whose routes core manages is reloaded by core',
        'routes' => "apply: template reload and wireguard configure ({$label} only; WireGuard rereads a changed file),"
            . ' then interface routes configure (gateways and monitors; it ends with a filter reload)',
        default => "apply: the tunnel apply (as Create's), then wireguard restart, so {$label} handshakes again on its new path",
    };
    $plan['changes'] = $c;
    /* the tunnel's gateways after the edit; whether its apply replays them is the mode's (wgct_edit_replayed()) */
    $plan['replay'] = array_values(array_filter(
        [$t['gw4'], $v6Change === 'on' ? $name6 : ($v6Change === 'off' ? null : $t['gw6'])],
        fn (?string $g): bool => $g !== null
    ));
    return $plan;
}

/**
 * The actions fixture plus the public key material Edit compares.
 * Documentation addresses and letter keys only.
 *
 * @return array the wgct_action_snapshot() shape
 */
function wgct_edit_fixture(): array {
    $snap = wgct_actions_fixture();
    $key = fn (string $c): string => base64_encode(str_repeat($c, 32));
    $snap['peer_fields'] = [
        'p-a' => ['tunneladdress' => '0.0.0.0/0,::/0', 'pubkey' => $key('P')],
        'p-b' => ['tunneladdress' => '0.0.0.0/0', 'pubkey' => $key('Q')],
        'p-d' => ['tunneladdress' => '0.0.0.0/0', 'pubkey' => $key('R')],
        'p-x' => ['tunneladdress' => '192.0.2.0/24', 'pubkey' => $key('S')],
    ];
    $snap['instance_pubkeys'] = ['i-a' => $key('E'), 'i-b' => $key('F'), 'i-d' => $key('G'), 'i-x' => $key('H')];
    return $snap;
}

/**
 * Self-tests for Edit. Pure.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_edit_selftest(): int {
    $t = ['fail' => 0, 'total' => 0];
    $snap = wgct_edit_fixture();
    $key = fn (string $c): string => base64_encode(str_repeat($c, 32));
    $has = fn (array $lines, string $needle): bool => array_filter($lines, fn (string $l): bool => str_contains($l, $needle)) !== [];
    $u = '00000000-0000-4000-8000-000000000001';
    $none = ['uuid' => 'i-a', 'peer_label' => null, 'wan' => null, 'monitor' => null, 'monitor6' => null, 'mtu' => null, 'ipv6' => null, 'unique' => null, 'nat' => ['inet' => null, 'inet6' => null]];
    $keepA = ['uuid' => 'i-a', 'peer_label' => null, 'wan' => 'WAN_A', 'monitor' => '203.0.113.9', 'monitor6' => '2001:db8:ffff::9', 'mtu' => 1420, 'ipv6' => true, 'unique' => true,
              'nat' => ['inet' => ['opt3', 'TailscaleNetworks'], 'inet6' => ['opt3']]];
    $plan = fn (array $req, ?array $swap = null, ?array $s = null, array $refs = [], ?string $pending = null): array
        => wgct_plan_edit($s ?? $snap, $refs, $req, $swap, $pending);
    /* tun_b's current config, with public overrides */
    $swapB = fn (array $over = [], ?string $own = null, bool $pskSame = true): array => [
        'public' => array_merge(['addresses' => ['inet' => ['192.0.2.2/32'], 'inet6' => []], 'peer_pubkey' => $key('Q'),
                                 'endpoint_ip' => '198.51.100.11', 'endpoint_port' => '51820', 'has_psk' => false], $over),
        'own_pubkey' => $own ?? $key('F'), 'psk_same' => $pskSame,
    ];
    $rule = fn (string $iface, string $family, string $source, string $not = '0'): array => [
        'interface' => $iface, 'ipprotocol' => $family, 'enabled' => '1', 'sequence' => '90',
        'fields' => ['enabled' => '1', 'ipprotocol' => $family, 'source_net' => $source, 'source_not' => $not,
                     'destination_net' => 'any', 'destination_not' => '0', 'target' => '', 'description' => ''],
    ];
    $emptyWrites = fn (array $p): bool => $p['instance'] === [] && $p['peer'] === [] && !$p['swap_keys']
        && $p['gateways'] === ['update' => [], 'add' => [], 'delete' => []]
        && $p['routes'] === ['add' => [], 'update' => [], 'delete' => []] && $p['nat'] === ['add' => [], 'delete' => []];

    /* the form help states no range, so the refusal carries it (Edit has no name to refuse) */
    wgct_check($t, 'refusal: the MTU refusal states its range', ($plan(['mtu' => 1500] + $keepA)['errors']['mtu'] ?? '') === '1280 to 1420');

    /* ---- the request ---- */
    $r = wgct_edit_request(['config' => '', 'name' => 'ignored', 'wan' => 'WAN_A', 'monitor' => '203.0.113.9', 'mtu' => '1420',
                            'ipv6' => '1', 'unique' => '0', 'nat4' => 'opt3,TailscaleNetworks', 'nat6' => ''], $u);
    wgct_check($t, 'edit request: the API form (every field, strings) => typed; an empty NAT list is an empty list, not "keep"',
        $r['errors'] === [] && $r['text'] === ''
        && $r['req'] === ['uuid' => $u, 'peer_label' => null, 'wan' => 'WAN_A', 'monitor' => '203.0.113.9', 'monitor6' => null, 'mtu' => 1420, 'ipv6' => true, 'unique' => false,
                          'nat' => ['inet' => ['opt3', 'TailscaleNetworks'], 'inet6' => []]]);
    $r = wgct_edit_request(['monitor' => '203.0.113.20', 'wan' => ''], $u);
    wgct_check($t, 'edit request: absent keys, and an empty WAN, keep the current value (null)',
        $r['errors'] === [] && $r['req']['monitor'] === '203.0.113.20' && $r['req']['wan'] === null && $r['req']['mtu'] === null
        && $r['req']['ipv6'] === null && $r['req']['nat'] === ['inet' => null, 'inet6' => null]);
    $r = wgct_edit_request(['monitor' => '2001:db8::1', 'mtu' => '1500', 'ipv6' => 'yes', 'nat4' => 7, 'nat6' => ['opt3', 5]], $u);
    $keys = array_keys($r['errors']);
    sort($keys);
    wgct_check($t, 'edit request: a malformed flag and non-list NAT sources are field errors, never defaults; the monitor and MTU values are the planner\'s to judge',
        $keys === ['ipv6', 'nat4', 'nat6'] && $r['req']['monitor'] === '2001:db8::1' && $r['req']['mtu'] === 1500);
    $r = wgct_edit_request(['mtu' => 'x', 'monitor' => 7], $u);
    $keys = array_keys($r['errors']);
    sort($keys);
    wgct_check($t, 'edit request: a non-number MTU and a non-string monitor are field errors',
        $keys === ['monitor', 'mtu']);
    wgct_check($t, 'edit request: peer_label is trimmed; absent, null and empty keep it (null); a non-string is refused',
        wgct_edit_request(['peer_label' => ' srv-2 '], 'i-a')['req']['peer_label'] === 'srv-2'
        && wgct_edit_request([], 'i-a')['req']['peer_label'] === null
        && wgct_edit_request(['peer_label' => null], 'i-a')['req']['peer_label'] === null
        && wgct_edit_request(['peer_label' => ''], 'i-a')['req']['peer_label'] === null
        && (wgct_edit_request(['peer_label' => 7], 'i-a')['errors']['peer_label'] ?? '') === 'the peer label as text');
    wgct_check($t, 'edit request: a uuid that is not one is refused',
        wgct_edit_request([], 'i-a')['errors'] === ['general' => 'not a tunnel uuid']);

    /* ---- NAT as Edit sees it ---- */
    $n = wgct_edit_nat_state($snap, 'opt11');
    wgct_check($t, 'edit NAT: plain rules by family; a source whose only rule is disabled is not ticked, but its rule is known',
        $n['sources'] === ['inet' => ['opt3', 'TailscaleNetworks'], 'inet6' => ['opt3']]
        && $n['rules']['inet'] === ['opt3' => ['s-a1'], 'TailscaleNetworks' => ['s-a2'], 'lan' => ['s-a4']] && $n['kept'] === []);
    $s = $snap;
    $s['snat_rules']['s-a5'] = $rule('opt11', 'inet46', 'opt3');
    $s['snat_rules']['s-a6'] = $rule('opt11,opt12', 'inet', 'lan');
    $s['snat_rules']['s-a7'] = $rule('opt11', 'inet', '192.0.2.0/24');
    $s['snat_rules']['s-a8'] = $rule('opt11', 'inet', 'opt3', '1');
    $n = wgct_edit_nat_state($s, 'opt11');
    wgct_check($t, 'edit NAT: both-family, multi-interface, network and negated rules are kept and listed, never ticked',
        count($n['kept']) === 4 && $n['sources']['inet'] === ['opt3', 'TailscaleNetworks'] && $n['rules']['inet']['opt3'] === ['s-a1']);

    $s['snat_rules'] = ['s-n' => $rule('opt11', 'inet', 'opt3')];
    $s['snat_rules']['s-n']['fields']['nonat'] = '1';
    $n = wgct_edit_nat_state($s, 'opt11');
    wgct_check($t, 'edit NAT: a rule that says do not NAT is kept and listed as such; its source is not ticked',
        $n['sources']['inet'] === [] && $n['rules']['inet'] === [] && $n['kept'] === ['IPv4 on opt11 from opt3 to any (do not NAT)']);
    /* the rules of core that are no Source NAT rule: a legacy one loaded or not, and the automatic ones */
    $row = fn (string $origin, string $source, string $interface = 'opt11', string $family = 'inet'): array
        => ['interface' => $interface, 'ipprotocol' => $family, 'source' => $source, 'loaded' => true, 'origin' => $origin,
            'nonat' => false, 'narrow' => false, 'from' => [$source]];
    $other = $snap;
    array_push($other['core']['snat'], $row('legacy', 'lan'), $row('legacy', 'opt3', 'opt12,opt11', 'inet6'),
        $row('automatic', 'automatic'), $row('legacy', 'lan', 'opt12'));
    $n = wgct_edit_nat_state($other, 'opt11');
    $s = $snap;
    $s['core']['snat'] = [['loaded' => false] + $row('legacy', 'lan')];
    wgct_check($t, 'edit NAT: legacy and automatic rules on the interface are listed as kept, never ticked; one that is not loaded says so',
        $n['kept'] === ['IPv4 on opt11 from lan (legacy Outbound rule)', 'IPv6 on opt12,opt11 from opt3 (legacy Outbound rule)',
            'IPv4 on opt11 (automatic rules)']
        && wgct_edit_nat_state($s, 'opt11')['kept'] === ['IPv4 on opt11 from lan (legacy Outbound rule, not loaded)']
        && $n['sources'] === ['inet' => ['opt3', 'TailscaleNetworks'], 'inet6' => ['opt3']]
        && array_keys($n['rules']['inet']) === ['opt3', 'TailscaleNetworks', 'lan']
        && (wgct_edit_prefill($other, 'i-a')['form']['nat_kept'] ?? null) === $n['kept']);

    /* ---- only differences ---- */
    $p = $plan($keepA);
    wgct_check($t, 'edit: every current value, or nothing given => nothing to change, nothing to write',
        $p['errors'] === [] && $p['mode'] === 'none' && $p['changes'] === [] && $emptyWrites($p) && $plan($none)['mode'] === 'none');

    /* ---- NAT ---- */
    $p = $plan(['nat' => ['inet' => ['opt3', 'TailscaleNetworks', 'lan'], 'inet6' => ['opt3']]] + $keepA);
    wgct_check($t, 'edit: ticking a source adds one plain rule (destination any, the interface address); the disabled lan rule stays; filter reload only',
        $p['errors'] === [] && $p['mode'] === 'filter' && $p['nat'] === ['add' => [[
            'enabled' => '1', 'ipprotocol' => 'inet', 'source_net' => 'lan', 'destination_net' => 'any', 'target' => '',
            'description' => 'tun_a: outbound NAT from lan',
        ]], 'delete' => []] && $has($p['changes'], 'apply: filter reload') && $p['gateways']['update'] === []);
    $p = $plan(['nat' => ['inet' => ['opt3'], 'inet6' => ['opt3']]] + $keepA);
    wgct_check($t, 'edit: unticking a source deletes every rule with it and that family (its !LocalNetworks destination too), and nothing else',
        $p['mode'] === 'filter' && $p['nat'] === ['add' => [], 'delete' => ['s-a2']]);
    $s = $snap;
    $s['snat_rules']['s-a5'] = $rule('opt11', 'inet46', 'opt3');
    $p = $plan(['nat' => ['inet' => ['TailscaleNetworks'], 'inet6' => ['opt3']]] + $keepA, null, $s);
    wgct_check($t, 'edit: unticking IPv4 opt3 leaves the IPv6 opt3 rule and the both-family rule alone',
        $p['errors'] === [] && $p['nat']['delete'] === ['s-a1']);
    $p = $plan(['nat' => ['inet' => [], 'inet6' => ['opt3']]] + $keepA);
    wgct_check($t, 'edit: the last IPv4 source unticked => both rules deleted, with a nat-missing warning',
        $p['nat']['delete'] === ['s-a1', 's-a2'] && $has($p['changes'], 'WARNING nat-missing: no IPv4'));
    $drops = '; the rule Only NATed traffic into tunnels drops everything a LAN sends into this tunnel';
    $logs = $snap;
    $logs['rule_choices']['i-a'] = wgct_rule_with_words(wgct_rule_default(), ['inner_source' => 'log']);
    $off = $snap;
    $off['rule_switches']['inner_source']['option'] = false;
    $last = ['nat' => ['inet' => [], 'inet6' => ['opt3']]] + $keepA;
    wgct_check($t, 'edit: the nat-missing warning says that the NAT-only rule drops the traffic only where the rule blocks',
        $has($p['changes'], $drops) && array_filter([$plan($last, null, $logs), $plan($last, null, $off)],
            fn (array $q): bool => !$has($q['changes'], 'WARNING nat-missing: no IPv4') || $has($q['changes'], $drops)) === []);
    $p = $plan(['nat' => ['inet' => [], 'inet6' => []]] + $keepA, null, $other);
    wgct_check($t, 'edit: every source unticked => the plain Source NAT rules go, no legacy or automatic one, and those still cover both families',
        $p['errors'] === [] && $p['nat'] === ['add' => [], 'delete' => ['s-a1', 's-a2', 's-a3']] && !$has($p['changes'], 'WARNING'));
    $notLoaded = fn (string $mode): string => "WARNING Source NAT rules exist for this tunnel, but outbound NAT is set to {$mode}, so core does"
        . ' not load them. Set it to Hybrid on Firewall: NAT: Source NAT.';
    $inMode = function (string $mode, array $s, array $inet, array $inet6 = ['opt3']) use ($plan, $keepA): array {
        $s['core']['nat_mode'] = $mode;
        foreach ($s['core']['snat'] as $i => $r) {
            if ($r['origin'] !== 'automatic') {
                $s['core']['snat'][$i]['loaded'] = in_array($mode, ['hybrid', 'advanced'], true);
            }
        }
        return $plan(['nat' => ['inet' => $inet, 'inet6' => $inet6]] + $keepA, null, $s);
    };
    $lines = fn (array $p, string $needle): int => count(array_filter($p['changes'], fn (string $l): bool => str_contains($l, $needle)));
    $more = ['opt3', 'TailscaleNetworks', 'lan'];
    foreach (['automatic' => 'Automatic', 'disabled' => 'Disabled'] as $mode => $label) {
        $p = $inMode($mode, $snap, $more, ['opt3', 'lan']);
        wgct_check($t, "edit: sources added, outbound NAT {$mode} => one line says core does not load them, and the rules are written",
            count($p['nat']['add']) === 2 && $lines($p, $notLoaded($label)) === 1 && $lines($p, 'WARNING nat-missing') === 0);
    }
    wgct_check($t, 'edit: a source added, outbound NAT hybrid or advanced => no such line',
        $lines($inMode('hybrid', $snap, $more), 'does not load') === 0 && $lines($inMode('advanced', $snap, $more), 'does not load') === 0);
    wgct_check($t, 'edit: a source added where the automatic rules already cover IPv4 => still said: the added rule does nothing',
        $lines($inMode('automatic', $other, $more), $notLoaded('Automatic')) === 1);
    $p = $inMode('automatic', $other, ['opt3']);
    wgct_check($t, 'edit: a source removed where the automatic rules cover IPv4 => no warning',
        $p['nat']['delete'] === ['s-a2'] && $lines($p, 'WARNING') === 0);
    wgct_check($t, 'edit: a source removed, the rules left not loaded => said; none left => the nat-missing warning',
        $lines($inMode('automatic', $snap, ['opt3']), $notLoaded('Automatic')) === 1
        && $lines($inMode('automatic', $snap, []), 'WARNING nat-missing: no IPv4') === 1 && $lines($inMode('automatic', $snap, []), 'does not load') === 0);
    wgct_check($t, 'edit: nothing about outbound NAT changed => nothing said about the mode',
        $lines($inMode('automatic', $snap, ['opt3', 'TailscaleNetworks']), 'does not load') === 0);
    $s = $snap;
    $s['snat_rules']['s-n'] = $rule('opt11', 'inet', 'lan');
    $s['snat_rules']['s-n']['fields']['nonat'] = '1';
    $p = $plan(['nat' => ['inet' => [], 'inet6' => ['opt3']]] + $keepA, null, $s);
    wgct_check($t, 'edit: the last IPv4 source unticked beside a rule that says do not NAT => that rule stays and covers nothing',
        $p['nat']['delete'] === ['s-a1', 's-a2'] && $has($p['changes'], 'WARNING nat-missing: no IPv4'));
    /* a do-not-NAT rule before the added rule: the added one has the highest sequence */
    $behind = fn (string $source, string $rule = 'on tuna from any'): string => "WARNING outbound NAT on tuna IPv4 from {$source}: the"
        . " \"do not NAT\" rule {$rule} comes before it, so the added rule does nothing";
    $noNat = function (array $fields, string $sequence = '5') use ($snap, $rule): array {
        $s = $snap;
        $s['snat_rules']['s-n'] = ['sequence' => $sequence] + $rule('opt11', 'inet', 'any');
        $s['snat_rules']['s-n']['fields'] = $fields + ['nonat' => '1'] + $s['snat_rules']['s-n']['fields'];
        return $s;
    };
    $p = $plan(['nat' => ['inet' => $more, 'inet6' => ['opt3']]] + $keepA, null, $noNat([]));
    wgct_check($t, 'edit: a source added behind a do-not-NAT rule that matches everything => said for that source, and IPv4 has no outbound NAT',
        count($p['nat']['add']) === 1 && $lines($p, $behind('LAN')) === 1 && $lines($p, 'WARNING nat-missing: no IPv4') === 1 && $lines($p, 'WARNING') === 2);
    $p = $plan(['nat' => ['inet' => $more, 'inet6' => ['opt3']]] + $keepA, null, $noNat(['source_net' => 'lan'], '500'));
    wgct_check($t, 'edit: a source added behind a do-not-NAT rule of that source, the others translated => said for that source alone',
        $lines($p, $behind('LAN', 'on tuna from LAN')) === 1 && $lines($p, 'WARNING') === 1);
    $p = $plan(['nat' => ['inet' => $more, 'inet6' => ['opt3', 'lan']]] + $keepA, null, $noNat([], '500'));
    wgct_check($t, 'edit: a do-not-NAT rule after the rules that translate and before the added one => said, IPv4 still covered; the IPv6 source is not behind it',
        $lines($p, $behind('LAN')) === 1 && $lines($p, 'WARNING') === 1);
    $silent = fn (array $s): bool => $lines($plan(['nat' => ['inet' => $more, 'inet6' => ['opt3']]] + $keepA, null, $s), 'WARNING') === 0;
    wgct_check($t, 'edit: a narrower do-not-NAT rule, a disabled one, or one of another source before the added rule => nothing said',
        $silent($noNat(['destination_net' => 'LocalNetworks'])) && $silent($noNat(['protocol' => 'TCP']))
        && $silent(array_replace_recursive($noNat([]), ['snat_rules' => ['s-n' => ['enabled' => '0', 'fields' => ['enabled' => '0']]]]))
        && $silent($noNat(['source_net' => 'opt14'])));
    foreach (['wireguard' => ['WireGuard', []], 'TUNGRP' => ['TUNGRP', ['TUNGRP' => ['opt11']]]] as $group => [$name, $groups]) {
        $s = $noNat([]);
        $s['snat_rules']['s-n']['interface'] = $group;
        $s['core']['interface_groups'] = $groups;
        $p = $plan(['nat' => ['inet' => $more, 'inet6' => ['opt3']]] + $keepA, null, $s);
        wgct_check($t, "edit: a source added behind a do-not-NAT rule on the group {$group}, which contains the tunnel => said, with the rule named",
            $lines($p, $behind('LAN', "on {$name} from any")) === 1
            && $lines($p, "WARNING nat-missing: no IPv4 outbound NAT is left on tuna (the \"do not NAT\" rule on {$name} from any comes first);") === 1);
    }
    $s['core']['interface_groups'] = ['TUNGRP' => ['opt12']];
    wgct_check($t, 'edit: a do-not-NAT rule on a group that does not contain the tunnel => nothing said', $silent($s));
    foreach (['automatic' => 'Automatic', 'disabled' => 'Disabled'] as $mode => $label) {
        $p = $inMode($mode, $noNat([]), $more);
        wgct_check($t, "edit: a source added behind a do-not-NAT rule, outbound NAT {$mode} => both lines say the mode first, then the rule that would come first",
            $lines($p, "WARNING outbound NAT on tuna IPv4 from LAN: outbound NAT is set to {$label}, so core does not load the added rule, and"
                . ' the "do not NAT" rule on tuna from any would come before it') === 1
            && $lines($p, "WARNING nat-missing: no IPv4 outbound NAT is left on tuna (outbound NAT is set to {$label}, so core does not load the"
                . ' Source NAT rules, and the "do not NAT" rule on tuna from any would come first);') === 1
            && $lines($p, $notLoaded($label)) === 0 && $lines($p, 'does nothing') === 0);
    }
    $s = $noNat(['protocol' => 'TCP']);
    array_push($s['core']['snat'], ['nonat' => true, 'narrow' => true, 'from' => ['any']] + $row('legacy', 'any'),
        ['nonat' => true, 'from' => ['!opt3']] + $row('legacy', 'opt3'));
    wgct_check($t, 'edit NAT: a narrower do-not-NAT rule is listed as one for some of the traffic only, a negated source with its "!"',
        wgct_edit_nat_state($s, 'opt11')['kept'] === ['IPv4 on opt11 from any to any (do not NAT, only some of this traffic)',
            'IPv4 on opt11 from any (legacy Outbound rule, do not NAT, only some of this traffic)',
            'IPv4 on opt11 from !opt3 (legacy Outbound rule, do not NAT)']);
    $s = $snap;
    array_push($s['core']['snat'], ['nonat' => true, 'from' => ['any']] + $row('legacy', 'any'), $row('automatic', 'automatic'));
    wgct_check($t, 'edit: a legacy do-not-NAT rule comes after every Source NAT rule => nothing said for the added one; with the last source unticked IPv4 is missing',
        $silent($s) && $lines($plan(['nat' => ['inet' => [], 'inet6' => ['opt3']]] + $keepA, null, $s), 'WARNING nat-missing: no IPv4 outbound NAT is'
            . ' left on tuna (the "do not NAT" rule on tuna from any (legacy Outbound rule) comes first);') === 1
        && wgct_edit_nat_state($s, 'opt11')['kept'][0] === 'IPv4 on opt11 from any (legacy Outbound rule, do not NAT)');
    $p = $plan(['nat' => ['inet' => ['opt3', 'bogus', 'wireguard'], 'inet6' => ['opt3']]] + $keepA);
    wgct_check($t, 'edit: an unknown source, or a virtual interface key, is refused on nat4',
        $p['errors'] === ['nat4' => 'not an interface or alias: bogus, wireguard']);

    /* ---- monitor ---- */
    $p = $plan(['monitor' => '203.0.113.20'] + $keepA);
    wgct_check($t, 'edit: a new monitor updates the IPv4 gateway alone; the routes apply; both gateways replayed',
        $p['errors'] === [] && $p['mode'] === 'routes'
        && $p['gateways'] === ['update' => ['tun_a' => ['monitor' => '203.0.113.20']], 'add' => [], 'delete' => []]
        && $p['replay'] === ['tun_a', 'tun_a-ipv6'] && $has($p['changes'], 'gateway tun_a: monitor 203.0.113.9 -> 203.0.113.20')
        && $p['kernel_routes'] === [wgct_route_todo_key('g-a4', '203.0.113.9') => '203.0.113.9/32'] && $p['routes']['delete'] === []);
    $k1 = wgct_route_todo_key('g-a4', '203.0.113.9');
    wgct_check($t, 'edit: the old-monitor hand-off has a core-shaped, per-address todo key, so two pending ones never overwrite each other',
        preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/D', $k1) === 1 && $k1 === wgct_route_todo_key('g-a4', '203.0.113.9')
        && $k1 !== wgct_route_todo_key('g-a4', '203.0.113.20'));
    foreach ([['an IPv6 address', '2001:db8::1'], ['empty', ''], ['not an address', 'x']] as [$desc, $ip]) {
        wgct_check($t, "edit: a new monitor that is {$desc} => refused on monitor", isset($plan(['monitor' => $ip] + $keepA)['errors']['monitor']));
    }
    $s = $snap;
    $s['core']['gateways']['tun_a']['monitor'] = '';
    $p = $plan(['monitor' => '', 'nat' => ['inet' => ['opt3'], 'inet6' => ['opt3']]] + $keepA, null, $s);
    wgct_check($t, 'edit: a tunnel without a monitor, sent unchanged (empty) with a NAT change => no monitor error, filter only',
        $p['errors'] === [] && $p['mode'] === 'filter');
    $s = $snap;
    $s['core']['instances']['i-a']['mtu'] = '1500';
    $p1 = $plan(['mtu' => 1500] + $keepA, null, $s);
    $p2 = $plan(['mtu' => 1500] + $keepA);
    wgct_check($t, 'edit: an instance MTU outside the range, sent unchanged => no MTU error; a new MTU outside it => refused on mtu',
        $p1['errors'] === [] && $p1['mode'] === 'none' && isset($p2['errors']['mtu']));
    foreach ([
        ['another gateway\'s monitor', '203.0.113.10'],
        ['a DNS server', '203.0.113.53'],
        ['a WireGuard endpoint', '198.51.100.11'],
        ['another gateway\'s address', '10.2.0.5'],
    ] as [$desc, $ip]) {
        wgct_check($t, "edit: a monitor that is {$desc} => refused on monitor", isset($plan(['monitor' => $ip] + $keepA)['errors']['monitor']));
    }
    $p = $plan(['monitor' => '203.0.113.20', 'nat' => ['inet' => ['opt3'], 'inet6' => ['opt3']]] + $keepA);
    wgct_check($t, 'edit: monitor and NAT together => the routes apply alone (its interface routes configure ends with a filter reload)',
        $p['mode'] === 'routes' && $p['nat']['delete'] === ['s-a2']);

    /* ---- MTU ---- */
    $p = $plan(['mtu' => 1400] + $keepA);
    wgct_check($t, 'edit: a new MTU writes the instance MTU; the tunnel apply with its restart',
        $p['instance'] === ['mtu' => '1400'] && $p['mode'] === 'tunnel' && $has($p['changes'], 'apply: the tunnel apply'));
    $s = $snap;
    $s['core']['interfaces']['opt11']['mtu'] = '1300';
    $p = $plan(['mtu' => 1400] + $keepA, null, $s);
    wgct_check($t, 'edit: an MTU the interface overrides => written, and the preview says the mtu-override finding stays',
        $p['instance'] === ['mtu' => '1400'] && $has($p['changes'], 'NOTE mtu-override: interface opt11 sets its own MTU 1300'));

    /* ---- bound WAN ---- */
    $p = $plan(['wan' => 'WAN_B'] + $keepA);
    wgct_check($t, 'edit: a new WAN re-points the endpoint route, deletes nothing, and restarts the tunnel',
        $p['routes'] === ['add' => [], 'update' => ['r-a' => ['gateway' => 'WAN_B']], 'delete' => []] && $p['mode'] === 'tunnel'
        && $has($p['changes'], 'static route 198.51.100.10/32: via WAN_A -> WAN_B'));
    foreach ([['a WireGuard gateway', 'tun_b'], ['a sentinel', 'NO_DEFAULT4'], ['no gateway', 'NOPE']] as [$desc, $wan]) {
        wgct_check($t, "edit: a WAN that is {$desc} => refused on wan", isset($plan(['wan' => $wan] + $keepA)['errors']['wan']));
    }
    $s = $snap;
    $s['core']['peers']['p-a']['serveraddress'] = '198.51.100.20';
    $p1 = $plan(['wan' => 'WAN_B'] + $none, null, $s);
    $p2 = $plan(['monitor' => '203.0.113.20'] + $none, null, $s);
    wgct_check($t, 'edit: an unbound tunnel keeps Rebind for its WAN, and is otherwise editable',
        str_contains($p1['errors']['wan'] ?? '', 'Rebind') && $p2['errors'] === [] && $p2['mode'] === 'routes');
    $s = $snap;
    $s['core']['peers']['p-x']['serveraddress'] = '198.51.100.10';
    $p = $plan(['wan' => 'WAN_B'] + $keepA, null, $s);
    wgct_check($t, 'edit: a WAN move of an endpoint another instance\'s peer also uses => refused on wan, naming it; nothing written',
        str_contains($p['errors']['wan'] ?? '', 'site_x') && $emptyWrites($p));

    /* ---- IPv6 ---- */
    $p = $plan(['uuid' => 'i-b', 'nat' => ['inet' => null, 'inet6' => ['opt3']]] + $none);
    wgct_check($t, 'edit: IPv6 NAT sources for a tunnel whose IPv6 stays off => refused on nat6, never ignored',
        str_contains($p['errors']['nat6'] ?? '', 'IPv6 is off') && $plan(['uuid' => 'i-b', 'nat' => ['inet' => null, 'inet6' => []]] + $none)['errors'] === []);
    $p = $plan(['unique' => false] + $keepA);
    wgct_check($t, 'edit: a changed unique-addressing flag without a replacement config => refused on unique; the current value passes',
        str_contains($p['errors']['unique'] ?? '', 'replacement config') && $plan($keepA)['errors'] === []);
    $p = $plan(['ipv6' => false] + $keepA);
    wgct_check($t, 'edit: IPv6 off deletes the IPv6 gateway, the IPv6 tunnel address, ::/0 from the peer and the IPv6 NAT rules',
        $p['errors'] === [] && $p['mode'] === 'tunnel' && $p['gateways']['delete'] === ['g-a6']
        && $p['instance'] === ['tunneladdress' => '192.0.2.2/32'] && $p['peer'] === ['tunneladdress' => '0.0.0.0/0']
        && $p['nat'] === ['add' => [], 'delete' => ['s-a3']] && $p['replay'] === ['tun_a']);
    $s = $snap;
    $s['core']['instances']['i-a']['tunneladdress'][] = 'bad';
    wgct_check($t, 'edit: a tunnel address of no family is refused by name',
        $plan(['ipv6' => false] + $keepA, null, $s)['errors']
            === ['general' => 'tunnel address bad is not an IP address; correct it on VPN > WireGuard > Instances']);
    $s = $snap;
    $s['peer_fields']['p-a']['tunneladdress'] = '0.0.0.0/0,bogus:entry,::/0';
    wgct_check($t, 'edit: an allowed IP of no family is refused by name',
        $plan(['ipv6' => false] + $keepA, null, $s)['errors']
            === ['general' => 'allowed IP bogus:entry of the peer is not an IP network; correct it on VPN > WireGuard > Peers']);
    $refs = [['id' => 'group:g6', 'what' => 'gateway group g6', 'gateways' => ['tun_a-ipv6'], 'interfaces' => []]];
    $p = $plan(['ipv6' => false] + $keepA, null, null, $refs);
    wgct_check($t, 'edit: IPv6 off while a group lists the IPv6 gateway => refused, naming it',
        str_contains($p['errors']['ipv6'] ?? '', 'gateway group g6 uses gateway tun_a-ipv6'));
    wgct_check($t, 'edit: IPv6 on without a replacement config => refused on ipv6',
        isset($plan(['uuid' => 'i-b', 'ipv6' => true] + $none)['errors']['ipv6']));
    $p = $plan(['uuid' => 'i-b', 'ipv6' => true, 'monitor6' => '2001:db8:ffff::32', 'nat' => ['inet' => null, 'inet6' => ['opt3']]] + $none,
        $swapB(['addresses' => ['inet' => ['192.0.2.2/32'], 'inet6' => ['2001:db8::2:2/128']]]));
    $g6 = $p['gateways']['add'][0] ?? [];
    wgct_check($t, 'edit: IPv6 on with a config that has an IPv6 address => fd00::2:1 (the plugin\'s address scheme), a forced-down tun_b-ipv6 at fd00::2:2, ::/0, the IPv6 NAT; keys and route untouched',
        $p['errors'] === [] && $p['mode'] === 'tunnel' && $p['instance'] === ['tunneladdress' => '192.0.2.2/32,fd00::2:1/128']
        && $p['peer'] === ['tunneladdress' => '0.0.0.0/0,::/0'] && ($g6['name'] ?? '') === 'tun_b-ipv6' && ($g6['gateway'] ?? '') === 'fd00::2:2'
        && ($g6['force_down'] ?? '') === '1' && ($g6['interface'] ?? '') === 'opt12'
        && ($g6['monitor'] ?? '') === '2001:db8:ffff::32' && ($g6['monitor_noroute'] ?? '') === '1' && ($g6['monitor_disable'] ?? '') === '0' && count($p['nat']['add']) === 1
        && $p['nat']['add'][0]['ipprotocol'] === 'inet6' && $p['swap_keys'] === false
        && $p['routes'] === ['add' => [], 'update' => [], 'delete' => []] && $p['replay'] === ['tun_b', 'tun_b-ipv6']);
    wgct_check($t, 'edit: (3.5a) the IPv6 gateway turned on starts forced down as the mirror\'s hold: a record with the live boot, following tun_b',
        $p['holds'] === [['name' => 'tun_b-ipv6', 'boot' => $snap['boot_id'], 'underlay' => 'tun_b']]);
    $s = $snap;
    $s['boot_id'] = '';
    $p = $plan(['uuid' => 'i-b', 'ipv6' => true, 'monitor6' => '2001:db8:ffff::32', 'nat' => ['inet' => null, 'inet6' => ['opt3']]] + $none,
        $swapB(['addresses' => ['inet' => ['192.0.2.2/32'], 'inet6' => ['2001:db8::2:2/128']]]), $s);
    wgct_check($t, 'edit: (3.5a) kern.boot_id unreadable => still forced down, no hold record, and the change list says to untick it by hand',
        $p['errors'] === [] && $p['holds'] === [] && (($p['gateways']['add'][0] ?? [])['force_down'] ?? '') === '1'
        && $has($p['changes'], 'kern.boot_id cannot be read, so the health mirror cannot record this hold: untick force_down on tun_b-ipv6 once the tunnel is up'));
    wgct_check($t, 'edit: (3.5a) IPv6 off and an edit that adds no IPv6 gateway => no hold record',
        $plan(['ipv6' => false] + $keepA)['holds'] === [] && $plan(['monitor6' => '2001:db8:ffff::30'] + $keepA)['holds'] === []);
    /* turning IPv6 on writes fd00::2:2 and, with unique addressing (the default here), fd00::2:1 */
    $on = ['uuid' => 'i-b', 'ipv6' => true, 'monitor6' => '2001:db8:ffff::32', 'nat' => ['inet' => null, 'inet6' => ['opt3']]] + $none;
    $onSwap = $swapB(['addresses' => ['inet' => ['192.0.2.2/32'], 'inet6' => ['2001:db8::2:2/128']]]);
    $s = $snap;
    $s['clash_nets']['inet6'][] = 'fd00::/64';
    $s1 = $snap;
    $s1['clash_nets']['inet6'][] = 'fd00::2:0/127';
    $s4 = $snap;
    $s4['clash_nets']['inet'][] = '10.2.0.0/24';
    $refused = fn (array $p, string $addr, string $net): bool => ($p['errors']['ipv6'] ?? '')
        === "{$addr}, the plugin's address for instance 2, lies inside {$net} on this firewall; free that range or remove the overlapping network"
        && $p['gateways']['add'] === [];
    $s0 = $snap;
    $s0['clash_nets'] = null;
    wgct_check($t, 'edit: IPv6 on whose fd00::N:2 or fd00::N:1 lies inside an own network => refused by name; the saved IPv4 far gateway is not checked; unread networks refuse with a retry',
        $refused($plan($on, $onSwap, $s), 'fd00::2:2', 'fd00::/64') && $refused($plan($on, $onSwap, $s1), 'fd00::2:1', 'fd00::2:0/127')
        && $plan($on, $onSwap, $s4)['errors'] === []
        && str_contains($plan($on, $onSwap, $s0)['errors']['ipv6'] ?? '', 'could not read this firewall\'s networks'));

    /* ---- the IPv6 monitor ---- */
    $r0 = wgct_edit_request(['monitor6' => ''], $u);
    $r1 = wgct_edit_request(['monitor6' => ' 2001:db8:ffff::30 '], $u);
    $r2 = wgct_edit_request(['monitor6' => 7], $u);
    wgct_check($t, 'edit monitor6: (a) empty means unchanged; a value is trimmed; a non-string is a field error',
        $r0['errors'] === [] && $r0['req']['monitor6'] === null && $r1['req']['monitor6'] === '2001:db8:ffff::30'
        && isset($r2['errors']['monitor6']));
    $p = $plan(['monitor6' => '2001:db8:ffff::30'] + $keepA);
    wgct_check($t, 'edit monitor6: (b) a new monitor writes the monitored shape with the IPv4 thresholds; routes apply; every monitor restarts',
        $p['errors'] === [] && $p['mode'] === 'routes'
        && ($p['gateways']['update']['tun_a-ipv6'] ?? null) === wgct_gw6_monitor_fields('tun_a-ipv6', '2001:db8:ffff::30', $snap['gateway_fields']['tun_a'])
        && $has($p['changes'], 'every gateway monitor restarts') && in_array('tun_a-ipv6', $p['replay'], true));
    $p = $plan(['monitor6' => '2001:DB8:FFFF:0::9'] + $keepA);
    wgct_check($t, 'edit monitor6: (c) the current monitor, spelled differently, on a sound gateway => nothing to do',
        $p['errors'] === [] && $p['mode'] === 'none' && $emptyWrites($p));
    $s = $snap;
    $s['core']['gateways']['tun_a-ipv6']['monitor_noroute'] = false;
    $p = $plan($keepA, null, $s);
    wgct_check($t, 'edit monitor6: (d) the current monitor on a gateway core would route => re-saved (the repair)',
        $p['errors'] === [] && ($p['gateways']['update']['tun_a-ipv6']['monitor_noroute'] ?? '') === '1' && $p['mode'] === 'routes');
    $s = $snap;
    $s['core']['ipv6_routes'] = false;
    wgct_check($t, 'edit monitor6: (e) the current monitor while only the routes switch is off => nothing to do (Edit cannot fix it)',
        $plan($keepA, null, $s)['mode'] === 'none');
    $p = $plan(['nat' => ['inet' => ['opt3'], 'inet6' => ['opt3']]] + $keepA);
    wgct_check($t, 'edit monitor6: (f) a NAT-only GUI edit of a monitored tunnel stays a filter reload and leaves the IPv6 gateway alone',
        $p['errors'] === [] && $p['mode'] === 'filter' && $p['gateways']['update'] === []);
    $s = $snap;
    $s['core']['gateways']['WAN_A6']['monitor'] = '2001:db8:ffff::31';
    wgct_check($t, 'edit monitor6: (g) another gateway\'s monitor => refused on monitor6',
        str_contains($plan(['monitor6' => '2001:db8:ffff::31'] + $keepA, null, $s)['errors']['monitor6'] ?? '', 'the monitor of WAN_A6'));
    $p = $plan(['uuid' => 'i-b', 'ipv6' => true, 'nat' => ['inet' => null, 'inet6' => ['opt3']]] + $none,
        $swapB(['addresses' => ['inet' => ['192.0.2.2/32'], 'inet6' => ['2001:db8::2:2/128']]]));
    wgct_check($t, 'edit monitor6: (h) turning IPv6 on without a monitor => refused on monitor6, no gateway added',
        str_contains($p['errors']['monitor6'] ?? '', 'required when turning IPv6 on') && $p['gateways']['add'] === []);
    wgct_check($t, 'edit monitor6: (i) a monitor for a tunnel whose IPv6 stays off => refused',
        str_contains($plan(['uuid' => 'i-b', 'monitor6' => '2001:db8:ffff::33'] + $none)['errors']['monitor6'] ?? '', 'IPv6 is off'));
    $s = $snap;
    $s['local6'] = null;
    wgct_check($t, 'edit monitor6: (j) the firewall\'s addresses unreadable => a new monitor is refused with a retry',
        str_contains($plan(['monitor6' => '2001:db8:ffff::30'] + $keepA, null, $s)['errors']['monitor6'] ?? '', 'could not read'));
    wgct_check($t, 'edit monitor6: (k) ... while the current monitor needs no check at all',
        $plan($keepA, null, $s)['errors'] === []);
    wgct_check($t, 'edit monitor6: (k2) ... and an Edit that sends no monitor at all',
        $plan(['uuid' => 'i-b'] + $none, null, $s)['errors'] === []);
    $pa = wgct_edit_prefill($snap, 'i-a');
    $pb = wgct_edit_prefill($snap, 'i-b');
    wgct_check($t, 'edit monitor6: (l) the prefill carries the current IPv6 monitor, empty without one',
        ($pa['form']['monitor6'] ?? null) === '2001:db8:ffff::9' && ($pb['form']['monitor6'] ?? null) === '');
    wgct_check($t, 'edit monitor6: (m) turning IPv6 off from the GUI (current monitor sent along) is not refused on monitor6',
        !isset($plan(['ipv6' => false] + $keepA)['errors']['monitor6']));

    /* ---- server swap ---- */
    /* ---- the peer label ---- */
    $peerApply = 'apply: WireGuard reads tun_a\'s new configuration (template reload, wireguard configure tun_a only), then a filter reload;'
        . ' a tunnel the plugin created is not restarted, an instance whose routes core manages is reloaded by core';
    $routesApply = 'apply: template reload and wireguard configure (tun_a only; WireGuard rereads a changed file),'
        . ' then interface routes configure (gateways and monitors; it ends with a filter reload)';
    $p = $plan(['peer_label' => 'tun_a'] + $none);
    wgct_check($t, 'edit peer label: the current name is no change (mode none, no peer write, no lines)',
        $p['errors'] === [] && $p['mode'] === 'none' && $p['peer'] === [] && $p['changes'] === []);
    $p = $plan(['peer_label' => 'srv-2'] + $none);
    wgct_check($t, 'edit peer label: a new label alone renames the peer, apply mode peer',
        $p['errors'] === [] && $p['mode'] === 'peer' && $p['peer'] === ['name' => 'srv-2']
        && $p['changes'] === ['peer tun_a: name tun_a -> srv-2', $peerApply]);
    wgct_check($t, 'edit peer label: a label alone replays none of the tunnel\'s gateways (no gateway written, no monitor restarted): the plan names them, the save hands on none',
        $p['mode'] === 'peer' && $p['replay'] === ['tun_a', 'tun_a-ipv6'] && wgct_edit_replayed($p) === []);
    $p = $plan(['peer_label' => 'srv-2', 'nat' => ['inet' => ['opt3'], 'inet6' => null]] + $none);
    wgct_check($t, 'edit peer label: with a NAT change the mode is peer, not filter',
        $p['errors'] === [] && $p['mode'] === 'peer' && $p['nat']['delete'] !== []);
    $p = $plan(['peer_label' => 'srv-2', 'monitor' => '203.0.113.20'] + $none);
    wgct_check($t, 'edit peer label: with a monitor change the mode is routes',
        $p['errors'] === [] && $p['mode'] === 'routes' && $p['peer'] === ['name' => 'srv-2']);
    wgct_check($t, 'edit peer label: the peer and routes apply lines name the edited tunnel alone, word for word',
        $plan(['peer_label' => 'srv-2'] + $none)['changes'][1] === $peerApply && end($p['changes']) === $routesApply);
    wgct_check($t, 'edit peer label: with a monitor change both gateways are replayed, as routes replays them: the save hands both on',
        $p['mode'] === 'routes' && $p['replay'] === ['tun_a', 'tun_a-ipv6'] && wgct_edit_replayed($p) === ['tun_a', 'tun_a-ipv6']);
    $p = $plan(['uuid' => 'i-b', 'peer_label' => 'srv-2'] + $none, $swapB(['peer_pubkey' => $key('L')], $key('K'), false));
    wgct_check($t, 'edit peer label: inside a swap the name rides the swap\'s peer write, mode tunnel',
        $p['errors'] === [] && $p['mode'] === 'tunnel' && ($p['peer']['name'] ?? '') === 'srv-2' && ($p['peer']['pubkey'] ?? '') === $key('L')
        && $has($p['changes'], 'peer tun_b: name tun_b -> srv-2'));
    $p = $plan(['uuid' => 'i-b', 'wan' => 'WAN_A', 'peer_label' => 'srv-2'] + $none, $swapB(['endpoint_ip' => '198.51.100.40']));
    wgct_check($t, 'edit peer label: a swap to a new endpoint carries the name with serveraddress and serverport in one peer write, mode tunnel',
        $p['errors'] === [] && $p['mode'] === 'tunnel'
        && $p['peer'] === ['serveraddress' => '198.51.100.40', 'serverport' => '51820', 'name' => 'srv-2']
        && $has($p['changes'], 'peer tun_b: name tun_b -> srv-2'));
    $p = $plan(['uuid' => 'i-b', 'wan' => 'WAN_A'] + $none, $swapB(['endpoint_ip' => '198.51.100.40']));
    wgct_check($t, 'edit peer label: a swap without a label writes no name', $p['errors'] === [] && !isset($p['peer']['name']));
    wgct_check($t, 'edit peer label: a name another peer holds is refused on peer_label, as Create refuses it',
        ($plan(['peer_label' => 'tun_b'] + $none)['errors']['peer_label'] ?? '') === 'a WireGuard peer named tun_b already exists');
    wgct_check($t, 'edit peer label: a label outside core\'s mask is refused, naming it',
        str_contains($plan(['peer_label' => 'a b'] + $none)['errors']['peer_label'] ?? '', 'a b'));
    $s = $snap;
    $s['core']['peers']['p-a']['name'] = 'a b';
    $p = $plan(['peer_label' => 'a b'] + $none, null, $s);
    wgct_check($t, 'edit peer label: an unchanged name core accepted earlier is not judged again',
        $p['errors'] === [] && $p['mode'] === 'none');
    $s = $snap;
    $s['core']['interfaces']['opt11']['mtu'] = '1300';
    $override = 'NOTE mtu-override: interface opt11 sets its own MTU 1300, which wins over the instance MTU;'
        . ' the finding stays until Interfaces > opt11 clears it';
    $instead = fn (string $mode): string => $override . "; so this edit runs the tunnel apply instead of the {$mode} apply:"
        . ' WireGuard\'s reread alone could set wg1 to the instance MTU 1420, and only the restart applies 1300 again';
    $mtuNotes = fn (array $p): array => array_values(array_filter($p['changes'], fn (string $l): bool => str_starts_with($l, 'NOTE mtu-override')));
    $p = $plan(['peer_label' => 'srv-2'] + $none, null, $s);
    wgct_check($t, 'edit peer label: a rename under an interface MTU overriding a set instance MTU runs the tunnel apply, and says why',
        $p['errors'] === [] && $p['mode'] === 'tunnel' && $p['peer'] === ['name' => 'srv-2'] && $p['instance'] === []
        && $mtuNotes($p) === [$instead('peer')] && $has($p['changes'], 'apply: the tunnel apply'));
    wgct_check($t, 'edit peer label: ... and its tunnel apply replays the tunnel\'s gateways, as every tunnel apply does',
        wgct_edit_replayed($p) === ['tun_a', 'tun_a-ipv6']);
    $p = $plan(['peer_label' => 'srv-2', 'monitor' => '203.0.113.20'] + $none, null, $s);
    wgct_check($t, 'edit peer label: ... with a monitor change too, instead of the routes apply',
        $p['mode'] === 'tunnel' && $mtuNotes($p) === [$instead('routes')]);
    $p = $plan(['monitor' => '203.0.113.20'] + $none, null, $s);
    wgct_check($t, 'edit mtu-override: a monitor change alone runs the tunnel apply too (routes rereads the file)',
        $p['mode'] === 'tunnel' && $mtuNotes($p) === [$instead('routes')]);
    $p = $plan(['nat' => ['inet' => ['opt3'], 'inet6' => null]] + $none, null, $s, [], 'peer');
    wgct_check($t, 'edit mtu-override: a NAT change while a rename\'s peer apply is pending runs the tunnel apply, not the peer apply it owes',
        $p['mode'] === 'tunnel' && $has($p['changes'], 'still needs the peer apply') && $mtuNotes($p) === [$instead('peer')]);
    $p = $plan(['peer_label' => 'srv-2'] + $none, null, $s, [], 'first');
    wgct_check($t, 'edit peer label: with Create\'s apply pending it is the tunnel apply already: the finding noted once, no switch',
        $p['mode'] === 'tunnel' && $has($p['changes'], 'still needs the tunnel apply') && $mtuNotes($p) === [$override]);
    $s2 = $s;
    $s2['core']['instances']['i-a']['mtu'] = '';
    $p = $plan(['peer_label' => 'srv-2'] + $none, null, $s2);
    wgct_check($t, 'edit peer label: a rename on an instance without an MTU stays the peer apply (the reread sets none), the finding noted',
        $p['mode'] === 'peer' && $mtuNotes($p) === [$override]);
    $p = $plan(['peer_label' => 'srv-2', 'mtu' => 1400] + $none, null, $s);
    wgct_check($t, 'edit peer label: a rename with a new MTU the interface overrides says it once, as the MTU change says it',
        $p['mode'] === 'tunnel' && $mtuNotes($p) === [$override]);
    $p = $plan(['peer_label' => 'srv-2', 'mtu' => 1300] + $none, null, $s);
    wgct_check($t, 'edit peer label: a rename with a new MTU equal to the interface MTU says nothing about it',
        $p['mode'] === 'tunnel' && $mtuNotes($p) === []);
    $p = $plan(['nat' => ['inet' => ['opt3'], 'inet6' => null]] + $none, null, $s);
    wgct_check($t, 'edit peer label: no rename, no tunnel apply: a NAT change under the override stays the filter apply',
        $p['mode'] === 'filter' && $mtuNotes($p) === []);
    wgct_check($t, 'edit peer label: no mtu-override line on a tunnel without the override',
        !$has($plan(['peer_label' => 'srv-2'] + $none)['changes'], 'mtu-override'));

    /* ---- an apply still pending ---- */
    $p = $plan(['peer_label' => 'srv-2'] + $none, null, null, [], 'routes');
    wgct_check($t, 'edit pending: a label alone on a tunnel whose routes apply is pending runs that routes apply, and the preview says so',
        $p['errors'] === [] && $p['mode'] === 'routes'
        && $p['changes'] === [
            'peer tun_a: name tun_a -> srv-2',
            'NOTE apply-pending: an earlier change to tun_a still needs the routes apply, so this edit runs it instead of its own peer apply',
            $routesApply,
        ]);
    wgct_check($t, 'edit pending: the pending routes apply replays the tunnel\'s gateways, as the Apply button\'s routes apply does',
        wgct_edit_replayed($p) === ['tun_a', 'tun_a-ipv6']);
    $p = $plan(['peer_label' => 'srv-2'] + $none, null, null, [], 'first');
    wgct_check($t, 'edit pending: a pending first apply (Create\'s) is run as the tunnel apply, as the Apply button runs it',
        $p['mode'] === 'tunnel' && $has($p['changes'], 'still needs the tunnel apply') && $has($p['changes'], 'apply: the tunnel apply'));
    $p = $plan(['peer_label' => 'srv-2'] + $none, null, null, [], 'filter');
    wgct_check($t, 'edit pending: a weaker pending apply changes nothing (the edit\'s own apply covers it)',
        $p['mode'] === 'peer' && $p['changes'] === ['peer tun_a: name tun_a -> srv-2', $peerApply]);
    $p = $plan(['peer_label' => 'tun_a'] + $none, null, null, [], 'tunnel');
    wgct_check($t, 'edit pending: an edit that changes nothing saves and applies nothing, whatever is pending',
        $p['mode'] === 'none' && $p['changes'] === []);

    $p = $plan(['uuid' => 'i-b'] + $none, $swapB(['peer_pubkey' => $key('L'), 'has_psk' => true], $key('K'), false));
    wgct_check($t, 'edit: a new config for the same server replaces the keys only; no route change; no private key in the plan',
        $p['errors'] === [] && $p['swap_keys'] === true && $p['instance'] === ['pubkey' => $key('K')] && $p['peer'] === ['pubkey' => $key('L')]
        && $p['routes'] === ['add' => [], 'update' => [], 'delete' => []] && $p['mode'] === 'tunnel'
        && !isset($p['instance']['privkey']) && !isset($p['peer']['psk']));
    $p = $plan(['uuid' => 'i-b', 'wan' => 'WAN_A'] + $none, $swapB(['endpoint_ip' => '198.51.100.40']));
    wgct_check($t, 'edit: a new endpoint deletes the old endpoint route (with its kernel route) and routes the new one via the chosen WAN',
        $p['errors'] === [] && $p['routes'] === [
            'add' => [['network' => '198.51.100.40/32', 'gateway' => 'WAN_A', 'descr' => 'wireguard - tun_b', 'enabled' => '1']],
            'update' => [], 'delete' => ['r-b' => '198.51.100.11/32'],
        ] && $p['peer'] === ['serveraddress' => '198.51.100.40', 'serverport' => '51820'] && $p['mode'] === 'tunnel' && $p['swap_keys'] === false);
    $s = $snap;
    $s['core']['peers']['p-x']['serveraddress'] = '198.51.100.11';
    $p = $plan(['uuid' => 'i-b'] + $none, $swapB(['endpoint_ip' => '198.51.100.40']), $s);
    wgct_check($t, 'edit: another instance\'s peer still uses the old endpoint => its route is kept',
        $p['errors'] === [] && $p['routes']['delete'] === [] && $has($p['changes'], 'KEEP static route 198.51.100.11/32'));
    $p = $plan(['uuid' => 'i-b'] + $none, $swapB(['peer_pubkey' => $key('L')], $key('K')), $s);
    wgct_check($t, 'edit: new keys for the same endpoint, which another instance also uses => allowed: the keys only, no route work',
        $p['errors'] === [] && $p['swap_keys'] === true && $p['routes'] === ['add' => [], 'update' => [], 'delete' => []]);
    $p = $plan(['uuid' => 'i-b', 'wan' => 'WAN_A'] + $none, $swapB(['endpoint_ip' => '203.0.113.9']));
    wgct_check($t, 'edit: a new endpoint that is a gateway\'s monitor IP => refused on config (dpinger\'s host route would capture it)',
        str_contains($p['errors']['config'] ?? '', 'monitor of tun_a') && $p['routes'] === ['add' => [], 'update' => [], 'delete' => []]);
    $p = $plan(['uuid' => 'i-b', 'wan' => 'WAN_B'] + $none, $swapB(['endpoint_ip' => '198.51.100.10']));
    wgct_check($t, 'edit: a new endpoint another managed tunnel uses (routed via another WAN) => refused on config, naming that tunnel; no route planned',
        str_contains($p['errors']['config'] ?? '', 'already the endpoint of tun_a')
        && $p['routes'] === ['add' => [], 'update' => [], 'delete' => []]);
    $s = $snap;
    $s['core']['peers']['p-x']['serveraddress'] = '198.51.100.50';
    $p = $plan(['uuid' => 'i-b', 'wan' => 'WAN_A'] + $none, $swapB(['endpoint_ip' => '198.51.100.50']), $s);
    wgct_check($t, 'edit: a new endpoint an unmanaged instance\'s peer uses => refused on config, naming it',
        str_contains($p['errors']['config'] ?? '', 'site_x'));
    $p = $plan(['uuid' => 'i-b'] + $none, $swapB());
    wgct_check($t, 'edit: an identical config (same keys, preshared key, endpoint, addresses) => nothing to change',
        $p['errors'] === [] && $p['mode'] === 'none' && $p['changes'] === [] && $emptyWrites($p));
    $swapA = ['public' => ['addresses' => ['inet' => ['192.0.2.2/32'], 'inet6' => []], 'peer_pubkey' => $key('P'),
                           'endpoint_ip' => '198.51.100.10', 'endpoint_port' => '51820', 'has_psk' => false],
              'own_pubkey' => $key('E'), 'psk_same' => true];
    $p1 = $plan($none, $swapA);
    $p2 = $plan(['ipv6' => false] + $none, $swapA);
    wgct_check($t, 'edit: a config without IPv6 on a tunnel with IPv6 => refused, unless the same edit turns IPv6 off',
        str_contains($p1['errors']['ipv6'] ?? '', 'no IPv6 Address') && $p2['errors'] === [] && $p2['gateways']['delete'] === ['g-a6']);
    /* (a) swap to an IPv6 endpoint, gateway named */
    $p = $plan(['uuid' => 'i-b', 'wan' => 'WAN_A6'] + $none, $swapB(['endpoint_ip' => '2001:db8::40']));
    wgct_check($t, 'edit (a): swap to IPv6 with an IPv6 gateway => /128 added, old /32 deleted, mode tunnel',
        $p['errors'] === [] && $p['mode'] === 'tunnel'
        && $p['routes']['add'] === [['network' => '2001:db8::40/128', 'gateway' => 'WAN_A6', 'descr' => 'wireguard - tun_b', 'enabled' => '1']]
        && isset($p['routes']['delete']['r-b']));
    /* (b) inferred: WAN_B's interface has no IPv6 gateway, WAN_A's has exactly one */
    $p = $plan(['uuid' => 'i-d'] + $none, $swapB(['endpoint_ip' => '2001:db8::41']));
    wgct_check($t, 'edit (b): swap to IPv6 with no gateway named => the single IPv6 gateway on the bound interface',
        $p['errors'] === [] && ($p['routes']['add'][0]['gateway'] ?? '') === 'WAN_A6' && $has($p['changes'], 'bound to WAN_A6'));
    /* (c) no IPv6 gateway on the bound interface => refused */
    $p = $plan(['uuid' => 'i-b'] + $none, $swapB(['endpoint_ip' => '2001:db8::42']));
    wgct_check($t, 'edit (c): swap to IPv6 with no IPv6 gateway on the bound interface => refused on wan',
        ($p['errors']['wan'] ?? '') === 'the new endpoint is IPv6: choose an IPv6 gateway');
    /* (d) a WAN move must use the endpoint's family */
    $p = $plan(['uuid' => 'i-a', 'wan' => 'WAN_A6'] + $none);
    wgct_check($t, 'edit (d): moving an IPv4 endpoint to an IPv6 gateway => refused on wan',
        ($p['errors']['wan'] ?? '') === 'WAN_A6 is IPv6; this endpoint is IPv4');
    /* (e) a WAN move repairs a family mismatch on an IPv6 endpoint */
    $s = $snap;
    $s['core']['peers']['p-d']['serveraddress'] = '2001:db8::13';
    $s['core']['routes']['r-d'] = ['network' => '2001:db8::13/128', 'gateway' => 'WAN_A', 'enabled' => true];
    $p = $plan(['uuid' => 'i-d', 'wan' => 'WAN_A6'] + $none, null, $s);
    wgct_check($t, 'edit (e): moving an IPv6 endpoint from an IPv4 to an IPv6 gateway => route updated',
        $p['errors'] === [] && ($p['routes']['update']['r-d']['gateway'] ?? '') === 'WAN_A6');
    /* (f) canonical: another instance's endpoint in another notation is still shared */
    $s['core']['peers']['p-x']['serveraddress'] = '2001:DB8:0::44';
    $p = $plan(['uuid' => 'i-b', 'wan' => 'WAN_A6'] + $none, $swapB(['endpoint_ip' => '2001:db8::44']), $s);
    wgct_check($t, 'edit (f): a swap onto another instance\'s endpoint written differently => refused on config',
        str_contains($p['errors']['config'] ?? '', '2001:db8::44 is already the endpoint of'));
    /* (g) the GUI always sends the current WAN, never null: that still counts as "none named" for inference */
    $p = $plan(['uuid' => 'i-d', 'wan' => 'WAN_A'] + $none, $swapB(['endpoint_ip' => '2001:db8::45']));
    wgct_check($t, 'edit (g): a GUI-shaped swap to IPv6 (wan = the current IPv4 gateway) => inferred IPv6 gateway',
        $p['errors'] === [] && ($p['routes']['add'][0]['gateway'] ?? '') === 'WAN_A6');
    /* (h) an unsaved bound gateway (no family to compare) skips inference; the route block's own error stands */
    $s = $snap;
    $s['core']['routes']['r-d']['gateway'] = 'NOPE';
    $p = $plan(['uuid' => 'i-d'] + $none, $swapB(['endpoint_ip' => '198.51.100.46']), $s);
    wgct_check($t, 'edit (h): an IPv4 swap on a tunnel bound through an unsaved gateway keeps today\'s message',
        ($p['errors']['wan'] ?? '') === 'no gateway named NOPE');
    /* (i) a refused new endpoint (shared with another instance, the other family) reports config alone: the
     * inference never runs once config already refuses it, so no stray wan error or "bound to" line joins it */
    $s = $snap;
    $s['core']['peers']['p-b']['serveraddress'] = '2001:db8::49';
    $p = $plan(['uuid' => 'i-d'] + $none, $swapB(['endpoint_ip' => '2001:db8::49']), $s);
    wgct_check($t, 'edit (i): a swap to another instance\'s endpoint of the other family => refused on config alone, no wan error or "bound to" line',
        ($p['errors']['config'] ?? '') !== '' && !isset($p['errors']['wan']) && !$has($p['changes'], 'bound to'));
    /* (j) two IPv6 gateways on the bound interface: an inferred swap to IPv6 stays ambiguous, refused not guessed */
    $s = $snap;
    $s['core']['gateways']['WAN_A6B'] = ['uuid' => 'g-wa6b', 'interface' => 'opt1', 'ipprotocol' => 'inet6', 'gateway' => 'fe80::2',
        'monitor' => '', 'disabled' => false, 'force_down' => false, 'losshigh' => '20', 'losslow' => '10', 'time_period' => '80'];
    $p = $plan(['uuid' => 'i-d'] + $none, $swapB(['endpoint_ip' => '2001:db8::48']), $s);
    wgct_check($t, 'edit (j): two IPv6 gateways on the bound interface => a swap to IPv6 with no gateway named is refused, not guessed',
        ($p['errors']['wan'] ?? '') === 'the new endpoint is IPv6: choose an IPv6 gateway');
    /* (k) the other direction: an IPv6-endpoint tunnel swapped to IPv4 infers the bound interface's IPv4 gateway */
    $s = $snap;
    $s['core']['peers']['p-d']['serveraddress'] = '2001:db8::13';
    $s['core']['routes']['r-d'] = ['network' => '2001:db8::13/128', 'gateway' => 'WAN_A6', 'enabled' => true];
    $p = $plan(['uuid' => 'i-d'] + $none, $swapB(['endpoint_ip' => '198.51.100.47']), $s);
    wgct_check($t, 'edit (k): an IPv6-endpoint tunnel swapped to IPv4 with no gateway named => the bound interface\'s single IPv4 gateway',
        $p['errors'] === [] && ($p['routes']['add'][0]['gateway'] ?? '') === 'WAN_A'
        && ($p['routes']['add'][0]['network'] ?? '') === '198.51.100.47/32' && isset($p['routes']['delete']['r-d'])
        && $has($p['changes'], 'bound to WAN_A'));
    /* (l) an IPv6-to-IPv6 swap deletes the old /128 route and adds the new one via the same gateway */
    $s = $snap;
    $s['core']['peers']['p-d']['serveraddress'] = '2001:db8::13';
    $s['core']['routes']['r-d'] = ['network' => '2001:db8::13/128', 'gateway' => 'WAN_A6', 'enabled' => true];
    $p = $plan(['uuid' => 'i-d'] + $none, $swapB(['endpoint_ip' => '2001:db8::14']), $s);
    wgct_check($t, 'edit (l): an IPv6-to-IPv6 swap deletes the old /128 route and adds the new one via the same gateway',
        $p['errors'] === [] && ($p['routes']['delete']['r-d'] ?? '') === '2001:db8::13/128'
        && $p['routes']['add'] === [['network' => '2001:db8::14/128', 'gateway' => 'WAN_A6', 'descr' => 'wireguard - tun_d', 'enabled' => '1']]);
    /* (m) the tunnel's own peer serveraddress written non-canonically: a swap to the same endpoint with the
     * same keys is a no-op, not a spurious canonicalizing write */
    $swapD = ['public' => ['addresses' => ['inet' => ['192.0.2.2/32'], 'inet6' => []], 'peer_pubkey' => $key('R'),
                           'endpoint_ip' => '2001:db8::13', 'endpoint_port' => '51820', 'has_psk' => false],
              'own_pubkey' => $key('G'), 'psk_same' => true];
    $s = $snap;
    $s['core']['peers']['p-d']['serveraddress'] = '2001:DB8:0::13';
    $s['core']['routes']['r-d'] = ['network' => '2001:db8::13/128', 'gateway' => 'WAN_A6', 'enabled' => true];
    $p = $plan(['uuid' => 'i-d'] + $none, $swapD, $s);
    wgct_check($t, 'edit (m): the same endpoint written non-canonically, same keys => no peer write, no route work',
        $p['errors'] === [] && $p['mode'] === 'none' && $p['peer'] === [] && $p['routes'] === ['add' => [], 'update' => [], 'delete' => []]);
    /* (n) a non-binding edit on an IPv6-endpoint tunnel is otherwise ordinary */
    $s = $snap;
    $s['core']['peers']['p-d']['serveraddress'] = '2001:db8::13';
    $s['core']['routes']['r-d'] = ['network' => '2001:db8::13/128', 'gateway' => 'WAN_A6', 'enabled' => true];
    $p = $plan(['uuid' => 'i-d', 'mtu' => 1400] + $none, null, $s);
    wgct_check($t, 'edit (n): an MTU change on an IPv6-endpoint tunnel succeeds like any other',
        $p['errors'] === [] && $p['instance'] === ['mtu' => '1400'] && $p['mode'] === 'tunnel');

    /* ---- blocking findings, managed list ---- */
    $s = $snap;
    $s['core']['gateways']['tun_a2'] = ['uuid' => 'g-a9', 'interface' => 'opt11', 'ipprotocol' => 'inet', 'gateway' => '10.2.0.250',
                                       'monitor' => '', 'disabled' => true, 'force_down' => false, 'losshigh' => '', 'losslow' => '', 'time_period' => ''];
    wgct_check($t, 'edit: a blocking finding (ambiguous-gateway) refuses any change',
        str_contains($plan(['mtu' => 1400] + $keepA, null, $s)['errors']['general'] ?? '', 'ambiguous-gateway'));
    $s = $snap;
    $s['core']['peers']['p-b']['serveraddress'] = 'vpn.example.net';
    $p1 = $plan(['uuid' => 'i-b', 'mtu' => 1400] + $none, null, $s);
    $p2 = $plan(['uuid' => 'i-b', 'wan' => 'WAN_B'] + $none, $swapB(['endpoint_ip' => '198.51.100.40']), $s);
    $p3 = $plan(['uuid' => 'i-b'] + $none, $swapB(['endpoint_ip' => '198.51.100.40']), $s);
    wgct_check($t, 'edit: endpoint-unsupported refuses an MTU edit, but a swap to an IPv4 endpoint with a WAN resolves it (without a WAN: refused)',
        isset($p1['errors']['general']) && $p2['errors'] === [] && ($p2['routes']['add'][0]['network'] ?? '') === '198.51.100.40/32'
        && $p2['routes']['delete'] === [] && isset($p3['errors']['wan']));
    wgct_check($t, 'edit: an unmanaged instance => refused',
        $plan(['uuid' => 'i-x'] + $none)['errors'] === ['general' => 'not a managed tunnel']);

    /* ---- prefill ---- */
    $f = wgct_edit_prefill($snap, 'i-a');
    wgct_check($t, 'edit prefill: the current WAN, monitor, instance MTU, IPv6 with fd00::N:1, the ticked NAT sources and the convention',
        $f['errors'] === [] && $f['form']['wan'] === 'WAN_A' && $f['form']['monitor'] === '203.0.113.9' && $f['form']['mtu'] === 1420
        && $f['form']['ipv6'] === true && $f['form']['unique'] === true && $f['form']['nat4'] === ['opt3', 'TailscaleNetworks']
        && $f['form']['nat6'] === ['opt3'] && $f['form']['nat_kept'] === [] && $f['form']['endpoint_ip'] === '198.51.100.10'
        && $f['form']['ipv6_others'] === [] && $f['form']['unique_convention'] === true);
    wgct_check($t, 'edit prefill: what Edit leaves to the core pages, for their links -- the gateways with uuids, the groups, the peer\'s name',
        $f['form']['gw4'] === 'tun_a' && $f['form']['gw4_uuid'] === 'g-a4' && $f['form']['gw6'] === 'tun_a-ipv6'
        && $f['form']['gw6_uuid'] === 'g-a6' && $f['form']['groups'] === ['grp_a'] && $f['form']['peer_name'] === 'tun_a');
    $f = wgct_edit_prefill($snap, 'i-b');
    wgct_check($t, 'edit prefill: an IPv4-only tunnel lists the other instances\' IPv6 addresses; an unmanaged one is refused',
        $f['form']['ipv6'] === false && $f['form']['unique'] === false && $f['form']['ipv6_others'] === ['fd00::1:1']
        && wgct_edit_prefill($snap, 'i-x')['errors'] === ['not a managed tunnel']);
    /* the dialog lists the endpoint family's gateways and needs the bound gateway's family for its mismatch placeholder */
    $s = $snap;
    $s['core']['peers']['p-d']['serveraddress'] = '2001:db8::13';
    $s['core']['routes']['r-d'] = ['network' => '2001:db8::13/128', 'gateway' => 'WAN_A', 'enabled' => true];
    $f = wgct_edit_prefill($s, 'i-d');
    wgct_check($t, 'edit prefill: a mismatched tunnel reports its endpoint family and its bound gateway family',
        $f['errors'] === [] && $f['form']['wan'] === 'WAN_A' && $f['form']['endpoint_family'] === 'inet6'
        && $f['form']['wan_family'] === 'inet');

    return wgct_tally_report('edit', $t);
}
