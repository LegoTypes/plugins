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
 * The action planners: Create, Rebind, Adopt, the rule choices,
 * Stop managing, Remove and the default-route sentinel. Each is a pure function from a
 * snapshot of core config -- wgct_action_snapshot() in writer.php, or the
 * fixture below -- to the exact objects to write, a change list, and the
 * reasons it cannot proceed. Nothing here reads config or holds a key.
 *
 * Conventions the plugin owns: instance N is the lowest free from
 * 1, and listen port 51820+N. The plugin's own address scheme for instance N:
 * IPv4 far gateway 10.2.0.(3+N), IPv6 next hop fd00::N:2 and, with unique
 * addressing, tunnel address fd00::N:1/128. "Free" means all of those are
 * unused in config, so a clash there skips to the next N. A scheme address
 * of the N chosen that lies inside a network on this firewall refuses Create
 * by name (wgct_scheme_clash()), and so does an IPv6 address an Edit turning
 * IPv6 on would write. Not checked: saved addresses, and a swap that turns
 * unique addressing on (fd00::N:1) for a tunnel whose IPv6 is already on.
 */

require_once __DIR__ . '/tunnels.php';
require_once __DIR__ . '/rules.php';
require_once __DIR__ . '/refs.php';
require_once __DIR__ . '/wgconf.php';
require_once __DIR__ . '/mirror.php';
require_once __DIR__ . '/selftest.php';

/* the far gateway 10.2.0.(3+N) must stay inside the /24 */
const WGCT_INSTANCE_MAX = 251;
const WGCT_PORT_BASE = 51820;
/* the gateway fields a template tunnel supplies; fargw, monitor_disable,
 * force_down and defaultgw are always set by Create */
const WGCT_GATEWAY_COPY_FIELDS = [
    'monitor_noroute', 'monitor_killstates', 'monitor_killstates_priority', 'priority', 'weight',
    'latencylow', 'latencyhigh', 'losslow', 'losshigh', 'interval', 'time_period', 'loss_interval', 'data_length', 'nosync',
];
/* the gateway fields that decide when dpinger reports delay, loss or down: an IPv6 tunnel gateway takes them
 * from its IPv4 gateway */
const WGCT_THRESHOLD_FIELDS = ['latencylow', 'latencyhigh', 'losslow', 'losshigh', 'interval', 'time_period', 'loss_interval', 'data_length'];
/* snatrules fields a copied rule does not take from its template (volatile, or its own) */
const WGCT_SNAT_SKIP_FIELDS = ['interface', 'sequence', 'sort_order', 'prio_group', 'audit'];
const WGCT_SENTINELS = ['inet' => 'NO_DEFAULT4', 'inet6' => 'NO_DEFAULT6'];
const WGCT_SENTINEL_PRIORITY = '254';
const WGCT_SENTINEL_IF_DESCR = 'NODEFAULT';
const WGCT_SENTINEL_LOOPBACK_DESCR = 'no-default sentinel';
const WGCT_SENTINEL_GW_DESCR = 'Sentinel: blocks non-native gateways from the default route (never carries traffic)';

/**
 * The one result shape every action returns (CLI JSON, configd output, API).
 * Create's and Edit's errors are keyed by request field (WGCT_CREATE_FIELDS,
 * WGCT_EDIT_FIELDS or 'general'); the other actions' are a list. After a
 * save, a failed apply step adds the key 'apply'. apply_mode is the mode an
 * Edit's or an apply's steps came from (wgct_apply_mode_steps()), '' otherwise.
 * A notice says what a person should know or do beside the changes: page is a key
 * of the page's links map, or '', and id what it opens there, or ''.
 * rules are the tunnel's rows (wgct_rule_rows()), from Adopt and the rule
 * choices; rule_types the rule types whose choice a save of those changed.
 *
 * @param array $over keys to set
 * @return array{ok: bool, saved: bool, dry: bool, errors: array, changes: list<string>, notices: list<array{level: 'block'|'warn'|'info', text: string, page: string, id: string}>, rules: list<array>, rule_types: list<string>, uuid: string, gateways: list<string>, steps: list<array{0: string, 1: list<string>}>, route_todos: array<string, string>, reset_interface: ?string, apply: list<array{action: string, result: string}>, after: array, apply_mode: string}
 */
function wgct_result(array $over = []): array {
    return $over + [
        'ok' => false, 'saved' => false, 'dry' => false, 'errors' => [], 'changes' => [], 'notices' => [], 'rules' => [],
        'rule_types' => [], 'uuid' => '', 'gateways' => [], 'steps' => [], 'route_todos' => [], 'reset_interface' => null,
        'apply' => [], 'after' => [], 'apply_mode' => '',
    ];
}

/**
 * @param string $level 'block', 'warn' or 'info'
 * @param string $text  whole sentences
 * @param string $page  a key of the page's links map, or ''
 * @param string $id    what it opens there, or ''
 * @return array{level: 'block'|'warn'|'info', text: string, page: string, id: string} a notice of wgct_result(). Pure.
 */
function wgct_notice(string $level, string $text, string $page = '', string $id = ''): array {
    return ['level' => $level, 'text' => $text, 'page' => $page, 'id' => $id];
}

/**
 * @return bool both are IP addresses of the same value (any notation)
 */
function wgct_ip_equal(string $a, string $b): bool {
    if (filter_var($a, FILTER_VALIDATE_IP) === false || filter_var($b, FILTER_VALIDATE_IP) === false) {
        return false;
    }
    return inet_pton($a) === inet_pton($b);
}

/**
 * @param string $ip   an address
 * @param array  $list addresses or CIDRs (the prefix is ignored)
 * @return bool
 */
function wgct_ip_in(string $ip, array $list): bool {
    foreach ($list as $candidate) {
        if (is_string($candidate) && wgct_ip_equal($ip, explode('/', $candidate)[0])) {
            return true;
        }
    }
    return false;
}

/**
 * The firewall's own IPv6 networks: every non-link-local address of configd's ifconfig dump as
 * "address/bits", and every prefix in the delegated-prefix files dhcp6c writes. Pure.
 *
 * @param mixed        $ifconfig    `interface list ifconfig` decoded: device => ['ipv6' => [['ipaddr', 'subnetbits', 'link-local'], ...]]
 * @param list<string> $prefixFiles the contents of /tmp/*_prefixv6
 * @return list<string> canonical "address/bits", sorted, unique
 */
function wgct_local6_parse(mixed $ifconfig, array $prefixFiles): array {
    $out = [];
    foreach (is_array($ifconfig) ? $ifconfig : [] as $dev) {
        $rows = is_array($dev) && is_array($dev['ipv6'] ?? null) ? $dev['ipv6'] : [];
        foreach ($rows as $a) {
            if (!is_array($a) || !empty($a['link-local'])) {
                continue;
            }
            $ip = wgct_canon_ip((string)($a['ipaddr'] ?? ''));
            $bits = $a['subnetbits'] ?? null;
            if ($ip !== null && wgct_ip_family($ip) === 'inet6' && is_numeric($bits) && (int)$bits >= 0 && (int)$bits <= 128) {
                $out[] = $ip . '/' . (int)$bits;
            }
        }
    }
    foreach ($prefixFiles as $content) {
        foreach (preg_split('/\s+/', trim($content)) ?: [] as $prefix) {
            [$ip, $bits] = array_pad(explode('/', $prefix, 2), 2, '');
            $c = wgct_canon_ip($ip);
            if ($c !== null && wgct_ip_family($c) === 'inet6' && ctype_digit($bits) && (int)$bits <= 128) {
                $out[] = "{$c}/{$bits}";
            }
        }
    }
    $out = array_values(array_unique($out));
    sort($out);
    return $out;
}

/**
 * The networks Create's address-scheme check compares against: every IPv4 and non-link-local IPv6 address of
 * configd's ifconfig dump, as its network, and the delegated prefixes. Left out are host-length entries (/32, /128)
 * and every address on a managed tunnel's own device: the plugin's own tunnel addresses, and one a failed Remove left
 * on its wgN, are no clash with its own scheme, and a host address equal to a scheme address is already caught by
 * Create's "taken" checks on config. An unmanaged WireGuard instance's wider network stays in: it is a real clash. Pure.
 *
 * @param mixed        $ifconfig       `interface list ifconfig` decoded: device => ['ipv4' => [['ipaddr', 'subnetbits'], ...],
 *                                     'ipv6' => [['ipaddr', 'subnetbits', 'link-local'], ...]]
 * @param list<string> $prefixFiles    the contents of /tmp/*_prefixv6
 * @param list<string> $managedDevices the managed tunnels' wgN
 * @return array{inet: list<string>, inet6: list<string>} canonical "network/bits" (host bits cleared), sorted, unique
 */
function wgct_scheme_clash_networks(mixed $ifconfig, array $prefixFiles, array $managedDevices): array {
    $others = array_diff_key(is_array($ifconfig) ? $ifconfig : [], array_flip($managedDevices));
    $cidrs = wgct_local6_parse($others, $prefixFiles);
    foreach ($others as $dev) {
        $rows = is_array($dev) && is_array($dev['ipv4'] ?? null) ? $dev['ipv4'] : [];
        foreach ($rows as $a) {
            $ip = is_array($a) ? wgct_canon_ip((string)($a['ipaddr'] ?? '')) : null;
            $bits = is_array($a) ? ($a['subnetbits'] ?? null) : null;
            if ($ip !== null && wgct_ip_family($ip) === 'inet' && is_numeric($bits)) {
                $cidrs[] = $ip . '/' . (int)$bits;
            }
        }
    }
    $out = ['inet' => [], 'inet6' => []];
    foreach ($cidrs as $cidr) {
        $net = wgct_cidr_network($cidr);
        $family = $net !== null ? wgct_cidr_family($net) : null;
        if ($net !== null && $family !== null && wgct_host_route($net) === null) {
            $out[$family][] = $net;
        }
    }
    foreach ($out as $family => $nets) {
        $nets = array_values(array_unique($nets));
        sort($nets);
        $out[$family] = $nets;
    }
    return $out;
}

/**
 * The action snapshot with the two views of one read of the firewall's addresses: local6 for the IPv6 monitor check,
 * and clash_nets for Create's address-scheme check, which leaves out the devices of the tunnels the snapshot manages.
 * Each is null when the read failed. Pure.
 *
 * @param array                                                          $snap wgct_action_snapshot()
 * @param array{ifconfig: array<mixed>, prefix_files: list<string>}|null $own  wgct_own_addresses_read()
 * @return array the snapshot with local6 and clash_nets set
 */
function wgct_snapshot_own_networks(array $snap, ?array $own): array {
    $managedDevices = [];
    foreach ($snap['managed'] as $uuid) {
        $dev = wgct_device_name((string)($snap['core']['instances'][$uuid]['instance'] ?? ''));
        if ($dev !== '') {
            $managedDevices[] = $dev;
        }
    }
    $snap['local6'] = $own === null ? null : wgct_local6_parse($own['ifconfig'], $own['prefix_files']);
    $snap['clash_nets'] = $own === null ? null : wgct_scheme_clash_networks($own['ifconfig'], $own['prefix_files'], $managedDevices);
    return $snap;
}

/**
 * Why Create, or an Edit turning IPv6 on, may not give instance N the scheme addresses it would write: the first of
 * them that lies inside one of this firewall's networks of its family, named with that network, or null. Each address
 * is null when it is not written. Pure.
 *
 * @param int                                            $n         the instance number
 * @param string|null                                    $far4      10.2.0.(3+N) for Create; null for Edit, which keeps it
 * @param string|null                                    $next6     fd00::N:2 with IPv6 on, else null
 * @param string|null                                    $unique6   fd00::N:1 with unique addressing, else null
 * @param array{inet: list<string>, inet6: list<string>} $clashNets wgct_scheme_clash_networks()
 * @return string|null
 */
function wgct_scheme_clash(int $n, ?string $far4, ?string $next6, ?string $unique6, array $clashNets): ?string {
    foreach (array_filter([$far4, $next6, $unique6], fn (?string $addr): bool => $addr !== null) as $addr) {
        foreach ($clashNets[wgct_ip_family($addr) ?? ''] ?? [] as $net) {
            if (wgct_in_network($addr, $net)) {
                return "{$addr}, the plugin's address for instance {$n}, lies inside {$net} on this firewall; free that range or remove the overlapping network";
            }
        }
    }
    return null;
}

/**
 * Why an address cannot be a tunnel's IPv6 monitor, or null when it can. Pure.
 *
 * @param array        $core      wgct_core_snapshot()
 * @param list<string> $local6    wgct_local6_parse()
 * @param string       $monitor   the requested monitor
 * @param string|null  $ownGw6    the tunnel's own IPv6 gateway (Edit): its monitor is no conflict
 * @param list<string> $endpoints further endpoints to refuse (the tunnel's own new endpoint)
 * @return string|null
 */
function wgct_monitor6_error(array $core, array $local6, string $monitor, ?string $ownGw6, array $endpoints): ?string {
    $m = wgct_canon_ip($monitor);
    if ($m === null || !wgct_is_global6($m)) {
        return 'must be a global IPv6 address';
    }
    if (wgct_in_network($m, '2002::/16') || wgct_in_network($m, '2001::/32')) {
        return 'a 6to4 or Teredo address is not reachable through a tunnel';
    }
    foreach ($local6 as $net) {
        if (wgct_in_network($m, $net)) {
            return "{$m} is on this firewall's own network {$net}; the monitor route would send it into the tunnel";
        }
    }
    foreach ($core['routes'] as $r) {
        if ($r['enabled'] && wgct_in_network($m, $r['network'])) {
            return "{$m} is inside static route {$r['network']}";
        }
    }
    $uses = [];
    foreach ($core['gateways'] as $gwName => $g) {
        if ((string)$gwName !== $ownGw6 && $g['monitor'] !== '' && wgct_ip_equal($g['monitor'], $m)) {
            $uses[] = "the monitor of {$gwName}";
        }
        if ($g['gateway'] !== '' && wgct_ip_equal($g['gateway'], $m)) {
            $uses[] = "the address of {$gwName}";
        }
    }
    if (wgct_ip_in($m, array_merge($core['dns_servers'], $core['forwarders']))) {
        $uses[] = 'a system DNS server or Unbound forwarder';
    }
    if (wgct_ip_in($m, array_merge($endpoints, array_column($core['peers'], 'serveraddress')))) {
        $uses[] = 'a WireGuard endpoint';
    }
    return $uses === [] ? null
        : "{$m} is already " . implode(', ', array_unique($uses)) . '; a tunnel needs a monitor IP nothing else uses';
}

/**
 * An IPv6 tunnel gateway's monitor fields: its own monitor, which core must not route (the plugin
 * installs M/128 -iface wgN), and the thresholds of the tunnel's IPv4 gateway, so a latency spike never reads
 * down on core's tighter defaults. Pure.
 *
 * @param string                $gw6Name   the IPv6 gateway's name
 * @param string                $monitor6  the canonical monitor
 * @param array<string, string> $gw4Fields the IPv4 gateway's fields (a missing threshold reads as '')
 * @return array<string, string>
 */
function wgct_gw6_monitor_fields(string $gw6Name, string $monitor6, array $gw4Fields): array {
    $fields = ['descr' => "{$gw6Name} (IPv6 tunnel)", 'monitor' => $monitor6, 'monitor_disable' => '0', 'monitor_noroute' => '1'];
    foreach (WGCT_THRESHOLD_FIELDS as $field) {
        $fields[$field] = (string)($gw4Fields[$field] ?? '');
    }
    return $fields;
}

/**
 * @param array  $core   wgct_core_snapshot()
 * @param string $wan    a gateway name
 * @param string $family the endpoint's family the WAN must match ('inet' or 'inet6')
 * @return string|null why it cannot carry a tunnel's endpoint route, or null
 */
function wgct_wan_error(array $core, string $wan, string $family = 'inet'): ?string {
    $g = $core['gateways'][$wan] ?? null;
    if ($g === null) {
        return "no gateway named {$wan}";
    }
    if (in_array($wan, WGCT_SENTINELS, true)) {
        return "{$wan} is a no-default sentinel";
    }
    if ($g['ipprotocol'] !== $family) {
        return $family === 'inet6' ? "{$wan} is IPv4; this endpoint is IPv6" : "{$wan} is IPv6; this endpoint is IPv4";
    }
    if ($family === 'inet6' && in_array($core['interfaces'][$g['interface']]['ipaddrv6'] ?? '', ['6rd', '6to4'], true)) {
        return "{$wan} is on a 6rd/6to4 WAN; IPv6 over 6rd/6to4 is not supported";
    }
    if (isset(wgct_wg_devices($core)[$core['interfaces'][$g['interface']]['if'] ?? ''])) {
        return "{$wan} is on a WireGuard interface";
    }
    return null;
}

/**
 * @param array  $core        wgct_core_snapshot()
 * @param array  $ports       instance uuid => listen port
 * @param bool   $ipv6        whether fd00::N:1 and fd00::N:2 must be free too
 * @param string $ipv4Address the new tunnel's own IPv4 address
 * @return int|null the lowest free N from 1, or null when none is left
 */
function wgct_pick_instance(array $core, array $ports, bool $ipv6, string $ipv4Address): ?int {
    $usedN = [];
    $tunnelIps = [];
    foreach ($core['instances'] as $inst) {
        $usedN[(string)$inst['instance']] = true;
        foreach ($inst['tunneladdress'] as $address) {
            $tunnelIps[] = $address;
        }
    }
    $usedPorts = [];
    foreach ($ports as $port) {
        $usedPorts[(string)$port] = true;
    }
    $gatewayIps = [];
    foreach ($core['gateways'] as $g) {
        if ($g['gateway'] !== '') {
            $gatewayIps[] = $g['gateway'];
        }
    }
    $taken = fn (string $ip): bool => wgct_ip_in($ip, $gatewayIps) || wgct_ip_in($ip, $tunnelIps);
    for ($n = 1; $n <= WGCT_INSTANCE_MAX; $n++) {
        $far4 = '10.2.0.' . (3 + $n);
        if (isset($usedN[(string)$n]) || isset($usedPorts[(string)(WGCT_PORT_BASE + $n)])
            || $taken($far4) || wgct_ip_equal($far4, $ipv4Address)) {
            continue;
        }
        if ($ipv6 && ($taken("fd00::{$n}:1") || $taken("fd00::{$n}:2"))) {
            continue;
        }
        return $n;
    }
    return null;
}

/**
 * @param list<string> $keys every interface key in the configuration as read, also one whose interface the plugin
 *                           does not read (wgct_core_read()'s interface_keys)
 * @return string the lowest free optN from opt1 (core's own rule)
 */
function wgct_pick_opt(array $keys): string {
    $i = 1;
    while (in_array('opt' . $i, $keys, true)) {
        $i++;
    }
    return 'opt' . $i;
}

/**
 * @return string the tunnel name without the characters core's interface description refuses
 */
function wgct_interface_descr(string $name): string {
    return (string)preg_replace('/[^a-zA-Z0-9]/', '', $name);
}

/**
 * @return string the address in one canonical text form, so two spellings
 *                of one IPv6 address compare equal; anything else unchanged
 */
function wgct_canonical_ip(string $ip): string {
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
        return $ip;
    }
    $packed = inet_pton($ip);
    $text = $packed !== false ? inet_ntop($packed) : false;
    return $text !== false ? strtolower($text) : $ip;
}

/**
 * Every IPv6 tunnel address on any WireGuard instance, managed or not,
 * enabled or not: FreeBSD refuses one IPv6 address on two interfaces.
 *
 * @param array $core wgct_core_snapshot()
 * @return array<string, string> canonical address => instance name
 */
function wgct_instance_ipv6(array $core): array {
    $out = [];
    foreach ($core['instances'] as $inst) {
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
 * Does any managed tunnel follow the fd00::N:1 convention for its own wgN?
 * Then new tunnels default to it too. Pure.
 *
 * @param array $derived wgct_derive()
 * @return bool
 */
function wgct_unique_convention(array $derived): bool {
    foreach ($derived['tunnels'] as $t) {
        if ($t['ipv6_address'] !== null && preg_match('/^wg(\d+)$/D', $t['device'], $m) === 1
            && wgct_ip_equal(explode('/', $t['ipv6_address'])[0], "fd00::{$m[1]}:1")) {
            return true;
        }
    }
    return false;
}

/**
 * @return bool a config interface key that names a real interface net
 *              (not an interface group or other virtual entry such as `wireguard`)
 */
function wgct_is_nat_interface_key(string $key): bool {
    return preg_match('/^(wan|lan|opt\d+)$/D', $key) === 1;
}

/**
 * Replace whole tokens -- not inside a longer word, so wg2 leaves wg20 and
 * opt12 leaves opt12ip alone -- in one pass, so a replacement is never
 * replaced again. Pure.
 *
 * @param string                $text
 * @param array<string, string> $map old token => new token
 * @return string
 */
function wgct_retoken(string $text, array $map): string {
    if ($map === []) {
        return $text;
    }
    $pattern = '/\b(' . implode('|', array_map(fn (string|int $k): string => preg_quote((string)$k, '/'), array_keys($map))) . ')\b/';
    return preg_replace_callback($pattern, fn (array $m): string => $map[$m[1]], $text) ?? $text;
}

/**
 * The hold record of an IPv6 tunnel gateway that Create or Edit adds forced down: the health mirror's pass 2 then
 * owns that force_down and releases it once the IPv4 tunnel reads healthy. With no live boot id no hold
 * can be recorded, so there is none, and the gateway stays forced down until a person unticks it. Pure.
 *
 * @param string $bootId   the live kern.boot_id (the action snapshot's boot_id), '' when unreadable
 * @param string $gw6Name  the IPv6 gateway added
 * @param string $gw4Name  the IPv4 tunnel gateway it follows, the record's underlay
 * @return list<array{name: string, boot: string, underlay: string}>
 */
function wgct_gw6_start_holds(string $bootId, string $gw6Name, string $gw4Name): array {
    if ($bootId === '') {
        return [];
    }
    return [['name' => $gw6Name, 'boot' => $bootId, 'underlay' => wgct_valid_gateway_name($gw4Name) ? $gw4Name : '']];
}

/**
 * How the change list says an IPv6 gateway starts: forced down as the mirror's hold, or, when no hold could be
 * recorded (wgct_gw6_start_holds()), forced down for a person to untick. Pure.
 *
 * @param list<array{name: string}> $holds the plan's hold records
 */
function wgct_gw6_start_text(array $holds, string $gw6Name): string {
    return in_array($gw6Name, array_column($holds, 'name'), true)
        ? 'starts forced down (the health mirror releases it)'
        : "starts forced down; kern.boot_id cannot be read, so the health mirror cannot record this hold: untick force_down on {$gw6Name} once the tunnel is up";
}

/**
 * The outbound NAT a plan leaves on a tunnel's interface, and what to say of the rules it adds. The stored Source NAT rules
 * are judged without those the plan deletes, with the legacy and automatic ones as they are. An added rule comes after every
 * stored Source NAT rule, so a stored "do not NAT" rule that takes its source makes it do nothing. Pure.
 *
 * @param array                       $snap   the action snapshot
 * @param string                      $opt    the tunnel's interface key
 * @param list<array<string, string>> $add    the Source NAT rules to add, by the model's field names, without an interface
 * @param list<string>                $delete the uuids of those to delete
 * @return array{on: array{loaded: array{inet: list<string>, inet6: list<string>}, unloaded: array{inet: bool, inet6: bool}, behind: array{inet: list<array{rule: string, loaded: bool, legacy: bool}>, inet6: list<array{rule: string, loaded: bool, legacy: bool}>}}, idle: list<string>, unloaded: bool}
 *         on: wgct_nat_on(); idle: a warning for each added rule that does nothing for a stored "do not NAT" rule;
 *         unloaded: whether an added rule would translate, and the mode does not load it
 */
function wgct_nat_after(array $snap, string $opt, array $add, array $delete): array {
    $core = $snap['core'];
    $name = fn (string $key): string => wgct_interface_name($core['interfaces'], $key);
    $groups = wgct_groups_of($core['interface_groups'], $opt);
    $stored = [];
    foreach ($snap['snat_rules'] as $ruleUuid => $r) {
        if (!in_array((string)$ruleUuid, $delete, true)) {
            $stored[(string)$ruleUuid] = ['interface' => $r['interface'], 'ipprotocol' => $r['ipprotocol'], 'enabled' => $r['enabled'],
                'sequence' => $r['sequence']] + $r['fields'];
        }
    }
    $add = array_map(fn (array $r): array => ['interface' => $opt] + $r, $add);
    $others = array_filter($core['snat'], fn (array $row): bool => $row['origin'] !== 'source_nat');
    $after = ['on' => wgct_nat_on(array_merge(wgct_source_nat_rows($core['nat_mode'], $stored + $add), $others), $opt, $groups, $core['interfaces']),
        'idle' => [], 'unloaded' => false];
    $noNat = array_filter(wgct_source_nat_rows($core['nat_mode'], $stored), fn (array $row): bool => $row['nonat']);
    foreach (wgct_source_nat_rows($core['nat_mode'], $add) as $row) {
        if ($row['nonat']) {
            continue;
        }
        $one = wgct_nat_on([...$noNat, $row], $opt, $groups, $core['interfaces']);
        if ($one['loaded'][$row['ipprotocol']] === [] && !$one['unloaded'][$row['ipprotocol']]) {
            $first = $one['behind'][$row['ipprotocol']][0];
            $after['idle'][] = 'WARNING outbound NAT on ' . $name($opt) . ($row['ipprotocol'] === 'inet' ? ' IPv4' : ' IPv6') . ' from ' . $name($row['source']) . ': '
                . ($first['loaded'] ? "the \"do not NAT\" rule {$first['rule']} comes before it, so the added rule does nothing"
                    : wgct_nat_mode_text($core['nat_mode'], 'the added rule') . ", and the \"do not NAT\" rule {$first['rule']} would come before it");
        }
        $after['unloaded'] = $after['unloaded'] || $one['unloaded'][$row['ipprotocol']];
    }
    return $after;
}

/**
 * The preview's warning for an IP version without outbound NAT. Pure.
 *
 * @param string $what   what is missing, e.g. "no IPv4 outbound NAT"
 * @param list<array{rule: string, loaded: bool, legacy: bool}> $behind that version's wgct_nat_on()['behind']
 * @param string $mode   wgct_nat_mode()
 * @param bool   $blocks say that the NAT-only rule blocks the traffic: false where the rule does not, and where
 *                       wgct_nat_only_notice() says it beside this warning
 */
function wgct_nat_missing_warning(string $what, array $behind, string $mode, bool $blocks): string {
    return "WARNING nat-missing: {$what}" . ($behind === [] ? '' : ' (' . wgct_nat_behind_text($behind, $mode) . ')')
        . ($blocks ? '; the rule ' . WGCT_RULE_LABELS['inner_source'] . ' drops everything a LAN sends into this tunnel' : '');
}

/* where the boxes are that a notice says to turn off, for a reader who has none in front of them */
const WGCT_RULE_BOXES_PLACE = "under Firewall rules on the tunnel's row";

/**
 * What a person must know before the NAT-only rule blocks on a tunnel without outbound NAT: traffic that nothing translates
 * keeps its own source, and the rule drops all of it. A "do not NAT" rule that comes first leaves the traffic as it is too. Pure.
 *
 * @param array  $core wgct_core_snapshot(), read with core's automatic rules where the tunnel exists
 * @param array  $t    a derived record: its uuid, interface, nat and findings
 * @param string $mode the NAT-only rule's mode for the tunnel: block, log or none
 * @param bool   $boxes the tunnel's boxes are beside the notice, so it need not say where they are
 * @return ?array{level: 'block'|'warn'|'info', text: string, page: string, id: string} null when the rule does not block, or every IP version the
 *         tunnel carries has outbound NAT (wgct_nat_uncovered())
 */
function wgct_nat_only_notice(array $core, array $t, string $mode, bool $boxes = false): ?array {
    $uncovered = $mode === 'block' ? wgct_nat_uncovered($core, $t) : [];
    if ($uncovered === []) {
        return null;
    }
    [$what, $traffic] = match (true) {
        $uncovered === wgct_tunnel_families($core, $t) => ['no outbound NAT', 'everything'],
        $uncovered === ['inet'] => ['no IPv4 outbound NAT', 'all IPv4 traffic'],
        default => ['no IPv6 outbound NAT', 'all IPv6 traffic'],
    };
    $unbound = in_array('unbound', array_column($t['findings'], 'code'), true);
    return wgct_notice('warn', "This tunnel has {$what}, so the rule " . WGCT_RULE_LABELS['inner_source'] . " would block {$traffic} sent into it from your"
        . ' networks. If that traffic is meant to be routed without NAT, turn Create off for that rule. To check first, turn Enabled off.'
        . ($boxes ? '' : ' Both are ' . WGCT_RULE_BOXES_PLACE . '.')
        . ($unbound ? ' The rule starts once Rebind has bound the tunnel to a WAN and its interface is enabled.' : ''), 'nat');
}

/**
 * What a person must know before WAN pins block for a tunnel whose WAN the plugin cannot use (wgct_binding_target()). Two cases:
 *   - the pin has no WAN interface: it blocks the endpoint on every interface, which stops a tunnel that works at its
 *     next new connection, as over a gateway core knows and the configuration does not;
 *   - the gateway is disabled and its interface is not: the pin keeps that interface, but core adds no static route through a
 *     disabled gateway, so the connection may leave by another WAN, where the pin blocks it.
 * A disabled route gives no pin. Core can lack the route in ways the configuration does not show, and of those nothing is
 * said: a gateway that takes its address from DHCP or a router and has none yet (core 26.7 routes to the interface then, its
 * development version adds no route), or a gateway address the WAN cannot reach as it is now, for which the route is refused. Pure.
 *
 * @param array  $core wgct_core_snapshot(), with the routes that bind the tunnel
 * @param array  $t    a record derived from it: its pins
 * @param string $mode the WAN pins' mode for the tunnel: block, log or none
 * @param bool   $chosen the WAN is being chosen for a tunnel with one peer, so no route has named it yet
 * @param bool   $boxes  the tunnel's boxes are beside the notice, so it need not say where they are
 * @return list<array{level: 'block'|'warn'|'info', text: string, page: string, id: string}> one for each endpoint with such a WAN;
 *         none when the pins do not block. With several peers each names its endpoint, as the others may keep working
 */
function wgct_wan_pin_notices(array $core, array $t, string $mode, bool $chosen = false, bool $boxes = false): array {
    if ($mode !== 'block') {
        return [];
    }
    $gateways = array_column(wgct_binding_routes($core), 'gateway', 'ip');
    $notices = [];
    foreach (array_unique(array_column($t['pins']['wan'], 0)) as $ip) {
        $target = wgct_binding_target($core, $gateways[$ip], (string)wgct_ip_family($ip));
        if ($target['problem'] === null) {
            continue;
        }
        [$wan, $server, $who] = match (true) {
            $chosen => ['chosen for this tunnel', 'its server', 'the tunnel'],
            count($t['pins']['peers']) > 1 => ["that the route to {$ip} names", $ip, 'that peer'],
            default => ["that this tunnel's route names", 'its server', 'the tunnel'],
        };
        /* a tunnel that runs keeps its open connection; one whose WAN is being chosen has none on it yet */
        [$stops, $it] = $chosen ? ['would not connect', 'the connection'] : ['would stop at its next new connection', 'that'];
        [$but, $if] = $target['interface'] === null ? ['', ''] : [" but that WAN's", " if {$it} leaves by another one"];
        $notices[] = wgct_notice('warn', "The plugin cannot use the WAN {$wan}: {$target['problem']}. Until that is fixed, WAN pins would block the tunnel's"
            . " connection to {$server} on every interface{$but}, and {$who} {$stops}{$if}. Fix it first, or turn Enabled off for "
            . WGCT_RULE_LABELS['wan_pins'] . ($boxes ? '' : ' ' . WGCT_RULE_BOXES_PLACE) . '.', 'gateways');
    }
    return $notices;
}

/**
 * The boxes a new tunnel starts with, as its preview lists them: nothing for a type that has both on. Pure.
 *
 * @param array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}} $choice
 * @return list<string>
 */
function wgct_rule_start_changes(array $choice): array {
    $changes = [];
    foreach (WGCT_RULE_LABELS as $type => $label) {
        if (!$choice[$type]['create'] || !$choice[$type]['enabled']) {
            $changes[] = "{$label}: " . wgct_rule_boxes_text($choice[$type]);
        }
    }
    return $changes;
}

/**
 * The mode of each rule type of a tunnel, managed or not yet, by the snapshot's settings and choices. Pure.
 *
 * @param array  $snap the action snapshot
 * @param string $uuid the instance
 * @return array<string, string> rule type => block, log or none
 */
function wgct_snapshot_modes(array $snap, string $uuid): array {
    return wgct_rule_modes($snap['rule_switches'], $snap['rule_choices'], [$uuid])[$uuid];
}

/**
 * Everything Create will write, or why it cannot. Pure.
 *
 * @param array $snap the action snapshot, with local6 (wgct_local6_parse()) and clash_nets
 *                    (wgct_scheme_clash_networks()) from one read, each null when it failed
 * @param array $req  wgct_create_request()['req'] with 'mtu' set
 * @param array $conf wgct_parse_wgquick()['public']
 * @return array errors by request field, changes and notices, the objects to write, and choice, the new tunnel's rule choice
 */
function wgct_plan_create(array $snap, array $req, array $conf): array {
    $core = $snap['core'];
    $e = [];
    $plan = [
        'errors' => [], 'changes' => [], 'n' => 0, 'device' => '', 'opt' => '', 'descr' => '', 'unique' => false, 'ipv6' => false,
        'instance' => [], 'peer' => [], 'gateways' => [], 'route' => ['action' => 'none', 'uuid' => '', 'fields' => []], 'nat' => [],
        'holds' => [], 'notices' => [], 'choice' => $req['choice'],
    ];
    $name = $req['name'];
    $name6 = $name . '-ipv6';
    $derived = wgct_derive($core, $snap['managed']);

    /* the name: instance, peer and both gateways carry it, the interface a cleaned copy */
    foreach ([$name, $name6] as $gwName) {
        if (isset($core['gateways'][$gwName])) {
            $e['name'] = "a gateway named {$gwName} already exists";
        }
    }
    foreach ($core['instances'] as $inst) {
        if ($inst['name'] === $name) {
            $e['name'] = "a WireGuard instance named {$name} already exists";
        }
    }
    /* the peer carries the peer label when one is given, else the tunnel name; only its own name has to be unique among peers */
    $peerName = $req['peer_label'] !== '' ? $req['peer_label'] : $name;
    $labelError = $req['peer_label'] !== '' ? wgct_peer_label_error($req['peer_label']) : null;
    if ($labelError !== null) {
        $e['peer_label'] = $labelError;
    }
    foreach ($core['peers'] as $peer) {
        if ($peer['name'] === $peerName) {
            $e[$req['peer_label'] !== '' ? 'peer_label' : 'name'] = "a WireGuard peer named {$peerName} already exists";
        }
    }
    $descr = wgct_interface_descr($name);
    $taken = array_map('strtolower', array_merge(
        array_map('strval', array_keys($core['interfaces'])),
        array_column($core['interfaces'], 'descr'),
        $snap['ifgroup_names']
    ));
    if ($descr === '' || ctype_digit($descr)) {
        $e['name'] = 'the interface description (the name without "-" and "_") needs a letter';
    } elseif (in_array(strtolower($descr), $taken, true)) {
        $e['name'] = "the interface description {$descr} is already an interface or interface group name";
    }

    /* the WAN, and the endpoint route that binds the tunnel to it */
    $endpoint = $conf['endpoint_ip'];
    $family = wgct_ip_family($endpoint) ?? 'inet';
    $wanError = wgct_wan_error($core, $req['wan'], $family);
    if ($wanError !== null) {
        $e['wan'] = $wanError;
    }
    /* an endpoint must not be a monitor IP: dpinger's host route to a monitor IP would capture the handshake */
    foreach ($core['gateways'] as $gwName => $g) {
        if ($g['monitor'] !== '' && wgct_ip_equal($g['monitor'], $endpoint)) {
            $e['config'] = "{$endpoint} is the monitor of {$gwName}; a tunnel endpoint may not be a monitor IP";
        }
    }
    $network = wgct_host_network($endpoint);
    $same = array_filter($core['routes'], fn (array $r): bool => (wgct_host_route($r['network'])['ip'] ?? null) === $endpoint);
    if (count($same) > 1) {
        $e['wan'] = "several routes to {$network} exist; keep one on System > Routes first";
    } elseif (count($same) === 1) {
        $routeUuid = (string)array_key_first($same);
        $existing = $same[$routeUuid];
        if ($existing['enabled'] && $existing['gateway'] !== $req['wan']) {
            $e['wan'] = "{$network} is already routed via {$existing['gateway']}";
        } elseif ($existing['enabled']) {
            $plan['route'] = ['action' => 'keep', 'uuid' => $routeUuid, 'fields' => []];
        } else {
            $plan['route'] = ['action' => 'update', 'uuid' => $routeUuid, 'fields' => ['gateway' => $req['wan'], 'enabled' => '1']];
        }
    } else {
        $plan['route'] = ['action' => 'add', 'uuid' => '', 'fields' => [
            'network' => $network, 'gateway' => $req['wan'], 'descr' => 'wireguard - ' . $name, 'enabled' => '1',
        ]];
    }

    /* the monitor IP is used for nothing else */
    $monitor = $req['monitor'];
    $uses = [];
    foreach ($core['gateways'] as $gwName => $g) {
        if ($g['monitor'] !== '' && wgct_ip_equal($g['monitor'], $monitor)) {
            $uses[] = "the monitor of {$gwName}";
        }
        if ($g['gateway'] !== '' && wgct_ip_equal($g['gateway'], $monitor)) {
            $uses[] = "the address of {$gwName}";
        }
    }
    if (wgct_ip_in($monitor, array_merge($core['dns_servers'], $core['forwarders']))) {
        $uses[] = 'a system DNS server or Unbound forwarder';
    }
    if (wgct_ip_in($monitor, array_merge([$endpoint], array_column($core['peers'], 'serveraddress')))) {
        $uses[] = 'a WireGuard endpoint';
    }
    if ($uses !== []) {
        $e['monitor'] = "{$monitor} is already " . implode(', ', array_unique($uses)) . '; a tunnel needs a monitor IP nothing else uses';
    }

    /* the template tunnel, by uuid or name, among the managed ones */
    $tpl = null;
    if ($req['template'] !== '') {
        foreach ($derived['tunnels'] as $t) {
            if ($t['uuid'] === $req['template'] || ($t['name'] !== '' && $t['name'] === $req['template'])) {
                $tpl = $t;
            }
        }
        if ($tpl === null) {
            $e['template'] = 'not a managed tunnel';
        } elseif ($tpl['interface'] === null || $tpl['gw4'] === null) {
            $e['template'] = "{$tpl['name']} has no interface or IPv4 gateway to copy from";
            $tpl = null;
        }
    }

    /* addresses: IPv4 from the config; IPv6 from the config or fd00::N:1 */
    $v4 = $conf['addresses']['inet'][0] ?? '';
    $v6conf = $conf['addresses']['inet6'];
    $ipv6 = $req['ipv6'] ?? ($v6conf !== []);
    if ($ipv6 && $v6conf === []) {
        $e['ipv6'] = 'the provider assigned no IPv6 address to this peer (the config has no IPv6 Address); IPv6 must be off';
    }
    $instanceV6 = wgct_instance_ipv6($core);
    $sharedBy = null;
    foreach ($v6conf as $address) {
        $canonical = wgct_canonical_ip(explode('/', $address)[0]);
        if ($sharedBy === null && isset($instanceV6[$canonical])) {
            $sharedBy = [$address, $instanceV6[$canonical]];
        }
    }
    $convention = wgct_unique_convention($derived);
    $unique = $ipv6 && ($req['unique'] ?? ($sharedBy !== null || $convention));
    $uniqueWhy = $req['unique'] !== null ? 'as requested'
        : ($sharedBy !== null ? "default: {$sharedBy[0]} is already on instance {$sharedBy[1]}"
            : ($convention ? 'default: the managed tunnels use the fd00::N:1 convention'
                : 'default: the config address is on no instance and the managed tunnels do not use fd00::N:1'));
    $v6addr = '';
    if ($ipv6 && !$unique && $v6conf !== []) {
        if (count($v6conf) !== 1) {
            $e['unique'] = 'the config has several IPv6 addresses; turn on unique addressing';
        } else {
            $v6addr = $v6conf[0];
            foreach ($core['instances'] as $inst) {
                if (wgct_ip_in(explode('/', $v6addr)[0], $inst['tunneladdress'])) {
                    $e['unique'] = "{$v6addr} is already on instance {$inst['name']} (FreeBSD refuses one IPv6 address on two interfaces); turn on unique addressing";
                }
            }
        }
    }

    /* the IPv6 gateway's own monitor */
    $monitor6 = '';
    if ($ipv6) {
        if ($req['monitor6'] === '') {
            $e['monitor6'] = 'required with IPv6: an IPv6 address pinged through the tunnel';
        } elseif (!is_array($snap['local6'] ?? null)) {
            $e['monitor6'] = "could not read this firewall's IPv6 addresses (configd interface list ifconfig); try again";
        } else {
            $why = wgct_monitor6_error($core, $snap['local6'], $req['monitor6'], null, [$endpoint]);
            if ($why !== null) {
                $e['monitor6'] = $why;
            } else {
                $monitor6 = (string)wgct_canon_ip($req['monitor6']);
            }
        }
    }

    /*
     * The template's NAT rules to copy: enabled, IPv6 ones only with IPv6 on,
     * in the order core loads them. One whose source, destination or target names the
     * template's own interface (optT, or its address optTip) would, copied,
     * still name the template's interface: refused, nothing written.
     */
    $tplRules = [];
    if ($tpl !== null) {
        $tplRules = array_filter($snap['snat_rules'], fn (array $r): bool => $r['interface'] === $tpl['interface'] && $r['enabled'] === '1'
            && ($r['ipprotocol'] === 'inet' || ($ipv6 && $r['ipprotocol'] === 'inet6')));
        $tplRules = wgct_source_nat_order($tplRules);
        $ownNames = [$tpl['interface'], $tpl['interface'] . 'ip'];
        $selfRefs = [];
        foreach ($tplRules as $ruleUuid => $r) {
            foreach (['source_net', 'destination_net', 'target'] as $field) {
                $values = array_map('trim', explode(',', $r['fields'][$field] ?? ''));
                foreach (array_intersect($values, $ownNames) as $value) {
                    $label = ($r['fields']['description'] ?? '') !== '' ? "\"{$r['fields']['description']}\"" : (string)$ruleUuid;
                    $selfRefs[] = "outbound NAT rule {$label} has {$value} in {$field}";
                }
            }
        }
        if ($selfRefs !== []) {
            $e['template'] = "{$tpl['name']}'s " . implode('; ', array_unique($selfRefs))
                . ": copied to the new tunnel it would still name {$tpl['name']}'s interface; change the rule to a network or alias, or create without a template";
        }
    }

    /* NAT sources, used only without a template; the IPv6 list only with IPv6 on */
    $sources = ['inet' => $req['nat']['inet'], 'inet6' => $ipv6 ? $req['nat']['inet6'] : []];
    if ($req['template'] === '') {
        $known = array_merge(
            array_values(array_filter(array_map('strval', array_keys($core['interfaces'])), 'wgct_is_nat_interface_key')),
            $snap['aliases']
        );
        foreach (['inet' => 'nat4', 'inet6' => 'nat6'] as $family => $field) {
            $unknown = array_values(array_diff($sources[$family], $known));
            if ($unknown !== []) {
                $e[$field] = 'not an interface or alias: ' . implode(', ', $unknown);
            }
        }
    }

    /* this firewall's networks, read with its IPv6 addresses, for the address-scheme check below */
    if (!is_array($snap['clash_nets'] ?? null)) {
        $e['general'] = "could not read this firewall's networks (configd interface list ifconfig); try again";
    }
    $n = wgct_pick_instance($core, $snap['ports'], $ipv6, explode('/', $v4)[0]);
    if ($n === null) {
        $e['general'] = sprintf('no free instance number from 1 to %d (its instance number, listen port, far gateway and fd00::N addresses must all be unused)', WGCT_INSTANCE_MAX);
    }
    if ($e !== [] || $n === null) {
        $plan['errors'] = $e;
        return $plan;
    }

    /* the objects; the interface key is free among every key as read, so none is written twice */
    $opt = wgct_pick_opt($core['interface_keys']);
    $device = 'wg' . $n;
    $far4 = '10.2.0.' . (3 + $n);
    $next6 = "fd00::{$n}:2";
    $addr6 = $ipv6 ? ($unique ? "fd00::{$n}:1/128" : $v6addr) : '';
    /* the scheme addresses of this N inside a network on this firewall: refused by name, never skipped to another N */
    $clash = wgct_scheme_clash($n, $far4, $ipv6 ? $next6 : null, $unique ? "fd00::{$n}:1" : null, $snap['clash_nets']);
    if ($clash !== null) {
        $plan['errors'] = ['general' => $clash];
        return $plan;
    }
    $plan['n'] = $n;
    $plan['device'] = $device;
    $plan['opt'] = $opt;
    $plan['descr'] = $descr;
    $plan['unique'] = $unique;
    $plan['ipv6'] = $ipv6;
    $plan['instance'] = [
        'enabled' => '1', 'name' => $name, 'instance' => (string)$n, 'port' => (string)(WGCT_PORT_BASE + $n),
        'mtu' => (string)$req['mtu'], 'tunneladdress' => $addr6 !== '' ? "{$v4},{$addr6}" : $v4,
        'disableroutes' => '1', 'gateway' => $far4, 'debug' => '0',
    ];
    $plan['peer'] = [
        'enabled' => '1', 'name' => $peerName, 'pubkey' => $conf['peer_pubkey'],
        'tunneladdress' => $ipv6 ? '0.0.0.0/0,::/0' : '0.0.0.0/0',
        'serveraddress' => $endpoint, 'serverport' => $conf['endpoint_port'], 'keepalive' => WGCT_KEEPALIVE,
    ];
    $copy = function (?string $gwName) use ($snap): array {
        $fields = $gwName !== null ? ($snap['gateway_fields'][$gwName] ?? []) : [];
        return array_intersect_key($fields, array_flip(WGCT_GATEWAY_COPY_FIELDS));
    };
    $plan['gateways'][] = ['name' => $name, 'fields' => array_merge($copy($tpl['gw4'] ?? null), [
        'disabled' => '0', 'name' => $name, 'descr' => "{$name} (IPv4 tunnel)", 'interface' => $opt, 'ipprotocol' => 'inet',
        'gateway' => $far4, 'monitor' => $monitor, 'defaultgw' => '0', 'fargw' => '1', 'monitor_disable' => '0', 'force_down' => '0',
    ])];
    if ($ipv6) {
        $plan['gateways'][] = ['name' => $name6, 'fields' => array_merge($copy($tpl['gw6'] ?? null), [
            'disabled' => '0', 'name' => $name6, 'interface' => $opt, 'ipprotocol' => 'inet6',
            'gateway' => $next6, 'defaultgw' => '0', 'fargw' => '1', 'force_down' => '1',
        ], wgct_gw6_monitor_fields($name6, $monitor6, $plan['gateways'][0]['fields']))];
        $plan['holds'] = wgct_gw6_start_holds($snap['boot_id'], $name6, $name);
    }
    if ($tpl !== null) {
        /* a description naming the template's device or interface names the new tunnel's instead */
        $tokens = [$tpl['interface'] => $opt];
        if ($tpl['device'] !== '') {
            $tokens[$tpl['device']] = $device;
        }
        foreach ($tplRules as $r) {
            $fields = $r['fields'];
            if (isset($fields['description'])) {
                $fields['description'] = wgct_retoken($fields['description'], $tokens);
            }
            $plan['nat'][] = $fields;
        }
    } else {
        foreach (['inet', 'inet6'] as $family) {
            foreach ($sources[$family] as $source) {
                $plan['nat'][] = [
                    'enabled' => '1', 'ipprotocol' => $family, 'source_net' => $source, 'destination_net' => 'any',
                    'target' => '', 'description' => "{$name}: outbound NAT from {$source}",
                ];
            }
        }
    }

    /* the change list */
    $c = [sprintf(
        'wireguard instance %s: %s, listen port %d, tunnel addresses %s, far gateway %s, mtu %d',
        $name, $device, WGCT_PORT_BASE + $n, $plan['instance']['tunneladdress'], $far4, $req['mtu']
    )];
    if ($ipv6) {
        $c[] = $unique
            ? "unique addressing: {$addr6} ({$uniqueWhy}; the provider must accept and translate it)"
            : "IPv6 address from the config: {$addr6} (unique addressing off, {$uniqueWhy})";
    } else {
        $c[] = 'IPv6 off: no IPv6 gateway, IPv4-only allowed IPs';
    }
    $c[] = sprintf('wireguard peer %s -> %s%s', $peerName, wgct_format_endpoint($endpoint, $conf['endpoint_port']), $conf['has_psk'] ? ', with a preshared key' : '');
    $c[] = "interface {$opt} ({$descr}) -> {$device}, enabled";
    foreach ($plan['gateways'] as $g) {
        $c[] = $g['fields']['force_down'] === '1'
            ? "gateway {$g['name']} {$g['fields']['gateway']} on {$opt}, monitor {$g['fields']['monitor']}, " . wgct_gw6_start_text($plan['holds'], $g['name'])
            : "gateway {$g['name']} {$g['fields']['gateway']} on {$opt}, monitor {$monitor}";
    }
    $c[] = match ($plan['route']['action']) {
        'add' => "static route {$network} via {$req['wan']}",
        'update' => "static route {$network}: enabled, via {$req['wan']}",
        default => "static route {$network} via {$req['wan']} exists already; kept",
    };
    foreach ($plan['nat'] as $r) {
        $c[] = sprintf(
            'outbound NAT on %s %s from %s to %s%s',
            $opt, $r['ipprotocol'] ?? 'inet', $r['source_net'] ?? 'any',
            ($r['destination_not'] ?? '0') === '1' ? '!' : '', $r['destination_net'] ?? 'any'
        );
    }
    $named = $snap;
    $named['core']['interfaces'][$opt] = ['descr' => $plan['descr']];
    $after = wgct_nat_after($named, $opt, $plan['nat'], []);
    array_push($c, ...$after['idle']);
    foreach (['inet' => 'IPv4', 'inet6' => 'IPv6'] as $family => $label) {
        $wanted = $family === 'inet' || $ipv6;
        if ($wanted && $after['on']['loaded'][$family] === [] && !$after['on']['unloaded'][$family]) {
            $c[] = wgct_nat_missing_warning("no {$label} outbound NAT", $after['on']['behind'][$family], $core['nat_mode'], false);
        }
    }
    if (in_array(true, $after['on']['unloaded'], true)) {
        $c[] = 'WARNING ' . wgct_nat_unloaded_text($core['nat_mode']);
    }
    /* the new tunnel as the notices read one. Core writes no automatic rule for it: its interface selects no gateway */
    $planned = $core;
    $planned['instances'][''] = ['tunneladdress' => wgct_split_csv($plan['instance']['tunneladdress'])] + $plan['instance'];
    if ($plan['route']['action'] !== 'keep') {
        $planned['routes'][$plan['route']['uuid']] = ['network' => $network, 'gateway' => $req['wan'], 'enabled' => true];
    }
    $modes = wgct_rule_modes($snap['rule_switches'], ['' => $req['choice']], [''])[''];
    $pins = [[$endpoint, wgct_binding_target($planned, $req['wan'], $family)['interface'] ?? '']];
    $plan['notices'] = array_values(array_filter([
        ...wgct_wan_pin_notices($planned, ['pins' => ['wan' => $pins, 'peers' => [['endpoint' => $endpoint, 'pinned' => true]]]], $modes['wan_pins'], true),
        wgct_nat_only_notice($planned, ['uuid' => '', 'interface' => $opt, 'nat' => $after['on']['loaded'], 'findings' => []], $modes['inner_source']),
    ]));
    array_push($c, ...wgct_rule_start_changes($req['choice']));
    if (!$snap['wireguard_enabled']) {
        $c[] = 'WARNING WireGuard is disabled (VPN > WireGuard > Settings); the tunnel starts once it is enabled';
    }
    $c[] = 'the plugin manages the new instance';
    $plan['changes'] = $c;
    return $plan;
}

/**
 * Rebind an unbound tunnel. Pure.
 *
 * @param array  $snap      the action snapshot
 * @param string $uuid      the managed instance
 * @param string $wan       the WAN gateway to bind to
 * @param string $staleUuid a stale-route candidate to delete, or ''
 * @return array errors, changes and notices, the route to write, the one to delete and the tunnel's gateways
 */
function wgct_plan_rebind(array $snap, string $uuid, string $wan, string $staleUuid): array {
    $core = $snap['core'];
    $plan = ['errors' => [], 'changes' => [], 'notices' => [], 'route' => ['action' => 'none', 'uuid' => '', 'fields' => []],
        'delete' => null, 'gateways' => []];
    if (!in_array($uuid, $snap['managed'], true)) {
        $plan['errors'][] = 'not a managed tunnel';
        return $plan;
    }
    $t = wgct_derive($core, [$uuid])['tunnels'][0];
    if ($t['endpoint_ip'] === null || !in_array('unbound', array_column($t['findings'], 'code'), true)) {
        $plan['errors'][] = ($t['name'] !== '' ? $t['name'] : $uuid) . ' is not unbound; a bound tunnel changes WAN on System > Routes';
        return $plan;
    }
    $wanError = wgct_wan_error($core, $wan, (string)$t['endpoint_family']);
    if ($wanError !== null) {
        $plan['errors'][] = $wanError;
    }
    $stale = array_filter(wgct_stale_candidates($core), fn (array $b): bool => $b['family'] === $t['endpoint_family']);
    if ($staleUuid !== '' && !isset($stale[$staleUuid])) {
        $plan['errors'][] = 'the route to delete is not a stale endpoint route';
    }
    $network = wgct_host_network($t['endpoint_ip']);
    $same = array_filter($core['routes'], fn (array $r): bool => (wgct_host_route($r['network'])['ip'] ?? null) === $t['endpoint_ip']);
    if (count($same) > 1) {
        $plan['errors'][] = "several routes to {$network} exist; keep one on System > Routes first";
    }
    if ($plan['errors'] !== []) {
        return $plan;
    }
    if (count($same) === 1) {
        $plan['route'] = ['action' => 'update', 'uuid' => (string)array_key_first($same), 'fields' => ['gateway' => $wan, 'enabled' => '1']];
        $plan['changes'][] = "static route {$network}: enabled, via {$wan}";
    } else {
        $plan['route'] = ['action' => 'add', 'uuid' => '', 'fields' => [
            'network' => $network, 'gateway' => $wan, 'descr' => 'wireguard - ' . $t['name'], 'enabled' => '1',
        ]];
        $plan['changes'][] = "static route {$network} via {$wan}";
    }
    if ($staleUuid !== '') {
        $plan['delete'] = ['uuid' => $staleUuid, 'network' => wgct_host_network($stale[$staleUuid]['ip'])];
        $plan['changes'][] = 'delete the stale route ' . wgct_host_network($stale[$staleUuid]['ip']) . " via {$stale[$staleUuid]['gateway']}, and its kernel route";
    }
    $plan['gateways'] = array_values(array_filter([$t['gw4'], $t['gw6']], fn (?string $g): bool => $g !== null));

    /* the plugin's rules for a tunnel without a route to a WAN start with the route */
    $bound = $core;
    unset($bound['routes'][$staleUuid]);
    $bound['routes'][$plan['route']['uuid']] = ['network' => $network, 'gateway' => $wan, 'enabled' => true];
    $after = wgct_derive($bound, [$uuid])['tunnels'][0];
    $modes = wgct_snapshot_modes($snap, $uuid);
    $starting = [];
    foreach (WGCT_RULE_LABELS as $type => $label) {
        if (wgct_tunnel_rules($t, $type, $modes[$type]) === [] && wgct_tunnel_rules($after, $type, $modes[$type]) !== []) {
            $starting[$type] = $label . ($modes[$type] === 'block' ? ' (blocks)' : ' (log only)');
        }
    }
    if ($starting !== []) {
        $plan['changes'][] = 'firewall rules that start with it: ' . implode(', ', $starting);
    }
    $plan['notices'] = array_values(array_filter([
        ...(isset($starting['wan_pins']) ? wgct_wan_pin_notices($bound, $after, $modes['wan_pins'], true) : []),
        isset($starting['inner_source']) ? wgct_nat_only_notice($core, $after, $modes['inner_source']) : null,
    ]));
    return $plan;
}

/*
 * What Adopt says of each finding the tunnel will have: the page it is fixed on and a text of whole sentences, {detail} and
 * {fix} being the finding's. Every finding a derivation gives is here but instance-missing, which Adopt refuses, and
 * core-value-invalid, which is not about the tunnel.
 */
const WGCT_ADOPT_STEPS = [
    'not-assigned' => ['assignments', "The tunnel's WireGuard device needs an interface before the plugin can manage it: {detail}."
        . ' Assign it on Interfaces: Assignments.'],
    'interface-disabled' => ['iface', 'The plugin manages this tunnel only while its interface is enabled: {detail}. Enable it under Interfaces.'],
    'not-single-peer' => ['instance', 'The plugin manages only tunnels with exactly one peer, and this instance has {detail}.'
        . ' Change it on VPN: WireGuard: Instances.'],
    'endpoint-unsupported' => ['peers', 'The plugin needs an IPv4 or global IPv6 server address, typed without brackets: {detail}.'
        . ' Change it on VPN: WireGuard: Peers.'],
    'ambiguous-gateway' => ['gateways', "The plugin manages one gateway for each IP version on the tunnel's interface, and there are several: {detail}."
        . ' Keep one of each on System: Gateways.'],
    'unbound' => ['', 'No route ties this tunnel to a WAN. After adopting, use Rebind on its row; it adds the route and restarts the tunnel.'],
    'stale-route' => ['routes', 'A route to an address that no peer uses is left: {detail}. Rebind offers to delete it.'],
    'wan-unavailable' => ['gateways', "The WAN that this tunnel's route names cannot carry it as it is now: {detail}."
        . ' While this lasts, WAN pins that block can stop the tunnel. Check it on System: Gateways and under Interfaces.'],
    'ipv6-incomplete' => ['instance', 'The tunnel has only part of an IPv6 setup: {detail}. It needs one IPv6 tunnel address and one IPv6 gateway, or neither.'],
    'mtu-override' => ['iface', "The MTU on the tunnel's interface replaces the instance's: {detail}. Clear it there, or set both to the same value."],
    'mtu-too-small' => ['instance', 'The MTU is too small for the plugin to clamp the TCP MSS: {detail}. Set it to at least 1280.'],
    'legacy-mss' => ['iface', "An MSS is set by hand on the tunnel's interface: {detail}. While MSS clamp is on in Settings the plugin sets one itself,"
        . ' so you can clear the field.'],
    'nat-missing' => ['nat', '{detail}. Where to change it: {fix}.'],
    'monitor-shared' => ['gateways', 'A monitor address of this tunnel is used for something else too: {detail}.'
        . ' Set one that nothing else uses on System: Gateways.'],
    'ipv6-unmonitored' => ['', 'The IPv6 gateway has no monitor of its own ({detail}). After adopting, use Edit on its row to set one.'],
    'ipv6-monitor-config' => ['', "The IPv6 gateway's monitor is not set up as the plugin needs it ({detail}). After adopting: {fix}."],
    'sentinel-missing' => ['', 'NO_DEFAULT4 and NO_DEFAULT6, the gateways that keep tunnels out of the default route, are not both there.'
        . ' After adopting, use Check default-route exclusion in Settings; it creates what is missing.'],
];

/**
 * A finding the tunnel will have, as Adopt says it. Pure.
 *
 * @param array{code: string, blocking: bool, detail: string, fix: string} $finding one WGCT_ADOPT_STEPS has
 * @param array $t the derived record
 * @return array{level: 'block'|'warn'|'info', text: string, page: string, id: string} level block for a finding that blocks, else warn
 */
function wgct_adopt_step(array $finding, array $t): array {
    [$page, $text] = WGCT_ADOPT_STEPS[$finding['code']];
    $detail = $finding['detail'];
    if ($finding['code'] === 'mtu-too-small' && in_array('mtu-override', array_column($t['findings'], 'code'), true)) {
        /* the interface's MTU replaces the instance's, so it is the one that is too small */
        $page = 'iface';
    } elseif ($finding['code'] === 'ambiguous-gateway') {
        $detail = (string)preg_replace(['/^inet: /', '/^inet6: /'], ['IPv4: ', 'IPv6: '], $detail);
    } elseif ($finding['code'] === 'nat-missing') {
        /* a detail that is whole sentences names the page itself, and the fix says what it does there */
        $text = str_ends_with($detail, '.') ? '{detail} {fix}.' : $text;
        $detail = ucfirst($detail);
    }
    return wgct_notice($finding['blocking'] ? 'block' : 'warn', strtr($text, ['{detail}' => $detail, '{fix}' => $finding['fix']]),
        $page, $page === 'iface' ? (string)$t['interface'] : '');
}

/**
 * Adopt an existing WireGuard instance: its uuid joins the managed list, with the rule choice given. The notices say what
 * adopting does and what to do next, those that keep the plugin from managing the tunnel first. Pure.
 *
 * A gateway marked down whose record the plugin still has may be its own hold (a record stays when its tunnel had no
 * interface as another one was let go, wgct_plan_stop()), so of that one nothing is claimed.
 *
 * @param array $snap the action snapshot, with core's automatic outbound NAT rules
 * @param array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}} $choice
 * @param array<string, array{plugin: bool, option: bool, enabled: bool}> $switches wgct_rule_switches()
 * @param bool $preview the notices are the preview's, which Adopt shows with the tunnel's boxes; the result has none
 * @return array{errors: list<string>, changes: list<string>, notices: list<array{level: 'block'|'warn'|'info', text: string, page: string, id: string}>, managed: list<string>, choice: array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}}
 */
function wgct_plan_adopt(array $snap, string $uuid, array $choice, array $switches, bool $preview): array {
    $core = $snap['core'];
    $plan = ['errors' => [], 'changes' => [], 'notices' => [], 'managed' => $snap['managed'], 'choice' => $choice];
    $inst = $core['instances'][$uuid] ?? null;
    if ($inst === null) {
        $plan['errors'][] = 'no WireGuard instance with this uuid';
    } elseif (in_array($uuid, $snap['managed'], true)) {
        $plan['errors'][] = "{$inst['name']} is already managed";
    } else {
        $plan['managed'][] = $uuid;
        $plan['changes'] = ["manage {$inst['name']} (wg{$inst['instance']})", ...wgct_rule_start_changes($choice)];
        $derived = wgct_derive($core, [$uuid]);
        $t = $derived['tunnels'][0];
        /* a global finding is in the list already once a tunnel is managed */
        $global = $snap['managed'] === [] ? array_filter($derived['global'], fn (array $f): bool => isset(WGCT_ADOPT_STEPS[$f['code']])) : [];
        $modes = wgct_rule_modes($switches, [$uuid => $choice], [$uuid])[$uuid];
        /* they say what the finding says, and what WAN pins would do about it */
        $wanPins = wgct_wan_pin_notices($core, $t, $modes['wan_pins'], boxes: $preview);
        $findings = array_filter([...$t['findings'], ...$global], fn (array $f): bool => $wanPins === [] || $f['code'] !== 'wan-unavailable');
        $steps = array_map(fn (array $f): array => wgct_adopt_step($f, $t), $findings);
        $blocks = fn (array $n): bool => $n['level'] === 'block';
        $plan['notices'] = [...array_filter($steps, $blocks), ...$wanPins, ...array_filter($steps, fn (array $n): bool => !$blocks($n))];
        foreach ($core['gateways'] as $gwName => $g) {
            if ($t['interface'] !== null && $g['interface'] === $t['interface'] && $g['force_down']) {
                $plan['notices'][] = wgct_notice('warn', "{$gwName} is marked down in core" . (in_array($g['uuid'], $snap['held'], true)
                    ? ', and the plugin has a record of marking it down. If it stays marked once its tunnel works, untick'
                    : '. The plugin treats the mark as yours and does not clear it; once its tunnel works, untick')
                    . ' Mark Gateway as Down on System: Gateways.', 'gateways', $g['uuid']);
            }
        }
        $natOnly = wgct_nat_only_notice($core, $t, $modes['inner_source'], boxes: $preview);
        if ($natOnly !== null) {
            $plan['notices'][] = $natOnly;
        }
        $plan['notices'][] = wgct_notice('info', "Adopting changes nothing in the tunnel's own configuration. From then on, as far as each is switched on in"
            . ' Settings, the plugin writes its firewall rules and MSS clamp, maintains its IPv6 address and routes, and marks its gateways down while its WAN'
            . ' or its IPv4 tunnel is down.');
    }
    return $plan;
}

/**
 * Change a managed tunnel's rule choices. A finding of the tunnel refuses nothing, blocking ones included: the rules of a
 * blocked tunnel stay in place, so they can be turned off as well. Pure.
 *
 * @param array                 $snap     the action snapshot, with core's automatic outbound NAT rules
 * @param string                $uuid     the managed instance
 * @param array<string, string> $words    rule type => one of WGCT_RULE_WORDS, or WGCT_RULE_KEEP, which leaves it as stored
 * @param array<string, array{plugin: bool, option: bool, enabled: bool}> $switches wgct_rule_switches()
 * @return array{errors: list<string>, changes: list<string>, notices: list<array{level: 'block'|'warn'|'info', text: string, page: string, id: string}>, choice: array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}, types: list<string>}
 *         choice is the tunnel's afterwards, types the rule types whose choice changes: none when nothing does
 * @throws \InvalidArgumentException for a type or word that is not one
 */
function wgct_plan_rules(array $snap, string $uuid, array $words, array $switches): array {
    $core = $snap['core'];
    $stored = $snap['rule_choices'][$uuid] ?? wgct_rule_default();
    $plan = ['errors' => [], 'changes' => [], 'notices' => [], 'choice' => $stored, 'types' => []];
    $refusal = wgct_rules_refusal($snap['managed'], $core, $uuid);
    if ($refusal !== null) {
        $plan['errors'][] = $refusal;
        return $plan;
    }
    $plan['choice'] = wgct_rule_with_words($stored, $words);
    foreach (WGCT_RULE_LABELS as $type => $label) {
        if ($plan['choice'][$type] !== $stored[$type]) {
            $plan['types'][] = $type;
            $plan['changes'][] = "{$label}: " . wgct_rule_boxes_text($stored[$type]) . ' -> ' . wgct_rule_boxes_text($plan['choice'][$type]);
        }
    }
    $t = wgct_derive($core, [$uuid])['tunnels'][0];
    $modes = wgct_rule_modes($switches, [$uuid => $plan['choice']], [$uuid])[$uuid];
    $plan['notices'] = array_values(array_filter([
        ...(in_array('wan_pins', $plan['types'], true) ? wgct_wan_pin_notices($core, $t, $modes['wan_pins']) : []),
        in_array('inner_source', $plan['types'], true) ? wgct_nat_only_notice($core, $t, $modes['inner_source']) : null,
    ]));
    return $plan;
}

/**
 * Why a tunnel's rule choices can be neither shown nor changed. Pure.
 *
 * @param list<string> $managed the managed instances
 * @param array        $core    any of core's snapshots
 * @param string       $uuid    the instance
 * @return ?string null when they can
 */
function wgct_rules_refusal(array $managed, array $core, string $uuid): ?string {
    return match (true) {
        !in_array($uuid, $managed, true) => 'not a managed tunnel',
        !isset($core['instances'][$uuid]) => 'its WireGuard instance is gone',
        default => null,
    };
}

/**
 * Stop managing a tunnel, the inverse of Adopt: its instance leaves the managed list, and every hold record of its
 * gateways, those on its interface, goes. A gateway the plugin holds down is released as a package removal releases it
 * (wgct_release_plan()), but for an IPv4 gateway with monitoring off: core reads that one as up whatever its tunnel does.
 * Nothing keeps the record of a gateway that stays marked down, so a warning names each of those. A mark no record explains
 * is the user's and is never touched. Nothing is refused for a reference, as nothing is deleted.
 *
 * A record whose gateway is on no remaining managed tunnel's interface is an orphan, whichever tunnel it was taken for: an
 * instance or interface that is gone, or a gateway moved to another interface. Its gateway is left as it is and its record
 * goes, with a warning when it is marked down. While a remaining managed tunnel has no interface, the orphan may be that
 * tunnel's: the record stays, and the warning says so. Pure.
 *
 * @param array  $snap the action snapshot
 * @param string $uuid the managed instance
 * @param array{rows: list<array>, live_boot: string, previous_boot: ?string, readings: ?array, pending: ?string, clamp: ?array, ipv6_routes: bool} $live
 *        rows, live_boot and previous_boot as wgct_engine_holds() gives them, the dpinger readings (wgct_collect_dpinger()),
 *        the mode of an apply still pending (WGCT_APPLY_MODES, null for none), its clamp as rendered (wgct_clamp_for()),
 *        and whether the plugin maintains its IPv6 routes
 * @return array{errors: list<string>, changes: list<string>, notices: list<array{level: 'block'|'warn'|'info', text: string, page: string, id: string}>, managed: list<string>, release: list<string>, records: list<string>, left_down: list<string>}
 *         release, records (the hold records that go) and left_down (the gateways that stay marked down without one) hold
 *         gateway uuids, sorted
 */
function wgct_plan_stop(array $snap, string $uuid, array $live): array {
    $core = $snap['core'];
    $plan = ['errors' => [], 'changes' => [], 'notices' => [], 'managed' => $snap['managed'], 'release' => [], 'records' => [], 'left_down' => []];
    if (!in_array($uuid, $snap['managed'], true)) {
        $plan['errors'][] = 'not a managed tunnel';
        return $plan;
    }
    $plan['managed'] = array_values(array_diff($snap['managed'], [$uuid]));
    $derived = wgct_derive($core, [$uuid]);
    $t = $derived['tunnels'][0];
    $opt = $t['interface'];
    $others = [];    // interface key => true, of the tunnels that stay managed
    $unplaced = [];  // those without an interface
    foreach (wgct_derive($core, $plan['managed'])['tunnels'] as $other) {
        if ($other['interface'] !== null) {
            $others[$other['interface']] = true;
        } else {
            $unplaced[] = $other['name'] !== '' ? $other['name'] : $other['uuid'];
        }
    }
    $names = [];     // every gateway: uuid => name
    $own = [];       // this tunnel's: uuid => name
    $elsewhere = []; // those on another managed tunnel's interface: uuid => name
    foreach ($core['gateways'] as $gwName => $g) {
        $names[$g['uuid']] = (string)$gwName;
        if ($g['interface'] === $opt) {
            $own[$g['uuid']] = (string)$gwName;
        } elseif (isset($others[$g['interface']])) {
            $elsewhere[$g['uuid']] = (string)$gwName;
        }
    }
    $rows = array_values(array_filter($live['rows'], fn (array $row): bool => isset($own[$row['gateway']])));
    $records = array_values(array_unique(array_column($rows, 'gateway')));
    sort($records);
    if ($records !== [] && $live['live_boot'] === '') {
        $plan['managed'] = $snap['managed'];
        $plan['errors'][] = 'the boot ID (kern.boot_id) cannot be read, so the plugin cannot tell whether it marked '
            . implode(', ', array_map(fn (string $gw): string => $own[$gw], $records)) . ' down or you did; nothing was changed';
        return $plan;
    }

    /* what becomes of each of its gateways with a record, and why one stays marked down */
    $ended = wgct_release_plan($rows, $live['live_boot'], $live['previous_boot'], $core['gateways'],
        wgct_mirror_inputs($derived)['pairs'], $live['readings']);
    $why = array_fill_keys($ended['keep'], 'the plugin cannot tell that its IPv4 tunnel is healthy, so its path may be dead');
    foreach ($ended['release'] as $gw) {
        $g = $core['gateways'][$own[$gw]];
        if ($g['ipprotocol'] === 'inet' && $g['monitor_disable']) {
            $why[$gw] = 'it has no monitor, so nothing would mark it down while its WAN is down';
        } else {
            $plan['release'][] = $gw;
        }
    }
    foreach ($ended['prune'] as $gw) {
        if ($core['gateways'][$own[$gw]]['force_down']) {
            $why[$gw] = 'the plugin\'s record of the mark is from another boot or another firewall, so the mark counts as yours';
        }
    }

    /* the orphans: a deleted gateway's record is one too, and has no mark to speak of */
    $orphans = array_values(array_unique(array_filter(array_column($live['rows'], 'gateway'),
        fn (string $gw): bool => !isset($own[$gw]) && !isset($elsewhere[$gw]))));
    sort($orphans);
    $marked = array_values(array_filter($orphans, fn (string $gw): bool => isset($names[$gw]) && $core['gateways'][$names[$gw]]['force_down']));
    if ($unplaced === []) {
        $records = [...$records, ...$orphans];
        sort($records);
        $why += array_fill_keys($marked, 'no tunnel the plugin manages leads to it any more');
        $marked = [];
    }
    ksort($why);
    $plan['records'] = $records;
    $plan['left_down'] = array_map('strval', array_keys($why));

    $gone = !isset($core['instances'][$uuid]);
    if ($gone) {
        $plan['changes'][] = "drop {$uuid} from the managed list (its WireGuard instance is already gone)";
    } else {
        $plan['changes'][] = "the plugin stops managing {$t['name']}" . ($t['device'] !== '' ? " ({$t['device']})" : '')
            . ': its own firewall rules and MSS clamp for the tunnel end, with the choices made for them';
        $plan['changes'][] = 'the tunnel stays as it is: WireGuard instance and peer, interface, gateways, routes, NAT, your firewall rules and gateway groups';
    }
    foreach ($plan['release'] as $gw) {
        $plan['changes'][] = "gateway {$names[$gw]}: no longer marked down in core";
    }

    $notice = function (string $level, string $text, string $page = '', string $id = '') use (&$plan): void {
        $plan['notices'][] = ['level' => $level, 'text' => $text, 'page' => $page, 'id' => $id];
    };
    foreach ($why as $gw => $reason) {
        $notice('warn', "{$names[$gw]} stays marked down in core: {$reason}. The plugin will not clear the mark later;"
            . ' once its tunnel works, untick Mark Gateway as Down on System: Gateways', 'gateways', (string)$gw);
    }
    foreach ($marked as $gw) {
        $notice('warn', "{$names[$gw]} stays marked down in core: no tunnel the plugin manages leads to it now. It may belong to "
            . implode(' or ', $unplaced) . ', managed but without an interface, so the plugin keeps its record of the mark.'
            . ' If it does not, untick Mark Gateway as Down on System: Gateways', 'gateways', $gw);
    }
    $mss = $live['clamp']['v4'] ?? null;
    if ($mss !== null && $t['mss'] === '') {
        /* core's MSS field holds the value before it takes the IPv4 headers off (filter.inc) */
        $notice('warn', "the plugin lowers the TCP MSS on this tunnel to {$mss} for IPv4, and nothing does afterwards: connections can stall"
            . " on a WAN with a smaller MTU. To keep it, set MSS to " . ($mss + 40) . " on the tunnel's interface;"
            . ' core takes 40 off for IPv4 and 60 for IPv6. The field has no effect while scrub is turned off under Firewall: Settings',
            'iface', (string)$opt);
    }
    $gateways6 = array_filter($own, fn (string $gwName): bool => $core['gateways'][$gwName]['ipprotocol'] === 'inet6');
    if ($live['ipv6_routes'] && $gateways6 !== []) {
        $list = implode(', ', $gateways6);
        $notice('warn', "core adds no route to the far gateway of an IPv6 tunnel ({$list}), so the plugin does. " . ($t['monitor6_mode'] === 'monitored'
            ? "The route to this tunnel's IPv6 monitor goes at once, so {$list} may read down, and IPv6 stops working at the next"
                . ' tunnel restart or reboot unless you add the routes yourself'
            : 'IPv6 stops working at the next tunnel restart or reboot unless you add the route yourself'), 'routes');
    }
    /* the stop's own filter reload is all that the filter mode needs */
    if (!$gone && $live['pending'] !== null && $live['pending'] !== 'filter') {
        $notice('warn', 'a saved change of this tunnel has not been applied, and the plugin will not apply it afterwards: use Apply on the core pages'
            . ' (VPN: WireGuard, System: Routes, System: Gateways, Firewall: NAT: Source NAT)', 'instance');
    }
    $notice('info', 'the default-route guard and the NO_DEFAULT4 and NO_DEFAULT6 gateways are not per tunnel: they keep working as they do now');
    return $plan;
}

/**
 * Remove a managed tunnel, or say why not. Pure.
 *
 * @param array  $snap the action snapshot
 * @param array  $refs wgct_refs_snapshot()
 * @param string $uuid the managed instance
 * @return array
 */
function wgct_plan_remove(array $snap, array $refs, string $uuid): array {
    $core = $snap['core'];
    $plan = [
        'errors' => [], 'changes' => [], 'instance' => null, 'peers' => [], 'opt' => null, 'gateways' => [],
        'gateway_names' => [], 'routes' => [], 'snat' => [], 'managed' => $snap['managed'], 'held' => $snap['held'],
    ];
    if (!in_array($uuid, $snap['managed'], true)) {
        $plan['errors'][] = 'not a managed tunnel; adopt it first, or remove it on VPN > WireGuard';
        return $plan;
    }
    $plan['managed'] = array_values(array_diff($snap['managed'], [$uuid]));
    $inst = $core['instances'][$uuid] ?? null;
    if ($inst === null) {
        $plan['changes'][] = "drop {$uuid} from the managed list (its WireGuard instance is already gone)";
        return $plan;
    }
    $plan['instance'] = $uuid;
    $device = 'wg' . $inst['instance'];

    /* its peers, which must be its alone */
    $otherPeers = [];
    foreach ($core['instances'] as $otherUuid => $other) {
        if ((string)$otherUuid !== $uuid) {
            foreach ($other['peers'] as $peerUuid) {
                $otherPeers[$peerUuid] = $other['name'];
            }
        }
    }
    foreach ($inst['peers'] as $peerUuid) {
        if (isset($otherPeers[$peerUuid])) {
            $plan['errors'][] = sprintf('peer %s is also a peer of instance %s', $core['peers'][$peerUuid]['name'] ?? $peerUuid, $otherPeers[$peerUuid]);
        } elseif (isset($core['peers'][$peerUuid])) {
            $plan['peers'][] = $peerUuid;
        }
    }

    /* its interface, and every gateway and outbound NAT rule on it */
    foreach ($core['interfaces'] as $key => $if) {
        if ($if['if'] === $device) {
            $plan['opt'] = (string)$key;
        }
    }
    $opt = $plan['opt'];
    if ($opt !== null) {
        foreach ($core['gateways'] as $gwName => $g) {
            if ($g['interface'] === $opt) {
                $plan['gateway_names'][] = (string)$gwName;
                $plan['gateways'][] = $g['uuid'];
            }
        }
        foreach ($snap['snat_rules'] as $ruleUuid => $r) {
            if ($r['interface'] === $opt) {
                $plan['snat'][] = (string)$ruleUuid;
            }
        }
    }

    /* its endpoint routes, unless another instance's peer uses the same endpoint */
    $mine = [];
    foreach ($plan['peers'] as $peerUuid) {
        $ip = wgct_canon_ip($core['peers'][$peerUuid]['serveraddress']);
        if ($ip !== null) {
            $mine[] = $ip;
        }
    }
    $theirs = [];
    foreach (array_keys($otherPeers) as $peerUuid) {
        $ip = isset($core['peers'][$peerUuid]) ? wgct_canon_ip($core['peers'][$peerUuid]['serveraddress']) : null;
        if ($ip !== null) {
            $theirs[] = $ip;
        }
    }
    $kept = [];
    foreach ($core['routes'] as $routeUuid => $r) {
        $host = wgct_host_route($r['network']);
        if ($host === null || !in_array($host['ip'], $mine, true)) {
            continue;
        }
        if (in_array($host['ip'], $theirs, true)) {
            $kept[] = "KEEP static route {$r['network']}: another instance's peer uses {$host['ip']}";
        } else {
            $plan['routes'][(string)$routeUuid] = $r['network'];
        }
    }

    /* nothing else may reference it */
    $own = array_merge(
        array_map(fn (int|string $u): string => 'route:' . $u, array_keys($plan['routes'])),
        array_map(fn (string $u): string => 'snat:' . $u, $plan['snat']),
        $opt !== null ? ['if:' . $opt] : []
    );
    $plan['errors'] = array_merge($plan['errors'], wgct_remove_refusals($refs, $plan['gateway_names'], $opt ?? '', $own));
    $plan['held'] = array_values(array_diff($snap['held'], $plan['gateways']));

    $c = ["wireguard instance {$inst['name']} ({$device})"];
    foreach ($plan['peers'] as $peerUuid) {
        $c[] = 'wireguard peer ' . $core['peers'][$peerUuid]['name'];
    }
    if ($opt !== null) {
        $c[] = "interface {$opt} ({$core['interfaces'][$opt]['descr']}) and its device";
    }
    foreach ($plan['gateway_names'] as $gwName) {
        $c[] = "gateway {$gwName}";
    }
    foreach ($plan['routes'] as $network) {
        $c[] = "static route {$network}, and its kernel route";
    }
    if ($plan['snat'] !== []) {
        $c[] = count($plan['snat']) . " outbound NAT rule(s) on {$opt}";
    }
    $c[] = 'the plugin stops managing it' . (count($plan['held']) !== count($snap['held']) ? '; its gateways leave the held set' : '');
    $plan['changes'] = [...$c, ...$kept, 'to keep the tunnel and only stop managing it, use Stop managing'];
    return $plan;
}

/**
 * The no-default sentinel:
 * NO_DEFAULT4/NO_DEFAULT6, address-less gateways at priority 254 on a
 * loopback assigned with "Dynamic gateway policy". Pure.
 *
 * @param array  $interfaces key => ['if', 'descr', 'gateway_interface', 'ipaddr', 'ipaddrv6'], every interface in
 *                           the configuration as read: a new assignment takes a key free among all of them
 * @param array  $gateways   name => the sentinel field set (plus 'priority') as strings
 * @param string $device        the sentinel loopback, e.g. lo1
 * @param bool   $loopbackAdded the writer is creating that loopback in this save
 * @return array 'steps' holds only the applies that
 *               match what changed: `interface reconfigure` restarts
 *               DNS and DHCP (interface_configure with $reload), so it runs
 *               only for a new or changed assignment
 */
function wgct_plan_sentinel(array $interfaces, array $gateways, string $device, bool $loopbackAdded): array {
    $plan = ['errors' => [], 'changes' => [], 'opt' => '', 'assignment' => 'keep', 'gateways' => [], 'steps' => []];
    $opt = null;
    foreach ($interfaces as $key => $if) {
        if ($if['if'] === $device) {
            $opt = (string)$key;
        }
    }
    if ($opt === null) {
        $opt = wgct_pick_opt(array_map('strval', array_keys($interfaces)));
        $plan['assignment'] = 'add';
        $plan['changes'][] = "interface {$opt} (" . WGCT_SENTINEL_IF_DESCR . ") -> {$device}, dynamic gateway policy";
    } else {
        if ($interfaces[$opt]['gateway_interface'] === '') {
            $plan['assignment'] = 'policy';
            $plan['changes'][] = "interface {$opt}: dynamic gateway policy on";
        }
        foreach (['ipaddr', 'ipaddrv6'] as $field) {
            if ($interfaces[$opt][$field] !== '') {
                $plan['errors'][] = "{$opt} has {$field} set; a sentinel must be address-less";
            }
        }
    }
    $plan['opt'] = $opt;
    foreach ($gateways as $gwName => $g) {
        if (($g['priority'] ?? '') === WGCT_SENTINEL_PRIORITY && !in_array((string)$gwName, WGCT_SENTINELS, true)) {
            $plan['errors'][] = "gateway {$gwName} already uses priority " . WGCT_SENTINEL_PRIORITY . '; only the sentinels may';
        }
    }
    foreach (WGCT_SENTINELS as $family => $gwName) {
        $want = [
            'disabled' => '0', 'name' => $gwName, 'descr' => WGCT_SENTINEL_GW_DESCR, 'interface' => $opt, 'ipprotocol' => $family,
            'gateway' => '', 'defaultgw' => '0', 'monitor_disable' => '1', 'monitor_killstates' => '0', 'force_down' => '0',
            'priority' => WGCT_SENTINEL_PRIORITY,
        ];
        $have = $gateways[$gwName] ?? null;
        if ($have === null) {
            $plan['gateways'][$gwName] = ['action' => 'add', 'set' => $want];
            $plan['changes'][] = "gateway {$gwName} ({$family}, priority " . WGCT_SENTINEL_PRIORITY . ", no address) on {$opt}";
            continue;
        }
        $set = [];
        foreach ($want as $field => $value) {
            $old = (string)($have[$field] ?? '');
            if ($old !== $value) {
                $set[$field] = $value;
                $plan['changes'][] = sprintf('gateway %s: %s %s -> %s', $gwName, $field, $old === '' ? '(empty)' : $old, $value === '' ? '(empty)' : $value);
            }
        }
        $plan['gateways'][$gwName] = ['action' => $set === [] ? 'keep' : 'update', 'set' => $set];
    }

    /* the applies that match what changed; a description is cosmetic and needs none */
    $routing = false;
    foreach ($plan['gateways'] as $g) {
        if ($g['action'] === 'add' || array_diff(array_keys($g['set']), ['descr']) !== []) {
            $routing = true;
        }
    }
    if ($loopbackAdded) {
        $plan['steps'][] = ['interface loopback configure', []];
    }
    if ($plan['assignment'] !== 'keep') {
        $plan['steps'][] = ['interface reconfigure', [$opt]];
    }
    if ($routing) {
        $plan['steps'][] = ['interface routes configure', []];   // ends with filter_configure_sync (facts C.6)
    }
    return $plan;
}

/**
 * A synthetic action snapshot: three managed tunnels on wg1/wg2/wg4, an
 * unmanaged site-to-site instance on wg7, two WANs, the sentinels, and a
 * template NAT set whose sequence order differs from its config order.
 * Documentation addresses only.
 *
 * @return array the wgct_action_snapshot() shape
 */
function wgct_actions_fixture(): array {
    $gw = fn (string $uuid, string $if, string $family, string $address, string $monitor = '', array $o = []): array => $o + [
        'uuid' => $uuid, 'interface' => $if, 'ipprotocol' => $family, 'gateway' => $address, 'monitor' => $monitor,
        'disabled' => false, 'force_down' => false, 'losshigh' => '20', 'losslow' => '10', 'time_period' => '80',
        'monitor_disable' => false, 'monitor_noroute' => false, 'latencylow' => '', 'latencyhigh' => '',
    ];
    $if = fn (string $device, string $descr): array => ['if' => $device, 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => $descr];
    $rule = fn (string $iface, string $family, string $seq, string $source, string $dst = 'any', string $not = '0', string $descr = '', string $enabled = '1'): array => [
        'interface' => $iface, 'ipprotocol' => $family, 'enabled' => $enabled, 'sequence' => $seq,
        'fields' => [
            'enabled' => $enabled, 'nonat' => '0', 'ipprotocol' => $family, 'protocol' => 'any', 'source_net' => $source,
            'source_not' => '0', 'destination_net' => $dst, 'destination_not' => $not, 'target' => '', 'description' => $descr,
        ],
    ];
    $thresholds = fn (array $o): array => array_merge(array_fill_keys(WGCT_GATEWAY_COPY_FIELDS, ''), $o);
    $snat = [
        's-a1' => $rule('opt11', 'inet', '20', 'opt3'),
        's-a2' => $rule('opt11', 'inet', '10', 'TailscaleNetworks', 'LocalNetworks', '1', 'tailnet via tunnel'),
        's-a3' => $rule('opt11', 'inet6', '30', 'opt3', 'any', '0', 'IPv6 via tunnel'),
        's-a4' => $rule('opt11', 'inet', '40', 'lan', 'any', '0', 'disabled rule', '0'),
        's-b1' => $rule('opt12', 'inet', '50', 'opt3'),
        's-d1' => $rule('opt14', 'inet', '60', 'opt3'),
    ];
    $core = [
        'instances' => [
            'i-a' => ['name' => 'tun_a', 'enabled' => true, 'instance' => '1', 'mtu' => '1420', 'tunneladdress' => ['192.0.2.2/32', 'fd00::1:1/128'], 'peers' => ['p-a']],
            'i-b' => ['name' => 'tun_b', 'enabled' => true, 'instance' => '2', 'mtu' => '1420', 'tunneladdress' => ['192.0.2.2/32'], 'peers' => ['p-b']],
            'i-d' => ['name' => 'tun_d', 'enabled' => true, 'instance' => '4', 'mtu' => '1376', 'tunneladdress' => ['192.0.2.2/32'], 'peers' => ['p-d']],
            'i-x' => ['name' => 'site_x', 'enabled' => true, 'instance' => '7', 'mtu' => '', 'tunneladdress' => ['192.0.2.33/32'], 'peers' => ['p-x']],
        ],
        'peers' => [
            'p-a' => ['name' => 'tun_a', 'serveraddress' => '198.51.100.10', 'serverport' => '51820'],
            'p-b' => ['name' => 'tun_b', 'serveraddress' => '198.51.100.11', 'serverport' => '51820'],
            'p-d' => ['name' => 'tun_d', 'serveraddress' => '198.51.100.13', 'serverport' => '51820'],
            'p-x' => ['name' => 'site_x', 'serveraddress' => '203.0.113.200', 'serverport' => '51820'],
        ],
        'interfaces' => [
            'wan' => $if('igc0', 'WAN'), 'lan' => $if('igc1', 'LAN'), 'opt1' => $if('igc2', 'WANA'), 'opt2' => $if('igc3', 'WANB'),
            'opt3' => $if('vlan0.3', 'LANA'), 'opt10' => $if('lo1', 'NODEFAULT'),
            'opt11' => $if('wg1', 'tuna'), 'opt12' => $if('wg2', 'tunb'), 'opt14' => $if('wg4', 'tund'),
            /* a virtual entry, as core keeps for the WireGuard interface group: never a NAT source */
            'wireguard' => $if('', 'WireGuard'),
        ],
        'routes' => [
            'r-a' => ['network' => '198.51.100.10/32', 'gateway' => 'WAN_A', 'enabled' => true],
            'r-b' => ['network' => '198.51.100.11/32', 'gateway' => 'WAN_B', 'enabled' => true],
            'r-d' => ['network' => '198.51.100.13/32', 'gateway' => 'WAN_A', 'enabled' => true],
        ],
        'gateways' => [
            'WAN_A' => $gw('g-wa', 'opt1', 'inet', '192.0.2.1'),
            'WAN_A6' => $gw('g-wa6', 'opt1', 'inet6', 'fe80::1'),
            'WAN_B' => $gw('g-wb', 'opt2', 'inet', '198.51.100.1'),
            'tun_a' => $gw('g-a4', 'opt11', 'inet', '10.2.0.4', '203.0.113.9'),
            'tun_a-ipv6' => $gw('g-a6', 'opt11', 'inet6', 'fd00::1:2', '2001:db8:ffff::9', ['monitor_noroute' => true]),
            'tun_b' => $gw('g-b4', 'opt12', 'inet', '10.2.0.5', '203.0.113.10'),
            'tun_d' => $gw('g-d4', 'opt14', 'inet', '10.2.0.7', '203.0.113.11'),
            'NO_DEFAULT4' => $gw('g-n4', 'opt10', 'inet', ''),
            'NO_DEFAULT6' => $gw('g-n6', 'opt10', 'inet6', ''),
        ],
        'interface_groups' => [],
        'nat_mode' => 'hybrid',
        'snat' => [],
        'groups' => ['grp_a' => ['tun_a', 'tun_b']],
        'dns_servers' => ['203.0.113.53'],
        'forwarders' => ['203.0.113.54'],
    ];
    /* every interface key as read (wgct_core_read()): here each interface passed validation */
    $core['interface_keys'] = array_map('strval', array_keys($core['interfaces']));
    $core['snat'] = wgct_source_nat_rows('hybrid', array_map(
        fn (array $r): array => ['interface' => $r['interface'], 'sequence' => $r['sequence']] + $r['fields'], $snat));
    return [
        'core' => $core,
        'managed' => ['i-a', 'i-b', 'i-d'],
        'held' => ['g-d4'],
        'ports' => ['i-a' => '51821', 'i-b' => '51822', 'i-d' => '51824', 'i-x' => '51827'],
        'gateway_fields' => [
            'tun_a' => $thresholds(['monitor_killstates' => '1', 'priority' => '255', 'weight' => '1', 'latencylow' => '900',
                                    'latencyhigh' => '1600', 'losslow' => '10', 'losshigh' => '20', 'time_period' => '80']),
            'tun_a-ipv6' => $thresholds(['monitor_killstates' => '1', 'losslow' => '10', 'losshigh' => '20', 'time_period' => '80']),
        ],
        'snat_rules' => $snat,
        'aliases' => ['TailscaleNetworks', 'LocalNetworks'],
        'ifgroup_names' => ['LANGRP'],
        'wireguard_enabled' => true,
        /* the firewall's own IPv6 networks (wgct_snapshot_own_networks()): a LAN /64 and a delegated /56 */
        'local6' => ['2001:db8:1:1::1/64', '2001:db8:2:100::/56'],
        /* the networks the address-scheme check compares against (wgct_scheme_clash_networks()) */
        'clash_nets' => ['inet' => ['192.0.2.0/24', '198.51.100.0/24'], 'inet6' => ['2001:db8:1:1::/64', '2001:db8:2:100::/56']],
        'boot_id' => 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
        'rule_switches' => array_fill_keys(WGCT_RULE_TYPES, ['plugin' => true, 'option' => true, 'enabled' => true]),
        'rule_choices' => array_fill_keys(['i-a', 'i-b', 'i-d'], wgct_rule_default()),
    ];
}

/**
 * Self-tests for the planners. Pure.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_actions_selftest(): int {
    $t = ['fail' => 0, 'total' => 0];
    $snap = wgct_actions_fixture();
    $req = ['name' => 'tun_c', 'wan' => 'WAN_A', 'monitor' => '203.0.113.12', 'monitor6' => '2001:db8:ffff::12', 'ipv6' => true, 'unique' => null, 'mtu' => 1376, 'peer_label' => '',
            'template' => 'i-a', 'nat' => ['inet' => [], 'inet6' => []], 'choice' => wgct_rule_default()];
    $conf = ['addresses' => ['inet' => ['192.0.2.2/32'], 'inet6' => ['fd00::1:1/128']], 'peer_pubkey' => base64_encode(str_repeat('B', 32)),
             'endpoint_ip' => '198.51.100.12', 'endpoint_port' => '51820', 'has_psk' => false];
    $has = fn (array $lines, string $needle): bool => array_filter($lines, fn (string $l): bool => strpos($l, $needle) !== false) !== [];
    $err = fn (array $plan, string $field): bool => isset($plan['errors'][$field]);
    $gwRow = fn (string $address): array => ['uuid' => 'g-o', 'interface' => 'opt2', 'ipprotocol' => 'inet', 'gateway' => $address, 'monitor' => '',
                                            'disabled' => false, 'force_down' => false, 'losshigh' => '', 'losslow' => '', 'time_period' => '',
                                            'monitor_disable' => false, 'monitor_noroute' => false, 'latencylow' => '', 'latencyhigh' => ''];

    /* ---- create ---- */
    $p = wgct_plan_create($snap, $req, $conf);
    wgct_check($t, 'create: template, config IPv6 shared with a managed tunnel => wg3 on opt4, unique addressing on',
        $p['errors'] === [] && $p['n'] === 3 && $p['device'] === 'wg3' && $p['opt'] === 'opt4' && $p['descr'] === 'tunc' && $p['unique'] === true
        && $p['instance']['tunneladdress'] === '192.0.2.2/32,fd00::3:1/128' && $p['instance']['gateway'] === '10.2.0.6'
        && $p['instance']['port'] === '51823' && $p['instance']['mtu'] === '1376' && $p['instance']['disableroutes'] === '1'
        && !isset($p['instance']['privkey']));
    wgct_check($t, 'create: the peer allows both families, keepalive 25, no key material but the peer public key',
        $p['peer']['tunneladdress'] === '0.0.0.0/0,::/0' && $p['peer']['keepalive'] === '25' && $p['peer']['serveraddress'] === '198.51.100.12'
        && $p['peer']['serverport'] === '51820' && !isset($p['peer']['psk']));
    $lp = wgct_plan_create($snap, ['peer_label' => 'srv-1'] + $req, $conf);
    wgct_check($t, 'create: peer_label names the peer, the instance and gateways keep the tunnel name',
        $lp['errors'] === [] && $lp['peer']['name'] === 'srv-1' && $lp['instance']['name'] === 'tun_c'
        && $lp['gateways'][0]['name'] === 'tun_c' && $lp['gateways'][1]['name'] === 'tun_c-ipv6'
        && array_filter($lp['changes'], fn (string $l): bool => str_starts_with($l, 'wireguard peer srv-1 -> ')) !== []);
    wgct_check($t, 'create: an empty label names the peer with the tunnel name', $p['peer']['name'] === 'tun_c');
    wgct_check($t, 'create: a taken label is refused on peer_label',
        (wgct_plan_create($snap, ['peer_label' => 'tun_a'] + $req, $conf)['errors']['peer_label'] ?? '') === 'a WireGuard peer named tun_a already exists');
    $tn = wgct_plan_create($snap, ['name' => 'tun_a'] + $req, $conf);
    wgct_check($t, 'create: a taken name without a label is refused on name (the interface refusal is the last writer, as in 3.13), never on peer_label',
        isset($tn['errors']['name']) && !isset($tn['errors']['peer_label']));
    $s = $snap;
    $s['core']['peers']['p-x'] = ['name' => 'tun_x', 'serveraddress' => '198.51.100.20', 'serverport' => '51820'];
    wgct_check($t, 'create: a peer-only name without a label is refused on name by the peer check',
        (wgct_plan_create($s, ['name' => 'tun_x'] + $req, $conf)['errors']['name'] ?? '') === 'a WireGuard peer named tun_x already exists');
    wgct_check($t, 'create: a name equal to a peer-only name is free when the label differs',
        !isset(wgct_plan_create($s, ['name' => 'tun_x', 'peer_label' => 'srv-1'] + $req, $conf)['errors']['name'])
        && isset(wgct_plan_create($s, ['name' => 'tun_x'] + $req, $conf)['errors']['name']));
    wgct_check($t, 'create: a bad label is refused on peer_label',
        str_starts_with(wgct_plan_create($snap, ['peer_label' => 'a b'] + $req, $conf)['errors']['peer_label'] ?? '', 'a b: 1 to 64'));
    $g4 = $p['gateways'][0]['fields'] ?? [];
    $g6 = $p['gateways'][1]['fields'] ?? [];
    wgct_check($t, 'create: gateways take the template thresholds and the standard behaviour fields',
        count($p['gateways']) === 2 && $p['gateways'][0]['name'] === 'tun_c' && $p['gateways'][1]['name'] === 'tun_c-ipv6'
        && $g4['gateway'] === '10.2.0.6' && $g4['interface'] === 'opt4' && $g4['monitor'] === '203.0.113.12' && $g4['latencylow'] === '900'
        && $g4['fargw'] === '1' && $g4['monitor_disable'] === '0' && $g4['force_down'] === '0' && $g4['defaultgw'] === '0'
        && $g6['gateway'] === 'fd00::3:2' && $g6['ipprotocol'] === 'inet6' && $g6['fargw'] === '1' && $g6['monitor_disable'] === '0'
        && $g6['monitor'] === '2001:db8:ffff::12' && $g6['monitor_noroute'] === '1' && $g6['descr'] === 'tun_c-ipv6 (IPv6 tunnel)'
        && $g6['force_down'] === '1' && $g6['losshigh'] === '20' && $g6['latencylow'] === '900' && $g6['latencyhigh'] === '1600');
    wgct_check($t, 'create: (a) IPv6 on without monitor6 => refused on monitor6',
        str_contains(wgct_plan_create($snap, ['monitor6' => ''] + $req, $conf)['errors']['monitor6'] ?? '', 'required with IPv6'));
    $q = wgct_plan_create($snap, ['ipv6' => false, 'monitor6' => ''] + $req, $conf);
    wgct_check($t, 'create: (b) IPv6 off needs no monitor6 and builds one gateway',
        !isset($q['errors']['monitor6']) && count($q['gateways']) === 1);
    $s = $snap;
    $s['local6'] = null;
    wgct_check($t, 'create: (c) the firewall\'s addresses unreadable => monitor6 refused with a retry, never accepted unchecked',
        str_contains(wgct_plan_create($s, $req, $conf)['errors']['monitor6'] ?? '', 'could not read'));
    $q = wgct_plan_create($s, ['ipv6' => false, 'monitor6' => ''] + $req, $conf);
    wgct_check($t, 'create: (c2) no monitor6 to check => the unread firewall addresses (null) refuse nothing',
        !isset($q['errors']['monitor6']) && count($q['gateways']) === 1);
    wgct_check($t, 'create: (d) monitor6 on the firewall\'s own network => refused',
        str_contains(wgct_plan_create($snap, ['monitor6' => '2001:db8:1:1::5'] + $req, $conf)['errors']['monitor6'] ?? '', 'own network'));
    wgct_check($t, 'create: (e) another tunnel\'s IPv6 monitor => refused',
        str_contains(wgct_plan_create($snap, ['monitor6' => '2001:db8:ffff::9'] + $req, $conf)['errors']['monitor6'] ?? '', 'the monitor of tun_a-ipv6'));
    $q = wgct_plan_create($snap, ['monitor6' => '2001:DB8:FFFF:0::12'] + $req, $conf);
    wgct_check($t, 'create: (f) a non-canonical monitor6 is stored canonical',
        $q['errors'] === [] && ($q['gateways'][1]['fields']['monitor'] ?? '') === '2001:db8:ffff::12');
    $q = wgct_plan_create($snap, ['template' => '', 'nat' => ['inet' => ['opt3'], 'inet6' => ['opt3']]] + $req, $conf);
    $g6q = $q['gateways'][1]['fields'] ?? [];
    wgct_check($t, 'create: (g) without a template every IPv6 threshold field is written, empty, like the IPv4 gateway\'s',
        $q['errors'] === [] && array_intersect_key($g6q, array_flip(WGCT_THRESHOLD_FIELDS)) === array_fill_keys(WGCT_THRESHOLD_FIELDS, ''));
    wgct_check($t, 'create: (h) the change list names the IPv6 monitor',
        $has(wgct_plan_create($snap, $req, $conf)['changes'], 'gateway tun_c-ipv6 fd00::3:2 on opt4, monitor 2001:db8:ffff::12, starts forced down'));
    wgct_check($t, 'create: (3.5a) the IPv6 gateway starts forced down as the mirror\'s hold: a record with the live boot, following tun_c',
        $p['holds'] === [['name' => 'tun_c-ipv6', 'boot' => $snap['boot_id'], 'underlay' => 'tun_c']]
        && $has($p['changes'], 'starts forced down (the health mirror releases it)'));
    wgct_check($t, 'create: (3.5a) IPv6 off => no hold record',
        wgct_plan_create($snap, ['ipv6' => false, 'monitor6' => ''] + $req, $conf)['holds'] === []);
    $s = $snap;
    $s['boot_id'] = '';
    $q = wgct_plan_create($s, $req, $conf);
    wgct_check($t, 'create: (3.5a) kern.boot_id unreadable => still forced down, no hold record, and the change list says to untick it by hand',
        $q['errors'] === [] && $q['holds'] === [] && ($q['gateways'][1]['fields']['force_down'] ?? '') === '1'
        && $has($q['changes'], 'kern.boot_id cannot be read, so the health mirror cannot record this hold: untick force_down on tun_c-ipv6 once the tunnel is up'));
    wgct_check($t, 'create: the endpoint route is added via the bound WAN',
        $p['route'] === ['action' => 'add', 'uuid' => '', 'fields' => ['network' => '198.51.100.12/32', 'gateway' => 'WAN_A', 'descr' => 'wireguard - tun_c', 'enabled' => '1']]);
    wgct_check($t, 'create: template NAT copied whole (destination and description kept), enabled rules only, in sequence order',
        count($p['nat']) === 3 && $p['nat'][0]['source_net'] === 'TailscaleNetworks' && $p['nat'][0]['destination_net'] === 'LocalNetworks'
        && $p['nat'][0]['destination_not'] === '1' && $p['nat'][0]['description'] === 'tailnet via tunnel'
        && $p['nat'][1]['source_net'] === 'opt3' && $p['nat'][2]['ipprotocol'] === 'inet6'
        && !isset($p['nat'][0]['interface']) && !isset($p['nat'][0]['sequence']));
    wgct_check($t, 'create: the change list names unique addressing and raises no NAT warning',
        $has($p['changes'], 'unique addressing: fd00::3:1/128') && !$has($p['changes'], 'nat-missing'));
    /* a key whose interface failed validation is in the configuration all the same: opt4 here, read but dropped */
    $s = $snap;
    $s['core']['interface_keys'][] = 'opt4';
    $q = wgct_plan_create($s, $req, $conf);
    wgct_check($t, 'create: an interface key the plugin does not read (opt4, dropped by validation) is taken: the new interface is opt5, on every object that names it',
        !isset($s['core']['interfaces']['opt4']) && $q['errors'] === [] && $q['opt'] === 'opt5'
        && ($q['gateways'][0]['fields']['interface'] ?? '') === 'opt5' && ($q['gateways'][1]['fields']['interface'] ?? '') === 'opt5'
        && $has($q['changes'], 'on opt5'));
    wgct_check($t, 'pick opt: the lowest optN free among the keys given, whatever their order; wan, lan and other keys take none',
        wgct_pick_opt(['wan', 'lan', 'opt1', 'opt2', 'opt3']) === 'opt4' && wgct_pick_opt(['opt3', 'opt1']) === 'opt2'
        && wgct_pick_opt(['wan', 'lan', 'wireguard', 'opt10']) === 'opt1' && wgct_pick_opt([]) === 'opt1'
        && wgct_pick_opt(['opt1', 'opt1', 'opt2']) === 'opt3');

    /* the NAT copy names the new tunnel, and refuses a rule that names the template's own interface */
    $s = $snap;
    $s['snat_rules']['s-a1']['fields']['description'] = 'tun_a wg1 via opt11 (not wg10, opt11ip or xwg1)';
    $p = wgct_plan_create($s, $req, $conf);
    wgct_check($t, 'create: a copied rule\'s description names the new device and interface (whole tokens only)',
        $p['errors'] === [] && $p['nat'][1]['description'] === 'tun_a wg3 via opt4 (not wg10, opt11ip or xwg1)'
        && $p['nat'][0]['description'] === 'tailnet via tunnel');
    wgct_check($t, 'retoken: one pass, so a replacement is never replaced again; an empty map changes nothing',
        wgct_retoken('wg1 opt11 wg2', ['wg1' => 'wg2', 'wg2' => 'wg1']) === 'wg2 opt11 wg1' && wgct_retoken('wg1', []) === 'wg1');
    foreach ([
        ['target is the template\'s interface address', 's-a1', 'target', 'opt11ip'],
        ['destination is the template\'s interface net', 's-a1', 'destination_net', 'opt11'],
        ['source is the template\'s interface net', 's-a2', 'source_net', 'opt11'],
    ] as [$desc, $rule, $field, $value]) {
        $s = $snap;
        $s['snat_rules'][$rule]['fields'][$field] = $value;
        $p = wgct_plan_create($s, $req, $conf);
        wgct_check($t, "create: a template NAT rule whose {$desc} => template refused, nothing planned",
            array_keys($p['errors']) === ['template'] && str_contains($p['errors']['template'], "{$value} in {$field}")
            && $p['nat'] === [] && $p['gateways'] === []);
    }
    $s = $snap;
    $s['snat_rules']['s-a4']['fields']['target'] = 'opt11ip';        // disabled: not copied
    $s['snat_rules']['s-a3']['fields']['destination_net'] = 'opt11';  // IPv6: not copied with IPv6 off
    wgct_check($t, 'create: a rule that is not copied (disabled, or IPv6 with IPv6 off) may name the template interface',
        wgct_plan_create($s, ['ipv6' => false] + $req, $conf)['errors'] === []);

    /* unique addressing default: the fixture's tun_a is fd00::1:1 on wg1, so the convention is in use */
    $c = $conf;
    $c['addresses']['inet6'] = ['2001:db8::2:2/128'];
    $p = wgct_plan_create($snap, $req, $c);
    wgct_check($t, 'create: unshared config address, managed tunnels use fd00::N:1 => unique addressing on by default',
        $p['errors'] === [] && $p['unique'] === true && $p['instance']['tunneladdress'] === '192.0.2.2/32,fd00::3:1/128'
        && $has($p['changes'], 'the managed tunnels use the fd00::N:1 convention'));
    $noConvention = $snap;
    $noConvention['core']['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32', '2001:db8:a::1/128'];
    $noConvention['core']['gateways']['tun_a-ipv6']['gateway'] = '2001:db8:a::2';
    $p = wgct_plan_create($noConvention, $req, $c);
    wgct_check($t, 'create: no convention in use, config address on no instance => off, the config address is used, next hop still fd00::3:2, reason text says why',
        $p['errors'] === [] && $p['unique'] === false && $p['instance']['tunneladdress'] === '192.0.2.2/32,2001:db8::2:2/128'
        && $p['gateways'][1]['fields']['gateway'] === 'fd00::3:2'
        && $has($p['changes'], 'the config address is on no instance and the managed tunnels do not use fd00::N:1'));
    $s = $noConvention;
    $s['core']['instances']['i-x']['tunneladdress'][] = '2001:DB8:0::2:2/128';
    $p = wgct_plan_create($s, $req, $c);
    wgct_check($t, 'create: config address already on an unmanaged instance (other spelling) => on by default',
        $p['errors'] === [] && $p['unique'] === true && $has($p['changes'], '2001:db8::2:2/128 is already on instance site_x'));
    $p = wgct_plan_create($snap, ['unique' => false] + $req, $c);
    wgct_check($t, 'create: convention in use but unique addressing explicitly off => allowed, the config address is used',
        $p['errors'] === [] && $p['unique'] === false && $p['instance']['tunneladdress'] === '192.0.2.2/32,2001:db8::2:2/128');

    $p = wgct_plan_create($snap, ['unique' => false] + $req, $conf);
    wgct_check($t, 'create: unique addressing off with an address already on an instance => refused', $err($p, 'unique'));

    /* a config without IPv6 */
    $c = $conf;
    $c['addresses']['inet6'] = [];
    wgct_check($t, 'create: IPv6 requested but the config has no IPv6 address => refused on ipv6',
        $err(wgct_plan_create($snap, $req, $c), 'ipv6'));
    $p = wgct_plan_create($snap, ['ipv6' => null] + $req, $c);
    wgct_check($t, 'create: IPv6 unset and no IPv6 address in the config => IPv6 off, one gateway, IPv4-only peer',
        $p['errors'] === [] && $p['ipv6'] === false && count($p['gateways']) === 1 && $p['peer']['tunneladdress'] === '0.0.0.0/0'
        && $p['instance']['tunneladdress'] === '192.0.2.2/32');

    $p = wgct_plan_create($snap, ['ipv6' => false] + $req, $conf);
    wgct_check($t, 'create: IPv6 off => one gateway, IPv4-only peer and address, IPv4 NAT only',
        $p['errors'] === [] && count($p['gateways']) === 1 && $p['peer']['tunneladdress'] === '0.0.0.0/0'
        && $p['instance']['tunneladdress'] === '192.0.2.2/32' && count($p['nat']) === 2);

    $s = $snap;
    $s['ports']['i-x'] = '51823';
    wgct_check($t, 'create: listen port 51823 taken by another instance => N skips to 5', wgct_plan_create($s, $req, $conf)['n'] === 5);
    $s = $snap;
    $s['core']['gateways']['other'] = $gwRow('10.2.0.6');
    wgct_check($t, 'create: far gateway 10.2.0.6 taken by a gateway => N skips to 5', wgct_plan_create($s, $req, $conf)['n'] === 5);
    $s = $snap;
    $s['core']['instances']['i-x']['tunneladdress'] = ['10.2.0.6/32'];
    wgct_check($t, 'create: 10.2.0.6 is another instance\'s tunnel address => N skips to 5', wgct_plan_create($s, $req, $conf)['n'] === 5);
    $s = $snap;
    foreach (range(1, WGCT_INSTANCE_MAX) as $n) {
        $s['core']['instances']["f-{$n}"] = ['name' => "f{$n}", 'enabled' => false, 'instance' => (string)$n, 'mtu' => '', 'tunneladdress' => [], 'peers' => []];
    }
    wgct_check($t, 'create: every instance number 1..251 used => refused', $err(wgct_plan_create($s, $req, $conf), 'general'));

    /* the address scheme of instance 3 (10.2.0.6, fd00::3:2, fd00::3:1 with unique) against this firewall's networks */
    $s = $snap;
    $s['clash_nets'] = ['inet' => ['192.0.2.0/24'], 'inet6' => ['2001:db8::/64']];
    $p = wgct_plan_create($s, $req, $conf);
    wgct_check($t, 'create: own networks elsewhere refuse nothing', $p['errors'] === [] && $p['n'] === 3);
    $refusedBy = fn (array $plan, string $addr, string $net): bool => array_keys($plan['errors']) === ['general']
        && $plan['errors']['general'] === "{$addr}, the plugin's address for instance 3, lies inside {$net} on this firewall; free that range or remove the overlapping network"
        && $plan['n'] === 0 && $plan['gateways'] === [];
    $s = $snap;
    $s['clash_nets']['inet'][] = '10.2.0.0/24';
    wgct_check($t, 'create: a far gateway inside an own IPv4 network is refused by name',
        $refusedBy(wgct_plan_create($s, $req, $conf), '10.2.0.6', '10.2.0.0/24'));
    $s = $snap;
    $s['clash_nets']['inet6'][] = 'fd00::/64';
    $s1 = $snap;
    $s1['clash_nets']['inet6'][] = 'fd00::3:0/127';
    $c = $conf;
    $c['addresses']['inet6'] = ['2001:db8::2:2/128'];
    wgct_check($t, 'create: a scheme address inside an own IPv6 network is refused by name',
        $refusedBy(wgct_plan_create($s, $req, $conf), 'fd00::3:2', 'fd00::/64')
        && $refusedBy(wgct_plan_create($s1, $req, $conf), 'fd00::3:1', 'fd00::3:0/127')
        && wgct_plan_create($s1, ['unique' => false] + $req, $c)['errors'] === []);
    wgct_check($t, 'create: IPv6 off => an own IPv6 network over fd00::N:2 refuses nothing (no IPv6 address is written)',
        wgct_plan_create($s, ['ipv6' => false, 'monitor6' => ''] + $req, $conf)['errors'] === []);
    /* the networks of a dump; a library without the scheme check has none, and its planner checks nothing */
    $clashOf = fn (array $dump): array => function_exists('wgct_scheme_clash_networks')
        ? wgct_scheme_clash_networks($dump, [], ['wg1', 'wg2', 'wg4']) : ['inet' => [], 'inet6' => []];
    $s = $snap;
    $s['clash_nets'] = $clashOf([
        'wg1' => ['ipv4' => [['ipaddr' => '192.0.2.2', 'subnetbits' => 32]],
                  'ipv6' => [['ipaddr' => 'fd00::1:1', 'subnetbits' => 128, 'link-local' => false]]],
        'wg3' => ['ipv4' => [], 'ipv6' => [['ipaddr' => 'fd00::3:1', 'subnetbits' => 128, 'link-local' => false]]],
    ]);
    $p = wgct_plan_create($s, $req, $conf);
    wgct_check($t, 'create: the plugin\'s own tunnel addresses refuse nothing', $p['errors'] === [] && $p['n'] === 3);
    $s = $snap;
    $s['clash_nets'] = $clashOf(['wg0' => ['ipv4' => [], 'ipv6' => [['ipaddr' => 'fd00::91:10', 'subnetbits' => 64, 'link-local' => false]]]]);
    wgct_check($t, 'create: an unmanaged WireGuard network still clashes',
        $refusedBy(wgct_plan_create($s, $req, $conf), 'fd00::3:2', 'fd00::/64'));
    $s = $snap;
    $s['clash_nets'] = null;
    $p = wgct_plan_create($s, ['ipv6' => false, 'monitor6' => ''] + $req, $conf);
    wgct_check($t, 'create: this firewall\'s networks unreadable => refused with a retry, nothing planned',
        str_contains($p['errors']['general'] ?? '', 'could not read this firewall\'s networks') && $p['gateways'] === []);

    foreach ([
        ['a gateway named tun_a exists', ['name' => 'tun_a'], 'name'],
        ['description LANA is an interface description', ['name' => 'LAN-A'], 'name'],
        ['description of digits only', ['name' => '1-2'], 'name'],
        ['WAN on a WireGuard interface', ['wan' => 'tun_a'], 'wan'],
        ['WAN is a sentinel', ['wan' => 'NO_DEFAULT4'], 'wan'],
        ['WAN does not exist', ['wan' => 'NOPE'], 'wan'],
        ['monitor is another gateway\'s monitor', ['monitor' => '203.0.113.9'], 'monitor'],
        ['monitor is a DNS server', ['monitor' => '203.0.113.53'], 'monitor'],
        ['monitor is the endpoint', ['monitor' => '198.51.100.12'], 'monitor'],
        ['template is not managed', ['template' => 'i-x'], 'template'],
    ] as [$desc, $over, $field]) {
        wgct_check($t, "create: {$desc} => {$field} refused", $err(wgct_plan_create($snap, $over + $req, $conf), $field));
    }

    $c = $conf;
    $c['endpoint_ip'] = '198.51.100.11';
    wgct_check($t, 'create: endpoint already routed via another WAN => wan refused', $err(wgct_plan_create($snap, $req, $c), 'wan'));
    $c['endpoint_ip'] = '198.51.100.13';
    $p = wgct_plan_create($snap, $req, $c);
    wgct_check($t, 'create: endpoint already routed via the same WAN => the route is kept, not duplicated',
        $p['errors'] === [] && $p['route'] === ['action' => 'keep', 'uuid' => 'r-d', 'fields' => []]);
    $s = $snap;
    $s['core']['routes']['r-z'] = ['network' => '198.51.100.12/32', 'gateway' => 'WAN_B', 'enabled' => false];
    $p = wgct_plan_create($s, $req, $conf);
    wgct_check($t, 'create: a disabled route to the endpoint => enabled and re-pointed',
        $p['route'] === ['action' => 'update', 'uuid' => 'r-z', 'fields' => ['gateway' => 'WAN_A', 'enabled' => '1']]);

    $noTpl = ['template' => '', 'nat' => ['inet' => ['opt3', 'TailscaleNetworks'], 'inet6' => ['opt3']]] + $req;
    $p = wgct_plan_create($snap, $noTpl, $conf);
    wgct_check($t, 'create: no template => one NAT rule per source and family, destination any, target the interface address',
        $p['errors'] === [] && count($p['nat']) === 3
        && $p['nat'][0] === ['enabled' => '1', 'ipprotocol' => 'inet', 'source_net' => 'opt3', 'destination_net' => 'any', 'target' => '', 'description' => 'tun_c: outbound NAT from opt3']
        && $p['nat'][2]['ipprotocol'] === 'inet6');
    wgct_check($t, 'create: no template => gateways get the standard behaviour fields and core\'s default thresholds',
        $p['gateways'][0]['fields']['fargw'] === '1' && $p['gateways'][0]['fields']['monitor_disable'] === '0'
        && !isset($p['gateways'][0]['fields']['latencylow']));
    $p = wgct_plan_create($snap, ['nat' => ['inet' => [], 'inet6' => []]] + $noTpl, $conf);
    wgct_check($t, 'create: no template, no NAT sources => allowed, with nat-missing warnings for both families',
        $p['errors'] === [] && $has($p['changes'], 'WARNING nat-missing: no IPv4') && $has($p['changes'], 'WARNING nat-missing: no IPv6'));
    /* outbound NAT the mode does not load, and rules that say "do not NAT" */
    $notLoaded = fn (string $mode): string => "WARNING Source NAT rules exist for this tunnel, but outbound NAT is set to {$mode}, so core does"
        . ' not load them. Set it to Hybrid on Firewall: NAT: Source NAT.';
    $count = fn (array $lines, string $needle): int => count(array_filter($lines, fn (string $l): bool => str_contains($l, $needle)));
    $inMode = function (string $mode, array $request, array $template = []) use ($snap, $conf): array {
        $s = $snap;
        $s['core']['nat_mode'] = $mode;
        foreach ($template as $rule => $fields) {
            $s['snat_rules'][$rule]['fields'] = $fields + $s['snat_rules'][$rule]['fields'];
        }
        return wgct_plan_create($s, $request, $conf)['changes'];
    };
    foreach (['automatic' => 'Automatic', 'disabled' => 'Disabled'] as $mode => $label) {
        foreach (['NAT sources' => $noTpl, 'a template' => $req] as $from => $request) {
            $c = $inMode($mode, $request);
            wgct_check($t, "create: {$from}, outbound NAT {$mode} => the rules are written, and one line says core does not load them",
                $count($c, $notLoaded($label)) === 1 && $count($c, 'WARNING nat-missing') === 0 && $has($c, 'outbound NAT on opt4 inet from opt3'));
        }
    }
    wgct_check($t, 'create: outbound NAT hybrid or advanced => no such line',
        $count($inMode('hybrid', $noTpl), 'does not load') === 0 && $count($inMode('advanced', $noTpl), 'does not load') === 0);
    $c = $inMode('automatic', ['nat' => ['inet' => [], 'inet6' => []]] + $noTpl);
    wgct_check($t, 'create: no NAT sources, outbound NAT automatic => no rule to load, so the nat-missing warnings of both families',
        $count($c, 'does not load') === 0 && $count($c, 'WARNING nat-missing') === 2);
    $c = $inMode('automatic', ['nat' => ['inet' => ['opt3'], 'inet6' => []]] + $noTpl);
    wgct_check($t, 'create: an IPv4 source alone, outbound NAT automatic => not loaded for IPv4, missing for IPv6',
        $count($c, $notLoaded('Automatic')) === 1 && $has($c, 'WARNING nat-missing: no IPv6') && $count($c, 'WARNING nat-missing') === 1);
    $s = $snap;
    $s['snat_rules'] = ['10-a' => $snap['snat_rules']['s-a1'], '9-b' => ['sequence' => '20'] + $snap['snat_rules']['s-a2']];
    $s['snat_rules']['9-b']['fields'] = ['nonat' => '1', 'source_net' => 'any', 'destination_net' => 'any', 'destination_not' => '0']
        + $s['snat_rules']['9-b']['fields'];
    $p = wgct_plan_create($s, $req, $conf);
    wgct_check($t, 'create: template rules of one sequence are copied in core\'s order, so a do-not-NAT rule that decides there decides in the copy',
        array_column($p['nat'], 'nonat') === ['1', '0'] && $has($p['changes'], 'WARNING nat-missing: no IPv4'));
    $grouped = function (array $fields, array $request, string $mode = 'hybrid') use ($snap, $conf): array {
        $s = $snap;
        $s['core']['nat_mode'] = $mode;
        $s['snat_rules']['s-g'] = ['interface' => 'wireguard', 'sequence' => '5'] + $snap['snat_rules']['s-a1'];
        $s['snat_rules']['s-g']['fields'] = $fields + ['nonat' => '1', 'source_net' => 'any'] + $s['snat_rules']['s-g']['fields'];
        return wgct_plan_create($s, $request, $conf)['changes'];
    };
    $c = $grouped([], $noTpl);
    wgct_check($t, 'create: a do-not-NAT rule on the wireguard group takes the new tunnel\'s IPv4 too => said for each source, and IPv4 has no outbound NAT',
        $has($c, 'WARNING outbound NAT on tunc IPv4 from LANA: the "do not NAT" rule on WireGuard from any comes before it, so the added rule does nothing')
        && in_array('WARNING nat-missing: no IPv4 outbound NAT (the "do not NAT" rule on WireGuard from any comes first)', $c, true)
        && !$has($c, 'WARNING nat-missing: no IPv6'));
    $c = $grouped([], $noTpl, 'automatic');
    wgct_check($t, 'create: the same, outbound NAT automatic => Hybrid is asked for the IPv6 rules, and IPv4 names the mode, then the rule',
        $count($c, $notLoaded('Automatic')) === 1 && $has($c, 'WARNING nat-missing: no IPv4') && !$has($c, 'WARNING nat-missing: no IPv6'));
    foreach (['automatic' => 'Automatic', 'disabled' => 'Disabled'] as $mode => $label) {
        $c = $grouped([], ['nat' => ['inet' => ['opt3'], 'inet6' => []], 'ipv6' => false] + $noTpl, $mode);
        wgct_check($t, "create: the same, IPv4 alone, outbound NAT {$mode} => both lines say the mode first, then the rule that would come first",
            $count($c, "WARNING outbound NAT on tunc IPv4 from LANA: outbound NAT is set to {$label}, so core does not load the added rule, and"
                . ' the "do not NAT" rule on WireGuard from any would come before it') === 1
            && $count($c, "WARNING nat-missing: no IPv4 outbound NAT (outbound NAT is set to {$label}, so core does not load the Source NAT rules, and"
                . ' the "do not NAT" rule on WireGuard from any would come first)') === 1
            && $count($c, $notLoaded($label)) === 0 && $count($c, 'does nothing') === 0);
    }
    $c = $grouped(['protocol' => 'TCP'], $noTpl);
    wgct_check($t, 'create: a narrower do-not-NAT rule on the group => nothing said', $count($c, 'do not NAT') === 0 && $count($c, 'WARNING nat-missing') === 0);
    $c = $inMode('hybrid', $req, ['s-a3' => ['nonat' => '1']]);
    wgct_check($t, 'create: a template whose only IPv6 rule says do not NAT => copied, and IPv6 has no outbound NAT',
        $has($c, 'WARNING nat-missing: no IPv6') && $count($c, 'WARNING nat-missing') === 1);
    /* the NAT-only rule of the tunnel Create adds: one notice says what it would do, and no NAT warning says it too */
    $natOnly = fn (string $what): array => ['level' => 'warn', 'text' => "This tunnel has {$what}, so the rule Only NATed traffic into tunnels would block "
        . match ($what) { 'no IPv4 outbound NAT' => 'all IPv4 traffic', 'no IPv6 outbound NAT' => 'all IPv6 traffic', default => 'everything' } . ' sent into it'
        . ' from your networks. If that traffic is meant to be routed without NAT, turn Create off for that rule. To check first, turn Enabled off.'
        . " Both are under Firewall rules on the tunnel's row.", 'page' => 'nat', 'id' => ''];
    /* a notice as Adopt's dialog has it, with the boxes below it: where to find them is left out */
    $withBoxes = fn (array $n): array => array_replace($n, ['text' => str_replace([" Both are under Firewall rules on the tunnel's row.",
        " under Firewall rules on the tunnel's row"], '', $n['text'])]);
    $noNat = ['nat' => ['inet' => [], 'inet6' => []]] + $noTpl;
    $choose = fn (string $word): array => ['choice' => wgct_rule_with(wgct_rule_default(), 'inner_source', $word)];
    $p = wgct_plan_create($snap, $noNat, $conf);
    wgct_check($t, 'create: no outbound NAT, the NAT-only rule blocks => one notice says so, and the warnings beside it do not repeat it',
        $p['notices'] === [$natOnly('no outbound NAT')] && $count($p['changes'], 'WARNING nat-missing') === 2 && $count($p['changes'], 'drops everything') === 0);
    $p = wgct_plan_create($snap, ['nat' => ['inet' => ['opt3'], 'inet6' => []]] + $noTpl, $conf);
    wgct_check($t, 'create: outbound NAT for IPv4 alone => the notice names IPv6', $p['notices'] === [$natOnly('no IPv6 outbound NAT')]);
    $held = $snap;
    $held['rule_switches']['inner_source']['enabled'] = false;
    $optionOff = $snap;
    $optionOff['rule_switches']['inner_source']['option'] = false;
    wgct_check($t, 'create: no outbound NAT, the rule set to log only or left to the user, or held or off in Settings => no notice, the warnings stay',
        array_filter([wgct_plan_create($snap, $choose('log') + $noNat, $conf), wgct_plan_create($snap, $choose('off') + $noNat, $conf),
            wgct_plan_create($held, $noNat, $conf), wgct_plan_create($optionOff, $noNat, $conf)],
            fn (array $p): bool => $p['notices'] !== [] || $count($p['changes'], 'WARNING nat-missing') !== 2
                || $count($p['changes'], 'drops everything') !== 0) === []);
    wgct_check($t, 'create: outbound NAT for every IP version it carries => no notice',
        wgct_plan_create($snap, $noTpl, $conf)['notices'] === [] && wgct_plan_create($snap, $req, $conf)['notices'] === []);
    $s = $snap;
    $s['core']['nat_mode'] = 'automatic';
    $p = wgct_plan_create($s, $noTpl, $conf);
    wgct_check($t, 'create: rules written that the mode does not load => the notice, beside the one line that asks for Hybrid',
        $p['notices'] === [$natOnly('no outbound NAT')] && $count($p['changes'], $notLoaded('Automatic')) === 1);
    wgct_check($t, 'create: the choice for the new tunnel is in the plan, and a change line says the boxes that are off',
        wgct_plan_create($snap, $req, $conf)['choice'] === wgct_rule_default()
        && !$has(wgct_plan_create($snap, $req, $conf)['changes'], 'Create')
        && wgct_plan_create($snap, $choose('log') + $req, $conf)['choice'] === $choose('log')['choice']
        && $has(wgct_plan_create($snap, $choose('log') + $req, $conf)['changes'], 'Only NATed traffic into tunnels: Create on, Enabled off'));
    /* the WAN pins of the tunnel Create adds, on a saved gateway that cannot carry it */
    $cutOff = fn (string $detail, string $wan = "that this tunnel's route names", string $server = 'its server', string $who = 'the tunnel'): array => ['level' => 'warn',
        'text' => "The plugin cannot use the WAN {$wan}: {$detail}. Until that is fixed, WAN pins would block the tunnel's connection to {$server}"
            . " on every interface, and {$who} " . ($wan === 'chosen for this tunnel' ? 'would not connect' : 'would stop at its next new connection')
            . ". Fix it first, or turn Enabled off for WAN pins under Firewall rules on the tunnel's row.",
        'page' => 'gateways', 'id' => ''];
    /* the same for a disabled gateway whose interface is enabled */
    $otherWan = fn (string $gateway, string $wan = "that this tunnel's route names", string $server = 'its server', string $who = 'the tunnel'): array => ['level' => 'warn',
        'text' => "The plugin cannot use the WAN {$wan}: {$gateway} or its interface is disabled. Until that is fixed, WAN pins would block the tunnel's connection to"
            . " {$server} on every interface but that WAN's, and {$who} " . ($wan === 'chosen for this tunnel'
                ? 'would not connect if the connection leaves by another one' : 'would stop at its next new connection if that leaves by another one')
            . ". Fix it first, or turn Enabled off for WAN pins under Firewall rules on the tunnel's row.", 'page' => 'gateways', 'id' => ''];
    $chosen = fn (string $wan): array => $cutOff("{$wan} or its interface is disabled", 'chosen for this tunnel');
    $wanOff = function (array $s, string $interface): array {
        $s['core']['interfaces'][$interface]['enable'] = false;
        return $s;
    };
    $gwOff = function (array $s, string $gateway): array {
        $s['core']['gateways'][$gateway]['disabled'] = true;
        return $s;
    };
    $pinChoice = fn (string $word): array => ['choice' => wgct_rule_with(wgct_rule_default(), 'wan_pins', $word)];
    $routed = $snap;
    $routed['core']['routes']['r-c'] = ['network' => '198.51.100.12/32', 'gateway' => 'WAN_A', 'enabled' => true];
    wgct_check($t, 'create: the interface of the WAN chosen is disabled => accepted, with the notice that WAN pins would cut the tunnel off, with a new route or a kept one',
        wgct_plan_create($wanOff($snap, 'opt1'), $req, $conf)['errors'] === []
        && wgct_plan_create($wanOff($snap, 'opt1'), $req, $conf)['notices'] === [$chosen('WAN_A')]
        && wgct_plan_create($wanOff($routed, 'opt1'), $req, $conf)['notices'] === [$chosen('WAN_A')]
        && wgct_plan_create($wanOff($routed, 'opt1'), $req, $conf)['route']['action'] === 'keep');
    wgct_check($t, 'create: only the gateway of the WAN chosen is disabled => the notice says that WAN pins would block every other interface; not at log only',
        wgct_plan_create($gwOff($snap, 'WAN_A'), $req, $conf)['errors'] === []
        && wgct_plan_create($gwOff($snap, 'WAN_A'), $req, $conf)['notices'] === [$otherWan('WAN_A', 'chosen for this tunnel')]
        && wgct_plan_create($gwOff($snap, 'WAN_A'), $pinChoice('log') + $req, $conf)['notices'] === []);
    wgct_check($t, 'create: the same with WAN pins at log only or left to the user => no such notice',
        wgct_plan_create($wanOff($snap, 'opt1'), $pinChoice('log') + $req, $conf)['notices'] === []
        && wgct_plan_create($wanOff($snap, 'opt1'), $pinChoice('off') + $req, $conf)['notices'] === []);
    wgct_check($t, 'create: an unknown NAT source => nat4 refused',
        $err(wgct_plan_create($snap, ['nat' => ['inet' => ['bogus'], 'inet6' => []]] + $noTpl, $conf), 'nat4'));
    wgct_check($t, 'create: a virtual interface key (wireguard group) is not a NAT source => nat4 refused',
        $err(wgct_plan_create($snap, ['nat' => ['inet' => ['wireguard'], 'inet6' => []]] + $noTpl, $conf), 'nat4'));
    $p = wgct_plan_create($snap, ['ipv6' => false] + $noTpl, $conf);
    wgct_check($t, 'create: IPv6 off ignores the IPv6 NAT sources', $p['errors'] === [] && count($p['nat']) === 2);
    $s = $snap;
    $s['ifgroup_names'] = ['LANGRP', 'openvpn', 'enc0', 'wireguard'];
    wgct_check($t, 'create: a tunnel whose interface description is a built-in interface group is refused, in any case',
        (wgct_plan_create($s, ['name' => 'Wire-Guard'] + $req, $conf)['errors']['name'] ?? '')
            === 'the interface description WireGuard is already an interface or interface group name');
    $s = $snap;
    $s['wireguard_enabled'] = false;
    wgct_check($t, 'create: WireGuard disabled => a warning, not a refusal',
        $has(wgct_plan_create($s, $req, $conf)['changes'], 'WARNING WireGuard is disabled'));

    /* ---- the IPv6 monitor ---- */
    $l6 = wgct_local6_parse([
        'igc1' => ['ipv6' => [['ipaddr' => '2001:DB8:1:1::1', 'subnetbits' => 64, 'link-local' => false],
                              ['ipaddr' => 'fe80::1', 'subnetbits' => 64, 'link-local' => true]]],
        'vlan0.3' => ['ipv6' => [['ipaddr' => 'not-an-ip', 'subnetbits' => 64], ['ipaddr' => '2001:db8:1:1::1', 'subnetbits' => 64]]],
        'lo0' => 'not a row',
    ], ["2001:db8:2:100::/56 2001:db8:3::/48\n", 'junk /x 2001:db8:4::/129']);
    wgct_check($t, 'local6: global addresses with their prefixes, link-local and junk dropped, delegated prefixes split on whitespace',
        $l6 === ['2001:db8:1:1::1/64', '2001:db8:2:100::/56', '2001:db8:3::/48'] && wgct_local6_parse(null, []) === []);
    $asked = [];
    $files = wgct_local6_files(['igc1', '', 'vlan0.3', 'igc1'], function (string $path, int $max) use (&$asked): ?string {
        $asked[] = [$path, $max];
        return $path === '/tmp/igc1_prefixv6' ? "2001:db8:2:100::/56\n" : null;
    });
    wgct_check($t, 'local6 files: only the device list decides which names are read, each as _prefixv6 and :slaac_prefixv6 with a 4 KiB cap',
        $asked === [['/tmp/igc1_prefixv6', 4096], ['/tmp/igc1:slaac_prefixv6', 4096], ['/tmp/vlan0.3_prefixv6', 4096], ['/tmp/vlan0.3:slaac_prefixv6', 4096]]
        && array_values($files) === ["2001:db8:2:100::/56\n"]
        && wgct_local6_files(['../x', 'a/b'], fn (string $p, int $m): ?string => 'x') === []);
    $core6 = $snap['core'];
    $core6['routes']['r-m'] = ['network' => '2001:db8:ffff::40/128', 'gateway' => 'WAN_A6', 'enabled' => true];
    $core6['gateways']['WAN_A6']['monitor'] = '2001:DB8:FFFF::20';
    $core6['dns_servers'][] = '2001:db8:53::53';
    $core6['peers']['p-y'] = ['name' => 'site_y', 'serveraddress' => '2001:db8:77::1', 'serverport' => '51820'];
    foreach ([
        ['(a) not an address', 'x', null, [], 'must be a global IPv6 address'],
        ['(b) a ULA', 'fd00::5', null, [], 'must be a global IPv6 address'],
        ['(c) an IPv4 address', '203.0.113.20', null, [], 'must be a global IPv6 address'],
        ['(d) 6to4', '2002:c000:201::1', null, [], '6to4 or Teredo'],
        ['(e) Teredo', '2001:0:4136:e378::1', null, [], '6to4 or Teredo'],
        ['(f) on a firewall LAN prefix', '2001:db8:1:1::abcd', null, [], "own network 2001:db8:1:1::1/64"],
        ['(g) in the delegated prefix', '2001:db8:2:1ff::5', null, [], "own network 2001:db8:2:100::/56"],
        ['(h) inside a static route', '2001:db8:ffff::40', null, [], 'inside static route 2001:db8:ffff::40/128'],
        ['(i) another gateway\'s monitor, spelled differently', '2001:db8:ffff::20', null, [], 'the monitor of WAN_A6'],
        ['(j) this tunnel\'s own IPv6 gateway\'s monitor, excluded for Edit', '2001:db8:ffff::9', 'tun_a-ipv6', [], null],
        ['(k) the same monitor for a new tunnel', '2001:db8:ffff::9', null, [], 'the monitor of tun_a-ipv6'],
        ['(l) a system DNS server', '2001:db8:53::53', null, [], 'a system DNS server or Unbound forwarder'],
        ['(m) a WireGuard peer endpoint', '2001:db8:77::1', null, [], 'a WireGuard endpoint'],
        ['(n) the tunnel\'s own new endpoint', '2001:db8:78::1', null, ['2001:db8:78::1'], 'a WireGuard endpoint'],
        ['(o) a free global address', '2001:db8:ffff::30', null, [], null],
    ] as [$desc, $m, $own, $eps, $want]) {
        $got = wgct_monitor6_error($core6, $snap['local6'], $m, $own, $eps);
        wgct_check($t, "monitor6: {$desc} => " . ($want === null ? 'accepted' : "refused ({$want})"),
            $want === null ? $got === null : ($got !== null && str_contains($got, $want)));
    }

    /* ---- rebind ---- */
    $moved = $snap;
    $moved['core']['peers']['p-a']['serveraddress'] = '198.51.100.20';
    $p = wgct_plan_rebind($moved, 'i-a', 'WAN_B', 'r-a');
    wgct_check($t, 'rebind: unbound tunnel => route to the new endpoint, the stale route deleted with its kernel route',
        $p['errors'] === [] && $p['route']['action'] === 'add' && $p['route']['fields']['network'] === '198.51.100.20/32'
        && $p['route']['fields']['gateway'] === 'WAN_B' && $p['delete'] === ['uuid' => 'r-a', 'network' => '198.51.100.10/32']
        && $p['gateways'] === ['tun_a', 'tun_a-ipv6']);
    $starts = fn (array $p): array => array_values(array_filter($p['changes'], fn (string $l): bool => str_contains($l, 'start with it')));
    wgct_check($t, 'rebind: the changes name the rule types that start with it',
        $starts($p) === ['firewall rules that start with it: WAN pins (blocks), Only NATed traffic into tunnels (blocks)'] && $p['notices'] === []);
    $s = $moved;
    $s['rule_choices']['i-a'] = wgct_rule_with(wgct_rule_with(wgct_rule_default(), 'wan_pins', 'off'), 'inner_source', 'log');
    $none = $moved;
    $none['rule_switches'] = array_fill_keys(WGCT_RULE_TYPES, ['plugin' => false, 'option' => false, 'enabled' => true]);
    wgct_check($t, 'rebind: a type with Create off is not named, one that is log only is named so; with both off in Settings there is no such line',
        $starts(wgct_plan_rebind($s, 'i-a', 'WAN_B', '')) === ['firewall rules that start with it: Only NATed traffic into tunnels (log only)']
        && $starts(wgct_plan_rebind($none, 'i-a', 'WAN_B', '')) === []);
    $s = $moved;
    $s['core']['interfaces']['opt11']['enable'] = false;
    wgct_check($t, 'rebind: the tunnel\'s interface disabled => the WAN pins start, the NAT-only rule does not, and nothing is said of NAT',
        $starts(wgct_plan_rebind($s, 'i-a', 'WAN_B', '')) === ['firewall rules that start with it: WAN pins (blocks)']);
    $s = $moved;
    $s['core']['snat'] = [];
    $p = wgct_plan_rebind($s, 'i-a', 'WAN_B', '');
    $log = $s;
    $log['rule_choices']['i-a'] = wgct_rule_with(wgct_rule_default(), 'inner_source', 'log');
    wgct_check($t, 'rebind: no outbound NAT and the NAT-only rule starts blocking => the notice says what it would block, without asking for Rebind',
        $p['notices'] === [$natOnly('no outbound NAT')] && wgct_plan_rebind($log, 'i-a', 'WAN_B', '')['notices'] === []);
    wgct_check($t, 'rebind: to a WAN whose interface is disabled => accepted, with the notice that the WAN pins that start would cut the tunnel off',
        wgct_plan_rebind($wanOff($moved, 'opt2'), 'i-a', 'WAN_B', 'r-a')['errors'] === []
        && wgct_plan_rebind($wanOff($moved, 'opt2'), 'i-a', 'WAN_B', 'r-a')['notices'] === [$chosen('WAN_B')]);
    wgct_check($t, 'rebind: to a WAN of which only the gateway is disabled => the notice says that the WAN pins would block every other interface',
        wgct_plan_rebind($gwOff($moved, 'WAN_B'), 'i-a', 'WAN_B', '')['errors'] === []
        && wgct_plan_rebind($gwOff($moved, 'WAN_B'), 'i-a', 'WAN_B', '')['notices'] === [$otherWan('WAN_B', 'chosen for this tunnel')]);
    $log = $wanOff($moved, 'opt2');
    $log['rule_choices']['i-a'] = wgct_rule_with(wgct_rule_default(), 'wan_pins', 'log');
    $tunOff = $wanOff($moved, 'opt2');
    $tunOff['core']['instances']['i-a']['enabled'] = false;
    wgct_check($t, 'rebind: the same with WAN pins at log only, or the tunnel off, so that none start => no such notice',
        wgct_plan_rebind($log, 'i-a', 'WAN_B', '')['notices'] === [] && wgct_plan_rebind($tunOff, 'i-a', 'WAN_B', '')['notices'] === []);
    wgct_check($t, 'rebind: no stale route chosen => nothing deleted', wgct_plan_rebind($moved, 'i-a', 'WAN_B', '')['delete'] === null);
    wgct_check($t, 'rebind: a live binding route is not a stale candidate => refused', wgct_plan_rebind($moved, 'i-a', 'WAN_B', 'r-b')['errors'] !== []);
    wgct_check($t, 'rebind: a bound tunnel => refused', wgct_plan_rebind($snap, 'i-a', 'WAN_B', '')['errors'] !== []);
    $s = $moved;
    $s['core']['routes']['r-z'] = ['network' => '198.51.100.20/32', 'gateway' => 'WAN_A', 'enabled' => false];
    wgct_check($t, 'rebind: a disabled route to the endpoint => updated in place',
        wgct_plan_rebind($s, 'i-a', 'WAN_B', '')['route'] === ['action' => 'update', 'uuid' => 'r-z', 'fields' => ['gateway' => 'WAN_B', 'enabled' => '1']]);
    wgct_check($t, 'rebind: WAN on a WireGuard interface => refused', wgct_plan_rebind($moved, 'i-a', 'tun_b', '')['errors'] !== []);
    wgct_check($t, 'rebind: an unmanaged instance => refused', wgct_plan_rebind($moved, 'i-x', 'WAN_B', '')['errors'] !== []);
    $s = $snap;
    $s['core']['routes']['r-w'] = ['network' => '198.51.100.99/32', 'gateway' => 'tun_a', 'enabled' => true];
    wgct_check($t, 'binding: enabled /32 routes via a non-WireGuard gateway only', array_keys(wgct_binding_routes($s['core'])) === ['r-a', 'r-b', 'r-d']);
    wgct_check($t, 'binding: the stale candidate is the route to the old endpoint',
        wgct_stale_candidates($moved['core']) === ['r-a' => ['ip' => '198.51.100.10', 'gateway' => 'WAN_A', 'family' => 'inet']]);
    $s = $moved;
    $s['core']['routes']['r-a2'] = ['network' => '198.51.100.10/32', 'gateway' => 'WAN_B', 'enabled' => true];
    $stale = array_values(array_filter(
        wgct_derive($s['core'], ['i-a'])['tunnels'][0]['findings'],
        fn (array $f): bool => $f['code'] === 'stale-route'
    ));
    wgct_check($t, 'binding: two routes to one stale IP => one stale-route entry, the last route winning (text as before the refactor)',
        count($stale) === 1 && $stale[0]['detail'] === '198.51.100.10/32 via WAN_B');

    /* ---- adopt ---- */
    $default = wgct_rule_default();
    $switches = $snap['rule_switches'];
    $adopt = fn (array $s, ?array $choice = null, ?array $with = null): array => wgct_plan_adopt($s, 'i-x', $choice ?? wgct_rule_default(),
        $with ?? $s['rule_switches'], true);
    $texts = fn (array $p, string $level = ''): array => array_column(
        array_filter($p['notices'], fn (array $n): bool => $level === '' || $n['level'] === $level), 'text');
    $adopting = ['level' => 'info', 'text' => "Adopting changes nothing in the tunnel's own configuration. From then on, as far as each is switched on in"
        . ' Settings, the plugin writes its firewall rules and MSS clamp, maintains its IPv6 address and routes, and marks its gateways down while its'
        . ' WAN or its IPv4 tunnel is down.', 'page' => '', 'id' => ''];
    $rebindNext = 'No route ties this tunnel to a WAN. After adopting, use Rebind on its row; it adds the route and restarts the tunnel.';
    $p = $adopt($snap);
    wgct_check($t, 'adopt: an unmanaged instance joins the managed list with the choice given; both boxes of both types are on by default',
        $p['errors'] === [] && $p['managed'] === ['i-a', 'i-b', 'i-d', 'i-x'] && $p['changes'] === ['manage site_x (wg7)'] && $p['choice'] === $default);
    wgct_check($t, 'adopt: an unbound tunnel => a warning says that no route ties it to a WAN, and to use Rebind',
        in_array(['level' => 'warn', 'text' => $rebindNext, 'page' => '', 'id' => ''], $p['notices'], true));
    wgct_check($t, 'adopt: two findings, one of them blocking => the blocking one\'s notice comes first, then the other, then the NAT-only notice and what adopting does',
        array_column($p['notices'], 'level') === ['block', 'warn', 'warn', 'info'] && str_contains($p['notices'][0]['text'], 'wg7 has no interface assignment')
        && $p['notices'][0]['page'] === 'assignments' && $p['notices'][1]['text'] === $rebindNext && $p['notices'][3] === $adopting);
    $logPins = wgct_rule_with($default, 'wan_pins', 'log');
    $p = $adopt($snap, wgct_rule_with($logPins, 'inner_source', 'off'));
    wgct_check($t, 'adopt: boxes that are off are in the choice and named in the changes, and a NAT-only rule left to the user gives no NAT notice',
        $p['choice'] === wgct_rule_with($logPins, 'inner_source', 'off')
        && $p['changes'] === ['manage site_x (wg7)', 'WAN pins: Create on, Enabled off', 'Only NATed traffic into tunnels: Create off, Enabled on']
        && array_column($p['notices'], 'level') === ['block', 'warn', 'info']);

    /* every finding a derivation can give has its sentence, with the most awkward details it can have */
    $fixed = array_diff(array_keys(WGCT_FINDINGS), ['instance-missing', 'render-failed', 'render-fallback', 'pins-log-only', 'nat-only-log-only',
        'apply-pending', 'core-value-invalid', 'core-contract']);
    wgct_check($t, 'adopt: each finding a tunnel can have once adopted has a sentence of its own', array_diff($fixed, array_keys(WGCT_ADOPT_STEPS)) === []
        && array_diff(array_keys(WGCT_ADOPT_STEPS), $fixed) === []);
    $site = $snap;
    $site['core']['gateways']['site_x'] = ['interface' => 'opt17', 'uuid' => 'g-x4'] + $gwRow('203.0.113.201');
    $site['core']['interfaces']['opt17'] = ['if' => 'wg7'] + $site['core']['interfaces']['opt14'];
    $site['core']['routes']['r-x'] = ['network' => '203.0.113.200/32', 'gateway' => 'WAN_A', 'enabled' => true];
    $broken = [];
    $broken['two peers'] = $site;
    $broken['two peers']['core']['instances']['i-x']['peers'] = ['p-x', 'p-b'];
    $broken['a hostname'] = $site;
    $broken['a hostname']['core']['peers']['p-x']['serveraddress'] = 'vpn.example.net';
    $broken['interface off, two gateways, an MTU and an MSS'] = $site;
    $broken['interface off, two gateways, an MTU and an MSS']['core']['interfaces']['opt17'] = ['enable' => false, 'mtu' => '500', 'mss' => '1300']
        + $site['core']['interfaces']['opt17'];
    $broken['interface off, two gateways, an MTU and an MSS']['core']['gateways']['site_x2'] = ['uuid' => 'g-x5'] + $site['core']['gateways']['site_x'];
    $broken['a WAN that is off, a shared monitor, a "do not NAT" rule'] = $site;
    $broken['a WAN that is off, a shared monitor, a "do not NAT" rule']['core']['gateways']['WAN_A']['disabled'] = true;
    $broken['a WAN that is off, a shared monitor, a "do not NAT" rule']['core']['gateways']['site_x']['monitor'] = '203.0.113.9';
    $broken['a WAN that is off, a shared monitor, a "do not NAT" rule']['core']['snat'] = [['interface' => 'opt17', 'ipprotocol' => 'inet', 'source' => 'any',
        'loaded' => true, 'origin' => 'source_nat', 'nonat' => true, 'narrow' => false, 'from' => ['any']]];
    $broken['an IPv6 gateway without monitor, no sentinel, a stale route'] = $site;
    $broken['an IPv6 gateway without monitor, no sentinel, a stale route']['core']['gateways']['site_x6'] = ['uuid' => 'g-x6', 'ipprotocol' => 'inet6',
        'gateway' => 'fd00::7:2', 'monitor_disable' => true] + $site['core']['gateways']['site_x'];
    unset($broken['an IPv6 gateway without monitor, no sentinel, a stale route']['core']['gateways']['NO_DEFAULT4']);
    $broken['an IPv6 gateway without monitor, no sentinel, a stale route']['managed'] = [];
    $broken['an IPv6 gateway without monitor, no sentinel, a stale route']['core']['routes']['r-x']['network'] = '203.0.113.222/32';
    $broken['an IPv6 monitor core routes'] = $site;
    $broken['an IPv6 monitor core routes']['core']['gateways']['site_x6'] = ['uuid' => 'g-x6', 'ipprotocol' => 'inet6', 'gateway' => 'fd00::7:2',
        'monitor' => '2001:db8:ffff::77'] + $site['core']['gateways']['site_x'];
    $broken['rules the mode does not load'] = $site;
    $broken['rules the mode does not load']['core']['nat_mode'] = 'automatic';
    $broken['rules the mode does not load']['core']['snat'] = [['interface' => 'opt17', 'ipprotocol' => 'inet', 'source' => 'lan',
        'loaded' => false, 'origin' => 'source_nat', 'nonat' => false, 'narrow' => false, 'from' => ['lan']]];
    $seen = ['not-assigned' => true];
    foreach ($broken as $what => $s) {
        $p = $adopt($s);
        $after = wgct_derive($s['core'], ['i-x']);
        $seen += array_fill_keys(array_column([...$after['tunnels'][0]['findings'], ...$after['global']], 'code'), true);
        $odd = array_filter($texts($p), fn (string $text): bool => preg_match('/^[A-Z][^{}]*[^.]\.$/D', $text) !== 1
            || array_filter(array_keys(WGCT_FINDINGS), fn (string $code): bool => str_contains($text, $code)) !== []
            || str_contains($text, 'unprotected') || str_contains($text, 'inet'));
        wgct_check($t, "adopt: {$what} => a sentence for each finding, none with a finding's name, the blocking ones first",
            $odd === [] && count($p['notices']) >= 2 && array_column($p['notices'], 'level') === array_merge(
                array_fill(0, count($texts($p, 'block')), 'block'), array_fill(0, count($texts($p, 'warn')), 'warn'), ['info']));
        foreach ($odd as $text) {
            echo "       {$text}\n";
        }
    }
    wgct_check($t, 'adopt: those cases give every finding a tunnel can have once adopted', array_diff($fixed, array_keys($seen)) === []);
    $small = function (string $instance, string $interface) use ($site, $adopt): array {
        $site['core']['instances']['i-x']['mtu'] = $instance;
        $site['core']['interfaces']['opt17']['mtu'] = $interface;
        $n = array_values(array_filter($adopt($site)['notices'], fn (array $n): bool => str_starts_with($n['text'], 'The MTU is too small')));
        return array_map(fn (array $m): array => [$m['page'], $m['id']], $n);
    };
    wgct_check($t, 'adopt: an MTU that is too small is linked where it is set: the instance, or the interface when that one replaces it',
        $small('500', '') === [['instance', '']] && $small('500', '500') === [['instance', '']] && $small('1376', '500') === [['iface', 'opt17']]
        && $small('500', '1376') === []);
    $bare = $snap;
    $bare['managed'] = [];
    unset($bare['core']['gateways']['NO_DEFAULT6']);
    $second = ['managed' => ['i-a']] + $bare;
    $named = fn (array $s): bool => $has($texts($adopt($s)), 'NO_DEFAULT4 and NO_DEFAULT6');
    wgct_check($t, 'adopt: the first tunnel without the default-route exclusion => told once; with a managed tunnel the list says it already',
        $named($bare) && !$named($second) && !$named($snap));

    /* a gateway marked down in core */
    $s = $site;
    $s['core']['gateways']['site_x']['force_down'] = true;
    $on = fn (array $p): array => array_values(array_filter($p['notices'], fn (array $n): bool => $n['page'] === 'gateways'));
    $down = $on($adopt($s));
    wgct_check($t, 'adopt: a gateway marked down in core => a warning on its page names it, and says the plugin treats the mark as the user\'s and does not clear it',
        count($down) === 1 && $down[0]['level'] === 'warn' && $down[0]['id'] === 'g-x4' && str_contains($down[0]['text'], 'site_x is marked down in core')
        && str_contains($down[0]['text'], 'treats the mark as yours and does not clear it') && $on($adopt($site)) === []);
    $s['held'] = ['g-x4'];
    $down = $on($adopt($s));
    wgct_check($t, 'adopt: such a gateway the plugin still has a record of => named, without the claim that the mark is the user\'s',
        count($down) === 1 && $down[0]['id'] === 'g-x4' && !str_contains($down[0]['text'], 'as yours') && str_contains($down[0]['text'], 'untick Mark Gateway as Down'));

    /* WAN pins whose WAN the plugin cannot use: each case is a configuration and the notice it gives */
    $routeVia = function (string $gateway, ?string $endpoint = null) use ($site): array {
        $site['core']['routes']['r-x']['gateway'] = $gateway;
        if ($endpoint !== null) {
            $site['core']['routes']['r-x']['network'] = wgct_host_network($endpoint);
            $site['core']['peers']['p-x']['serveraddress'] = $endpoint;
        }
        return $site;
    };
    $unusable = [
        'a gateway that was never saved' => [$routeVia('WAN_DHCP'), $cutOff('WAN_DHCP is not a saved gateway; save it once on System > Gateways')],
        'a disabled gateway, whose interface is enabled' => [$gwOff($site, 'WAN_A'), $otherWan('WAN_A')],
        'a disabled WAN interface' => [$wanOff($site, 'opt1'), $cutOff('WAN_A or its interface is disabled')],
        'a disabled gateway on a disabled interface' => [$gwOff($wanOff($site, 'opt1'), 'WAN_A'), $cutOff('WAN_A or its interface is disabled')],
        'an IPv4 gateway for an IPv6 endpoint' => [$routeVia('WAN_A', '2001:db8:5::1'), $cutOff('WAN_A is IPv4; an IPv6 endpoint needs an IPv6 gateway')],
    ];
    $pinsHeld = $switches;
    $pinsHeld['wan_pins']['enabled'] = false;
    $pinsGone = $switches;
    $pinsGone['wan_pins']['option'] = false;
    $step = 'cannot carry it as it is now';
    $cuts = 'WAN pins would block';
    $stored = function (array $s, string $word): array {
        $s['managed'][] = 'i-x';
        $s['rule_choices']['i-x'] = wgct_rule_with(wgct_rule_default(), 'wan_pins', $word);
        return $s;
    };
    $toBlock = ['wan_pins' => 'block', 'inner_source' => 'keep'];
    $pinsCanStop = 'WAN pins that block can stop the tunnel';
    wgct_check($t, "the finding's fix says that WAN pins that block can stop the tunnel: the list shows it, and turning Enabled on in Settings has no preview",
        str_contains(WGCT_FINDINGS['wan-unavailable'][1], $pinsCanStop));
    foreach ($unusable as $what => [$s, $want]) {
        $p = $adopt($s);
        wgct_check($t, "adopt: the route names {$what}, and WAN pins block => the notice that they would cut the tunnel off, once, in place of the finding's sentence",
            array_values(array_filter($p['notices'], fn (array $n): bool => $n['page'] === 'gateways')) === [$withBoxes($want)] && !$has($texts($p), $step)
            && !$has($texts($p), $pinsCanStop));
        wgct_check($t, "adopt: {$what}, with WAN pins log only, left to the user, or held at log only or off in Settings => no such notice, the finding's sentence stays and says that they can stop the tunnel once they block",
            array_filter([$adopt($s, $logPins), $adopt($s, wgct_rule_with($default, 'wan_pins', 'off')), $adopt($s, null, $pinsHeld), $adopt($s, null, $pinsGone)],
                fn (array $p): bool => $has($texts($p), $cuts) || $count($texts($p, 'warn'), $step) !== 1 || $count($texts($p), $pinsCanStop) !== 1) === []);
        wgct_check($t, "rules: {$what}, WAN pins from log only or Create off to block => the notice; not while Settings hold them, nor for a change of the other type",
            wgct_plan_rules($stored($s, 'log'), 'i-x', $toBlock, $switches)['notices'] === [$want]
            && wgct_plan_rules($stored($s, 'off'), 'i-x', $toBlock, $switches)['notices'] === [$want]
            && wgct_plan_rules($stored($s, 'log'), 'i-x', $toBlock, $pinsHeld)['notices'] === []
            && wgct_plan_rules($stored($s, 'block'), 'i-x', ['wan_pins' => 'log', 'inner_source' => 'keep'], $switches)['notices'] === []
            && wgct_plan_rules($stored($s, 'block'), 'i-x', ['wan_pins' => 'keep', 'inner_source' => 'log'], $switches)['notices'] === []);
    }
    $s = $site;
    $s['core']['gateways']['WAN_A']['gateway'] = '';
    wgct_check($t, 'adopt and rules: a saved gateway that takes its address from DHCP => no such notice, as only the running system knows whether it has one',
        !$has($texts($adopt($s)), $cuts) && !$has($texts($adopt($s)), $step)
        && wgct_plan_rules($stored($s, 'log'), 'i-x', $toBlock, $switches)['notices'] === []);
    $s = $gwOff($site, 'WAN_A');
    $s['core']['routes']['r-x']['enabled'] = false;
    wgct_check($t, 'adopt and rules: the route is disabled too => the tunnel has no WAN pin, so no such notice',
        !$has($texts($adopt($s)), $cuts) && wgct_plan_rules($stored($s, 'log'), 'i-x', $toBlock, $switches)['notices'] === []);
    wgct_check($t, 'adopt and rules: a WAN that can carry the tunnel => no such notice',
        !$has($texts($adopt($site)), $cuts) && wgct_plan_rules($stored($site, 'log'), 'i-x', $toBlock, $switches)['notices'] === []);
    $s = $routeVia('WAN_DHCP');
    $s['core']['instances']['i-x']['enabled'] = false;
    wgct_check($t, "adopt: such a tunnel that is off has no WAN pins yet => the finding's sentence, not the notice",
        !$has($texts($adopt($s)), $cuts) && $has($texts($adopt($s)), $step));
    $s = $routeVia('WAN_DHCP');
    $s['core']['instances']['i-x']['peers'] = ['p-x', 'p-b'];
    $one = $cutOff('WAN_DHCP is not a saved gateway; save it once on System > Gateways', 'that the route to 203.0.113.200 names', '203.0.113.200', 'that peer');
    $p = $adopt($s);
    wgct_check($t, 'adopt and rules: several peers, one with a WAN the plugin cannot use => the notice names that peer alone, and does not say the tunnel stops',
        array_values(array_filter($p['notices'], fn (array $n): bool => str_contains($n['text'], $cuts))) === [$withBoxes($one)] && $p['notices'][0]['level'] === 'block'
        && wgct_plan_rules($stored($s, 'log'), 'i-x', $toBlock, $switches)['notices'] === [$one] && !$has($texts($adopt($s, $logPins)), $cuts));
    $s = $gwOff($site, 'WAN_A');
    $s['core']['instances']['i-x']['peers'] = ['p-x', 'p-b'];
    wgct_check($t, 'adopt: several peers, one over a disabled gateway => the notice names that peer alone',
        array_values(array_filter($adopt($s)['notices'], fn (array $n): bool => str_contains($n['text'], $cuts)))
            === [$withBoxes($otherWan('WAN_A', 'that the route to 203.0.113.200 names', '203.0.113.200', 'that peer'))]);

    /* the NAT-only notice */
    $derive = fn (array $s): array => wgct_derive($s['core'], ['i-x'])['tunnels'][0];
    $notice = fn (array $s, string $mode): ?array => wgct_nat_only_notice($s['core'], $derive($s), $mode);
    $starts = ' The rule starts once Rebind has bound the tunnel to a WAN and its interface is enabled.';
    wgct_check($t, 'nat-only: a bound tunnel without outbound NAT => the rule would block everything sent into it, and what to turn off',
        $notice($site, 'block') === $natOnly('no outbound NAT'));
    wgct_check($t, 'nat-only: not bound to a WAN => the notice adds that the rule starts once it is bound and its interface is enabled; a hostname endpoint, which Rebind refuses, does not',
        $notice($snap, 'block') === array_replace($natOnly('no outbound NAT'), ['text' => $natOnly('no outbound NAT')['text'] . $starts])
        && $notice($broken['a hostname'], 'block') === $natOnly('no outbound NAT'));
    wgct_check($t, 'nat-only: mode log or none => no notice', $notice($site, 'log') === null && $notice($site, 'none') === null);
    $both = $site;
    $both['core']['instances']['i-x']['tunneladdress'][] = 'fd00::7:1/128';
    $translates = fn (string $family): array => ['interface' => 'opt17', 'ipprotocol' => $family, 'source' => 'lan', 'loaded' => true,
        'origin' => 'source_nat', 'nonat' => false, 'narrow' => false, 'from' => ['lan']];
    $with = function (array $s, array ...$rows): array {
        $s['core']['snat'] = $rows;
        return $s;
    };
    wgct_check($t, 'nat-only: one IP version of two without outbound NAT => the notice names it, and the traffic of that version alone',
        $notice($with($both, $translates('inet6')), 'block') === $natOnly('no IPv4 outbound NAT')
        && $notice($with($both, $translates('inet')), 'block') === $natOnly('no IPv6 outbound NAT')
        && $notice($both, 'block') === $natOnly('no outbound NAT'));
    wgct_check($t, 'nat-only: every IP version the tunnel carries has outbound NAT => no notice',
        $notice($with($both, $translates('inet'), $translates('inet6')), 'block') === null && $notice($with($site, $translates('inet')), 'block') === null);
    wgct_check($t, 'nat-only: a "do not NAT" rule that comes first => the traffic keeps its own source, so the notice is the same',
        $notice($with($site, ['nonat' => true, 'from' => ['any'], 'source' => 'any'] + $translates('inet'), $translates('inet')), 'block') === $natOnly('no outbound NAT'));
    $held = $switches;
    $held['inner_source']['enabled'] = false;
    wgct_check($t, 'adopt: the NAT-only notice only while the rule would block: not with Enabled off in the dialog or in Settings',
        in_array($withBoxes($natOnly('no outbound NAT')), $adopt($site)['notices'], true)
        && !$has($texts($adopt($site, wgct_rule_with($default, 'inner_source', 'log'))), 'into tunnels would block')
        && !$has($texts($adopt($site, null, $held)), 'into tunnels would block'));
    $s = $snap;
    $s['core']['gateways']['site_x'] = $gwRow('203.0.113.201');
    $s['core']['gateways']['site_x']['interface'] = 'opt17';
    $s['core']['interfaces']['opt17'] = $s['core']['interfaces']['opt14'];
    $s['core']['interfaces']['opt17']['if'] = 'wg7';
    $s['core']['nat_mode'] = 'automatic';
    $missing = fn (array $s): bool => $has($texts($adopt($s)), 'No IPv4 outbound NAT on tund. ');
    $covered = $s;
    $covered['core']['snat'][] = ['interface' => 'opt17', 'ipprotocol' => 'inet', 'source' => 'automatic', 'loaded' => true, 'origin' => 'automatic',
        'nonat' => false, 'narrow' => false, 'from' => ['lan']];
    wgct_check($t, 'adopt: a tunnel without outbound NAT is told so; one core\'s automatic rules cover is not, and gets no NAT-only notice',
        $missing($s) && !$missing($covered) && !$has($texts($adopt($covered)), 'into tunnels would block'));
    $s = $site;
    $s['core']['interfaces']['opt17']['enable'] = false;
    $unnamed = $s;
    $unnamed['core']['interfaces']['opt17']['descr'] = '';
    wgct_check($t, 'adopt: an interface is named by its description, by its key only without one',
        $has($texts($adopt($s)), ': tund (wg7) is disabled.') && $has($texts($adopt($s)), 'No IPv4 outbound NAT on tund. ') && !$has($texts($adopt($s)), 'opt17')
        && $has($texts($adopt($unnamed)), ': opt17 (wg7) is disabled.') && $has($texts($adopt($unnamed)), 'No IPv4 outbound NAT on opt17. '));
    $saved = wgct_plan_adopt($routeVia('WAN_DHCP'), 'i-x', $default, $switches, false)['notices'];
    wgct_check($t, 'adopt: the result has no boxes, so its notices say where they are',
        in_array($natOnly('no outbound NAT'), $saved, true)
        && in_array($cutOff('WAN_DHCP is not a saved gateway; save it once on System > Gateways'), $saved, true));
    wgct_check($t, 'adopt: already managed => refused', wgct_plan_adopt($snap, 'i-a', $default, $switches, true)['errors'] !== []);
    wgct_check($t, 'adopt: no such instance => refused', wgct_plan_adopt($snap, 'i-nope', $default, $switches, true)['errors'] !== []);

    /* ---- rules ---- */
    $s = $snap;
    $s['rule_choices']['i-a'] = wgct_rule_with($default, 'wan_pins', 'off');
    $p = wgct_plan_rules($s, 'i-a', ['wan_pins' => 'keep', 'inner_source' => 'log'], $switches);
    wgct_check($t, 'rules: keep leaves the stored choice of its type, the other type changes, and only that one is in the changes',
        $p['errors'] === [] && $p['notices'] === [] && $p['choice'] === wgct_rule_with($s['rule_choices']['i-a'], 'inner_source', 'log')
        && $p['changes'] === ['Only NATed traffic into tunnels: Create on, Enabled on -> Create on, Enabled off'] && $p['types'] === ['inner_source']);
    $p = wgct_plan_rules($s, 'i-a', ['wan_pins' => 'off', 'inner_source' => 'block'], $switches);
    $q = wgct_plan_rules($s, 'i-a', ['wan_pins' => 'keep', 'inner_source' => 'keep'], $switches);
    wgct_check($t, 'rules: words that say what is stored, and keep for both => no changes',
        $p['errors'] === [] && $p['changes'] === [] && $p['types'] === [] && $p['choice'] === $s['rule_choices']['i-a']
        && $q['errors'] === [] && $q['changes'] === [] && $q['choice'] === $s['rule_choices']['i-a']);
    unset($s['rule_choices']['i-a']);
    $p = wgct_plan_rules($s, 'i-a', ['wan_pins' => 'log', 'inner_source' => 'keep'], $switches);
    wgct_check($t, 'rules: a tunnel with no stored choice starts from every box on', $p['choice'] === $logPins && $p['types'] === ['wan_pins']);
    $blocked = $snap;
    $blocked['core']['instances']['i-a']['peers'] = ['p-a', 'p-b'];
    wgct_check($t, 'rules: a finding that blocks the tunnel does not refuse the change',
        wgct_blocked(wgct_derive($blocked['core'], ['i-a'])['tunnels'][0])
        && wgct_plan_rules($blocked, 'i-a', ['wan_pins' => 'log', 'inner_source' => 'log'], $switches)['errors'] === []);
    $gone = $snap;
    unset($gone['core']['instances']['i-a']);
    wgct_check($t, 'rules: an unmanaged instance and a managed one whose WireGuard instance is gone => refused, each with its reason',
        wgct_plan_rules($snap, 'i-x', ['wan_pins' => 'log', 'inner_source' => 'log'], $switches)['errors'] === ['not a managed tunnel']
        && wgct_plan_rules($gone, 'i-a', ['wan_pins' => 'log', 'inner_source' => 'log'], $switches)['errors'] === ['its WireGuard instance is gone']);
    $s = $snap;
    $s['core']['snat'] = [];
    $s['rule_choices']['i-a'] = wgct_rule_with($default, 'inner_source', 'log');
    $on = wgct_plan_rules($s, 'i-a', ['wan_pins' => 'keep', 'inner_source' => 'block'], $switches);
    wgct_check($t, 'rules: enabling the NAT-only rule on a tunnel without outbound NAT => the notice, and it can be saved',
        $on['errors'] === [] && $on['types'] === ['inner_source'] && $on['notices'] === [$natOnly('no outbound NAT')]);
    wgct_check($t, 'rules: no such notice while Settings hold the rule at log only, nor for a change of the other type alone',
        wgct_plan_rules($s, 'i-a', ['wan_pins' => 'keep', 'inner_source' => 'block'], $held)['notices'] === []
        && wgct_plan_rules(['rule_choices' => $snap['rule_choices']] + $s, 'i-a', ['wan_pins' => 'log', 'inner_source' => 'keep'], $switches)['notices'] === []);

    /* ---- remove ---- */
    $group = [['id' => 'group:grp_a', 'what' => 'gateway group grp_a', 'gateways' => ['tun_a', 'tun_b'], 'interfaces' => []]];
    wgct_check($t, 'remove: a gateway group lists it => refused, and the refusal says why',
        wgct_plan_remove($snap, $group, 'i-a')['errors'] === ['gateway group grp_a uses gateway tun_a']);
    $p = wgct_plan_remove($snap, [], 'i-d');
    wgct_check($t, 'remove: an unreferenced tunnel => peer, instance, interface, its gateways, endpoint route, NAT, managed and held entries',
        $p['errors'] === [] && $p['instance'] === 'i-d' && $p['peers'] === ['p-d'] && $p['opt'] === 'opt14'
        && $p['gateways'] === ['g-d4'] && $p['gateway_names'] === ['tun_d'] && $p['routes'] === ['r-d' => '198.51.100.13/32']
        && $p['snat'] === ['s-d1'] && $p['managed'] === ['i-a', 'i-b'] && $p['held'] === []);
    $s = $snap;
    $s['core']['peers']['p-x']['serveraddress'] = '198.51.100.13';
    $p = wgct_plan_remove($s, [], 'i-d');
    wgct_check($t, 'remove: another instance\'s peer uses the same endpoint => the route is kept',
        $p['errors'] === [] && $p['routes'] === [] && $has($p['changes'], 'KEEP static route 198.51.100.13/32'));
    $s = $snap;
    $s['core']['instances']['i-x']['peers'] = ['p-x', 'p-d'];
    wgct_check($t, 'remove: its peer is also another instance\'s peer => refused',
        in_array('peer tun_d is also a peer of instance site_x', wgct_plan_remove($s, [], 'i-d')['errors'], true));
    $s = $snap;
    $s['managed'][] = 'i-gone';
    $p = wgct_plan_remove($s, [], 'i-gone');
    wgct_check($t, 'remove: instance already deleted => only the managed entry goes',
        $p['errors'] === [] && $p['instance'] === null && $p['managed'] === ['i-a', 'i-b', 'i-d']);
    wgct_check($t, 'remove: an unmanaged instance => refused', wgct_plan_remove($snap, [], 'i-x')['errors'] !== []);
    $ownRefs = [
        ['id' => 'snat:s-d1', 'what' => 'outbound NAT rule', 'gateways' => [], 'interfaces' => ['opt14']],
        ['id' => 'route:r-d', 'what' => 'static route', 'gateways' => ['WAN_A'], 'interfaces' => []],
        ['id' => 'if:opt14', 'what' => 'interface opt14', 'gateways' => ['tun_d'], 'interfaces' => []],
    ];
    wgct_check($t, 'remove: its own NAT rule, endpoint route and interface do not refuse it', wgct_plan_remove($snap, $ownRefs, 'i-d')['errors'] === []);
    $lines = wgct_plan_remove($snap, [], 'i-d')['changes'];
    wgct_check($t, 'remove: the change list ends with the way to keep the tunnel; an instance that is gone has nothing to keep',
        end($lines) === 'to keep the tunnel and only stop managing it, use Stop managing'
        && !$has(wgct_plan_remove($s, [], 'i-gone')['changes'], 'Stop managing'));

    /* ---- stop managing ---- */
    $boot = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
    $held = fn (string $gateway, string $at = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'): array
        => ['gateway' => $gateway, 'boot' => $at, 'underlay' => '', 'taken_at' => 1700000000];
    $healthy = ['loss' => ['tun_a' => 0], 'sock_age' => ['tun_a' => 600]];
    $dead = ['loss' => ['tun_a' => 100], 'sock_age' => ['tun_a' => 600]];
    $live = ['rows' => [], 'live_boot' => $boot, 'previous_boot' => null, 'readings' => $healthy, 'pending' => null, 'clamp' => null,
        'ipv6_routes' => false];
    $down = function (string ...$names) use ($snap): array {
        foreach ($names as $name) {
            $snap['core']['gateways'][$name]['force_down'] = true;
        }
        return $snap;
    };
    $lists = fn (array $plan): array => [$plan['errors'], $plan['release'], $plan['records'], $plan['left_down']];
    $on = fn (array $plan, string $page): array => array_values(array_filter($plan['notices'], fn (array $n): bool => $n['page'] === $page));
    $p = wgct_plan_stop($snap, 'i-b', $live);
    wgct_check($t, 'stop: the instance leaves the managed list, the others stay in order; nothing is released and no change line names a deletion',
        $lists($p) === [[], [], [], []] && $p['managed'] === ['i-a', 'i-d'] && $has($p['changes'], 'tun_b (wg2)')
        && !$has($p['changes'], 'delete') && !$has($p['changes'], 'remove'));
    wgct_check($t, 'stop: without a hold, a clamp, IPv6 routes or a pending apply the one notice says the default-route guard keeps working',
        count($p['notices']) === 1 && $p['notices'][0]['level'] === 'info' && $p['notices'][0]['page'] === '' && $p['notices'][0]['id'] === ''
        && str_contains($p['notices'][0]['text'], 'default-route guard'));
    $p = wgct_plan_stop($down('tun_a'), 'i-a', ['rows' => [$held('g-a4')]] + $live);
    wgct_check($t, 'stop: a held IPv4 gateway is released and its record goes',
        $lists($p) === [[], ['g-a4'], ['g-a4'], []] && $has($p['changes'], 'gateway tun_a:') && $on($p, 'gateways') === []);
    $p = wgct_plan_stop($down('tun_a-ipv6'), 'i-a', ['rows' => [$held('g-a6')]] + $live);
    wgct_check($t, 'stop: a held IPv6 gateway is released while its IPv4 tunnel reads healthy', $lists($p) === [[], ['g-a6'], ['g-a6'], []]);
    $leftDown = function (array $plan) use ($lists, $on): bool {
        $n = $on($plan, 'gateways');
        return $lists($plan) === [[], [], ['g-a6'], ['g-a6']] && count($n) === 1 && $n[0]['level'] === 'warn' && $n[0]['id'] === 'g-a6'
            && str_contains($n[0]['text'], 'tun_a-ipv6') && str_contains($n[0]['text'], 'cannot tell that its IPv4 tunnel is healthy')
            && str_contains($n[0]['text'], 'System: Gateways');
    };
    $young = ['loss' => ['tun_a' => 0], 'sock_age' => ['tun_a' => 5]];
    wgct_check($t, 'stop: over a dead IPv4 tunnel, with a monitor just started or with no readings, a held IPv6 gateway stays marked down, its record'
        . ' goes and a warning names it',
        $leftDown(wgct_plan_stop($down('tun_a-ipv6'), 'i-a', ['rows' => [$held('g-a6')], 'readings' => $dead] + $live))
        && $leftDown(wgct_plan_stop($down('tun_a-ipv6'), 'i-a', ['rows' => [$held('g-a6')], 'readings' => $young] + $live))
        && $leftDown(wgct_plan_stop($down('tun_a-ipv6'), 'i-a', ['rows' => [$held('g-a6')], 'readings' => null] + $live)));
    $p = wgct_plan_stop($down('tun_a', 'tun_a-ipv6'), 'i-a', ['rows' => [$held('g-a6'), $held('g-a4')]] + $live);
    wgct_check($t, 'stop: with both held the IPv4 gateway is released and the IPv6 one stays down, whatever the readings: its tunnel was down until now',
        $lists($p) === [[], ['g-a4'], ['g-a4', 'g-a6'], ['g-a6']]);
    $s = $down('tun_a');
    $s['core']['gateways']['tun_a']['monitor_disable'] = true;
    $p = wgct_plan_stop($s, 'i-a', ['rows' => [$held('g-a4')]] + $live);
    $n = $on($p, 'gateways');
    wgct_check($t, 'stop: a held IPv4 gateway with monitoring off stays marked down, its record goes and a warning names it: core would read it as up',
        $lists($p) === [[], [], ['g-a4'], ['g-a4']] && !$has($p['changes'], 'gateway tun_a:') && count($n) === 1 && $n[0]['level'] === 'warn'
        && $n[0]['id'] === 'g-a4' && str_contains($n[0]['text'], 'tun_a stays marked down') && str_contains($n[0]['text'], 'no monitor'));
    $p = wgct_plan_stop($down('tun_a', 'tun_d'), 'i-a', ['rows' => [$held('g-d4'), $held('g-a4')]] + $live);
    wgct_check($t, 'stop: another tunnel\'s hold record is in no list',
        $lists($p) === [[], ['g-a4'], ['g-a4'], []]
        && $lists(wgct_plan_stop($down('tun_d'), 'i-a', ['rows' => [$held('g-d4')], 'live_boot' => ''] + $live)) === [[], [], [], []]);
    $p = wgct_plan_stop($down('tun_a'), 'i-a', ['rows' => [$held('g-a4')], 'live_boot' => ''] + $live);
    wgct_check($t, 'stop: a record of one of its gateways and no boot id => refused, naming the gateway, and nothing else is in the plan',
        count($p['errors']) === 1 && str_contains($p['errors'][0], 'tun_a') && $p['changes'] === [] && $p['notices'] === []
        && $p['managed'] === $snap['managed'] && $p['release'] === [] && $p['records'] === [] && $p['left_down'] === []);
    wgct_check($t, 'stop: no record and no boot id => not refused',
        $lists(wgct_plan_stop($snap, 'i-a', ['live_boot' => ''] + $live)) === [[], [], [], []]);
    $p = wgct_plan_stop($down('tun_a', 'tun_a-ipv6'), 'i-a', $live);
    wgct_check($t, 'stop: a gateway marked down by hand, with no record, is untouched and not listed',
        $lists($p) === [[], [], [], []] && $on($p, 'gateways') === [] && !$has($p['changes'], 'tun_a:'));
    $p = wgct_plan_stop($down('tun_a'), 'i-a', ['rows' => [$held('g-a4', 'ffff')]] + $live);
    wgct_check($t, 'stop: a record of another boot or firewall proves nothing: the gateway is not released, its record goes and a warning names it',
        $lists($p) === [[], [], ['g-a4'], ['g-a4']] && array_column($on($p, 'gateways'), 'id') === ['g-a4']
        && $lists(wgct_plan_stop($down('tun_a'), 'i-a', ['rows' => [$held('g-a4', 'ffff')], 'previous_boot' => 'ffff'] + $live))
            === [[], ['g-a4'], ['g-a4'], []]);
    wgct_check($t, 'stop: a record whose gateway was released by hand goes, and nothing is said of the gateway',
        $lists($p = wgct_plan_stop($snap, 'i-a', ['rows' => [$held('g-a4')]] + $live)) === [[], [], ['g-a4'], []] && $on($p, 'gateways') === []);

    /* the notices */
    $clamped = ['clamp' => wgct_clamp_for(wgct_derive($snap['core'], ['i-d'])['tunnels'][0], true)] + $live;
    $n = $on(wgct_plan_stop($snap, 'i-d', $clamped), 'iface');
    wgct_check($t, 'stop: a clamp and no interface MSS => a warning with the IPv4 value the plugin sets (1336) and the MSS field\'s value for it (1376: core takes 40 off)',
        count($n) === 1 && $n[0]['level'] === 'warn' && $n[0]['id'] === 'opt14' && str_contains($n[0]['text'], '1336')
        && str_contains($n[0]['text'], 'MSS to 1376') && str_contains($n[0]['text'], 'scrub'));
    $s = $snap;
    $s['core']['interfaces']['opt14']['mss'] = '1376';
    wgct_check($t, 'stop: an interface MSS, no clamp, or an MTU too small to clamp => no such warning',
        $on(wgct_plan_stop($s, 'i-d', $clamped), 'iface') === [] && $on(wgct_plan_stop($snap, 'i-d', $live), 'iface') === []
        && $on(wgct_plan_stop($snap, 'i-d', ['clamp' => ['v4' => null, 'v6' => null]] + $live), 'iface') === []);
    $n = $on(wgct_plan_stop($snap, 'i-a', ['ipv6_routes' => true] + $live), 'routes');
    wgct_check($t, 'stop: IPv6 routes the plugin maintains and an IPv6 gateway => a warning that names it; without either none',
        count($n) === 1 && $n[0]['level'] === 'warn' && str_contains($n[0]['text'], 'tun_a-ipv6') && str_contains($n[0]['text'], 'may read down')
        && $on(wgct_plan_stop($snap, 'i-b', ['ipv6_routes' => true] + $live), 'routes') === []
        && $on(wgct_plan_stop($snap, 'i-a', $live), 'routes') === []);
    $unmonitored = $snap;
    $unmonitored['core']['gateways']['tun_a-ipv6']['monitor_disable'] = true;
    $n = $on(wgct_plan_stop($unmonitored, 'i-a', ['ipv6_routes' => true] + $live), 'routes');
    wgct_check($t, 'stop: IPv6 routes and an IPv6 gateway without a monitor => the warning speaks of the next restart or reboot alone',
        count($n) === 1 && str_contains($n[0]['text'], 'tun_a-ipv6') && str_contains($n[0]['text'], 'restart or reboot')
        && !str_contains($n[0]['text'], 'monitor') && !str_contains($n[0]['text'], 'read down'));
    $warned = fn (?string $mode): array => array_column($on(wgct_plan_stop($snap, 'i-a', ['pending' => $mode] + $live), 'instance'), 'level');
    wgct_check($t, 'stop: an apply still pending => allowed, with a warning, unless a filter reload is all it needs: the stop runs that itself',
        $warned('peer') === ['warn'] && $warned('tunnel') === ['warn'] && $warned('filter') === [] && $warned(null) === []);

    /* an instance or an interface that is gone */
    $s = $snap;
    $s['managed'][] = 'i-gone';
    $p = wgct_plan_stop($s, 'i-gone', ['pending' => 'tunnel', 'rows' => [$held('g-d4')]] + $live);
    wgct_check($t, 'stop: a deleted instance => allowed, one change line, and a live tunnel\'s record stays',
        $lists($p) === [[], [], [], []] && $p['managed'] === ['i-a', 'i-b', 'i-d'] && count($p['changes']) === 1
        && str_contains($p['changes'][0], 'already gone') && count($p['notices']) === 1);
    $s = $down('tun_d', 'tun_a');
    unset($s['core']['instances']['i-d']);
    $p = wgct_plan_stop($s, 'i-d', ['rows' => [$held('g-d4'), $held('g-a4')]] + $live);
    $u = $down('tun_d');
    unset($u['core']['interfaces']['opt14']);
    wgct_check($t, 'stop: a held gateway whose instance or interface is gone stays marked down, its record goes and a warning names it',
        $lists($p) === [[], [], ['g-d4'], ['g-d4']] && array_column($on($p, 'gateways'), 'id') === ['g-d4']
        && $lists(wgct_plan_stop($u, 'i-d', ['rows' => [$held('g-d4')]] + $live)) === [[], [], ['g-d4'], ['g-d4']]);

    /* hold records of gateways that are on no remaining managed tunnel's interface */
    $orphaned = function (array $plan, string $name) use ($on): bool {
        $n = $on($plan, 'gateways');
        return count($n) === 1 && $n[0]['level'] === 'warn' && str_contains($n[0]['text'], "{$name} stays marked down")
            && str_contains($n[0]['text'], 'no tunnel the plugin manages leads to it any more');
    };
    $again = $down('tun_a');
    $again['core']['instances']['i-n'] = $again['core']['instances']['i-a'];
    unset($again['core']['instances']['i-a']);
    $p = wgct_plan_stop($again, 'i-a', ['rows' => [$held('g-a4')]] + $live);
    $again['managed'][] = 'i-n';
    wgct_check($t, 'stop: an instance made again on the same interface => its held gateway stays marked down, the record goes and a warning names it;'
        . ' nothing is touched when the new instance is managed',
        $lists($p) === [[], [], ['g-a4'], ['g-a4']] && $orphaned($p, 'tun_a')
        && $lists($p = wgct_plan_stop($again, 'i-a', ['rows' => [$held('g-a4')]] + $live)) === [[], [], [], []] && $on($p, 'gateways') === []);
    $elsewhere = $down('tun_a');
    $elsewhere['core']['gateways']['tun_a']['interface'] = 'opt2';
    $p = wgct_plan_stop($elsewhere, 'i-a', ['rows' => [$held('g-a4')]] + $live);
    wgct_check($t, 'stop: a held gateway moved to another interface stays marked down, its record goes and a warning names it',
        $lists($p) === [[], [], ['g-a4'], ['g-a4']] && $orphaned($p, 'tun_a'));
    $s = $elsewhere;
    unset($s['core']['instances']['i-d']);
    $p = wgct_plan_stop($s, 'i-d', ['rows' => [$held('g-a4')]] + $live);
    wgct_check($t, 'stop: the same for a tunnel whose instance is gone, also when the gateway is on an ordinary interface',
        $lists($p) === [[], [], ['g-a4'], ['g-a4']] && $orphaned($p, 'tun_a'));
    wgct_check($t, 'stop: such a gateway is never released, whatever boot its record is from, and no boot id is needed to leave it as it is',
        array_filter([['rows' => [$held('g-a4', 'ffff')]], ['rows' => [$held('g-a4', 'ffff')], 'previous_boot' => 'ffff'],
            ['rows' => [$held('g-a4')], 'live_boot' => '']], function (array $o) use ($elsewhere, $live, $lists, $orphaned): bool {
                $p = wgct_plan_stop($elsewhere, 'i-a', $o + $live);
                return $lists($p) !== [[], [], ['g-a4'], ['g-a4']] || !$orphaned($p, 'tun_a');
            }) === []);
    $s = $elsewhere;
    $s['core']['gateways']['tun_a']['force_down'] = false;
    $p = wgct_plan_stop($s, 'i-a', ['rows' => [$held('g-a4'), $held('g-deleted')]] + $live);
    wgct_check($t, 'stop: such a record whose gateway is not marked down, or is deleted, goes without a word',
        $lists($p) === [[], [], ['g-a4', 'g-deleted'], []] && $on($p, 'gateways') === []);
    /* i-d's instance is gone, i-a has only lost its assignment: which of the two each gateway belongs to cannot be told */
    $s = $down('tun_a', 'tun_d');
    unset($s['core']['instances']['i-d'], $s['core']['interfaces']['opt11']);
    $both = ['rows' => [$held('g-d4'), $held('g-a4')]] + $live;
    $p = wgct_plan_stop($s, 'i-d', $both);
    $n = $on($p, 'gateways');
    wgct_check($t, 'stop: while a remaining managed tunnel has no interface, such a record may be its own: it stays, and a warning names the gateway and that tunnel',
        $lists($p) === [[], [], [], []] && $p['managed'] === ['i-a', 'i-b'] && array_column($n, 'id') === ['g-a4', 'g-d4']
        && array_unique(array_column($n, 'level')) === ['warn'] && str_contains($n[0]['text'], 'tun_a ') && str_contains($n[1]['text'], 'tun_d ')
        && str_contains($n[1]['text'], 'may belong to tun_a,') && !str_contains($n[1]['text'], 'will not clear'));
    $s['managed'] = $p['managed'];
    $p = wgct_plan_stop($s, 'i-a', $both);
    wgct_check($t, 'stop: that tunnel\'s own stop then takes the records, and both gateways stay marked down and are named',
        $lists($p) === [[], [], ['g-a4', 'g-d4'], ['g-a4', 'g-d4']] && count($on($p, 'gateways')) === 2);
    $s = $elsewhere;
    $s['core']['gateways']['tun_a']['force_down'] = false;
    unset($s['core']['interfaces']['opt14']);
    $p = wgct_plan_stop($s, 'i-a', ['rows' => [$held('g-a4')]] + $live);
    wgct_check($t, 'stop: a record that stays for such a tunnel, its gateway not marked down => no warning',
        $lists($p) === [[], [], [], []] && $on($p, 'gateways') === []);
    wgct_check($t, 'stop: an unmanaged instance => refused', wgct_plan_stop($snap, 'i-x', $live)['errors'] === ['not a managed tunnel']);
    wgct_check($t, 'stop: a tunnel that a gateway group uses and whose interface has rules => not refused',
        in_array('tun_a', $snap['core']['groups']['grp_a'], true) && wgct_plan_stop($snap, 'i-a', $live)['errors'] === []);
    wgct_check($t, 'result: every action\'s result has notices, none unless it gives some', wgct_result()['notices'] === []);
    /* Remove: an IPv6 endpoint's /128, written in another notation, is removed */
    $s6 = $snap;
    $s6['core']['peers']['p-d']['serveraddress'] = '2001:db8::13';
    $s6['core']['routes']['r-d'] = ['network' => '2001:DB8:0::13/128', 'gateway' => 'WAN_A', 'enabled' => true];
    $p = wgct_plan_remove($s6, [], 'i-d');
    wgct_check($t, 'remove: an IPv6 endpoint route (/128, non-canonical) is deleted with the tunnel',
        isset($p['routes']['r-d']) && $p['routes']['r-d'] === '2001:DB8:0::13/128');
    $s6u = $s6;
    unset($s6u['core']['routes']['r-d']);
    $p = wgct_plan_rebind($s6u, 'i-d', 'WAN_A6', '');
    wgct_check($t, 'rebind: an unbound IPv6 endpoint gets a /128 via an IPv6 gateway',
        $p['errors'] === [] && $p['route']['fields']['network'] === '2001:db8::13/128' && $p['route']['fields']['gateway'] === 'WAN_A6');
    $p = wgct_plan_rebind($s6u, 'i-d', 'WAN_A', '');
    wgct_check($t, 'rebind: an IPv6 endpoint on an IPv4 gateway is refused', $p['errors'] === ['WAN_A is IPv4; this endpoint is IPv6']);
    /* the unbound IPv4 fixture of the rebind checks, plus a stale /128: a candidate, but of the other family */
    $s = $moved;
    $s['core']['routes']['r-v6'] = ['network' => '2001:db8::99/128', 'gateway' => 'WAN_A6', 'enabled' => true];
    $p = wgct_plan_rebind($s, 'i-a', 'WAN_B', 'r-v6');
    wgct_check($t, 'rebind: an IPv4 tunnel is not offered a /128 stale route',
        isset(wgct_stale_candidates($s['core'])['r-v6']) && $p['errors'] === ['the route to delete is not a stale endpoint route']);
    /* IPv6 endpoints: /128 via the IPv6 WAN gateway; family mismatch, 6rd/6to4 and monitor refusals */
    $conf6 = ['endpoint_ip' => '2001:db8::12', 'endpoint_family' => 'inet6'] + $conf;
    $p = wgct_plan_create($snap, ['wan' => 'WAN_A6'] + $req, $conf6);
    wgct_check($t, 'create: an IPv6 endpoint gets a /128 via the IPv6 WAN gateway',
        $p['errors'] === [] && $p['route']['fields']['network'] === '2001:db8::12/128' && $p['route']['fields']['gateway'] === 'WAN_A6'
        && $has($p['changes'], 'wireguard peer tun_c -> [2001:db8::12]:51820') && $has($p['changes'], 'static route 2001:db8::12/128 via WAN_A6'));
    $p = wgct_plan_create($snap, $req, $conf6);
    wgct_check($t, 'create: an IPv6 endpoint on an IPv4 gateway is refused on wan',
        ($p['errors']['wan'] ?? '') === 'WAN_A is IPv4; this endpoint is IPv6');
    $p = wgct_plan_create($snap, ['wan' => 'WAN_A6'] + $req, $conf);
    wgct_check($t, 'create: an IPv4 endpoint on an IPv6 gateway is refused on wan',
        ($p['errors']['wan'] ?? '') === 'WAN_A6 is IPv6; this endpoint is IPv4');
    $s = $snap;
    $s['core']['interfaces']['opt1']['ipaddrv6'] = '6rd';
    $p = wgct_plan_create($s, ['wan' => 'WAN_A6'] + $req, $conf6);
    wgct_check($t, 'create: an IPv6 gateway on a 6rd WAN is refused on wan',
        str_contains($p['errors']['wan'] ?? '', '6rd/6to4'));
    $p = wgct_plan_create($snap, $req, ['endpoint_ip' => '203.0.113.9'] + $conf);
    wgct_check($t, 'create: an endpoint that is a gateway\'s monitor is refused on config (both families)',
        str_contains($p['errors']['config'] ?? '', '203.0.113.9 is the monitor of tun_a'));
    $s = $snap;
    $s['core']['gateways']['WAN_A6']['monitor'] = '2001:DB8:0::77';
    $p = wgct_plan_create($s, ['wan' => 'WAN_A6'] + $req, ['endpoint_ip' => '2001:db8::77', 'endpoint_family' => 'inet6'] + $conf);
    wgct_check($t, 'create: an IPv6 endpoint that is a gateway\'s monitor is refused on config',
        str_contains($p['errors']['config'] ?? '', '2001:db8::77 is the monitor of WAN_A6'));

    /* ---- sentinel ---- */
    $want = fn (string $family, string $name, string $opt): array => [
        'disabled' => '0', 'name' => $name, 'descr' => WGCT_SENTINEL_GW_DESCR, 'interface' => $opt, 'ipprotocol' => $family,
        'gateway' => '', 'defaultgw' => '0', 'monitor_disable' => '1', 'monitor_killstates' => '0', 'force_down' => '0', 'priority' => '254',
    ];
    $ifs = [
        'wan' => ['if' => 'igc0', 'descr' => 'WAN', 'gateway_interface' => '', 'ipaddr' => 'dhcp', 'ipaddrv6' => ''],
        'opt1' => ['if' => 'igc1', 'descr' => 'LANA', 'gateway_interface' => '', 'ipaddr' => '192.0.2.1', 'ipaddrv6' => ''],
    ];
    $gws = ['WAN_A' => ['disabled' => '0', 'name' => 'WAN_A', 'descr' => '', 'interface' => 'wan', 'ipprotocol' => 'inet', 'gateway' => '198.51.100.1',
                        'defaultgw' => '1', 'monitor_disable' => '0', 'monitor_killstates' => '0', 'force_down' => '0', 'priority' => '255']];
    $p = wgct_plan_sentinel($ifs, $gws, 'lo1', true);
    wgct_check($t, 'sentinel: blank slate => lo1 assigned on opt2 with dynamic gateway policy, both sentinels added',
        $p['errors'] === [] && $p['assignment'] === 'add' && $p['opt'] === 'opt2'
        && $p['gateways']['NO_DEFAULT4'] === ['action' => 'add', 'set' => $want('inet', 'NO_DEFAULT4', 'opt2')]
        && $p['gateways']['NO_DEFAULT6'] === ['action' => 'add', 'set' => $want('inet6', 'NO_DEFAULT6', 'opt2')]);
    wgct_check($t, 'sentinel: blank slate => loopback, interface and routing applies, in that order',
        $p['steps'] === [['interface loopback configure', []], ['interface reconfigure', ['opt2']], ['interface routes configure', []]]);
    $gap = $ifs + ['opt3' => ['if' => 'igc2', 'descr' => 'LANB', 'gateway_interface' => '', 'ipaddr' => '', 'ipaddrv6' => '']];
    wgct_check($t, 'sentinel: a new assignment takes the lowest optN free among every interface it is given (opt2 below a taken opt3, opt4 above taken ones)',
        wgct_plan_sentinel($gap, $gws, 'lo1', true)['opt'] === 'opt2'
        && wgct_plan_sentinel($gap + ['opt2' => $gap['opt3']], $gws, 'lo1', true)['opt'] === 'opt4');
    $ifs2 = $ifs + ['opt10' => ['if' => 'lo1', 'descr' => 'NODEFAULT', 'gateway_interface' => '1', 'ipaddr' => '', 'ipaddrv6' => '']];
    $gws2 = $gws + ['NO_DEFAULT4' => $want('inet', 'NO_DEFAULT4', 'opt10'), 'NO_DEFAULT6' => $want('inet6', 'NO_DEFAULT6', 'opt10')];
    $p = wgct_plan_sentinel($ifs2, $gws2, 'lo1', false);
    wgct_check($t, 'sentinel: already right => nothing to change, nothing to apply',
        $p['errors'] === [] && $p['changes'] === [] && $p['steps'] === [] && $p['assignment'] === 'keep' && $p['opt'] === 'opt10'
        && $p['gateways']['NO_DEFAULT4']['action'] === 'keep' && $p['gateways']['NO_DEFAULT6']['action'] === 'keep');
    $x = $ifs2;
    $x['opt10']['gateway_interface'] = '';
    $p = wgct_plan_sentinel($x, $gws2, 'lo1', false);
    wgct_check($t, 'sentinel: dynamic gateway policy missing => set', $p['assignment'] === 'policy');
    wgct_check($t, 'sentinel: policy only => the interface apply alone', $p['steps'] === [['interface reconfigure', ['opt10']]]);
    $x = $ifs2;
    $x['opt10']['ipaddr'] = '192.0.2.9';
    wgct_check($t, 'sentinel: the loopback has an address => refused', wgct_plan_sentinel($x, $gws2, 'lo1', false)['errors'] !== []);
    $y = $gws2;
    $y['WAN_A']['priority'] = '254';
    wgct_check($t, 'sentinel: another gateway uses priority 254 => refused',
        in_array('gateway WAN_A already uses priority 254; only the sentinels may', wgct_plan_sentinel($ifs2, $y, 'lo1', false)['errors'], true));
    $y = $gws2;
    $y['NO_DEFAULT6']['descr'] = 'old';
    $p = wgct_plan_sentinel($ifs2, $y, 'lo1', false);
    wgct_check($t, 'sentinel: a drifted field => updated alone',
        $p['gateways']['NO_DEFAULT6'] === ['action' => 'update', 'set' => ['descr' => WGCT_SENTINEL_GW_DESCR]]);
    wgct_check($t, 'sentinel: a description-only drift => saved with no apply at all (never an interface reconfigure)', $p['steps'] === []);
    $y = $gws2;
    $y['NO_DEFAULT4']['monitor_disable'] = '0';
    wgct_check($t, 'sentinel: a routing field drifted => the routing apply alone',
        wgct_plan_sentinel($ifs2, $y, 'lo1', false)['steps'] === [['interface routes configure', []]]);

    /* ---- the networks of the address-scheme check ---- */
    $dump = [
        'lo0' => ['ipv4' => [['ipaddr' => '127.0.0.1', 'subnetbits' => 8]],
                  'ipv6' => [['ipaddr' => '::1', 'subnetbits' => 128, 'link-local' => false], ['ipaddr' => 'fe80::1', 'subnetbits' => 64, 'link-local' => true]]],
        'igc1' => ['ipv4' => [['ipaddr' => '192.0.2.5', 'subnetbits' => 24], ['ipaddr' => '192.0.2.6', 'subnetbits' => 24], ['ipaddr' => '192.0.2.9', 'subnetbits' => 32]],
                   'ipv6' => [['ipaddr' => '2001:DB8:1::5', 'subnetbits' => 64, 'link-local' => false]]],
        'igc2' => ['ipv4' => [['ipaddr' => 'not-an-ip', 'subnetbits' => 24], ['ipaddr' => '198.51.100.7', 'subnetbits' => 'x']]],
        'wg1' => ['ipv4' => [['ipaddr' => '198.51.100.2', 'subnetbits' => 24]], 'ipv6' => [['ipaddr' => 'fd00::1:5', 'subnetbits' => 64, 'link-local' => false]]],
        'wg0' => ['ipv6' => [['ipaddr' => 'fd00::91:10', 'subnetbits' => 64, 'link-local' => false]]],
        'pflog0' => 'not a row',
    ];
    wgct_check($t, 'clash nets: networks from the ifconfig dump, canonical',
        function_exists('wgct_scheme_clash_networks')
        && wgct_scheme_clash_networks($dump, ["2001:db8:2:100::/56\n"], ['wg1', 'wg2', 'wg4'])
            === ['inet' => ['127.0.0.0/8', '192.0.2.0/24'], 'inet6' => ['2001:db8:1::/64', '2001:db8:2:100::/56', 'fd00::/64']]
        && wgct_scheme_clash_networks(null, [], []) === ['inet' => [], 'inet6' => []]);
    $s = wgct_snapshot_own_networks($snap, ['ifconfig' => $dump, 'prefix_files' => []]);
    $u = wgct_snapshot_own_networks($snap, null);
    wgct_check($t, 'clash nets: the snapshot takes both views of one read and leaves out the devices of the tunnels it manages',
        $s['local6'] === ['2001:db8:1::5/64', '::1/128', 'fd00::1:5/64', 'fd00::91:10/64'] && $s['clash_nets']['inet6'] === ['2001:db8:1::/64', 'fd00::/64']
        && $s['clash_nets']['inet'] === ['127.0.0.0/8', '192.0.2.0/24'] && $u['local6'] === null && $u['clash_nets'] === null);

    return wgct_tally_report('actions', $t);
}
