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
 * Create's inputs: the wg-quick parser, the
 * request check and the public-key derivation. Everything here except
 * wgct_derive_pubkey() is pure. The private and preshared keys travel only
 * in parameters marked #[\SensitiveParameter] -- PHP then leaves them out of
 * stack traces, which this box would otherwise include
 * (zend.exception_ignore_args = 0) -- and no message quotes a config line,
 * so a key cannot reach a log, the crash reporter or an API response.
 */

require_once __DIR__ . '/addr.php';
require_once __DIR__ . '/tunnels.php';
require_once __DIR__ . '/rules.php';
require_once __DIR__ . '/selftest.php';

/* core's gateway names stop at 32 characters and the IPv6 gateway adds "-ipv6" */
const WGCT_NAME_PATTERN = '/^[a-zA-Z0-9_-]{1,27}$/D';
/* core's peer-name mask (the Wireguard Client model's name field), which the apply.php core-copy check watches */
const WGCT_PEER_LABEL_PATTERN = '/^[0-9a-zA-Z._-]{1,64}$/D';
const WGCT_TUNNEL_MTU_MIN = 1280;
const WGCT_TUNNEL_MTU_MAX = 1420;
const WGCT_KEEPALIVE = '25';
/* the Create request's keys: the API form's create.<key> and the CLI's JSON */
const WGCT_CREATE_FIELDS = ['config', 'name', 'peer_label', 'wan', 'monitor', 'monitor6', 'ipv6', 'unique', 'mtu', 'template', 'nat4', 'nat6',
    'pins_create', 'pins_enabled', 'inner_create', 'inner_enabled'];
/* the request's fields of each rule type's two boxes, Create and Enabled */
const WGCT_CREATE_RULE_FIELDS = ['wan_pins' => ['pins_create', 'pins_enabled'], 'inner_source' => ['inner_create', 'inner_enabled']];

/**
 * The planners call this, not the request functions, so a value that did not change is never judged.
 *
 * @param string $label candidate peer label
 * @return string|null null when core's peer-name mask takes it, else the refusal
 */
function wgct_peer_label_error(string $label): ?string {
    return preg_match(WGCT_PEER_LABEL_PATTERN, $label) === 1
        ? null
        : "{$label}: 1 to 64 letters, digits, \".\", \"_\" or \"-\"";
}

/**
 * @param string $key candidate WireGuard key
 * @return bool 44 characters of strict base64 that decode to 32 bytes
 */
function wgct_is_wg_key(#[\SensitiveParameter] string $key): bool {
    if (strlen($key) !== 44) {
        return false;
    }
    $raw = base64_decode($key, true);
    return $raw !== false && strlen($raw) === 32;
}

/**
 * @param string $address an address with or without a prefix length
 * @return array{family: string, ip: string, cidr: string}|null null when not an IP address
 */
function wgct_normalize_address(string $address): ?array {
    $parts = explode('/', trim($address), 2);
    $ip = $parts[0];
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
        $family = 'inet';
        $max = 32;
    } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
        $family = 'inet6';
        $max = 128;
    } else {
        return null;
    }
    $prefix = $max;
    if (count($parts) === 2) {
        if (!ctype_digit($parts[1]) || (int)$parts[1] > $max) {
            return null;
        }
        $prefix = (int)$parts[1];
    }
    return ['family' => $family, 'ip' => $ip, 'cidr' => $ip . '/' . $prefix];
}

/**
 * Parse a wg-quick client config. Pure. Reads PrivateKey and Address from the
 * [Interface], and PublicKey, PresharedKey and Endpoint from the one [Peer].
 * DNS, MTU, AllowedIPs, PersistentKeepalive and hook lines are ignored: the
 * plugin sets those itself. Messages never quote a line.
 *
 * @param string $text the config as pasted or read from a file
 * @return array{errors: list<string>, public: array{addresses: array{inet: list<string>, inet6: list<string>}, peer_pubkey: string, endpoint_ip: string, endpoint_port: string, endpoint_family: string, has_psk: bool}, secret: array{privkey: string, psk: string}}
 */
function wgct_parse_wgquick(#[\SensitiveParameter] string $text): array {
    $errors = [];
    $public = [
        'addresses' => ['inet' => [], 'inet6' => []],
        'peer_pubkey' => '', 'endpoint_ip' => '', 'endpoint_port' => '', 'endpoint_family' => '', 'has_psk' => false,
    ];
    $secret = ['privkey' => '', 'psk' => ''];
    $section = '';
    $interfaces = 0;
    $peers = 0;
    $endpoint = '';
    $lines = preg_split('/\r\n|\r|\n/', (string)preg_replace('/^\xEF\xBB\xBF/', '', $text));
    foreach ($lines === false ? [] : $lines as $i => $raw) {
        $line = trim(explode('#', $raw, 2)[0]);
        $where = 'line ' . ($i + 1);
        if ($line === '') {
            continue;
        }
        if ($line[0] === '[') {
            $section = strtolower($line);
            if ($section === '[interface]') {
                $interfaces++;
            } elseif ($section === '[peer]') {
                $peers++;
            } else {
                $errors[] = "{$where}: unknown section";
            }
            continue;
        }
        $eq = strpos($line, '=');
        if ($eq === false) {
            $errors[] = "{$where}: not a \"Key = value\" line";
            continue;
        }
        $key = strtolower(trim(substr($line, 0, $eq)));
        $value = trim(substr($line, $eq + 1));
        if ($section === '[interface]' && $interfaces === 1) {
            if ($key === 'privatekey') {
                $secret['privkey'] = $value;
            } elseif ($key === 'address') {
                foreach (explode(',', $value) as $address) {
                    if (trim($address) === '') {
                        continue;
                    }
                    $norm = wgct_normalize_address($address);
                    if ($norm === null) {
                        $errors[] = "{$where}: Address is not an IP address or network";
                    } else {
                        $public['addresses'][$norm['family']][] = $norm['cidr'];
                    }
                }
            }
        } elseif ($section === '[peer]' && $peers === 1) {
            if ($key === 'publickey') {
                $public['peer_pubkey'] = $value;
            } elseif ($key === 'presharedkey') {
                $secret['psk'] = $value;
            } elseif ($key === 'endpoint') {
                $endpoint = $value;
            }
        } elseif ($section === '') {
            $errors[] = "{$where}: setting outside any section";
        }
    }
    if ($interfaces !== 1) {
        $errors[] = "exactly one [Interface] section is required, found {$interfaces}";
    }
    if ($peers !== 1) {
        $errors[] = "exactly one [Peer] section is required, found {$peers}";
    }
    if (!wgct_is_wg_key($secret['privkey'])) {
        $errors[] = $secret['privkey'] === '' ? 'PrivateKey is missing' : 'PrivateKey is not a WireGuard key';
    }
    if (!wgct_is_wg_key($public['peer_pubkey'])) {
        $errors[] = $public['peer_pubkey'] === '' ? 'the peer PublicKey is missing' : 'the peer PublicKey is not a WireGuard key';
    }
    if ($secret['psk'] !== '' && !wgct_is_wg_key($secret['psk'])) {
        $errors[] = 'PresharedKey is not a WireGuard key';
    }
    $public['has_psk'] = $secret['psk'] !== '';
    $public['endpoint_family'] = '';
    if (preg_match('/^(?:(\d{1,3}(?:\.\d{1,3}){3})|\[([0-9A-Fa-f:.]+)\]):(\d{1,5})$/D', $endpoint, $m) === 1
        && (int)$m[3] >= 1 && (int)$m[3] <= 65535) {
        $ip = $m[1] !== '' ? (filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $m[1] : null)
            : (wgct_is_global6($m[2]) ? wgct_canon_ip($m[2]) : null);
        if ($ip !== null) {
            $public['endpoint_ip'] = $ip;
            $public['endpoint_port'] = (string)(int)$m[3];
            $public['endpoint_family'] = wgct_ip_family($ip);
        }
    }
    if ($public['endpoint_family'] === '') {
        $errors[] = $endpoint === ''
            ? 'Endpoint is missing'
            : 'Endpoint must be an IPv4 address or a global IPv6 address in brackets, with a port ([2001:db8::1]:51820); hostnames are not supported';
    }
    $v4 = count($public['addresses']['inet']);
    if ($v4 !== 1) {
        $errors[] = $v4 === 0 ? 'Address has no IPv4 address' : 'Address has several IPv4 addresses; exactly one is supported';
    }
    return ['errors' => $errors, 'public' => $public, 'secret' => $secret];
}

/**
 * A yes/no request value (ipv6, unique, the rule boxes). Fail closed: absent/null means "the
 * default", true/'1'/1 yes, false/'0'/0 no; anything else -- '', "false",
 * "yes", 2, an array -- is invalid, never read as either side. Pure.
 *
 * @param mixed $v the raw value -- a form/JSON boundary, hence mixed
 * @return array{0: bool, 1: ?bool} [valid, value]; value null for the default or when invalid
 */
function wgct_request_flag(mixed $v): array {
    if ($v === null) {
        return [true, null];
    }
    if ($v === true || $v === '1' || $v === 1) {
        return [true, true];
    }
    if ($v === false || $v === '0' || $v === 0) {
        return [true, false];
    }
    return [false, null];
}

/**
 * The typed Create request, from the API form (strings) or the CLI's JSON
 * (strings, bools, ints, lists). $raw is a form/JSON boundary: its values are
 * whatever the POST or json_decode produced, so each one is type-checked here
 * rather than trusted. Pure.
 *
 * @param array $raw         keys of WGCT_CREATE_FIELDS. ipv6/unique: see wgct_request_flag()
 *                           (absent = the planner's default: ipv6 on exactly when the
 *                           config has an IPv6 address, unique addressing then);
 *                           mtu: int or digits ('' or absent = measure);
 *                           nat4/nat6: list of strings or a comma-separated string;
 *                           the rule boxes (WGCT_CREATE_RULE_FIELDS): see wgct_request_flag(), absent = on
 * @param bool  $mtuRequired the API requires an MTU; the CLI measures one when absent
 * @return array{errors: array<string, string>, req: array{name: string, peer_label: string, wan: string, monitor: string, monitor6: string, ipv6: ?bool, unique: ?bool, mtu: ?int, template: string, nat: array{inet: list<string>, inet6: list<string>}, choice: array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}}, text: string}
 */
function wgct_create_request(#[\SensitiveParameter] array $raw, bool $mtuRequired): array {
    $errors = [];
    $str = function (string $key) use ($raw): string {
        $v = $raw[$key] ?? '';
        return is_string($v) ? trim($v) : '';
    };
    /* fail closed: a value that is neither absent/null nor a clear yes/no is a field error, never a default */
    $flag = function (string $key) use ($raw, &$errors): ?bool {
        [$valid, $value] = wgct_request_flag($raw[$key] ?? null);
        if (!$valid) {
            $errors[$key] = 'true or false (1 or 0), or leave it out for the default';
        }
        return $value;
    };
    $list = function (string $key) use ($raw): array {
        $v = $raw[$key] ?? [];
        if (is_string($v)) {
            return wgct_split_csv($v);
        }
        $out = [];
        foreach (is_array($v) ? $v : [] as $item) {
            if (is_string($item) && trim($item) !== '') {
                $out[] = trim($item);
            }
        }
        return $out;
    };

    $text = is_string($raw['config'] ?? null) ? $raw['config'] : '';
    if (trim($text) === '') {
        $errors['config'] = 'paste the WireGuard config';
    }
    $name = $str('name');
    if (preg_match(WGCT_NAME_PATTERN, $name) !== 1) {
        $errors['name'] = '1 to 27 letters, digits, "_" or "-" (the IPv6 gateway adds "-ipv6" and gateway names stop at 32)';
    }
    /* the label's value is judged by the planner (wgct_peer_label_error()); only its type is judged here */
    if (!is_string($raw['peer_label'] ?? '')) {
        $errors['peer_label'] = 'the peer label as text';
    }
    $wan = $str('wan');
    if ($wan === '') {
        $errors['wan'] = 'choose the WAN the tunnel is bound to';
    }
    $monitor = $str('monitor');
    if (filter_var($monitor, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
        $errors['monitor'] = 'an IPv4 address';
    }
    $monitor6 = $str('monitor6');
    $mtuRaw = $raw['mtu'] ?? null;
    $mtu = null;
    if (is_int($mtuRaw)) {
        $mtu = $mtuRaw;
    } elseif (is_string($mtuRaw) && ctype_digit(trim($mtuRaw))) {
        $mtu = (int)trim($mtuRaw);
    } elseif (!($mtuRaw === null || (is_string($mtuRaw) && trim($mtuRaw) === ''))) {
        $errors['mtu'] = 'a whole number';
    }
    $ipv6 = $flag('ipv6');
    $unique = $flag('unique');
    $choice = [];
    foreach (WGCT_CREATE_RULE_FIELDS as $type => [$create, $enabled]) {
        $choice[$type] = ['create' => $flag($create) ?? true, 'enabled' => $flag($enabled) ?? true];
    }
    if ($mtu !== null && ($mtu < WGCT_TUNNEL_MTU_MIN || $mtu > WGCT_TUNNEL_MTU_MAX)) {
        $errors['mtu'] = sprintf('%d to %d', WGCT_TUNNEL_MTU_MIN, WGCT_TUNNEL_MTU_MAX);
    } elseif ($mtu === null && $mtuRequired && !isset($errors['mtu'])) {
        $errors['mtu'] = 'measure or enter the MTU';
    }
    return [
        'errors' => $errors,
        'req' => [
            'name' => $name, 'peer_label' => $str('peer_label'), 'wan' => $wan, 'monitor' => $monitor, 'monitor6' => $monitor6,
            'ipv6' => $ipv6, 'unique' => $unique,
            'mtu' => $mtu, 'template' => $str('template'),
            'nat' => ['inet' => $list('nat4'), 'inet6' => $list('nat6')],
            'choice' => $choice,
        ],
        'text' => $text,
    ];
}

/**
 * Our public key from the config's private key. core's gen_keypair cannot
 * derive from a supplied key, so this runs `wg pubkey` itself, with the key
 * on stdin -- never on argv, where ps would show it. Runs before any lock.
 *
 * @param string $privkey a key wgct_is_wg_key() accepted
 * @return string|null the public key, or null when wg rejected the key
 */
function wgct_derive_pubkey(#[\SensitiveParameter] string $privkey): ?string {
    $proc = proc_open(
        ['/usr/bin/wg', 'pubkey'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
        $pipes
    );
    if (!is_resource($proc)) {
        return null;
    }
    fwrite($pipes[0], $privkey . "\n");
    fclose($pipes[0]);
    $out = trim((string)stream_get_contents($pipes[1]));
    fclose($pipes[1]);
    return proc_close($proc) === 0 && wgct_is_wg_key($out) ? $out : null;
}

/**
 * Last line of defence for anything logged after a failure: every secret of
 * eight characters or more that occurs in $message is replaced.
 *
 * @param string       $message text about to be logged or returned
 * @param list<string> $secrets the keys in play
 * @return string
 */
function wgct_redact(string $message, #[\SensitiveParameter] array $secrets): string {
    foreach ($secrets as $secret) {
        if (is_string($secret) && strlen($secret) >= 8) {
            $message = str_replace($secret, '[redacted]', $message);
        }
    }
    return $message;
}

/**
 * Self-tests for the parser and the request check. Pure.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_wgconf_selftest(): int {
    $t = ['fail' => 0, 'total' => 0];
    $priv = base64_encode(str_repeat('A', 32));
    $peer = base64_encode(str_repeat('B', 32));
    $psk = base64_encode(str_repeat('C', 32));
    $base = "[Interface]\n# provider comment\nPrivateKey = {$priv}\nAddress = 192.0.2.2/32, 2001:db8::2:2/128\nDNS = 192.0.2.53\n\n"
        . "[Peer]\nPublicKey = {$peer}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 198.51.100.10:51820\n";
    $noKey = function (array $messages) use ($priv, $psk): bool {
        $all = implode("\n", $messages);
        return strpos($all, substr($priv, 0, 16)) === false && strpos($all, substr($psk, 0, 16)) === false;
    };

    /* the form help states no range, so the refusals carry it */
    $r = wgct_create_request(['config' => $base, 'name' => str_repeat('a', 28), 'wan' => 'WAN_A', 'monitor' => '203.0.113.12', 'mtu' => '1421'], false);
    wgct_check($t, 'refusal: the name and MTU refusals state their ranges',
        str_starts_with($r['errors']['name'] ?? '', '1 to 27 letters, digits, "_" or "-"') && ($r['errors']['mtu'] ?? '') === '1280 to 1420');

    $p = wgct_parse_wgquick($base);
    wgct_check($t, 'wgconf: provider config => both addresses, peer key, endpoint; DNS ignored',
        $p['errors'] === []
        && $p['public']['addresses'] === ['inet' => ['192.0.2.2/32'], 'inet6' => ['2001:db8::2:2/128']]
        && $p['public']['peer_pubkey'] === $peer && $p['public']['endpoint_ip'] === '198.51.100.10'
        && $p['public']['endpoint_port'] === '51820' && $p['public']['has_psk'] === false
        && $p['public']['endpoint_family'] === 'inet'
        && $p['secret'] === ['privkey' => $priv, 'psk' => '']);

    $p = wgct_parse_wgquick(str_replace(', 2001:db8::2:2/128', '', $base));
    wgct_check($t, 'wgconf: no IPv6 address => inet6 empty, no error',
        $p['errors'] === [] && $p['public']['addresses']['inet6'] === []);

    $p = wgct_parse_wgquick(str_replace("Address = 192.0.2.2/32, 2001:db8::2:2/128\n", "Address = 192.0.2.2\nAddress = 2001:db8::2:2\n", $base));
    wgct_check($t, 'wgconf: several Address lines without prefixes => collected, /32 and /128 added',
        $p['errors'] === [] && $p['public']['addresses'] === ['inet' => ['192.0.2.2/32'], 'inet6' => ['2001:db8::2:2/128']]);

    $p = wgct_parse_wgquick(str_replace('Endpoint', "PresharedKey = {$psk}\nEndpoint", $base));
    wgct_check($t, 'wgconf: PresharedKey => kept as a secret, has_psk',
        $p['errors'] === [] && $p['secret']['psk'] === $psk && $p['public']['has_psk'] === true);

    $p = wgct_parse_wgquick(str_replace('198.51.100.10:51820', 'vpn.example.net:51820', $base));
    wgct_check($t, 'wgconf: hostname endpoint => one error',
        count($p['errors']) === 1 && str_contains($p['errors'][0], 'hostnames are not supported'));

    $p = wgct_parse_wgquick(str_replace('198.51.100.10:51820', '[2001:DB8:0::10]:51820', $base));
    wgct_check($t, 'wgconf: bracketed global IPv6 endpoint => accepted, canonical, family inet6',
        $p['errors'] === [] && $p['public']['endpoint_ip'] === '2001:db8::10' && $p['public']['endpoint_port'] === '51820'
        && $p['public']['endpoint_family'] === 'inet6');

    $p = wgct_parse_wgquick(str_replace('198.51.100.10:51820', '2001:db8::10:51820', $base));
    wgct_check($t, 'wgconf: IPv6 endpoint without brackets => one error', count($p['errors']) === 1);

    $p = wgct_parse_wgquick(str_replace('198.51.100.10:51820', '[fe80::10]:51820', $base));
    wgct_check($t, 'wgconf: link-local IPv6 endpoint => one error', count($p['errors']) === 1);

    $p = wgct_parse_wgquick($base . "\n[Peer]\nPublicKey = {$peer}\nEndpoint = 198.51.100.11:51820\n");
    wgct_check($t, 'wgconf: two peers => refused', in_array('exactly one [Peer] section is required, found 2', $p['errors'], true));

    $p = wgct_parse_wgquick(str_replace("PrivateKey = {$priv}\n", '', $base));
    wgct_check($t, 'wgconf: no PrivateKey => refused', $p['errors'] === ['PrivateKey is missing']);

    $p = wgct_parse_wgquick(str_replace('192.0.2.2/32, 2001:db8::2:2/128', '192.0.2.2/32, 192.0.2.3/32', $base));
    wgct_check($t, 'wgconf: two IPv4 addresses => refused',
        $p['errors'] === ['Address has several IPv4 addresses; exactly one is supported']);

    $p = wgct_parse_wgquick(str_replace("\n", "\r\n", $base));
    wgct_check($t, 'wgconf: CRLF line ends => same result', $p['errors'] === [] && $p['public']['endpoint_ip'] === '198.51.100.10');

    $p = wgct_parse_wgquick(str_replace("PrivateKey = {$priv}", 'PrivateKey = ' . substr($priv, 0, 43), $base));
    wgct_check($t, 'wgconf: a key one character short => refused, and the message does not quote it',
        $p['errors'] === ['PrivateKey is not a WireGuard key'] && $noKey($p['errors']));

    /* the stray line has no "=" (padding stripped), so it is reported as a bad line -- without quoting it */
    $bad = str_replace('198.51.100.10:51820', 'nonsense', $base) . 'stray ' . rtrim($priv, '=') . "\n[Extra]\nPresharedKey = {$psk}\n";
    $p = wgct_parse_wgquick($bad);
    wgct_check($t, 'wgconf: every message for a broken config is key-free', count($p['errors']) >= 3 && $noKey($p['errors']));

    $raw = ['config' => $base, 'name' => 'tun_c', 'wan' => 'WAN_A', 'monitor' => '203.0.113.12', 'monitor6' => ' 2001:db8:ffff::12 ', 'ipv6' => '1', 'unique' => '0',
            'mtu' => '1376', 'template' => '', 'nat4' => 'opt3,TailscaleNetworks', 'nat6' => ''];
    $r = wgct_create_request($raw, true);
    wgct_check($t, 'request: API form strings => typed request',
        $r['errors'] === [] && $r['text'] === $base
        && $r['req'] === ['name' => 'tun_c', 'peer_label' => '', 'wan' => 'WAN_A', 'monitor' => '203.0.113.12', 'monitor6' => '2001:db8:ffff::12', 'ipv6' => true, 'unique' => false,
                          'mtu' => 1376, 'template' => '', 'nat' => ['inet' => ['opt3', 'TailscaleNetworks'], 'inet6' => []],
                          'choice' => wgct_rule_default()]);

    $json = ['config' => $base, 'name' => 'tun_c', 'wan' => 'WAN_A', 'monitor' => '203.0.113.12', 'nat4' => ['opt3', ' ', 7]];
    $r = wgct_create_request($json, false);
    wgct_check($t, 'request: CLI JSON with ipv6/unique/mtu absent => all three null (defaults decided by the planner); non-strings dropped from lists',
        $r['errors'] === [] && $r['req']['ipv6'] === null && $r['req']['unique'] === null && $r['req']['mtu'] === null
        && $r['req']['nat']['inet'] === ['opt3']);
    wgct_check($t, 'request: monitor6 is trimmed; absent or a non-string is empty',
        wgct_create_request($json + ['monitor6' => ' 2001:db8:ffff::12 '], false)['req']['monitor6'] === '2001:db8:ffff::12'
        && wgct_create_request($json, false)['req']['monitor6'] === ''
        && wgct_create_request($json + ['monitor6' => 7], false)['req']['monitor6'] === '');

    wgct_check($t, 'request: peer_label is trimmed into the request; absent or null is empty; a non-string is refused',
        wgct_create_request($json + ['peer_label' => ' srv-1 '], false)['req']['peer_label'] === 'srv-1'
        && wgct_create_request($json, false)['req']['peer_label'] === ''
        && wgct_create_request($json + ['peer_label' => null], false)['req']['peer_label'] === ''
        && (wgct_create_request($json + ['peer_label' => ['x']], false)['errors']['peer_label'] ?? '') === 'the peer label as text');
    wgct_check($t, 'peer label: core\'s peer-name mask; a refusal starts with the value',
        wgct_peer_label_error('XX-7.b_c') === null
        && str_starts_with(wgct_peer_label_error(str_repeat('a', 65)) ?? '', str_repeat('a', 65) . ': 1 to 64 letters')
        && str_starts_with(wgct_peer_label_error('a b') ?? '', 'a b: 1 to 64 letters')
        && wgct_peer_label_error('') !== null);

    $r = wgct_create_request($json, true);
    wgct_check($t, 'request: API requires the MTU', ($r['errors']['mtu'] ?? '') === 'measure or enter the MTU');

    $r = wgct_create_request($json + ['ipv6' => true, 'unique' => 0], false);
    wgct_check($t, 'request: JSON bool and int flags are read as given',
        $r['errors'] === [] && $r['req']['ipv6'] === true && $r['req']['unique'] === false);
    $r = wgct_create_request($json + ['ipv6' => null, 'unique' => null], false);
    wgct_check($t, 'request: explicit JSON null flags mean the default, like absent ones',
        $r['errors'] === [] && $r['req']['ipv6'] === null && $r['req']['unique'] === null);
    foreach ([['"false"', 'false'], ['"true"', 'true'], ['""', ''], ['"yes"', 'yes'], ['2', 2], ['1.0', 1.0], ['[]', []]] as [$label, $bad]) {
        $r = wgct_create_request($json + ['ipv6' => $bad, 'unique' => $bad], false);
        wgct_check($t, "request: a malformed flag ({$label}) is refused on both fields, never defaulted",
            array_keys($r['errors']) === ['ipv6', 'unique'] && $r['req']['ipv6'] === null && $r['req']['unique'] === null);
    }

    /* the boxes of the two rule types */
    $boxes = fn (array $fields): array => wgct_create_request($json + $fields, false);
    $on = ['create' => true, 'enabled' => true];
    wgct_check($t, 'request: the rule boxes absent or null => every box on',
        $boxes([])['req']['choice'] === wgct_rule_default() && $boxes([])['errors'] === []
        && $boxes(array_fill_keys(['pins_create', 'pins_enabled', 'inner_create', 'inner_enabled'], null))['req']['choice'] === wgct_rule_default());
    wgct_check($t, 'request: pins_enabled 0 => WAN pins are log only, the NAT-only rule stays on',
        $boxes(['pins_enabled' => '0'])['req']['choice'] === ['wan_pins' => ['create' => true, 'enabled' => false], 'inner_source' => $on]
        && $boxes(['pins_enabled' => false])['req']['choice'] === $boxes(['pins_enabled' => '0'])['req']['choice']);
    wgct_check($t, 'request: each box sets its own choice, Enabled also beside a Create that is off',
        $boxes(['pins_create' => '0'])['req']['choice'] === ['wan_pins' => ['create' => false, 'enabled' => true], 'inner_source' => $on]
        && $boxes(['inner_create' => '0', 'inner_enabled' => '0', 'pins_create' => '1'])['req']['choice']
            === ['wan_pins' => $on, 'inner_source' => ['create' => false, 'enabled' => false]]);
    $r = $boxes(['pins_create' => 'maybe', 'pins_enabled' => 'maybe', 'inner_create' => '', 'inner_enabled' => ['1']]);
    wgct_check($t, 'request: a malformed rule box is a field error on that box, never a default',
        array_keys($r['errors']) === ['pins_create', 'pins_enabled', 'inner_create', 'inner_enabled']
        && array_diff(array_keys($r['errors']), WGCT_CREATE_FIELDS) === []);

    $cases = [
        ['name of 28 characters', ['name' => str_repeat('a', 28)], 'name'],
        ['name with a dot', ['name' => 'tun.c'], 'name'],
        ['IPv6 monitor', ['monitor' => '2001:db8::1'], 'monitor'],
        ['MTU below 1280', ['mtu' => 1279], 'mtu'],
        ['MTU above 1420', ['mtu' => '1421'], 'mtu'],
        ['MTU not a number', ['mtu' => '13x6'], 'mtu'],
        ['empty config', ['config' => "  \n"], 'config'],
        ['no WAN', ['wan' => ''], 'wan'],
    ];
    foreach ($cases as [$desc, $over, $field]) {
        $r = wgct_create_request(array_merge($json, $over), false);
        wgct_check($t, "request: {$desc} => {$field} error", array_keys($r['errors']) === [$field]);
    }

    wgct_check($t, 'redact: a secret in a message is replaced, short and empty secrets are ignored',
        wgct_redact("x {$priv} y ab", [$priv, 'ab', '']) === 'x [redacted] y ab');
    wgct_check($t, 'is_wg_key: base64 of 32 bytes only',
        wgct_is_wg_key($priv) && !wgct_is_wg_key('abc') && !wgct_is_wg_key(str_repeat('!', 44))
        && !wgct_is_wg_key(base64_encode(str_repeat('A', 31)) . 'AAAA'));

    return wgct_tally_report('wgconf', $t);
}
