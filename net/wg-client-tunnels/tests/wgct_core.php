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
 * the raw configuration. Reads only; it needs core's tree and its configuration (the disposable test VM, or
 * a container with both staged), so it is no part of `tunnel.php --selftest`.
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

printf("core: %d/%d passed\n", $t['total'] - $t['fail'], $t['total']);
exit($t['fail'] === 0 ? 0 : 1);
