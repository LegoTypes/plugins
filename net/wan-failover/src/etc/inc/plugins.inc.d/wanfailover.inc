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
 */

/*
 * The plugin's hooks into core: its log, its minute job and the firewall rules for its selected IPv6 gateways. A rule acts only
 * while its table is filled, which evaluate.php does.
 */

function wanfailover_syslog()
{
    return ['wanfailover' => ['facility' => ['wanfailover']]];
}

function wanfailover_cron()
{
    $jobs = [];
    try {
        $enabled = (new \OPNsense\WanFailover\WanFailover())->enabled->isEqual('1');
    } catch (\Throwable $e) {
        syslog(LOG_ERR, 'wanfailover: cannot read its settings for cron: ' . $e->getMessage());
        $enabled = false;
    }
    if ($enabled) {
        /* every minute, 25 s past it: core's own jobs start at second 0 and wg-client-tunnels and unbound-upstream have
         * slots of their own, so the evaluation does not share a second with them; cron starts each line afresh every
         * minute, so the offset never drifts. generate_cron_job() defaults the minute to 0, so pass '*' */
        $jobs[]['autocron'] = ['/bin/sleep 25 && /usr/local/sbin/configctl wanfailover evaluate', '*'];
    }
    return $jobs;
}

/**
 * The IPv6 rules, at every filter reload and whenever core lists the rules. The library is loaded in here and not with
 * this file, so one that is missing or broken costs the plugin's own rules only: core's reload and the other plugins'
 * hooks go on. The line goes through logger(1), as an openlog() in core's process would replace core's syslog name.
 */
function wanfailover_firewall(\OPNsense\Firewall\Plugin $fw): void
{
    $lib = '/usr/local/opnsense/scripts/OPNsense/WanFailover/lib/ipv6rules.php';
    try {
        if (!function_exists('wf6_render_firewall')) {
            if (!is_readable($lib)) {
                throw new \RuntimeException('plugin library missing');
            }
            require_once $lib;
        }
        wf6_render_firewall($fw);
    } catch (\Throwable $e) {
        $msg = (string)preg_replace('/[\x00-\x1F\x7F]+/', ' ', 'IPv6 rules not written: ' . $e->getMessage());
        exec('/usr/bin/logger -t wanfailover -p local4.err -- ' . escapeshellarg($msg) . ' > /dev/null 2>&1');
    }
}
