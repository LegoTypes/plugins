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

function wgclienttunnels_services()
{
    $services = [];

    $mdl = new \OPNsense\WGClientTunnels\WGClientTunnels();
    if ($mdl->enabled->isEqual('1')) {
        $services[] = [
            'description' => gettext('WireGuard Upstream Tunnels'),
            'configd' => [
                'start' => ['wgclienttunnels start'],
                'stop' => ['wgclienttunnels stop'],
                'restart' => ['wgclienttunnels restart'],
            ],
            'nocheck' => true,
            'name' => 'wgclienttunnels',
        ];
    }

    return $services;
}

/**
 * Register route reconciliation on the events that affect our host routes.
 *
 * Nothing in the base system creates these: system_interface_route() handles
 * far-gateway host routes for inet only and rejects any non-IPv4 gateway, so
 * the IPv6 side exists solely because this plugin adds it. That makes "bootup"
 * the load-bearing hook -- without it no route is ever created after a cold
 * start. "monitor" (end of system_routing_configure) and "newwanip" re-assert
 * the routes after gateway or addressing changes.
 */
function wgclienttunnels_configure()
{
    return [
        'bootup' => ['wgclienttunnels_configure_do'],
        'monitor' => ['wgclienttunnels_configure_do'],
        'newwanip' => ['wgclienttunnels_configure_do'],
    ];
}

/**
 * Re-add any missing IPv6 addresses and gateway host routes. Idempotent, so it
 * is safe to run on every event; only actual repairs are logged. After a Stop
 * from the service controls it adds nothing until the next start or Apply.
 *
 * Only the route set runs before this returns (wgct.sh hook): core's routing
 * configure needs the routes in place before it continues. The default-route
 * guard, freshness and the core-contract check follow in a queued reconcile,
 * so no hook waits on them or on configd.
 *
 * Invoked directly rather than through configd, because the hook runs under
 * the gateway lock. Core's alarm path ([routes.alarm], rc.routing_configure
 * alarm) holds that lock with its flock and runs core's monitor syshook, which
 * ends by running every plugin's "monitor" configure hook, this one included;
 * the plugin's own mirror, Create and Edit hold it around "interface routes
 * configure". A configd action started from here that waited on that lock
 * would stall until its timeout.
 */
function wgclienttunnels_configure_do($verbose = false)
{
    $mdl = new \OPNsense\WGClientTunnels\WGClientTunnels();
    if (!$mdl->enabled->isEqual('1')) {
        return;
    }

    if ($verbose) {
        echo 'Configuring WireGuard upstream tunnel IPv6 routes...';
        flush();
    }

    mwexecf('/usr/local/opnsense/scripts/OPNsense/WGClientTunnels/wgct.sh hook');

    if ($verbose) {
        echo "done.\n";
    }
}

/**
 * Rendered enforcement: the MSS clamp, WAN pins and inner-source blocks (or
 * their log-only forms), derived from the managed tunnels at every filter
 * reload (boot included).
 * The paths are the production ones; wgclienttunnels_firewall_at() takes
 * them as parameters so tests/wgct_hook.php can use temporary ones.
 */
function wgclienttunnels_firewall($fw)
{
    wgclienttunnels_firewall_at('/usr/local/opnsense/scripts/OPNsense/WGClientTunnels/lib', '/var/db/wgclienttunnels/footprint.json', '/var/run/wgclienttunnels', $fw);
}

/**
 * The filter hook. Never throws into core, and does nothing (no register, read,
 * write or log) while the package removal's marker ($runDir/removing) exists.
 *
 * 1. lib/render.php registers the rules it derives and records them as the
 *    footprint (footprint.json).
 * 2. When the library is missing, throws while loading or the render did not
 *    register its rules, the footprint is read here with no library and its
 *    rules are registered, at the priorities a render gives them.
 * 3. A warning names the reason once per distinct reason and outcome
 *    (fallback.logged); fallback.json tells the views since when the footprint
 *    is enforced. A later successful render removes both and logs the recovery.
 *    With no usable footprint nothing is registered and the warning says so.
 *
 * The library can be missing in whole or in part during a deploy swap, so this
 * file requires only render.php, after an is_readable() check. Every require in
 * render.php's own chain checks its file and throws a \RuntimeException naming
 * it, which the try/catch below turns into the fallback.
 *
 * Core calls this hook only while it builds the ruleset of a filter reload
 * (filter_configure_sync(), since 26.7.10), so every call may write state.
 *
 * The literals here (the rule priorities, the state paths) copy the library's
 * constants because the library may be the thing that is missing;
 * wgct_render_selftest() holds them equal.
 *
 * @param string                    $libDir    the plugin's lib/ directory
 * @param string                    $footprint the footprint file
 * @param string                    $runDir    the run directory (rendered.json, fallback.json, fallback.logged)
 * @param \OPNsense\Firewall\Plugin $fw        core's firewall plugin registry
 */
function wgclienttunnels_firewall_at(string $libDir, string $footprint, string $runDir, $fw): void
{
    if (is_file($runDir . '/removing')) {
        return;
    }
    $entered = false;
    $registered = false;
    $reason = 'the render failed';
    try {
        if (!is_readable($libDir . '/render.php')) {
            $reason = 'plugin library missing';
        } else {
            require_once $libDir . '/render.php';
            $entered = true;
            $rendered = null;
            $registered = wgct_render_firewall($fw, null, $rendered);
            if (!$registered && is_array($rendered) && is_string($rendered['error'] ?? null) && $rendered['error'] !== '') {
                $reason = $rendered['error'];
            }
        }
    } catch (\Throwable $e) {
        $reason = 'hook failed: ' . $e->getMessage();
    }
    try {
        if ($registered) {
            wgclienttunnels_fallback_clear($runDir);
        } else {
            wgclienttunnels_fallback($fw, $footprint, $runDir, $reason, $entered);
        }
    } catch (\Throwable $e) {
        wgclienttunnels_log('err', '[wgct-render] the footprint fallback failed: ' . $e->getMessage());
    }
}

/**
 * Register rules with core. The clamp's match rules, the ones with a scrub, go
 * before every rule core has (its lowest priority is 1): they decide nothing,
 * but only apply to a packet that reaches them. The pins go to the top of core's
 * early automatic rules, the log-only match rules and the blocks at one priority,
 * where core keeps them in the order given: a log-only rule sees what a block
 * would.
 *
 * @param \OPNsense\Firewall\Plugin $fw
 * @param list<array>               $rules rule confs (wgct_rules(), or a footprint's)
 */
function wgclienttunnels_register($fw, array $rules): void
{
    foreach ($rules as $conf) {
        $fw->registerFilterRule(isset($conf['scrub']) ? 0 : 99999, $conf);
    }
}

/**
 * Register what a footprint holds. One from 3.14 or older names the anchor that
 * holds its MSS clamp: pf keeps a named anchor's rules across a load of the main
 * ruleset, so they are in force as long as the ruleset calls them.
 * REMOVE WITH 3.14 UPGRADES: the anchor goes, and so does this function:
 * its caller registers the footprint's rules.
 *
 * @param \OPNsense\Firewall\Plugin $fw
 * @param array                     $record wgclienttunnels_read_footprint()
 */
function wgclienttunnels_register_footprint($fw, array $record): void
{
    if (isset($record['anchor'])) {
        $fw->registerAnchor($record['anchor'], 'fw', 0, 'head');
    }
    wgclienttunnels_register($fw, $record['rules']);
}

/**
 * Steps 2 and 3 of wgclienttunnels_firewall_at().
 *
 * @param \OPNsense\Firewall\Plugin $fw
 * @param string                    $footprint the footprint file
 * @param string                    $runDir    the run directory
 * @param string                    $reason    why the render did not register its rules
 * @param bool                      $entered   the render ran, so it wrote its own record of the failure
 */
function wgclienttunnels_fallback($fw, string $footprint, string $runDir, string $reason, bool $entered): void
{
    $record = wgclienttunnels_read_footprint($footprint);
    if ($record !== null) {
        wgclienttunnels_register_footprint($fw, $record);
    }
    /* pf now holds the footprint or nothing, not what a rendered record describes. With no footprint, a failed
     * render's own record stays (it holds no pins), so render-failed shows its error. */
    if ($record !== null || !$entered) {
        wgclienttunnels_forget_render($runDir);
    }
    if ($record !== null) {
        $outcome = 'enforcing the footprint recorded at ' . date('Y-m-d H:i:s', $record['at']);
    } elseif (file_exists($footprint) || is_link($footprint)) {
        $outcome = 'no footprint (' . $footprint . ' is not a root-owned regular file of the expected shape), so no pins are enforced';
    } else {
        $outcome = 'no footprint, so no pins are enforced';
    }
    $message = '[wgct-render] render failed (' . $reason . '); ' . $outcome;
    $hash = md5($message);
    $logged = $runDir . '/fallback.logged';
    $fallback = $runDir . '/fallback.json';
    $changed = trim((string)wgclienttunnels_read_state_file($logged, 65536)) !== $hash;
    if ($changed) {
        wgclienttunnels_log('warning', $message);
        wgclienttunnels_write_state_file($logged, $hash . "\n");
    }
    if ($record === null) {
        if (file_exists($fallback) || is_link($fallback)) {
            @unlink($fallback);
        }
    } elseif ($changed || wgclienttunnels_read_fallback($fallback) === null) {
        wgclienttunnels_write_state_file($fallback, (string)json_encode(['at' => time(), 'reason' => $reason, 'footprint_at' => $record['at']], JSON_INVALID_UTF8_SUBSTITUTE));
    }
}

/**
 * A render succeeded: the fallback is over. Logs the
 * recovery once, when a failure was reported.
 *
 * @param string $runDir the run directory
 */
function wgclienttunnels_fallback_clear(string $runDir): void
{
    $logged = $runDir . '/fallback.logged';
    $reported = file_exists($logged) || is_link($logged);
    foreach ([$runDir . '/fallback.json', $logged] as $file) {
        if (file_exists($file) || is_link($file)) {
            @unlink($file);
        }
    }
    if ($reported) {
        wgclienttunnels_log('notice', '[wgct-render] render recovered');
    }
}

/**
 * The hook's own trusted-file reader, for when the library is missing: a regular file
 * (never a symlink), owned by root, no larger than $maxBytes; anything else
 * reads as absent.
 *
 * @param string $path
 * @param int    $maxBytes
 * @return string|null
 */
function wgclienttunnels_read_state_file(string $path, int $maxBytes): ?string
{
    clearstatcache(true, $path);
    if (is_link($path) || !is_file($path) || @fileowner($path) !== 0) {
        return null;
    }
    $size = @filesize($path);
    if ($size === false || $size > $maxBytes) {
        return null;
    }
    $content = @file_get_contents($path);
    return $content === false ? null : $content;
}

/**
 * Whether a decoded rule of a footprint is one a render registers: its keys come
 * from the fixed set, its values are strings or bools, its label is 32 hex
 * digits, and it is one of three:
 *  - a block;
 *  - the clamp's match rule, whose scrub holds a max-mss that pf loads and
 *    nothing else;
 *  - a log-only match rule: outbound, logging, not quick, without a scrub, and
 *    with the source or the destination of the block it stands for.
 *
 * @param mixed $rule
 * @param bool  $match accept the two match rules, which 3.14 and older never recorded
 * @return bool
 */
function wgclienttunnels_footprint_rule(mixed $rule, bool $match): bool
{
    $keys = ['type', 'direction', 'quick', 'log', 'interface', 'interfacenot', 'ipprotocol', 'protocol', 'from',
             'from_not', 'to', 'label', 'descr', 'scrub'];
    if (!is_array($rule) || !is_string($rule['label'] ?? null) || preg_match('/^[0-9a-f]{32}$/D', $rule['label']) !== 1) {
        return false;
    }
    foreach ($rule as $key => $value) {
        if (!in_array($key, $keys, true) || !(is_string($value) || is_bool($value))) {
            return false;
        }
    }
    if (($rule['type'] ?? null) === 'block') {
        return !isset($rule['scrub']);
    }
    if (!$match || ($rule['type'] ?? null) !== 'match' || ($rule['quick'] ?? null) !== false) {
        return false;
    }
    if (!isset($rule['scrub'])) {
        return ($rule['direction'] ?? null) === 'out' && ($rule['log'] ?? null) === true
            && ((is_string($rule['from'] ?? null) && $rule['from'] !== '') || (is_string($rule['to'] ?? null) && $rule['to'] !== ''));
    }
    return is_string($rule['interface'] ?? null) && $rule['interface'] !== '' && ($rule['protocol'] ?? null) === 'tcp'
        && is_string($rule['scrub']) && preg_match('/^max-mss ([1-9][0-9]{2,4})$/D', $rule['scrub'], $m) === 1
        && (int)$m[1] <= 65535;
}

/**
 * The footprint, or null when there is none or it is not exactly what a render
 * writes: 'at' an int, 'rules' a list of rules (wgclienttunnels_footprint_rule()),
 * and no other key. What 3.14 and older wrote reads as itself too, until the
 * first render after the upgrade replaces it: also 'priority' an int, 'anchor'
 * matching ^[a-z_]+$, 'mss' a list of strings, and block rules only. A footprint
 * of any other shape is never registered in part. The single reader: render.php
 * and freshness.php call it too.
 * REMOVE WITH 3.14 UPGRADES: the older shape goes ($legacy).
 *
 * @param string $path
 * @return array|null
 */
function wgclienttunnels_read_footprint(string $path): ?array
{
    $raw = wgclienttunnels_read_state_file($path, 65536);
    $data = $raw !== null ? json_decode($raw, true) : null;
    if (!is_array($data)) {
        return null;
    }
    $keys = array_keys($data);
    sort($keys);
    $legacy = $keys === ['anchor', 'at', 'mss', 'priority', 'rules'];
    if (!($legacy || $keys === ['at', 'rules']) || !is_int($data['at']) || !is_array($data['rules']) || !array_is_list($data['rules'])) {
        return null;
    }
    foreach ($data['rules'] as $rule) {
        if (!wgclienttunnels_footprint_rule($rule, !$legacy)) {
            return null;
        }
    }
    if ($legacy && (!is_int($data['priority']) || !is_string($data['anchor']) || preg_match('/^[a-z_]+$/D', $data['anchor']) !== 1
        || !is_array($data['mss']) || !array_is_list($data['mss']) || array_filter($data['mss'], 'is_string') !== $data['mss'])) {
        return null;
    }
    return $data;
}

/**
 * fallback.json ({at, reason, footprint_at}), or null when there is none or
 * it has another shape. The single reader: render.php's views call it too.
 *
 * @param string $path
 * @return array|null
 */
function wgclienttunnels_read_fallback(string $path): ?array
{
    $raw = wgclienttunnels_read_state_file($path, 65536);
    $data = $raw !== null ? json_decode($raw, true) : null;
    if (!is_array($data) || array_keys($data) !== ['at', 'reason', 'footprint_at']
        || !is_int($data['at']) || !is_string($data['reason']) || !is_int($data['footprint_at'])) {
        return null;
    }
    return $data;
}

/**
 * The hook's own atomic write, for when the library is missing: the
 * directory is made or tightened to root 0700 (never through a symlink), the
 * file is written 0600 (tempnam()) and renamed into place.
 *
 * @param string $path
 * @param string $data
 * @return bool
 */
function wgclienttunnels_write_state_file(string $path, string $data): bool
{
    $dir = dirname($path);
    if (is_link($dir) || (file_exists($dir) && !is_dir($dir))
        || (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) || !@chmod($dir, 0700)) {
        wgclienttunnels_log('err', '[wgct-render] could not create ' . $dir . ' as a 0700 directory');
        return false;
    }
    $tmp = @tempnam($dir, basename($path));
    if ($tmp === false || @file_put_contents($tmp, $data) === false || !@rename($tmp, $path)) {
        if ($tmp !== false) {
            @unlink($tmp);
        }
        wgclienttunnels_log('err', '[wgct-render] could not write ' . $path);
        return false;
    }
    return true;
}

/**
 * One line to core's WireGuard log, as the library's wgct_log() writes it,
 * for when the library is missing.
 *
 * @param string $level a syslog level name: err, warning, notice
 * @param string $message
 */
function wgclienttunnels_log(string $level, string $message): void
{
    $line = trim((string)preg_replace('/\s*\R\s*/', '; ', $message));
    exec('/usr/bin/logger -t wireguard -p user.' . $level . ' -- ' . escapeshellarg($line) . ' > /dev/null 2>&1');
}

/**
 * Remove the rendered record: with it gone, the next reconcile sees "no
 * rendered record" and asks for a filter reload. The record may not exist; a
 * failed unlink is ignored (the next successful render rewrites it).
 *
 * @param string $runDir the run directory
 */
function wgclienttunnels_forget_render(string $runDir): void
{
    $rendered = $runDir . '/rendered.json';
    if (is_file($rendered)) {
        unlink($rendered);
    }
}
