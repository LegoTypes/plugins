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
 * Health mirror library. The decisions are pure functions of a snapshot:
 *
 *   config.enabled    bool, plugin enabled AND the health_mirror switch
 *   config.gateways   name => [uuid, ipprotocol, interface, disabled, force_down,
 *                              losshigh, losslow, time_period]
 *   config.underlays  IPv4 tunnel gateway name => WAN gateway name
 *   config.pairs      IPv4 tunnel gateway name => its IPv6 gateway name
 *   config.held       gateway names held down by pass 1 (IPv4 tunnels) or pass 2 (their IPv6
 *                     gateways): the owned hold records
 *   config.foreign    name (uuid when the gateway is gone) => 'released' | 'foreign',
 *                     the hold records the next commit prunes (wgct_resolve_holds())
 *   config.duplicates names with a second hold record, which the next commit drops
 *   config.holds_rows the engine model's hold records as stored
 *   config.live_boot  kern.boot_id, '' when unreadable
 *   config.previous_boot boot.json's boot id when it names another boot, else null
 *   config.boot_unreadable no live boot id: the tick neither takes nor releases a hold
 *   live.status       name => gateway_status.php status, null when unavailable
 *   live.loss         name => dpinger loss percent, null without data
 *   live.sock_age     name => dpinger socket age in seconds, null when absent
 *   live.since_change seconds since the mirror last changed a hold, null when it changed none this boot
 *
 * Collectors build the snapshot; wgct_locked_commit() is the only way the
 * mirror writes config. The hold records live in
 * the engine model, which has no API: a record
 * proves a hold only when its boot is one the mirror itself ran under.
 */

use OPNsense\Core\Config;

require_once __DIR__ . '/tunnels.php';
require_once __DIR__ . '/render.php';

/* Used only when a gateway has no time_period configured. */
const SETTLE_FALLBACK_SECONDS = 60;

/**
 * One line to core's WireGuard log, under a run's tag.
 *
 * @param string $tag      the log prefix without brackets
 * @param string $msg
 * @param int    $priority a syslog priority: warning for a failure, notice for every line of a run that went as meant
 */
function logMsg(string $tag, string $msg, int $priority = LOG_NOTICE): void {
    wgct_log($priority, "[$tag] $msg");
}

/* The tick lock and the markers that make a skipped tick log once per state. */
const WGCT_HEALTH_LOCK_FILE = WGCT_RUN_DIR . '/health.lock';
const WGCT_HEALTH_SKIPPED_FILE = WGCT_RUN_DIR . '/health.skipped';
const WGCT_HEALTH_UNOPENABLE_FILE = WGCT_RUN_DIR . '/health.unopenable';
const WGCT_GATEWAY_SKIPPED_FILE = WGCT_RUN_DIR . '/gateway.skipped';
const WGCT_BOOT_UNREADABLE_FILE = WGCT_RUN_DIR . '/boot.unreadable';
/* When the mirror last changed a hold (wgct_record_change()): monotonic seconds, under /var/run, so a boot starts
 * without one. */
const WGCT_MIRROR_CHANGED_FILE = WGCT_RUN_DIR . '/mirror.changed';

/* The boot the mirror last ran under, recorded at the end of a tick when it names another one (wgct_record_boot()):
 * after a reboot it still names the previous boot until the first tick, which is how that tick knows the records
 * of that boot are its own. */
const WGCT_BOOT_FILE = WGCT_DB_DIR . '/boot.json';
const WGCT_BOOT_FILE_MAX_BYTES = 256;

/**
 * What a tick does about a lock it could not take, once per state (the shape of wgct_failure_log_plan()).
 *
 * @param bool $skipped      whether this tick could not take the lock
 * @param bool $markerExists whether the marker of an earlier skip is present
 * @return array{log: ?string, marker: 'write'|'remove'|'keep'} log is 'skip' on the first skip,
 *         'resume' on the first success after one, null otherwise
 */
function wgct_skip_log_plan(bool $skipped, bool $markerExists): array {
    if ($skipped) {
        return $markerExists ? ['log' => null, 'marker' => 'keep'] : ['log' => 'skip', 'marker' => 'write'];
    }
    return $markerExists ? ['log' => 'resume', 'marker' => 'remove'] : ['log' => null, 'marker' => 'keep'];
}

/**
 * The priority of a line wgct_note_lock() logs: a skip at the priority its caller names, a resume always at notice.
 * Pure.
 *
 * @param string $log          wgct_skip_log_plan()'s log: 'skip' or 'resume'
 * @param int    $skipPriority the priority of the skip line
 * @return int a syslog priority
 */
function wgct_skip_log_priority(string $log, int $skipPriority): int {
    return $log === 'skip' ? $skipPriority : LOG_NOTICE;
}

/**
 * Apply wgct_skip_log_plan() for one lock: log the change of state, keep the marker in step.
 *
 * @param string $marker  the marker file of this lock
 * @param bool   $skipped whether this tick could not take the lock
 * @param string $skipMsg logged on the first skip
 * @param string $resumeMsg logged on the first success after a skip
 * @param string $tag     the log prefix without brackets
 * @param int    $skipPriority the priority of the skip line: warning where the skip is a failure, notice where it is
 *                             part of a normal run; the resume line is always a notice
 */
function wgct_note_lock(string $marker, bool $skipped, string $skipMsg, string $resumeMsg, string $tag = 'wgct-health',
    int $skipPriority = LOG_NOTICE): void {
    $plan = wgct_skip_log_plan($skipped, wgct_read_state_file($marker, 16) !== null);
    if ($plan['log'] !== null) {
        logMsg($tag, $plan['log'] === 'skip' ? $skipMsg : $resumeMsg, wgct_skip_log_priority($plan['log'], $skipPriority));
    }
    if ($plan['marker'] === 'write') {
        wgct_write_file_atomic($marker, "skipped\n");
    } elseif ($plan['marker'] === 'remove') {
        @unlink($marker);
    }
}

/**
 * Whether a state-changing run must refuse because a migration of the plugin's stored data is pending
 * (wgct_migration_pending()): the engine model does not hold the managed list and the holds as this version reads
 * them yet, so the run takes, releases and writes nothing. Logged once per state, as an unreadable boot id is: the
 * refusal once, and the first run after the migration once, through the marker WGCT_RUN_DIR/<run>.awaiting-migration
 * (a suffix of its own: wgct.sh's queued-reconcile mark is reconcile.pending). A read-only listing never calls it.
 *
 * @param string $run what refuses, as the marker and the log lines name it (tick, action, apply, ...)
 * @param string $tag the log prefix without brackets
 * @return bool true when the run must end now, having changed nothing
 */
function wgct_pending_refuses(string $run, string $tag): bool {
    $pending = wgct_migration_pending();
    wgct_note_lock(WGCT_RUN_DIR . "/{$run}.awaiting-migration", $pending, "{$run} refused: " . WGCT_MIGRATION_PENDING,
        "{$run} runs again: the plugin's stored data is migrated", $tag);
    return $pending;
}

/**
 * Seconds since a dpinger control socket was created, or null if it is absent.
 *
 * @param string $sock path to the dpinger control socket
 * @return int|null age in seconds, null when the socket does not exist
 */
function wgct_socket_age($sock) {
    clearstatcache(true, $sock);
    $mtime = @filemtime($sock);
    if ($mtime === false) {
        return null;
    }
    return max(0, time() - $mtime);
}

/**
 * How long a gateway's reading has stood undisturbed, which is what the settle guard measures (wgct_settled()): its
 * dpinger's age, and no longer than the time since the mirror last changed a hold. A change of the mirror's moves
 * traffic, and with it the loss the WANs and tunnels read, so no reading taken before it decides the next change;
 * and a WAN whose loss hovers at its threshold can move a hold once per window, not once per tick. Pure.
 *
 * @param array  $live wgct_collect_live(): 'sock_age' name => int|null, 'since_change' int|null (seconds since the
 *                     mirror's last change, null when it made none this boot)
 * @return int|null seconds, null when the gateway has no dpinger socket
 */
function wgct_reading_age(array $live, string $name): ?int {
    $age = $live['sock_age'][$name] ?? null;
    $since = $live['since_change'] ?? null;
    return $age === null || $since === null ? $age : min($age, max(0, (int)$since));
}

/** Monotonic seconds: the clock wgct_record_change() and wgct_since_change() share, which no time step moves. */
function wgct_monotonic(): int {
    return intdiv(hrtime(true), 1000000000);
}

/**
 * Record that the mirror changed a hold now, for the next ticks' settle guard (wgct_reading_age()).
 *
 * @return bool whether the record was written
 */
function wgct_record_change(string $path = WGCT_MIRROR_CHANGED_FILE, ?int $now = null): bool {
    return wgct_write_file_atomic($path, (string)($now ?? wgct_monotonic()));
}

/**
 * Seconds since the mirror last changed a hold, null when no change is recorded (none this boot, or a record that
 * is not a time at or before now).
 */
function wgct_since_change(string $path = WGCT_MIRROR_CHANGED_FILE, ?int $now = null): ?int {
    $text = wgct_read_state_file($path, 32);
    if ($text === null || preg_match('/\A\d{1,12}\z/', $text) !== 1) {
        return null;
    }
    $since = ($now ?? wgct_monotonic()) - (int)$text;
    return $since >= 0 ? $since : null;
}

/**
 * Decide whether the IPv6 gateway should be forced down, given the paired IPv4
 * gateway's current loss and its own loss watermarks. Mirrors dpinger's
 * hysteresis: trip at losshigh, recover at losslow, hold in between.
 *
 * @param int|null $lossVal     current IPv4 loss percent, or null if no data
 * @param int      $lossHigh    high watermark (force down at/above)
 * @param int      $lossLow     low watermark (recover at/below)
 * @param bool     $currentDown current force_down state (hysteresis memory)
 * @param bool     $settled     false while dpinger has not filled its averaging
 *                              window, which makes any reading unreliable
 * @return bool    true => force_down
 */
function wgct_decide_down($lossVal, $lossHigh, $lossLow, $currentDown, $settled = true) {
    if (!$settled) {
        // A just-restarted dpinger has no samples yet: it reads 0% or 100% (or has
        // no socket at all) whatever the path is doing. Neither direction counts.
        return $currentDown;
    }
    if ($lossVal === null) {
        return true;                // no dpinger data => treat tunnel as down
    }
    if ($lossVal >= $lossHigh) {
        return true;                // at/above high watermark => down
    }
    if ($lossVal <= $lossLow) {
        return false;               // at/below low watermark => up
    }
    return $currentDown;            // between watermarks => hold (hysteresis)
}

/**
 * Pass 2's decision for one IPv6 tunnel gateway: forced down while its IPv4 tunnel is forced down, otherwise as
 * that tunnel's loss says (wgct_decide_down(): dpinger's hysteresis and the settle guard). Pure.
 *
 * @param string   $ipv4Name       the IPv4 tunnel gateway it follows
 * @param array    $ipv4           that gateway's config row
 * @param bool     $ipv4Forced     its force_down as it stands, pass 1's decisions included
 * @param bool     $currentDown    the IPv6 gateway's force_down now (the hysteresis memory)
 * @param array    $readings       dpinger readings: 'loss' and 'sock_age', each name => int|null (wgct_collect_dpinger()),
 *                                 and 'since_change' when the mirror changed a hold this boot (wgct_reading_age())
 * @param int|null $settleOverride --settle=N
 * @return array{down: bool, why: string, loss: ?int, settled: bool, age: ?int, window: int, low: int, high: int}
 */
function wgct_ipv6_decide(string $ipv4Name, array $ipv4, bool $ipv4Forced, bool $currentDown, array $readings, ?int $settleOverride): array {
    [$low, $high] = wgct_watermarks($ipv4);
    [$settled, $age, $window] = wgct_settled($ipv4, wgct_reading_age($readings, $ipv4Name), $settleOverride);
    $loss = $readings['loss'][$ipv4Name] ?? null;
    $down = $ipv4Forced || wgct_decide_down($loss, $high, $low, $currentDown, $settled);
    return [
        'down' => $down, 'why' => $ipv4Forced ? 'IPv4 force_down' : ($down ? 'IPv4 unhealthy' : 'IPv4 healthy'),
        'loss' => $loss, 'settled' => $settled, 'age' => $age, 'window' => $window, 'low' => $low, 'high' => $high,
    ];
}

/**
 * Is a WAN gateway status "down" for a downloss gateway group? Same semantics
 * as GatewayGroups::gatewayIsUp('downloss', ...): latency alone never counts.
 *
 * @param string|null $status gateway_status.php status, null when absent
 * @return bool true => down
 */
function wgct_wan_status_down($status) {
    return $status === null || in_array($status, ['down', 'force_down', 'loss', 'delay+loss'], true);
}

/**
 * Underlay decision for one tunnel.
 *
 * @param array $wan  ['disabled' => bool, 'force_down' => bool,
 *                     'status' => string|null, 'settled' => bool]
 * @param bool  $held this pass currently holds the tunnel down
 * @return bool true => the tunnel must be held down
 */
function wgct_decide_underlay(array $wan, $held) {
    // Configuration, not a reading: a disabled or forced-down WAN holds its tunnels at once.
    if ($wan['disabled'] || $wan['force_down'] || $wan['status'] === 'force_down') {
        return true;
    }
    // A routing reconfigure restarts all dpingers, and a fresh one reads down or up
    // before it has samples; and the mirror's own last change is younger than the window
    // (wgct_reading_age()). Until the WAN's reading has settled, the decision stands.
    if (!$wan['settled']) {
        return $held;
    }
    return wgct_wan_status_down($wan['status']);
}

/**
 * Current dpinger loss for a gateway, read from its control socket.
 *
 * @param string $name gateway name
 * @return int|null loss percent, null when the socket is absent or unreadable
 */
function wgct_read_loss($name) {
    $line = wgct_dpinger_line((string)$name);
    if ($line === null) {
        return null;
    }
    $parts = preg_split('/\s+/', trim($line));
    $loss = end($parts);
    return is_numeric($loss) ? (int)$loss : null;
}

/**
 * The line a gateway's dpinger answers on its control socket ("name average deviation loss").
 *
 * @return ?string null when the socket is absent or nothing answers on it
 */
function wgct_dpinger_line(string $name): ?string {
    $sock = "/var/run/dpinger_{$name}.sock";
    if (!file_exists($sock)) {
        return null;
    }
    $fp = @stream_socket_client("unix://{$sock}", $errno, $errstr, 1);
    if (!$fp) {
        return null;
    }
    fwrite($fp, "\n");
    $line = fgets($fp, 1024);
    fclose($fp);
    return $line === false || $line === '' ? null : $line;
}

/**
 * What a gateway's monitor can tell core's gateway watcher, from the line its dpinger answers (wgct_dpinger_line()):
 * 'data'; 'silent' when the average, deviation and loss are all 0, which core prints as "~" and takes for no data
 * (a monitor just started, or one whose sends fail, as on a link that is down): the watcher records no status
 * for it; 'absent' when no dpinger answers. Pure.
 */
function wgct_monitor_state(?string $line): string {
    if ($line === null) {
        return 'absent';
    }
    $parts = preg_split('/\s+/', trim($line)) ?: [];
    return count($parts) >= 3 && array_slice($parts, -3) === ['0', '0', '0'] ? 'silent' : 'data';
}

/**
 * Live status of every monitored gateway, as the GUI and the groups see it.
 *
 * @return array|null name => status string, null when status is unavailable
 */
function wgct_gateway_status() {
    $json = shell_exec('/usr/local/opnsense/scripts/routes/gateway_status.php');
    $data = is_string($json) ? json_decode($json, true) : null;
    if (!is_array($data)) {
        return null;
    }
    $status = [];
    foreach ($data as $name => $row) {
        $status[$name] = (string)($row['status'] ?? '');
    }
    return $status;
}

/**
 * What is logged when an alarm replay did not answer OK. Pure.
 *
 * @param list<string> $names the gateways the replay named
 * @param string       $reply configd's reply, trimmed
 * @return ?string the line, null for OK
 */
function wgct_replay_failure_line(array $names, string $reply): ?string {
    return $reply === 'OK' ? null
        : 'alarm replay for ' . implode(',', $names) . ' failed: ' . ($reply === '' ? 'no reply' : $reply);
}

/**
 * Replay the gateway alarm OPNsense dropped for our own force_down changes.
 *
 * The step before it, under the gateway lock, tells gateway_watcher to re-read
 * the configuration (wgct_force_down_resync()). The watcher then raises
 * "none -> force_down" (or back) for the gateways we changed and calls the
 * routes.alarm action. That action is
 * `flock -n -E 0 /tmp/filter_reload_gateway.lock rc.routing_configure alarm`:
 * non-blocking, so when it finds the lock still held it silently does nothing,
 * and neither routing nor the filter is rebuilt with the new flag, nor are the
 * gateway's states killed (by core's 20-recover hook; from 27.1 by the filter
 * reload itself).
 *
 * So, lock released: wait until gateway status shows what we wrote, then run
 * the alarm path ourselves, blocking on the lock. It reconfigures routing
 * without restarting monitors, runs the monitor syshooks (state kill) for the
 * named gateways, and rebuilds the filter. Core reads a gateway's flag from
 * the configuration with its status; only where a monitor has no data does it
 * take the watcher's last status instead. A replay that does not answer OK is
 * logged as a warning (wgct_replay_failure_line()); nothing repeats it.
 *
 * @param array  $expected name => bool force_down for every gateway we changed
 * @param string $logTag   the log prefix without brackets
 */
function wgct_replay_alarm(array $expected, string $logTag): void {
    wgct_await_gateway_status($expected, $logTag);
    /*
     * Run it through configd, never exec() from here: PHP opens files without close-on-exec, so anything this
     * process starts inherits its open lock files (the gateway lock, the single-instance lock), and a daemon the
     * reconfigure (re)starts keeps them for as long as it lives, blocking every reconfigure and every later tick.
     * configd starts the action from its own process, which holds neither.
     */
    $names = array_map('strval', array_keys($expected));
    $reply = trim((string)(new OPNsense\Core\Backend())->configdpRun('wgclienttunnels replay_alarm', [implode(',', $names)]));
    $failure = wgct_replay_failure_line($names, $reply);
    if ($failure !== null) {
        logMsg($logTag, $failure, LOG_WARNING);
    }
}

/**
 * Wait, at most 20 s, until gateway status shows the force_down values we wrote, so the alarm replayed next sees
 * them; a status still stale then is logged as a warning and the replay goes ahead.
 *
 * @param array<string, bool> $expected name => force_down for every gateway to replay
 */
function wgct_await_gateway_status(array $expected, string $logTag): void {
    $deadline = time() + 20;
    do {
        $status = wgct_gateway_status() ?? [];
        $pending = [];
        foreach ($expected as $name => $down) {
            if (isset($status[$name]) && (($status[$name] === 'force_down') !== $down)) {
                $pending[] = $name;
            }
        }
        if (empty($pending)) {
            break;
        }
        sleep(1);
    } while (time() < $deadline);
    if (!empty($pending)) {
        logMsg($logTag, 'gateway status still stale for ' . implode(',', $pending) . ' after 20s; replaying alarm anyway', LOG_WARNING);
    }
}

/**
 * Which gateways to replay the routes alarm for once the lock is released: the action's own, plus every gateway whose
 * status changed while the lock was held. Pure.
 *
 * @param list<string>               $ours      gateway names the action wrote
 * @param array<string, string>|null $before    gateway status taken before the lock
 * @param array<string, string>|null $after     gateway status taken after release
 * @param array<string, bool>        $forceDown name => force_down in config now
 * @return array<string, bool> name => expected force_down, sorted by name
 */
function wgct_replay_set(array $ours, ?array $before, ?array $after, array $forceDown): array {
    $set = [];
    foreach ($ours as $name) {
        if (isset($forceDown[$name])) {
            $set[$name] = $forceDown[$name];
        }
    }
    if ($before !== null && $after !== null) {
        foreach ($after as $name => $status) {
            if (isset($forceDown[$name]) && ($before[$name] ?? null) !== $status) {
                $set[(string)$name] = $forceDown[$name];
            }
        }
    }
    ksort($set);
    return $set;
}

/**
 * The mirror's replay set: the force_down
 * changes it applied, as written, plus every gateway whose status changed while it held the gateway
 * lock -- routes.alarm dropped those alarms, and gateway_watcher never raises them again. Pure.
 *
 * @param array<string, bool>        $changes  name => force_down the mirror wrote
 * @param array<string, string>|null $before   gateway status taken before the lock
 * @param array<string, string>|null $after    gateway status taken after release
 * @param array<string, array>       $gateways config rows by name, each with 'force_down'
 * @return array<string, bool> name => expected force_down, sorted by name
 */
function wgct_mirror_replay_set(array $changes, ?array $before, ?array $after, array $gateways): array {
    $forceDown = [];
    foreach ($gateways as $name => $row) {
        $forceDown[(string)$name] = !empty($row['force_down']);
    }
    $set = wgct_replay_set([], $before, $after, $forceDown);
    foreach ($changes as $name => $down) {
        $set[(string)$name] = (bool)$down;
    }
    ksort($set);
    return $set;
}

/**
 * After the mirror released the gateway lock: replay its own changes and any alarm dropped while it
 * held the lock (wgct_mirror_replay_set()).
 *
 * @param array<string, bool>        $changes name => force_down the mirror wrote
 * @param array<string, string>|null $before  gateway status taken before the lock
 */
function wgct_mirror_replay(array $changes, ?array $before, $logTag): void {
    OPNsense\Core\Config::getInstance()->forceReload();
    $set = wgct_mirror_replay_set($changes, $before, wgct_gateway_status(), wgct_collect_config()['gateways']);
    if ($set !== []) {
        wgct_replay_alarm($set, $logTag);
    }
}

/**
 * Loss watermarks for a gateway, normalised. Empty/zero losshigh means the
 * gateway has no loss alarm, so only a fully-dead path counts as down.
 *
 * @param array $row gateway row from wgct_collect_config()
 * @return array [int $lossLow, int $lossHigh]
 */
function wgct_watermarks(array $row) {
    $high = (int)$row['losshigh'];
    if ($high <= 0) {
        $high = 100;
    }
    $low = (int)$row['losslow'];
    if ($low < 0 || $low > $high) {
        $low = $high;
    }
    return [$low, $high];
}

/**
 * How long this gateway's dpinger needs before a healthy reading means
 * anything: its own loss averaging window, unless overridden.
 *
 * @param array    $row      gateway row
 * @param int|null $override --settle=N, or null to use the gateway's own
 * @return int seconds
 */
function wgct_settle_window(array $row, $override) {
    if ($override !== null) {
        return $override;
    }
    $window = (int)$row['time_period'];
    return $window > 0 ? $window : SETTLE_FALLBACK_SECONDS;
}

/**
 * Is this gateway's dpinger old enough for a healthy reading to count?
 *
 * @param array    $row      gateway row
 * @param int|null $age      dpinger socket age in seconds, null when absent
 * @param int|null $override --settle=N
 * @return array [bool $settled, int|null $ageSeconds, int $windowSeconds]
 */
function wgct_settled(array $row, $age, $override) {
    $window = wgct_settle_window($row, $override);
    return [($window === 0) || ($age !== null && $age >= $window), $age, $window];
}

/**
 * Everything the decisions read from config, derived from core.
 * Builds fresh models, so called after Config::lock() it reflects config.xml
 * as it is now.
 *
 * @return array see the file header
 */
function wgct_collect_config() {
    $mdl = new OPNsense\WGClientTunnels\WGClientTunnels();
    $engine = new OPNsense\WGClientTunnels\Engine();
    $core = wgct_core_snapshot();
    $inputs = wgct_mirror_inputs(wgct_derive($core, wgct_managed()));
    $holds = wgct_engine_holds($engine, $core['gateways']);
    $nameByUuid = [];
    foreach ($core['gateways'] as $name => $g) {
        $nameByUuid[$g['uuid']] = (string)$name;
    }
    $held = [];
    foreach ($holds['owned'] as $uuid) {
        if (isset($nameByUuid[$uuid])) {
            $held[] = $nameByUuid[$uuid];
        }
    }
    $foreign = [];
    foreach ($holds['pruned'] as $uuid => $reason) {
        $foreign[$nameByUuid[$uuid] ?? $uuid] = $reason;
    }
    return [
        'enabled' => $mdl->enabled->isEqual('1') && $mdl->health_mirror->isEqual('1'),
        'gateways' => $core['gateways'],
        'underlays' => $inputs['underlays'],
        'pairs' => $inputs['pairs'],
        'held' => $held,
        'foreign' => $foreign,
        'duplicates' => array_map(fn (string $uuid): string => $nameByUuid[$uuid] ?? $uuid, $holds['duplicates']),
        'holds_rows' => $holds['rows'],
        'live_boot' => $holds['live_boot'],
        'previous_boot' => $holds['previous_boot'],
        'boot_unreadable' => $holds['live_boot'] === '',
    ];
}

/**
 * The engine model's hold records resolved against the live boot and boot.json's, for the mirror and
 * the Tunnels view. With no live boot id nothing is decided: no row is owned or pruned, so a reader
 * shows nothing held and the mirror's tick neither takes nor releases a hold.
 *
 * @param \OPNsense\WGClientTunnels\Engine $engine
 * @param array $gateways core snapshot gateways: name => row with uuid and force_down
 * @return array{rows: list<array>, live_boot: string, previous_boot: ?string, owned: list<string>,
 *               pruned: array<string, string>, duplicates: list<string>} rows as stored; uuids otherwise
 */
function wgct_engine_holds(\OPNsense\WGClientTunnels\Engine $engine, array $gateways): array {
    $rows = array_values($engine->holdRows());
    $live = OPNsense\WGClientTunnels\Engine::liveBootId();
    $recorded = wgct_parse_boot_record(wgct_read_state_file(WGCT_BOOT_FILE, WGCT_BOOT_FILE_MAX_BYTES));
    $previous = $recorded !== null && $recorded !== $live ? $recorded : null;
    $out = ['rows' => $rows, 'live_boot' => $live, 'previous_boot' => $previous, 'owned' => [], 'pruned' => [], 'duplicates' => []];
    if ($live === '') {
        return $out;
    }
    $forceDown = [];
    foreach ($gateways as $g) {
        $forceDown[$g['uuid']] = $g['force_down'];
    }
    $deduped = wgct_dedupe_hold_rows($rows, $live, $previous);
    $resolved = wgct_resolve_holds($deduped['rows'], $live, $previous, $forceDown);
    return ['owned' => $resolved['owned'], 'pruned' => $resolved['pruned'], 'duplicates' => $deduped['duplicates']] + $out;
}

/**
 * boot.json's boot id. Pure.
 *
 * @param string|null $json the file's content, null when absent or untrustworthy
 * @return string|null the boot id; null unless the content is exactly {"boot_id": <1-64 lower-case hex>, "at": <int>}
 */
function wgct_parse_boot_record(?string $json): ?string {
    $r = $json !== null ? json_decode($json, true) : null;
    if (!is_array($r) || array_is_list($r) || !wgct_has_exact_keys($r, ['boot_id', 'at']) || !is_int($r['at'])
        || !is_string($r['boot_id']) || preg_match('/^[0-9a-f]{1,64}$/D', $r['boot_id']) !== 1) {
        return null;
    }
    return $r['boot_id'];
}

/**
 * @return string boot.json's content for $bootId at $at. Pure.
 */
function wgct_boot_record_json(string $bootId, int $at): string {
    return (string)json_encode(['boot_id' => $bootId, 'at' => $at]);
}

/**
 * Record the boot the plugin runs under in boot.json: the mirror at the end of a tick, the 3.1.0 migration once it
 * has stamped the carried hold records with it.
 *
 * @return bool whether boot.json names $bootId now
 */
function wgct_record_boot(string $bootId): bool {
    return wgct_record_boot_at(WGCT_BOOT_FILE, $bootId);
}

/**
 * wgct_record_boot() at $path (the self-test's temporary file). The file is written (the trusted-file writer: root,
 * 0600, in a
 * 0700 directory) only when it does not name $bootId already, read through the trusted-file reader: a boot id changes
 * once
 * per boot, and a tick runs four times a minute, so a write each tick would only wear persistent storage.
 *
 * @return bool whether $path names $bootId now
 */
function wgct_record_boot_at(string $path, string $bootId): bool {
    if (wgct_parse_boot_record(wgct_read_state_file($path, WGCT_BOOT_FILE_MAX_BYTES)) === $bootId) {
        return true;
    }
    return wgct_write_file_atomic($path, wgct_boot_record_json($bootId, time()));
}

/**
 * Decide which hold records are ours, by the boot each was taken in. Pure.
 *
 * A record proves a hold only when its boot is one the plugin itself observed:
 *
 *   boot                               gateway force_down   result
 *   the live boot                      1                    owned
 *   the live boot                      0                    pruned 'released' (taken off by hand)
 *   boot.json's previous boot          1                    owned (ours from before the reboot)
 *   boot.json's previous boot          0                    pruned 'released' (as the row above)
 *   any other boot, whatever force_down                     pruned 'foreign' (restored or edited config)
 *
 * A gateway missing from $forceDown reads as not forced down. With no live boot id nothing is owned and
 * every row is foreign. A previous boot equal to the live one is no previous boot. The caller re-stamps
 * every owned row with the live boot id and passes a previous boot only on the first tick after a reboot.
 * A force_down gateway with no row is manual and never reaches this function.
 *
 * @param array<int, array{gateway: string, boot: string, underlay: string, taken_at: int}> $rows
 * @param string $liveBoot     the live kern.boot_id as hex, '' when unreadable
 * @param ?string $previousBoot boot.json's boot id when it names another boot than the live one
 * @param array<string, bool> $forceDown gateway uuid => force_down
 * @return array{owned: list<string>, pruned: array<string, string>} sorted owned uuids; uuid => 'released'|'foreign'
 */
function wgct_resolve_holds(array $rows, string $liveBoot, ?string $previousBoot, array $forceDown): array {
    $owned = [];
    $pruned = [];
    foreach ($rows as $row) {
        $uuid = $row['gateway'];
        $boot = $row['boot'];
        $isLive = $liveBoot !== '' && $boot === $liveBoot;
        $isPrevious = $liveBoot !== '' && $previousBoot !== null && $previousBoot !== ''
            && $previousBoot !== $liveBoot && $boot === $previousBoot;
        if (!$isLive && !$isPrevious) {
            $pruned[$uuid] = 'foreign';
        } elseif (empty($forceDown[$uuid])) {
            $pruned[$uuid] = 'released';
        } else {
            $owned[] = $uuid;
        }
    }
    sort($owned);
    return ['owned' => $owned, 'pruned' => $pruned];
}

/**
 * One hold record per gateway (the engine model's ArrayField has no uniqueness), so no gateway is ever both owned
 * and pruned: of a gateway's rows the first with the live boot is kept, else the first with the previous boot, else
 * the first. Pure.
 *
 * @param list<array{gateway: string, boot: string, underlay: string, taken_at: int}> $rows
 * @return array{rows: list<array>, duplicates: list<string>} the kept rows in their first gateway order; the uuid
 *         of each row dropped
 */
function wgct_dedupe_hold_rows(array $rows, string $liveBoot, ?string $previousBoot): array {
    $rank = function (array $row) use ($liveBoot, $previousBoot): int {
        if ($liveBoot !== '' && $row['boot'] === $liveBoot) {
            return 2;
        }
        return $previousBoot !== null && $previousBoot !== '' && $row['boot'] === $previousBoot ? 1 : 0;
    };
    $kept = [];
    $duplicates = [];
    foreach ($rows as $row) {
        $uuid = $row['gateway'];
        if (!isset($kept[$uuid])) {
            $kept[$uuid] = $row;
        } else {
            $duplicates[] = $uuid;
            if ($rank($row) > $rank($kept[$uuid])) {
                $kept[$uuid] = $row;
            }
        }
    }
    return ['rows' => array_values($kept), 'duplicates' => $duplicates];
}

/**
 * The hold records a commit writes for the planner's held set, or null when config already holds exactly these
 * (in any order). Every gateway held keeps its owned row, re-stamped with the live boot (when it was taken and on
 * which underlay kept), or gets a new row taken now: an IPv4 tunnel's on its WAN, an IPv6 gateway's on the IPv4
 * tunnel it follows; every other row goes: released by the planner, released by hand, foreign, or a
 * second row for one gateway. With no live boot id nothing is written, not even a prune. Pure.
 *
 * @param array               $config    wgct_collect_config() (gateways, underlays, pairs, holds_rows, previous_boot)
 * @param array<string, true> $heldNames the planner's held set
 * @param string              $liveBoot  the live kern.boot_id
 * @param int                 $now       the time a new hold is taken
 * @return list<array{gateway: string, boot: string, underlay: string, taken_at: int}>|null sorted by gateway
 */
function wgct_hold_rows_next(array $config, array $heldNames, string $liveBoot, int $now): ?array {
    if ($liveBoot === '') {
        return null;
    }
    $rows = wgct_dedupe_hold_rows($config['holds_rows'], $liveBoot, $config['previous_boot'])['rows'];
    $forceDown = [];
    foreach ($config['gateways'] as $g) {
        $forceDown[$g['uuid']] = $g['force_down'];
    }
    $owned = array_flip(wgct_resolve_holds($rows, $liveBoot, $config['previous_boot'], $forceDown)['owned']);
    /* only an owned row carries over; a hold taken on a gateway with a pruned row is a new hold */
    $prior = [];
    foreach ($rows as $row) {
        if (isset($owned[$row['gateway']])) {
            $prior[$row['gateway']] = $row;
        }
    }
    $follows = array_flip($config['pairs']);
    $next = [];
    foreach (array_keys($heldNames) as $name) {
        $uuid = $config['gateways'][$name]['uuid'] ?? null;
        if ($uuid === null) {
            continue;
        }
        $underlay = (string)($config['underlays'][$name] ?? $follows[$name] ?? '');
        $next[] = [
            'gateway' => $uuid,
            'boot' => $liveBoot,
            'underlay' => $prior[$uuid]['underlay'] ?? (wgct_valid_gateway_name($underlay) ? $underlay : ''),
            'taken_at' => $prior[$uuid]['taken_at'] ?? $now,
        ];
    }
    $byGateway = fn (array $a, array $b): int => [$a['gateway'], $a['boot']] <=> [$b['gateway'], $b['boot']];
    usort($next, $byGateway);
    $stored = $config['holds_rows'];
    usort($stored, $byGateway);
    return $next === $stored ? null : $next;
}

/**
 * The log line of each hold record a commit pruned, saying why the row went (released, foreign or duplicate). Pure.
 *
 * @param array $config wgct_collect_config() (foreign, duplicates) made under the commit's lock
 * @return list<string>
 */
function wgct_hold_prune_lines(array $config): array {
    $lines = [];
    foreach ($config['foreign'] as $name => $reason) {
        $lines[] = $reason === 'released'
            ? "{$name}: released elsewhere; forgotten"
            : "hold record for {$name} from another boot or box; not ours, left alone";
    }
    foreach ($config['duplicates'] as $name) {
        $lines[] = "{$name}: a second hold record for the same gateway; forgotten";
    }
    return $lines;
}

/**
 * What a save of hold records alone logs: the gateways whose record was re-stamped with the live boot, recorded,
 * rewritten or removed, by name. Such a save changes no gateway and takes no configuration history entry, so this
 * line is its trace; wgct_hold_prune_lines() says why a record went. Pure.
 *
 * @param list<array{gateway: string, boot: string, underlay: string, taken_at: int}> $before the records as stored
 * @param list<array{gateway: string, boot: string, underlay: string, taken_at: int}> $after  the records as written
 * @param array<string, array> $gateways wgct_collect_config()'s gateway rows by name, each with its uuid
 * @return string
 */
function wgct_hold_save_line(array $before, array $after, array $gateways): string {
    $names = [];
    foreach ($gateways as $name => $g) {
        $names[$g['uuid']] = (string)$name;
    }
    $stored = [];
    foreach ($before as $row) {
        $stored[$row['gateway']][] = $row;
    }
    $written = [];
    foreach ($after as $row) {
        $written[$row['gateway']] = $row;
    }
    $what = ['re-stamped for this boot' => [], 'recorded' => [], 'rewritten' => [], 'second record removed' => [], 'removed' => []];
    foreach ($written as $uuid => $row) {
        $name = $names[$uuid] ?? (string)$uuid;
        $had = $stored[$uuid] ?? [];
        if ($had === []) {
            $what['recorded'][] = $name;
            continue;
        }
        if (!in_array($row, $had, true)) {
            $what[in_array($row['boot'], array_column($had, 'boot'), true) ? 'rewritten' : 're-stamped for this boot'][] = $name;
        }
        if (count($had) > 1) {
            $what['second record removed'][] = $name;
        }
    }
    foreach (array_keys(array_diff_key($stored, $written)) as $uuid) {
        $what['removed'][] = $names[$uuid] ?? (string)$uuid;
    }
    $parts = [];
    foreach ($what as $label => $list) {
        if ($list !== []) {
            sort($list);
            $parts[] = $label . ': ' . implode(', ', $list);
        }
    }
    return 'hold records saved' . ($parts === [] ? '' : ': ' . implode('; ', $parts));
}

/**
 * Write the hold records for the planner's held set into the engine model when they differ from config. Call
 * only inside wgct_locked_commit(), with $config from a collection made under that lock. With no live boot id
 * nothing is written.
 *
 * @param array  $heldNames name => true
 * @param array  $config    wgct_collect_config() made under the lock
 * @param string $liveBoot  the live kern.boot_id
 * @return list<array{gateway: string, boot: string, underlay: string, taken_at: int}>|null the records the model was
 *         serialized with (the caller must save), null when they are the stored ones and nothing was written
 */
function wgct_commit_held(array $heldNames, array $config, string $liveBoot): ?array {
    $rows = wgct_hold_rows_next($config, $heldNames, $liveBoot, time());
    if ($rows === null) {
        return null;
    }
    $engine = new OPNsense\WGClientTunnels\Engine();
    $engine->setHolds($rows);
    $engine->serializeToConfig();
    return $rows;
}

/**
 * What a package removal does with the hold records. The gateway of every owned record is
 * released, except an IPv6 gateway pass 2 holds: that one is released only when pass 2, evaluated now on the live
 * readings, would bring it up (its IPv4 tunnel not forced down and reading healthy, wgct_ipv6_decide()). Otherwise
 * it stays forced down and its record is kept: released then, it would be eligible while its
 * tunnel is dead, and with monitoring off for good. No readings, or no managed tunnel it follows, keep it too.
 * Every other record is forgotten with its gateway untouched. With no live boot id no record can be shown to be
 * ours: nothing is released, kept or forgotten, so every gateway stays as it is and the records stay
 * for a human to judge. Pure.
 *
 * @param list<array{gateway: string, boot: string, underlay: string, taken_at: int}> $rows the records as stored
 * @param string                $liveBoot     the live kern.boot_id as hex, '' when unreadable
 * @param ?string               $previousBoot boot.json's boot id when it names another boot than the live one
 * @param array<string, array>  $gateways     core snapshot gateways by name: uuid, ipprotocol, force_down and the
 *                                            loss watermarks and time_period pass 2 reads
 * @param array<string, string> $pairs        IPv4 tunnel gateway name => its IPv6 gateway name (wgct_mirror_inputs())
 * @param ?array                $readings     dpinger readings (wgct_collect_dpinger()), null when unavailable
 * @return array{release: list<string>, prune: list<string>, keep: list<string>} sorted gateway uuids: those to set
 *         force_down=0, those whose record goes without a write to the gateway, and the IPv6 gateways left forced
 *         down with their record; each gateway in one list at most
 */
function wgct_release_plan(array $rows, string $liveBoot, ?string $previousBoot, array $gateways, array $pairs, ?array $readings): array {
    if ($liveBoot === '') {
        return ['release' => [], 'prune' => [], 'keep' => []];
    }
    $forceDown = [];
    $names = [];
    foreach ($gateways as $name => $g) {
        $forceDown[$g['uuid']] = $g['force_down'];
        $names[$g['uuid']] = (string)$name;
    }
    $deduped = wgct_dedupe_hold_rows($rows, $liveBoot, $previousBoot)['rows'];
    $resolved = wgct_resolve_holds($deduped, $liveBoot, $previousBoot, $forceDown);
    $follows = array_flip($pairs);
    $release = [];
    $keep = [];
    /* an owned record's gateway is forced down, so it exists */
    foreach ($resolved['owned'] as $uuid) {
        $name = $names[$uuid];
        if ($gateways[$name]['ipprotocol'] !== 'inet6') {
            $release[] = $uuid;
            continue;
        }
        $ipv4Name = $follows[$name] ?? null;
        $ipv4 = $ipv4Name !== null ? ($gateways[$ipv4Name] ?? null) : null;
        $up = $readings !== null && $ipv4 !== null
            && !wgct_ipv6_decide($ipv4Name, $ipv4, $ipv4['force_down'], true, $readings, null)['down'];
        if ($up) {
            $release[] = $uuid;
        } else {
            $keep[] = $uuid;
        }
    }
    $prune = array_map('strval', array_keys($resolved['pruned']));
    sort($prune);
    return ['release' => $release, 'prune' => $prune, 'keep' => $keep];
}

/**
 * Everything the decisions read from the running system. Runs
 * gateway_status.php as a subprocess. Config::lock() only holds a shared lock
 * after its reload, so a plain reader would still succeed while this process
 * holds it -- the hazard is starting or waiting on anything that may itself
 * write config: it would wait for exclusive access while this process waits
 * for it to finish. So this must never be called while holding
 * Config::lock(); simplest is to call it only outside lock()/unlock().
 *
 * @return array see the file header
 */
function wgct_collect_live() {
    return ['status' => wgct_gateway_status(), 'since_change' => wgct_since_change()] + wgct_collect_dpinger();
}

/**
 * The dpinger readings pass 2 decides from, read from each running dpinger's control socket: no subprocess, no
 * config and no configd, so the package removal reads them too. Called outside
 * Config::lock(), as wgct_collect_live() is.
 *
 * @return array{loss: array<string, ?int>, sock_age: array<string, ?int>} by gateway name
 */
function wgct_collect_dpinger(): array {
    $loss = [];
    $age = [];
    foreach (glob('/var/run/dpinger_*.sock') ?: [] as $sock) {
        $name = substr(basename($sock, '.sock'), strlen('dpinger_'));
        $loss[$name] = wgct_read_loss($name);
        $age[$name] = wgct_socket_age($sock);
    }
    return ['loss' => $loss, 'sock_age' => $age];
}

/**
 * Decide every force_down change for one tick. Pure: reads only its arguments.
 *
 * @param array    $config         wgct_collect_config()
 * @param array    $live           wgct_collect_live()
 * @param array    $held           name => true, the gateways the mirror holds down: IPv4 tunnels (pass 1) and
 *                                 their IPv6 gateways (pass 2)
 * @param int|null $settleOverride --settle=N
 * @return array ['changes' => name => bool force_down, 'held' => name => true,
 *                'held_changed' => bool, 'report' => string[], 'log' => string[]]
 */
function wgct_plan(array $config, array $live, array $held, $settleOverride) {
    $gws = $config['gateways'];
    $forced = [];               // force_down as it stands after the decisions so far
    foreach ($gws as $name => $row) {
        $forced[$name] = $row['force_down'];
    }
    $changes = [];
    $report = [];
    $log = [];
    $heldChanged = false;

    /* ---- pass 1: underlay ---- */
    if (!empty($config['boot_unreadable'])) {
        /* Without the live boot id a new hold could not be recorded and no record can be shown to be ours: neither take
         * nor release a hold this tick. The tick logs this once per state. */
        $report[] = 'underlay: kern.boot_id unreadable, pass skipped';
    } elseif ($live['status'] === null) {
        /* Without status every WAN would read absent and every tunnel would be
         * forced down on a transient read failure. Skip the pass this tick. */
        $log[] = 'gateway status unavailable; underlay pass skipped this tick';
        $report[] = 'underlay: gateway status unavailable, pass skipped';
    } else {
        foreach ($config['underlays'] as $tunnelName => $wanName) {
            $tunnel = $gws[$tunnelName] ?? null;
            if ($tunnel === null || $tunnel['disabled']) {
                continue;
            }
            $wanGw = $gws[$wanName] ?? null;
            /* a gateway with monitoring disabled has no dpinger socket and core reports it
             * 'none' or 'force_down', never down: its reading is settled as it stands */
            [$wanSettled, $wanAge, $wanWindow] = $wanGw === null || !empty($wanGw['monitor_disable'])
                ? [true, null, 0]
                : wgct_settled($wanGw, wgct_reading_age($live, $wanName), $settleOverride);
            $wan = [
                'disabled' => $wanGw === null || $wanGw['disabled'],
                'force_down' => $wanGw !== null && $wanGw['force_down'],
                'status' => $live['status'][$wanName] ?? null,
                'settled' => $wanSettled,
            ];
            $isHeld = isset($held[$tunnelName]);
            $manual = $tunnel['force_down'] && !$isHeld;
            $down = wgct_decide_underlay($wan, $isHeld);

            $wanDesc = $wan['disabled'] ? 'disabled' : ($wan['force_down'] ? 'force_down'
                : ($wan['status'] ?? 'absent') . ($wanSettled ? '' : " settling {$wanAge}/{$wanWindow}s"));
            $report[] = sprintf(
                'underlay %-18s on %-12s WAN %-24s -> %s',
                $tunnelName,
                $wanName,
                $wanDesc,
                $manual ? 'manual force_down, left alone' : ($down ? 'held down' : 'up')
            );
            if ($manual) {
                continue;
            }
            if ($down && !$isHeld) {
                $held[$tunnelName] = true;
                $heldChanged = true;
                $forced[$tunnelName] = true;
                $changes[$tunnelName] = true;
                $log[] = "{$tunnelName}: force_down (underlay {$wanName} {$wanDesc})";
            } elseif (!$down && $isHeld) {
                unset($held[$tunnelName]);
                $heldChanged = true;
                $forced[$tunnelName] = false;
                $changes[$tunnelName] = false;
                $log[] = "{$tunnelName}: online (underlay {$wanName} {$wanDesc})";
            }
        }
        /* forget tunnels that no longer exist */
        foreach (array_keys($held) as $name) {
            if (!isset($gws[$name])) {
                unset($held[$name]);
                $heldChanged = true;
            }
        }
    }

    /* ---- pass 2: IPv6 follows its own IPv4 tunnel ---- */
    if (!empty($config['boot_unreadable'])) {
        /* as pass 1: no hold is taken or released without the live boot id */
        $report[] = 'ipv6: kern.boot_id unreadable, pass skipped';
    } else {
        foreach ($config['pairs'] as $ipv4Name => $ipv6Name) {
            $ipv4 = $gws[$ipv4Name] ?? null;
            $gw6 = $gws[$ipv6Name] ?? null;
            /*
             * A disabled gateway is already out of the default-gateway election and out
             * of every gateway group, so force_down would not change its effect, and
             * writing it would reconfigure routing for nothing. Leave it alone.
             */
            if ($ipv4 === null || $gw6 === null || $gw6['disabled']) {
                continue;
            }
            /* a force_down no record of this pass explains is a person's: left alone, as pass 1 does */
            $isHeld = isset($held[$ipv6Name]);
            $manual = $gw6['force_down'] && !$isHeld;
            $currentDown = $forced[$ipv6Name];
            $d = wgct_ipv6_decide($ipv4Name, $ipv4, $forced[$ipv4Name], $currentDown, $live, $settleOverride);
            $lossStr = $d['loss'] === null ? 'no-data' : "{$d['loss']}% loss";
            $reading = sprintf('%s; %s %s%s', $d['why'], $ipv4Name, $lossStr, $d['settled'] ? '' : "; settling {$d['age']}/{$d['window']}s");
            $report[] = $manual
                ? sprintf('ipv6     %-22s force_down 1 -> manual force_down, left alone  (%s)', $ipv6Name, $reading)
                : sprintf('ipv6     %-22s force_down %s -> %s  (%s)', $ipv6Name, $currentDown ? '1' : '0', $d['down'] ? '1' : '0', $reading);
            if ($manual || $d['down'] === $isHeld) {
                continue;
            }
            if ($d['down']) {
                $held[$ipv6Name] = true;
            } else {
                unset($held[$ipv6Name]);
            }
            $heldChanged = true;
            $forced[$ipv6Name] = $d['down'];
            $changes[$ipv6Name] = $d['down'];
            $log[] = sprintf(
                '%s: %s (%s; %s %s; watermarks %d/%d%s)',
                $ipv6Name,
                $d['down'] ? 'force_down' : 'online',
                $d['why'],
                $ipv4Name,
                $lossStr,
                $d['low'],
                $d['high'],
                $d['settled'] ? '' : "; dpinger settling {$d['age']}/{$d['window']}s"
            );
        }
    }

    return [
        'changes' => $changes,
        'held' => $held,
        'held_changed' => $heldChanged,
        'report' => $report,
        'log' => $log,
    ];
}

/**
 * Write planned force_down values into a Gateways model.
 *
 * @param \OPNsense\Routing\Gateways $mdl     freshly built after Config::lock()
 * @param array                      $changes name => bool force_down
 */
function wgct_apply_changes($mdl, array $changes) {
    foreach ($mdl->gateway_item->iterateItems() as $gw) {
        $name = $gw->name->getValue();
        if (array_key_exists($name, $changes)) {
            $gw->force_down = $changes[$name] ? '1' : '0';
        }
    }
}

/**
 * The only way the mirror writes config. Config::lock() re-reads config.xml, so
 * $mutate builds its models from what is on disk now, never from a snapshot
 * loaded before a concurrent GUI save. lock() only holds a shared lock after
 * that reload, so a plain reader would still succeed inside $mutate -- the
 * real hazard is a writer (a configd action, another script's lock()/save(),
 * plugins_configure): it would wait for exclusive access while this process
 * waits for it to finish. Never start or wait on anything that may write
 * config inside $mutate; simplest is to start or wait on nothing at all.
 * No read-only guard (throwReadOnly()) here: a user's save reaches this only
 * from an API action that has already called it (Create and Edit in-process,
 * the rest through configd); cron, configd and the package scripts run as
 * root with no user session.
 *
 * @param callable $mutate builds models, changes and serializes them; returns an
 *                         array whose 'save' key says whether to save
 * @param string|null $description the config-history text of the save (null: core's default)
 * @param bool $history whether the save takes a configuration history entry, as Config::save() makes one: the
 *                      history file, the audit line and the configuration-change event that runs the config
 *                      syshooks. A save made for a person takes one. The mirror's own saves take none: a hold or a
 *                      release is in the mirror's log, and reaches the history inside the next writer's file.
 * @return array whatever $mutate returned
 */
function wgct_locked_commit(callable $mutate, ?string $description = null, bool $history = true) {
    $cfg = Config::getInstance();
    $cfg->lock();
    try {
        $result = $mutate();
        if (!empty($result['save'])) {
            $cfg->save($description !== null ? ['description' => $description] : null, $history);
        }
        return $result;
    } finally {
        $cfg->unlock();
    }
}

/**
 * Run the decision self-tests. No config, no sockets, no processes.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_selftest() {
    $fail = 0;
    $total = 0;

    /* ---- wgct_decide_down / wgct_decide_underlay ---- */
    $cases = [
        // description, lossVal, high, low, currentDown, settled, expectedDown
        ['no data => down',              null, 20,  10,  false, true,  true],
        ['no data => down (was up)',     null, 20,  10,  true,  true,  true],
        ['0% => up',                     0,    20,  10,  false, true,  false],
        ['at low (10) => up',            10,   20,  10,  true,  true,  false],
        ['below low, was down => up',    5,    20,  10,  true,  true,  false],
        ['in band (15), was up => up',   15,   20,  10,  false, true,  false],
        ['in band (15), was down => dn', 15,   20,  10,  true,  true,  true],
        ['at high (20) => down',         20,   20,  10,  false, true,  true],
        ['above high (30) => down',      30,   20,  10,  false, true,  true],
        ['no threshold: 50% => up',      50,   100, 100, false, true,  false],
        ['no threshold: 100% => down',   100,  100, 100, false, true,  true],
        // Settle guard: a fresh dpinger's reading decides nothing, either way (it reads
        // 0% or 100% before it has samples); the previous decision stands.
        ['unsettled 0%, was down => dn',      0,    20,  10,  true,  false, true],
        ['unsettled 0%, was up => up',        0,    20,  10,  false, false, false],
        ['unsettled 100%, was up => up',      100,  20,  10,  false, false, false],
        ['unsettled 100%, was down => dn',    100,  20,  10,  true,  false, true],
        ['unsettled no data, was up => up',   null, 20,  10,  false, false, false],
        ['unsettled no data, was down => dn', null, 20,  10,  true,  false, true],
        ['unsettled in band => hold',         15,   20,  10,  true,  false, true],
    ];
    $up = ['disabled' => false, 'force_down' => false, 'status' => 'none', 'settled' => true];
    $underlayCases = [
        // description, wan, held, expectedDown
        ['WAN up, settled => up',              $up, false, false],
        ['WAN up, settled, was held => up',    $up, true,  false],
        ['WAN delay only => up',               ['status' => 'delay'] + $up, false, false],
        ['WAN disabled => down',               ['disabled' => true] + $up, false, true],
        ['WAN force_down => down',             ['force_down' => true] + $up, false, true],
        ['WAN absent from status => down',     ['status' => null] + $up, false, true],
        ['WAN down => down',                   ['status' => 'down'] + $up, false, true],
        ['WAN loss => down',                   ['status' => 'loss'] + $up, false, true],
        ['WAN delay+loss => down',             ['status' => 'delay+loss'] + $up, false, true],
        ['WAN up, unsettled, held => hold',    ['settled' => false] + $up, true,  true],
        ['WAN up, unsettled, not held => up',  ['settled' => false] + $up, false, false],
        // a fresh dpinger reads down before it has samples: the previous decision stands
        ['WAN down, unsettled, not held => up',        ['status' => 'down', 'settled' => false] + $up, false, false],
        ['WAN down, unsettled, held => hold',          ['status' => 'down', 'settled' => false] + $up, true,  true],
        ['WAN loss, unsettled, not held => up',        ['status' => 'loss', 'settled' => false] + $up, false, false],
        ['WAN absent, unsettled, not held => up',      ['status' => null, 'settled' => false] + $up, false, false],
        // configuration is not a reading: it acts at once, settled or not
        ['WAN disabled, unsettled => down',            ['disabled' => true, 'settled' => false] + $up, false, true],
        ['WAN force_down, unsettled => down',          ['force_down' => true, 'settled' => false] + $up, false, true],
        ['WAN status force_down, unsettled => down',   ['status' => 'force_down', 'settled' => false] + $up, false, true],
    ];
    foreach ($cases as $c) {
        [$desc, $lv, $hi, $lo, $cur, $settled, $exp] = $c;
        $got = wgct_decide_down($lv, $hi, $lo, $cur, $settled);
        $fail += $got === $exp ? 0 : 1;
        $total++;
        printf("[%s] ipv6: %s\n", $got === $exp ? 'PASS' : 'FAIL', $desc);
    }
    foreach ($underlayCases as $c) {
        [$desc, $wan, $held, $exp] = $c;
        $got = wgct_decide_underlay($wan, $held);
        $fail += $got === $exp ? 0 : 1;
        $total++;
        printf("[%s] underlay: %s\n", $got === $exp ? 'PASS' : 'FAIL', $desc);
    }

    /* ---- wgct_plan over synthetic snapshots ---- */
    $row = function (array $o = []) {
        return $o + [
            'uuid' => 'u', 'ipprotocol' => 'inet', 'interface' => 'optX',
            'disabled' => false, 'force_down' => false,
            'losshigh' => '20', 'losslow' => '10', 'time_period' => '60',
        ];
    };
    $config = function (array $gwOverrides = []) use ($row) {
        $gws = [
            'WAN_A' => $row(),
            'tun_a' => $row(),
            'tun_a-ipv6' => $row(['ipprotocol' => 'inet6']),
        ];
        foreach ($gwOverrides as $name => $o) {
            $gws[$name] = $row($o + $gws[$name]);
        }
        return [
            'enabled' => true,
            'gateways' => $gws,
            'underlays' => ['tun_a' => 'WAN_A'],
            'pairs' => ['tun_a' => 'tun_a-ipv6'],
        ];
    };
    $live = function (array $o = []) {
        return $o + [
            'status' => ['WAN_A' => 'none', 'tun_a' => 'none'],
            'loss' => ['WAN_A' => 0, 'tun_a' => 0],
            'sock_age' => ['WAN_A' => 600, 'tun_a' => 600],
        ];
    };
    $planCases = [
        // description, config, live, held (names), expected changes, expected held (names)
        ['healthy => no change',
            $config(), $live(), [], [], []],
        ['WAN down => tunnel held, IPv6 follows',
            $config(), $live(['status' => ['WAN_A' => 'down', 'tun_a' => 'none']]), [],
            ['tun_a' => true, 'tun_a-ipv6' => true], ['tun_a', 'tun_a-ipv6']],
        ['WAN back, settled => release tunnel and IPv6',
            $config(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]),
            $live(), ['tun_a', 'tun_a-ipv6'],
            ['tun_a' => false, 'tun_a-ipv6' => false], []],
        ['WAN back, every monitor long settled, 15 s after the mirror\'s own last change => keep holding',
            $config(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]),
            $live(['since_change' => 15]), ['tun_a', 'tun_a-ipv6'],
            [], ['tun_a', 'tun_a-ipv6']],
        ['the same once the WAN\'s window (60 s) has passed since that change => release tunnel and IPv6',
            $config(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]),
            $live(['since_change' => 60]), ['tun_a', 'tun_a-ipv6'],
            ['tun_a' => false, 'tun_a-ipv6' => false], []],
        ['WAN reading loss 15 s after the mirror released its tunnel => not held again yet',
            $config(), $live(['status' => ['WAN_A' => 'loss', 'tun_a' => 'none'], 'since_change' => 15]), [],
            [], []],
        ['the same 60 s after => held',
            $config(), $live(['status' => ['WAN_A' => 'loss', 'tun_a' => 'none'], 'since_change' => 60]), [],
            ['tun_a' => true, 'tun_a-ipv6' => true], ['tun_a', 'tun_a-ipv6']],
        ['a WAN forced down in configuration holds its tunnel at once, 1 s after the mirror\'s last change',
            $config(['WAN_A' => ['force_down' => true]]), $live(['since_change' => 1]), [],
            ['tun_a' => true, 'tun_a-ipv6' => true], ['tun_a', 'tun_a-ipv6']],
        ['IPv4 tunnel reading 100% loss 15 s after the mirror\'s last change => IPv6 not held yet',
            $config(), $live(['loss' => ['WAN_A' => 0, 'tun_a' => 100], 'since_change' => 15]), [],
            [], []],
        ['the same 60 s after => IPv6 held',
            $config(), $live(['loss' => ['WAN_A' => 0, 'tun_a' => 100], 'since_change' => 60]), [],
            ['tun_a-ipv6' => true], ['tun_a-ipv6']],
        ['WAN back, unsettled => keep holding',
            $config(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]),
            $live(['sock_age' => ['WAN_A' => 5, 'tun_a' => 600]]), ['tun_a', 'tun_a-ipv6'],
            [], ['tun_a', 'tun_a-ipv6']],
        ['manual force_down on tunnel => left alone, IPv6 follows it',
            $config(['tun_a' => ['force_down' => true]]),
            $live(['status' => ['WAN_A' => 'down', 'tun_a' => 'none']]), [],
            ['tun_a-ipv6' => true], ['tun_a-ipv6']],
        ['status unavailable => pass 1 skipped, pass 2 still runs',
            $config(), $live(['status' => null, 'loss' => ['tun_a' => 30]]), ['tun_a'],
            ['tun_a-ipv6' => true], ['tun_a', 'tun_a-ipv6']],
        ['held gateway that no longer exists => forgotten',
            $config(), $live(), ['gone'], [], []],
        ['disabled IPv6 gateway => untouched',
            $config(['tun_a-ipv6' => ['disabled' => true]]),
            $live(['loss' => ['tun_a' => 100]]), [], [], []],
        ['IPv4 loss in band, IPv6 held down => hold',
            $config(['tun_a-ipv6' => ['force_down' => true]]),
            $live(['loss' => ['tun_a' => 15]]), ['tun_a-ipv6'], [], ['tun_a-ipv6']],
        ['no dpinger data for IPv4, settled socket => IPv6 down',
            $config(), $live(['loss' => []]), [],
            ['tun_a-ipv6' => true], ['tun_a-ipv6']],
        ['no dpinger socket for IPv4 (restarting) => IPv6 unchanged',
            $config(), $live(['loss' => [], 'sock_age' => ['WAN_A' => 600]]), [],
            [], []],
        /* a gateway Apply restarts every dpinger: a fresh monitor's first reading must not force a healthy WAN's
         * tunnels down */
        ['every dpinger just restarted, WAN reads down => nothing changes',
            $config(), $live(['status' => ['WAN_A' => 'down', 'tun_a' => 'down'], 'loss' => ['WAN_A' => 100, 'tun_a' => 100],
                              'sock_age' => ['WAN_A' => 0, 'tun_a' => 0]]), [],
            [], []],
        ['every dpinger just restarted, tunnel held, WAN reads up => still held',
            $config(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]),
            $live(['sock_age' => ['WAN_A' => 0, 'tun_a' => 0]]), ['tun_a', 'tun_a-ipv6'],
            [], ['tun_a', 'tun_a-ipv6']],
        ['WAN forced down in config while every dpinger restarts => tunnel held at once, IPv6 follows',
            $config(['WAN_A' => ['force_down' => true]]),
            $live(['status' => ['WAN_A' => 'force_down', 'tun_a' => 'down'], 'sock_age' => ['WAN_A' => 0, 'tun_a' => 0]]), [],
            ['tun_a' => true, 'tun_a-ipv6' => true], ['tun_a', 'tun_a-ipv6']],
        ['WAN still down once settled => tunnel held',
            $config(), $live(['status' => ['WAN_A' => 'down', 'tun_a' => 'none'], 'sock_age' => ['WAN_A' => 60, 'tun_a' => 600]]), [],
            ['tun_a' => true, 'tun_a-ipv6' => true], ['tun_a', 'tun_a-ipv6']],
        ['unmonitored WAN back up (no dpinger socket) => release tunnel and IPv6',
            $config(['WAN_A' => ['monitor_disable' => true], 'tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]),
            $live(['sock_age' => ['tun_a' => 600]]), ['tun_a', 'tun_a-ipv6'],
            ['tun_a' => false, 'tun_a-ipv6' => false], []],
        ['unmonitored WAN absent from status => keep holding',
            $config(['WAN_A' => ['monitor_disable' => true], 'tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]),
            $live(['status' => ['tun_a' => 'none'], 'sock_age' => ['tun_a' => 600]]), ['tun_a', 'tun_a-ipv6'],
            [], ['tun_a', 'tun_a-ipv6']],
        ['monitored WAN with no socket yet => keep holding (unchanged)',
            $config(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]),
            $live(['sock_age' => ['tun_a' => 600]]), ['tun_a', 'tun_a-ipv6'],
            [], ['tun_a', 'tun_a-ipv6']],
        ['monitored IPv6 gateway reading 100% loss while its IPv4 tunnel is healthy => pass 2 leaves it (core owns its own status)',
            $config(['tun_a-ipv6' => ['monitor_disable' => false]]),
            $live(['status' => ['WAN_A' => 'none', 'tun_a' => 'none', 'tun_a-ipv6' => 'down'],
                   'loss' => ['WAN_A' => 0, 'tun_a' => 0, 'tun_a-ipv6' => 100],
                   'sock_age' => ['WAN_A' => 600, 'tun_a' => 600, 'tun_a-ipv6' => 600]]), [],
            [], []],
    ];
    foreach ($planCases as $c) {
        [$desc, $cfg, $lv, $heldNames, $expChanges, $expHeld] = $c;
        $plan = wgct_plan($cfg, $lv, array_fill_keys($heldNames, true), null);
        $gotChanges = $plan['changes'];
        ksort($gotChanges);
        ksort($expChanges);
        $gotHeld = array_keys($plan['held']);
        sort($gotHeld);
        sort($expHeld);
        $ok = $gotChanges === $expChanges && $gotHeld === $expHeld;
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] plan: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
        if (!$ok) {
            printf("       changes %s held %s\n", json_encode($gotChanges), json_encode($gotHeld));
        }
    }
    $ages = ['sock_age' => ['WAN_A' => 600, 'tun_a' => 20]];
    $ok = wgct_reading_age($ages, 'WAN_A') === 600 && wgct_reading_age($ages + ['since_change' => null], 'WAN_A') === 600
        && wgct_reading_age($ages + ['since_change' => 45], 'WAN_A') === 45
        && wgct_reading_age($ages + ['since_change' => 45], 'tun_a') === 20
        && wgct_reading_age($ages + ['since_change' => 45], 'absent') === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] plan: a reading's age is its dpinger's, capped by the time since the mirror's last change; none without a socket\n", $ok ? 'PASS' : 'FAIL');
    /* a directory that does not exist yet, inside a fixture: recording the change makes it */
    $changeDir = wgct_selftest_dir('mirror-changed') . '/run';
    $changeFile = "{$changeDir}/mirror.changed";
    $ok = wgct_since_change($changeFile, 5000) === null && wgct_record_change($changeFile, 5000)
        && wgct_since_change($changeFile, 5000) === 0 && wgct_since_change($changeFile, 5042) === 42
        && wgct_since_change($changeFile, 4999) === null
        && (fileperms($changeFile) & 0777) === 0600 && (fileperms($changeDir) & 0777) === 0700
        && file_put_contents($changeFile, "soon\n") !== false && wgct_since_change($changeFile, 5042) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] plan: the mirror's last change is recorded as monotonic seconds in a 0600 file, read back as the seconds since; no record, a later one or other text is none\n", $ok ? 'PASS' : 'FAIL');
    $unavailable = wgct_plan($config(), $live(['status' => null]), [], null);
    $ok = in_array('gateway status unavailable; underlay pass skipped this tick', $unavailable['log'], true)
        && in_array('underlay: gateway status unavailable, pass skipped', $unavailable['report'], true);
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] plan: status unavailable is logged and reported\n", $ok ? 'PASS' : 'FAIL');

    $rows = [
        'WAN_A' => ['force_down' => false], 'WAN_B' => ['force_down' => false],
        'tun_a' => ['force_down' => true], 'tun_b' => ['force_down' => false],
    ];
    $ok = wgct_mirror_replay_set(['tun_a' => true], ['WAN_A' => 'none', 'WAN_B' => 'none', 'tun_a' => 'none'],
            ['WAN_A' => 'down', 'WAN_B' => 'none', 'tun_a' => 'force_down'], $rows)
        === ['WAN_A' => false, 'tun_a' => true];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] replay: a gateway whose status changed while the mirror held the lock is replayed with its own changes\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_mirror_replay_set(['tun_a' => true], ['WAN_A' => 'none', 'tun_a' => 'none'],
            ['WAN_A' => 'none', 'tun_a' => 'force_down'], $rows) === ['tun_a' => true];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] replay: with nothing else changed, only the mirror's own changes are replayed\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_mirror_replay_set(['tun_b' => false, 'tun_a' => true], null, ['WAN_A' => 'down'], $rows)
        === ['tun_a' => true, 'tun_b' => false];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] replay: without a before-status the mirror's own changes are still replayed, as written\n", $ok ? 'PASS' : 'FAIL');

    $skipCases = [
        ['not skipped, no marker: nothing logged, no marker', false, false, null, 'keep'],
        ['skipped, no marker: the skip is logged and the marker written', true, false, 'skip', 'write'],
        ['skipped, marker present: still skipped, nothing logged', true, true, null, 'keep'],
        ['not skipped, marker present: resumed is logged and the marker removed', false, true, 'resume', 'remove'],
    ];
    foreach ($skipCases as [$label, $skipped, $marker, $log, $action]) {
        $ok = wgct_skip_log_plan($skipped, $marker) === ['log' => $log, 'marker' => $action];
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] skip log plan: %s\n", $ok ? 'PASS' : 'FAIL', $label);
    }

    /* ---- wgct_resolve_holds: who owns a hold record ---- */
    $live1 = 'a1b2c3d4e5f60718';
    $prev1 = '0123456789abcdef';
    $other = 'fedcba9876543210';
    $uA = '11111111-1111-4111-8111-111111111111';
    $uB = '22222222-2222-4222-8222-222222222222';
    $uC = '33333333-3333-4333-8333-333333333333';
    $hold = function (string $uuid, string $boot) {
        return ['gateway' => $uuid, 'boot' => $boot, 'underlay' => 'WAN_A', 'taken_at' => 1760000000];
    };
    $holdCases = [
        // description, rows, live, previous, force_down, expected
        ['(a) live boot, force_down=1 => owned',
            [$hold($uA, $live1)], $live1, null, [$uA => true], ['owned' => [$uA], 'pruned' => []]],
        ['(b) live boot, force_down=0 => pruned as released by hand',
            [$hold($uA, $live1)], $live1, null, [$uA => false], ['owned' => [], 'pruned' => [$uA => 'released']]],
        ['(c) previous boot at the first tick after a reboot, force_down=1 => owned',
            [$hold($uA, $prev1)], $live1, $prev1, [$uA => true], ['owned' => [$uA], 'pruned' => []]],
        ['(c2) previous boot, force_down=0 => pruned as released by hand',
            [$hold($uA, $prev1)], $live1, $prev1, [$uA => false], ['owned' => [], 'pruned' => [$uA => 'released']]],
        ['(d) the same row at a later tick (boot.json already live) => foreign',
            [$hold($uA, $prev1)], $live1, null, [$uA => true], ['owned' => [], 'pruned' => [$uA => 'foreign']]],
        ['(e) any other boot id => foreign, whatever force_down',
            [$hold($uA, $other), $hold($uB, $other)], $live1, $prev1, [$uA => true, $uB => false],
            ['owned' => [], 'pruned' => [$uA => 'foreign', $uB => 'foreign']]],
        ['(g) boot.json unreadable (no previous boot) => every non-live row is foreign',
            [$hold($uA, $prev1), $hold($uB, $live1), $hold($uC, $other)], $live1, null,
            [$uA => true, $uB => true, $uC => true],
            ['owned' => [$uB], 'pruned' => [$uA => 'foreign', $uC => 'foreign']]],
        ['(m3) the live boot id unreadable => nothing owned, every row foreign',
            [$hold($uA, $prev1), $hold($uB, $live1)], '', $prev1, [$uA => true, $uB => true],
            ['owned' => [], 'pruned' => [$uA => 'foreign', $uB => 'foreign']]],
        ['previous boot equal to the live one is not a second chance',
            [$hold($uA, $other)], $live1, $live1, [$uA => true], ['owned' => [], 'pruned' => [$uA => 'foreign']]],
        ['owned uuids come back sorted; mixed rows each take their own row of the table',
            [$hold($uC, $live1), $hold($uA, $prev1), $hold($uB, $live1)], $live1, $prev1,
            [$uA => true, $uB => false, $uC => true],
            ['owned' => [$uA, $uC], 'pruned' => [$uB => 'released']]],
        ['a row whose gateway is gone (no force_down known) on the live boot => released',
            [$hold($uA, $live1)], $live1, null, [], ['owned' => [], 'pruned' => [$uA => 'released']]],
        ['no rows => nothing owned, nothing pruned',
            [], $live1, $prev1, [$uA => true], ['owned' => [], 'pruned' => []]],
    ];
    foreach ($holdCases as [$desc, $rows, $liveBoot, $prevBoot, $fd, $exp]) {
        $got = wgct_resolve_holds($rows, $liveBoot, $prevBoot, $fd);
        ksort($got['pruned']);
        ksort($exp['pruned']);
        $ok = $got === $exp;
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] holds: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
        if (!$ok) {
            printf("       got %s\n", json_encode($got));
        }
    }

    /* (a) and (f) through the planner: only owned rows reach its held set */
    $heldCfg = $config(['tun_a' => ['uuid' => $uA, 'force_down' => true], 'tun_a-ipv6' => ['uuid' => $uB, 'force_down' => true]]);
    /* the planner's held set from hold records, as wgct_collect_config() makes it: the owned rows, by name */
    $heldOf = function (array $gateways, array $rows, string $liveBoot, ?string $prevBoot): array {
        $forceDown = [];
        $names = [];
        foreach ($gateways as $name => $g) {
            $forceDown[$g['uuid']] = $g['force_down'];
            $names[$g['uuid']] = $name;
        }
        $rows = wgct_dedupe_hold_rows($rows, $liveBoot, $prevBoot)['rows'];
        $held = [];
        foreach (wgct_resolve_holds($rows, $liveBoot, $prevBoot, $forceDown)['owned'] as $uuid) {
            $held[$names[$uuid]] = true;
        }
        return $held;
    };
    $heldNames = $heldOf($heldCfg['gateways'], [$hold($uA, $live1), $hold($uB, $live1)], $live1, null);
    $plan = wgct_plan($heldCfg, $live(), $heldNames, null);
    $ok = $plan['changes'] === ['tun_a' => false, 'tun_a-ipv6' => false] && $plan['held'] === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] holds: (a) an owned row is released when the WAN is up\n", $ok ? 'PASS' : 'FAIL');
    $plan = wgct_plan($heldCfg, $live(), [], null);
    $ok = $plan['changes'] === [] && $plan['held'] === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] holds: (f) force_down=1 with no row is manual and untouched\n", $ok ? 'PASS' : 'FAIL');

    /* ---- Engine::parseBootId: kern.boot_id as sysctl -x -n prints it ---- */
    $bootCases = [
        ['sysctl -x output => the hex after Dump:0x',
            "Format: Length:16 Dump:0xa1b2c3d4e5f60718293a4b5c6d7e8f90\n", 'a1b2c3d4e5f60718293a4b5c6d7e8f90'],
        ['leading zeros are kept',
            "Format: Length:16 Dump:0x00ab03d4e5f60718293a4b5c6d7e8f90\n", '00ab03d4e5f60718293a4b5c6d7e8f90'],
        ['upper-case dump => lower case',
            "Format: Length:16 Dump:0xA1B2C3D4E5F60718293A4B5C6D7E8F90\n", 'a1b2c3d4e5f60718293a4b5c6d7e8f90'],
        ['garbage => empty', "no such oid\n", ''],
        ['empty output => empty', '', ''],
        ['0x with no digits => empty', "Format: Length:0 Dump:0x\n", ''],
        ['non-hex after 0x => empty', "Dump:0xzz\n", ''],
        ['64 hex digits, the most a hold record takes => kept',
            'Format: Length:32 Dump:0x' . str_repeat('ab', 32) . "\n", str_repeat('ab', 32)],
        ['65 hex digits, more than a hold record takes => empty',
            'Format: Length:33 Dump:0x' . str_repeat('ab', 32) . "c\n", ''],
    ];
    foreach ($bootCases as [$desc, $out, $exp]) {
        $got = OPNsense\WGClientTunnels\Engine::parseBootId($out);
        $ok = $got === $exp;
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] boot id: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
    }

    /* ---- boot.json: the boot the mirror last ran under ---- */
    $recordCases = [
        ['a written record reads back as its boot id', wgct_boot_record_json($live1, 1760000000), $live1],
        ['absent => no boot', null, null],
        ['truncated JSON => no boot', '{"boot_id":"' . $live1, null],
        ['a boot id that is not lower-case hex => no boot', '{"boot_id":"A1B2","at":1760000000}', null],
        ['a boot id of 65 hex digits => no boot', '{"boot_id":"' . str_repeat('a', 65) . '","at":1760000000}', null],
        ['an empty boot id => no boot', '{"boot_id":"","at":1760000000}', null],
        ['no time => no boot', '{"boot_id":"' . $live1 . '"}', null],
        ['a key more => no boot', '{"boot_id":"' . $live1 . '","at":1760000000,"x":1}', null],
        ['an array, not an object => no boot', '["' . $live1 . '",1760000000]', null],
    ];
    foreach ($recordCases as [$desc, $json, $exp]) {
        $ok = wgct_parse_boot_record($json) === $exp;
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] boot record: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
    }
    $ok = wgct_boot_record_json($live1, 1760000000) === '{"boot_id":"' . $live1 . '","at":1760000000}';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] boot record: written as {\"boot_id\", \"at\"}\n", $ok ? 'PASS' : 'FAIL');

    /* ---- boot.json is written only when it does not name the boot already (in a directory that does not exist yet,
     * inside a fixture; never the real one) ---- */
    $bootDir = wgct_selftest_dir('mirror-boot') . '/db';
    $bootPath = "{$bootDir}/boot.json";
    $bootStat = function () use ($bootPath): ?array {
        clearstatcache(true, $bootPath);
        return is_file($bootPath) ? ['inode' => fileinode($bootPath), 'mtime' => filemtime($bootPath),
            'boot' => wgct_parse_boot_record((string)file_get_contents($bootPath))] : null;
    };
    $written = wgct_record_boot_at($bootPath, $live1) ? $bootStat() : null;
    $unchanged = wgct_record_boot_at($bootPath, $live1) ? $bootStat() : null;
    $changed = wgct_record_boot_at($bootPath, $prev1) ? $bootStat() : null;
    @unlink($bootPath);
    $missing = wgct_record_boot_at($bootPath, $live1) ? $bootStat() : null;
    file_put_contents($bootPath, '{"boot_id":');
    $unreadable = wgct_record_boot_at($bootPath, $live1) ? $bootStat() : null;
    $bootWrites = [
        ['no boot.json yet => written with the boot id', $written !== null && $written['boot'] === $live1],
        ['boot.json already naming the boot => not written again: the same file (inode) and content',
            $written !== null && $unchanged === $written],
        ['boot.json naming another boot => rewritten with the live one',
            $changed !== null && $written !== null && $changed['inode'] !== $written['inode'] && $changed['boot'] === $prev1],
        ['boot.json removed => written again', $missing !== null && $missing['boot'] === $live1],
        ['boot.json unreadable (truncated JSON) => written again', $unreadable !== null && $unreadable['boot'] === $live1],
    ];
    foreach ($bootWrites as [$desc, $ok]) {
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] boot record: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
    }

    /* ---- duplicate rows for one gateway: one row is kept, so a uuid is never both owned and pruned ---- */
    $dupCases = [
        ['a foreign, a live and a previous-boot row => the live one is kept, the other two go',
            [$hold($uA, $other), $hold($uA, $live1), $hold($uA, $prev1)], $live1, $prev1,
            [$hold($uA, $live1)], [$uA, $uA], ['owned' => [$uA], 'pruned' => []]],
        ['a foreign and a previous-boot row => the previous-boot one is kept',
            [$hold($uA, $other), $hold($uA, $prev1)], $live1, $prev1,
            [$hold($uA, $prev1)], [$uA], ['owned' => [$uA], 'pruned' => []]],
        ['two foreign rows => the first is kept and pruned once',
            [$hold($uA, $other), $hold($uA, $prev1)], $live1, null,
            [$hold($uA, $other)], [$uA], ['owned' => [], 'pruned' => [$uA => 'foreign']]],
        ['rows of different gateways are no duplicates',
            [$hold($uA, $live1), $hold($uB, $other)], $live1, null,
            [$hold($uA, $live1), $hold($uB, $other)], [], ['owned' => [$uA], 'pruned' => [$uB => 'foreign']]],
    ];
    foreach ($dupCases as [$desc, $rows, $liveBoot, $prevBoot, $expRows, $expDup, $expResolved]) {
        $d = wgct_dedupe_hold_rows($rows, $liveBoot, $prevBoot);
        $r = wgct_resolve_holds($d['rows'], $liveBoot, $prevBoot, [$uA => true, $uB => true]);
        $ok = $d['rows'] === $expRows && $d['duplicates'] === $expDup && $r === $expResolved
            && array_intersect($r['owned'], array_keys($r['pruned'])) === [];
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] duplicate holds: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
        if (!$ok) {
            printf("       got %s\n", json_encode([$d, $r]));
        }
    }

    /* ---- wgct_hold_rows_next: the rows a commit writes ---- */
    $rowsCfg = function (array $rows, ?string $prevBoot = null) use ($row, $uA, $uB, $live1) {
        return [
            'gateways' => ['WAN_A' => $row(['uuid' => '99999999-9999-4999-8999-999999999999']),
                           'tun_a' => $row(['uuid' => $uA, 'force_down' => true]), 'tun_b' => $row(['uuid' => $uB, 'force_down' => true])],
            'underlays' => ['tun_a' => 'WAN_A', 'tun_b' => 'WAN_A'], 'pairs' => [],
            'holds_rows' => $rows, 'live_boot' => $live1, 'previous_boot' => $prevBoot,
        ];
    };
    $at = 1760000000;
    $now = 1760009999;
    $stamped = fn (string $uuid, string $boot, int $taken, string $underlay = 'WAN_A'): array =>
        ['gateway' => $uuid, 'boot' => $boot, 'underlay' => $underlay, 'taken_at' => $taken];
    $nextCases = [
        ['an owned row the planner still holds => nothing to write',
            $rowsCfg([$stamped($uA, $live1, $at)]), ['tun_a' => true], $live1, null],
        ['the same rows in another order => nothing to write',
            $rowsCfg([$stamped($uB, $live1, $at), $stamped($uA, $live1, $at)]), ['tun_a' => true, 'tun_b' => true], $live1, null],
        ['a previous-boot row still held => re-stamped with the live boot, its time and WAN kept',
            $rowsCfg([$stamped($uA, $prev1, $at, 'WAN_X')], $prev1), ['tun_a' => true], $live1,
            [$stamped($uA, $live1, $at, 'WAN_X')]],
        ['a hold the planner takes => a new row, taken now, on the tunnel\'s WAN',
            $rowsCfg([]), ['tun_a' => true], $live1, [$stamped($uA, $live1, $now)]],
        ['a hold the planner released => its row goes',
            $rowsCfg([$stamped($uA, $live1, $at)]), [], $live1, []],
        ['a foreign row (never in the held set) => pruned',
            $rowsCfg([$stamped($uA, $other, $at)]), [], $live1, []],
        ['two rows for one held gateway => one row',
            $rowsCfg([$stamped($uA, $live1, $at), $stamped($uA, $other, $at)]), ['tun_a' => true], $live1, [$stamped($uA, $live1, $at)]],
        ['a hold taken on a gateway whose row was pruned => a new row, taken now',
            $rowsCfg([$stamped($uA, $other, $at, 'WAN_X')]), ['tun_a' => true], $live1, [$stamped($uA, $live1, $now)]],
        ['a held name with no gateway => no row',
            $rowsCfg([]), ['gone' => true], $live1, null],
        ['no live boot id => nothing written at all, not even a prune',
            $rowsCfg([$stamped($uA, $other, $at)]), ['tun_a' => true], '', null],
    ];
    foreach ($nextCases as [$desc, $cfg, $heldNames, $liveBoot, $exp]) {
        $got = wgct_hold_rows_next($cfg, $heldNames, $liveBoot, $now);
        $ok = $got === $exp;
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] hold rows: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
        if (!$ok) {
            printf("       got %s\n", json_encode($got));
        }
    }

    /* ---- the pruned rows' log lines (released, foreign, duplicate) ---- */
    $ok = wgct_hold_prune_lines(['foreign' => ['tun_a' => 'released', 'tun_b' => 'foreign'], 'duplicates' => ['tun_c']]) === [
        'tun_a: released elsewhere; forgotten',
        'hold record for tun_b from another boot or box; not ours, left alone',
        'tun_c: a second hold record for the same gateway; forgotten',
    ] && wgct_hold_prune_lines(['foreign' => [], 'duplicates' => []]) === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] holds: one log line per pruned row, released and foreign in their own words\n", $ok ? 'PASS' : 'FAIL');

    /* ---- an unreadable live boot id: the tick neither takes nor releases a hold ---- */
    $frozen = ['boot_unreadable' => true];
    $plan = wgct_plan($frozen + $config(), $live(['status' => ['WAN_A' => 'down', 'tun_a' => 'none']]), [], null);
    $ok = $plan['changes'] === [] && $plan['held'] === [] && !$plan['held_changed']
        && in_array('underlay: kern.boot_id unreadable, pass skipped', $plan['report'], true) && $plan['log'] === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] holds: no boot id, WAN down => no hold taken, nothing logged by the plan\n", $ok ? 'PASS' : 'FAIL');
    $plan = wgct_plan($frozen + $config(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]]), $live(),
        ['tun_a' => true, 'tun_a-ipv6' => true], null);
    $ok = $plan['changes'] === [] && $plan['held'] === ['tun_a' => true, 'tun_a-ipv6' => true] && !$plan['held_changed'];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] holds: no boot id, WAN up => no hold released\n", $ok ? 'PASS' : 'FAIL');

    /* ---- pass 2 holds its IPv6 gateways by record, as pass 1 does ---- */
    /* the pair tun_a / tun_a-ipv6 on WAN_A with uuids, hold records and boots: a wgct_collect_config() as the tick sees it */
    $pairCfg = function (array $gw = [], array $rows = []) use ($config, $uA, $uB, $uC, $live1): array {
        $o = [];
        foreach (['WAN_A' => $uC, 'tun_a' => $uA, 'tun_a-ipv6' => $uB] as $name => $uuid) {
            $o[$name] = ($gw[$name] ?? []) + ['uuid' => $uuid];
        }
        return $config($o) + ['holds_rows' => $rows, 'live_boot' => $live1, 'previous_boot' => null, 'boot_unreadable' => false];
    };
    $ipv6Report = fn (array $plan): string => implode("\n", array_filter($plan['report'], fn (string $l): bool => str_contains($l, 'tun_a-ipv6')));
    $sick = $live(['loss' => ['WAN_A' => 0, 'tun_a' => 100]]);

    $cfg = $pairCfg(['tun_a-ipv6' => ['force_down' => true]]);
    $plan = wgct_plan($cfg, $live(), $heldOf($cfg['gateways'], $cfg['holds_rows'], $live1, null), null);
    $ok = $plan['changes'] === [] && $plan['held'] === [] && !$plan['held_changed']
        && str_contains($ipv6Report($plan), 'manual force_down, left alone') && $plan['log'] === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] ipv6 holds: (p1) a hand-forced IPv6 pair gateway with no record, its IPv4 healthy, is left alone and reported manual\n", $ok ? 'PASS' : 'FAIL');
    if (!$ok) {
        printf("       changes %s held %s report %s\n", json_encode($plan['changes']), json_encode($plan['held']), json_encode($ipv6Report($plan)));
    }

    $cfg = $pairCfg();
    $plan = wgct_plan($cfg, $sick, $heldOf($cfg['gateways'], [], $live1, null), null);
    $rows = wgct_hold_rows_next($cfg, $plan['held'], $live1, $now);
    $ok = $plan['changes'] === ['tun_a-ipv6' => true] && $plan['held'] === ['tun_a-ipv6' => true] && $plan['held_changed']
        && $rows === [$stamped($uB, $live1, $now, 'tun_a')];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] ipv6 holds: (p2) a pass-2 down decision takes the hold: force_down=1 and a row with the live boot, its IPv4 tunnel as underlay\n", $ok ? 'PASS' : 'FAIL');
    if (!$ok) {
        printf("       changes %s held %s rows %s\n", json_encode($plan['changes']), json_encode($plan['held']), json_encode($rows));
    }

    $cfg = $pairCfg(['tun_a-ipv6' => ['force_down' => true]], [$stamped($uB, $live1, $at, 'tun_a')]);
    $plan = wgct_plan($cfg, $live(), $heldOf($cfg['gateways'], $cfg['holds_rows'], $live1, null), null);
    $rows = wgct_hold_rows_next($cfg, $plan['held'], $live1, $now);
    $ok = $plan['changes'] === ['tun_a-ipv6' => false] && $plan['held'] === [] && $plan['held_changed'] && $rows === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] ipv6 holds: (p3) an up decision releases an owned row: force_down=0 and the row removed (a row-less one is p1's: left alone)\n", $ok ? 'PASS' : 'FAIL');
    if (!$ok) {
        printf("       changes %s held %s rows %s\n", json_encode($plan['changes']), json_encode($plan['held']), json_encode($rows));
    }
    $cfg = $pairCfg(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]],
        [$stamped($uA, $live1, $at), $stamped($uB, $live1, $at, 'tun_a')]);
    $plan = wgct_plan($cfg, $live(['status' => ['WAN_A' => 'down', 'tun_a' => 'force_down']]),
        $heldOf($cfg['gateways'], $cfg['holds_rows'], $live1, null), null);
    $ok = $plan['changes'] === [] && $plan['held'] === ['tun_a' => true, 'tun_a-ipv6' => true]
        && wgct_hold_rows_next($cfg, $plan['held'], $live1, $now) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] ipv6 holds: (p3) an owned IPv6 row whose IPv4 tunnel is held stays: nothing written\n", $ok ? 'PASS' : 'FAIL');

    $cfg = $pairCfg(['tun_a-ipv6' => ['force_down' => true]], [$stamped($uB, $other, $at, 'tun_a')]);
    $plan = wgct_plan($cfg, $live(), $heldOf($cfg['gateways'], $cfg['holds_rows'], $live1, null), null);
    $rows = wgct_hold_rows_next($cfg, $plan['held'], $live1, $now);
    $ok = $plan['changes'] === [] && $plan['held'] === [] && $rows === []
        && str_contains($ipv6Report($plan), 'manual force_down, left alone');
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] ipv6 holds: (p4) a foreign IPv6 row is pruned and its gateway untouched (force_down stays 1)\n", $ok ? 'PASS' : 'FAIL');
    if (!$ok) {
        printf("       changes %s held %s rows %s\n", json_encode($plan['changes']), json_encode($plan['held']), json_encode($rows));
    }

    $cfg = ['boot_unreadable' => true] + $pairCfg();
    $plan = wgct_plan($cfg, $sick, [], null);
    $ok = $plan['changes'] === [] && $plan['held'] === [] && $plan['log'] === []
        && in_array('ipv6: kern.boot_id unreadable, pass skipped', $plan['report'], true);
    $cfg = ['boot_unreadable' => true] + $pairCfg(['tun_a-ipv6' => ['force_down' => true]]);
    $plan = wgct_plan($cfg, $live(), ['tun_a-ipv6' => true], null);
    $ok = $ok && $plan['changes'] === [] && $plan['held'] === ['tun_a-ipv6' => true] && !$plan['held_changed'];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] ipv6 holds: (p5) no live boot id => pass 2 takes no hold (IPv4 unhealthy) and releases none (IPv4 healthy), and says so\n", $ok ? 'PASS' : 'FAIL');

    /* ---- wgct_release_plan: what a package removal does with the hold records ---- */
    /* IPv4 tunnel gateways named after their uuids' first digit, force_down as given */
    $ipv4Gws = function (array $forceDown) use ($row): array {
        $gws = [];
        foreach ($forceDown as $uuid => $down) {
            $gws['tun_' . $uuid[0]] = $row(['uuid' => $uuid, 'force_down' => $down]);
        }
        return $gws;
    };
    $releaseCases = [
        // description, rows, live, previous, gateways, expected
        ['an owned forced row => its gateway is released',
            [$hold($uA, $live1)], $live1, null, $ipv4Gws([$uA => true]), ['release' => [$uA], 'prune' => [], 'keep' => []]],
        ['a previous-boot forced row before the first tick after a reboot => released',
            [$hold($uA, $prev1)], $live1, $prev1, $ipv4Gws([$uA => true]), ['release' => [$uA], 'prune' => [], 'keep' => []]],
        ['a foreign row => pruned, its gateway untouched',
            [$hold($uA, $other)], $live1, $prev1, $ipv4Gws([$uA => true]), ['release' => [], 'prune' => [$uA], 'keep' => []]],
        ['a row whose gateway was released by hand => pruned, nothing released',
            [$hold($uA, $live1)], $live1, null, $ipv4Gws([$uA => false]), ['release' => [], 'prune' => [$uA], 'keep' => []]],
        ['no rows => nothing held: nothing released, nothing pruned',
            [], $live1, $prev1, $ipv4Gws([$uA => true]), ['release' => [], 'prune' => [], 'keep' => []]],
        ['mixed rows with a duplicate => each gateway once, released or pruned, sorted',
            [$hold($uC, $live1), $hold($uB, $other), $hold($uA, $other), $hold($uA, $live1)], $live1, null,
            $ipv4Gws([$uA => true, $uB => true, $uC => true]), ['release' => [$uA, $uC], 'prune' => [$uB], 'keep' => []]],
        ['no live boot id => nothing released and nothing pruned, every gateway left as it is',
            [$hold($uA, $live1), $hold($uB, $other)], '', $prev1, $ipv4Gws([$uA => true, $uB => true]),
            ['release' => [], 'prune' => [], 'keep' => []]],
    ];
    foreach ($releaseCases as [$desc, $rows, $liveBoot, $prevBoot, $gws, $exp]) {
        $got = wgct_release_plan($rows, $liveBoot, $prevBoot, $gws, [], null);
        $ok = $got === $exp;
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] release plan: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
        if (!$ok) {
            printf("       got %s\n", json_encode($got));
        }
    }

    /* (p7) an owned IPv6 row is released only when pass 2, evaluated now, would bring its gateway up */
    $v6Row = $stamped($uB, $live1, $at, 'tun_a');
    $v4Row = $stamped($uA, $live1, $at);
    $readings = fn (?int $loss, ?int $age): array => ['loss' => ['tun_a' => $loss], 'sock_age' => ['tun_a' => $age]];
    $pairs = ['tun_a' => 'tun_a-ipv6'];
    $v6Cases = [
        // description, rows, gateways, pairs, dpinger readings, expected, live boot
        ['(p7) its IPv4 tunnel is held => the IPv4 released, the IPv6 kept forced down with its row',
            [$v4Row, $v6Row], $pairCfg(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            $readings(0, 600), ['release' => [$uA], 'prune' => [], 'keep' => [$uB]], $live1],
        ['(p7) its IPv4 tunnel reads unhealthy (100% loss) => kept',
            [$v6Row], $pairCfg(['tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            $readings(100, 600), ['release' => [], 'prune' => [], 'keep' => [$uB]], $live1],
        ['(p7) its IPv4 tunnel is not held and reads healthy => released',
            [$v6Row], $pairCfg(['tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            $readings(0, 600), ['release' => [$uB], 'prune' => [], 'keep' => []], $live1],
        ['(p7) its IPv4 tunnel forced down by hand => kept, as pass 2 would',
            [$v6Row], $pairCfg(['tun_a' => ['force_down' => true], 'tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            $readings(0, 600), ['release' => [], 'prune' => [], 'keep' => [$uB]], $live1],
        ['(p7) IPv4 loss between the watermarks => kept (hysteresis: the hold stands)',
            [$v6Row], $pairCfg(['tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            $readings(15, 600), ['release' => [], 'prune' => [], 'keep' => [$uB]], $live1],
        ['(p7) its IPv4 monitor still settling => kept',
            [$v6Row], $pairCfg(['tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            $readings(0, 5), ['release' => [], 'prune' => [], 'keep' => [$uB]], $live1],
        ['(p7) no live readings => kept (fail closed)',
            [$v6Row], $pairCfg(['tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            null, ['release' => [], 'prune' => [], 'keep' => [$uB]], $live1],
        ['(p7) an IPv6 gateway no managed tunnel pairs any more => kept: pass 2 would not bring it up',
            [$v6Row], $pairCfg(['tun_a-ipv6' => ['force_down' => true]])['gateways'], [],
            $readings(0, 600), ['release' => [], 'prune' => [], 'keep' => [$uB]], $live1],
        ['(p7) a foreign IPv6 row => pruned, never kept or released',
            [$stamped($uB, $other, $at, 'tun_a')], $pairCfg(['tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            $readings(0, 600), ['release' => [], 'prune' => [$uB], 'keep' => []], $live1],
        ['(p7) no live boot id => nothing released, pruned or kept',
            [$v6Row], $pairCfg(['tun_a-ipv6' => ['force_down' => true]])['gateways'], $pairs,
            $readings(0, 600), ['release' => [], 'prune' => [], 'keep' => []], ''],
    ];
    foreach ($v6Cases as [$desc, $rows, $gws, $prs, $dp, $exp, $liveBoot]) {
        $got = wgct_release_plan($rows, $liveBoot, null, $gws, $prs, $dp);
        $ok = $got === $exp;
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] release plan: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
        if (!$ok) {
            printf("       got %s\n", json_encode($got));
        }
    }

    /* ---- what a failure logs, and at which priority ---- */
    $ok = wgct_replay_failure_line(['tun_a', 'tun_a-ipv6'], 'OK') === null
        && wgct_replay_failure_line(['tun_a', 'tun_a-ipv6'], 'Error (1)') === 'alarm replay for tun_a,tun_a-ipv6 failed: Error (1)'
        && wgct_replay_failure_line(['tun_a'], 'Action not allowed or missing') === 'alarm replay for tun_a failed: Action not allowed or missing'
        && wgct_replay_failure_line(['tun_a'], '') === 'alarm replay for tun_a failed: no reply';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] replay: a replay that does not answer OK gives one line naming its gateways and the reply, or that there was none; OK gives none\n", $ok ? 'PASS' : 'FAIL');
    $ok = wgct_skip_log_priority('skip', LOG_WARNING) === LOG_WARNING && wgct_skip_log_priority('skip', LOG_NOTICE) === LOG_NOTICE
        && wgct_skip_log_priority('resume', LOG_WARNING) === LOG_NOTICE && wgct_skip_log_priority('resume', LOG_NOTICE) === LOG_NOTICE;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] skip log: a skip is logged at the priority its caller names, a resume always at notice\n", $ok ? 'PASS' : 'FAIL');

    /* ---- the one line a save of hold records alone logs ---- */
    $saveGws = ['tun_a' => $row(['uuid' => $uA]), 'tun_a-ipv6' => $row(['uuid' => $uB])];
    $ok = wgct_hold_save_line([$stamped($uA, $prev1, $at), $stamped($uB, $prev1, $at, 'tun_a')],
            [$stamped($uA, $live1, $at), $stamped($uB, $live1, $at, 'tun_a')], $saveGws)
            === 'hold records saved: re-stamped for this boot: tun_a, tun_a-ipv6'
        && wgct_hold_save_line([$stamped($uA, $other, $at), $stamped($uC, $other, $at)], [], $saveGws)
            === "hold records saved: removed: {$uC}, tun_a"
        && wgct_hold_save_line([$stamped($uA, $live1, $at), $stamped($uA, $other, $at)], [$stamped($uA, $live1, $at)], $saveGws)
            === 'hold records saved: second record removed: tun_a'
        && wgct_hold_save_line([$stamped($uA, $prev1, $at)],
            [$stamped($uA, $live1, $at), $stamped($uB, $live1, $now, 'tun_a')], $saveGws)
            === 'hold records saved: re-stamped for this boot: tun_a; recorded: tun_a-ipv6'
        && wgct_hold_save_line([$stamped($uA, $live1, $at, 'WAN_X')], [$stamped($uA, $live1, $at, 'WAN_A')], $saveGws)
            === 'hold records saved: rewritten: tun_a'
        && wgct_hold_save_line([], [], $saveGws) === 'hold records saved';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] hold records: a save of the records alone logs one line naming each gateway whose record was re-stamped, recorded, rewritten or removed (a gateway that is gone by its uuid)\n", $ok ? 'PASS' : 'FAIL');

    printf("%d/%d passed\n", $total - $fail, $total);
    return $fail === 0 ? 0 : 1;
}
