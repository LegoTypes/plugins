#!/usr/local/bin/php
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
 * Keep the rendered enforcement current between filter reloads. No event fires when a WireGuard instance or peer is
 * saved, so the reconcile (queued by the config syshook and core's hooks, and the minute cron) compares what the
 * hook last rendered -- and what pf actually holds -- with what is wanted now and acts on wgct_freshness_plan()'s
 * decision: when the pins or the MSS clamp differ, there is no rendered record, the render failed, the main ruleset
 * failed to load since the last render, or pf is missing labels the rendered rules produce, or endpoints under them
 * (the tunnels bound to one WAN share its block rule's label), it asks configd for a filter reload, DETACHED: this may
 * run inside a configd action (configctl wgclienttunnels reconcile), and a synchronous configctl there could re-enter
 * configd. The hook re-renders during that reload.
 * Once pf holds every rule, the rules of the anchor that clamped the MSS up to 3.14 are flushed (wgct_old_anchor_due()).
 * While the hook enforces the footprint (no rendered record, fallback.json
 * present) the labels and endpoints looked for in pf are the footprint's.
 * What pf holds is listed (pfctl -sr) only when pf's ruleset checksum or the
 * rendered rules' labels or endpoints differ from the last listing's (WGCT_OBSERVED_FILE),
 * or that listing counted a miss, not on every reconcile; a listing that a
 * filter reload cut short (an identical reload too) or straddled is never
 * used, and is listed again.
 * Repeated reload requests for the same wanted rules are rate-limited with
 * exponential back-off, and a persistently failing anchor flush, pf
 * observation or run logs at most once per distinct failure, so a render
 * that keeps failing does not flood configd or syslog every reconcile tick.
 * Runs are serialized on WGCT_FRESHNESS_LOCK_FILE, so a stale run can never
 * act after a newer one.
 * Writes no config. Usage: freshness.php [--dry]
 *
 * Never lets a \Throwable reach PHP's own error log / the GUI crash
 * reporter: the library loads through entry.php, which ends the run quietly,
 * logged once, when it cannot, and everything after it runs inside a
 * try/catch(\Throwable).
 */

require "/usr/local/opnsense/mvc/script/load_phalcon.php";
if (!is_readable(__DIR__ . '/entry.php')) {
    exit(0);
}
require_once __DIR__ . '/entry.php';
wgct_entry_load('freshness.php', 'wgct-render', ['render.php']);

/* Where filter.inc leaves the error from a failed `pfctl -f /tmp/rules.debug`
 * before it restores the old ruleset (see filter.inc, ~line 399). */
const WGCT_RULES_DEBUG_ERROR = '/tmp/rules.debug.error';

$dry = in_array('--dry', $argv ?? [], true);

try {
    if (!$dry) {
        /* Held for the whole derive -> observe -> plan -> act sequence and
         * released when the process exits: two overlapping reconciles must
         * not interleave, or both would ask for the same reload. Bounded,
         * because this can run inside a configd action (configctl wgclienttunnels reconcile); a
         * run that cannot get the lock leaves the work to the run holding
         * it. --dry only reads, so it never waits. */
        $lock = wgct_poll_lock(
            WGCT_FRESHNESS_LOCK_FILE,
            WGCT_FRESHNESS_LOCK_TIMEOUT_MS,
            WGCT_FRESHNESS_LOCK_POLL_MS
        );
        if ($lock === null) {
            wgct_log(LOG_NOTICE, '[wgct-render] freshness: another run holds the lock; skipped');
            exit(0);
        }
    }

    $wanted = wgct_wanted_render();
    $rendered = wgct_read_rendered();

    /* Only counts as evidence of a failed main ruleset load when it is a
     * root-owned regular file of the shape filter.inc leaves (at most
     * 64 KiB, a line of pfctl's own: wgct_read_state_file(),
     * wgct_rules_error_shape()), and at least as new as the render it would
     * invalidate (wgct_error_file_stale: same-second counts as stale --
     * the hook stamps 'at' from inside the same filter_configure_sync that
     * runs the pfctl call filter.inc is reacting to). */
    $errorMtime = null;
    if ($rendered !== null) {
        $errorText = wgct_read_state_file(WGCT_RULES_DEBUG_ERROR, WGCT_RULES_ERROR_MAX_BYTES);
        $mtime = $errorText !== null ? @filemtime(WGCT_RULES_DEBUG_ERROR) : false;
        if ($mtime !== false && wgct_rules_error_shape($errorText) && wgct_error_file_stale($mtime, $rendered['at'])) {
            $errorMtime = $mtime;
        }
    }

    /* What pf holds right now, not just what rendered.json says: a filter reload while the hook could not render
     * leaves pf without the rules while the record still describes them. $missing stays null when a pfctl
     * listing fails or none can be trusted, and the plan then rests on the record alone.
     *
     * pf recomputes its ruleset checksum over the rules' labels at every load (an identical load keeps it), so
     * `pfctl -sr` (seconds on a large ruleset) runs only when the checksum or the rendered rules' labels or endpoints
     * differ from observed.json's, or the record counts a miss; otherwise missing_labels is the recorded 0. A listing
     * counts only when it is whole and the checksum read before it equals the one after (wgct_observe_listing). Any load
     * during it, an identical one too, cuts it short: pfctl then prints `pfctl: DIOCGETRULE: Device busy` and
     * still exits 0, so its stderr is judged (wgct_pf_listing_usable). A listing cut short or straddled is listed
     * once more; a second leaves $missing null and records nothing, and is no failure ($observeTransient: a
     * notice, the next run lists again). An unreadable checksum lists as before and records nothing. */
    $missing = null;
    $missingFrom = null;
    /* The labels pf should hold, with their endpoints: the rendered rules', or, while the hook enforces the
     * footprint (no rendered record, fallback.json present), the footprint's. */
    $fallback = $rendered === null ? wgct_read_fallback() : null;
    $footprint = wgct_read_footprint();
    $lookFor = wgct_rules_looked_for($rendered, $fallback, $fallback !== null ? $footprint : null);
    /* whether a failed render would have anything to fall back to: when not, the plan asks for the reload that
     * records it (wgct_freshness_plan() case 1b; an upgraded box may have none) */
    $footprintRecorded = $footprint !== null || ($fallback ?? wgct_read_fallback()) !== null;
    $labelsFrom = $rendered === null && $fallback !== null ? 'footprint' : 'rendered';
    $observeError = null;
    $observeTransient = false;
    /* Every pfctl call here goes through wgct_pfctl_run(): no shell, and
     * stderr kept apart from the lines. Only the rules listing judges its
     * stderr; the checksum reads' (pf's ALTQ notices on a kernel without
     * ALTQ, for -si) is dropped. */
    $labelsHash = wgct_labels_hash($lookFor);
    $checksumUnreadable = false;
    $readChecksum = function () use (&$checksumUnreadable): ?string {
        $run = wgct_pfctl_run(['-si', '-v']);
        $checksum = $run['rc'] === 0 ? wgct_pf_checksum($run['lines']) : null;
        $checksumUnreadable = $checksumUnreadable || $checksum === null;
        return $checksum;
    };
    /* a failed listing throws, which ends wgct_observe_listing without
     * another listing; caught below as the pfctl failure it is. A listing
     * cut short returns null. */
    $rulesFailure = null;
    $listRules = function () use (&$rulesFailure): ?array {
        $run = wgct_pfctl_run(['-sr']);
        if ($run['rc'] !== 0) {
            $rulesFailure = wgct_pfctl_failure('pfctl -sr', $run);
            throw new \RuntimeException($rulesFailure);
        }
        return wgct_pf_listing_usable($run['err']) ? $run['lines'] : null;
    };

    $before = $readChecksum();
    $reused = wgct_observed_reuse(wgct_read_observed(), $before, $labelsHash);
    try {
        if ($reused !== null) {
            $missing = $reused;
            $missingFrom = 'from the record';
        } elseif ($before === null) {
            $ruleLines = $listRules() ?? $listRules();
            if ($ruleLines === null) {
                $unobserved = wgct_unobserved_listing(false);
                $observeError = $unobserved['error'];
                $observeTransient = $unobserved['transient'];
            } else {
                $missing = wgct_missing_labels($ruleLines, $lookFor);
                $missingFrom = 'listed; checksum unreadable, nothing recorded';
            }
        } else {
            $observed = wgct_observe_listing($before, $readChecksum, $listRules);
            if ($observed === null) {
                $unobserved = wgct_unobserved_listing($checksumUnreadable);
                $observeError = $unobserved['error'];
                $observeTransient = $unobserved['transient'];
            } else {
                $missing = wgct_missing_labels($observed['lines'], $lookFor);
                $missingFrom = 'listed';
                if (!$dry) {
                    wgct_write_observed([
                        'checksum' => $observed['checksum'],
                        'labels_hash' => $labelsHash,
                        'missing_labels' => $missing,
                    ]);
                }
            }
        }
    } catch (\RuntimeException $e) {
        if ($rulesFailure === null) {
            throw $e;
        }
        $observeError = $rulesFailure;
    }

    /* Already normalised: a corrupt/malformed freshness.json reads back as
     * null, not a TypeError. */
    $reloadState = wgct_read_freshness_state();

    $plan = wgct_freshness_plan($wanted, $rendered, $errorMtime, $reloadState, time(), $missing, $footprintRecorded);

    if ($dry) {
        printf(
            "reload: %s\nreason: %s\nlive: %s\n",
            $plan['reload'] ? 'yes' : 'no',
            $plan['reason'],
            $missing !== null
                ? sprintf('%d %s label(s) missing from pf (%s)', $missing, $labelsFrom, $missingFrom)
                : 'not observed (' . $observeError . ')'
        );
        exit(0);
    }

    /* A suppressed reload request (needed, but rate-limited) is the only
     * case where reload is false yet $plan['state'] is not null. Log it
     * once, on the false -> true transition of 'notified', not on every
     * reconcile tick while the window lasts. */
    if (!$plan['reload'] && $plan['state'] !== null) {
        $wasNotified = (bool)($reloadState['notified'] ?? false);
        $nowNotified = (bool)($plan['state']['notified'] ?? false);
        if (!$wasNotified && $nowNotified) {
            wgct_log(LOG_NOTICE, '[wgct-render] ' . $plan['reason']);
        }
    }

    $newReloadState = $reloadState;
    if ($plan['reload']) {
        exec('/usr/sbin/daemon -f /usr/local/sbin/configctl filter reload', $out, $rc);
        if ($rc === 0) {
            $newReloadState = $plan['state'];
            wgct_log(LOG_NOTICE, '[wgct-render] ' . $plan['reason'] . '; filter reload requested');
        } else {
            /* Do not record a request that never actually went out -- leave
             * the previous reload state untouched so the rate limit is
             * measured from the last request that actually succeeded. */
            wgct_log(LOG_ERR, '[wgct-render] filter reload request failed (exit ' . $rc . ')');
        }
    } else {
        $newReloadState = $plan['state'];
    }

    wgct_write_freshness_state($newReloadState);

    /* The rules of 3.14's anchor, once nothing calls them any more: gone with one notice. A flush that fails keeps the
     * marker, is tried again on the next run and is reported below.
     * REMOVE WITH 3.14 UPGRADES: this step goes, with $flushError. */
    $flushError = null;
    if (wgct_old_anchor_due(is_file(WGCT_OLD_ANCHOR_FILE), $plan, $missing)) {
        $flush = wgct_pfctl_run(['-a', WGCT_OLD_ANCHOR, '-F', 'rules']);
        if ($flush['rc'] === 0) {
            unlink(WGCT_OLD_ANCHOR_FILE);
            wgct_log(LOG_NOTICE, "[wgct-render] the MSS clamp is now in the main ruleset; the old anchor's rules are gone");
        } else {
            $flushError = wgct_pfctl_failure('pfctl -a ' . WGCT_OLD_ANCHOR . ' -F rules', $flush);
        }
    }

    /* A run that could not read pf still acted on the record, but reports
     * that (once per distinct failure); a clean run reports a recovery once.
     * A run whose two listings a reload cut short or straddled is neither: it
     * logs a notice and leaves the failure record alone, so it neither reports
     * a recovery nor clears an earlier failure's hash. */
    if ($observeTransient) {
        wgct_log(LOG_NOTICE, '[wgct-render] freshness: a ruleset load ran during both listings; the next run lists again');
    } else {
        $outcome = null;
        if ($observeError !== null) {
            $outcome = 'freshness: live pf state not observed (' . $observeError . '); decided from the rendered record alone';
        } elseif ($flushError !== null) {
            $outcome = 'freshness: ' . $flushError;
        }
        wgct_report_freshness_outcome($outcome);
    }
} catch (\Throwable $e) {
    $message = 'freshness failed: ' . $e->getMessage();
    if ($dry) {
        /* --dry writes nothing, the failure record included */
        fwrite(STDERR, $message . "\n");
        exit(1);
    }
    try {
        wgct_report_freshness_outcome($message);
    } catch (\Throwable $reportError) {
        wgct_log(LOG_ERR, '[wgct-render] ' . $message);
    }
    exit(1);
}
