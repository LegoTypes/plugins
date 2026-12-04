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
 * Rendered enforcement: the MSS clamp's match rules, the WAN pins and the
 * inner-source blocks, or their log-only forms, registered with core as filter
 * rules and derived from the managed tunnels at every filter reload -- never
 * stored in config. The hook records what it rendered in WGCT_RENDERED_FILE; the
 * reconcile (freshness.php) compares against it.
 * A render that registered its rules also records them in WGCT_FOOTPRINT_FILE,
 * which the hook enforces when a later render fails; the hook says so in WGCT_FALLBACK_FILE.
 *
 * Core calls the hook (this file's entry point) only while it builds the
 * ruleset of a filter reload, filter_configure_sync().
 *
 * The hook's footprint and fallback readers live in the hook file itself,
 * because they must work with this library gone; this file loads it for them
 * (core includes it with include_once on the same path, so whichever comes
 * first defines the functions and the other is a no-op).
 */

/* Every require in the filter hook's chain (this file, rules.php, tunnels.php, addr.php) checks its file first and
 * throws, so a partly present library is one catchable exception with a plain reason, never a PHP error; the hook's
 * try/catch turns it into its footprint fallback. */
if (!is_readable(__DIR__ . '/tunnels.php')) {
    throw new \RuntimeException('plugin library file tunnels.php missing');
}
require_once __DIR__ . '/tunnels.php';
if (!is_readable(__DIR__ . '/rules.php')) {
    throw new \RuntimeException('plugin library file rules.php missing');
}
require_once __DIR__ . '/rules.php';

/* the filter hook, which holds the footprint and fallback readers (above) */
const WGCT_HOOK_FILE = '/usr/local/etc/inc/plugins.inc.d/wgclienttunnels.inc';
if (!function_exists('wgclienttunnels_read_footprint')) {
    if (!is_readable(WGCT_HOOK_FILE)) {
        throw new \RuntimeException('[wgct-render] ' . WGCT_HOOK_FILE . ' missing');
    }
    require_once WGCT_HOOK_FILE;
}

const WGCT_RUN_DIR = '/var/run/wgclienttunnels';

/** the state that must survive a reboot */
const WGCT_DB_DIR = '/var/db/wgclienttunnels';

/* what each state file may hold before it reads as absent (wgct_read_state_file()); 64 KiB covers every small JSON
 * record, the rendered record carries the pin rules of every tunnel */
const WGCT_RENDERED_MAX_BYTES = 1048576;
const WGCT_STATE_MAX_BYTES = 65536;

const WGCT_RENDERED_FILE = WGCT_RUN_DIR . '/rendered.json';

/* The rules the last render that registered them put in place.
 * It survives a reboot; the hook enforces it when a render fails, and reads it with its own reader, which
 * takes at most WGCT_FOOTPRINT_MAX_BYTES (the hook copies the path and the limit). */
const WGCT_FOOTPRINT_FILE = WGCT_DB_DIR . '/footprint.json';
const WGCT_FOOTPRINT_MAX_BYTES = 65536;

/* The hook's note that pf enforces the footprint: {at, reason, footprint_at} (the hook copies the path) */
const WGCT_FALLBACK_FILE = WGCT_RUN_DIR . '/fallback.json';

/* freshness.php's own small state: the last filter-reload request it made,
 * so repeated staleness (e.g. a render that keeps failing) does not flood
 * configd with reload requests every reconcile tick. */
const WGCT_FRESHNESS_STATE_FILE = WGCT_RUN_DIR . '/freshness.json';
const WGCT_RELOAD_SUPPRESS_SECONDS = 300;
const WGCT_RELOAD_MAX_WINDOW_SECONDS = 3600;

/* The last pfctl -sr listing's result: pf's ruleset checksum and the hash of the rule labels and endpoints it was made
 * for, and how many of those labels pf did not hold, each with its endpoints. While both are unchanged the count is reused instead of listing again. */
const WGCT_OBSERVED_FILE = WGCT_RUN_DIR . '/observed.json';

/* Serializes freshness.php runs (the minute cron, a queued reconcile and
 * configctl's reconcile can overlap): one run's derive -> observe -> plan -> act
 * must not interleave with another's. A run waits for the lock at most
 * WGCT_FRESHNESS_LOCK_TIMEOUT_MS, polling every WGCT_FRESHNESS_LOCK_POLL_MS. */
const WGCT_FRESHNESS_LOCK_FILE = WGCT_RUN_DIR . '/freshness.lock';
const WGCT_FRESHNESS_LOCK_TIMEOUT_MS = 30000;
const WGCT_FRESHNESS_LOCK_POLL_MS = 200;

/* The hash of the failure freshness.php last reported, so a failure that
 * repeats every reconcile tick is logged once, and its recovery once. */
const WGCT_FRESHNESS_ERROR_FILE = WGCT_RUN_DIR . '/freshness.err';

/* Up to 3.14 the MSS clamp was this pf anchor, which the plugin loaded itself. An upgrade that finds rules in it leaves
 * the marker (+POST_INSTALL.pre), and freshness.php flushes the anchor once pf holds the rules that replace it.
 * REMOVE WITH 3.14 UPGRADES (once no box can still come from 3.14 or older): both constants go, with every place marked so. */
const WGCT_OLD_ANCHOR = 'wgclienttunnels_mss';
const WGCT_OLD_ANCHOR_FILE = WGCT_RUN_DIR . '/old_anchor';

/**
 * What the filter hook renders and freshness compares pf with, from one derivation, so the two never disagree. It
 * reads the render snapshot (wgct_core_render_snapshot()): what the pins and the MSS clamp need, and no model that asks
 * configd while it loads, so a filter reload never waits on configd. While a migration is pending the tunnels are the
 * older version's (wgct_managed()) and each blocks, as that version rendered them (wgct_rule_choices()).
 *
 * @param (callable(): array)|null $snapshot the render snapshot; default wgct_core_render_snapshot()
 * @return array ['enabled' => bool, 'pins' => wgct_pin_set(), 'mss' => wgct_mss_set()]
 */
function wgct_wanted_render(?callable $snapshot = null): array {
    $mdl = new \OPNsense\WGClientTunnels\WGClientTunnels();
    $enabled = $mdl->enabled->isEqual('1');
    if (!$enabled) {
        return ['enabled' => false, 'pins' => WGCT_NO_PINS, 'mss' => []];
    }
    $managed = wgct_managed();
    $derived = wgct_derive($snapshot !== null ? $snapshot() : wgct_core_render_snapshot(), $managed);
    return [
        'enabled' => true,
        'pins' => wgct_pin_set($derived, wgct_rule_modes(wgct_rule_switches($mdl), wgct_rule_choices(), $managed)),
        'mss' => wgct_mss_set($derived, $mdl->mss_clamp->isEqual('1')),
    ];
}

/**
 * @param mixed $v any decoded JSON value
 * @return bool true iff $v is a list (0..n-1 keys) of strings
 */
function wgct_is_string_list(mixed $v): bool {
    if (!is_array($v) || !array_is_list($v)) {
        return false;
    }
    foreach ($v as $item) {
        if (!is_string($item)) {
            return false;
        }
    }
    return true;
}

/**
 * @param array $a
 * @param array $keys the exact key set expected, in any order
 * @return bool
 */
function wgct_has_exact_keys(array $a, array $keys): bool {
    $have = array_keys($a);
    sort($have);
    sort($keys);
    return $have === $keys;
}

/**
 * Pure shape check for a decoded rendered.json, matching exactly what
 * wgct_render_firewall() records and wgct_write_rendered() writes: 'at'
 * int, 'failed' bool, 'error' string, 'enabled' bool, 'pins' with 'wan' a
 * list of {wan_if string, family string, endpoints list<string>}, 'inner'
 * list<string> and 'log' a list of {tunnel string, name string, type (one of
 * WGCT_RULE_TYPES), interface string, family string, endpoints list<string>},
 * 'mss' a list of {interface string, family string, max_mss int}
 * -- and no other keys at any level. A record of any other shape (hand-edited,
 * truncated, from another version) reads as no record at all, so every reader
 * sees either this shape or null, never a TypeError or a key that is not there.
 *
 * One older shape is read too: up to 3.14 'mss' held the lines of the clamp's anchor. That record still says
 * which pins pf holds, and that no rule of the ruleset is a clamp, so it reads as its pins with an empty 'mss'.
 * REMOVE WITH 3.14 UPGRADES: this shape goes (the wgct_is_string_list() test of 'mss'); the exact shape stays.
 *
 * So is one of 3.15 or older, whose pins have no 'log': every rule it rendered blocks, so it reads with an empty one.
 * REMOVE WITH 3.15 UPGRADES: this shape goes (the test for pins of 'wan' and 'inner' alone).
 *
 * @param mixed $data whatever json_decode(..., true) returned for
 *                     rendered.json: arbitrary decoded JSON at the file
 *                     boundary, which is why it is mixed
 * @return array|null $data when well-formed (an older record as above), else null
 */
function wgct_validate_rendered(mixed $data): ?array {
    if (!is_array($data) || !wgct_has_exact_keys($data, ['at', 'failed', 'error', 'enabled', 'pins', 'mss'])) {
        return null;
    }
    if (!is_int($data['at']) || !is_bool($data['failed']) || !is_string($data['error'])
        || !is_bool($data['enabled']) || !is_array($data['mss']) || !array_is_list($data['mss'])) {
        return null;
    }
    if (wgct_is_string_list($data['mss'])) {
        $data['mss'] = [];
    }
    foreach ($data['mss'] as $m) {
        if (!is_array($m) || !wgct_has_exact_keys($m, ['interface', 'family', 'max_mss'])
            || !is_string($m['interface']) || !is_string($m['family']) || !is_int($m['max_mss'])) {
            return null;
        }
    }
    /* REMOVE WITH 3.15 UPGRADES */
    if (is_array($data['pins']) && wgct_has_exact_keys($data['pins'], ['wan', 'inner'])) {
        $data['pins']['log'] = [];
    }
    $pins = $data['pins'];
    if (!is_array($pins) || !wgct_has_exact_keys($pins, ['wan', 'inner', 'log'])
        || !is_array($pins['wan']) || !array_is_list($pins['wan']) || !wgct_is_string_list($pins['inner'])
        || !is_array($pins['log']) || !array_is_list($pins['log'])) {
        return null;
    }
    foreach ($pins['wan'] as $w) {
        if (!is_array($w) || !wgct_has_exact_keys($w, ['wan_if', 'family', 'endpoints'])
            || !is_string($w['wan_if']) || !is_string($w['family']) || !wgct_is_string_list($w['endpoints'])) {
            return null;
        }
    }
    foreach ($pins['log'] as $l) {
        if (!is_array($l) || !wgct_has_exact_keys($l, ['tunnel', 'name', 'type', 'interface', 'family', 'endpoints'])
            || !is_string($l['tunnel']) || !is_string($l['name']) || !in_array($l['type'], WGCT_RULE_TYPES, true)
            || !is_string($l['interface']) || !is_string($l['family']) || !wgct_is_string_list($l['endpoints'])) {
            return null;
        }
    }
    return $data;
}

/**
 * The only reader of rendered.json: every caller (freshness.php, lib/view.php,
 * the Tunnels API, site tooling) goes through here and so through
 * wgct_validate_rendered().
 *
 * @return array|null the record, or null when there is none or it is malformed
 */
function wgct_read_rendered(): ?array {
    $raw = wgct_read_state_file(WGCT_RENDERED_FILE, WGCT_RENDERED_MAX_BYTES);
    return $raw !== null ? wgct_validate_rendered(json_decode($raw, true)) : null;
}

/**
 * The only reader of a state file the plugin trusts. The file must be a regular file (never a
 * symlink), owned by root and no larger than $maxBytes; anything else reads as absent. PHP has no
 * O_NOFOLLOW, so the check comes before the read; the state directories being root 0700 is what makes the
 * remaining race unreachable.
 *
 * @param string $path
 * @param int    $maxBytes
 * @return string|null the content, or null when the file is absent or not trustworthy
 */
function wgct_read_state_file(string $path, int $maxBytes): ?string {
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
 * Create a state directory 0700 (mkdir() honours the umask, so chmod() follows), and tighten one that
 * already exists. A path that is not a plain directory is refused.
 *
 * @param string $dir
 * @return bool true when $dir is a directory with mode 0700
 */
function wgct_state_dir(string $dir): bool {
    if (is_link($dir) || (file_exists($dir) && !is_dir($dir))) {
        return false;
    }
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        return false;
    }
    return @chmod($dir, 0700);
}

/**
 * Atomic write via a same-directory temp file (tempnam() creates it 0600,
 * and rename() keeps that mode). Never throws; a temp-file, write or rename
 * failure is logged and reported through the return value instead.
 *
 * @param string $path
 * @param string $data
 * @return bool
 */
function wgct_write_file_atomic(string $path, string $data): bool {
    $dir = dirname($path);
    if (!wgct_state_dir($dir)) {
        wgct_log(LOG_ERR, '[wgct-render] could not create ' . $dir . ' as a 0700 directory');
        return false;
    }
    $tmp = tempnam($dir, pathinfo($path, PATHINFO_FILENAME));
    if ($tmp === false) {
        wgct_log(LOG_ERR, '[wgct-render] could not create a temp file in ' . $dir);
        return false;
    }
    if (file_put_contents($tmp, $data) === false) {
        wgct_log(LOG_ERR, '[wgct-render] could not write ' . $tmp);
        @unlink($tmp);
        return false;
    }
    if (!rename($tmp, $path)) {
        wgct_log(LOG_ERR, '[wgct-render] could not rename ' . $tmp . ' to ' . $path);
        @unlink($tmp);
        return false;
    }
    return true;
}

/**
 * Never throws; every failure (encode, temp file, write, rename) is logged
 * and reported through the return value instead.
 *
 * @param array $r the rendered record
 * @return bool
 */
function wgct_write_rendered(array $r): bool {
    $json = json_encode($r);
    if ($json === false) {
        wgct_log(LOG_ERR, '[wgct-render] could not encode the rendered record: ' . json_last_error_msg());
        return false;
    }
    return wgct_write_file_atomic(WGCT_RENDERED_FILE, $json);
}

/**
 * Fingerprint of what is wanted, so freshness.php can tell "still waiting for
 * the reload I already asked for" apart from "what I'm waiting for moved while
 * I was waiting". Pure.
 *
 * @param array $wanted wgct_wanted_render()
 * @return string
 */
function wgct_wanted_hash(array $wanted): string {
    return md5(json_encode([$wanted['pins'], $wanted['mss']]));
}

/**
 * @param array $record wgct_wanted_render() or a rendered record
 * @return bool true iff it holds at least one rule pf should have: a WAN pin, an inner-source block, a log-only rule
 *              or an MSS clamp
 */
function wgct_enforces(array $record): bool {
    return $record['pins']['wan'] !== [] || $record['pins']['inner'] !== [] || $record['pins']['log'] !== []
        || $record['mss'] !== [];
}

/**
 * How many of the rules pf should hold it does not. Pure; freshness.php runs
 * `pfctl -sr` and hands the result to wgct_freshness_plan() as $missing.
 * A rule to endpoints is held only with every one of them: the tunnels bound to one WAN share the label of its block
 * rule, so a label that is there says nothing of a tunnel that joined the rule since. Any other rule is held when its
 * label is there.
 *
 * @param list<string> $ruleLines `pfctl -sr` lines; pf prints each rule's label as label "<32 hex>"
 * @param list<array>  $rules     the rule confs pf should hold (wgct_rules_looked_for())
 * @return int the number of distinct labels of $rules that pf does not hold, or not with every endpoint
 */
function wgct_missing_labels(array $ruleLines, array $rules): int {
    $ruleText = implode("\n", $ruleLines);
    $missing = [];
    foreach ($rules as $rule) {
        $label = $rule['label'];
        $absent = array_filter(wgct_rule_endpoints($rule), fn (string $ip): bool => !wgct_pf_holds_endpoint($ruleLines, $label, $ip));
        if ($absent !== [] || !str_contains($ruleText, 'label "' . $label . '"')) {
            $missing[$label] = true;
        }
    }
    return count($missing);
}

/**
 * Whether /tmp/rules.debug.error (already confirmed present and non-empty by
 * the caller) counts as evidence that the render at $renderedAt never
 * actually reached pf. filter.inc stamps this file, then restores the old
 * ruleset, when `pfctl -f /tmp/rules.debug` fails; the hook stamps
 * rendered.json's 'at' from inside the same filter_configure_sync, usually
 * in the same second as the pfctl call, so the comparison must not require
 * the error file to be strictly newer.
 *
 * @param int $mtime      mtime of /tmp/rules.debug.error
 * @param int $renderedAt rendered.json's 'at'
 * @return bool
 */
function wgct_error_file_stale(int $mtime, int $renderedAt): bool {
    return $mtime >= $renderedAt;
}

/* the most /tmp/rules.debug.error may hold to count as evidence (filter.inc writes what one pfctl run printed) */
const WGCT_RULES_ERROR_MAX_BYTES = 65536;

/**
 * Whether the text of /tmp/rules.debug.error is what a failed `pfctl -f` prints: a line starts with "pfctl: ". For a
 * ruleset pfctl cannot parse the parser's lines ("/tmp/rules.debug:172: syntax error") come before it. The caller has already read it through wgct_read_state_file(), so it is a
 * root-owned regular file of at most WGCT_RULES_ERROR_MAX_BYTES. Pure.
 *
 * @param string $content
 * @return bool
 */
function wgct_rules_error_shape(string $content): bool {
    return preg_match('/^pfctl: /m', $content) === 1;
}

/**
 * Pure normaliser for whatever json_decode() hands back for freshness.json
 * (including garbage: a hand-edited or truncated file, or one from a future
 * version of this plugin). wgct_freshness_plan()'s $state parameter is
 * type-hinted ?array; handing it anything else (a string, an int, ...) is a
 * TypeError that the try/catch in freshness.php would catch and log every
 * tick, but since freshness.php would exit before ever rewriting the file,
 * a corrupt freshness.json would wedge the reconcile forever. Normalising on
 * read means a corrupt/malformed field is simply treated as absent, and the
 * very next successful run overwrites the file with something well-formed.
 *
 * @param mixed $raw whatever json_decode(..., true) returned: arbitrary
 *                    decoded JSON at the file boundary, which is why it is mixed
 * @return array|null the last reload request, its 'window' clamped to
 *                    [WGCT_RELOAD_SUPPRESS_SECONDS, WGCT_RELOAD_MAX_WINDOW_SECONDS], or null when there is none
 */
function wgct_normalize_freshness_state(mixed $raw): ?array {
    if (!is_array($raw) || !isset($raw['reload']) || !is_array($raw['reload'])) {
        return null;
    }
    $reload = $raw['reload'];
    $window = (int)($reload['window'] ?? WGCT_RELOAD_SUPPRESS_SECONDS);
    $reload['window'] = max(WGCT_RELOAD_SUPPRESS_SECONDS, min($window, WGCT_RELOAD_MAX_WINDOW_SECONDS));
    return $reload;
}

/**
 * @return array|null the last reload request, already normalised -- see wgct_normalize_freshness_state()
 */
function wgct_read_freshness_state(): ?array {
    $raw = wgct_read_state_file(WGCT_FRESHNESS_STATE_FILE, WGCT_STATE_MAX_BYTES);
    $data = $raw !== null ? json_decode($raw, true) : null;
    return wgct_normalize_freshness_state($data);
}

/**
 * Atomic write via a same-directory temp file, like wgct_write_rendered().
 * $reload === null means there is nothing left worth remembering -- the state
 * file is removed instead of written.
 *
 * @param array|null $reload wgct_freshness_plan()'s 'state'
 * @return bool
 */
function wgct_write_freshness_state(?array $reload): bool {
    if ($reload === null) {
        @unlink(WGCT_FRESHNESS_STATE_FILE);
        return true;
    }
    $json = json_encode(['reload' => $reload]);
    if ($json === false) {
        wgct_log(LOG_ERR, '[wgct-render] could not encode the freshness state: ' . json_last_error_msg());
        return false;
    }
    return wgct_write_file_atomic(WGCT_FRESHNESS_STATE_FILE, $json);
}

/**
 * pf's ruleset checksum from `pfctl -si -v` (stdout lines, as exec() returns
 * them). pf recomputes it whenever the main ruleset is loaded, so an unchanged
 * value means the rules pfctl -sr would list are unchanged. It does not say a
 * listing is whole: a load that keeps it (an identical one) still cuts short a
 * listing running at that moment, which only pfctl's stderr shows
 * (wgct_pf_listing_usable()).
 *
 * @param array $siLines
 * @return string|null the value after "Checksum: " (e.g. 0x0123...), null when no such line
 */
function wgct_pf_checksum(array $siLines): ?string {
    foreach ($siLines as $line) {
        if (preg_match('/^Checksum:\s+(0x[0-9a-f]+)\s*$/D', (string)$line, $m) === 1) {
            return $m[1];
        }
    }
    return null;
}

/**
 * Whether pf is disabled, from `pfctl -si` ("Status: Disabled ..." on its first line). Pure.
 *
 * @param list<string> $siLines stdout lines
 * @return bool false also when no line says it
 */
function wgct_pf_disabled(array $siLines): bool {
    return preg_grep('/^Status:\s+Disabled\b/', $siLines) !== [];
}

/**
 * Whether a `pfctl -sr` listing is whole, from its stderr. Every load, an
 * identical one too, makes pfctl stop a listing running at that moment with
 * `pfctl: DIOCGETRULE: Device busy` and exit 0, so a line beginning `pfctl:`
 * makes the listing unusable. pf's ALTQ notices ("No ALTQ support in kernel")
 * do not begin so and change nothing.
 *
 * @param string $stderr the listing's stderr, kept apart from its lines
 * @return bool
 */
function wgct_pf_listing_usable(string $stderr): bool {
    foreach (preg_split('/\R/', $stderr) ?: [] as $line) {
        if (str_starts_with(ltrim($line), 'pfctl:')) {
            return false;
        }
    }
    return true;
}

/**
 * /sbin/pfctl with $args and no shell, its stdout lines split as exec() would
 * and its stderr apart: stderr goes to a temporary file (so a long listing
 * cannot block on a full pipe) and never reaches the lines. A pfctl that
 * cannot be started, or no temporary file for its stderr, reads as a failed
 * run (rc -1), not as a listing cut short.
 *
 * @param array $args list<string>
 * @return array ['rc' => int, 'lines' => list<string>, 'err' => string]
 */
function wgct_pfctl_run(array $args): array {
    $errFile = tempnam(sys_get_temp_dir(), 'wgct_pfctl');
    if ($errFile === false) {
        return ['rc' => -1, 'lines' => [], 'err' => 'pfctl: no temporary file for its stderr'];
    }
    try {
        $pipes = [];
        $proc = proc_open(
            array_merge(['/sbin/pfctl'], $args),
            [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $errFile, 'w']],
            $pipes
        );
        if (!is_resource($proc)) {
            return ['rc' => -1, 'lines' => [], 'err' => 'pfctl: could not be started'];
        }
        $out = (string)stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $rc = proc_close($proc);
        $err = (string)@file_get_contents($errFile);
    } finally {
        @unlink($errFile);
    }
    /* as exec() returns them: one entry per line, trailing whitespace stripped, no final empty line */
    $lines = $out === '' ? [] : array_map('rtrim', explode("\n", rtrim($out, "\n")));
    return ['rc' => $rc, 'lines' => $lines, 'err' => $err];
}

/**
 * The failure text for a wgct_pfctl_run() whose rc is not 0: pfctl's exit
 * status, or for a run that never started (rc -1) the reason when one is
 * known, so a log line reads "exit -1" only when nothing better exists.
 *
 * @param string $what the command as the text names it, e.g. 'pfctl -sr'
 * @param array  $run  wgct_pfctl_run()'s result
 * @return string
 */
function wgct_pfctl_failure(string $what, array $run): string {
    $reason = trim($run['err']);
    return $run['rc'] === -1 && $reason !== ''
        ? $what . ' failed (' . $reason . ')'
        : $what . ' failed (exit ' . $run['rc'] . ')';
}

/**
 * Identifies what freshness looks for in pf: the rules' labels, and the endpoints under each, as wgct_missing_labels()
 * does. The order, repeats and an address's notation do not matter. Pure.
 *
 * @param array $rules the rule confs pf should hold (wgct_rules_looked_for())
 * @return string md5 of the sorted distinct lines, `label` for a rule without endpoints, else `label endpoint` for each
 */
function wgct_labels_hash(array $rules): string {
    $lines = [];
    foreach ($rules as $rule) {
        $endpoints = wgct_rule_endpoints($rule);
        $lines = array_merge($lines, $endpoints === [] ? [$rule['label']]
            : array_map(fn (string $ip): string => $rule['label'] . ' ' . $ip, $endpoints));
    }
    $lines = array_values(array_unique($lines));
    sort($lines, SORT_STRING);
    return md5(implode("\n", $lines));
}

/**
 * Whether the last listing's result still holds: pf's ruleset and the labels
 * and endpoints looked for are both the ones the record was made from, and pf
 * held every one. A recorded miss is never reused: it is what freshness acts on, and
 * the listing that counted it may have been cut short by a load that kept the
 * checksum, so while it stands every run lists again.
 *
 * @param array|null  $record     wgct_read_observed()
 * @param string|null $checksum   pf's checksum now, null when unreadable
 * @param string      $labelsHash wgct_labels_hash() of the rules looked for
 * @return int|null the recorded missing_labels (0) to reuse, null when pf must be listed
 */
function wgct_observed_reuse(?array $record, ?string $checksum, string $labelsHash): ?int {
    if ($record === null || $checksum === null || $record['missing_labels'] > 0
        || $record['checksum'] !== $checksum || $record['labels_hash'] !== $labelsHash) {
        return null;
    }
    return $record['missing_labels'];
}

/**
 * Lists pf's rules and proves no ruleset load ran meanwhile: the checksum read
 * before the listing must equal the one read after it, and the listing must be
 * whole (an identical load keeps the checksum but still cuts it short, which
 * $listing reports as null), else it is retried (once, by default) and never
 * used.
 *
 * The caller has already read the checksum for the reuse decision and passes
 * that read as $first, so the first pair costs one read before the listing,
 * not two. A caller whose first read failed does not call this (an unreadable
 * checksum lists as before and records nothing). A listing that failed is
 * $listing throwing, left to the caller. An empty listing is a valid one.
 *
 * @param string   $first    the checksum the caller read before calling
 * @param callable $checksum (): ?string, pf's checksum now, null when unreadable
 * @param callable $listing  (): ?list<string>, the `pfctl -sr` lines, null when
 *                           pfctl cut the listing short (wgct_pf_listing_usable())
 * @param int      $pairs    how many reads-around-a-listing to try
 * @return array|null ['checksum' => string, 'lines' => list<string>] of the first
 *                    whole listing the reads around it agree on; null when a read
 *                    is unreadable or $pairs listings were all cut short or
 *                    straddled a load
 */
function wgct_observe_listing(string $first, callable $checksum, callable $listing, int $pairs = 2): ?array {
    $before = $first;
    for ($i = 0; $i < $pairs; $i++) {
        if ($i > 0) {
            $before = $checksum();
        }
        if ($before === null) {
            return null;
        }
        $lines = $listing();
        if ($lines === null) {
            continue;
        }
        $after = $checksum();
        if ($after === null) {
            return null;
        }
        if ($after === $before) {
            return ['checksum' => $after, 'lines' => $lines];
        }
    }
    return null;
}

/**
 * pf's rules now, for a caller that shows what pf holds (wgct_rule_rows()): a whole `pfctl -sr` listing that no ruleset
 * load ran through, as freshness takes it. With an unreadable checksum a whole listing counts, tried twice. While pf is
 * disabled (core's "Disable all packet filtering") it still lists the rules of the last load and enforces none, so there
 * are none. It records nothing. pfctl needs root.
 *
 * @param (callable(list<string>): array{rc: int, lines: list<string>, err: string})|null $pfctl runs pfctl; default wgct_pfctl_run()
 * @return list<string>|null the lines, null when no usable listing came
 */
function wgct_pf_rule_lines(?callable $pfctl = null): ?array {
    $pfctl ??= wgct_pfctl_run(...);
    $info = function () use ($pfctl): array {
        $run = $pfctl(['-si', '-v']);
        return $run['rc'] === 0 ? $run['lines'] : [];
    };
    $listing = function () use ($pfctl): ?array {
        $run = $pfctl(['-sr']);
        return $run['rc'] === 0 && wgct_pf_listing_usable($run['err']) ? $run['lines'] : null;
    };
    $first = $info();
    if (wgct_pf_disabled($first)) {
        return [];
    }
    $before = wgct_pf_checksum($first);
    if ($before === null) {
        return $listing() ?? $listing();
    }
    return wgct_observe_listing($before, fn (): ?string => wgct_pf_checksum($info()), $listing)['lines'] ?? null;
}

/**
 * Why no listing could be used, and whether that is a fault. Both listings
 * cut short or straddled by a ruleset load is expected in a reload burst and
 * clears itself (the next run lists again), so it is no failure to report; a
 * checksum that turned unreadable seconds after it was read is one.
 *
 * @param bool $checksumUnreadable whether a checksum read inside wgct_observe_listing() was unreadable
 * @return array ['error' => string, 'transient' => bool]
 */
function wgct_unobserved_listing(bool $checksumUnreadable): array {
    return $checksumUnreadable
        ? ['error' => 'pf\'s ruleset checksum became unreadable around pfctl -sr', 'transient' => false]
        : ['error' => 'pfctl -sr listed twice, each time during a ruleset load', 'transient' => true];
}

/**
 * Pure normaliser for whatever json_decode() hands back for observed.json, as
 * wgct_normalize_freshness_state() is for freshness.json: a corrupt record
 * reads as none, so freshness lists and the next run rewrites it.
 *
 * @param mixed $data arbitrary decoded JSON at the file boundary, which is why it is mixed
 * @return array|null array{checksum: string, labels_hash: string, missing_labels: int}
 */
function wgct_normalize_observed(mixed $data): ?array {
    if (!is_array($data) || !wgct_has_exact_keys($data, ['checksum', 'labels_hash', 'missing_labels'])
        || !is_string($data['checksum']) || !is_string($data['labels_hash'])
        || !is_int($data['missing_labels']) || $data['missing_labels'] < 0) {
        return null;
    }
    return [
        'checksum' => $data['checksum'],
        'labels_hash' => $data['labels_hash'],
        'missing_labels' => $data['missing_labels'],
    ];
}

/**
 * @return array|null array{checksum: string, labels_hash: string, missing_labels: int}, null when absent or corrupt
 */
function wgct_read_observed(): ?array {
    $raw = wgct_read_state_file(WGCT_OBSERVED_FILE, WGCT_STATE_MAX_BYTES);
    return wgct_normalize_observed($raw !== null ? json_decode($raw, true) : null);
}

/**
 * Atomic write via a same-directory temp file, like wgct_write_freshness_state().
 *
 * @param array $record array{checksum: string, labels_hash: string, missing_labels: int}
 * @return bool
 */
function wgct_write_observed(array $record): bool {
    $json = json_encode($record);
    if ($json === false) {
        wgct_log(LOG_ERR, '[wgct-render] could not encode the observed record: ' . json_last_error_msg());
        return false;
    }
    return wgct_write_file_atomic(WGCT_OBSERVED_FILE, $json);
}

/**
 * Poll for an exclusive flock on $path: retry LOCK_EX|LOCK_NB every $pollMs
 * for up to $timeoutMs rather than blocking without bound. Shared by
 * freshness.php (which can run inside a configd action, configctl wgclienttunnels reconcile) and
 * the gateway lock in lib/apply.php (which waits at most 120 s).
 * The lock is held for as long as the returned object is referenced; the
 * process exiting releases it.
 *
 * @param string $path
 * @param int    $timeoutMs
 * @param int    $pollMs
 * @return \SplFileObject|null the open, locked file, or null when another
 *                             holder still held the lock at the timeout
 * @throws \RuntimeException when the lock file cannot be opened
 */
function wgct_poll_lock(string $path, int $timeoutMs, int $pollMs): ?\SplFileObject {
    if (dirname($path) === WGCT_RUN_DIR) {
        wgct_state_dir(WGCT_RUN_DIR);
    }
    /* 'e' = close-on-exec: a caller that exec()s or leaves a detached child
     * running (freshness's filter reload; anything the gateway-locked apply
     * starts) must not have that child inherit the lock */
    $file = new \SplFileObject($path, 'ce');
    $waited = 0;
    while (!$file->flock(LOCK_EX | LOCK_NB)) {
        if ($waited >= $timeoutMs) {
            return null;
        }
        usleep($pollMs * 1000);
        $waited += $pollMs;
    }
    return $file;
}

/**
 * @return string|null the hash of the failure freshness.php last reported, or null
 */
function wgct_read_freshness_error_hash(): ?string {
    $raw = wgct_read_state_file(WGCT_FRESHNESS_ERROR_FILE, WGCT_STATE_MAX_BYTES);
    $hash = $raw !== null ? trim($raw) : '';
    return $hash !== '' ? $hash : null;
}

/**
 * @param string|null $hash the failure hash to remember (written 0600), or
 *                          null to remove the file
 * @return bool
 */
function wgct_write_freshness_error_hash(?string $hash): bool {
    if ($hash === null) {
        if (is_file(WGCT_FRESHNESS_ERROR_FILE)) {
            return unlink(WGCT_FRESHNESS_ERROR_FILE);
        }
        return true;
    }
    return wgct_write_file_atomic(WGCT_FRESHNESS_ERROR_FILE, $hash . "\n");
}

/**
 * Report how a freshness.php run ended, hash-deduplicated through
 * WGCT_FRESHNESS_ERROR_FILE (wgct_failure_log_plan): LOG_ERR once per
 * distinct failure rather than every reconcile tick, and LOG_NOTICE
 * "freshness recovered" once, removing the file, on the next clean run.
 *
 * @param string|null $error what went wrong this run, or null for a clean run
 */
function wgct_report_freshness_outcome(?string $error): void {
    $prior = wgct_read_freshness_error_hash();
    $plan = wgct_failure_log_plan($prior, $error !== null ? md5($error) : null);
    if ($plan['log_error']) {
        wgct_log(LOG_ERR, '[wgct-render] ' . $error);
    }
    if ($plan['log_recovery']) {
        wgct_log(LOG_NOTICE, '[wgct-render] freshness recovered');
    }
    if ($plan['fail_hash'] !== $prior) {
        wgct_write_freshness_error_hash($plan['fail_hash']);
    }
}

/**
 * The freshness decision, pure over its inputs: freshness.php does the I/O around it (rendered.json,
 * /tmp/rules.debug.error through wgct_error_file_stale(), what pf holds through wgct_missing_labels(),
 * freshness.json), then acts on the plan and persists $plan['state'].
 *
 * Every repair is a filter reload, which renders the rules again. One is asked for when, most urgent first:
 *   1. there is no rendered record but something to enforce (wgct_enforces()): a
 *      disabled or empty plugin has nothing to enforce and must not spin on this
 *   1b. enabled with something to enforce, but no footprint and no fallback record ($footprintRecorded false: a box
 *      upgraded from a release that wrote none), so the first reconcile records the footprint a later failed render
 *      falls back to; a footprint still not written is asked for again only as the rate limit below allows
 *   2. the rendered pins differ from the wanted ones (also pins to none: the stale pins still need removing)
 *   3. the rendered MSS clamp differs from the wanted one
 *   4. /tmp/rules.debug.error is at least as new as the render (the main ruleset load failed and the old one
 *      was restored, so the rules may never have reached pf), only when the render holds any: an unrelated ruleset
 *      failure while this plugin renders nothing is not its to fix
 *   5. the render is marked failed, again only when its record holds any rule
 *   6. pf does not hold every label the rendered rules produce, each with its endpoints ($missing > 0); skipped with
 *      $missing null (pf could not be read)
 * Otherwise there is nothing to do, reason "current": the record matches what is wanted and, when $missing is known,
 * pf holds what the record says.
 *
 * Reload requests are rate-limited with exponential back-off: a repeat for the same wanted rules (wgct_wanted_hash())
 * within the current window of the last request is suppressed. The window starts at WGCT_RELOAD_SUPPRESS_SECONDS and
 * doubles (capped at WGCT_RELOAD_MAX_WINDOW_SECONDS) on each repeat for the same hash; a change of hash resets it. A
 * negative elapsed time (the clock stepped back) is never "within the window", so the request is allowed.
 * $plan['state'] is what freshness.php persists in freshness.json (null clears it); the caller logs at
 * $state['notified'] going false to true.
 *
 * @param array      $wanted     wgct_wanted_render()'s ['enabled','pins','mss']
 * @param array|null $rendered   wgct_read_rendered()'s record, or null
 * @param int|null   $errorMtime mtime of /tmp/rules.debug.error, or null
 *                                unless the caller has already established
 *                                the file exists, is non-empty, and
 *                                wgct_error_file_stale() of it and
 *                                $rendered['at'] is true
 * @param array|null $state      wgct_read_freshness_state()
 * @param int        $now        current time
 * @param int|null   $missing    wgct_missing_labels() (possibly the recorded count, see wgct_observed_reuse()), or
 *                                null when pf could not be read (pfctl exited non-zero, or every listing straddled a
 *                                ruleset load)
 * @param bool       $footprintRecorded a footprint or a fallback record exists
 *                                (wgct_read_footprint(), wgct_read_fallback())
 * @return array{reload: bool, reason: string, state: ?array}
 */
function wgct_freshness_plan(array $wanted, ?array $rendered, ?int $errorMtime, ?array $state, int $now, ?int $missing,
    bool $footprintRecorded): array {
    $reason = null;
    if ($rendered === null) {
        if (!wgct_enforces($wanted)) {
            return ['reload' => false, 'reason' => 'nothing rendered yet', 'state' => null];
        }
        $reason = 'no rendered record';
    } elseif ($wanted['enabled'] && wgct_enforces($wanted) && !$footprintRecorded) {
        $reason = 'no footprint recorded';
    } elseif ($rendered['pins'] !== $wanted['pins']) {
        $reason = 'pins changed';
    } elseif ($rendered['mss'] !== $wanted['mss']) {
        $reason = 'MSS clamp changed';
    } elseif ($errorMtime !== null && wgct_enforces($rendered)) {
        $reason = 'main ruleset load failed since the last render';
    } elseif ($rendered['failed'] && wgct_enforces($rendered)) {
        $reason = 'previous render failed';
    } elseif (!$rendered['failed'] && $missing !== null && $missing > 0) {
        $reason = 'rendered rules missing from pf';
    }
    if ($reason === null) {
        return ['reload' => false, 'reason' => 'current', 'state' => null];
    }

    $hash = wgct_wanted_hash($wanted);
    $sameHash = $state !== null && ($state['wanted_hash'] ?? null) === $hash;
    $priorWindow = $sameHash ? (int)($state['window'] ?? WGCT_RELOAD_SUPPRESS_SECONDS) : WGCT_RELOAD_SUPPRESS_SECONDS;
    $elapsed = $sameHash ? $now - (int)($state['requested_at'] ?? 0) : null;
    if ($elapsed !== null && $elapsed >= 0 && $elapsed < $priorWindow) {
        return [
            'reload' => false,
            'reason' => $reason . '; filter reload suppressed (rate-limited)',
            'state' => [
                'requested_at' => $state['requested_at'],
                'wanted_hash' => $hash,
                'notified' => true,
                'window' => $priorWindow,
            ],
        ];
    }
    return [
        'reload' => true,
        'reason' => $reason,
        'state' => [
            'requested_at' => $now,
            'wanted_hash' => $hash,
            'notified' => false,
            'window' => $sameHash ? min($priorWindow * 2, WGCT_RELOAD_MAX_WINDOW_SECONDS) : WGCT_RELOAD_SUPPRESS_SECONDS,
        ],
    ];
}

/**
 * Whether the rules of 3.14's MSS anchor can go: an upgrade left the marker, the render is what is wanted, and pf was
 * read and holds every rule of it. Until then the loaded ruleset may be 3.14's, or the one core restored after a
 * failed load, and it clamps through the anchor. Pure.
 * REMOVE WITH 3.14 UPGRADES: this function goes.
 *
 * @param bool     $marker  WGCT_OLD_ANCHOR_FILE exists
 * @param array    $plan    wgct_freshness_plan()
 * @param int|null $missing as given to wgct_freshness_plan()
 * @return bool
 */
function wgct_old_anchor_due(bool $marker, array $plan, ?int $missing): bool {
    return $marker && $plan['reason'] === 'current' && $missing === 0;
}

/**
 * Hash-deduplicated logging decision for something retried every reconcile
 * tick: a failure that keeps recurring with the same hash logs once (not
 * every tick), a different failure logs again, and the first success after
 * a failure logs a recovery once. Only the logging is throttled; the caller
 * retries regardless.
 *
 * @param string|null $priorHash the failure hash last persisted, or null
 * @param string|null $failHash  this attempt's failure hash, or null when it succeeded
 * @return array ['log_error' => bool, 'log_recovery' => bool, 'fail_hash' => string|null]
 *               fail_hash is what the caller should now persist (null
 *               clears it, on success).
 */
function wgct_failure_log_plan(?string $priorHash, ?string $failHash): array {
    if ($failHash === null) {
        return ['log_error' => false, 'log_recovery' => $priorHash !== null, 'fail_hash' => null];
    }
    return ['log_error' => $priorHash !== $failHash, 'log_recovery' => false, 'fail_hash' => $failHash];
}

/**
 * The plugins_firewall hook body. Never throws.
 *
 * Returns whether the wanted rule set is registered: true once the render registered its rules, false when anything
 * before or during the registration failed. On false the hook enforces the footprint instead
 * (wgclienttunnels_firewall_at()). A render that registered its rules also records them as the footprint: every rule
 * while the plugin is enabled, the empty footprint while it is disabled.
 *
 * $wanted, $writer, $footprinter and $log are injectable so the self-test runs every path without config, the
 * filesystem or syslog.
 *
 * @param \OPNsense\Firewall\Plugin $fw          core's firewall plugin registry
 * @param callable|null             $wanted      returns wgct_wanted_render()'s shape; default wgct_wanted_render
 * @param array|null                $rendered    out: the record this call rendered
 * @param callable|null             $writer      (array $record): bool; default wgct_write_rendered
 * @param callable|null             $footprinter (array $footprint): bool; default wgct_write_footprint
 * @param callable|null             $log         (int $priority, string $message): void; default wgct_log
 * @return bool true when the wanted rule set is registered
 */
function wgct_render_firewall(
    \OPNsense\Firewall\Plugin $fw,
    ?callable $wanted = null,
    ?array &$rendered = null,
    ?callable $writer = null,
    ?callable $footprinter = null,
    ?callable $log = null
): bool {
    $none = ['enabled' => false, 'pins' => WGCT_NO_PINS, 'mss' => []];
    $at = time();
    $writer = $writer ?? 'wgct_write_rendered';
    $footprinter = $footprinter ?? 'wgct_write_footprint';
    $log = $log ?? 'wgct_log';
    $registered = false;
    $rules = [];
    try {
        $w = $wanted !== null ? $wanted() : wgct_wanted_render();
        $w = $w['enabled'] ? $w : $none;
        /* every conf is built before the first is registered, so a malformed pin set registers none */
        $rules = wgct_rules($w['pins'], $w['mss']);
        wgclienttunnels_register($fw, $rules);
        $registered = true;
        $rendered = ['at' => $at, 'failed' => false, 'error' => '', 'enabled' => $w['enabled'], 'pins' => $w['pins'], 'mss' => $w['mss']];
    } catch (\Throwable $e) {
        $rendered = ['at' => $at, 'failed' => true, 'error' => $e->getMessage()] + $none;
        $log(LOG_ERR, '[wgct-render] rules not rendered: ' . $e->getMessage());
    }
    try {
        $writer($rendered);
    } catch (\Throwable $e) {
        $log(LOG_ERR, '[wgct-render] could not write ' . WGCT_RENDERED_FILE . ': ' . $e->getMessage());
    }
    if ($registered) {
        try {
            $footprinter(wgct_footprint_record($at, $rules));
        } catch (\Throwable $e) {
            $log(LOG_ERR, '[wgct-render] could not write ' . WGCT_FOOTPRINT_FILE . ': ' . $e->getMessage());
        }
    }
    return $registered;
}

/**
 * The footprint a render records: the rule confs it registered; the hook gives each its priority as a render does. A
 * disabled render records no rules: "nothing to hold", which is not "no footprint". Pure.
 *
 * @param int   $at    the render's time
 * @param array $rules the confs registered (wgct_rules())
 * @return array{at: int, rules: list<array>}
 */
function wgct_footprint_record(int $at, array $rules): array {
    return ['at' => $at, 'rules' => array_values($rules)];
}

/**
 * Never throws; an encode or write failure is logged and reported through the return value, and the previous
 * footprint stays.
 *
 * @param array $record wgct_footprint_record()
 * @return bool
 */
function wgct_write_footprint(array $record): bool {
    $json = json_encode($record, JSON_INVALID_UTF8_SUBSTITUTE);
    if ($json === false) {
        wgct_log(LOG_ERR, '[wgct-render] could not encode the footprint: ' . json_last_error_msg());
        return false;
    }
    if (strlen($json) > WGCT_FOOTPRINT_MAX_BYTES) {
        wgct_log(LOG_WARNING, '[wgct-render] the footprint is ' . strlen($json) . ' bytes, over the '
            . WGCT_FOOTPRINT_MAX_BYTES . ' the hook reads, so a failed render would find none');
    }
    return wgct_write_file_atomic(WGCT_FOOTPRINT_FILE, $json);
}

/**
 * @return array|null the footprint, through the hook's reader (wgclienttunnels_read_footprint()), or null
 */
function wgct_read_footprint(): ?array {
    return wgclienttunnels_read_footprint(WGCT_FOOTPRINT_FILE);
}

/**
 * @return array|null the hook's fallback note, through its reader (wgclienttunnels_read_fallback()), or null
 */
function wgct_read_fallback(): ?array {
    return wgclienttunnels_read_fallback(WGCT_FALLBACK_FILE);
}

/**
 * The render state the views show, and where the plugin's pins in pf come from. Pure.
 *   - fallback.json present: the global, non-blocking render-fallback finding; pf holds the footprint's rules,
 *     with the plugin enabled or not (the hook enforces the footprint either way);
 *   - otherwise, with the plugin enabled, no rendered record or a failed one: render-failed, and pf holds no plugin
 *     pin;
 *   - otherwise no finding, and pf holds what the render emits (wgct_pinned()).
 *
 * @param bool       $enabled   the plugin is enabled
 * @param array|null $rendered  wgct_read_rendered()
 * @param array|null $fallback  wgct_read_fallback()
 * @param array|null $footprint wgct_read_footprint()
 * @return array{finding: ?array, pins_from: string, rules: list<array>} pins_from is render, footprint or none;
 *               rules are the footprint's while pins_from is footprint, else []
 */
function wgct_render_state(bool $enabled, ?array $rendered, ?array $fallback, ?array $footprint): array {
    if ($fallback !== null) {
        $detail = 'pf enforces the pins recorded at ' . date('Y-m-d H:i:s', $fallback['footprint_at'])
            . '; the render has failed since ' . date('Y-m-d H:i:s', $fallback['at']) . ': ' . $fallback['reason'];
        return ['finding' => wgct_finding('render-fallback', $detail), 'pins_from' => 'footprint',
                'rules' => $footprint !== null ? $footprint['rules'] : []];
    }
    if ($enabled && ($rendered === null || $rendered['failed'])) {
        $detail = $rendered === null
            ? 'no render recorded since boot or deploy, or the last filter reload could not run the plugin'
            : $rendered['error'];
        return ['finding' => wgct_finding('render-failed', $detail), 'pins_from' => 'none', 'rules' => []];
    }
    return ['finding' => null, 'pins_from' => 'render', 'rules' => []];
}

/**
 * The rule confs whose labels and endpoints freshness looks for in pf: every rendered rule's
 * while there is a rendered record, the footprint's while the hook enforces it (no record, fallback.json present),
 * else none. Pure.
 *
 * @param array|null $rendered  wgct_read_rendered()
 * @param array|null $fallback  wgct_read_fallback()
 * @param array|null $footprint wgct_read_footprint()
 * @return list<array>
 */
function wgct_rules_looked_for(?array $rendered, ?array $fallback, ?array $footprint): array {
    if ($rendered !== null) {
        return wgct_rules($rendered['pins'], $rendered['mss']);
    }
    return $fallback !== null && $footprint !== null ? $footprint['rules'] : [];
}

/**
 * Self-test for the render wrapper. No config, no pf, no live state file; its files lie in fixture directories of
 * its own.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_render_selftest(): int {
    $fail = 0;
    $total = 0;
    /* what the real state files are before the cases run: no case may write them */
    $realState = function (): array {
        $state = [];
        foreach ([WGCT_RENDERED_FILE, WGCT_FOOTPRINT_FILE, WGCT_FALLBACK_FILE] as $file) {
            clearstatcache(true, $file);
            $state[$file] = file_exists($file) ? [@md5_file($file), @filemtime($file), @fileinode($file)] : null;
        }
        return $state;
    };
    $realBefore = $realState();

    /* A stand-in for core's \OPNsense\Firewall\Plugin: a subclass, so it
     * satisfies wgct_render_firewall()'s parameter type, whose constructor
     * skips the parent's (which reads config) and which only records what is
     * registered. The parent's own $anchors is private, so this class's
     * public $anchors is a separate property. */
    $makeFw = function (): \OPNsense\Firewall\Plugin {
        return new class extends \OPNsense\Firewall\Plugin {
            public array $rules = [];
            public array $anchors = [];
            public function __construct() {}
            /* Core 26.7.9 added $origin; the extra optional parameter keeps this valid for older cores too. */
            public function registerFilterRule($prio, $conf, $defaults = null, $origin = 'default') { $this->rules[] = [$prio, $conf]; }
            public function registerAnchor($name, $type = 'fw', $priority = 0, $placement = 'tail', $quick = false) { $this->anchors[] = [$name, $type, $placement]; }
        };
    };

    /* every render here passes its own writer, footprint writer and log: the defaults write the real files (the last
     * case checks they are untouched) */
    $written = [];
    $recorded = [];
    $logged = [];
    $writer = function (array $record) use (&$written): bool {
        $written[] = $record;
        return true;
    };
    $footprinter = function (array $record) use (&$recorded): bool {
        $recorded[] = $record;
        return true;
    };
    $logger = function (int $priority, string $message) use (&$logged): void {
        $logged[] = [$priority, $message];
    };

    $pins = ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []];
    $mss = [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336]];

    $fw = $makeFw();
    $rendered = null;
    $ret = wgct_render_firewall($fw, fn (): array => ['enabled' => true, 'pins' => $pins, 'mss' => $mss], $rendered,
        $writer, $footprinter, $logger);
    $ok = $ret === true && $fw->anchors === []
        && $fw->rules === [[WGCT_CLAMP_PRIORITY, wgct_clamp_rules($mss)[0]],
                           [WGCT_PIN_PRIORITY, wgct_pin_rules($pins)[0]], [WGCT_PIN_PRIORITY, wgct_pin_rules($pins)[1]]]
        && $rendered['failed'] === false && $rendered['enabled'] === true
        && $rendered['pins'] === $pins && $rendered['mss'] === $mss
        && $written === [$rendered] && count($recorded) === 1 && $logged === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] render_firewall: enabled => the clamp at priority 0, then the pins at 99999, no anchor, one record and one footprint\n", $ok ? 'PASS' : 'FAIL');

    /* core's Rules page (Firewall/filter_rule.volt) files a row by the first digit of its sort_order,
     * sprintf("%06d.1%06d", priority, sequence): 0 automatic (early), 2 floating, 3 group, 4 interface,
     * 5 automatic (late), 6 defunct. A row in any other band has no group, the page's grouping throws,
     * and it shows no rules at all. The pins belong after core's early automatic rules (up to 10000) and
     * before every floating rule, i.e. at the top of band 0. */
    $band = substr(sprintf('%06d', WGCT_PIN_PRIORITY), 0, 1);
    $ok = $band === '0' && WGCT_PIN_PRIORITY > 10000;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] render_firewall: pins sit in core's early automatic band (sort_order digit %s), after its own early rules\n", $ok ? 'PASS' : 'FAIL', $band);

    /* the clamp is a match rule without quick, so it must stand before every quick rule: core's lowest priority is 1 */
    $ok = WGCT_CLAMP_PRIORITY === 0 && substr(sprintf('%06d', WGCT_CLAMP_PRIORITY), 0, 1) === '0';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] render_firewall: the clamp sits before core's first rule, in the same band as the pins\n", $ok ? 'PASS' : 'FAIL');

    /* a render that fails records the failure, leaves the footprint alone and logs once, at err */
    $written = $recorded = [];
    $fw = $makeFw();
    $rendered = null;
    $ret = wgct_render_firewall($fw, function (): array {
        throw new \TypeError('boom');
    }, $rendered, $writer, $footprinter, $logger);
    $ok = $ret === false && $fw->rules === [] && $fw->anchors === [] && $rendered['failed'] === true && $rendered['error'] === 'boom'
        && $written === [$rendered] && $recorded === [] && $logged === [[LOG_ERR, '[wgct-render] rules not rendered: boom']];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] render_firewall: \$wanted throws => no rules, the failure recorded and logged once, the footprint kept\n", $ok ? 'PASS' : 'FAIL');

    $written = $recorded = [];
    $fw = $makeFw();
    $rendered = null;
    wgct_render_firewall($fw, fn (): array => ['enabled' => false, 'pins' => WGCT_NO_PINS, 'mss' => []],
        $rendered, $writer, $footprinter, $logger);
    $ok = $fw->rules === [] && $fw->anchors === []
        && $rendered['failed'] === false && $rendered['enabled'] === false && $rendered['mss'] === [] && count($recorded) === 1;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] render_firewall: disabled => no rules, and the empty record\n", $ok ? 'PASS' : 'FAIL');

    /* every conf is built before the first is registered */
    $fw = $makeFw();
    $rendered = null;
    $badPins = ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => 'not-an-array']], 'inner' => [], 'log' => []];
    wgct_render_firewall($fw, fn (): array => ['enabled' => true, 'pins' => $badPins, 'mss' => $mss], $rendered,
        $writer, $footprinter, $logger);
    $ok = $fw->rules === [] && $rendered['failed'] === true && $rendered['pins'] === WGCT_NO_PINS
        && $rendered['mss'] === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] render_firewall: malformed pins => nothing is registered, the clamp included, and the failure is recorded\n", $ok ? 'PASS' : 'FAIL');

    $fw = $makeFw();
    $rendered = null;
    $escaped = null;
    $logged = [];
    $boom = function (array $record): bool {
        throw new \RuntimeException('write boom');
    };
    try {
        $ret = wgct_render_firewall($fw, fn (): array => ['enabled' => true, 'pins' => $pins, 'mss' => $mss], $rendered,
            $boom, $boom, $logger);
    } catch (\Throwable $e) {
        $escaped = $e;
    }
    $ok = $escaped === null && $ret === true && $rendered['failed'] === false && $rendered['pins'] === $pins
        && array_column($logged, 0) === [LOG_ERR, LOG_ERR];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] render_firewall: a writer that throws is caught and logged; the rules are registered\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_freshness_plan: pure, no I/O */
    $wanted = ['enabled' => true, 'pins' => $pins, 'mss' => $mss];
    $wantedDisabled = ['enabled' => false, 'pins' => WGCT_NO_PINS, 'mss' => []];
    $otherPins = ['wan' => [['wan_if' => 'opt2', 'family' => 'inet', 'endpoints' => ['198.51.100.20']]], 'inner' => [], 'log' => []];
    $thirdPins = ['wan' => [['wan_if' => 'opt3', 'family' => 'inet', 'endpoints' => ['198.51.100.30']]], 'inner' => [], 'log' => []];
    $otherMss = [['interface' => 'opt12', 'family' => 'inet', 'max_mss' => 1200]];
    $current = ['at' => 1000, 'failed' => false, 'error' => '', 'enabled' => true, 'pins' => $pins, 'mss' => $mss];
    $currentEmpty = ['at' => 1000, 'failed' => false, 'error' => '', 'enabled' => false, 'pins' => WGCT_NO_PINS, 'mss' => []];

    $p = wgct_freshness_plan($wanted, null, null, null, 1000, null, true);
    $ok = $p['reload'] === true && $p['state'] !== null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: no rendered record, wanted has pins => reload\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wantedDisabled, null, null, null, 1000, null, true);
    $ok = $p['reload'] === false && $p['state'] === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: no rendered record, wanted disabled/empty => nothing\n", $ok ? 'PASS' : 'FAIL');

    $wantedMssOnly = ['enabled' => true, 'pins' => WGCT_NO_PINS, 'mss' => $mss];
    $p = wgct_freshness_plan($wantedMssOnly, null, null, null, 1000, null, true);
    $ok = $p['reload'] === true && $p['state'] !== null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: no rendered record, wanted has no pins but wants MSS => reload\n", $ok ? 'PASS' : 'FAIL');

    $r = $current;
    $r['pins'] = $otherPins;
    $p = wgct_freshness_plan($wanted, $r, null, null, 1000, null, true);
    $ok = $p['reload'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: pins differ => reload\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wantedDisabled, $current, null, null, 1000, null, true);
    $ok = $p['reload'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: wanted disabled but rendered still carries pins => reload (removes them)\n", $ok ? 'PASS' : 'FAIL');

    $r = $current;
    $r['mss'] = $otherMss;
    $p = wgct_freshness_plan($wanted, $r, null, null, 1000, null, true);
    $ok = $p['reload'] === true && $p['reason'] === 'MSS clamp changed' && $p['state'] !== null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: the clamp differs => reload\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wantedDisabled, ['pins' => WGCT_NO_PINS] + $current, null, null, 1000, 0, true);
    $ok = $p['reload'] === true && $p['reason'] === 'MSS clamp changed';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: a disabled plugin whose record still holds a clamp => reload (removes it)\n", $ok ? 'PASS' : 'FAIL');

    /* enabled, rules wanted, no footprint and no fallback record (upgraded from a release that wrote none): the
     * first reconcile asks for the reload that records the footprint, as for no rendered record */
    $p1 = wgct_freshness_plan($wanted, $current, null, null, 1000, 0, false);
    $ok = $p1['reload'] === true && $p1['reason'] === 'no footprint recorded' && $p1['state'] !== null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: enabled, pins wanted, the render current but no footprint and no fallback => reload\n", $ok ? 'PASS' : 'FAIL');
    $p2 = wgct_freshness_plan($wanted, $current, null, $p1['state'], 1010, 0, true);
    $ok = $p2['reload'] === false && $p2['reason'] === 'current' && $p2['state'] === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: no loop: once that reload has recorded a footprint the next plan is current\n", $ok ? 'PASS' : 'FAIL');
    $p3 = wgct_freshness_plan($wanted, $current, null, $p1['state'], 1010, 0, false);
    $ok = $p3['reload'] === false && $p3['state'] !== null && $p3['state']['notified'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: a footprint that is still not recorded is asked for again only past the rate limit\n", $ok ? 'PASS' : 'FAIL');
    $p = wgct_freshness_plan($wantedDisabled, $currentEmpty, null, null, 1000, 0, false);
    $q = wgct_freshness_plan($wantedMssOnly, ['pins' => WGCT_NO_PINS] + $current, null, null, 1000, 0, false);
    $ok = $p['reload'] === false && $p['reason'] === 'current' && $q['reload'] === true && $q['reason'] === 'no footprint recorded';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: no footprint => no reload for it with the plugin disabled, one when only the clamp is wanted\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_error_file_stale: pure boundary check, same-second counts as stale */
    $ok = wgct_error_file_stale(1000, 1000) === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] error_file_stale: equal seconds => stale\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_error_file_stale(999, 1000) === false;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] error_file_stale: one second earlier => not stale\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_error_file_stale(1001, 1000) === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] error_file_stale: one second later => stale\n", $ok ? 'PASS' : 'FAIL');

    /* as pfctl leaves it for a ruleset it cannot parse: the parser's lines first, its own last */
    $ok = wgct_rules_error_shape("/tmp/rules.debug:172: syntax error\npfctl: Syntax error in config file: pf rules not loaded\n") === true
        && wgct_rules_error_shape("pfctl: DIOCXCOMMIT: Device busy\n") === true
        && wgct_rules_error_shape('pfctl: no newline') === true
        && wgct_rules_error_shape('') === false
        && wgct_rules_error_shape("/tmp/rules.debug:172: syntax error\n") === false
        && wgct_rules_error_shape("some text that names pfctl: in passing\n") === false;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] rules_error_shape: a line of pfctl's own, after the parser's lines or alone\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wanted, $current, 1000, null, 1000, null, true);
    $ok = $p['reload'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: rules.debug.error at the same second as the render => reload\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wanted, $current, 1500, null, 1600, null, true);
    $ok = $p['reload'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: rules.debug.error newer than the render => reload\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wantedMssOnly, ['pins' => WGCT_NO_PINS] + $current, 1500, null, 1600, null, true);
    $ok = $p['reload'] === true && $p['reason'] === 'main ruleset load failed since the last render';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: only the clamp is enforced and the last ruleset load failed => reload\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wantedDisabled, $currentEmpty, 1500, null, 1600, null, true);
    $ok = $p['reload'] === false && $p['state'] === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: rules.debug.error present but nothing is rendered or wanted => nothing\n", $ok ? 'PASS' : 'FAIL');

    $r = $current;
    $r['failed'] = true;
    $r['error'] = 'boom';
    $p = wgct_freshness_plan($wanted, $r, null, null, 1000, null, true);
    $ok = $p['reload'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: a failed render, pins non-empty => reload\n", $ok ? 'PASS' : 'FAIL');

    $r = $currentEmpty;
    $r['failed'] = true;
    $r['error'] = 'boom';
    $p = wgct_freshness_plan($wantedDisabled, $r, null, null, 1000, null, true);
    $ok = $p['reload'] === false;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: a failed render, but nothing to enforce => nothing\n", $ok ? 'PASS' : 'FAIL');

    /* rate limiting with exponential back-off */
    $r = $current;
    $r['pins'] = $otherPins;
    $p1 = wgct_freshness_plan($wanted, $r, null, null, 1000, null, true);
    $ok = $p1['reload'] === true && $p1['state']['notified'] === false && $p1['state']['window'] === WGCT_RELOAD_SUPPRESS_SECONDS;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: first reload request => state recorded, window = base, not yet notified\n", $ok ? 'PASS' : 'FAIL');

    $p2 = wgct_freshness_plan($wanted, $r, null, $p1['state'], 1010, null, true);
    $ok = $p2['reload'] === false
        && $p1['state']['notified'] === false && $p2['state']['notified'] === true
        && $p2['state']['requested_at'] === $p1['state']['requested_at']
        && $p2['state']['window'] === $p1['state']['window'];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: repeat within the window, same pins => suppressed, first-time notify, window unchanged\n", $ok ? 'PASS' : 'FAIL');

    $p3 = wgct_freshness_plan($wanted, $r, null, $p2['state'], 1020, null, true);
    $ok = $p3['reload'] === false && $p3['state']['notified'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: further repeat, already notified => suppressed quietly (no new notify transition)\n", $ok ? 'PASS' : 'FAIL');

    $now = 1000 + $p1['state']['window'];
    $p4 = wgct_freshness_plan($wanted, $r, null, $p1['state'], $now, null, true);
    $ok = $p4['reload'] === true && $p4['state']['window'] === 2 * WGCT_RELOAD_SUPPRESS_SECONDS;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: repeat after the window elapses, same hash => reload allowed, window doubles\n", $ok ? 'PASS' : 'FAIL');

    /* keep doubling until it hits the cap: 300 -> 600 -> 1200 -> 2400 -> 3600 -> 3600 */
    $state = $p4['state'];
    $now += $state['window'];
    $expected = [1200, 2400, 3600, 3600];
    $backoffOk = true;
    foreach ($expected as $want) {
        $pn = wgct_freshness_plan($wanted, $r, null, $state, $now, null, true);
        if ($pn['reload'] !== true || $pn['state']['window'] !== $want) {
            $backoffOk = false;
        }
        $state = $pn['state'];
        $now += $state['window'];
    }
    $fail += $backoffOk ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: back-off keeps doubling, capped at %d\n", $backoffOk ? 'PASS' : 'FAIL', WGCT_RELOAD_MAX_WINDOW_SECONDS);

    $wanted2 = ['enabled' => true, 'pins' => $thirdPins, 'mss' => $mss];
    $p5 = wgct_freshness_plan($wanted2, $r, null, $p1['state'], 1010, null, true);
    $ok = $p5['reload'] === true && $p5['state']['window'] === WGCT_RELOAD_SUPPRESS_SECONDS;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: repeat within the window but the wanted pins changed => reload allowed, window resets to base\n", $ok ? 'PASS' : 'FAIL');

    $backStepped = ['requested_at' => 5000, 'wanted_hash' => wgct_wanted_hash($wanted), 'notified' => false, 'window' => 300];
    $p = wgct_freshness_plan($wanted, $r, null, $backStepped, 1000, null, true);
    $ok = $p['reload'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: negative elapsed (clock stepped back) => never suppressed\n", $ok ? 'PASS' : 'FAIL');

    $noRequestedAt = ['wanted_hash' => wgct_wanted_hash($wanted), 'notified' => false, 'window' => 300];
    $p = wgct_freshness_plan($wanted, $r, null, $noRequestedAt, 1000, null, true);
    $ok = $p['reload'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: state missing requested_at => allowed\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan(['mss' => $otherMss] + $wanted, $r, null, $p1['state'], 1010, null, true);
    $ok = $p['reload'] === true && $p['state']['window'] === WGCT_RELOAD_SUPPRESS_SECONDS;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: repeat within the window but the wanted clamp changed => reload allowed, window resets to base\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wanted, $current, null, $p1['state'], 1010, null, true);
    $ok = $p['reload'] === false && $p['reason'] === 'current' && $p['state'] === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: pins and mss both current => nothing, stale state cleared\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_normalize_freshness_state: pure, so a corrupt freshness.json
     * (hand-edited, truncated, or from an incompatible future version) never
     * reaches wgct_freshness_plan()'s ?array-typed $state as anything but
     * a well-formed array or null -- no TypeError, no forever-wedged reconcile. */
    $state = ['requested_at' => 100, 'wanted_hash' => 'x', 'notified' => false, 'window' => 600];
    $ok = wgct_normalize_freshness_state(null) === null && wgct_normalize_freshness_state('garbage') === null
        && wgct_normalize_freshness_state(['reload' => 'garbage']) === null && wgct_normalize_freshness_state([]) === null
        && wgct_normalize_freshness_state(['reload' => null]) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] normalize_freshness_state: anything but a reload request reads as none\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_normalize_freshness_state(['reload' => $state]) === $state
        && wgct_normalize_freshness_state(['reload' => $state, 'anchor_fail_hash' => 'abc']) === $state;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] normalize_freshness_state: a reload request reads as itself, as does one 3.14 wrote beside its anchor's hash\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_normalize_freshness_state(['reload' => ['window' => 999999999] + $state])['window'] === WGCT_RELOAD_MAX_WINDOW_SECONDS
        && wgct_normalize_freshness_state(['reload' => ['window' => -5] + $state])['window'] === WGCT_RELOAD_SUPPRESS_SECONDS;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] normalize_freshness_state: a window outside the limits is clamped to them\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_missing_labels: pure over pfctl's output lines */
    $rules = wgct_rules($pins, $mss);
    $ruleLines = array_merge(['scrub on em0 all fragment reassemble'], wgct_selftest_pf_lines($rules));
    $ok = count($rules) === 3 && count($ruleLines) === 5 && wgct_missing_labels($ruleLines, $rules) === 0
        && wgct_missing_labels(array_slice($ruleLines, 0, 3), $rules) === 1
        && wgct_missing_labels([], $rules) === 3 && wgct_missing_labels([], []) === 0;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] missing_labels: counts the rendered labels pf does not hold\n", $ok ? 'PASS' : 'FAIL');

    /* pf still enforcing the inner-source rule as 3.5_1 rendered it (from ! (self), labelled by interface only), or a
     * clamp of another value: the label differs, so freshness sees the current rule missing and reloads the filter */
    $oldLines = array_merge(array_slice($ruleLines, 0, 3),
        ['block drop out log quick on wg1 inet6 from ! (self) to any label "' . md5('wgct-pin-inner-' . $pins['inner'][0]) . '"']);
    $otherClamp = wgct_rules($pins, [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1300]]);
    $ok = wgct_missing_labels($oldLines, $rules) === 1 && wgct_missing_labels($ruleLines, $otherClamp) === 1;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] missing_labels: pf holds the 3.5_1 inner-source rule, or a clamp of another value => its replacement counts as missing\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_freshness_plan with what pf holds */
    $p = wgct_freshness_plan($wanted, $current, null, null, 1000, 0, true);
    $ok = $p === ['reload' => false, 'reason' => 'current', 'state' => null];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: record current and pf holds every label => current\n", $ok ? 'PASS' : 'FAIL');

    $pm1 = wgct_freshness_plan($wanted, $current, null, null, 1000, 1, true);
    $ok = $pm1['reload'] === true && $pm1['reason'] === 'rendered rules missing from pf' && $pm1['state'] !== null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: record current but a label (the clamp's, say) is missing from pf => reload\n", $ok ? 'PASS' : 'FAIL');

    $pm2 = wgct_freshness_plan($wanted, $current, null, $pm1['state'], 1010, 1, true);
    $ok = $pm2['reload'] === false
        && $pm2['reason'] === 'rendered rules missing from pf; filter reload suppressed (rate-limited)';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: labels still missing within the window => reload suppressed by the same rate limit\n", $ok ? 'PASS' : 'FAIL');

    $p = wgct_freshness_plan($wanted, $current, null, null, 1000, null, true);
    $ok = $p === ['reload' => false, 'reason' => 'current', 'state' => null];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness_plan: pf could not be read (null) => decided from the record alone\n", $ok ? 'PASS' : 'FAIL');

    /* the rules of 3.14's anchor go only once pf holds every rule that replaces them */
    $plan = wgct_freshness_plan($wanted, $current, null, null, 1000, 0, true);
    $ok = wgct_old_anchor_due(true, $plan, 0) === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] anchor retirement: due with the marker, a current plan and no label missing\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_old_anchor_due(false, $plan, 0) === false
        && wgct_old_anchor_due(true, $plan, null) === false
        && wgct_old_anchor_due(true, $plan, 1) === false
        && wgct_old_anchor_due(true, $pm1, 1) === false && wgct_old_anchor_due(true, $pm2, 1) === false
        && wgct_old_anchor_due(true, wgct_freshness_plan($wanted, $current, 1000, null, 1000, 0, true), 0) === false
        && wgct_old_anchor_due(true, wgct_freshness_plan($wantedDisabled, null, null, null, 1000, 0, true), 0) === false;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] anchor retirement: not without the marker, with labels missing or unread, during a reload request, after a failed load or with no record\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_validate_rendered: pure shape check between json_decode() and
     * every reader of rendered.json */
    $ok = wgct_validate_rendered($current) === $current;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: a well-formed record => returned unchanged\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_validate_rendered(json_decode(json_encode($currentEmpty), true)) === $currentEmpty;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: an empty record after a JSON round trip => returned unchanged\n", $ok ? 'PASS' : 'FAIL');

    $bad = $current;
    unset($bad['error']);
    $ok = wgct_validate_rendered($bad) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: a missing key => null\n", $ok ? 'PASS' : 'FAIL');

    $bad = $current;
    $bad['extra'] = 1;
    $ok = wgct_validate_rendered($bad) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: an unexpected key => null\n", $ok ? 'PASS' : 'FAIL');

    $bad = $current;
    $bad['at'] = '1000';
    $ok = wgct_validate_rendered($bad) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: a wrong type ('at' a string) => null\n", $ok ? 'PASS' : 'FAIL');

    $bad = $current;
    $bad['pins']['wan'][0]['endpoints'] = '198.51.100.10';
    $ok = wgct_validate_rendered($bad) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: a wrong nested type (endpoints not a list) => null\n", $ok ? 'PASS' : 'FAIL');

    $badMss = [['a' => $mss[0]], 'x', [['interface' => 'opt11', 'family' => 'inet']], [$mss[0] + ['extra' => 1]],
               [['max_mss' => '1336'] + $mss[0]], [['interface' => 11] + $mss[0]], [['family' => null] + $mss[0]],
               [$mss[0], 'match on wg1 inet proto tcp all scrub (max-mss 1336)']];
    $ok = array_filter($badMss, fn (mixed $m): bool => wgct_validate_rendered(['mss' => $m] + $current) !== null) === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: mss keyed, or with an entry of another shape => null\n", $ok ? 'PASS' : 'FAIL');

    /* the upgrade from 3.14, whose record holds the anchor's lines: its pins stand, and its clamp is in no rule yet */
    $old = ['mss' => ['match on wg1 inet proto tcp all scrub (max-mss 1336)']] + $current;
    $read = wgct_validate_rendered($old);
    $p = wgct_freshness_plan($wanted, $read, null, null, 1000, 0, true);
    $ok = $read === array_replace($old, ['mss' => []]) && $p['reload'] === true && $p['reason'] === 'MSS clamp changed'
        && wgct_render_state(true, $read, null, null)['finding'] === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: 3.14's record with clamp lines => its pins and no clamp: a reload is asked for, and no finding shows\n", $ok ? 'PASS' : 'FAIL');

    /* the upgrade from 3.15, whose record has no log list: the same record, and nothing to reload for.
     * REMOVE WITH 3.15 UPGRADES: this case goes. */
    $old315 = $current;
    unset($old315['pins']['log']);
    $read = wgct_validate_rendered(json_decode(json_encode($old315), true));
    $ok = $read === $current && array_keys($read['pins']) === ['wan', 'inner', 'log']
        && wgct_freshness_plan($wanted, $read, null, null, 1000, 0, true) === ['reload' => false, 'reason' => 'current', 'state' => null];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: 3.15's record without log => itself with none, and the plan is current\n", $ok ? 'PASS' : 'FAIL');

    /* one tunnel on opt11, bound to opt1, each rule type log only */
    $logPins = ['wan' => [], 'inner' => [], 'log' => [
        ['tunnel' => 'i-a', 'name' => 'tun_a', 'type' => 'inner_source', 'interface' => 'opt11', 'family' => 'inet46', 'endpoints' => []],
        ['tunnel' => 'i-a', 'name' => 'tun_a', 'type' => 'wan_pins', 'interface' => 'opt1', 'family' => 'inet',
         'endpoints' => ['198.51.100.10']],
    ]];
    $currentLog = array_replace($current, ['pins' => $logPins, 'mss' => []]);
    $ok = wgct_validate_rendered(json_decode(json_encode($currentLog), true)) === $currentLog;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: a record with log-only rules after a JSON round trip => returned unchanged\n", $ok ? 'PASS' : 'FAIL');

    [$logInner, $logWan] = $logPins['log'];
    $badLogs = ['x', null, ['a' => $logWan], ['x'], [$logWan + ['extra' => 1]], [['type' => 'pass'] + $logWan], [['type' => 1] + $logWan],
                [['tunnel' => null] + $logWan], [['name' => 5] + $logWan], [['interface' => false] + $logWan],
                [['family' => 4] + $logWan], [['endpoints' => '198.51.100.10'] + $logWan], [['endpoints' => [1]] + $logWan],
                [$logInner, array_diff_key($logWan, ['endpoints' => true])]];
    $ok = array_filter($badLogs, fn (mixed $l): bool
        => wgct_validate_rendered(['pins' => ['log' => $l] + $pins] + $current) !== null) === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: log of another shape, or with a malformed entry => null\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_enforces($currentLog) === true && wgct_enforces($currentEmpty) === false
        && wgct_freshness_plan(['enabled' => true, 'pins' => $logPins, 'mss' => []], null, null, null, 1000, null, true)['reload'] === true;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] enforces: a record that holds only log-only rules still has rules to keep in pf\n", $ok ? 'PASS' : 'FAIL');

    /* log to block and back: the record tells one from the other, and so do pf's labels */
    $pfLines = fn (array $set): array => wgct_selftest_pf_lines(wgct_rules($set, []));
    $wantsBlock = wgct_freshness_plan($wanted, ['pins' => $logPins] + $current, null, null, 1000, 0, true);
    $wantsLog = wgct_freshness_plan(['pins' => $logPins] + $wanted, $current, null, null, 1000, 0, true);
    $ok = [$wantsBlock['reload'], $wantsBlock['reason']] === [true, 'pins changed']
        && [$wantsLog['reload'], $wantsLog['reason']] === [true, 'pins changed']
        && wgct_missing_labels($pfLines($logPins), wgct_rules($pins, [])) === 2
        && wgct_missing_labels($pfLines($pins), wgct_rules($logPins, [])) === 2
        && wgct_missing_labels($pfLines($logPins), wgct_rules($logPins, [])) === 0;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness: a tunnel going from log to block, or back => pins changed; pf still holding the other form misses its labels\n", $ok ? 'PASS' : 'FAIL');

    /* Two tunnels bound to one WAN share its block rule and label. i-b blocks from the start; the reload that should
     * bring the wanted set is cut short, so the record is the wanted set and pf still holds the old one. i-a's endpoint
     * is the first part of i-b's. */
    $shared = fn (array $endpoints, array $log = []): array => ['wan' => [['wan_if' => 'opt1', 'family' => 'inet',
        'endpoints' => $endpoints]], 'inner' => [], 'log' => $log];
    $aLogs = array_replace($logWan, ['endpoints' => ['198.51.100.1']]);
    $both = $shared(['198.51.100.1', '198.51.100.10']);
    foreach ([
        'log to block' => [$shared(['198.51.100.10'], [$aLogs]), $both],
        'none to block' => [$shared(['198.51.100.10']), $both],
        'a changed endpoint' => [$both, $shared(['198.51.100.10', '198.51.100.2'])],
        'a changed endpoint, the new one the first part of the old' => [$shared(['198.51.100.10']), $shared(['198.51.100.1'])],
    ] as $what => [$old, $new]) {
        $record = ['pins' => $new, 'mss' => []] + $current;
        $want = ['enabled' => true, 'pins' => $new, 'mss' => []];
        $plan = fn (array $held): array => wgct_freshness_plan($want, $record, null, null, 1000,
            wgct_missing_labels($pfLines($held), wgct_rules($new, [])), true);
        $cut = $plan($old);
        /* what the last run recorded while the old set was wanted and loaded: pf's checksum is still that one */
        $seen = ['checksum' => '0xaa', 'labels_hash' => wgct_labels_hash(wgct_rules($old, [])), 'missing_labels' => 0];
        $ok = wgct_missing_labels($pfLines($old), wgct_rules($old, [])) === 0
            && wgct_missing_labels($pfLines($old), wgct_rules($new, [])) === 1
            && [$cut['reload'], $cut['reason']] === [true, 'rendered rules missing from pf']
            && wgct_observed_reuse($seen, '0xaa', wgct_labels_hash(wgct_rules($new, []))) === null
            && wgct_observed_reuse($seen, '0xaa', wgct_labels_hash(wgct_rules($old, []))) === 0
            && $plan($new) === ['reload' => false, 'reason' => 'current', 'state' => null];
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] freshness: two tunnels on one WAN, %s, the reload cut short => pf is listed again and the reload asked for; once loaded => current\n",
            $ok ? 'PASS' : 'FAIL', $what);
    }

    /* the wanted render from stored configurations: the glue between the settings, the engine's rows and the pins */
    $uA = '0000000a-0000-4000-8000-00000000000a';
    $gateway = ['uuid' => 'u-wan', 'interface' => 'opt1', 'ipprotocol' => 'inet', 'gateway' => '192.0.2.1', 'monitor' => '',
        'disabled' => false, 'force_down' => false, 'losshigh' => '', 'losslow' => '', 'time_period' => '', 'monitor_disable' => false,
        'monitor_noroute' => false, 'latencylow' => '', 'latencyhigh' => ''];
    $if = fn (string $device): array => ['if' => $device, 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''];
    $core = [
        'instances' => [$uA => ['name' => 'tun_a', 'enabled' => true, 'instance' => '1', 'mtu' => '', 'tunneladdress' => ['192.0.2.2/32'],
            'peers' => ['p-a']]],
        'peers' => ['p-a' => ['name' => 'tun_a', 'serveraddress' => '198.51.100.10', 'serverport' => '51820']],
        'interfaces' => ['opt1' => $if('igc2'), 'opt11' => $if('wg1')],
        'routes' => ['r-a' => ['network' => '198.51.100.10/32', 'gateway' => 'WAN_A', 'enabled' => true]],
        'gateways' => ['WAN_A' => $gateway], 'interface_groups' => [], 'nat_mode' => 'automatic', 'snat' => [], 'groups' => [], 'dns_servers' => [], 'forwarders' => [],
        'ipv6_routes' => true, 'dpinger_defaults' => [],
    ];
    $wantedPins = function (string $settings, string $engine) use ($core): ?array {
        $set = null;
        wgct_selftest_config($settings . $engine, function () use ($core, &$set): bool {
            $set = wgct_wanted_render(fn (): array => $core)['pins'];
            return true;
        });
        return $set;
    };
    $settingsAt = fn (string $version, string $more = ''): string => "<WGClientTunnels version=\"{$version}\"><enabled>1</enabled>"
        . "<wan_pins>1</wan_pins><inner_source>1</inner_source><mss_clamp>1</mss_clamp>{$more}</WGClientTunnels>";
    $engineRow = fn (string $version, string $more = ''): string => "<WGClientTunnelsEngine version=\"{$version}\">"
        . "<tunnels uuid=\"00000e01-0000-4000-8000-000000000e01\"><instance>{$uA}</instance>{$more}</tunnels></WGClientTunnelsEngine>";
    $ok = $wantedPins($settingsAt('3.1.0'), $engineRow('1.1.0')) === $pins
        && $wantedPins($settingsAt('3.2.0'), $engineRow('1.2.0')) === $pins;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] wanted_render: 3.15's stored settings and rows, before and after the model versions rise => the pins block\n", $ok ? 'PASS' : 'FAIL');

    $ok = $wantedPins($settingsAt('3.1.0'), "<WGClientTunnelsEngine version=\"1.0.0\"><managed>{$uA}</managed></WGClientTunnelsEngine>") === $pins
        && $wantedPins($settingsAt('3.0.0', "<managed>{$uA}</managed><held/>"), '') === $pins;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] wanted_render: while a migration is pending => the older version's list, and its pins block as 3.15 rendered them\n", $ok ? 'PASS' : 'FAIL');

    $logOf = fn (array $entry): array => [array_replace($entry, ['tunnel' => $uA])];
    $rowLog = '<pins_create>1</pins_create><pins_enabled>0</pins_enabled><inner_create>1</inner_create><inner_enabled>1</inner_enabled>';
    $rowOff = '<pins_create>1</pins_create><pins_enabled>1</pins_enabled><inner_create>0</inner_create><inner_enabled>1</inner_enabled>';
    $ok = $wantedPins($settingsAt('3.2.0'), $engineRow('1.2.0', $rowLog))
            === ['wan' => [], 'inner' => $pins['inner'], 'log' => $logOf($logWan)]
        && $wantedPins($settingsAt('3.2.0'), $engineRow('1.2.0', $rowOff)) === ['wan' => $pins['wan'], 'inner' => [], 'log' => []]
        && $wantedPins($settingsAt('3.2.0', '<inner_source_enabled>0</inner_source_enabled>'), $engineRow('1.2.0'))
            === ['wan' => $pins['wan'], 'inner' => [], 'log' => $logOf($logInner)]
        && $wantedPins('<WGClientTunnels version="3.2.0"><enabled>0</enabled></WGClientTunnels>', $engineRow('1.2.0')) === WGCT_NO_PINS;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] wanted_render: a tunnel's Enabled off, its Create off, or the settings' Enabled off => that rule logs or goes, the other blocks\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_validate_rendered('garbage') === null && wgct_validate_rendered(null) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] validate_rendered: not an array at all => null\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_failure_log_plan: the hash-deduplicated logging decision behind freshness.php's own failures */
    $lp = wgct_failure_log_plan(null, 'h1');
    $ok = $lp === ['log_error' => true, 'log_recovery' => false, 'fail_hash' => 'h1'];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] failure_log_plan: first failure => log_error, hash recorded\n", $ok ? 'PASS' : 'FAIL');

    $lp = wgct_failure_log_plan('h1', 'h1');
    $ok = $lp === ['log_error' => false, 'log_recovery' => false, 'fail_hash' => 'h1'];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] failure_log_plan: the same failure again => quiet\n", $ok ? 'PASS' : 'FAIL');

    $lp = wgct_failure_log_plan('h1', 'h2');
    $ok = $lp === ['log_error' => true, 'log_recovery' => false, 'fail_hash' => 'h2'];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] failure_log_plan: a different failure => logs again, hash updated\n", $ok ? 'PASS' : 'FAIL');

    $lp = wgct_failure_log_plan('h1', null);
    $ok = $lp === ['log_error' => false, 'log_recovery' => true, 'fail_hash' => null];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] failure_log_plan: success after a failure => log_recovery, hash cleared\n", $ok ? 'PASS' : 'FAIL');

    $lp = wgct_failure_log_plan(null, null);
    $ok = $lp === ['log_error' => false, 'log_recovery' => false, 'fail_hash' => null];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] failure_log_plan: success with no prior failure => quiet\n", $ok ? 'PASS' : 'FAIL');

    /* the pf ruleset checksum, the label hash and the observation record */
    $siText = [
        'Status: Enabled for 0 days 01:02:03           Debug: Urgent',
        '',
        'Hostid:   0x12345678',
        'Checksum: 0x0123456789abcdef0123456789abcdef',
        '',
        'State Table                          Total             Rate',
        '  current entries                       42',
    ];
    $ok = wgct_pf_checksum($siText) === '0x0123456789abcdef0123456789abcdef';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] checksum: parsed\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_pf_checksum(array_slice($siText, 0, 3)) === null && wgct_pf_checksum([]) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] checksum: absent is null\n", $ok ? 'PASS' : 'FAIL');

    $pinsA = ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []];
    $pinsB = ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10', '198.51.100.11']]], 'inner' => ['opt11'], 'log' => []];
    $pinsC = ['wan' => [['wan_if' => 'opt2', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []];
    /* the same labels and endpoints, built in another order and with repeats: the precondition proves the order differs */
    $pinsD = [
        'wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10', '198.51.100.11']],
            ['wan_if' => 'opt2', 'family' => 'inet', 'endpoints' => ['198.51.100.20']]],
        'inner' => ['opt11', 'opt12'], 'log' => [],
    ];
    $pinsE = [
        'wan' => [['wan_if' => 'opt2', 'family' => 'inet', 'endpoints' => ['198.51.100.20']],
            ['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.11']],
            ['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.11', '198.51.100.10']]],
        'inner' => ['opt12', 'opt11', 'opt12'], 'log' => [],
    ];
    $ok = array_values(array_unique(array_column(wgct_pin_rules($pinsD), 'label')))
            !== array_values(array_unique(array_column(wgct_pin_rules($pinsE), 'label')))
        && wgct_labels_hash(wgct_pin_rules($pinsD)) === wgct_labels_hash(wgct_pin_rules($pinsE))
        && preg_match('/^[0-9a-f]{32}$/D', wgct_labels_hash(wgct_pin_rules($pinsA))) === 1;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] labels hash: order and duplicates do not matter\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_labels_hash(wgct_pin_rules($pinsA)) !== wgct_labels_hash(wgct_pin_rules($pinsC))
        && wgct_labels_hash(wgct_pin_rules($pinsA)) !== wgct_labels_hash(wgct_pin_rules(array_replace($pinsA, ['inner' => ['opt12']])));
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] labels hash: another label changes it\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_labels_hash(wgct_pin_rules($pinsA)) !== wgct_labels_hash(wgct_pin_rules($pinsB));
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] labels hash: one more endpoint under the same label changes it\n", $ok ? 'PASS' : 'FAIL');

    /* a release that words a description differently must not ask for a reload: nothing the plan goes by holds one */
    $rulesA = wgct_rules($pinsA, $mss);
    $reworded = array_map(fn (array $r): array => array_replace($r, ['descr' => 'another text']), $rulesA);
    $inPf = wgct_selftest_pf_lines($rulesA);
    $wantedA = ['enabled' => true, 'pins' => $pinsA, 'mss' => $mss];
    $renderedA = ['at' => 100, 'failed' => false, 'error' => ''] + $wantedA;
    $ok = $reworded !== $rulesA && wgct_labels_hash($reworded) === wgct_labels_hash($rulesA)
        && wgct_missing_labels($inPf, $reworded) === 0 && wgct_selftest_pf_lines($reworded) === $inPf
        && !str_contains((string)json_encode($wantedA), 'WireGuard Upstream Tunnels')
        && wgct_freshness_plan($wantedA, $renderedA, null, null, 1000, wgct_missing_labels($inPf, $reworded), true)
            === ['reload' => false, 'reason' => 'current', 'state' => null];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] freshness: a rule's description is no part of what asks for a reload\n", $ok ? 'PASS' : 'FAIL');

    $v6 = fn (string $endpoint): array => wgct_pin_rules(['wan' => [['wan_if' => 'opt1', 'family' => 'inet6', 'endpoints' => [$endpoint]]],
        'inner' => [], 'log' => []]);
    $ok = wgct_labels_hash($v6('2001:DB8:0:0::10')) === wgct_labels_hash($v6('2001:db8::10'));
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] labels hash: an endpoint in another notation does not change it\n", $ok ? 'PASS' : 'FAIL');

    /* 3.15 hashed the labels alone. Its record is read, and asks for one new listing, which writes this release's.
     * REMOVE WITH 3.15 UPGRADES: this case goes. */
    $labels315 = array_column(wgct_pin_rules($pinsA), 'label');
    sort($labels315, SORT_STRING);
    $seen315 = wgct_normalize_observed(['checksum' => '0xaa', 'labels_hash' => md5(implode("\n", $labels315)), 'missing_labels' => 0]);
    $ok = $seen315 !== null && wgct_observed_reuse($seen315, '0xaa', wgct_labels_hash(wgct_pin_rules($pinsA))) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] reuse: 3.15's record of the same rules lists again\n", $ok ? 'PASS' : 'FAIL');

    $rec = ['checksum' => '0xaa', 'labels_hash' => 'h1', 'missing_labels' => 3];
    $recWhole = ['checksum' => '0xaa', 'labels_hash' => 'h1', 'missing_labels' => 0];
    $ok = wgct_observed_reuse($recWhole, '0xaa', 'h1') === 0;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] reuse: equal keys reuse the count\n", $ok ? 'PASS' : 'FAIL');

    /* a miss is what freshness acts on, and an identical reload (which keeps the checksum) can be the
     * very listing that miscounted it: never trusted, always listed again */
    $ok = wgct_observed_reuse($rec, '0xaa', 'h1') === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] reuse: a recorded miss lists again\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_observed_reuse($recWhole, '0xbb', 'h1') === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] reuse: another checksum lists\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_observed_reuse($recWhole, '0xaa', 'h2') === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] reuse: another labels hash lists\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_observed_reuse(null, '0xaa', 'h1') === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] reuse: no record lists\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_observed_reuse($recWhole, null, 'h1') === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] reuse: no checksum lists\n", $ok ? 'PASS' : 'FAIL');

    /* $reads feeds the checksum reads in turn (the first is passed in by the caller); every listing
     * returns the next element of $lists (null: pfctl cut it short) and counts itself in $listed */
    $listed = 0;
    $makeObserve = function (array $reads, array $lists) use (&$listed): array {
        $listed = 0;
        return [
            function () use (&$reads): ?string { return array_shift($reads); },
            function () use (&$lists, &$listed): ?array { $listed++; return array_shift($lists); },
        ];
    };

    [$cs, $ls] = $makeObserve(['0xaa'], [['rule one']]);
    $ok = wgct_observe_listing('0xaa', $cs, $ls) === ['checksum' => '0xaa', 'lines' => ['rule one']] && $listed === 1;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: agreeing reads use the listing\n", $ok ? 'PASS' : 'FAIL');

    [$cs, $ls] = $makeObserve(['0xaa', '0xaa'], [[]]);
    $ok = wgct_observe_listing('0xaa', $cs, $ls) === ['checksum' => '0xaa', 'lines' => []] && $listed === 1;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: an empty ruleset is a listing\n", $ok ? 'PASS' : 'FAIL');

    [$cs, $ls] = $makeObserve(['0xcc', '0xcc', '0xcc'], [['old'], ['new']]);
    $ok = wgct_observe_listing('0xbb', $cs, $ls) === ['checksum' => '0xcc', 'lines' => ['new']] && $listed === 2;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: a reload during the listing lists again\n", $ok ? 'PASS' : 'FAIL');

    [$cs, $ls] = $makeObserve(['0xbb', '0xcc', '0xdd'], [['a'], ['b']]);
    $ok = wgct_observe_listing('0xaa', $cs, $ls) === null && $listed === 2;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: two straddled pairs give none\n", $ok ? 'PASS' : 'FAIL');

    [$cs, $ls] = $makeObserve([null], [['a']]);
    $ok = wgct_observe_listing('0xaa', $cs, $ls) === null && $listed === 1;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: an unreadable checksum gives none\n", $ok ? 'PASS' : 'FAIL');

    [$cs, $ls] = $makeObserve(['0xbb', null], [['a'], ['b']]);
    $ok = wgct_observe_listing('0xaa', $cs, $ls) === null && $listed === 1;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: an unreadable checksum before the second listing gives none\n", $ok ? 'PASS' : 'FAIL');

    /* an identical load keeps the checksum yet cuts a listing short: the reads agree and only
     * pfctl's stderr tells (the listing callable returns null) */
    [$cs, $ls] = $makeObserve(['0xaa', '0xaa', '0xaa'], [null, ['whole']]);
    $ok = wgct_observe_listing('0xaa', $cs, $ls) === ['checksum' => '0xaa', 'lines' => ['whole']] && $listed === 2;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: a listing cut short with agreeing reads is listed again\n", $ok ? 'PASS' : 'FAIL');

    [$cs, $ls] = $makeObserve(['0xaa', '0xaa', '0xaa', '0xaa'], [null, null]);
    $ok = wgct_observe_listing('0xaa', $cs, $ls) === null && $listed === 2;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: two listings cut short give none\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_pf_rule_lines() over a pfctl that answers -si and -sr each from its list, the last answer again and again */
    $pfctl = function (array $si, array $sr) use (&$listed): callable {
        $listed = 0;
        return function (array $args) use (&$si, &$sr, &$listed): array {
            if ($args === ['-sr']) {
                $listed++;
                return count($sr) > 1 ? array_shift($sr) : $sr[0];
            }
            return $args === ['-si', '-v'] ? (count($si) > 1 ? array_shift($si) : $si[0]) : ['rc' => 1, 'lines' => [], 'err' => ''];
        };
    };
    $sum = fn (string $digit): array => ['rc' => 0, 'lines' => ['Checksum: 0x' . str_repeat($digit, 32)], 'err' => ''];
    $rules1 = ['rc' => 0, 'lines' => ['rule one'], 'err' => "No ALTQ support in kernel\n"];
    $rules2 = ['rc' => 0, 'lines' => ['rule two'], 'err' => ''];
    $cut = ['rc' => 0, 'lines' => ['ru'], 'err' => "pfctl: DIOCGETRULE: Device busy\n"];
    $failed = ['rc' => 1, 'lines' => ['x'], 'err' => ''];
    $ok = wgct_pf_rule_lines($pfctl([$sum('a')], [$rules1])) === ['rule one'] && $listed === 1
        && wgct_pf_rule_lines($pfctl([$sum('a')], [$cut, $rules2])) === ['rule two']
        && wgct_pf_rule_lines($pfctl([$sum('a'), $sum('b')], [$rules1, $rules2])) === ['rule two'] && $listed === 2;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] rule lines: the first whole listing no load ran through\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_pf_rule_lines($pfctl([$sum('a')], [$cut])) === null && $listed === 2
        && wgct_pf_rule_lines($pfctl([$sum('a')], [$failed])) === null
        && wgct_pf_rule_lines($pfctl([$sum('a'), $sum('b'), $sum('c'), $sum('d')], [$rules1])) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] rule lines: every listing cut short, straddled or failed => null, never a part of one\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_pf_rule_lines($pfctl([$failed], [$cut, $rules2])) === ['rule two']
        && wgct_pf_rule_lines($pfctl([$failed], [$cut])) === null && wgct_pf_rule_lines($pfctl([$failed], [$failed])) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] rule lines: no checksum => a whole listing still counts, as it does for freshness\n", $ok ? 'PASS' : 'FAIL');

    /* what core's "Disable all packet filtering" leaves: pfctl -d, and the rules of the last load still listed */
    $status = fn (string $text, array $more): array => ['rc' => 0, 'lines' => [$text, '', ...$more], 'err' => ''];
    $off = 'Status: Disabled for 0 days 01:02:03          Debug: Urgent';
    $ok = wgct_pf_rule_lines($pfctl([$status($off, $sum('a')['lines'])], [$rules1])) === []
        && wgct_pf_rule_lines($pfctl([$status($off, [])], [$rules1])) === []
        && wgct_pf_rule_lines($pfctl([$status(str_replace('Disabled', 'Enabled', $off), $sum('a')['lines'])], [$rules1])) === ['rule one'];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] rule lines: pf is disabled => none, as it enforces nothing of what it lists\n", $ok ? 'PASS' : 'FAIL');

    $altq = "No ALTQ support in kernel\nALTQ related functions disabled\n";
    $ok = wgct_pf_listing_usable('') && wgct_pf_listing_usable($altq)
        && !wgct_pf_listing_usable($altq . "pfctl: DIOCGETRULE: Device busy\n")
        && !wgct_pf_listing_usable('pfctl: DIOCGETRULE: Device busy');
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: a pfctl: line on stderr makes it unusable, the ALTQ notices alone do not\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_pfctl_failure('pfctl -sr', ['rc' => 1, 'lines' => [], 'err' => 'pfctl: x']) === 'pfctl -sr failed (exit 1)'
        && wgct_pfctl_failure('pfctl -sr', ['rc' => -1, 'lines' => [], 'err' => "pfctl: could not be started\n"])
            === 'pfctl -sr failed (pfctl: could not be started)'
        && wgct_pfctl_failure('pfctl -sr', ['rc' => -1, 'lines' => [], 'err' => ''])
            === 'pfctl -sr failed (exit -1)';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] pfctl failure: the exit status, or the reason for a run that never started (the status when none is known)\n", $ok ? 'PASS' : 'FAIL');

    $straddled = wgct_unobserved_listing(false);
    $unreadable = wgct_unobserved_listing(true);
    $ok = $straddled['transient'] === true && $unreadable['transient'] === false
        && $straddled['error'] !== $unreadable['error']
        && strpbrk($straddled['error'] . $unreadable['error'], '()') === false;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] listing: two straddled pairs are transient, an unreadable checksum is a failure\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_normalize_observed($rec) === $rec
        && wgct_normalize_observed('x') === null
        && wgct_normalize_observed(null) === null
        && wgct_normalize_observed(['checksum' => '0xaa', 'labels_hash' => 'h1']) === null
        && wgct_normalize_observed(['checksum' => '0xaa', 'labels_hash' => 'h1', 'missing_labels' => '3']) === null
        && wgct_normalize_observed(['checksum' => '0xaa', 'labels_hash' => 'h1', 'missing_labels' => 1.5]) === null
        && wgct_normalize_observed(['checksum' => '0xaa', 'labels_hash' => 'h1', 'missing_labels' => -1]) === null
        && wgct_normalize_observed(['checksum' => 5, 'labels_hash' => 'h1', 'missing_labels' => 0]) === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] record: corrupt reads as none\n", $ok ? 'PASS' : 'FAIL');

    /* the trusted-file reader and the state directories, on the files of a fixture */
    $tmp = wgct_selftest_dir('render-state');
    file_put_contents("$tmp/good", '{"a":1}');
    file_put_contents("$tmp/big", str_repeat('x', 100));
    symlink("$tmp/good", "$tmp/link");
    mkdir("$tmp/dir");
    file_put_contents("$tmp/empty", '');
    $read = function (string $path, int $max) {
        return function_exists('wgct_read_state_file') ? wgct_read_state_file($path, $max) : 'undefined';
    };
    $cases = [
        'state reader: a good root-owned regular file reads as its content' => $read("$tmp/good", 64) === '{"a":1}',
        'state reader: an empty file reads as the empty string' => $read("$tmp/empty", 64) === '',
        'state reader: a file exactly at the limit reads' => $read("$tmp/big", 100) === str_repeat('x', 100),
        'state reader: a file over the limit reads as absent' => $read("$tmp/big", 99) === null,
        'state reader: a symlink to a good file reads as absent' => $read("$tmp/link", 64) === null,
        'state reader: a directory reads as absent' => $read("$tmp/dir", 64) === null,
        'state reader: a missing file reads as absent' => $read("$tmp/missing", 64) === null,
    ];
    $ok = function_exists('wgct_state_dir')
        && wgct_state_dir("$tmp/new/sub") && is_dir("$tmp/new/sub")
        && (fileperms("$tmp/new/sub") & 0777) === 0700;
    $cases['state dir: a new directory is created 0700 whatever the umask'] = $ok;
    mkdir("$tmp/loose", 0755);
    chmod("$tmp/loose", 0755);
    $cases['state dir: an existing directory is tightened to 0700']
        = function_exists('wgct_state_dir') && wgct_state_dir("$tmp/loose") && (fileperms("$tmp/loose") & 0777) === 0700;
    $cases['state dir: a regular file in its place is refused']
        = function_exists('wgct_state_dir') && wgct_state_dir("$tmp/good") === false;
    $cases['state dir: a symlink in its place is refused']
        = function_exists('wgct_state_dir') && wgct_state_dir("$tmp/link") === false;
    foreach ($cases as $desc => $ok) {
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] %s\n", $ok ? 'PASS' : 'FAIL', $desc);
    }

    $footprint = wgct_footprint_selftest($makeFw);
    $fail += $footprint['fail'];
    $total += $footprint['total'];

    $ok = $realState() === $realBefore;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] render self-test: the real rendered.json, footprint and fallback.json are untouched by every case\n", $ok ? 'PASS' : 'FAIL');

    printf("%d/%d passed\n", $total - $fail, $total);
    return $fail === 0 ? 0 : 1;
}

/**
 * Self-test for the footprint: what a render records, the hook's
 * copied literals, the hook's readers, the render state the views show and the labels freshness looks for.
 * Writes only the files of a fixture.
 *
 * @param callable $makeFw (): \OPNsense\Firewall\Plugin, wgct_render_selftest()'s recording stand-in
 * @return array{fail: int, total: int}
 */
function wgct_footprint_selftest(callable $makeFw): array {
    $t = ['fail' => 0, 'total' => 0];
    $safely = function (callable $case): bool {
        try {
            return $case();
        } catch (\Throwable $e) {
            printf("       threw %s: %s\n", get_class($e), $e->getMessage());
            return false;
        }
    };
    $pins = ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []];
    $mss = [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336]];
    /* a render whose writers and log are stubs */
    $render = function (callable $wanted) use ($makeFw): array {
        $fw = $makeFw();
        $rendered = null;
        $footprints = [];
        $ret = wgct_render_firewall($fw, $wanted, $rendered, fn (array $r): bool => true,
            function (array $record) use (&$footprints): bool {
                $footprints[] = $record;
                return true;
            }, function (int $priority, string $message): void {
            });
        return ['fw' => $fw, 'rendered' => $rendered, 'footprints' => $footprints, 'ret' => $ret];
    };
    $enabled = fn (): array => ['enabled' => true, 'pins' => $pins, 'mss' => $mss];

    wgct_check($t, 'footprint: (g) a successful enabled render records every rule it registered, the clamp included',
        $safely(function () use ($render, $enabled): bool {
            $r = $render($enabled);
            $f = $r['footprints'][0] ?? [];
            return $r['ret'] === true && count($r['footprints']) === 1 && count($r['fw']->rules) === 3
                && array_keys($f) === ['at', 'rules'] && $f['at'] === $r['rendered']['at']
                && $f['rules'] === array_column($r['fw']->rules, 1) && $f['rules'][0]['type'] === 'match';
        }));
    wgct_check($t, 'footprint: (h) a disabled render records the empty footprint, which is not "no footprint"',
        $safely(function () use ($render): bool {
            $r = $render(fn (): array => ['enabled' => false, 'pins' => WGCT_NO_PINS, 'mss' => []]);
            return $r['ret'] === true && count($r['footprints']) === 1 && $r['footprints'][0]['rules'] === [];
        }));
    wgct_check($t, 'footprint: (i) a failed render (the derivation throws, or the pins are malformed) leaves it untouched',
        $safely(function () use ($render): bool {
            $threw = $render(function (): array {
                throw new \RuntimeException('boom');
            });
            $bad = $render(fn (): array => ['enabled' => true, 'mss' => [],
                'pins' => ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => 'x']], 'inner' => [], 'log' => []]]);
            return $threw['footprints'] === [] && $threw['ret'] === false && $bad['footprints'] === [] && $bad['ret'] === false;
        }));
    wgct_check($t, 'footprint: (j) the hook\'s copied literals equal the priorities and the state paths',
        $safely(function () use ($makeFw, $pins, $mss): bool {
            $inc = (string)@file_get_contents(WGCT_HOOK_FILE);
            preg_match_all('/wgclienttunnels_read_state_file\(\$path, (\d+)\)/', $inc, $max);
            $fw = $makeFw();
            wgclienttunnels_register($fw, wgct_rules($pins, $mss));
            return array_column($fw->rules, 0) === [WGCT_CLAMP_PRIORITY, WGCT_PIN_PRIORITY, WGCT_PIN_PRIORITY]
                && array_column($fw->rules, 1) === wgct_rules($pins, $mss) && $fw->anchors === []
                && $max[1] !== [] && array_unique($max[1]) === [(string)WGCT_FOOTPRINT_MAX_BYTES]
                && str_contains($inc, "'" . WGCT_FOOTPRINT_FILE . "'") && str_contains($inc, "'" . WGCT_RUN_DIR . "'")
                && WGCT_FALLBACK_FILE === WGCT_RUN_DIR . '/fallback.json' && str_contains($inc, "'/fallback.json'")
                && WGCT_RENDERED_FILE === WGCT_RUN_DIR . '/rendered.json' && str_contains($inc, "'/rendered.json'");
        }));
    wgct_check($t, 'footprint: the old anchor\'s name and marker are the ones +POST_INSTALL.pre uses',
        $safely(fn (): bool => WGCT_OLD_ANCHOR === 'wgclienttunnels_mss' && WGCT_OLD_ANCHOR_FILE === '/var/run/wgclienttunnels/old_anchor'));

    wgct_check($t, 'footprint: entry.php\'s copied run directory equals WGCT_RUN_DIR',
        $safely(fn (): bool => str_contains((string)@file_get_contents(dirname(__DIR__) . '/entry.php'),
            "const WGCT_ENTRY_RUN_DIR = '" . WGCT_RUN_DIR . "';")));

    /* the hook's footprint reader, on root-owned files of a fixture */
    $d = wgct_selftest_dir('render-footprint');
    $wanRule = [
        'type' => 'block', 'direction' => 'out', 'quick' => true, 'log' => true, 'interface' => 'opt2',
        'interfacenot' => true, 'ipprotocol' => 'inet', 'protocol' => 'udp', 'to' => '192.0.2.10',
        'label' => md5('wgct-pin-wan-opt2-inet'), 'descr' => 'pin',
    ];
    $innerRule = [
        'type' => 'block', 'direction' => 'out', 'quick' => true, 'log' => true, 'interface' => 'opt3',
        'ipprotocol' => 'inet46', 'from' => 'opt3ip', 'from_not' => true, 'label' => md5('wgct-pin-inner-opt3-opt3ip'),
        'descr' => 'inner',
    ];
    $clampRule = wgct_clamp_rules([['interface' => 'opt3', 'family' => 'inet', 'max_mss' => 1340]])[0];
    /* the log-only rules of a second tunnel, on opt4 and bound to opt2, then with its WAN unresolved */
    $logOnly = [
        ['tunnel' => 'i-b', 'name' => 'tun_b', 'type' => 'inner_source', 'interface' => 'opt4', 'family' => 'inet46', 'endpoints' => []],
        ['tunnel' => 'i-b', 'name' => 'tun_b', 'type' => 'wan_pins', 'interface' => 'opt2', 'family' => 'inet', 'endpoints' => ['192.0.2.11']],
    ];
    [$logInner, $logWan] = wgct_log_rules($logOnly);
    $logAnywhere = wgct_log_rules([['interface' => ''] + $logOnly[1]])[0];
    $good = ['at' => 1760000000, 'rules' => [$clampRule, $wanRule, $innerRule]];
    /* what 3.14 and older recorded, and what an upgrade finds until the first render under this release */
    $legacy = ['at' => 1760000000, 'priority' => 99999, 'anchor' => 'wgclienttunnels_mss',
               'rules' => [$wanRule, $innerRule], 'mss' => ['match on wg1 inet proto tcp all scrub (max-mss 1340)']];
    $read = function (string $content) use ($d): mixed {
        @unlink("$d/fp.json");
        file_put_contents("$d/fp.json", $content);
        return wgclienttunnels_read_footprint("$d/fp.json");
    };
    $with = function (array $changes, ?array $record = null) use ($good): string {
        return json_encode(array_replace($record ?? $good, $changes));
    };
    $old = fn (array $changes): string => $with($changes, $legacy);
    $rule = function (int $i, string $key, mixed $value) use ($good): string {
        $good['rules'][$i][$key] = $value;
        return json_encode($good);
    };
    $without = function (string $key, array $record): string {
        unset($record[$key]);
        return json_encode($record);
    };
    wgct_check($t, 'footprint reader: a good footprint reads as itself',
        $safely(fn (): bool => $read(json_encode($good)) === $good));
    wgct_check($t, 'footprint reader: the empty footprint reads as itself',
        $safely(fn (): bool => $read($with(['rules' => []])) === array_replace($good, ['rules' => []])));
    wgct_check($t, 'footprint reader: what 3.14 recorded reads as itself, and so does its empty footprint',
        $safely(fn (): bool => $read(json_encode($legacy)) === $legacy
            && $read($old(['rules' => [], 'mss' => []])) === array_replace($legacy, ['rules' => [], 'mss' => []])));
    wgct_check($t, 'footprint reader: (g) what a render records reads back unchanged',
        $safely(function () use ($render, $enabled, $read): bool {
            $f = $render($enabled)['footprints'][0] ?? null;
            return $f !== null && $read(json_encode($f)) === $f;
        }));
    wgct_check($t, 'footprint reader: log-only rules, beside block rules or alone, read as themselves',
        $safely(function () use ($read, $good, $clampRule, $logInner, $logWan, $logAnywhere, $wanRule): bool {
            $mixed = array_replace($good, ['rules' => [$clampRule, $logInner, $logWan, $logAnywhere, $wanRule]]);
            $alone = array_replace($good, ['rules' => [$logInner, $logWan]]);
            return $read(json_encode($mixed)) === $mixed && $read(json_encode($alone)) === $alone;
        }));
    wgct_check($t, 'footprint reader: a log-only rule that is quick, does not log, is not outbound, carries a scrub or names no source and no destination is refused',
        $safely(function () use ($read, $good, $logInner, $logWan, $wanRule): bool {
            $refused = true;
            foreach ([$logInner, $logWan] as $conf) {
                foreach ([
                    ['quick' => true] + $conf, array_diff_key($conf, ['quick' => true]),
                    ['log' => false] + $conf, array_diff_key($conf, ['log' => true]),
                    ['direction' => 'in'] + $conf, ['direction' => 'any'] + $conf, array_diff_key($conf, ['direction' => true]),
                    $conf + ['scrub' => 'max-mss 1340'], $conf + ['scrub' => ''], ['protocol' => 'tcp'] + $conf + ['scrub' => 'no-df'],
                    array_diff_key($conf, ['from' => true, 'to' => true]),
                    array_diff_key($conf, ['from' => true, 'to' => true]) + ['from' => '', 'to' => ''],
                ] as $changed) {
                    $refused = $refused && $read(json_encode(array_replace($good, ['rules' => [$wanRule, $changed]]))) === null;
                }
            }
            return $refused;
        }));
    $bad = [
        '(l2) 0 bytes' => '',
        '(l2) truncated JSON' => substr(json_encode($good), 0, -12),
        '(l2) a rules entry holding a nested array' => $rule(1, 'to', ['192.0.2.10']),
        'JSON null' => 'null',
        'a JSON list' => json_encode([$good]),
        'no rules key' => $without('rules', $good),
        'no at key' => $without('at', $good),
        'an extra key' => $with(['extra' => 1]),
        'at as a string' => $with(['at' => '1760000000']),
        'at as a float' => $with(['at' => 1760000000.5]),
        'rules as an object' => $with(['rules' => ['a' => $wanRule]]),
        'rules as a string' => $with(['rules' => 'x']),
        'a rule that is a string' => $with(['rules' => ['x']]),
        'an empty rule' => $with(['rules' => [[]]]),
        'a rule key outside the fixed set' => $rule(1, 'gateway', 'WAN_A'),
        'a rule value that is a number' => $rule(2, 'quick', 1),
        'a rule value that is null' => $rule(2, 'descr', null),
        'a rule that neither blocks nor matches' => $rule(1, 'type', 'pass'),
        'a rule label that is not 32 hex digits' => $rule(1, 'label', 'wgct-pin'),
        'a block rule with a scrub' => $rule(1, 'scrub', 'max-mss 1340'),
        'a clamp rule that is quick' => $rule(0, 'quick', true),
        'a clamp rule for UDP' => $rule(0, 'protocol', 'udp'),
        'a clamp rule with another scrub option' => $rule(0, 'scrub', 'max-mss 1336 no-df'),
        'a clamp rule whose value pf would not load' => $rule(0, 'scrub', 'max-mss 65536'),
        'a clamp rule whose scrub ends in a newline' => $rule(0, 'scrub', "max-mss 1336\n"),
        'a clamp rule with no scrub' => $with(['rules' => [array_diff_key($clampRule, ['scrub' => true])]]),
        'a clamp rule on no interface' => $with(['rules' => [array_diff_key($clampRule, ['interface' => true])]]),
        '3.14\'s shape with a match rule' => $old(['rules' => [$clampRule]]),
        '3.14\'s shape with a log-only rule' => $old(['rules' => [$logWan]]),
        '3.14\'s shape without mss' => $without('mss', $legacy),
        '3.14\'s shape with an extra key' => $old(['extra' => 1]),
        '3.14\'s shape with priority as a string' => $old(['priority' => '99999']),
        '(l2) 3.14\'s shape with the anchor Wgct_mss' => $old(['anchor' => 'Wgct_mss']),
        '3.14\'s shape with a hyphen in the anchor' => $old(['anchor' => 'wgct-mss']),
        '3.14\'s shape with an empty anchor' => $old(['anchor' => '']),
        '3.14\'s shape with a number as the anchor' => $old(['anchor' => 5]),
        '3.14\'s shape with mss as an object' => $old(['mss' => ['a' => 'x']]),
        '3.14\'s shape with mss holding a number' => $old(['mss' => [1340]]),
    ];
    foreach ($bad as $what => $content) {
        wgct_check($t, "footprint reader: $what reads as no footprint", $safely(fn (): bool => $read($content) === null));
    }

    /* what the hook registers from each shape */
    wgct_check($t, 'footprint: registering one puts the clamp at 0 and the pins at 99999, with no anchor',
        $safely(function () use ($makeFw, $good, $clampRule, $wanRule, $innerRule): bool {
            $fw = $makeFw();
            wgclienttunnels_register_footprint($fw, $good);
            return $fw->anchors === [] && $fw->rules === [[0, $clampRule], [99999, $wanRule], [99999, $innerRule]];
        }));
    wgct_check($t, 'footprint: registering one with a log-only and a block rule puts both at 99999, in its order, each as it was recorded',
        $safely(function () use ($makeFw, $good, $clampRule, $logWan, $innerRule): bool {
            $fw = $makeFw();
            wgclienttunnels_register_footprint($fw, array_replace($good, ['rules' => [$clampRule, $logWan, $innerRule]]));
            return $fw->rules === [[0, $clampRule], [99999, $logWan], [99999, $innerRule]];
        }));
    wgct_check($t, 'footprint: what a render with log-only rules registers and records is the clamp at 0, then the log-only rules and the blocks at 99999',
        $safely(function () use ($render, $read, $pins, $mss, $logOnly, $logInner, $logWan): bool {
            $r = $render(fn (): array => ['enabled' => true, 'pins' => array_replace($pins, ['log' => $logOnly]), 'mss' => $mss]);
            $f = $r['footprints'][0] ?? [];
            [$wan, $inner] = wgct_pin_rules($pins);
            return $r['fw']->rules === [[WGCT_CLAMP_PRIORITY, wgct_clamp_rules($mss)[0]], [WGCT_PIN_PRIORITY, $logInner],
                    [WGCT_PIN_PRIORITY, $logWan], [WGCT_PIN_PRIORITY, $wan], [WGCT_PIN_PRIORITY, $inner]]
                && $f['rules'] === array_column($r['fw']->rules, 1) && $read(json_encode($f)) === $f;
        }));
    wgct_check($t, 'footprint: malformed log-only rules fail the render, which registers nothing and leaves the footprint to the hook',
        $safely(function () use ($render, $pins, $mss): bool {
            $r = $render(fn (): array => ['enabled' => true, 'pins' => array_replace($pins, ['log' => ['x']]), 'mss' => $mss]);
            return $r['ret'] === false && $r['fw']->rules === [] && $r['footprints'] === [] && $r['rendered']['failed'] === true;
        }));
    wgct_check($t, 'legacy footprint: registering 3.14\'s puts its rules at 99999 and calls its anchor, whose rules pf still holds',
        $safely(function () use ($makeFw, $legacy, $wanRule, $innerRule): bool {
            $fw = $makeFw();
            wgclienttunnels_register_footprint($fw, $legacy);
            return $fw->anchors === [['wgclienttunnels_mss', 'fw', 'head']]
                && $fw->rules === [[99999, $wanRule], [99999, $innerRule]];
        }));

    /* the hook's fallback.json reader */
    $readFallback = function (string $content) use ($d): mixed {
        @unlink("$d/fallback.json");
        file_put_contents("$d/fallback.json", $content);
        return wgclienttunnels_read_fallback("$d/fallback.json");
    };
    $fb = ['at' => 1760000100, 'reason' => 'plugin library missing', 'footprint_at' => 1760000000];
    wgct_check($t, 'fallback reader: a good record reads as itself; any other shape reads as none',
        $safely(fn (): bool => $readFallback(json_encode($fb)) === $fb
            && $readFallback(json_encode(array_replace($fb, ['at' => '1']))) === null
            && $readFallback(json_encode(array_replace($fb, ['reason' => 5]))) === null
            && $readFallback(json_encode(array_replace($fb, ['footprint_at' => null]))) === null
            && $readFallback(json_encode($fb + ['x' => 1])) === null
            && $readFallback(json_encode(['at' => 1, 'reason' => 'x'])) === null
            && $readFallback('{') === null && $readFallback('') === null));

    /* what the views show, and which pins pf holds, for each render state (part D) */
    $fpAt = date('Y-m-d H:i:s', $good['at']);
    $fbAt = date('Y-m-d H:i:s', $fb['at']);
    $ok = ['at' => 1000, 'failed' => false, 'error' => '', 'enabled' => true, 'pins' => $pins, 'mss' => $mss];
    $broken = ['failed' => true, 'error' => 'derivation boom'] + $ok;
    wgct_check($t, 'render state: fallback.json present => the non-blocking render-fallback finding, pins from the footprint',
        $safely(function () use ($fb, $good, $fpAt, $fbAt): bool {
            $s = wgct_render_state(true, null, $fb, $good);
            $f = $s['finding'];
            return $f['code'] === 'render-fallback' && $f['blocking'] === false && str_contains($f['fix'], WGCT_LOG_PAGE)
                && $f['detail'] === "pf enforces the pins recorded at $fpAt; the render has failed since $fbAt: plugin library missing"
                && $s['pins_from'] === 'footprint' && $s['rules'] === $good['rules'];
        }));
    wgct_check($t, 'render state: the fallback is shown with the plugin disabled too (pf still holds those pins)',
        $safely(fn (): bool => wgct_render_state(false, null, $fb, $good)['finding']['code'] === 'render-fallback'));
    wgct_check($t, 'render state: fallback.json with no readable footprint => render-fallback, no footprint rules',
        $safely(fn (): bool => wgct_render_state(true, null, $fb, null)['finding']['code'] === 'render-fallback'
            && wgct_render_state(true, null, $fb, null)['rules'] === []));
    wgct_check($t, 'render state: no record and no fallback => render-failed, and pf holds no plugin pins',
        $safely(function (): bool {
            $s = wgct_render_state(true, null, null, null);
            return $s['finding']['code'] === 'render-failed' && $s['pins_from'] === 'none';
        }));
    wgct_check($t, 'render state: a failed render => render-failed with its error, and pf holds no plugin pins',
        $safely(function () use ($broken): bool {
            $s = wgct_render_state(true, $broken, null, null);
            return $s['finding']['code'] === 'render-failed' && $s['finding']['detail'] === 'derivation boom'
                && $s['pins_from'] === 'none';
        }));
    wgct_check($t, 'render state: a current render, or the plugin disabled with no fallback => no finding, pins as rendered',
        $safely(fn (): bool => wgct_render_state(true, $ok, null, null) === ['finding' => null, 'pins_from' => 'render', 'rules' => []]
            && wgct_render_state(false, null, null, null) === ['finding' => null, 'pins_from' => 'render', 'rules' => []]));

    $tunnel = ['uuid' => 'i-a', 'enabled' => true, 'device' => 'wg1', 'interface' => 'opt3', 'findings' => [],
               'pins' => ['wan' => [['192.0.2.10', 'opt2']], 'inner' => true]];
    $elsewhere = array_replace($wanRule, ['interface' => 'opt9', 'to' => '192.0.2.11,192.0.2.10']);
    $anywhere = array_diff_key($wanRule, ['interface' => true, 'interfacenot' => true]);
    $other = array_replace($wanRule, ['to' => '192.0.2.11']);
    $otherInner = array_replace($innerRule, ['interface' => 'opt4', 'from' => 'opt4ip']);
    wgct_check($t, 'footprint pinned: a tunnel is pinned when the footprint blocks its endpoint (any form) or holds its inner block',
        $safely(fn (): bool => wgct_footprint_pinned($tunnel, [$wanRule]) && wgct_footprint_pinned($tunnel, [$elsewhere])
            && wgct_footprint_pinned($tunnel, [$anywhere])
            && wgct_footprint_pinned(array_replace($tunnel, ['pins' => ['wan' => [], 'inner' => false]]), [$innerRule])));
    wgct_check($t, 'footprint pinned: another endpoint or another interface\'s inner block is not this tunnel\'s pin',
        $safely(fn (): bool => !wgct_footprint_pinned($tunnel, [$other, $otherInner]) && !wgct_footprint_pinned($tunnel, [])));
    $blocked = $tunnel;
    $blocked['findings'] = [wgct_finding('not-single-peer', '2 peers')];
    wgct_check($t, 'pins in pf: follow the render state; while render-failed shows, no tunnel claims a pin',
        $safely(function () use ($blocked, $wanRule, $other): bool {
            $render = ['finding' => null, 'pins_from' => 'render', 'rules' => []];
            $none = ['finding' => null, 'pins_from' => 'none', 'rules' => []];
            return wgct_pins_in_pf($blocked, $render, wgct_selftest_modes(true, true)) === wgct_pinned($blocked, wgct_selftest_modes(true, true))
                && wgct_pinned($blocked, wgct_selftest_modes(true, true)) === true
                && wgct_pins_in_pf($blocked, $none, wgct_selftest_modes(true, true)) === false
                && wgct_pins_in_pf($blocked, ['pins_from' => 'footprint', 'rules' => [$wanRule]] + $none, wgct_selftest_modes(false, false)) === true
                && wgct_pins_in_pf($blocked, ['pins_from' => 'footprint', 'rules' => [$other]] + $none, wgct_selftest_modes(true, true)) === false;
        }));

    /* the labels freshness looks for in pf (part D) */
    $rendered = $ok;
    wgct_check($t, 'labels looked for: every rendered rule\'s while there is a record; the footprint\'s rules while it is enforced',
        $safely(fn (): bool => wgct_rules_looked_for($rendered, null, $good) === wgct_rules($pins, $mss)
            && wgct_rules_looked_for(null, $fb, $good) === $good['rules']
            && wgct_rules_looked_for(null, null, $good) === []
            && wgct_rules_looked_for(null, $fb, null) === []));
    wgct_check($t, 'labels looked for: pf missing one of the footprint\'s three labels counts one missing',
        $safely(function () use ($good): bool {
            return wgct_missing_labels(wgct_selftest_pf_lines(array_slice($good['rules'], 0, 2)), $good['rules']) === 1;
        }));
    wgct_check($t, 'labels looked for: a footprint\'s WAN pin is in pf only with each of its endpoints, in whatever notation',
        $safely(function () use ($wanRule): bool {
            $two = [array_replace($wanRule, ['ipprotocol' => 'inet6', 'to' => '2001:DB8:0:0::10,2001:db8::1'])];
            $lines = wgct_selftest_pf_lines($two);
            return count($lines) === 2 && wgct_missing_labels($lines, $two) === 0
                && wgct_missing_labels([$lines[0]], $two) === 1 && wgct_missing_labels([$lines[1]], $two) === 1;
        }));
    return $t;
}
