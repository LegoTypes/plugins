<?php

declare(strict_types=1);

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
 * syslog (program wanfailover; the plugin's own syslog-ng filter), the Monit event file, and the trace. The event
 * and the trace are root's alone, as every file of the plugin's (state.php).
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/state.php';

/**
 * A log line as one printable line, so a value from outside (a gateway name or a hold record in a restored config)
 * never forges or breaks one: CR and LF become "; ", every other control byte (0x00-0x1F, 0x7F) and every UTF-8 C1 pair
 * (U+0080 to U+009F) becomes "?". No /u: bytes that are not UTF-8 pass through untouched instead of making the result
 * null.
 */
function wf_log_text(string $msg): string
{
    $msg = str_replace(["\r", "\n"], '; ', $msg);
    return (string)preg_replace('/[\x00-\x1F\x7F]|\xC2[\x80-\x9F]/', '?', $msg);
}

function wf_log(string $msg, int $prio = LOG_NOTICE): void
{
    static $open = false;
    if (!$open) {
        openlog('wanfailover', LOG_PID, LOG_LOCAL4);
        $open = true;
    }
    syslog($prio, wf_log_text($msg));
}

/** What WF_NOTIFIED has once Monit has reported the event file's text. */
function wf_event_fingerprint(string $text): string
{
    return hash('sha256', trim($text));
}

/**
 * The events in the event file's text, oldest first. An empty line separates them.
 *
 * @return list<string>
 */
function wf_event_blocks(string $text): array
{
    $text = trim($text);
    return $text === '' ? [] : preg_split('/\n{2,}/', $text);
}

/**
 * Write an event for Monit, one line per field. While Monit has not reported the file, the event is added to it, so that
 * none is lost between two of Monit's checks. At most the last WF_EVENTS_KEPT stay. Once reported, the file is replaced.
 *
 * Monit's check does not take the evaluate lock. An event added while it runs changes the file, so the next check reports
 * the whole file, and an event can then be reported twice, but never not at all.
 *
 * @param array<string, string|bool|list<string>> $fields
 * @param string $notified the file with the fingerprint of what Monit last reported
 */
function wf_event(string $path, array $fields, string $notified = WF_NOTIFIED): void
{
    wf_private_dir(dirname($path));
    $lines = [];
    foreach ($fields as $k => $v) {
        /* a line break in a value would look like the next event */
        $lines[] = wf_log_text(sprintf('%s=%s', $k, is_array($v) ? implode(',', $v) : (is_bool($v) ? ($v ? 'yes' : 'no') : $v)));
    }
    $waiting = (string)wf_read_regular_file($path)['text'];
    $reported = hash_equals(wf_event_fingerprint($waiting), trim((string)wf_read_regular_file($notified)['text']));
    $events = array_merge($reported ? [] : wf_event_blocks($waiting), [implode("\n", $lines)]);
    wf_write_private($path, implode("\n\n", array_slice($events, -WF_EVENTS_KEPT)) . "\n");
}

/**
 * One JSON line appended to the day's trace file, created 0600 (an existing one put back to 0600 when its mode
 * differs). The trace is diagnostics only, so a path that cannot be trusted -- the directory or the day's file a
 * symbolic link or not what it should be -- is logged and skipped, never thrown into the evaluation.
 *
 * @param array<string, array|string|int|bool|null> $record
 */
function wf_trace(string $dir, array $record): void
{
    $file = $dir . '/trace-' . date('Ymd') . '.jsonl';
    try {
        wf_private_dir($dir);
    } catch (RuntimeException $e) {
        wf_log('trace not written: ' . $e->getMessage(), LOG_WARNING);
        return;
    }
    clearstatcache(true, $file);
    $st = @lstat($file);
    $problem = null;
    if ($st !== false && wf_stat_type($st) === 'link') {
        $problem = 'is a symbolic link';
    } elseif ($st !== false && wf_stat_type($st) !== 'file') {
        $problem = 'is not a regular file';
    } elseif ($st !== false && ($st['mode'] & 07777) !== 0600 && !@chmod($file, 0600)) {
        $problem = 'cannot be made mode 0600';
    }
    if ($problem === null) {
        $umask = umask(0077);
        if (@file_put_contents($file, json_encode($record, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX) === false) {
            $problem = 'cannot be written';
        }
        umask($umask);
    }
    if ($problem !== null) {
        wf_log("trace not written: {$file} {$problem}", LOG_WARNING);
    }
}

/**
 * Remove trace files older than the keep window; runs on every evaluation, so the last files go even
 * after tracing stopped.
 */
function wf_trace_prune(string $dir, int $now, int $keepDays): void
{
    foreach (glob($dir . '/trace-*.jsonl') ?: [] as $f) {
        if (filemtime($f) < $now - $keepDays * 86400) {
            unlink($f);
        }
    }
}
