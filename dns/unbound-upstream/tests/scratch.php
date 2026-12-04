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
 *
 * Scratch directories for the cases that read files the plugin trusts: a fresh, randomly named
 * 0700 directory per case, the four kinds of path that are not a regular file within the read limit, and the runner
 * that turns a case's throw into a failure. Also the plugin's section of the configuration, replaced for a case.
 */

const UU_SCRATCH_MIB = 1048576;           /* the zone files' size limit, pinned here apart from UU_FILE_MAX_BYTES */

/** A new 0700 directory under the system temporary directory, by its real path (tempnam() resolves its dir). */
function uu_scratch_dir(): string
{
    $dir = (realpath(sys_get_temp_dir()) ?: sys_get_temp_dir()) . '/uu_scratch_' . bin2hex(random_bytes(6));
    if (!mkdir($dir, 0700)) {
        throw new RuntimeException("cannot make the scratch directory $dir");
    }
    return $dir;
}

/** Remove path and everything below it; a symbolic link is removed, never followed, and so is a named pipe. */
function uu_scratch_remove(string $path): void
{
    if (is_link($path) || (file_exists($path) && !is_dir($path))) {
        unlink($path);
        return;
    }
    if (!is_dir($path)) {
        return;
    }
    foreach (scandir($path) ?: [] as $name) {
        if ($name !== '.' && $name !== '..') {
            uu_scratch_remove($path . '/' . $name);
        }
    }
    rmdir($path);
}

/**
 * Run a case that needs no directory. A case that throws (a function not there yet, on the red run) is false, and the
 * throwable's message is printed under it.
 *
 * @param callable(): bool $case
 */
function uu_try_case(callable $case): bool
{
    try {
        return (bool)$case();
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
        return false;
    }
}

/**
 * Run case in a fresh scratch directory, removed afterwards whatever happens; a throw is false, as in uu_try_case().
 *
 * @param callable(string): bool $case gets the scratch directory
 */
function uu_scratch_case(callable $case): bool
{
    return uu_try_case(function () use ($case): bool {
        $dir = uu_scratch_dir();
        try {
            return (bool)$case($dir);
        } finally {
            uu_scratch_remove($dir);
        }
    });
}

/**
 * Put at path one of the four things a trusted file must not be, each holding (or pointing at) valid where it can:
 * 'link', a symbolic link to a regular file of valid beside it; 'dir', a directory; 'fifo', a named pipe, which an
 * open without O_NONBLOCK would block on until a writer appears; 'large', valid padded with spaces to one byte over
 * 1 MiB (still valid JSON, so only the size refuses it).
 */
function uu_scratch_place(string $kind, string $path, string $valid): void
{
    $rc = 1;
    $ok = match ($kind) {
        'link' => file_put_contents($path . '.target', $valid) !== false && symlink($path . '.target', $path),
        'dir' => mkdir($path, 0700),
        'fifo' => exec('/usr/bin/mkfifo ' . escapeshellarg($path), result_code: $rc) !== false && $rc === 0,
        'large' => file_put_contents($path, str_pad($valid, UU_SCRATCH_MIB + 1, ' ')) !== false,
    };
    if (!$ok) {
        throw new RuntimeException("cannot place a $kind at $path");
    }
}

/**
 * $body's verdict with the plugin's own section of the configuration replaced by $section, or taken out (null), in the
 * configuration object only (never saved). The section that was there is put back where it was, whatever happens.
 * config.xml's md5 across the whole is the guard: should anything have written the file, the case fails with a line
 * saying so.
 *
 * @param ?string $section the section's XML
 * @param callable(): bool $body
 */
function uu_test_with_section(?string $section, callable $body): bool
{
    $config = '/conf/config.xml';
    $before = md5_file($config);
    $parent = dom_import_simplexml(\OPNsense\Core\Config::getInstance()->object()->OPNsense);
    $find = function () use ($parent): ?\DOMNode {
        foreach ($parent->childNodes as $node) {
            if ($node->nodeName === 'UnboundUpstream') {
                return $node;
            }
        }
        return null;
    };
    $own = $find();
    $next = $own?->nextSibling;
    $ok = false;
    try {
        if ($own !== null) {
            $parent->removeChild($own);
        }
        if ($section !== null) {
            $new = $parent->ownerDocument->createDocumentFragment();
            $new->appendXML($section);
            $parent->insertBefore($new, $next);
        }
        $ok = (bool)$body();
    } finally {
        $left = $find();
        if ($left !== null) {
            $parent->removeChild($left);
        }
        if ($own !== null) {
            $parent->insertBefore($own, $next);
        }
        $written = md5_file($config) !== $before;
        if ($written) {
            printf("  config.xml was written while the plugin's section was changed in memory: restore the "
                . "test VM's snapshot before anything else runs\n");
        }
    }
    return $ok && !$written;
}
