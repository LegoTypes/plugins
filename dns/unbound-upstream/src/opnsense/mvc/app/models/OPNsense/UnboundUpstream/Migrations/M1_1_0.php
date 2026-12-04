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

namespace OPNsense\UnboundUpstream\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;

/**
 * Settings 1.1.0: the firewall rules get their switches, both on by default, so an install that is set up keeps its
 * blocks, also while it is disabled or in dry run. One that was never set up (no gateway group stored) starts with
 * rules that only log. Core runs this on a new install too, and again at every boot and update while it cannot save the
 * result, so a switch that is stored is left as it is.
 */
class M1_1_0 extends BaseModelMigration
{
    /**
     * @param \OPNsense\UnboundUpstream\UnboundUpstream $model
     */
    public function run($model)
    {
        /* read from the configuration: in the model, a field that is not stored already holds its default */
        $config = Config::getInstance()->object();
        $stored = isset($config->OPNsense->UnboundUpstream->rules_create)
            || isset($config->OPNsense->UnboundUpstream->rules_enabled);
        parent::run($model);
        if (!$stored && $model->gateway_group->isEmpty()) {
            $model->rules_enabled = '0';
        }
    }
}
