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

namespace OPNsense\WanFailover\FieldTypes;

use OPNsense\Base\FieldTypes\ModelRelationField;
use OPNsense\WanFailover\WanFailover;

/**
 * A selection of saved gateways that offers only those that can be internet connections (wf_not_internet()). One that is
 * selected stays on offer until it is deselected, so a selection saved before never changes by itself. This is what the page
 * offers: what a Save accepts is the model's to decide, in WanFailover::performValidation().
 */
class InternetGatewayField extends ModelRelationField
{
    /**
     * {@inheritdoc}
     */
    public function getNodeData()
    {
        $gateways = WanFailover::savedGateways();
        return array_filter(
            parent::getNodeData(),
            static fn (array $option, int|string $uuid): bool => !empty($option['selected'])
                || wf_not_internet($gateways[$uuid]['device'] ?? '') === null,
            ARRAY_FILTER_USE_BOTH
        );
    }
}
