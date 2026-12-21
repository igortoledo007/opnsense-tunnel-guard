<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace OPNsense\TunnelGuard\FieldTypes;

use OPNsense\Base\FieldTypes\BaseListField;
use OPNsense\TunnelGuard\Providers;

class ProviderField extends BaseListField
{
    protected function actionPostLoadingEvent()
    {
        $this->internalOptionList = [];
        foreach (Providers::all() as $name => $manifest) {
            $this->internalOptionList[$name] = $manifest['title'] ?? $name;
        }
    }
}
