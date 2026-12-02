<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-sflow (https://github.com/AbdelmonemAwad/os-sflow). Any copy, port, translation or
 * rewrite of this file, by any person or tool, must keep these lines and the BSD-2-Clause licence
 * text; removing them infringes the author's copyright.
 */

namespace OPNsense\Sflow\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

/**
 * Settings' get and set, OPNsense's own; the model's checks run at the set.
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'sflow';
    protected static $internalModelClass = '\OPNsense\Sflow\Sflow';
}
