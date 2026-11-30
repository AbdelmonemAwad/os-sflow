<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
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
