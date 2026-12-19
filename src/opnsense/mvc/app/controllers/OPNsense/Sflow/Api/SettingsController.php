<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-sflow (https://github.com/AbdelmonemAwad/os-sflow). These lines bind every copy of
 * this file and every work made from it or from any part of it, whole or in excerpt: a port, a
 * translation into any human or programming language, a rewording, a restructuring or a rewrite,
 * and anything an automated system - a machine-learning model, a code or text generator - produces
 * with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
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
