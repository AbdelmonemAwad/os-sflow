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

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Sflow\Sflow;

/**
 * The page's questions and its Apply. The agent's status and pidfile are root's, so they are read
 * through configd: the web GUI reads neither.
 */
class ServiceController extends ApiControllerBase
{
    private function json($action)
    {
        $result = json_decode((string)(new Backend())->configdRun('sflow ' . $action), true);
        return is_array($result) ? $result : ['state' => 'unreadable', 'error' => ['message' => gettext('No answer could be read.')]];
    }

    /**
     * the cards and the lines under them
     */
    public function statusAction()
    {
        return $this->json('status');
    }

    /**
     * The settings saved put into the firewall: on, the running agent asked to read them again and send
     * a round at once - its sequence numbers going on, where a restart would start them at 1, which a
     * collector takes for every counter reset - or the agent started; off, the agent stopped. Then what
     * the page shows.
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $on = (string)(new Sflow())->general->enabled === '1';
        (new Backend())->configdRun($on ? 'sflow reload' : 'sflow stop');
        $result = $this->json('status');
        $result['status'] = 'ok';
        $result['enabled'] = $on;
        return $result;
    }
}
