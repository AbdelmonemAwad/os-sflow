<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 */

namespace OPNsense\Sflow;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class Sflow extends BaseModel
{
    /* two collectors at most (settled point 8); scripts/sflow/settings.py COLLECTORS */
    const COLLECTORS = 2;

    /**
     * Beside each field's own checks: two collectors at most, each one the agent can send to, none
     * twice, and at least one while sFlow is on - all said on Collectors, where they are typed. Text
     * that is no collector at all is IPPortField's to say.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $field = 'general.collectors';
        $entries = array_values(array_filter(array_map('trim', explode(',', (string)$this->general->collectors)), 'strlen'));
        if (count($entries) > self::COLLECTORS) {
            $messages->appendMessage(new Message(gettext('Two collectors at most.'), $field));
        }
        $seen = [];
        foreach ($entries as $entry) {
            $found = Collector::parse($entry);
            if ($found === null) {
                continue;
            }
            if (!$found['usable']) {
                $messages->appendMessage(new Message(
                    gettext('A collector is an address the agent can send to: not 0.0.0.0 or ::, not a multicast address, not 255.255.255.255.'),
                    $field
                ));
            } elseif (isset($seen[$found['key']])) {
                $messages->appendMessage(new Message(gettext('The same collector is there twice.'), $field));
            }
            $seen[$found['key']] = true;
        }
        if ((string)$this->general->enabled === '1' && !count($entries)) {
            $messages->appendMessage(new Message(gettext('Give a collector to send to, or turn sFlow off.'), $field));
        }
        return $messages;
    }
}
