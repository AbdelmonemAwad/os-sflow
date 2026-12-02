<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-sflow (https://github.com/AbdelmonemAwad/os-sflow). Any copy, port, translation or
 * rewrite of this file, by any person or tool, must keep these lines and the BSD-2-Clause licence
 * text; removing them infringes the author's copyright.
 *
 * The sFlow agent as one of the firewall's services, and its start at boot.
 *
 * OPNsense starts a plugin's daemons from rc.bootup through plugins_configure('bootup'), which calls
 * the 'bootup' tasks a plugin returns from its _configure() - an rc.conf.d switch alone is read by
 * nothing at boot (os-fanctl, measured on two appliances). So the start is here, guarded by the one
 * setting that decides it: enabled, off by default. Settings are read out of $config, not through the
 * model, as os-useridentity's and os-appcontrol's hooks read their own. The agent registers no
 * firewall rule: it only sends, from the firewall itself, which OPNsense's own rule "let out anything
 * from firewall host itself" passes (filter.lib.inc).
 */

function sflow_enabled()
{
    global $config;

    $general = $config['OPNsense']['Sflow']['general'] ?? [];
    return is_array($general) && (string)($general['enabled'] ?? '0') === '1';
}

function sflow_services()
{
    if (!sflow_enabled()) {
        return [];
    }

    return [[
        'description' => gettext('sFlow agent'),
        'configd' => [
            'restart' => ['sflow restart'],
            'start' => ['sflow start'],
            'stop' => ['sflow stop'],
        ],
        'name' => 'sflow',
        'pidfile' => '/var/run/sflow.pid',
    ]];
}

function sflow_configure()
{
    return [
        'bootup' => ['sflow_configure_do'],
    ];
}

function sflow_configure_do($verbose = false)
{
    if (!sflow_enabled()) {
        return;
    }

    if ($verbose) {
        echo 'Starting the sFlow agent...';
        flush();
    }

    configd_run('sflow start');

    if ($verbose) {
        echo "done.\n";
    }
}
