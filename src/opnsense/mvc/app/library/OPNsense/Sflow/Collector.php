<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 */

namespace OPNsense\Sflow;

/**
 * One collector as Settings takes it - 192.0.2.10, 192.0.2.10:6343, 2001:db8::10 or
 * [2001:db8::10]:6343, the forms OPNsense's IPPortField takes with the port optional - read the way
 * scripts/sflow/settings.py reads it: the port 6343 where none is given, an IPv6 address with a port in
 * brackets.
 */
class Collector
{
    /* sFlow's own port, the sFlow MIB's default */
    const PORT = 6343;

    /**
     * null for text that is no collector at all (IPPortField says so on its own); else
     * ['key' => the address and port in one form, 'usable' => whether the agent can send to it - not
     * an unspecified address, a multicast one or the IPv4 broadcast]
     */
    public static function parse($text)
    {
        $text = trim((string)$text);
        $host = $text;
        $port = self::PORT;
        if (substr($text, 0, 1) === '[') {
            if (!preg_match('/^\[([^\]]+)\](?::([0-9]{1,5}))?$/', $text, $found)) {
                return null;
            }
            $host = $found[1];
            if (isset($found[2]) && $found[2] !== '') {
                $port = (int)$found[2];
            }
            if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                return null;
            }
        } elseif (substr_count($text, ':') === 1) {
            [$host, $digits] = explode(':', $text, 2);
            if (!ctype_digit($digits)) {
                return null;
            }
            $port = (int)$digits;
        }
        if ($port < 1 || $port > 65535 || filter_var($host, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $packed = inet_pton($host);
        if ($packed === false) {
            return null;
        }
        $usable = trim($packed, "\0") !== '';
        if (strlen($packed) === 4) {
            $usable = $usable && $packed !== "\xff\xff\xff\xff" && (ord($packed[0]) & 0xf0) !== 0xe0;
            $key = inet_ntop($packed) . ':' . $port;
        } else {
            $usable = $usable && ord($packed[0]) !== 0xff;
            $key = '[' . inet_ntop($packed) . ']:' . $port;
        }
        return ['key' => $key, 'usable' => $usable];
    }
}
