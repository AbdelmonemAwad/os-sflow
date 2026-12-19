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

namespace OPNsense\Sflow;

/**
 * One collector as Settings takes it - 192.0.2.10, 192.0.2.10:6343, 2001:db8::10 or
 * [2001:db8::10]:6343, the forms OPNsense's IPPortField takes with the port optional - read the way
 * scripts/sflow/settings.py reads it: the port 6343 where none is given, else a number after one
 * colon, an IPv6 address with a port in brackets.
 */
class Collector
{
    /* sFlow's own port, the sFlow MIB's default */
    const PORT = 6343;

    /**
     * null for text that is no collector the agent can read (IPPortField says so on its own where
     * it is no address and port at all; portNotNumber() where it is one IPPortField takes); else
     * ['key' => the address and port in one form, 'usable' => whether the agent can send to it - not
     * an unspecified address, a multicast one, the IPv4 broadcast, an IPv6 link-local one (no zone can
     * be given) or an IPv4-mapped one, which an IPv6 socket does not send to on FreeBSD]
     */
    public static function parse($text)
    {
        $text = trim((string)$text);
        $host = $text;
        $port = self::PORT;
        if (substr($text, 0, 1) === '[') {
            if (!preg_match('/^\[([^\]]+)\](?::([0-9]{1,5}))?$/D', $text, $found)) {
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
            if (!preg_match('/^[0-9]{1,5}$/D', $digits)) {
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
            $linklocal = ord($packed[0]) === 0xfe && (ord($packed[1]) & 0xc0) === 0x80;
            $mapped = substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff";
            $usable = $usable && ord($packed[0]) !== 0xff && !$linklocal && !$mapped;
            $key = '[' . inet_ntop($packed) . ']:' . $port;
        }
        return ['key' => $key, 'usable' => $usable];
    }

    /**
     * Whether the text is an address and a port that IPPortField takes and the agent cannot read: the
     * port given by its service's name (192.0.2.10:snmp - IPPortField asks getservbyname()), as a
     * range, or behind more than one colon ([2001:db8::10]::6343 - IPPortField trims every colon
     * before an IPv6 address's port). Sflow.php refuses such a collector; text that is no address and
     * port at all is IPPortField's to say.
     */
    public static function portNotNumber($text)
    {
        $text = trim((string)$text);
        if (preg_match('/^\[([^\]]+)\](.+)$/Ds', $text, $found)) {
            return filter_var($found[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false &&
                !preg_match('/^:[0-9]{1,5}$/D', $found[2]);
        }
        $parts = explode(':', $text);
        return count($parts) === 2 && filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false &&
            $parts[1] !== '' && !preg_match('/^[0-9]+$/D', $parts[1]);
    }
}
