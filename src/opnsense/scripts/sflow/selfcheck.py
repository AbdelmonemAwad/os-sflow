#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-sflow (https://github.com/AbdelmonemAwad/os-sflow). These lines bind every copy of this
# file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""sFlow's self-check: what is its own. The common part - when it runs, the contract read on this firewall, the
safe mode, the record - is selfcheck_core.py, written here by os-xgs-npu's tools/selfcheck/generate.py from
selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "export": what the agent sends the collectors - counter samples built from `netstat --libxo json
-ibn`, read by its field names (counters.parse_netstat(): received-packets, received-bytes, ...). A netstat that
renamed one would leave that counter empty in every sample, or read another in its place: a collector's graphs
drawing what never happened. Off, the agent sends nothing; it goes on reading, and the page shows what it reads.

ITS CHECKS, beside the common ones:
  counters-read   netstat's JSON read as the agent reads it: link rows found, each with every counter the
                  samples carry. One that did not end in time, or that the firewall is short of memory for, says
                  nothing of its fields: no answer, and nothing is switched

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

counters = core.own('counters')
settings = core.own('settings')

COUNTERS = ('in_packets', 'in_bytes', 'in_errors', 'in_drops', 'out_packets', 'out_bytes', 'out_errors')


@core.check('counters-read', 'export')
def counters_read():
    ran = core.look(counters.NETSTAT, timeout=60)
    if ran.returncode:
        return 'netstat\'s counters not read: netstat %s' % core.ended(ran)
    try:
        rows = counters.parse_netstat(ran.stdout)
    except ValueError as e:
        return 'netstat\'s counters not read: %s' % e
    if not rows:
        return 'no link row in netstat\'s JSON'
    empty = sorted({key for row in rows.values() for key in COUNTERS if row.get(key) is None})
    return 'netstat\'s JSON no longer gives %s' % ', '.join(empty) if empty else ''


def in_use():
    conf = settings.read()
    if not conf.get('read'):
        raise core.Unlooked('OPNsense\'s configuration cannot be read')
    return {'export': bool(conf.get('enabled') and conf.get('collectors'))}


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
