#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-sflow (https://github.com/AbdelmonemAwad/os-sflow). These lines bind every copy of this
# file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""sFlow's own self-check (src/opnsense/scripts/sflow/selfcheck.py) and what its safe mode switches off, with
stand-ins and no FreeBSD; the common part is tools/test-selfcheck-core.py's.

  - counters-read on netstat's JSON as FreeBSD 15.1 gives it (tools/fixtures/netstat-15.1.json) passes; a field
    renamed, no link row, or netstat not answering fails;
  - in use while on with a collector;
  - the agent's deliver() sends nothing while the export is off, and sends when it is back.

    python3 tools/test-selfcheck.py
"""
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'sflow'))
import agent                                                             # noqa: E402
import counters                                                          # noqa: E402
import selfcheck                                                         # noqa: E402
import settings                                                          # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='sflow-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


TEXT = open(os.path.join(ROOT, 'tools', 'fixtures', 'netstat-15.1.json'), encoding='utf-8').read()
answer = {'text': TEXT}


def run(argv, timeout=None):
    if answer['text'] is None:
        raise counters.ReadError('netstat ended 1')
    return answer['text']


counters.run = run
ok(selfcheck.counters_read() == '', 'netstat\'s JSON as FreeBSD 15.1 gives it: every counter read')
answer['text'] = TEXT.replace('"received-errors"', '"input-errors"')
ok('received' not in selfcheck.counters_read() and 'in_errors' in selfcheck.counters_read(), 'a field renamed fails, naming the counter')
answer['text'] = json.dumps({'statistics': {'interface': []}})
ok('no link row' in selfcheck.counters_read(), 'no link row fails')
answer['text'] = None
ok('not read' in selfcheck.counters_read(), 'netstat not answering fails')

conf = {'enabled': True, 'collectors': [{'text': '192.0.2.9:6343'}]}
settings.read = lambda path=None, project=None: dict(conf)
ok(selfcheck.in_use() == {'export': True}, 'in use while on with a collector')
conf['collectors'] = []
ok(selfcheck.in_use() == {'export': False}, 'not without one')

sent = []


class Sock:
    def sendto(self, data, where):
        sent.append(where)


record = os.path.join(WORK, 'selfcheck.json')
json.dump({'off': {'export': {'since': 1}}}, open(record, 'w'))
os.environ['SELFCHECK_RECORD'] = record
a = agent.Agent.__new__(agent.Agent)
a.collectors, a.sockets = {}, {}
a.socket_for = lambda family: Sock()
a.say = lambda *args: None
collector = {'text': '192.0.2.9:6343', 'family': 4, 'address': '192.0.2.9', 'port': 6343}
a.deliver({'collectors': [collector]}, [(1, b'x')], 1795000000)
ok(sent == [], 'the agent sends nothing while the export is off')
os.environ['SELFCHECK_RECORD'] = ''
try:
    a.deliver({'collectors': [collector]}, [(1, b'x')], 1795000000)
except Exception:
    pass
ok(sent == [('192.0.2.9', 6343)], 'back on, it sends')

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
