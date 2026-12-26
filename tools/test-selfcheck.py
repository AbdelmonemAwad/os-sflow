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
    renamed, no link row, a netstat that ends with an error or is not there fails; one that did not end in time, was
    ended by a signal or not started for want of a library has no answer;
  - in use while on with a collector, and not told where the configuration cannot be read;
  - the agent's deliver() sends nothing while the export is off, and sends when it is back.

    python3 tools/test-selfcheck.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'sflow'))
import agent                                                             # noqa: E402
import counters                                                          # noqa: E402
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402
import settings                                                          # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='sflow-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


TEXT = open(os.path.join(ROOT, 'tools', 'fixtures', 'netstat-15.1.json'), encoding='utf-8').read()
answer = {'text': TEXT, 'status': 0, 'stderr': '', 'error': None}


def run(argv, timeout=60, **kw):
    assert argv == counters.NETSTAT, argv
    if answer['error']:
        raise answer['error']
    return subprocess.CompletedProcess(argv, answer['status'], answer['text'], answer['stderr'])


def looked():
    try:
        return selfcheck.counters_read()
    except core.Unlooked as e:
        return ('no answer', str(e))


core.run = run
ok(selfcheck.counters_read() == '', 'netstat\'s JSON as FreeBSD 15.1 gives it: every counter read')
answer['text'] = TEXT.replace('"received-errors"', '"input-errors"')
ok('received' not in selfcheck.counters_read() and 'in_errors' in selfcheck.counters_read(), 'a field renamed fails, naming the counter')
answer['text'] = json.dumps({'statistics': {'interface': []}})
ok('no link row' in selfcheck.counters_read(), 'no link row fails')
answer['text'] = '{"statistics": {'
ok('not read' in looked(), 'an answer cut short with a status of 0 fails')
answer.update(text='', status=1, stderr='netstat: illegal option')
ok('ended with status 1: netstat: illegal option' in looked(), 'netstat refusing what it is asked fails')
answer.update(stderr='ld-elf.so.1: Shared object "libxo.so.0" not found, required by "netstat"')
ok(looked()[0] == 'no answer', 'netstat not started, a library of its own away: no answer')
answer.update(status=-9, stderr='')
ok(looked()[0] == 'no answer', 'netstat ended by the kernel: no answer')
answer['error'] = subprocess.TimeoutExpired(counters.NETSTAT, 60)
ok(looked()[0] == 'no answer', 'netstat not ended in time: no answer')
answer['error'] = FileNotFoundError(2, 'No such file or directory', counters.NETSTAT[0])
try:
    said = looked()
except FileNotFoundError as e:
    said = e
ok(isinstance(said, FileNotFoundError) and not core.shortage(said), 'netstat not there: a failure')

conf = {'read': True, 'enabled': True, 'collectors': [{'text': '192.0.2.9:6343'}]}
settings.read = lambda path=None, project=None: dict(conf)
ok(selfcheck.in_use() == {'export': True}, 'in use while on with a collector')
conf['collectors'] = []
ok(selfcheck.in_use() == {'export': False}, 'not without one')
conf['read'] = False
try:
    said = selfcheck.in_use()
except core.Unlooked as e:
    said = str(e)
ok('cannot be read' in said, 'the configuration not read: not told, and not taken for off')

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
