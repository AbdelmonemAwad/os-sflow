#!/usr/local/bin/python3
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-sflow (https://github.com/AbdelmonemAwad/os-sflow). These lines bind every copy of this
# file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
"""What the page shows, as one JSON object: whether sFlow is on and the agent running - off, no collector
(nowhere), stopped, held (the self-check has the export switched off), late (no round for three intervals), failing (its last round failed, or no collector
took it) or sending - what its last round sent and where, which interfaces it sends and which it could not find, and what it depends on -
whether os-xgs-npu is installed and adds the coprocessor's counts to the interfaces' counters.

    status.py        the cards and the lines under them

Read only, through configd as root (the agent's status and pidfile are root's); it prints JSON and
exits 0 whatever it could not read.
"""

import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import agent                                                             # noqa: E402
import safemode                                                          # noqa: E402
import settings                                                          # noqa: E402

# daemon(8)'s pidfile of the agent itself, as rc.d/sflow starts it (-p)
PIDFILE = '/var/run/sflow.pid'
SCRIPT = '/usr/local/opnsense/scripts/sflow/agent.py'


def running(pidfile=PIDFILE, script=SCRIPT):
    """Whether the agent runs: the pid in its pidfile alive, and its command line the agent's - a pid
    left behind may be another program's by now."""
    try:
        with open(pidfile, encoding='ascii') as handle:
            pid = int(handle.read().split()[0])
    except (OSError, ValueError, IndexError):
        return False
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        args = subprocess.run(['/bin/ps', '-ww', '-o', 'args=', '-p', str(pid)], capture_output=True, text=True,
                              timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return (script + ' run') in args


def load(path):
    try:
        with open(path, encoding='utf-8') as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def switched(part):
    """What the page says of a part of the plugin (safemode.py): 'off' while the self-check has it switched off, 'late'
    while switching it, off or on again, is not done yet; None while it is on."""
    return 'late' if safemode.late(part) else 'off' if safemode.off(part) else None


def report(config=None, path=agent.STATUS, project=settings.PROJECT, alive=running, now=None):
    now = time.time() if now is None else now
    conf = settings.read(config, project)
    send, left = settings.exported(conf)
    last = load(path)
    up = bool(alive())
    # a status left by an agent that is no longer running says what it did, not what is going on
    fresh = up and isinstance(last.get('at'), (int, float))
    late = fresh and now - last['at'] > 3 * conf['interval'] + 10
    by_text = {c.get('text'): c for c in (last.get('collectors') or []) if isinstance(c, dict)} if fresh else {}
    collectors = []
    for c in conf['collectors']:
        stats = by_text.get(c['text'], {})
        collectors.append({
            'text': c['text'], 'sent': int(stats.get('sent') or 0), 'bytes': int(stats.get('bytes') or 0),
            'failed': int(stats.get('failed') or 0), 'error': stats.get('error'),
            'error_at': stats.get('error_at'), 'last': stats.get('last'),
        })
    # sent by the round this status is of; else what the settings would send, with no index yet
    sent = fresh and conf['enabled'] and bool(conf['collectors'])
    if sent:
        interfaces = [i for i in (last.get('interfaces') or []) if isinstance(i, dict)]
        missing = [i for i in (last.get('missing') or []) if isinstance(i, dict)]
    else:
        interfaces = [{'key': i['key'], 'descr': i['descr'], 'device': i['device'], 'index': None} for i in send]
        missing = [{'key': i['key'], 'descr': i['descr'], 'device': i['device'], 'reason': i['reason']} for i in left]
    # the agent goes on reading its rounds meanwhile, and hands none of them to a collector (agent.deliver())
    held = switched('export') if conf['enabled'] and conf['collectors'] else None
    if not conf['enabled']:
        state = 'off'
    elif not conf['collectors']:
        state = 'nowhere'
    elif not up:
        state = 'stopped'
    elif held:
        state = 'held'
    elif late:
        state = 'late'
    elif sent and (isinstance(last.get('error'), dict) or (collectors and all(
            c['error'] and c['error_at'] == last.get('at') for c in collectors))):
        # the last round failed, or sent to every collector in vain: running, and nothing goes
        state = 'failing'
    else:
        state = 'sending'
    return {
        'state': state, 'enabled': conf['enabled'], 'read': conf['read'], 'running': up, 'late': bool(late),
        'interval': conf['interval'], 'chosen': bool(conf['interfaces']), 'fresh': bool(sent), 'selfcheck': held,
        'agent': last.get('agent') if fresh else None, 'how': last.get('how') if fresh else None,
        'agent_key': conf['agent'],
        'collectors': collectors, 'refused': conf['refused'],
        'interfaces': interfaces, 'missing': missing,
        'at': last.get('at') if fresh else None, 'started': last.get('started') if fresh else None,
        'error': last.get('error') if fresh else None,
        'xgs': conf['xgs'], 'count_ports': conf['count_ports'],
        'counts': {
            'collectors': len(collectors), 'interfaces': len(interfaces), 'missing': len(missing),
            'sent': sum(c['sent'] for c in collectors), 'failed': sum(c['failed'] for c in collectors),
        },
    }


def main(argv):
    try:
        print(json.dumps(report(), sort_keys=True))
    except Exception as error:          # the page says it could not be read, never a crash
        print(json.dumps({'state': 'unreadable', 'error': {'at': int(time.time()), 'message': error.__class__.__name__}}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
