#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-xgs-npu (https://github.com/AbdelmonemAwad/os-xgs-npu). These lines bind every copy of
# this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""The self-check's common part, held to this plugin (os-xgs-npu's tools/selfcheck/test_selfcheck_core.py,
written here by its generate.py: change it there).

What is checked, with stand-ins and no OPNsense:
  - selfcheck_data.json is this plugin's selfcheck.json: its parts, and every check of the plugin's own of
    one of them or of none;
  - the hooks start the check detached at boot and after an update, the hourly look is in cron, configd
    runs it, the installers start it and the removal takes its files;
  - the safe mode: a part goes off on a failed check of its own - after a second look - and only that part,
    comes back on when its checks pass, is switched again where something of it is left, says an error
    while in use and a warning where it is not, a notice at the hourly look, and never fails its caller;
  - the contract read on a made-up firewall: each section, an entry missing failing its own part;
  - the firewall dry run's judgement on lines as OPNsense 26.7's Rule::ruleToText() writes them (rendered by
    opnsense/core 26.7's own classes): a table, an address, an interface, the action, the direction or
    quick lost is a failure, a rule commented out is not - but every block rule of a direction commented
    out is, unless only because its interface is not there;
  - with PHP, where there is one: the warning in OPNsense's status, the hook's reading of the record, and
    the probe's dry run through a stand-in of the firewall's plugin system.

    python3 tools/test-selfcheck-core.py
"""
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONF = json.load(open(os.path.join(ROOT, 'selfcheck.json'), encoding='utf-8'))
SCRIPTS = os.path.join(ROOT, 'src', 'opnsense', 'scripts', CONF['scripts'])
sys.path.insert(0, SCRIPTS)
import selfcheck_core as core                                            # noqa: E402

FAILED = []


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


def read(*path):
    with open(os.path.join(ROOT, *path), encoding='utf-8') as handle:
        return handle.read()


def src(path):
    """/usr/local/X as src/X."""
    return os.path.join(ROOT, 'src', path[len('/usr/local/'):])


DATA = json.loads(read('src', 'opnsense', 'scripts', CONF['scripts'], 'selfcheck_data.json'))
S = '/usr/local/opnsense/scripts/%s/selfcheck.py' % CONF['scripts']

# ---------------------------------------------------------------------------- the plugin's settings
ok(DATA['plugin'] == CONF['plugin'] and DATA['tag'] == CONF['tag'], 'the data names this plugin and its program')
ok(sorted(DATA['parts']) == sorted(CONF['parts']), 'the data has selfcheck.json\'s parts')
ok(all(e['part'] is None or e['part'] in CONF['parts'] for e in DATA['opnsense']),
   'every contract entry is of a part, or of none')
plugin = importlib.import_module('selfcheck')
ok(plugin.core is core if hasattr(plugin, 'core') else True, 'selfcheck.py uses this core')
own = [(cid, part) for cid, part, _f, _e in core.CHECKS]
ok(all(part is None or part in CONF['parts'] for _cid, part in own), 'every check of the plugin\'s is of a part, or of none')
ok(len({cid for cid, _part in own}) == len(own), 'no two checks of the plugin\'s share an id')
ok(not {cid for cid, _part in own} & {'rules-render', 'model', 'own-files', 'services', 'opnsense'} and
   not any(cid.startswith('opnsense-') for cid, _part in own), 'no check of the plugin\'s takes a common one\'s id')
for name in ('switch', 'residue', 'in_use', 'judge_rules'):
    ok(getattr(plugin, name, None) is None or callable(getattr(plugin, name)), 'selfcheck.py\'s %s, where it has one, is a function' % name)
for path in DATA['own']:
    ok(os.path.exists(src(path)), 'the data\'s own file %s is in src/' % path)

# ------------------------------------------------------------------------ where it is started from
starts = sorted(f for f in os.listdir(os.path.join(ROOT, 'src', 'etc', 'rc.syshook.d', 'start')) if f.endswith('-selfcheck'))
updates = sorted(f for f in os.listdir(os.path.join(ROOT, 'src', 'etc', 'rc.syshook.d', 'update')) if f.endswith('-selfcheck'))
ok(len(starts) == 1 and '/usr/sbin/daemon -f "${S}" --after boot --wait' in read('src', 'etc', 'rc.syshook.d', 'start', starts[0])
   and 'S=%s' % S in read('src', 'etc', 'rc.syshook.d', 'start', starts[0]), 'the boot hook starts it detached, waiting')
ok(len(updates) == 1 and '/usr/sbin/daemon -f "${S}" --after update --wait' in read('src', 'etc', 'rc.syshook.d', 'update', updates[0]),
   'the update hook starts it detached, waiting')
cron = read('src', 'etc', 'cron.d', '%s-selfcheck' % CONF['scripts'])
ok(re.search(r'^\d+ \* \* \* \* root %s --after recheck ' % re.escape(S), cron, re.M) is not None, 'cron looks again every hour')
actions = read('src', 'opnsense', 'service', 'conf', 'actions.d', 'actions_%s.conf' % CONF['scripts'])
ok(re.search(r'^\[selfcheck\]\ncommand:%s\n' % re.escape(S), actions, re.M) is not None, 'configctl %s selfcheck runs it' % CONF['scripts'])
install = read('install', 'install.sh')
ok('/usr/sbin/daemon -f %s --after install --wait > /dev/null 2>&1 || true' % S in install, 'install.sh starts it, and cannot fail on it')
ok(install.index('/usr/sbin/daemon -f %s' % S) > install.find('cp -R'), 'install.sh starts it after the files are copied')
post = read('pkg', 'post-install.sh')
ok('/usr/sbin/daemon -f %s --after install --wait > /dev/null 2>&1 || true' % S in post, 'the package\'s post-install starts it')
uninstall = read('install', 'uninstall.sh')
for path in ('/usr/local/etc/rc.syshook.d/start/' + starts[0], '/usr/local/etc/rc.syshook.d/update/' + updates[0],
             '/usr/local/etc/cron.d/%s-selfcheck' % CONF['scripts'],
             '/usr/local/opnsense/mvc/app/library/OPNsense/System/Status/%sStatus.php' % CONF['status']):
    ok(path in uninstall, 'uninstall.sh removes %s' % path)

# ------------------------------------------------------------------------------- the safe mode
WORK = tempfile.mkdtemp(prefix='selfcheck-core-')
LOGGED = []
SWITCHED = []


class Fake:
    """A plugin of two parts, its checks answering as told."""
    answers = {}
    left = set()
    uses = {}

    @staticmethod
    def switch(part, now_off):
        SWITCHED.append((part, now_off))

    @staticmethod
    def residue(part):
        return part in Fake.left

    @staticmethod
    def in_use():
        return Fake.uses


def fake_core():
    core._data = {'plugin': 'os-fake', 'tag': 'fake', 'state_dir': WORK, 'record': os.path.join(WORK, 'selfcheck.json'),
                  'parts': {'a': 'part a', 'b': 'part b'}, 'opnsense': [], 'own': [], 'services': False}
    core.PLUGIN = Fake
    core.CHECKS[:] = []
    for cid, part in (('a1', 'a'), ('a2', 'a'), ('b1', 'b'), ('w1', None)):
        core.check(cid, part)(lambda cid=cid: Fake.answers.get(cid, ''))
    core.check('e1', None, error=True)(lambda: Fake.answers.get('e1', ''))
    core.log = lambda priority, message: LOGGED.append((priority, message))
    core.RECHECK_DELAY = 0
    core.SHARED_LOCK = os.path.join(WORK, 'shared.lock')
    core.probe = lambda: {}


fake_core()
import syslog                                                            # noqa: E402
ERR, WARN, NOTE = syslog.LOG_ERR, syslog.LOG_WARNING, syslog.LOG_NOTICE

r = core.selfcheck('boot', now=1000)
ok(r['off'] == {} and SWITCHED == [] and os.path.exists(os.path.join(WORK, 'selfcheck.json')),
   'all checks passing: nothing off, nothing switched, the record written')

Fake.answers = {'a2': 'gone'}
LOGGED.clear()
r = core.selfcheck('update', now=2000)
ok(list(r['off']) == ['a'] and r['off']['a']['checks'] == ['a2'] and r['off']['a']['since'] == 2000, 'a failed check of a part switches that part off')
ok(SWITCHED == [('a', True)] and r['entered'] == ['a'], 'only that part is switched, now')
ok(any(p == ERR and 'part a switched off: a2 failed: gone' in m for p, m in LOGGED), 'an error line names the part, the check and why')
ok(core.off('a') is not None and core.off('b') is None, 'the record says a is off and b is not')

calls = []
original = core.checks


def flaky(only=None):
    """The checks, a second look at any of them passing."""
    calls.append(only)
    if only:
        return [dict(x, ok=True, reason='') for x in original(only)]
    return original(only)


core.checks = flaky
Fake.answers = {'a1': 'still'}
SWITCHED.clear()
r = core.selfcheck('boot', now=3000)
ok(calls == [None] and 'a' in r['off'] and r['off']['a']['since'] == 2000 and SWITCHED == [],
   'a failure of a part already off is not looked at twice, and keeps its since')
Fake.answers = {'b1': 'once'}
calls.clear()
r = core.selfcheck('boot', now=3100)
core.checks = original
ok(calls == [None, {'b1'}] and 'b' not in r['off'], 'a failure of a part that is on is looked at again, and a pass then stands')
ok(('a', False) in SWITCHED and r['left'] == ['a'], 'a part whose checks all pass comes back on')

Fake.answers = {'b1': 'broken'}
Fake.uses = {'b': False}
LOGGED.clear()
SWITCHED.clear()
r = core.selfcheck('boot', now=4000)
ok('b' in r['off'] and r['off']['b']['in_use'] is False, 'a part not in use goes off all the same, marked so')
ok(any(p == WARN and 'not in use' in m for p, m in LOGGED) and not any(p == ERR for p, m in LOGGED),
   'a part not in use is a warning, not an error')
Fake.uses = {}
LOGGED.clear()
r = core.selfcheck('recheck', now=5000)
ok(r['off']['b']['since'] == 4000 and [p for p, m in LOGGED if m.startswith('part b')] == [ERR],
   'the hourly look at a part still off keeps its since, and says once the error of a part now in use')
LOGGED.clear()
r = core.selfcheck('recheck', now=5100)
ok([p for p, m in LOGGED if m.startswith('part b')] == [NOTE], 'the next hourly look at it is a notice')

Fake.left = {'b'}
SWITCHED.clear()
core.selfcheck('boot', now=6000)
ok(SWITCHED == [('b', True)], 'a part still off with something of it left is switched off again')
Fake.left = set()

Fake.answers = {'w1': 'warned', 'e1': 'erred'}
LOGGED.clear()
r = core.selfcheck('boot', now=7000)
ok(r['off'] == {} and any(p == WARN and 'w1 failed' in m for p, m in LOGGED) and any(p == ERR and 'e1 failed' in m for p, m in LOGGED),
   'a check of no part warns, one marked error is an error line; neither switches anything off')

core.check('boom', 'a')(lambda: 1 / 0)
Fake.answers = {}
r = core.selfcheck('boot', now=8000)
ok('a' in r['off'] and 'ZeroDivisionError' in [x for x in r['checks'] if x['id'] == 'boom'][0]['reason'],
   'a check that stops is failed, the error its reason')
core.CHECKS[:] = [c for c in core.CHECKS if c[0] != 'boom']

printed = []
real_print = print
core.print = lambda *a, **k: printed.append(a[0])
core.selfcheck = lambda after, now=None: 1 / 0
core.main(['--after', 'boot'], Fake)
ok(printed and 'stopped' in printed[-1], 'main() never fails its caller: it prints why it stopped')
del core.print
importlib.reload(core)
fake_core()
printed.clear()
core.print = lambda *a, **k: printed.append(a[0])
os.remove(os.path.join(WORK, 'selfcheck.json'))
core.main(['--after', 'recheck'], Fake)
ok(printed and 'nothing switched off' in printed[-1], 'the hourly look with nothing off reads its record and ends')
del core.print

importlib.reload(core)
real_stderr, sys.stderr = sys.stderr, io.StringIO()
try:
    rc = core.main(['--help'])
    helped = sys.stderr.getvalue()
finally:
    sys.stderr = real_stderr
ok(rc == 0 and '--after recheck' in helped and 'WHAT.' not in helped
   and helped.rstrip().endswith('selfcheck.py, from %s (https://github.com/AbdelmonemAwad/%s)' % (DATA['plugin'], DATA['plugin'])),
   'its help gives the ways to run it and says where it comes from: this plugin')


# ------------------------------------------------------------------- the services, through a restart
class Box:
    """pfctl and pgrep as a firewall answers them, configd and cron each gone for a number of looks."""

    def __init__(self, configd=0, cron=0, pf=True):
        self.gone = {'configd': configd, 'cron': cron}
        self.pf = pf
        self.looks = 0

    def run(self, argv, timeout=60, **kwargs):
        name = 'configd' if argv[-1] == 'configd.py' else argv[-1]
        if argv[0] == core.PFCTL:
            return subprocess.CompletedProcess(argv, 0, 'Status: %s\n' % ('Enabled' if self.pf else 'Disabled'), '')
        if name == 'configd':
            self.looks += 1
        if self.gone.get(name, 0) > 0:
            self.gone[name] -= 1
            return subprocess.CompletedProcess(argv, 1, '', '')
        return subprocess.CompletedProcess(argv, 0, '1\n', '')


class Clock:
    """The time services() reads, in place of the time module: monotonic() moves on only by sleep(), and
    each sleep is kept. A wait that goes on past 1000 readings or sleeps stops here, so it fails, not hangs."""

    def __init__(self):
        self.now = 0
        self.slept = []
        self.read = 0

    def monotonic(self):
        self.read += 1
        if self.read > 1000:
            raise RuntimeError('still waiting after 1000 readings of the clock')
        return self.now

    def sleep(self, seconds):
        if len(self.slept) >= 1000:
            raise RuntimeError('still waiting after 1000 sleeps')
        self.slept.append(seconds)
        self.now += seconds


def services(run):
    """services() with run() and a Clock in place: its reason, and the clock."""
    clock = Clock()
    core.run, core.time = run, clock
    return core.services(), clock


real_run, real_time = core.run, core.time
WAITS = -(-core.SERVICE_WAIT // core.POLL)          # the looks after the first, POLL seconds apart
try:
    box = Box()
    reason, clock = services(box.run)
    ok(reason == '' and box.looks == 1 and clock.slept == [], 'the services all there: one look, no wait, no reason')
    box = Box(configd=2, cron=1)
    reason, clock = services(box.run)
    ok(reason == '' and box.looks == 3 and clock.slept == [core.POLL] * 2,
       'configd gone for two looks and cron for one, as in a restart: looked for again POLL seconds apart, '
       'no reason (%d looks)' % box.looks)
    box = Box(pf=False)
    reason, clock = services(box.run)
    ok(reason == 'pf is not enabled' and box.looks == 1 and clock.slept == [],
       'pf off: said at once, nothing looked for again')
    box = Box(configd=99, cron=99)
    reason, clock = services(box.run)
    ok(reason == 'configd is not running; cron is not running' and box.looks == 1 + WAITS
       and clock.slept == [core.POLL] * WAITS,
       'gone past SERVICE_WAIT: both said, after %d looks POLL seconds apart' % box.looks)

    def no_pgrep(argv, timeout=60, **kwargs):
        if argv[0] == core.PGREP:
            raise OSError('no pgrep')
        return Box().run(argv)
    reason, clock = services(no_pgrep)
    ok(reason == 'pgrep could not be run; cron is not running', 'no pgrep: said')

    asked = []

    def stopped_with_a_job(argv, timeout=60, **kwargs):
        """cron stopped while a job it started still runs: a process of cron's name is there, so pgrep -x cron
        answers 0, and the daemon its pid file names is not, the file no longer locked, so pgrep -L -F answers 3
        (as FreeBSD 15.1 answered on 2026-12-22)."""
        if argv[0] == core.PGREP and argv[-1] == 'cron':
            asked.append(list(argv))
            return subprocess.CompletedProcess(argv, 3 if '-F' in argv else 0, '', '')
        return Box().run(argv)
    reason, clock = services(stopped_with_a_job)
    ok(reason == 'cron is not running' and clock.slept == [core.POLL] * WAITS,
       'cron stopped with a job of its still running: the job not taken for the daemon, said after SERVICE_WAIT (#1408)')
    ok(asked and all(x[:2] == [core.PGREP, '-a'] and '-L' in x and x[x.index('-F') + 1] == core.CRON_PID
                     for x in asked if '-F' in x) and all('-F' in x for x in asked),
       'cron looked for by its pid file, locked, and with -a, as the hourly look runs under it')
finally:
    core.run, core.time = real_run, real_time
    importlib.reload(core)

# ------------------------------------------------------------------- the contract on a made-up firewall
importlib.reload(core)
FW = os.path.join(WORK, 'fw')
os.makedirs(os.path.join(FW, 'actions.d'))
os.makedirs(os.path.join(FW, 'templates', 'OPNsense', 'IPFW'))
os.makedirs(os.path.join(FW, 'inc'))
open(os.path.join(FW, 'templates', 'OPNsense', 'IPFW', '+TARGETS'), 'w').close()
with open(os.path.join(FW, 'actions.d', 'actions_filter.conf'), 'w') as h:
    h.write('[reload]\ncommand:x\n[refresh_aliases]\ncommand:y\n')
with open(os.path.join(FW, 'inc', 'filter.inc'), 'w') as h:
    h.write('<?php\nfunction filter_configure_sync($verbose = false)\n{\n}\n')
with open(os.path.join(FW, 'text.py'), 'w') as h:
    h.write('class BaseBlocklistHandler:\n')
present = os.path.join(FW, 'text.py')
core.ACTIONS = os.path.join(FW, 'actions.d')
core.TEMPLATES = os.path.join(FW, 'templates')
core.PHP_TREES = (os.path.join(FW, 'inc'),)
core.CAPTIVE_DB = os.path.join(FW, 'none.sqlite')
entries = [
    {'section': 'files', 'entry': present, 'part': 'a'},
    {'section': 'files', 'entry': os.path.join(FW, 'gone'), 'part': 'b'},
    {'section': 'configd', 'entry': 'filter reload skip_alias', 'part': 'a'},
    {'section': 'configd', 'entry': 'filter flush', 'part': None},
    {'section': 'templates', 'entry': 'OPNsense/IPFW', 'part': 'a'},
    {'section': 'templates', 'entry': 'OPNsense/Shaper', 'part': None},
    {'section': 'functions', 'entry': 'filter_configure_sync', 'part': 'a'},
    {'section': 'functions', 'entry': 'interfaces_gone', 'part': None},
    {'section': 'texts', 'entry': present + ': class BaseBlocklistHandler', 'path': present, 'text': 'class BaseBlocklistHandler', 'part': 'a'},
    {'section': 'texts', 'entry': present + ': def get_policies', 'path': present, 'text': 'def get_policies', 'part': None},
    {'section': 'captiveportal', 'entry': 'cp_clients.zoneid', 'part': 'a'},
    {'section': 'classes', 'entry': 'OPNsense\\Firewall\\Plugin::registerFilterRule', 'part': 'a'},
    {'section': 'classes', 'entry': 'OPNsense\\Gone', 'part': None},
]
core._data = {'plugin': 'os-fake', 'parts': {'a': 'part a', 'b': 'part b'}, 'opnsense': entries}
core.probe = lambda: {'classes': [{'entry': 'OPNsense\\Firewall\\Plugin::registerFilterRule', 'ok': True},
                                  {'entry': 'OPNsense\\Gone', 'ok': False, 'reason': 'no such class'}]}
got = {x['id']: x for x in core.opnsense_checks()}
ok(got['opnsense-a']['ok'], 'every entry of part a there: its check passes (a file, configd with a parameter, a '
   'template, a function, a text, a class and its method; the captive portal with no database not looked at)')
ok(not got['opnsense-b']['ok'] and 'gone' in got['opnsense-b']['reason'], 'a file gone fails its own part')
ok(not got['opnsense']['ok'] and all(w in got['opnsense']['reason'] for w in ('filter flush', 'OPNsense/Shaper', 'interfaces_gone',
                                                                             'def get_policies', 'OPNsense\\Gone')),
   'what is gone of no part is named in the warning: an action, a template, a function, a text, a class')
try:
    import sqlite3
    db = os.path.join(FW, 'cp.sqlite')
    sqlite3.connect(db).execute('CREATE TABLE cp_clients (zoneid INTEGER, sessionid TEXT)')
    core.CAPTIVE_DB = db
    core._data['opnsense'] = [{'section': 'captiveportal', 'entry': 'cp_clients.zoneid', 'part': 'a'},
                              {'section': 'captiveportal', 'entry': 'cp_clients.gone', 'part': 'b'}]
    got = {x['id']: x for x in core.opnsense_checks()}
    ok(got['opnsense-a']['ok'] and not got['opnsense-b']['ok'], 'the captive portal\'s columns, read from its database')
except ImportError:
    ok(True, 'no sqlite3 here: the captive portal\'s columns not looked at')

# ----------------------------------------------------------------- the dry run's judgement of rules
# As opnsense/core 26.7's FilterRule writes them (its Rule::ruleToText(), rendered by its own classes).
GOOD = {'conf': {'type': 'block', 'direction': 'in', 'quick': True, 'ipprotocol': 'inet', 'from': '<t_over>',
                 'to': '(self)', 'to_not': True, 'descr': 'X: a host'},
        'text': '#debug:Gateway not allowed for block rules\nblock in quick inet from {<t_over>} to {!(self)} '
                'label "06dfcbe76b33f4b79bce300437b3324c" # X: a host\n'}
PORTS = {'conf': {'type': 'block', 'direction': 'in', 'quick': True, 'protocol': 'tcp', 'from': '<t_over>', 'to': '(self)',
                  'to_port': '1:52', 'descr': 'X: ports'},
         'text': 'block in quick inet proto tcp from {<t_over>} to {(self)} port {1:52} label "c8" # X: ports\n'}
ON = {'conf': {'type': 'pass', 'direction': 'in', 'quick': True, 'interface': 'lan', 'protocol': '2', 'descr': 'X: igmp'},
      'text': 'pass in quick on igb1 inet proto 2 from {any} to {any} keep state label "a1" # X: igmp\n'}
ok(core.judge(GOOD) == [] and core.judge(PORTS) == [] and core.judge(ON) == [], 'rules written as given pass')
lost = dict(GOOD, text=GOOD['text'].replace('{<t_over>}', '{any}'))
ok(any('without <t_over>' in p for p in core.judge(lost)), 'a table OPNsense dropped - a block of everything - fails')
ok(any('"not"' in p for p in core.judge(dict(GOOD, text=GOOD['text'].replace('{!(self)}', '{(self)}')))), 'a "not" dropped fails')
ok(any('no interface' in p for p in core.judge(dict(ON, text=ON['text'].replace('on igb1 ', '')))), 'an interface dropped fails')
ok(any('not block' in p for p in core.judge(dict(GOOD, text=GOOD['text'].replace('block in', 'pass in')))), 'a block written as a pass fails')
ok(any('direction' in p for p in core.judge(dict(GOOD, text=GOOD['text'].replace('block in', 'block out')))), 'a direction turned fails')
ok(any('quick' in p for p in core.judge(dict(GOOD, text=GOOD['text'].replace(' quick', '')))), 'quick dropped fails')
ok(any('protocol' in p for p in core.judge(dict(PORTS, text=PORTS['text'].replace('proto tcp ', '')))), 'a protocol dropped fails')
ok(core.judge(dict(GOOD, text='# ' + GOOD['text'].splitlines()[1])) == [], 'a rule OPNsense commented out is not looked at')
# Block rules OPNsense could not place, as opnsense/core 26.7.10 writes them where Rule.php no longer takes a
# table as it is given (the lab's break of its literal table, 2026-12-02): commented out, after the reason.
SHUT_IN = {'conf': {'type': 'block', 'direction': 'in', 'quick': True, 'ipprotocol': 'inet', 'from': '<t_over>',
                    'descr': 'X: in'},
           'text': '#debug:Unable to convert address, see from for details\n'
                   '# block in quick inet from {"<t_over>"} to {any} label "27" # X: in\n'}
SHUT_OUT = {'conf': {'type': 'block', 'direction': 'out', 'log': True, 'quick': True, 'ipprotocol': 'inet6',
                     'to': '<t_over>', 'descr': 'X: out'},
            'text': '#debug:Unable to convert address, see to for details\n'
                    '# block out log quick inet6 from {any} to {"<t_over>"} label "04" # X: out\n'}
OUT = {'conf': dict(SHUT_OUT['conf'], descr='X: out, written'),
       'text': 'block out log quick inet6 from {any} to {<t_over>} label "05" # X: out, written\n'}
NO_IF = {'conf': dict(GOOD['conf'], interface='opt9', descr='X: on opt9'),
         'text': '#debug:Interface opt9 not found\n# block in quick on ##opt9## inet from {<t_over>} to {!(self)} '
                 'label "a9" # X: on opt9\n'}
got = core.unplaced([SHUT_IN, SHUT_OUT])
ok(core.judge(SHUT_IN) == [] and len(got) == 2 and '"block in"' in got[0] and '"block out"' in got[1]
   and 'Unable to convert address, see from for details' in got[0] and 'X: out' in got[1],
   'every block rule of a direction written commented out fails, with the reason OPNsense gave')
got = core.unplaced([SHUT_IN, OUT, dict(SHUT_OUT, conf=dict(SHUT_OUT['conf'], direction='any'))])
ok(len(got) == 2 and '"block in"' in got[0] and '"block"' in got[1] and 'X: out' in got[1],
   'directions apart: "any" is its own, an out rule written does not cover it')
ok(core.unplaced([GOOD, SHUT_IN, OUT, SHUT_OUT]) == [],
   'a block rule commented out among others of its direction written - the owner\'s - fails nothing')
ok(core.unplaced([dict(SHUT_IN, conf=dict(SHUT_IN['conf'], direction=''))])[0].startswith('every "block in"'),
   'no direction given is "in", as OPNsense writes it')
ok(core.unplaced([dict(SHUT_IN, conf=dict(SHUT_IN['conf'], disabled=True))]) == []
   and core.unplaced([dict(SHUT_IN, conf=dict(SHUT_IN['conf'], disabled='0'))]) != [],
   'a rule the plugin gave disabled is not counted, one given disabled "0" - not disabled to PHP - is')
ok(core.unplaced([NO_IF]) == [] and core.unplaced([dict(NO_IF, conf=dict(NO_IF['conf'], interface='lan,opt9'),
                                                  text=NO_IF['text'] + SHUT_IN['text'])]) != [],
   'a line commented out only because its interface is not there is not counted; another line of the rule is')
ok(core.unplaced([dict(NO_IF, text=NO_IF['text'].replace('#debug:Interface opt9 not found',
                                                         '#debug:Unable to convert address, see from for details|'
                                                         'Interface opt9 not found'))]) == [],
   'nor where OPNsense gives the interface beside another reason: the interface is the owner\'s')
ok(core.unplaced([dict(SHUT_IN, text='# block in quick inet from {<t_over>} to {any} # X: in\n')])
   == ['every "block in" rule written commented out, blocking nothing (no reason given): X: in'],
   'a line commented out without a reason counts, and the reason says so')
ok(core.unplaced([ON, dict(ON, text='# ' + ON['text'])]) == [], 'pass rules are not counted')
core._data = {'firewall': {'part': 'a', 'marker': 'X: '}, 'parts': {'a': 'part a'}}
core.PLUGIN = None
core.probe = lambda: {'firewall': {'rules': [GOOD, lost], 'error': 'refused', 'stopped': None}}
r = core.rules_check()
ok(r['part'] == 'a' and not r['ok'] and 'the hook stopped: refused' in r['reason'] and '<t_over>' in r['reason'],
   'rules-render fails on what the hook caught and on a rule written wrong')
core.probe = lambda: {'firewall': {'rules': [SHUT_IN, SHUT_OUT], 'error': None, 'stopped': None}}
r = core.rules_check()
ok(r['part'] == 'a' and not r['ok'] and '"block in"' in r['reason'] and '"block out"' in r['reason'],
   'rules-render fails where every block rule was written commented out: the part blocks nothing')
core.probe = lambda: {'stopped': 'config.inc could not be loaded'}
ok(not core.rules_check()['ok'], 'rules-render fails where OPNsense\'s files could not be loaded')

# ------------------------------------------------------------------------------ PHP: the status, the hook
PHP = shutil.which('php')
if PHP is None:
    ok(True, 'no php here: the status, the hook\'s reading and the probe are not run')
else:
    status = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'library', 'OPNsense', 'System', 'Status',
                          '%sStatus.php' % CONF['status'])
    rec = os.path.join(WORK, 'status.json')
    harness = r'''<?php
namespace OPNsense\System { abstract class AbstractStatus { public $internalPriority; public $internalPersistent;
  public $internalTitle; public $internalLocation; public $internalStatus = 'OK'; public $internalTimestamp;
  public $internalMessage = ''; } class SystemStatusCode { const WARNING = 'WARNING'; } }
namespace { if (!function_exists('gettext')) { function gettext($s) { return $s; } } define('%s_SELFCHECK_STATUS', $argv[2]); require $argv[1];
  $c = new OPNsense\System\Status\%sStatus(); $c->collectStatus();
  echo json_encode([$c->internalStatus, $c->internalMessage, $c->internalLocation, $c->internalPersistent]); }
''' % (CONF.get('prefix', CONF['scripts']).upper(), CONF['status'])
    hfile = os.path.join(WORK, 'status-harness.php')
    with open(hfile, 'w') as h:
        h.write(harness)
    part = sorted(CONF['parts'])[0]

    def status_of(record):
        with open(rec, 'w') as h:
            json.dump(record, h)
        out = subprocess.run([PHP, hfile, status, rec], capture_output=True, text=True)
        return json.loads(out.stdout) if out.returncode == 0 else ['error', out.stderr]

    s = status_of({'off': {part: {'since': 1, 'checks': ['x'], 'in_use': True}}})
    ok(s[0] == 'WARNING' and CONF['parts'][part]['label'] in s[1] and s[2] == CONF['location'] and s[3] is True,
       'OPNsense\'s status warns, names the part, links to the page and stays: %s' % s[:2])
    ok(status_of({'off': {part: {'since': 1, 'in_use': False}}})[0] == 'OK', 'a part not in use is left out of the status')
    ok(status_of({'off': {}})[0] == 'OK', 'nothing off, nothing said')

    if CONF.get('firewall') or CONF.get('hook'):
        hook = os.path.join(ROOT, 'src', 'etc', 'inc', 'plugins.inc.d', '%s.inc' % (CONF.get('hook') or CONF['scripts']))
        p = CONF.get('prefix') or CONF['scripts']
        hh = os.path.join(WORK, 'hook-harness.php')
        with open(hh, 'w') as h:
            h.write('<?php\ndefine("%s_SELFCHECK_RECORD", $argv[2]);\nrequire $argv[1];\n'
                    'echo json_encode([%s_selfcheck_off("%s"), %s_selfcheck_off("nopart")]);\n' % (p.upper(), p, part, p))
        with open(rec, 'w') as h:
            json.dump({'off': {part: {'since': 1}}}, h)
        out = subprocess.run([PHP, hh, hook, rec], capture_output=True, text=True)
        ok(out.stdout.strip() == '[true,false]', 'the hook reads the record: %s off, nothing else (%s)' % (part, out.stdout.strip() or out.stderr.strip()[-200:]))
        out = subprocess.run([PHP, hh, hook, ''], capture_output=True, text=True)
        ok(out.stdout.strip() == '[false,false]', 'with the record not read, nothing is off (the dry run)')

    # the probe, through a stand-in of OPNsense's legacy files and of the firewall's plugin system
    inc = os.path.join(WORK, 'inc')
    os.makedirs(inc, exist_ok=True)
    for name in ('config.inc', 'util.inc', 'interfaces.inc'):
        open(os.path.join(inc, name), 'w').write('<?php\n')
    open(os.path.join(inc, 'filter.inc'), 'w').write(r'''<?php
namespace OPNsense\Firewall { class Plugin { private $r = [];
  public function registerFilterRule($prio, $conf) { if (!empty($conf['refuse'])) { throw new \Exception('refused'); } $this->r[] = [$prio, $conf]; }
  public function iterateFilterRules() { foreach ($this->r as [$p, $c]) { yield $p => new Rule($c); } }
  public function outputNatRules() { return "rdr on igb0 X: nat\nrdr other\n"; } }
  class Rule { private $c; public function __construct($c) { $this->c = $c; } public function getRawRule() { return $this->c; }
  public function __toString() { return $this->c['type'] . " in quick from {" . ($this->c['from'] ?? 'any') . "} to {any} # " . $this->c['descr'] . "\n"; } } }
namespace { function filter_core_get_initialized_plugin_system() { return new OPNsense\Firewall\Plugin(); } }
''')
    open(os.path.join(inc, 'hook.inc'), 'w').write(r'''<?php
function fake_firewall($fw) {
  if (FAKE_SELFCHECK_RECORD !== '') { return; }
  $fw->registerFilterRule(1, ['type' => 'block', 'from' => '<fake>', 'descr' => 'X: mine']);
  $fw->registerFilterRule(1, ['type' => 'pass', 'descr' => 'core: not mine']);
  try { $fw->registerFilterRule(1, ['refuse' => 1]); } catch (\Throwable $e) { $GLOBALS['fake_selfcheck_error'] = $e->getMessage(); }
}
''')
    data = {'opnsense': [{'section': 'classes', 'entry': 'OPNsense\\Firewall\\Plugin::registerFilterRule'},
                         {'section': 'classes', 'entry': 'OPNsense\\Firewall\\Plugin::gone'},
                         {'section': 'classes', 'entry': 'OPNsense\\Gone'}],
            'firewall': {'hook': os.path.join(inc, 'hook.inc'), 'function': 'fake_firewall', 'marker': 'X: ',
                         'error': 'fake_selfcheck_error', 'constant': 'FAKE_SELFCHECK_RECORD', 'nat': True,
                         'samples': [{'prio': 2, 'conf': {'type': 'block', 'from': '<sample>', 'descr': 'X: sample'}}]},
            'models': ['OPNsense\\Firewall\\Plugin', 'OPNsense\\Gone']}
    df = os.path.join(WORK, 'data.json')
    json.dump(data, open(df, 'w'))
    probe = os.path.join(SCRIPTS, 'selfcheck_probe.php')
    out = subprocess.run([PHP, '-d', 'include_path=' + inc, probe, df], capture_output=True, text=True)
    try:
        a = json.loads(out.stdout)
    except ValueError:
        a = {'stopped': out.stdout + out.stderr}
    cl = {c['entry']: c['ok'] for c in a.get('classes', [])}
    ok(cl == {'OPNsense\\Firewall\\Plugin::registerFilterRule': True, 'OPNsense\\Firewall\\Plugin::gone': False, 'OPNsense\\Gone': False},
       'the probe loads the classes and their methods: %s' % (cl or a))
    fw = a.get('firewall') or {}
    ok([r['conf']['descr'] for r in fw.get('rules', [])] == ['X: mine', 'X: sample'] and fw.get('error') == 'refused' and
       fw.get('nat') == ['rdr on igb0 X: nat'], 'the probe\'s dry run: the plugin\'s rules and samples, the hook\'s error, its NAT lines (%s)' % fw)
    ok([m['ok'] for m in a.get('models', [])] == [True, False], 'the probe constructs the models')
    out = subprocess.run([PHP, '-d', 'include_path=' + os.path.join(WORK, 'none'), probe, df], capture_output=True, text=True)
    ok('could not be loaded' in json.loads(out.stdout).get('stopped', ''), 'OPNsense\'s files missing: the probe says so, and answers')

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
