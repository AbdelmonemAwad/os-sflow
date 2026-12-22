# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-xgs-npu (https://github.com/AbdelmonemAwad/os-xgs-npu). These lines bind every copy of
# this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""A plugin's self-check and its safe mode: the part every plugin shares (2026-12-02).

Written into each plugin by os-xgs-npu's tools/selfcheck/generate.py, the same bytes in every one, beside
the plugin's own selfcheck.py, which imports it: change it there, never in a plugin. It is os-blocklists'
self-check of 2026-12-01 with what is that plugin's own taken out (docs/selfcheck.md in os-xgs-npu).

    selfcheck.py                     look now (configctl <plugin> selfcheck), and switch parts off or on
    selfcheck.py --after boot|update|install --wait
                                     the same, run by the hooks: first wait until no update, install or boot
                                     is going on (WAIT_LIMIT at the most)
    selfcheck.py --after recheck     the same, run by cron every hour: only where a part is off, and only
                                     where nothing is going on - else the next hour looks
    selfcheck.py --status            the last run's record, read only

WHAT. selfcheck_data.json beside this file - generated from the plugin's selfcheck.json and contract.json -
names the plugin, its parts and what of OPNsense each part relies on. Every check gives back '' where all is
well, else the reason; a check that stops is failed, the error its reason. The checks are:
  opnsense[-<part>]   the plugin's contract.json read against this firewall as it is now: the files, the
                      classes and their methods (selfcheck_probe.php), the global PHP functions, the configd
                      actions, the templates, the texts and the captive portal's columns it relies on; an
                      entry of a part fails that part, one of no part is a warning
  rules-render        where the plugin has a firewall hook: its rules as OPNsense's own classes write them
                      (selfcheck_probe.php's dry run, read only) - each still the action, the direction, the
                      tables, addresses and interface it was given (judge()), the block rules of a direction
                      not all written commented out (unplaced()), and the plugin's own judgement of them
                      (judge_rules() in its selfcheck.py)
  own-files           the plugin's own files the self-check and its hooks need: a warning
  services            pf on, configd and cron running: a warning; one not there is looked for again for
                      SERVICE_WAIT seconds, since an install restarts both
and the plugin's own (@check in its selfcheck.py).

ONE AT A TIME. The runs of the hooks and of cron take SHARED_LOCK - every plugin's self-check takes it by
the same name, os-blocklists' too - so at a boot or an update they look one after another.

SAFE MODE. A part with a failed check is switched off, and only that part: the plugin's switch() makes it
take effect now, and its code reads the record (safemode.py, or its hook's <prefix>_selfcheck_off()) and
leaves the part out while it is off. A failed check of a part that is on is run once more RECHECK_DELAY
seconds later before the part goes off. A part found off by a later run is switched off again where the
plugin's residue() finds something of it left. The record keeps the last run and, under "off", each part
switched off: since when, by which checks, on which OPNsense. OPNsense's status (the bell) names the parts
off (the generated System/Status class). Each failed check of a part in use is an error line in the system
log under the plugin's program, which os-xgs-npu's problem reporter takes for a report of the plugin where
it is installed and the owner chose it; a check of no part is a warning, a check marked error=True an error
that switches nothing off.

LEAVING IT. A part comes back on at the first run in which every check of its own passes: within the hour
(cron), at the next boot, after the next update of OPNsense or of the plugin, or a run by hand.

FOR THE PLUGIN'S OWN CHECKS. check(id, part, error=False) registers one; pf_states_text() and state_blocks() give a
sample of pf's states, whole; rules_debug_has(marker) and table_has(name) say what of a part is left in pf
(residue()); actions() and action() read configd's actions as configd does; run() runs a program with a timeout.

Never fails its caller: main() prints one JSON object and returns 0.
"""
import contextlib
import json
import os
import re
import subprocess
import sys
import syslog
import time

KIT = 1
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, 'selfcheck_data.json')
PROBE = os.path.join(HERE, 'selfcheck_probe.php')
CORE_VERSION = '/usr/local/opnsense/version/core'
FIRMWARE_LOCK = '/tmp/pkg_upgrade.progress'     # held by OPNsense's firmware runs (scripts/firmware/launcher.sh)
BOOT_LOCK = '/var/run/booting'                  # held while rc.bootup runs (OPNsense's rc)
ACTIONS = '/usr/local/opnsense/service/conf/actions.d'
TEMPLATES = '/usr/local/opnsense/service/templates'
CAPTIVE_DB = '/var/captiveportal/captiveportal.sqlite'
PHP_TREES = ('/usr/local/etc/inc', '/usr/local/www', '/usr/local/opnsense/scripts')
CONFIGCTL = '/usr/local/sbin/configctl'
PFCTL = '/sbin/pfctl'
PGREP = '/bin/pgrep'
CRON_PID = '/var/run/cron.pid'           # cron's pid file, locked while the daemon runs (pidfile(3))
LOGGER = '/usr/bin/logger'
PHP = '/usr/local/bin/php'
PYTHON = '/usr/local/bin/python3'
PROBE_TIMEOUT = 180             # seconds selfcheck_probe.php may take
RECHECK_DELAY = 30              # seconds before a failed check of a part that is on is run once more
LOCK_WAIT = 300                 # seconds a run waits for another of the same plugin's to end
SHARED_LOCK = '/var/run/plugins-selfcheck.lock'
SHARED_WAIT = 1800              # a run that waited this long for SHARED_LOCK looks all the same
WAIT_LIMIT = 7200               # seconds --wait waits for an update, an install or the boot to end
POLL = 5
SETTLE = 10                     # seconds after it ended, for the services it restarted
SERVICE_WAIT = 60               # seconds configd or cron not running is looked for again: a restart's gap
SHOWN = 5                       # entries named in a reason, the rest counted
FUNCTION = re.compile(r'^\s*(?:(?:abstract|final|public|private|protected|static)\s+)*function\s+&?\s*'
                      r'([A-Za-z_][A-Za-z0-9_]*)\s*\(', re.M)
SECTION = re.compile(r'^\s*\[([^\]\n]+)\]', re.M)

PLUGIN = None                   # the plugin's selfcheck module, set by main()
CHECKS = []                     # (id, part, function, error): the plugin's own, by @check
_data = None


def data():
    """selfcheck_data.json, the generated half of the plugin's settings; {} where it cannot be read."""
    global _data
    if _data is None:
        _data = load(DATA, {})
        if not isinstance(_data, dict):
            _data = {}
    return _data


def parts():
    found = data().get('parts')
    return found if isinstance(found, dict) else {}


def record_path():
    return data().get('record') or os.path.join(state_dir(), 'selfcheck.json')


def state_dir():
    return data().get('state_dir') or '/var/db/%s' % (data().get('plugin') or 'plugin')


def tag():
    return data().get('tag') or 'selfcheck'


def log(priority, message):
    level = {syslog.LOG_ERR: 'err', syslog.LOG_WARNING: 'warning'}.get(priority, 'notice')
    try:
        subprocess.run([LOGGER, '-t', tag(), '-p', 'daemon.' + level, 'self-check: ' + message], timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


def load(path, default):
    try:
        with open(path, encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def save(path, value):
    """Written whole or not at all: to a file beside it, then renamed over it."""
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    temp = path + '.new'
    with open(temp, 'w', encoding='utf-8') as handle:
        json.dump(value, handle, sort_keys=True)
        handle.write('\n')
    os.replace(temp, path)


def run(argv, timeout=60, **kwargs):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **kwargs)


def record():
    found = load(record_path(), {})
    return found if isinstance(found, dict) else {}


def off(part):
    """The record of a part switched off, or None where it is on."""
    found = record().get('off')
    return found.get(part) if isinstance(found, dict) and isinstance(found.get(part), dict) else None


def named(items):
    items = list(items)
    shown = ', '.join(items[:SHOWN])
    return shown + (' and %d more' % (len(items) - SHOWN) if len(items) > SHOWN else '')


# ------------------------------------------------------------------------------------------- the checks

def check(cid, part, error=False):
    """A check of the plugin's: a function that returns '' where all is well, else the reason. part None is a
    warning, unless error is set: then an error line that switches nothing off."""
    def add(function):
        CHECKS.append((cid, part, function, error))
        return function
    return add


def running(*names):
    """Whether a process of one of these names runs (pgrep -x). -a: FreeBSD's pgrep leaves out its own
    ancestors unless told, and cron is one of the hourly look's, as configd is of a run by configctl."""
    try:
        return run([PGREP, '-a', '-x'] + list(names), timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def cron_running():
    """Whether the cron daemon runs: the process its pid file names, the file locked (pgrep -L -F). A job cron
    started runs under a child of cron's name, "cron: running job", until the job ends, and that child stays
    after the daemon is stopped. os-xgs-npu's jobs of a minute keep three such children there at almost any
    moment, so a look by the name alone found cron running while it was stopped (#1408). A pid file that is
    there but not locked - the daemon gone - makes pgrep answer 3; one that is not there, 2."""
    try:
        return run([PGREP, '-a', '-L', '-F', CRON_PID, '-x', 'cron'], timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def actions(root=None):
    """configd's actions as configd walks them: {type: {word: {word: ... True}}} (contract-check's reading)."""
    root = ACTIONS if root is None else root
    tree = {}
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return tree
    for base in names:
        if not (base.startswith('actions_') and base.endswith('.conf')):
            continue
        node_type = tree.setdefault(base[len('actions_'):-len('.conf')], {})
        try:
            with open(os.path.join(root, base), encoding='utf-8', errors='replace') as handle:
                text = handle.read()
        except OSError:
            continue
        for section in SECTION.findall(text):
            node = node_type
            words = section.strip().split('.')
            for word in words[:-1]:
                nxt = node.get(word)
                if not isinstance(nxt, dict):
                    nxt = node[word] = {} if nxt is None else {'': True}
                node = nxt
            if isinstance(node.get(words[-1]), dict):
                node[words[-1]][''] = True
            else:
                node[words[-1]] = True
    return tree


def action(tree, command):
    """Whether configd runs the command: its type, then its words as far as an action is found."""
    words = command.split()
    node = tree.get(words[0]) if words else None
    if node is None:
        return False
    for word in words[1:]:
        if not isinstance(node, dict) or word not in node:
            break
        node = node[word]
    return node is True or (isinstance(node, dict) and node.get('') is True)


def php_functions(roots=None):
    """{global PHP function, lowercased} declared in the .inc and .php files of OPNsense's legacy trees."""
    found = set()
    roots = PHP_TREES if roots is None else roots
    for root in roots:
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in ('mvc',)]
            for name in files:
                if not name.endswith(('.inc', '.php')):
                    continue
                try:
                    with open(os.path.join(folder, name), encoding='utf-8', errors='replace') as handle:
                        found.update(f.lower() for f in FUNCTION.findall(handle.read()))
                except OSError:
                    continue
    return found


def captive_columns(table, path=None):
    """The columns of a table of the captive portal's database; None where there is no database (no zone
    was ever used), set() where the table is not there."""
    path = CAPTIVE_DB if path is None else path
    if not os.path.exists(path):
        return None
    import sqlite3
    connection = sqlite3.connect('file:%s?mode=ro' % path, uri=True, timeout=10)
    try:
        return {row[1].lower() for row in connection.execute('PRAGMA table_info(%s)' % re.sub(r'\W', '', table))}
    finally:
        connection.close()


_probe = None


def probe():
    """selfcheck_probe.php's answer (classes, the firewall hook's dry run, the models), once a run."""
    global _probe
    if _probe is None:
        try:
            r = run([PHP, PROBE, DATA], timeout=PROBE_TIMEOUT)
            answer = json.loads(r.stdout)
            if not isinstance(answer, dict):
                raise ValueError('not an object')
            _probe = answer
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            _probe = {'stopped': 'selfcheck_probe.php gave no answer: %s' % e}
    return _probe


def contract_failures():
    """{part or None: [entry that fails]} of selfcheck_data.json's "opnsense" entries, as this firewall is now."""
    failures = {}
    entries = data().get('opnsense') or []
    tree = functions = None
    classes = [e for e in entries if e.get('section') == 'classes']
    answer = probe() if classes else {}
    given = {c.get('entry'): c for c in answer.get('classes') or [] if isinstance(c, dict)}
    for entry in entries:
        section, name, part = entry.get('section'), entry.get('entry'), entry.get('part')
        why = ''
        if section in ('files', 'runtime'):
            why = '' if os.path.exists(name) else 'not there'
        elif section == 'configd':
            tree = actions() if tree is None else tree
            why = '' if action(tree, name) else 'no such configd action'
        elif section == 'templates':
            why = '' if os.path.isfile(os.path.join(TEMPLATES, name, '+TARGETS')) else 'no such template'
        elif section == 'functions':
            functions = php_functions() if functions is None else functions
            why = '' if name.lower() in functions else 'no such PHP function'
        elif section == 'texts':
            path, text = entry.get('path'), entry.get('text')
            try:
                with open(path, encoding='utf-8', errors='replace') as handle:
                    why = '' if text in handle.read() else 'no longer said there'
            except OSError:
                why = 'not there'
        elif section == 'captiveportal':
            table, _dot, column = name.partition('.')
            have = captive_columns(table)
            if have is not None:
                why = ('' if column.lower() in have else 'no such column') if column else (
                    '' if have else 'no such table')
        elif section == 'classes':
            found = given.get(name)
            if found is None:
                why = answer.get('stopped') or 'not in the probe\'s answer'
            elif found.get('ok') is not True:
                why = str(found.get('reason') or 'not there')
        if why:
            failures.setdefault(part, []).append('%s (%s)' % (name, why))
    return failures


def opnsense_checks():
    """One result a part of the contract's entries, opnsense-<part>, and opnsense for those of no part."""
    failures = contract_failures()
    out = []
    wanted = sorted({e.get('part') for e in data().get('opnsense') or []}, key=lambda p: (p is not None, p or ''))
    for part in wanted:
        failed = failures.get(part, [])
        out.append({'id': 'opnsense-%s' % part if part else 'opnsense', 'part': part, 'ok': not failed,
                    'reason': 'not as relied on: %s' % named(failed) if failed else ''})
    return out


# The words of OPNsense's rule text (Rule::ruleToText()): the action first, then in or out, the interface
# after "on", the family, "proto", and the "from" and "to" lists in braces, "# <descr>" last.
ACTION = {'block': 'block', 'reject': 'block', 'pass': 'pass', 'match': 'match'}


def segment(line, word):
    """The text of a rule line after "from" or "to", up to the next of its words."""
    found = re.search(r'\s%s\s+(\{[^}]*\}|\S+)' % word, line.split(' # ', 1)[0])
    return found.group(1) if found else None


def literal(value):
    """The parts of a rule's address OPNsense writes as they are given: a table, (self), an address, a net."""
    out = []
    for item in str(value).split(','):
        item = item.strip()
        if item.startswith('<') or item.startswith('(') or re.match(r'^[0-9a-fA-F:.]+(/\d+)?$', item):
            out.append(item)
    return out


def judge(rule):
    """What OPNsense dropped of a rule it was given: [reasons]. rule is {"conf", "text"} from the probe; its
    lines commented out (a rule OPNsense could not place) block and pass nothing, and are not looked at here:
    unplaced() looks at the block rules written so."""
    conf = rule.get('conf') if isinstance(rule.get('conf'), dict) else {}
    lines = [line for line in str(rule.get('text') or '').splitlines() if line.strip() and not line.lstrip().startswith('#')]
    descr = str(conf.get('descr') or '?')
    problems = []
    wanted = ACTION.get(str(conf.get('type') or 'pass'))
    # a list in "from" or "to" is written a line an entry (Rule.php's reader()): each entry is looked for in
    # the lines together, and each line must match one of them
    written = {'from': [], 'to': []}
    for line in lines:
        head = line.split(' # ', 1)[0]
        words = head.split()
        if wanted and words[:1] != [wanted]:
            problems.append('%s: written as "%s", not %s' % (descr, ' '.join(words[:2]), wanted))
            continue
        direction = str(conf.get('direction') or '')
        if direction in ('in', 'out') and direction not in words[1:3]:
            problems.append('%s: written without its direction %s' % (descr, direction))
        if conf.get('quick') and 'quick' not in words:
            problems.append('%s: written without quick' % descr)
        if conf.get('interface') and 'on' not in words:
            problems.append('%s: written on no interface, a rule of every interface' % descr)
        protocol = str(conf.get('protocol') or '').lower()
        if protocol not in ('', 'any') and not re.search(r'\sproto\s+\{?[^}]*\b%s\b' % re.escape(protocol), head):
            problems.append('%s: written without its protocol %s' % (descr, protocol))
        for field in ('from', 'to'):
            given = literal(conf.get(field) or '')
            if not given:
                continue
            seg = segment(head, field) or ''
            written[field].append(seg)
            if len(given) == len(str(conf.get(field)).split(',')) and not any(item in seg for item in given):
                problems.append('%s: written with "%s %s", none of what it was given to match' % (descr, field, seg or 'nothing'))
            elif conf.get(field + '_not') and '!' not in seg:
                problems.append('%s: written without the "not" of its %s' % (descr, field))
        for field in ('tag', 'tagged'):
            if conf.get(field) and str(conf[field]) not in words:
                problems.append('%s: written without its %s %s' % (descr, field, conf[field]))
    for field in ('from', 'to'):
        if not written[field]:
            continue
        lost = [item for item in literal(conf.get(field) or '') if not any(item in seg for seg in written[field])]
        if lost:
            problems.append('%s: written without %s as what it matches %s' % (descr, ', '.join(lost), field))
    return problems


# A line of a rule OPNsense could not place is written commented out, "#" first, after a "#debug:" line of
# its reasons, "|" between them (Rule::ruleToText()). The one reason that is the owner's, not OPNsense's: the
# rule's interface is not there - disabled or taken away - and OPNsense's own rules on it go the same way.
NOT_THERE = re.compile(r'^Interface \S+ not found$')


def unplaced(rules):
    """The directions the plugin blocks nothing in: [reasons]. A block rule written commented out blocks
    nothing, and judge() does not look at it; where every block rule of one direction - the hook's and the
    data's samples together - was written so, the part blocks nothing that way while it is on: that fails, as
    os-blocklists' self-check fails where OPNsense wrote none of its rules of a kind. One left out among others
    written is a rule of the owner's OPNsense could not place, and fails nothing. A rule given disabled is not
    counted, nor a line commented out because its interface is not there (NOT_THERE)."""
    given = {}
    for rule in rules:
        conf = rule.get('conf') if isinstance(rule.get('conf'), dict) else {}
        # given disabled as Rule.php reads it, by PHP's empty(): '0' is not
        disabled = bool(conf.get('disabled')) and conf.get('disabled') != '0'
        if ACTION.get(str(conf.get('type') or 'pass')) != 'block' or disabled:
            continue
        lines = [line.strip() for line in str(rule.get('text') or '').splitlines() if line.strip()]
        written, why, debug = False, [], []
        for line in lines:
            if line.startswith('#debug:'):
                debug = [r.strip() for r in line[len('#debug:'):].split('|') if r.strip()]
                continue
            if not line.startswith('#'):
                written = True
            elif not any(NOT_THERE.match(r) for r in debug):
                why.extend(debug or ['no reason given'])
            debug = []
        # written "in" where no direction is given, and with none where it is "any" (FilterRule's procorder)
        direction = str(conf.get('direction') or 'in')
        group = given.setdefault('' if direction == 'any' else direction, {'written': False, 'descr': [], 'why': []})
        if written:
            group['written'] = True
        elif why or not lines:
            group['descr'].append(str(conf.get('descr') or '?'))
            group['why'].extend(why or ['nothing written'])
    problems = []
    for direction, group in sorted(given.items(), key=lambda item: (item[0] == '', item[0])):
        if group['written'] or not group['descr']:
            continue
        problems.append('every "block%s" rule written commented out, blocking nothing (%s): %s' % (
            ' ' + direction if direction else '', named(dict.fromkeys(group['why'])), named(group['descr'])))
    return problems


def rules_check():
    """The firewall hook's dry run (selfcheck_probe.php): None where the plugin has no hook, else a result."""
    hook = data().get('firewall')
    if not isinstance(hook, dict):
        return None
    part = hook.get('part')
    answer = probe()
    dry = answer.get('firewall') if isinstance(answer.get('firewall'), dict) else None
    if dry is None:
        reasons = [answer.get('stopped') or 'the dry run gave no answer']
    else:
        reasons = []
        if dry.get('stopped'):
            reasons.append('the dry run stopped: %s' % dry['stopped'])
        if dry.get('error'):
            reasons.append('the hook stopped: %s' % dry['error'])
        rules = [r for r in dry.get('rules') or [] if isinstance(r, dict)]
        for rule in rules:
            reasons.extend(judge(rule))
        reasons.extend(unplaced(rules))
        own = getattr(PLUGIN, 'judge_rules', None)
        if own is not None and not dry.get('stopped'):
            reasons.extend(own(rules, dry))
    return {'id': 'rules-render', 'part': part, 'ok': not reasons, 'reason': '; '.join(reasons)}


STATE_LINES = 20000             # lines of pfctl -vvs state read, then up to the next state's first line
STATE_SLACK = 50                # lines read past STATE_LINES at the most, looking for that line


def head(line):
    """Whether a line of pfctl -vvs state is a state's first one: not indented."""
    return bool(line) and not line[0].isspace()


def whole_states(stream, limit=STATE_LINES):
    """The lines of pfctl -vvs state (stream) as text, whole states only: `limit` lines, then on to the next
    state's first line, which is left out - so a state is never cut between its first line and its id. Where
    no state begins within STATE_SLACK lines more, the last state read is left out whole instead."""
    lines = []
    for line in stream:
        if len(lines) >= limit and head(line):
            return ''.join(lines)
        lines.append(line)
        if len(lines) >= limit + STATE_SLACK:
            last = max((i for i, kept in enumerate(lines) if head(kept)), default=0)
            return ''.join(lines[:last])
    return ''.join(lines)


def pf_states_text(limit=STATE_LINES):
    """pfctl -vvs state's states, whole, about `limit` lines of them at the most; None where it cannot be run.
    Never the whole table on a busy firewall: what is read is a sample, which is what a format change shows in."""
    try:
        process = subprocess.Popen([PFCTL, '-vvs', 'state'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    except OSError:
        return None
    try:
        return whole_states(process.stdout, limit)
    finally:
        process.kill()
        process.wait()


def state_blocks(text):
    """The states of pfctl -vvs state's text, each the list of its lines, its first line first."""
    out = []
    for line in (text or '').splitlines():
        if head(line):
            out.append([line])
        elif out and line.strip():
            out[-1].append(line)
    return out


def rules_debug_has(marker, path='/tmp/rules.debug'):
    """Whether the rules the last filter reload gave pf (filter.inc's /tmp/rules.debug) hold a line of the
    plugin's - its description's marker - that is not commented out."""
    try:
        with open(path, encoding='utf-8', errors='replace') as handle:
            return any(marker in line and not line.lstrip().startswith('#') for line in handle)
    except OSError:
        return False


def table_has(name):
    """Whether pf's table holds an address now (pfctl -t <name> -T show); False where there is no table."""
    try:
        r = run([PFCTL, '-t', name, '-T', 'show'], timeout=60)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and any(line.strip() for line in r.stdout.splitlines())


def own_files():
    missing = [path for path in data().get('own') or [] if not os.path.exists(path)]
    return 'not there: %s' % named(missing) if missing else ''


def daemons():
    """The reasons configd or cron is not running: [] where both are. pgrep that cannot be run is a reason."""
    reasons = []
    try:
        if run([PGREP, '-a', '-f', 'configd.py'], timeout=10).returncode != 0:
            reasons.append('configd is not running')
    except (OSError, subprocess.SubprocessError):
        reasons.append('pgrep could not be run')
    if not cron_running():
        reasons.append('cron is not running')
    return reasons


def services():
    """pf on, configd and cron running. A plugin's install restarts configd and cron, and a look in the gap of
    a restart finds one not running: on 2026-12-02 os-appcontrol's services failed at its install on an XGS
    3300 of the lab with nothing wrong, and passed at the next install. So one not there is looked for again
    every POLL seconds, SERVICE_WAIT at the most, before it is said."""
    reasons = []
    try:
        if not re.search(r'^Status: Enabled', run([PFCTL, '-s', 'info'], timeout=30).stdout, re.M):
            reasons.append('pf is not enabled')
    except (OSError, subprocess.SubprocessError) as e:
        reasons.append('pfctl could not be run: %s' % e)
    until = time.monotonic() + SERVICE_WAIT
    missing = daemons()
    while missing and time.monotonic() < until:
        time.sleep(POLL)
        missing = daemons()
    return '; '.join(reasons + missing)


def models():
    """The plugin's models selfcheck_probe.php loaded: a warning where one did not load."""
    wanted = data().get('models') or []
    if not wanted:
        return None
    answer = probe()
    given = {m.get('class'): m for m in answer.get('models') or [] if isinstance(m, dict)}
    failed = []
    for name in wanted:
        found = given.get(name)
        if found is None or found.get('ok') is not True:
            failed.append('%s (%s)' % (name, (found or {}).get('reason') or answer.get('stopped') or 'not loaded'))
    return {'id': 'model', 'part': None, 'ok': not failed, 'reason': 'not loaded: %s' % named(failed) if failed else ''}


def results_of(cid, part, function, error=False):
    try:
        reason = function()
    except Exception as e:      # a check that stops is failed
        reason = 'the check stopped: %s: %s' % (type(e).__name__, e)
    out = {'id': cid, 'part': part, 'ok': not reason, 'reason': reason or ''}
    if error:
        out['error'] = True
    return out


def checks(only=None):
    """Every check's result; only those named in `only` (a set of ids) where given."""
    global _probe
    _probe = None
    results = []

    def wanted(cid):
        return only is None or cid in only

    try:
        generic = opnsense_checks()
    except Exception as e:
        generic = [{'id': 'opnsense', 'part': None, 'ok': False, 'reason': 'the check stopped: %s' % e}]
    results.extend(r for r in generic if wanted(r['id']))
    for cid, extra in (('rules-render', rules_check), ('model', models)):
        if not wanted(cid):
            continue
        try:
            found = extra()
        except Exception as e:
            part = (data().get('firewall') or {}).get('part') if cid == 'rules-render' else None
            found = {'id': cid, 'part': part, 'ok': False, 'reason': 'the check stopped: %s: %s' % (type(e).__name__, e)}
        if found is not None:
            results.append(found)
    if wanted('own-files'):
        results.append(results_of('own-files', None, own_files))
    if wanted('services') and data().get('services', True):
        results.append(results_of('services', None, services))
    for cid, part, function, error in CHECKS:
        if wanted(cid):
            results.append(results_of(cid, part, function, error))
    return results


def confirmed(results, was_off):
    """The results, a failed check of a part that is on (not in was_off) run once more RECHECK_DELAY seconds
    later, its second result standing: one probe cut short on a loaded box switches nothing off. A part
    already off is not waited for: it stays off on one failure, as it went off on two."""
    again = {r['id'] for r in results if r['part'] and not r['ok'] and r['part'] not in was_off}
    if not again:
        return results
    time.sleep(RECHECK_DELAY)
    second = {r['id']: r for r in checks(again)}
    return [second.get(r['id'], r) for r in results]


def in_use():
    """{part: whether its feature is turned on}: the plugin's in_use(), where it has one; where it cannot be
    told, in use. A part not in use that is switched off stops nothing of the owner's: a warning, not an
    error, and left out of OPNsense's status."""
    uses = dict.fromkeys(parts(), True)
    own = getattr(PLUGIN, 'in_use', None)
    if own is not None:
        try:
            given = own()
            uses.update({p: bool(v) for p, v in (given or {}).items() if p in uses})
        except Exception:
            pass
    return uses


# ---------------------------------------------------------------------------------------- safe mode

def decide(before, results, now, version):
    """(off, entered, left): each part with a failed check of its own off - since when it was first, by the
    checks failing now - and the parts that just went off, and those just back on."""
    before = before if isinstance(before, dict) else {}
    out = {}
    for part in parts():
        failed = [r['id'] for r in results if r['part'] == part and not r['ok']]
        if failed:
            was = before.get(part) if isinstance(before.get(part), dict) else {}
            out[part] = {'since': was.get('since') or now, 'checks': failed, 'opnsense': was.get('opnsense') or version}
    entered = [part for part in out if part not in before]
    left = [part for part in parts() if part in before and part not in out]
    return out, entered, left


def switch(part, now_off):
    """The plugin's switch(): what makes a part's change take effect now, rather than at its next run."""
    own = getattr(PLUGIN, 'switch', None)
    if own is None:
        return
    try:
        own(part, now_off)
    except Exception as e:
        log(syslog.LOG_ERR, '%s not switched %s now: %s' % (parts().get(part, part), 'off' if now_off else 'on', e))


def residue(part):
    own = getattr(PLUGIN, 'residue', None)
    if own is None:
        return False
    try:
        return bool(own(part))
    except Exception:
        return False


def version(path):
    found = load(path, {})
    return str(found.get('product_version') or '') if isinstance(found, dict) else ''


def plugin_version():
    name = str(data().get('plugin') or '')
    found = version('/usr/local/opnsense/version/%s' % name[3:]) if name.startswith('os-') else ''
    if found:
        return found
    installed = load('/usr/local/share/%s/installed.json' % name, {})
    commit = str(installed.get('commit') or '') if isinstance(installed, dict) else ''
    return commit[:12]


def said(was):
    """Whether a part off before had its error logged then: in use when it went off (or at the last run)."""
    return isinstance(was, dict) and was.get('in_use', True) is not False


def selfcheck(after, now=None):
    """Look, switch, record, log: the record as written, with "entered" and "left"."""
    previous = record()
    was_off = previous.get('off') if isinstance(previous.get('off'), dict) else {}
    results = confirmed(checks(), was_off)
    now = int(time.time() if now is None else now)
    opnsense = version(CORE_VERSION)
    now_off, entered, left = decide(was_off, results, now, opnsense)
    uses = in_use()
    for part in now_off:
        now_off[part]['in_use'] = uses.get(part, True)
    written = {'run': now, 'after': after, 'opnsense': opnsense, 'plugin': plugin_version(), 'kit': KIT,
               'checks': results, 'off': now_off}
    # first the record, which the plugin's code reads; then each change
    save(record_path(), written)
    names = parts()
    for part in names:
        if part in entered or (part in now_off and residue(part)):
            switch(part, True)
        elif part in left:
            switch(part, False)
    for r in results:
        if r['ok']:
            continue
        part = r['part']
        if not part:
            log(syslog.LOG_ERR if r.get('error') else syslog.LOG_WARNING, '%s failed: %s' % (r['id'], r['reason']))
        elif after == 'recheck' and part not in entered and said(was_off.get(part)):
            # the hourly look at a part still off: said already, as an error, when it went off
            log(syslog.LOG_NOTICE, '%s still off: %s failed: %s' % (names.get(part, part), r['id'], r['reason']))
        elif uses.get(part, True):
            log(syslog.LOG_ERR, '%s switched off: %s failed: %s' % (names.get(part, part), r['id'], r['reason']))
        else:
            log(syslog.LOG_WARNING, '%s switched off, not in use: %s failed: %s' % (names.get(part, part), r['id'], r['reason']))
    for part in left:
        log(syslog.LOG_NOTICE, '%s switched on again: its checks pass' % names.get(part, part))
    log(syslog.LOG_NOTICE, 'after %s, OPNsense %s: %d checks, %d failed; switched off: %s' % (
        after, opnsense or '?', len(results), len([r for r in results if not r['ok']]),
        ', '.join(names.get(p, p) for p in now_off) or 'nothing'))
    return dict(written, entered=entered, left=left)


# ---------------------------------------------------------------------------------------------- waiting

def held(path):
    """Whether a lock file is held by a run now. Probed and let go at once; the file is opened for reading
    only - never made, emptied or removed here."""
    import fcntl
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return True
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def pkg_running():
    return running('pkg', 'pkg-static')


def quiet(after=None):
    """Whether no firmware run, pkg or boot is going on. After an update of OPNsense the firmware run is not
    waited for, only its pkg: it holds FIRMWARE_LOCK through a base and kernel update to its reboot, and the
    new OPNsense is in place once pkg has ended."""
    firmware = after != 'update' and held(FIRMWARE_LOCK)
    return not (firmware or held(BOOT_LOCK) or pkg_running())


def wait_quiet(limit=WAIT_LIMIT, after=None):
    """Until nothing is going on, and SETTLE seconds more; False where that took longer than limit."""
    until = time.monotonic() + limit
    while time.monotonic() < until:
        if quiet(after):
            time.sleep(SETTLE)
            if quiet(after):
                return True
        else:
            time.sleep(POLL)
    return False


def take(lock, wait):
    import fcntl
    until = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            if time.monotonic() >= until:
                return False
            time.sleep(1)


def origin():
    """Where this script comes from, for its help: the plugin it was written into, by os-xgs-npu's kit."""
    name = data().get('plugin')
    if not isinstance(name, str) or not re.match(r'^[a-z0-9][a-z0-9-]*$', name):
        return 'selfcheck.py, from os-xgs-npu (https://github.com/AbdelmonemAwad/os-xgs-npu)'
    return 'selfcheck.py, from %s (https://github.com/AbdelmonemAwad/%s)' % (name, name)


def main(argv, plugin=None):
    global PLUGIN
    PLUGIN = plugin
    if '--help' in argv or '-h' in argv:
        sys.stderr.write(__doc__.split('\nWHAT.', 1)[0].rstrip() + '\n\n' + origin() + '\n')
        return 0
    if '--status' in argv:
        print(json.dumps(record(), sort_keys=True))
        return 0
    after = 'manual'
    if '--after' in argv:
        i = argv.index('--after')
        given = argv[i + 1] if i + 1 < len(argv) else ''
        after = given if given in ('boot', 'update', 'install', 'recheck') else 'manual'
    try:
        if not data().get('plugin'):
            raise ValueError('%s not read' % DATA)
        if after == 'recheck':
            # cron's hourly look: only while a part is off, and never into an update, an install or the boot
            if not record().get('off'):
                print(json.dumps({'message': 'nothing switched off'}))
                return 0
            if not quiet():
                print(json.dumps({'message': 'not run: an update, an install or the boot going on; the next hour looks'}))
                return 0
        if '--wait' in argv and not wait_quiet(after=after):
            log(syslog.LOG_NOTICE, 'not run after %s: still going on after %d s; the next boot runs it' % (after, WAIT_LIMIT))
            print(json.dumps({'message': 'not run: an update, an install or the boot still going on'}))
            return 0
        os.makedirs(state_dir(), mode=0o750, exist_ok=True)
        with contextlib.ExitStack() as stack:
            if after != 'manual':
                # taken or not within SHARED_WAIT, it looks: the lock spares the box, no more. A run by hand
                # does not queue behind the other plugins'.
                take(stack.enter_context(open(SHARED_LOCK, 'a')), SHARED_WAIT)
            lock = stack.enter_context(open(os.path.join(state_dir(), 'selfcheck.lock'), 'a'))
            if not take(lock, LOCK_WAIT):
                print(json.dumps({'message': 'another self-check is running', 'busy': True}))
                return 0
            print(json.dumps(selfcheck(after), sort_keys=True))
    except Exception as e:      # never fail the caller: a hook, an installer, cron or configd
        log(syslog.LOG_ERR, 'stopped: %s' % e)
        print(json.dumps({'message': 'stopped: %s' % e}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
