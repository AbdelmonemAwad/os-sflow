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
"""The installer, the removal, the package's three scripts, place-menu.sh and the rc script, run in a
temporary root.

As os-useridentity's test: the scripts are run with sh from a copy of the repository in which their
absolute paths are moved into the temporary root - /usr/local, /var/db/os-sflow, /var/run, PHP's
/var/lib/php/tmp and /var/lib/php/cache, the caches in /tmp, /conf/config.xml, /bin/pkill,
/usr/sbin/daemon, /etc/rc.subr - and stand-ins answer for what only a firewall has: service, configctl,
pkill, daemon and rc.subr, each writing down how it was called (pkill kills nothing here). What FreeBSD
does otherwise is bridged in the copy: BSD's `cp -R dir/` copies what dir holds, written `dir/.` for
GNU's cp; BSD's `mktemp -t prefix` takes a prefix, which a stand-in gives GNU's mktemp; and install's -o
root -g wheel, which a test run by anyone cannot take, is left out by a stand-in.

What is checked is what the scripts do: which files are laid down with which modes, where the menu
goes, that nothing is copied when a file has a syntax error, the page's Apply - off by default, so the
agent stopped; on, started again on the code just copied - configd told, the page as PHP compiled it
thrown away and no other page's, the agent started and stopped by the rc script and a pidfile believed
only when its process is the agent's, the agent stopped before the files go, nothing of the plugin left
by the removal and by the package's, nothing done by the old package in an upgrade, and every configd
action the scripts ask for in the plugin's actions file.

    python3 tools/test-install.py"""
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ['install/install.sh', 'install/uninstall.sh', 'pkg/post-install.sh', 'pkg/pre-deinstall.sh',
           'pkg/post-deinstall.sh', 'src/opnsense/scripts/sflow/place-menu.sh', 'src/opnsense/scripts/sflow/settings.py',
           'src/etc/rc.d/sflow']
LOCAL = '/usr/local'
MENU = '/usr/local/opnsense/mvc/app/models/OPNsense/Sflow/Menu/Menu.xml'
XGS = '/usr/local/opnsense/mvc/app/models/OPNsense/XGS/Menu/Menu.xml'
HOOK = '/usr/local/etc/inc/plugins.inc.d/sflow.inc'
RC = '/usr/local/etc/rc.d/sflow'
STATE = '/var/db/os-sflow'
SHARE = '/usr/local/share/os-sflow'
# rc.subr as far as rc.d/sflow asks it
RC_SUBR = ('load_rc_config() { :; }\nwarn() { echo "${name}: WARNING: $*" >&2; }\n'
           'run_rc_command() {\n\tcase "$1" in\n\t*start) ${start_cmd} ;;\n\t*stop) ${stop_cmd} ;;\n'
           '\t*status) ${status_cmd} ;;\n\t*reload) ${reload_cmd} ;;\n\tesac\n}\n')
CACHES = ['/var/lib/php/tmp/opnsense_menu_cache.xml', '/var/lib/php/tmp/opnsense_acl_cache.json',
          '/tmp/opnsense_menu_cache.xml', '/tmp/opnsense_acl_cache.json']
COMPILED = ['/var/lib/php/cache/_usr_local_opnsense_mvc_app_views_OPNsense_Sflow_index.volt.php',
            '/var/lib/php/cache/_usr_local_opnsense_mvc_app_views_opnsense_sflow_credit.volt.php']
OTHER = '/var/lib/php/cache/_usr_local_opnsense_mvc_app_views_OPNsense_XGS_status.volt.php'
COMMIT = '0123456789abcdef0123456789abcdef01234567'
ON = '<opnsense><OPNsense><Sflow><general><enabled>1</enabled><collectors>192.0.2.10</collectors></general></Sflow></OPNsense></opnsense>'
OFF = '<opnsense><system/></opnsense>'

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


class Box:
    """A temporary root, a copy of the repository whose scripts work in it, and the stand-ins."""

    def __init__(self, tmp):
        self.fake = os.path.join(tmp, 'root')
        self.repo = os.path.join(tmp, 'repo')
        self.bin = os.path.join(tmp, 'bin')
        self.calls = os.path.join(tmp, 'calls')
        os.makedirs(self.fake)
        os.makedirs(self.bin)
        shutil.copytree(ROOT, self.repo, ignore=shutil.ignore_patterns('.git', '__pycache__', '*.pyc'))
        # every file as a checkout has it, not runnable: the scripts set what must be
        for base, _, files in os.walk(self.repo):
            for name in files:
                os.chmod(os.path.join(base, name), 0o644)
        for script in SCRIPTS:
            path = os.path.join(self.repo, script)
            text = open(path, encoding='utf-8').read()
            # a path where one starts, not one inside another (/var/lib/php/tmp/ holds /tmp/ too)
            text = re.sub(r'(?<![\w/.-])(/usr/local/|/var/lib/php/tmp/|/var/lib/php/cache|/tmp/opnsense_|/var/db/os-sflow|'
                          r'/var/run/sflow|/conf/config\.xml|/bin/pkill|/usr/sbin/daemon\b|/etc/rc\.subr)',
                          lambda m: self.fake + m.group(1), text)
            text = text.replace('cp -R "${HERE}/src/" ', 'cp -R "${HERE}/src/." ')
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(text)
        hook = self.fake + HOOK
        log = self.calls
        self.stub('configctl', 'echo "configctl $* hook=$([ -f %s ] && echo yes || echo no)" >> %s\necho OK' % (hook, log))
        self.stub('service', 'echo "service $*" >> %s' % log)
        self.stub('mktemp', 'if [ "$1" = -d ] && [ "$2" = -t ]; then exec /usr/bin/env mktemp -d '
                            '"${TMPDIR:-/tmp}/$3.XXXXXX"; fi\nexec /usr/bin/env mktemp "$@"', real='mktemp')
        self.stub('install', 'a=""\nwhile [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a="$a \'$1\'"; shift ;; '
                             'esac; done\neval exec /usr/bin/env install $a', real='install')
        os.makedirs(self.fake + '/bin')
        self.write(self.fake + '/bin/pkill', '#!/bin/sh\necho "pkill $*" >> %s\nexit 1\n' % log, 0o755)
        self.write(self.fake + '/usr/sbin/daemon', '#!/bin/sh\necho "daemon $*" >> %s\n' % log, 0o755)
        self.write(self.fake + '/etc/rc.subr', RC_SUBR)
        os.makedirs(self.fake + '/conf')
        os.makedirs(self.fake + '/var/run')
        self.config(OFF)

    def config(self, text):
        self.write(self.fake + '/conf/config.xml', text)

    def stub(self, name, body, real=None):
        path = os.path.join(self.bin, name)
        if real:
            # the stand-in must not find itself: the real one is looked for past this directory
            body = body.replace('/usr/bin/env %s' % real, shutil.which(real, path=os.defpath) or '/usr/bin/' + real)
        self.write(path, '#!/bin/sh\n' + body + '\n', 0o755)

    @staticmethod
    def write(path, text, mode=0o644):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(text)
        os.chmod(path, mode)

    def run(self, script, *args, env=None):
        return self.sh(os.path.join(self.repo, script), *args, env=env)

    def sh(self, path, *args, env=None):
        environ = dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get('PATH', ''),
                       TMPDIR=os.path.dirname(self.fake))
        environ.update(env or {})
        done = subprocess.run(['sh', path] + list(args), env=environ, capture_output=True, text=True, timeout=300)
        return done.returncode, done.stdout + done.stderr

    def called(self, prefix=''):
        try:
            return [c for c in open(self.calls, encoding='utf-8').read().splitlines() if c.startswith(prefix)]
        except OSError:
            return []

    def forget(self):
        if os.path.exists(self.calls):
            os.remove(self.calls)

    def plugin_files(self):
        """Every file and directory under the root that the plugin has a hand in."""
        out = []
        for base, dirs, files in os.walk(self.fake):
            for name in files + dirs:
                path = os.path.join(base, name)[len(self.fake):]
                if 'sflow' in path.lower():
                    out.append(path)
        return sorted(out)

    def mode(self, path):
        return stat.S_IMODE(os.stat(self.fake + path).st_mode)

    def read(self, path):
        try:
            return open(self.fake + path, encoding='utf-8').read()
        except OSError:
            return None

    def there(self, paths):
        return [p for p in paths if os.path.exists(self.fake + p)]

    def python3(self):
        """/usr/local/bin/python3 of the root: the test's own python3."""
        self.write(self.fake + '/usr/local/bin/python3', '#!/bin/sh\nexec %s "$@"\n' % sys.executable, 0o755)


def source_files():
    out = []
    for base, _, files in os.walk(os.path.join(ROOT, 'src')):
        for name in files:
            if name.endswith('.pyc') or '__pycache__' in base:
                continue
            out.append(LOCAL + os.path.join(base, name)[len(os.path.join(ROOT, 'src')):].replace(os.sep, '/'))
    return sorted(out)


with tempfile.TemporaryDirectory() as tmp:
    box = Box(tmp)
    menu_own = open(os.path.join(ROOT, 'src/opnsense/scripts/sflow/menu/own.xml'), encoding='utf-8').read()
    menu_xgs = open(os.path.join(ROOT, 'src/opnsense/scripts/sflow/menu/xgs.xml'), encoding='utf-8').read()
    place = 'src/opnsense/scripts/sflow/place-menu.sh'

    # place-menu.sh: XGS where os-xgs-npu's menu is, Reporting where it is not
    for cache in CACHES:
        box.write(box.fake + cache, 'cached')
    rc, out = box.run(place)
    check('place-menu.sh without os-xgs-npu: own, the Reporting menu file', (rc, out.strip(), box.read(MENU),
          '<Reporting>' in menu_own), (0, 'own', menu_own, True))
    check('place-menu.sh: the menu caches cleared', box.there(CACHES[::2]), [])
    box.write(box.fake + XGS, '<menu/>')
    rc, out = box.run(place)
    check('place-menu.sh with os-xgs-npu: xgs, the XGS menu file, order 71', (rc, out.strip(), box.read(MENU),
          'order="71"' in menu_xgs), (0, 'xgs', menu_xgs, True))
    os.remove(box.fake + XGS)
    shutil.rmtree(box.fake + LOCAL)

    # install.sh: nothing copied when a file of the tree has a syntax error
    for broken, bad in (('src/opnsense/mvc/app/library/OPNsense/Sflow/Collector.php',
                         lambda t: t.replace('class Collector', 'class Collector {', 1)),
                        ('src/opnsense/scripts/sflow/agent.py', lambda t: t + '\ndef broken(:\n')):
        path = os.path.join(box.repo, broken)
        kept = open(path, encoding='utf-8').read()
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(bad(kept))
        rc, out = box.run('install/install.sh')
        check('install.sh, %s with a syntax error: stopped, nothing copied, nothing asked' % os.path.basename(broken),
              (rc != 0, box.plugin_files(), box.called()), (True, [], []))
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(kept)

    # install.sh, a fresh install: off by default
    for path in CACHES + COMPILED + [OTHER]:
        box.write(box.fake + path, 'cached')
    box.write(os.path.join(box.repo, '.source-commit'), COMMIT + ' 2026-11-20T00:00:00+00:00\n')
    box.forget()
    rc, out = box.run('install/install.sh')
    check('install.sh: done, where the page is, and that it is off', (rc, out.strip().splitlines()[-1:]),
          (0, ['sFlow installed: Reporting > sFlow (off until it is turned on in Settings, with a collector)']))
    laid = [f for f in box.plugin_files() if f.startswith(LOCAL) and not f.startswith(SHARE) and f != MENU
            and os.path.isfile(box.fake + f)]
    check('install.sh: every file of src/ laid down, and nothing else', laid, source_files())
    check('install.sh: the menu file placed, the caches cleared', (box.read(MENU), box.there(CACHES)), (menu_own, []))
    check('install.sh: the page as PHP compiled it thrown away, no other page\'s', box.there(COMPILED + [OTHER]), [OTHER])
    check('install.sh, off: configd restarted, then the agent stopped, the hook there',
          box.called('service') + box.called('configctl'), ['service configd restart', 'configctl sflow stop hook=yes'])
    check('install.sh: the modes', [box.mode(p) for p in (
        '/usr/local/opnsense/scripts/sflow/agent.py', '/usr/local/opnsense/scripts/sflow/status.py',
        '/usr/local/opnsense/scripts/sflow/settings.py', '/usr/local/opnsense/scripts/sflow/counters.py',
        '/usr/local/opnsense/scripts/sflow/sflow.py', '/usr/local/opnsense/scripts/sflow/self-update.py',
        '/usr/local/opnsense/scripts/sflow/place-menu.sh', RC, HOOK,
        '/usr/local/opnsense/service/conf/actions.d/actions_sflow.conf',
        '/usr/local/opnsense/scripts/sflow/i18n/ui/source.json', '/usr/local/opnsense/scripts/sflow/menu/own.xml',
        '/usr/local/opnsense/scripts/sflow/release-keys/xgs-release-key-13ed7f86.pub')],
        [0o755] * 8 + [0o644] * 5)
    check('install.sh: the state directory, 0750', box.mode(STATE), 0o750)
    check('install.sh: the commit recorded for the self-update',
          '"commit": "%s"' % COMMIT in (box.read(SHARE + '/installed.json') or ''), True)

    # install.sh again: on, os-xgs-npu there
    box.config(ON)
    box.write(box.fake + XGS, '<menu/>')
    box.forget()
    rc, out = box.run('install/install.sh')
    check('install.sh, on: XGS > sFlow, sending', (rc, out.strip().splitlines()[-1:], box.read(MENU)),
          (0, ['sFlow installed: XGS > sFlow (sending)'], menu_xgs))
    check('install.sh, on: the agent started again, so it runs the code just copied', box.called('configctl'),
          ['configctl sflow restart hook=yes'])

    # the rc script, as installed
    run_dir = box.fake + '/var/run'
    box.forget()
    rc, out = box.sh(box.fake + RC, 'onestart')
    check('rc.d/sflow onestart: the agent under daemon(8), started again 10 s after it ends, as the service',
          (rc, box.called()), (0, ['daemon -f -R 10 -t sflow -P %s/sflow.daemon.pid -p %s/sflow.pid '
                                   '%s/usr/local/opnsense/scripts/sflow/agent.py run --service' % (run_dir, run_dir, box.fake)]))
    check('rc.d/sflow onestart: its state directory made', box.mode(STATE), 0o750)
    rc, out = box.sh(box.fake + RC, 'onestop')
    check('rc.d/sflow onestop, nothing running: said', (rc, out.strip()), (0, 'sflow is not running.'))
    # daemon(8) supervising the agent, as ps shows it
    daemon = subprocess.Popen(['daemon: sflow[1]', '60'], executable=shutil.which('sleep'))
    threading.Thread(target=daemon.wait, daemon=True).start()
    box.write(run_dir + '/sflow.daemon.pid', str(daemon.pid))
    box.forget()
    rc, out = box.sh(box.fake + RC, 'onestart')
    check('rc.d/sflow onestart, the agent running: said, and no second one started', (rc, out.strip(), box.called()),
          (0, 'sflow is already running as pid %d.' % daemon.pid, []))
    rc, out = box.sh(box.fake + RC, 'onestop')
    check('rc.d/sflow onestop, the agent running: stopped, its pidfiles taken away',
          (rc, out.strip(), daemon.poll() is not None, os.path.exists(run_dir + '/sflow.daemon.pid')),
          (0, 'Stopping sflow.', True, False))
    # Settings' Apply: nothing running - the agent started; the agent running - a SIGHUP to it, no other
    box.forget()
    rc, out = box.sh(box.fake + RC, 'onereload')
    check('rc.d/sflow onereload, nothing running: the agent started under daemon(8)',
          (rc, box.called()), (0, ['daemon -f -R 10 -t sflow -P %s/sflow.daemon.pid -p %s/sflow.pid '
                                   '%s/usr/local/opnsense/scripts/sflow/agent.py run --service' % (run_dir, run_dir, box.fake)]))
    agent_args = ['%s/usr/local/opnsense/scripts/sflow/agent.py run --service' % box.fake, '60']
    running = subprocess.Popen(agent_args, executable=shutil.which('sleep'))
    box.write(run_dir + '/sflow.pid', str(running.pid))
    box.forget()
    rc, out = box.sh(box.fake + RC, 'onereload')
    try:
        ended = running.wait(timeout=10)
    except subprocess.TimeoutExpired:
        running.kill()
        ended = None
    check('rc.d/sflow onereload, the agent running: a SIGHUP to the agent itself, nothing started',
          (rc, out.strip(), ended, box.called()), (0, 'Reloading sflow.', -signal.SIGHUP, []))
    os.remove(run_dir + '/sflow.pid')
    box.write(run_dir + '/sflow.pid', '1')
    rc, out = box.sh(box.fake + RC, 'onestatus')
    check('rc.d/sflow status: a pidfile naming a process that is not the agent is not believed',
          (rc, out.strip()), (1, 'sflow is not running.'))
    rc_text = open(os.path.join(ROOT, 'src/etc/rc.d/sflow'), encoding='utf-8').read()
    hook_text = open(os.path.join(ROOT, 'src/etc/inc/plugins.inc.d/sflow.inc'), encoding='utf-8').read()
    status_text = open(os.path.join(ROOT, 'src/opnsense/scripts/sflow/status.py'), encoding='utf-8').read()
    check('the agent\'s pidfile one name in the rc script, the service list and the page\'s status',
          [('/var/run/sflow.pid' in t) for t in (rc_text, hook_text, status_text)], [True, True, True])

    # uninstall.sh: the agent stopped first, then the files
    os.remove(box.fake + XGS)
    box.write(box.fake + RC, '#!/bin/sh\necho "rc.d sflow $* hook=$([ -f %s ] && echo yes || echo no)" >> %s\n'
              % (box.fake + HOOK, box.calls), 0o755)
    for path in COMPILED + [OTHER]:
        box.write(box.fake + path, 'cached')
    box.write(box.fake + STATE + '/status.json', '{}')
    box.write(run_dir + '/sflow.pid', '12345')
    box.write(run_dir + '/sflow.daemon.pid', '12344')
    os.makedirs(box.fake + '/usr/local/opnsense/scripts/sflow/__pycache__', exist_ok=True)
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    calls = box.called()
    check('uninstall.sh: a self-check still running stopped (the self-check kit\'s block)',
          [c for c in calls if '/selfcheck' in c], ['pkill -f %s/usr/local/opnsense/scripts/[s]flow/selfcheck' % box.fake])
    calls = [c for c in calls if '/selfcheck' not in c]
    check('uninstall.sh: the agent stopped first, while the hook is there, then what the rc script did not find',
          calls[:3], ['rc.d sflow onestop hook=yes', 'pkill -f daemon: [s]flow\\[',
                      'pkill -f %s/usr/local/opnsense/scripts/[s]flow/' % box.fake])
    check('uninstall.sh: nothing of the plugin left - files, menu, state, pidfiles, compiled page', box.plugin_files(), [])
    check('uninstall.sh: another page as PHP compiled it left', box.there([OTHER]), [OTHER])
    check('uninstall.sh: then configd, without the hook', calls[3:], ['service configd restart'])
    check('uninstall.sh: said', (rc, out.strip().splitlines()[-1]), (0, 'sFlow removed; its settings stay in config.xml'))
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh again, nothing there: ends 0', rc, 0)

    # the package: pkg lays down the files of src/; post-install does the Apply; the old package's
    # scripts do nothing in an upgrade; a removal: the agent stopped, then post-deinstall leaves nothing
    shutil.copytree(os.path.join(box.repo, 'src'), box.fake + LOCAL, dirs_exist_ok=True)
    for path in source_files():
        os.chmod(box.fake + path, 0o755 if open(box.fake + path, 'rb').read(2) == b'#!' else 0o644)
    box.write(box.fake + '/usr/local/sbin/configctl', '#!/bin/sh\nexec configctl "$@"\n', 0o755)
    box.write(box.fake + '/usr/local/etc/rc.d/configd', '#!/bin/sh\nservice configd "$@"\n', 0o755)
    box.python3()
    box.config(OFF)
    for path in COMPILED:
        box.write(box.fake + path, 'cached')
    box.forget()
    rc, out = box.run('pkg/post-install.sh')
    check('post-install.sh: the menu placed, said, off', (rc, box.read(MENU) == menu_own, out.strip().splitlines()[-1]),
          (0, True, 'sFlow installed: the page is at Reporting > sFlow (off until it is turned on in Settings, with a collector)'))
    check('post-install.sh, off: configd, then the agent stopped; the compiled page thrown away; the state directory',
          (box.called('service') + box.called('configctl'), box.there(COMPILED), box.mode(STATE)),
          (['service configd restart', 'configctl sflow stop hook=yes'], [], 0o750))
    box.config(ON)
    box.forget()
    rc, out = box.run('pkg/post-install.sh')
    check('post-install.sh, on (an upgrade): the agent started again on the new code', box.called('configctl'),
          ['configctl sflow restart hook=yes'])
    box.write(box.fake + RC, '#!/bin/sh\necho "rc.d sflow $*" >> %s\n' % box.calls, 0o755)
    box.forget()
    rc, out = box.run('pkg/pre-deinstall.sh', env={'PKG_UPGRADE': 'true'})
    check('pre-deinstall.sh in an upgrade: nothing done', (rc, box.called()), (0, []))
    rc, out = box.run('pkg/pre-deinstall.sh', env={'PKG_UPGRADE': ''})
    check('pre-deinstall.sh in a removal: the agent stopped, and what the rc script did not find',
          box.called(), ['rc.d sflow onestop', 'pkill -f daemon: [s]flow\\[',
                         'pkill -f %s/usr/local/opnsense/scripts/[s]flow/' % box.fake])
    box.write(box.fake + STATE + '/status.json', '{}')
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh', env={'PKG_UPGRADE': 'true'})
    check('post-deinstall.sh in an upgrade: nothing done', (rc, box.called(), box.there([MENU, STATE + '/status.json'])),
          (0, [], [MENU, STATE + '/status.json']))
    os.makedirs(box.fake + '/usr/local/opnsense/scripts/sflow/__pycache__', exist_ok=True)
    box.write(box.fake + '/usr/local/opnsense/scripts/sflow/__pycache__/agent.cpython-313.pyc', 'x')
    box.write(box.fake + SHARE + '/update.json', '{}')
    box.write(run_dir + '/sflow.pid', '12345')
    for path in COMPILED:
        box.write(box.fake + path, 'cached')
    for path in source_files():
        os.remove(box.fake + path)
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh', env={'PKG_UPGRADE': ''})
    # pkg removes the directories of the files it laid down after post-deinstall, each once empty: one the
    # script removed first is a "pkg: unlinkat(...): No such file or directory" line in pkg's output.
    owned = sorted({os.path.dirname(path) for path in source_files()}, key=len, reverse=True)
    check('post-deinstall.sh: every directory of the package\'s files left for pkg to remove',
          [d for d in owned if not os.path.isdir(box.fake + d)], [])
    for d in owned:
        while d.startswith(LOCAL + '/') and os.path.isdir(box.fake + d) and not os.listdir(box.fake + d):
            os.rmdir(box.fake + d)
            d = os.path.dirname(d)
    check('post-deinstall.sh, then pkg\'s directories: nothing of the plugin left - the menu file, Python\'s '
          'caches, the state, the self-update\'s files, the pidfile, the compiled page', box.plugin_files(), [])
    check('post-deinstall.sh: configd told, said', (box.called(), out.strip().splitlines()[-1]),
          (['service configd restart'], 'sFlow removed; its settings stay in config.xml'))

    # every configd action the scripts and the page's API ask for is in the plugin's actions file
    actions = open(os.path.join(ROOT, 'src/opnsense/service/conf/actions.d/actions_sflow.conf'), encoding='utf-8').read()
    asked = set()
    for name in ('install/install.sh', 'install/uninstall.sh', 'pkg/post-install.sh', 'pkg/pre-deinstall.sh',
                 'pkg/post-deinstall.sh', 'src/etc/inc/plugins.inc.d/sflow.inc',
                 'src/opnsense/mvc/app/controllers/OPNsense/Sflow/Api/ServiceController.php'):
        text = open(os.path.join(ROOT, name), encoding='utf-8').read()
        asked |= set(re.findall(r"(?:configctl|configd_run\(|configdRun\()\s*'?sflow (\w+)", text))
        asked |= set(re.findall(r"'sflow (\w+)'", text))
        # the page's API asks through its json(), which puts 'sflow ' before the action
        asked |= set(re.findall(r"\$this->json\('(\w+)'\)", text))
    check('every configd action asked for is there', sorted(a for a in asked if '[%s]' % a not in actions), [])
    check('and the ones asked for', sorted(asked), ['reload', 'restart', 'start', 'status', 'stop'])

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
