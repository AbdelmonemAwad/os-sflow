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
"""sFlow's settings, read straight out of config.xml by element name: the plugin's own
(models/OPNsense/Sflow/Sflow.xml - the names here are not free), the interfaces OPNsense has
assigned, and what it reads of os-xgs-npu's XGS: Settings - whether the coprocessor's counts of what
it forwards are added to the interfaces' counters (count_ports).

Nothing here writes. config.xml is read as OPNsense's own reader reads it (Config::loadFromStream):
under a shared lock, and once more after waiting for the writer when what was read does not parse. A
config.xml that cannot be read gives the defaults with read False, and the plugin is off by default:
nothing is sent on them.

    settings.py enabled    {"enabled": ..., "read": ...} - for the installer and the package's scripts
"""

import ipaddress
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

try:
    import fcntl
except ImportError:                                 # not on a firewall: the tests' machines
    fcntl = None

CONFIG = '/conf/config.xml'

# sFlow's own port, the default of the sFlow MIB: "All sFlow Agents and applications should default to
# using UDP port 6343" (sFlow version 5).
PORT = 6343
# Two collectors at most (settled point 8).
COLLECTORS = 2
# How often each interface's counters are sent, in seconds (settled point 5: 20 by default). At most 120:
# an sFlow packet counter is 32 bits, and at 10 Gbit/s of the smallest frames (14.88 million a second) it
# goes round in 288 s; a collector sees every turn only when it gets a sample within each.
INTERVAL = 20
INTERVAL_MIN = 5
INTERVAL_MAX = 120

# os-xgs-npu's own links, never sent (settled point 6): the inspector's port and the management link to
# the coprocessor - oxmgmt0 on the XGS 3300, mvmgmt0 on the XGS 136, which os-xgs-npu assigns as an
# interface. The model's InterfaceFields leave them out by the same pattern (Sflow.xml).
INTERNAL = re.compile(r'^(oxips|oxmgmt|mvmgmt)[0-9]+$')

PROJECT = '/usr/local/opnsense/scripts/xgs'     # os-xgs-npu's scripts: there when it is installed


def read_root(path):
    """config.xml's root, read under a shared lock, and once more after waiting for a writer when what
    was read does not parse. Opened read-only."""
    with open(path, 'rb') as handle:
        failure = None
        for wait in (False, True):
            locked = False
            if fcntl is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_SH | (0 if wait else fcntl.LOCK_NB))
                    locked = True
                except OSError:
                    pass
            try:
                handle.seek(0)
                data = handle.read()
            finally:
                if locked:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            try:
                return ET.fromstring(data)
            except ET.ParseError as exc:
                failure = exc
        raise failure


def _text(node, tag, default=''):
    if node is None:
        return default
    found = node.findtext(tag)
    return default if found is None else found.strip()


def collector(text):
    """One collector as the page takes it - 192.0.2.10, 192.0.2.10:6343, 2001:db8::10 or
    [2001:db8::10]:6343, OPNsense's IPPortField with the port optional - as
    {'text', 'family', 'address', 'port'}, or None. The port is 6343 where none is given, and a number
    in ASCII digits after one colon: a port by its service's name, a range or a second colon, which
    IPPortField takes, is None here as Sflow.php refuses it. An address the agent cannot send to is
    None: unspecified, multicast, the IPv4 broadcast, an IPv6 link-local one (no zone can be given) or
    an IPv4-mapped one, which an IPv6 socket does not send to on FreeBSD (Sflow.php refuses the same)."""
    text = (text or '').strip()
    port = PORT
    host = text
    if text.startswith('['):
        found = re.fullmatch(r'\[([^\]]+)\](?::([0-9]{1,5}))?', text)
        if not found:
            return None
        host = found.group(1)
        if found.group(2) is not None:
            port = int(found.group(2))
    elif text.count(':') == 1:
        host, _, digits = text.partition(':')
        if not re.fullmatch(r'[0-9]{1,5}', digits):
            return None
        port = int(digits)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if not 1 <= port <= 65535 or (ip.version == 4 and text.startswith('[')):
        return None
    if ip.is_unspecified or ip.is_multicast or (ip.version == 4 and int(ip) == 0xffffffff):
        return None
    if ip.version == 6 and (ip.is_link_local or ip.ipv4_mapped is not None):
        return None
    address = ip.compressed
    shown = '%s:%d' % (address, port) if ip.version == 4 else '[%s]:%d' % (address, port)
    return {'text': shown, 'family': ip.version, 'address': address, 'port': port}


def interval(text):
    try:
        value = int(text)
    except (TypeError, ValueError):
        return INTERVAL
    return value if INTERVAL_MIN <= value <= INTERVAL_MAX else INTERVAL


def internal(root):
    """The keys of os-xgs-npu's own links among the assigned interfaces - never sent."""
    interfaces = root.find('interfaces') if root is not None else None
    return [node.tag for node in (list(interfaces) if interfaces is not None else [])
            if not _text(node, 'internal_dynamic') and INTERNAL.match(_text(node, 'if'))]


def assigned(root):
    """The interfaces OPNsense has assigned, in config.xml's order, as InterfaceField offers them: not
    the dynamic ones OPNsense makes itself (internal_dynamic), and not os-xgs-npu's own links. Each
    {'key', 'device', 'descr', 'enabled'}: enabled as OPNsense reads it - <enable> there, and not 0."""
    out = []
    interfaces = root.find('interfaces') if root is not None else None
    for node in list(interfaces) if interfaces is not None else []:
        if _text(node, 'internal_dynamic'):
            continue
        device = _text(node, 'if')
        if INTERNAL.match(device):
            continue
        enable = node.find('enable')
        out.append({
            'key': node.tag,
            'device': device,
            'descr': _text(node, 'descr') or node.tag.upper(),
            'enabled': enable is not None and not (enable.text or '').strip().startswith('0'),
        })
    return out


def read(path=None, project=PROJECT):
    out = {
        'read': False, 'enabled': False, 'collectors': [], 'refused': [], 'interfaces': [], 'interval': INTERVAL,
        'agent': '', 'assigned': [], 'internal': [], 'xgs': os.path.isdir(project), 'count_ports': None,
    }
    try:
        root = read_root(path or CONFIG)
    except (OSError, ET.ParseError):
        return out
    out['read'] = True
    general = root.find('OPNsense/Sflow/general')
    if general is not None:
        out['enabled'] = _text(general, 'enabled', '0') == '1'
        seen = set()
        for entry in _text(general, 'collectors').split(','):
            if not entry.strip():
                continue
            found = collector(entry)
            if found is None:
                out['refused'].append(entry.strip())
            elif found['text'] not in seen and len(out['collectors']) < COLLECTORS:
                seen.add(found['text'])
                out['collectors'].append(found)
        out['interfaces'] = [k.strip() for k in _text(general, 'interfaces').split(',') if k.strip()]
        out['interval'] = interval(_text(general, 'interval', str(INTERVAL)))
        out['agent'] = _text(general, 'agent')
    out['assigned'] = assigned(root)
    out['internal'] = internal(root)
    xgs = root.find('OPNsense/XGS/general')
    if xgs is not None:
        # the model's default is on, and a field not in config.xml has its default
        out['count_ports'] = _text(xgs, 'count_ports', '1') != '0'
    return out


# why an interface is not sent: the page says each in its words
DISABLED, UNASSIGNED, INTERNAL_LINK, GONE = 'disabled', 'unassigned', 'internal', 'gone'


def exported(conf):
    """(the interfaces to send, those not sent): every enabled assigned interface when none is chosen
    (settled point 6), else the chosen ones, in config.xml's order. Each not sent says why ('reason'):
    disabled; not an assigned interface (a key given through the API, or one no longer assigned);
    os-xgs-npu's own link, never sent; or gone - assigned and enabled, but with no device (the agent
    says the same of one whose device is not on this firewall)."""
    by_key = {i['key']: i for i in conf['assigned']}
    gone = [dict(i, reason=GONE) for i in conf['assigned'] if i['enabled'] and not i['device']]
    if not conf['interfaces']:
        return [i for i in conf['assigned'] if i['enabled'] and i['device']], gone
    chosen = set(conf['interfaces'])
    send = [i for i in conf['assigned'] if i['key'] in chosen and i['enabled'] and i['device']]
    sent = {i['key'] for i in send}
    left = []
    for key in conf['interfaces']:
        if key in sent:
            continue
        entry = by_key.get(key)
        if entry is not None:
            left.append(dict(entry, reason=DISABLED if not entry['enabled'] else GONE))
        else:
            left.append({'key': key, 'device': '', 'descr': key.upper(), 'enabled': False,
                         'reason': INTERNAL_LINK if key in conf.get('internal', []) else UNASSIGNED})
    return send, left


def main(argv):
    if argv[1:2] == ['enabled']:
        conf = read()
        print(json.dumps({'enabled': conf['enabled'], 'read': conf['read']}))
        return 0
    print('usage: settings.py enabled', file=sys.stderr)
    print('settings.py, from os-sflow (https://github.com/AbdelmonemAwad/os-sflow)', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
