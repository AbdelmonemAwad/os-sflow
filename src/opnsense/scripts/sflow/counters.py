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
"""What the agent reads of the interfaces, with FreeBSD's own programs, read only (settled point 4):

  netstat --libxo json -ibn    the counters - packets, bytes, errors and drops in, packets, bytes and
                               errors out - from each interface's link row, <Link#N>, whose N is the
                               interface's index; and its flags, so whether it is up and promiscuous.
                               These are the counters os-xgs-npu adds the coprocessor's counts to
                               (count_ports): what phase 0 measured on both appliances.
  ifconfig -a                  what netstat does not say: the link's status, its media - so its speed
                               and duplex - and what kind of interface it is, by the lines ifconfig
                               prints for it; and its addresses, for the agent's own.
  the kernel's interface MIB   net.link.generic.ifdata.<index>.general, FreeBSD's struct ifmibdata
                               (net/if_mib.h), read by sysctl(3): the speed the kernel holds
                               (if_baudrate), for an interface whose medium names none - a lagg, which
                               sets it from its ports, a cage whose module the driver has not read, which
                               the driver sets from the link it negotiated - and the time it was attached
                               (ifi_epoch), the sFlow MIB's ifCounterDiscontinuityTime: an interface made
                               again is a counter reset even where its counts are past the old ones.

The field names are FreeBSD 15.1's, as phase 0 read them on the second XGS 3300 (received-packets,
received-bytes, received-errors, dropped-packets, sent-packets, sent-bytes, send-errors, collisions,
flags, mtu, name, network, address; usr.bin/netstat/if.c). Nothing here talks to a driver.
"""

import ipaddress
import json
import re
import struct
import subprocess

NETSTAT = ['/usr/bin/netstat', '--libxo', 'json', '-ibn']
IFCONFIG = ['/sbin/ifconfig', '-a']
TIMEOUT = 10

IFF_UP = 0x1
IFF_RUNNING = 0x40
IFF_PROMISC = 0x100

# what kind of interface, as IANA numbers ifType (the sFlow record carries it)
ETHERNET = 6            # ethernetCsmacd
LOOPBACK = 24           # softwareLoopback
PPP = 23
TUNNEL = 131
L2VLAN = 135
LAG = 161               # ieee8023adLag
BRIDGE = 209
OTHER = 1


# net.link.generic.ifdata.<index>.general: CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA, the index,
# IFDATA_GENERAL (sys/sysctl.h, sys/socket.h, net/if_mib.h). A name with the index in it cannot be asked
# of sysctl(8) - the kernel's name2oid stops at ifdata, a node with a handler - so it is asked by number.
IFMIB = (4, 18, 0, 2)
IFDATA_GENERAL = 1
IF_DATA = 152           # sizeof(struct if_data): the same on every machine, its unions say so
_SYSCTL = []            # libc's sysctl(3) once found, or False where there is none


class ReadError(Exception):
    """A program that did not answer as it should; its message says which and how."""


def run(argv, timeout=TIMEOUT):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReadError('%s did not run: %s' % (argv[0], exc.__class__.__name__))
    if done.returncode != 0:
        raise ReadError('%s ended %d' % (argv[0], done.returncode))
    return done.stdout


def _count(row, key):
    value = row.get(key)
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def parse_netstat(text):
    """{name: {'index', 'flags', 'mtu', 'in_packets', 'in_bytes', 'in_errors', 'in_drops',
    'out_packets', 'out_bytes', 'out_errors'}} from netstat's JSON - the link rows alone; a counter it
    does not give is None."""
    data = json.loads(text)
    rows = ((data.get('statistics') or {}).get('interface') or []) if isinstance(data, dict) else []
    out = {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        link = re.match(r'^<Link#(\d+)>$', str(row.get('network', '')))
        name = row.get('name')
        if not link or not isinstance(name, str) or not name or name in out:
            continue
        try:
            flags = int(str(row.get('flags', '0')), 16)
        except ValueError:
            flags = 0
        out[name] = {
            'index': int(link.group(1)),
            'flags': flags,
            'mtu': _count(row, 'mtu'),
            'in_packets': _count(row, 'received-packets'),
            'in_bytes': _count(row, 'received-bytes'),
            'in_errors': _count(row, 'received-errors'),
            'in_drops': _count(row, 'dropped-packets'),
            'out_packets': _count(row, 'sent-packets'),
            'out_bytes': _count(row, 'sent-bytes'),
            'out_errors': _count(row, 'send-errors'),
        }
    return out


def speed(active):
    """Bits a second from the medium ifconfig names - 1000baseT, 10Gbase-SR, 2500Base-T, 25GBase-SR -
    or 0, unknown, where it names none: autoselect, none, unknown (a module the driver has not read)."""
    found = re.match(r'^(\d+)(G?)base', active or '', re.I)
    if not found:
        return 0
    return int(found.group(1)) * (10 ** 9 if found.group(2) else 10 ** 6)


def duplex(active):
    """sFlow's ifDirection: 1 full-duplex, 2 half-duplex, 0 unknown."""
    if 'full-duplex' in (active or ''):
        return 1
    if 'half-duplex' in (active or ''):
        return 2
    return 0


def media_active(line):
    """The medium in use from a "media:" line: what is in brackets where there is one - "media: Ethernet
    autoselect (1000baseT <full-duplex>)" - else what follows the type, as OPNsense's own reader takes it
    (interfaces.lib.inc, legacy_interfaces_details())."""
    found = re.search(r'\((.*)\)\s*$', line)
    if found:
        return found.group(1).strip()
    rest = line.split('media:', 1)[1].strip()
    return rest.split(' ', 1)[1].strip() if ' ' in rest else ''


def parse_ifconfig(text):
    """{name: {'flags', 'up', 'running', 'promisc', 'active', 'speed', 'duplex', 'status', 'type',
    'inet', 'inet6', 'members', 'ports', 'parent'}} from `ifconfig -a`. 'members' are a bridge's ("member:"
    lines), 'ports' a lagg's ("laggport:"), 'parent' a VLAN's ("parent interface:"), for hardware.py's
    share of a bridge. 'status' is ifconfig's word - active, no carrier - or None
    where it prints none; 'inet' and 'inet6' are the interface's own addresses in order, a CARP virtual
    address (vhid) left out, and IPv6 ones that are link-local, tentative, duplicated or detached too,
    and those deprecated, temporary (RFC 4941's privacy addresses) or anycast: an agent's address is to
    stay as it is and be this firewall's alone, and those go or are shared."""
    out = {}
    current = None
    marks = {}
    for line in text.splitlines():
        head = re.match(r'^([^\s:]+): flags=([0-9a-fA-F]+)<([^>]*)>', line)
        if head:
            name = head.group(1)
            words = [w for w in head.group(3).split(',') if w]
            current = out[name] = {
                'flags': words, 'up': 'UP' in words, 'running': 'RUNNING' in words, 'promisc': 'PROMISC' in words,
                'active': None, 'speed': 0, 'duplex': 0, 'status': None, 'type': OTHER, 'inet': [], 'inet6': [],
                'members': [], 'ports': [], 'parent': None,
            }
            marks[name] = set()
            continue
        if current is None or not line.startswith('\t'):
            continue
        body = line.strip()
        mark = marks[name]
        if body.startswith('ether '):
            mark.add('ether')
        elif body.startswith('vlan: '):
            mark.add('vlan')
            parent = re.search(r'parent interface: (\S+)', body)
            if parent and parent.group(1) != '<none>':
                current['parent'] = parent.group(1)
        elif body.startswith('laggproto '):
            mark.add('lagg')
        elif body.startswith('laggport: '):
            current['ports'].append(body.split()[1])
        elif body.startswith('id ') and ' priority ' in body:
            mark.add('bridge')
        elif body.startswith('member: '):
            current['members'].append(body.split()[1])
        elif body.startswith('media:'):
            current['active'] = media_active(body)
            current['speed'] = speed(current['active'])
            current['duplex'] = duplex(current['active'])
        elif body.startswith('status:'):
            current['status'] = body.split(':', 1)[1].strip()
        elif body.startswith('inet '):
            words = body.split()
            if 'vhid' not in words and len(words) > 1:
                current['inet'].append(words[1])
        elif body.startswith('inet6 '):
            words = body.split()
            address = words[1].split('%', 1)[0] if len(words) > 1 else ''
            if (not address or 'vhid' in words
                    or {'tentative', 'duplicated', 'detached', 'deprecated', 'temporary', 'anycast'} & set(words)
                    or address.lower().startswith('fe80:')):
                continue
            current['inet6'].append(address)
    for name, entry in out.items():
        entry['type'] = kind(name, marks[name])
    return out


def kind(name, mark):
    """IANA's ifType for an interface, from what ifconfig prints of it and its name."""
    if 'vlan' in mark:
        return L2VLAN
    if 'lagg' in mark:
        return LAG
    if 'bridge' in mark or name.startswith('bridge'):
        return BRIDGE
    if re.match(r'^lo[0-9]+$', name):
        return LOOPBACK
    if re.match(r'^(pppoe|pptp|l2tp|ppp)[0-9]+$', name):
        return PPP
    if re.match(r'^(tun|tap|ovpn[cs]?|wg|gif|gre|ipsec|enc)[0-9]+$', name):
        return TUNNEL
    if 'ether' in mark:
        return ETHERNET
    return OTHER


def oper(link, media):
    """Whether the link is up: ifconfig's status where it gives one (active, or associated on a
    wireless one), else the interface up and running."""
    status = (media or {}).get('status')
    if status is not None:
        return status in ('active', 'associated', 'running')
    return bool(link['flags'] & IFF_UP) and bool(link['flags'] & IFF_RUNNING)


def first_address(media, family):
    """The interface's first own address of the family (4 or 6), or None."""
    for text in (media or {}).get('inet' if family == 4 else 'inet6', []):
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            continue
        if ip.version == family and not ip.is_loopback:
            return ip.compressed
    return None


def parse_ifmib(data):
    """{'name', 'baudrate', 'epoch'} from a struct ifmibdata, or None where it is not one: ifmd_name, 16
    bytes, then nine ints, then struct if_data - at 56 where a 64-bit number is aligned to eight, at 52
    where to four - whose ifi_datalen must say 152; ifi_baudrate at 16 into it, ifi_epoch at 128."""
    for at in (56, 52):
        if len(data) != at + IF_DATA or struct.unpack_from('=H', data, at + 6)[0] != IF_DATA:
            continue
        return {
            'name': data[:16].split(b'\0', 1)[0].decode('ascii', 'replace'),
            'baudrate': struct.unpack_from('=Q', data, at + 16)[0],
            'epoch': struct.unpack_from('=q', data, at + 128)[0],
        }
    return None


def _sysctl():
    """(ctypes, libc's sysctl) or None - not FreeBSD, or no ctypes. Looked up in what Python itself has
    loaded (dlopen(NULL)), libc among it, so no program is run to find the library."""
    if not _SYSCTL:
        try:
            import ctypes
            call = ctypes.CDLL(None, use_errno=True).sysctl
            call.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                             ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t)
            call.restype = ctypes.c_int
            _SYSCTL.append((ctypes, call))
        except (ImportError, OSError, AttributeError, TypeError):
            _SYSCTL.append(False)
    return _SYSCTL[0] or None


def ifmib(index):
    """The kernel's own record of the interface of that index - {'name', 'baudrate', 'epoch'}, read
    only - or None where it cannot be read."""
    found = _sysctl()
    if found is None or not isinstance(index, int) or index <= 0:
        return None
    ctypes, call = found
    mib = (ctypes.c_int * 6)(*(IFMIB + (index, IFDATA_GENERAL)))
    buffer = ctypes.create_string_buffer(512)
    size = ctypes.c_size_t(len(buffer))
    try:
        if call(mib, len(mib), buffer, ctypes.byref(size), None, 0) != 0:
            return None
    except (OSError, ValueError, ctypes.ArgumentError):
        return None
    return parse_ifmib(buffer.raw[:size.value])


def read():
    """(netstat's counters, ifconfig's view) now, each as parsed above. netstat failing raises
    ReadError; ifconfig failing gives an empty view, so the counters still go, without speed or status."""
    links = parse_netstat(run(NETSTAT))
    try:
        media = parse_ifconfig(run(IFCONFIG))
    except ReadError:
        media = {}
    return links, media
