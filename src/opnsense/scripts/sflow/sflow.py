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
"""sFlow version 5 datagrams of counter samples, written as the specification lays them out
(https://sflow.org/sflow_version_5.txt): XDR, every number big-endian and four-byte aligned.

    sample_datagram     version 5, agent_address, sub_agent_id, sequence_number, uptime, samples<>
    sample_record       data_format (enterprise << 12 | format), opaque sample_data<>
    counters_sample     format 2: sequence_number, source_id (type << 24 | index), counter_record<>
    counter_record      data_format, opaque counter_data<>
    if_counters         format 1: the generic interface counters, 88 bytes
    port_name           format 1005: the interface's name, string<255> - the sFlow OpenFlow structures'
                        (https://sflow.org/sflow_openflow.txt): "Non-OpenFlow ports may include the
                        port_name structure to report the ifName associated with the port"

"Unknown counter. Use the maximum counter value to indicate that the counter is not available", and an
unknown integer value is 0 (the specification's own words): a counter given as None here goes out as
all ones, of its width.
"""

import ipaddress
import struct

VERSION = 5
COUNTERS_SAMPLE = 2             # enterprise 0, format 2
IF_COUNTERS = 1                 # enterprise 0, format 1
PORT_NAME = 1005                # enterprise 0, format 1005
SOURCE_IFINDEX = 0              # a data source of type 0: an interface, by its index
MAX_DATAGRAM = 1400             # sFlowRcvrMaximumDatagramSize's default in the sFlow MIB

UNKNOWN32 = 0xFFFFFFFF
UNKNOWN64 = 0xFFFFFFFFFFFFFFFF

# if_counters, in order: (name, width in bytes, a counter - unknown is all ones - or an integer value)
IF_FIELDS = (
    ('ifIndex', 4, False), ('ifType', 4, False), ('ifSpeed', 8, False), ('ifDirection', 4, False),
    ('ifStatus', 4, False),
    ('ifInOctets', 8, True), ('ifInUcastPkts', 4, True), ('ifInMulticastPkts', 4, True),
    ('ifInBroadcastPkts', 4, True), ('ifInDiscards', 4, True), ('ifInErrors', 4, True),
    ('ifInUnknownProtos', 4, True),
    ('ifOutOctets', 8, True), ('ifOutUcastPkts', 4, True), ('ifOutMulticastPkts', 4, True),
    ('ifOutBroadcastPkts', 4, True), ('ifOutDiscards', 4, True), ('ifOutErrors', 4, True),
    ('ifPromiscuousMode', 4, False),
)


def u32(value):
    return struct.pack('>I', value & UNKNOWN32)


def u64(value):
    return struct.pack('>Q', value & UNKNOWN64)


def opaque(data):
    """XDR's variable-length opaque: its length, then the bytes, padded to four."""
    return u32(len(data)) + data + b'\0' * (-len(data) % 4)


def string(text, limit=255):
    """XDR's string<limit>: its length, then its bytes, padded to four."""
    data = text.encode('utf-8')[:limit]
    return u32(len(data)) + data + b'\0' * (-len(data) % 4)


def data_format(enterprise, number):
    return (enterprise << 12) | number


def address(text):
    """sFlow's address union: type 1 and four bytes for IPv4, type 2 and sixteen for IPv6, type 0 with
    nothing for an agent address not known."""
    if not text:
        return u32(0)
    ip = ipaddress.ip_address(text)
    return u32(1 if ip.version == 4 else 2) + ip.packed


def if_counters(values):
    """The 88 bytes of if_counters from a dict by the specification's names; a counter not given or None
    is unknown (all ones), an integer value not given is 0."""
    out = b''
    for name, width, counter in IF_FIELDS:
        value = values.get(name)
        if value is None:
            value = (UNKNOWN64 if width == 8 else UNKNOWN32) if counter else 0
        out += u64(value) if width == 8 else u32(value)
    return out


def port_name(name):
    """port_name's counter_data: the interface's name, as ifName has it - FreeBSD's, 15 bytes at most."""
    return string(name)


def counters_sample(sequence, index, records):
    """One counters_sample (format 2) of an interface by its index: records is a list of
    (format, data) counter records."""
    body = u32(sequence) + u32((SOURCE_IFINDEX << 24) | (index & 0xFFFFFF)) + u32(len(records))
    for number, data in records:
        body += u32(data_format(0, number)) + opaque(data)
    return u32(data_format(0, COUNTERS_SAMPLE)) + opaque(body)


def datagram(agent, sequence, uptime, samples, sub_agent=0):
    """One sample_datagram of version 5 holding the samples, each already a sample_record."""
    return (u32(VERSION) + address(agent) + u32(sub_agent) + u32(sequence) + u32(uptime)
            + u32(len(samples)) + b''.join(samples))


def datagrams(agent, sequence, uptime, samples, limit=MAX_DATAGRAM):
    """The samples in as few datagrams as fit, each of at most limit bytes, their sequence numbers one
    after the other from sequence: [(sequence, bytes)]. A sample too big for a datagram of its own
    still goes, alone. No samples, no datagram."""
    head = len(datagram(agent, 0, 0, []))
    out, batch, size = [], [], head
    for sample in samples:
        if batch and size + len(sample) > limit:
            out.append(batch)
            batch, size = [], head
        batch.append(sample)
        size += len(sample)
    if batch:
        out.append(batch)
    return [((sequence + i) & UNKNOWN32, datagram(agent, (sequence + i) & UNKNOWN32, uptime, batch))
            for i, batch in enumerate(out)]
