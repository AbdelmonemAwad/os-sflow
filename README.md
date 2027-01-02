<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-sflow-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-sflow-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-sflow-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-sflow-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-sflow-light.svg" alt="os-sflow - Each interface’s counters as sFlow, to a collector. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

<p align="center">⚠️ <a href="https://npuforge.org/before-you-install/"><b>Before you install</b></a>: no warranty &middot; official source and licence</p>

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-sflow/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-sflow?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-sflow/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-sflow/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17980"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17980/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# sFlow Export for OPNsense

The interfaces' counters sent to up to two collectors as sFlow version 5 counter samples - on an XGS appliance with what the coprocessor forwards itself counted in - every 20 seconds by default.

**How to use its page**, tab by tab, with pictures and what each value means:
[the user guide](https://npuforge.org/docs/manual/sflow/), and
[the same in Arabic](https://npuforge.org/ar/manual/sflow/).

> **1.0.5, the latest release (2026-12-28); 1.0.0 was the first (2026-12-02).** The first part is here:
> counter samples of each interface, the first lab having shown that the hardware gives counts and
> not packets. Off by default. 1.0.5 makes a collector out of reach a warning and counts all it missed;
> 1.0.1 to 1.0.4 changed the self-check and comment lines, not the agent.
>
> **On two appliances (2026-11-22 to 2026-12-28).** It ran on the second XGS 3300 and the XGS 136;
> what ran there, with its figures, and what has not run yet and why, is under
> [What is tested](#what-is-tested).

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#how-the-traffic-in-hardware-is-counted">How the traffic in hardware is counted</a> &middot; <a href="#what-it-does-not-do">What it does not do</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#self-check">Self-check</a> &middot; <a href="#licence">Licence</a></p>

<p>
<a href="https://npuforge.org/docs/manual/sflow/"><picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/tour/os-sflow-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/tour/os-sflow-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/tour/os-sflow-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/tour/os-sflow-narrow-light.svg">
  <img src="https://npuforge.org/readme/tour/os-sflow-light.svg" alt="XGS: sFlow in OPNsense on an XGS 3300, and under each page what was measured: 0.001 % between what sFlow counted of a transfer in hardware and what arrived at its end." width="100%">
</picture></a>
</p>

**Its page** on the second XGS 3300 with the lab's own traffic, and under it what was measured. What each part of it
does, step by step: [the user guide](https://npuforge.org/docs/manual/sflow/).

## What it does

**Reporting: sFlow** (XGS: sFlow, order 71, when os-xgs-npu is installed), one page, off by default:

- **the counters** - each interval, one `netstat --libxo json -ibn` and one `ifconfig -a`, and for each
  interface to send, one sFlow version 5 `counters_sample` holding an `if_counters` record and a
  `port_name` record, the interface's name (enterprise 0, format 1005 of the sFlow OpenFlow structures,
  which a port outside OpenFlow "may include ... to report the ifName"). `if_counters` holds the
  interface's index, kind, speed, duplex and status; octets and packets in and out, errors in and out,
  drops in, promiscuous mode. What netstat does not give or split - multicast and broadcast packets,
  unknown protocols, drops out - goes as "not available", the maximum value, as the specification asks,
  and every packet is in the unicast count, as host-sflow, the sFlow authors' own agent, does where it
  cannot split them. Speed comes from the medium ifconfig names, else from the speed the kernel holds
  for the interface (FreeBSD's interface MIB, read by sysctl(3)): a lagg's, which it sets from its
  ports, and a cage's whose module the driver has not read, from the link it negotiated; 0, unknown,
  where neither says one - a bridge. The kernel's record also says when the interface was attached: one
  made again starts its sample sequence again at 1, even where its counts are already past the old ones;
- **the interval** - 20 s by default, 5 to 120 - sFlow version 5 speaks of "typical counter polling
  intervals between 20 to 120 seconds". At most 120 because the packet counts sFlow carries are 32 bits:
  at 10 Gbit/s of the smallest frames such a count goes round in 288 s, and a collector sees every turn
  only with a sample inside each; on a faster link the turn is shorter - 115 s at 25 Gbit/s, 72 s at
  40 Gbit/s - and the interval is to be below it. A round comes at once when the agent starts, and the
  next after half an interval to one and a half, at random, so two firewalls started together do not
  send together ever after (the specification asks that counter sampling not be synchronised between
  agents); within one agent every interface is read at one time, by one netstat a round;
- **the interfaces** - every assigned interface, VLANs among them, or those chosen in Settings; never
  os-xgs-npu's own links, the management link to the coprocessor (oxmgmt0, mvmgmt0) and its inspector's
  port (oxips0). Each goes under its interface index, the number a collector shows it by, which the page
  lists beside its name. FreeBSD gives the index when the interface is made, the lowest free, so it can
  change at a boot or when os-xgs-npu makes its ports again (a coprocessor restore; on the XGS 136 a
  reload of its driver makes all fourteen again), in an order that can cross OPNsense's own VLANs and
  bridges; the name each sample carries lets a collector follow an interface to its new index;
- **the collectors** - up to two, IPv4 or IPv6, on UDP 6343 unless another port is given, each sent the
  same datagrams, of 1,400 bytes at most (the sFlow MIB's default); more interfaces than one datagram
  holds go in the next. One the network does not reach now - no route, an interface down, a rule that
  blocks it - is tried again each round: the page says why, and the system log says it once as a
  warning, again each hour while it lasts, and when it is sent to again. What it missed is not sent
  later: the counters are totals, so its next sample holds what went by meanwhile, and the gap in the
  datagrams' numbers says how many it missed;
- **the agent's address** - the address each datagram names as its agent's, which a collector keeps this
  firewall's interfaces under, so best one that does not change (the sFlow MIB asks it to be invariant):
  automatic, the address the firewall sends from to the first collector it has a route to - each asked
  in turn, and with a route to none the address found last - or an interface's own first address, never
  a CARP virtual one, so each firewall of a pair is its own agent. Automatic suits a collector reached
  over an interface whose address stays; where that is a WAN address from DHCP or PPPoE, choose an
  interface whose address stays, or each new lease is a new agent to the collector. IPv6 addresses that
  are temporary, deprecated or anycast are never taken;
- **the sequence numbers** - each datagram's one more than the last; each interface's samples one more
  each round, started again at 1 where its counters are - an interface made again, or its index now
  another interface's - as the specification asks. Settings' Apply keeps them going: it asks the running
  agent (SIGHUP) to read config.xml again and send a round at once, where a restart would start them at
  1, which a collector takes for every counter reset. They start again at 1 when the agent does: an
  update, a boot, a restart from System: Services;
- **the agent** - a small Python program of the plugin's own, `agent.py`, under daemon(8) as the
  firewall's service `sflow`, started at boot while it is on, one at a time (a lock, so a collector gets
  one stream from this firewall: one started from a shell beside the service ends at once, and the
  service's, started while one from a shell runs, waits for it to end, said once in the system log with
  its pid). It reads with FreeBSD's own netstat and ifconfig - and, read only, the kernel's record of
  each interface and, for a bridge, os-xgs-npu's driver's count of each port - sends, and changes
  nothing: no rule, no interface, no setting of os-xgs-npu's, and no port is ever put in promiscuous
  mode. No package is needed beside it;
- **the page** - four cards: the agent (off, sending, failing - its last round failed or no collector
  took it - not running, late), the collectors with the datagrams sent and not sent, the interfaces with
  those left out, the last round with its error; a fifth where os-xgs-npu is installed with its "Count
  hardware traffic on the interfaces" off; under them the interfaces sent with their index (or, while
  the agent is not running, those it would send), each interface not sent with its reason - disabled,
  not assigned, os-xgs-npu's own link, not on this firewall - and the collectors left out or not sent
  to, and why; and Settings.

## How the traffic in hardware is counted

On an XGS appliance a connection the coprocessor takes over no longer crosses the host, so the host's
interface counters stop seeing it. os-xgs-npu adds the coprocessor's count of what it forwarded on
each port - reported about once a second, its driver's source says - to that port's interface counters
and to those of the VLAN on the port the frames were on: XGS: Settings, "Count hardware traffic on the
interfaces", on by default. Where each interface's traffic in hardware is, from FreeBSD's and
os-xgs-npu's sources:

- **a front port** (oxpN, npupN) and **a VLAN on one** - in their own counters, added by os-xgs-npu;
- **a lagg** - in its own counters: FreeBSD's lagg counts its ports' counters as its own;
- **a bridge** - not in its own counters: FreeBSD's if_bridge counts only what its code carries, and a
  frame the coprocessor forwards never reaches it. So the agent adds to a bridge's samples what the
  coprocessor forwarded on the bridge's members - what came in on a member and what left by one, the
  same frames the host's bridge counts when it carries them itself, forwarded from one member to
  another or routed through the bridge - read, never set, from the count os-xgs-npu's driver keeps of
  each port (`dev.octep.0.dp.lif_counted` on the XGS 3300, `dev.npuep.0.flow.lif_counted` on the XGS
  136), and only while the driver adds those counts to the ports (its `lif_apply`), so a bridge has
  what its members have. A member that is a lagg brings its ports'. Counted from the agent's first
  reading after it starts, and from when a port is seen in a bridge, as a lagg counts a port from when
  it joins; what a member brought stays when it leaves. **Left out:** a member port that also carries a
  VLAN of its own - the coprocessor counts that VLAN's frames to the port as well, and the host hands
  a tagged frame to the VLAN, not to the bridge - so its share would hold frames that never crossed
  the bridge; the page and the system log name such a member, and the bridge's samples lack what the
  coprocessor forwards on it;
- **a VLAN that is a bridge's member, or one on a lagg or a bridge** - os-xgs-npu makes the coprocessor
  no entry for such a VLAN (its driver's source), so the host carries its traffic and counts it.

All of this is read from the sources. A front port's samples and a bridge's were measured on the
second XGS 3300 on 2026-11-22, and on the XGS 136 on 2026-12-30 ([What is tested](#what-is-tested)); a VLAN's
and a lagg's in hardware are not measured yet.

These counters are what this plugin sends. The first lab measured a port's on 2026-11-19, with the same
netstat, before the agent was written:

- **the second XGS 3300** (its coprocessor on vendor version 22): one TCP connection of 200,000,000 bytes
  in hardware, three times - the frames F2's interface counted as sent against those the far end
  received, +0.227 %, +0.090 % and -0.010 %, within the connection's retransmissions, the far end's own
  count holding its control sessions too; every byte arrived each time. With the setting's switch off,
  32 frames of 137,014: what crossed the host before the coprocessor took the connection;
- **the XGS 136** (vendor version 21): the same transfer out of its Port8 against what the XGS 3300 on
  the other end received, frame for frame in each of three runs. With the switch off, 2,823 frames of
  137,494: the first second, which the host carries;
- **OPNsense's own NetFlow**, on the second XGS 3300: 42,132 bytes in 31 packets of such a connection in
  hardware - its start - and 205,484,112 bytes in 136,993 packets with the flow maker off. NetFlow
  counts what crosses the host; on the XGS 136 the same test brought no datagram to the collector, and
  was not followed further.

At each filter reload os-xgs-npu discards every connection in hardware, as the ruleset they were
authorised under is replaced (its xgs.inc): they cross the host until the coprocessor takes them again.
The coprocessor's counts this plugin relies on are per port, not per connection, and on the second XGS
3300 a reload 3 s into a transfer in hardware left the samples within 0.005 % of what the far end
received, with no counter going back (2026-11-22).

The agent's own samples against the wire, a front port's and a bridge's among them, were measured on
2026-11-22, and in hardware on the XGS 136 on 2026-12-30: [What is tested](#what-is-tested). **Not measured
yet:** a VLAN's and a lagg's in hardware.

## What it does not do

- **no packet samples** - an sFlow flow sample is a packet chosen at random, with its header. The
  coprocessor gives counts, not packets, and the host sees only how each connection starts: 63 packets
  of a 10-second stream in hardware on an XGS 3300, about its first second on the XGS 136 (os-xgs-npu's
  measurement of 2026-10-24). Samples of those would be samples of handshakes;
- **no flows** - a collector gets each interface's volume, not who talked to whom;
- **no word from the collector** - UDP says nothing of what arrives: a datagram counted as sent was handed
  to the network, and a collector that is down, or a firewall on the way that drops it, is not seen here;
- **no total of its own** - the same traffic is in more than one interface's counters, as the host counts
  it: a VLAN's in its own and in its port's (os-xgs-npu adds the coprocessor's counts to both), a lagg's
  in its own and in its ports', a bridge's in its own and in its members': a collector adding every
  interface up counts such traffic twice or more;
- **no counters the host does not keep** - multicast and broadcast apart, unknown protocols and drops out
  go as not available; errors and drops are the host interface's, not the switch chip's or the
  coprocessor's own (the XGS 3300's port errors are on XGS: Ports);
- **no host counters** - the processor, memory and disks are not sent: what this sends is the network's
  counters;
- **no SNMP** - a collector that names interfaces by SNMP finds none here; the page lists each
  interface's index;
- **no pair's total** - on a CARP pair each firewall where sFlow is on sends its own interfaces' counters
  under its own agent address; adding them up is the collector's.

## Not yet, and why

- **packet samples from the coprocessor's copies** - its copies of the frames it forwards, which
  os-xgs-npu can give a capture: on the second XGS 3300 in the first lab, a reader not in promiscuous mode got
  99.4 % and 99.55 % of a UDP stream's frames at 100 and 900 Mbit/s with nothing dropped, and dropped
  7,195 at 500 Mbit/s. On 2026-11-29, on the same box, a reader of every copy written in Python with
  nothing but its standard library, not in promiscuous mode, inbound only, keeping 1 frame in 1,000 by
  count, saw every copy of a 30-second UDP stream of 1,400-byte datagrams with 0 kernel drops at 100, 500
  and 900 Mbit/s (8,735, 44,644 and 80,359 frames a second), at 0.7 %, 3.4 % and 5.9 % of one core; the
  host stayed 95.9 % idle or more over its eight cores. The same reader on the XGS 136 on 2026-12-30: every
  copy as well, 0 kernel drops at 100, 500 and 900 Mbit/s (8,929, 44,641 and 80,358 frames a second), at 0.8 %,
  4.5 % and 8.0 % of one core; but its four cores, which take both ports' copies in, were idle 87.1 %, 74.7 %
  and 54.7 % of the time. A later part; until then, counters only.
- **the rest of the lab** - what ran on the two appliances is under [What is tested](#what-is-tested);
  what has not, and why, at its end.
- **ifOutDiscards** - sent as not available, which the specification allows when it is so in every
  sample: netstat gives drops out only with `-d`, which writes a second `dropped-packets` in the same
  JSON object, and the agent runs the command as it was measured, without it.

## What is tested

**On two appliances**, both on OPNsense 26.7.9_1, each time installed as a user would install it - a
copy of the first part's branch ([#1](https://github.com/AbdelmonemAwad/os-sflow/pull/1), which became
1.0.0) on a box without the plugin, then `install/install.sh` - with a collector on a lab
PC that writes down every datagram, and the box's own netstat and the far end's counts beside it. Times
are UTC.

**The second XGS 3300** (its coprocessor on vendor version 22), 2026-11-22 02:02-03:05, os-xgs-npu from
its main of 2026-11-21:

- **the installation** - `install.sh` ends 0 in 2 s; the page at XGS: sFlow, order 71, off, not among
  System: Services; no package added;
- **what the agent reads** - netstat's keys, the driver's `lif_counted` (a line a port), `hardware.read()`,
  each kernel interface record named as netstat names its index, every bridge's members, lagg's ports and
  VLAN's parent; Settings offers no os-xgs-npu link;
- **on** - sending 0.2 s after Apply, the first datagram at once; 18 interfaces sent, every assigned one,
  under the indices the collector got; `agent.py show` beside it gives the same indices and counters,
  writes nothing to the system log, and `netstat -B` shows no BPF reader of the agent's;
- **the counters in hardware** - three TCP transfers of 200,000,000 bytes from F1 to F2, the flow maker
  on, Interval 5: each interface's delta between two samples is the box's own netstat between the same
  times, and against the frames the far end received F2 out reads +0.096 %, +0.095 % and +0.000 %
  (F1 in +0.097 %, +0.095 %, +0.001 %), within the 0.25 % asked for; every byte arrived;
- **through the host** - the same with the flow maker off: +0.055 %, +0.000 % and +0.031 %;
- **Count hardware traffic off** - the driver's `lif_apply` 0, the fifth card red, and of a transfer in
  hardware the samples hold only what the host carried before the coprocessor took it (32 and 42 frames
  of 136,995); then on again, read back;
- **a filter reload** 3 s into a transfer in hardware of 2,000,000,000 bytes - 1,370,349 frames sent by
  F2 against 1,370,277 received (+0.005 %), no counter going back, no sample sequence started again;
- **ten minutes at 20 s** - 30 rounds with no gap; the largest datagram 1,352 bytes, 18 samples in 2
  datagrams a round;
- **the collectors** - two given the same 6 datagrams of 6; one made unreachable by a reject route, first
  or second: the card amber, its "Not sent to" line, one system log line, the other still fed; the only
  one unreachable: the card red, failing; an IPv6 collector with an IPv6 agent address; a port by name
  and a link-local address refused, nothing saved;
- **the agent's address** - Automatic gave the box's address toward the collector, an interface that
  interface's first IPv4 address;
- **Apply, off and on** - the sequences going on across two Applies, each with a round within 0.8 s;
  off: no agent, nothing sent; on again: datagram 1 and samples from 1;
- **the interval and its cost** - rounds 5.0 s apart at 5, 120.2 s at 120; the agent took 0.167 % of one
  core at 5 s and 0.050 % at 20 s;
- **a reboot** with sFlow on - the agent started at boot, a datagram within an interval, os-xgs-npu's own
  link never sent, no index moved;
- **two agents**, either started first - one stream; the service's agent waits, says so once, and starts
  within 2 s of the other's end;
- **a bridge** - 200,000,000 bytes from a host on a copper member port of bridge0 to F2: in hardware the
  bridge's samples are its member's exactly (138,127 frames in, 13,891 out), the frames the sender's
  within 2; through the host, the bridge, its member and the sender agree in frames and bytes. In
  hardware os-xgs-npu's count gave that copper member 4 bytes a frame more in than the sender sent
  (1,518 against 1,514, most likely the frame check sequence), so its octets in, and the bridge's, read
  0.264 % high; its frames and its octets out did not. The samples carry the count as given;
- **an independent decoder** - tcpdump 4.99.4's sFlow printer read 54 counter samples in 6 datagrams, each
  equal to the lab decoder's, none malformed; it shows `port_name` only as "Unknown (1005)" with its
  length;
- **the package** - `install.sh` again while on, `make-package.sh`, `pkg add` and `pkg delete`: with the
  commit before that branch's last, `pkg delete` printed `pkg: unlinkat(usr/local/opnsense/scripts/sflow/):
  No such file or directory`, because post-deinstall removed the package's directories before pkg did;
  the last commit leaves them to pkg, and on it `pkg delete` ran clean, nothing left, the settings kept;
- **the removal** - `install/uninstall.sh`: nothing of the plugin left, no agent, nothing sent after, the
  settings kept in config.xml.

2026-11-29 15:41-15:59, os-xgs-npu 0.2.0-alpha.1.3: the earlier install taken off by its own
`uninstall.sh` (nothing left, config.xml not saved), that branch installed again (6 checks), on (10)
and `show` (4) passing, then removed and installed again, off.

**The XGS 136** (vendor version 21), 2026-11-22 05:41-06:04, os-xgs-npu from its main of 2026-11-21:

- **the installation** - ends 0 in 2 s, XGS: sFlow at 71, off; no package added (209 before and after);
- **what the agent reads** - netstat's keys, 21 kernel interface records, the bridge's members; no
  os-xgs-npu link offered;
- **on** - sending 0.2 s after Apply, the first datagram at once, 15 interfaces, every assigned one, under
  the collector's indices;
- **through the host** - three TCP transfers of 200,000,000 bytes to a receiver on the box itself, the
  flow maker off: F1's delta between two samples is the box's netstat to the frame and byte (for example
  136,995 frames, 207,402,140 bytes), every byte arrived;
- **a filter reload** 3 s into a 2,000,000,000-byte transfer through the host: every byte arrived, F1
  equal to netstat over 11 rounds, no gap, no sequence started again;
- **Count hardware traffic off** - the setting and `lif_apply` 0, the fifth card red, bridge0 "off" and its
  share not growing; on again, read back;
- **promiscuous mode** - 10 of 14 front ports promiscuous before the agent and while it runs; the agent
  has no BPF reader;
- **a VLAN on a bridge0 member** - the page and one system log line name the member; both gone once the
  VLAN is;
- **an independent decoder** - tcpdump 4.99.6's: 45 counter samples in 6 datagrams equal to the lab
  decoder's, none malformed;
- **the removal**, then **a reboot** with sFlow on: the agent started at boot, os-xgs-npu's own link never
  sent, no index moved.

2026-11-30 00:39-00:46, os-xgs-npu 0.2.0-alpha.1.3: the earlier install taken off by its own
`uninstall.sh` (nothing left), that branch installed again, off.

**Each release after the first** was tried before it was published, as its notes say: 1.0.1, installed
from its pull request on the XGS 136 and the second XGS 3300 on 2026-12-06, the self-check counting 4/4
before and after on both; 1.0.2's `selfcheck_core.py` in place of the installed one on the second XGS
3300 on 2026-12-21, the self-check 4/4 before and after; 1.0.3, installed from its pull request on the
second XGS 3300 on 2026-12-22, with cron stopped while three of its jobs' children ran, cron said not
running after 61 seconds of looking again, and 4/4 with cron started again.

**2026-12-28, the XGS 136**, OPNsense 26.7.11, with the page's own Apply, 1.0.4 first and then this code: a
second collector, 192.0.2.10, whose route was a reject route for a minute, and the first one beside it:

- **the line in the system log** - "192.0.2.10:6343: not sent: ENETUNREACH: Network is unreachable" once, an
  error with 1.0.4 and a warning with this code; "sent again" at the first round after the route was gone, with
  both; the first collector was sent every round meanwhile;
- **os-xgs-npu's problem reporter** - a report of this plugin from 1.0.4's line, none from this code's;
- **Not sent** - with 15 interfaces a round is two datagrams. 1.0.4 counted 1 after the first round and 3 after
  the third; this code counted 2 after the first and 4 after the second.

**2026-12-30 22:50-22:53 UTC, the XGS 136, traffic in hardware**, OPNsense 26.7.11 with os-xgs-npu as it stood that
night, 1.0.5 of this plugin: a client behind Port11, a member of bridge0, takes 299 MB from the second XGS 3300
beyond Port8 at 200 Mbit/s, and a collector on the network adds up what this plugin sends:

| | Port8 in, by the samples | sent by the XGS 3300 | bridge0 out |
|---|---|---|---|
| in hardware | 314,003,092 bytes | 314,000,493 | 314,005,872 |
| in hardware | 314,007,818 | 314,004,915 | 314,012,474 |
| in hardware | 314,001,368 | 313,998,513 | 314,006,072 |
| through the host, automatic acceleration off | 315,006,282 | 315,006,586 | 315,011,922 |
| in hardware, Count hardware traffic off | 63,350 | 313,997,368 | 68,990 |

- **the bytes in hardware** are within 0.001 % of what was sent; what came back by Port8 was 6,970,187 bytes of
  6,971,426 (0.02 %);
- **the frames** that came in on a port in hardware are counted 0.3 % low by the coprocessor itself: 210,464 of
  211,191. Those that went out are not;
- **what came in by Port11 in hardware** was counted four bytes a frame low, 6,548,970 bytes for 6,971,426: only the
  ports behind the switch have those four bytes more in the coprocessor's count, and os-xgs-npu's driver took them
  off on every port. os-xgs-npu 1.0.0-beta.1 counts Port9 to Port12 whole.

**Not run on an appliance yet, and why:**

- **a VLAN in hardware** (second XGS 3300) - the lab VLAN was made and sent, but none of its 5 frames
  reached the far end, a virtual machine whose network adapter most likely does not pass tagged frames as
  it is set up (not verified: reading it needs administrator rights). It waits on a VLAN trunk set on
  that adapter;
- **a lagg** - none is cabled on the second XGS 3300; it waits on recabling;
- **a plain OPNsense**, without os-xgs-npu - its lab virtual machine needs administrator rights to start;
- **a CARP address** as the agent's - neither box has one.

**Away from an appliance** - the checks, last run on 2026-12-27 under Python 3.14, PHP 8.5 and node 24:

- **the agent** - `tools/test-sflow.py`, 172 checks: the datagrams read back by a decoder written again
  from the specification's XDR - every field of `if_counters` in its place, counters not available all
  ones, values unknown 0, the address union, `port_name` beside it, 30 samples in three datagrams of at
  most 1,400 bytes and FreeBSD's longest names nine to a datagram, sequence numbers going round past
  2^32 - 1; netstat's link rows and ifconfig's media, status, kinds, addresses, a bridge's members, a
  lagg's ports and a VLAN's parent, as FreeBSD 15.1 prints them (`tools/fixtures`, every address a
  documentation one); the kernel's interface record read back (`struct ifmibdata`), its speed where the
  medium names none and its attach time as a reset; the collectors taken and refused - a port by name,
  a link-local or IPv4-mapped address, digits other than ASCII's; the interfaces to send, os-xgs-npu's
  own links and OPNsense's dynamic ones left out, each one not sent with its reason; rounds sent to two
  collectors on the loopback, IPv4 and IPv6, their counters as netstat gave them, a packet count past 32
  bits, the sequence started again for an interface whose counters went back, for an index now
  another's and for one the kernel attached again; a bridge's samples with what os-xgs-npu's driver
  counted on its members - its two families' records, the first reading, a port first seen, a lagg's
  ports, a member with a VLAN left out and said, the driver adding nothing, its record not read and read
  again, the bridge made again, and nothing asked of the driver without os-xgs-npu or a bridge; a
  collector refusing and coming back - said in the system log once, as a warning where the network
  answered so, again after an hour or when the clock went back; every datagram not sent counted, the
  numbers going on and the counters totals when it is back - netstat failing or not JSON, ifconfig
  failing, an interface not there, off, no collector, config.xml unreadable, and read again though it
  did not change, each round's error with its code; the agent's address, a collector with no route
  first or second, the last address kept; `show` writing nothing to the system log; the status file;
  the loop's rounds, the first wait's random length, its stop within a second, Settings'
  Apply (SIGHUP) in a wait, config.xml read again and the sequences going on, a round that fails; one
  agent at a time, the service's waiting for one from a shell; the page's status, failing among its
  states, and never "sending" while the self-check has the export switched off; the command lines;
- **the model** - `tools/test-model.php`, 85 checks: the same collectors as the agent reads them, two at
  most, one it cannot send to, a port IPPortField takes and the agent cannot read, the same one twice,
  one while on; the model's XML in step with the agent's defaults, bounds and patterns;
- **the page's API** - `tools/test-mvc.php`, 10 checks: the status, Apply's order on (reload) and off,
  Settings, the configd actions;
- **the page's script** - `tools/test-page.js`, 39 checks, under node with a stand-in jQuery: the cards
  in each state, failing among them, a round's error by its code, the fifth card, the lines under them
  (sent or to send, a bridge's members left out, each interface not sent with its reason), markup in a
  value written as text, the self-check's line above the tabs, Apply;
- **the installation** - `tools/test-install.py`, 42 checks, in a temporary root: every file laid down
  with its mode and taken away, the menu at XGS 71 or under Reporting, nothing copied with a syntax error,
  the install's restart, the rc script starting the agent under daemon(8) as the service, its reload - a
  SIGHUP to the agent, or a start - and believing a pidfile only when its process is the agent's, the
  agent stopped first at a removal, the directories of the package's files left to pkg, nothing done by
  the old package in an upgrade, every configd action the scripts ask for there, a self-check still
  running stopped by the removal;
- **how a release is laid down** (2026-12-27) - `tools/test-copy-files.py`, 41 checks: each file whole, by a
  rename, and none of them where the disk has no room for all; the release keys it holds and no other; and what
  the package's removal takes of a release installed over it;
- **the self-update** - `tools/test-self-update.py`, 71 checks, as os-blocklists has it, and a repository
  with no release said as none, not as a failure;
- **self-check** - `tools/test-selfcheck-core.py`, the common part os-xgs-npu's kit
  writes, and `tools/test-selfcheck.py`, 14 checks, this plugin's own: netstat's JSON as FreeBSD 15.1
  gives it read whole, a field renamed failing with the counter named, no link row or an error of
  netstat's failing, one that did not end in time or was not started no answer, the part in use while on with a collector and not without one, and the agent sending nothing
  while the export is off and again once it is back on;
- **the strings** - `tools/check-strings.py`: each of the 75 strings the GUI shows is in `source.json`;
  all 75 have their Arabic in opnsense-arabic;
- **the rest** - every installed file removed by the uninstaller (`tools/check-uninstall.sh`), `php -l`,
  `py_compile` and pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in the code, every source
  file's SPDX, copyright and origin lines, `contract.json` against OPNsense's core, the self-check kit's
  files as os-xgs-npu's generator writes them; and, by hand, the page kit (kit).

Away from an appliance the tests give the kernel's interface record and os-xgs-npu's driver's count as
fixtures; both were read on the appliances above.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-sflow`. Its releases, each
with its package, are under [Releases](https://github.com/AbdelmonemAwad/os-sflow/releases).

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP with `php -l` and the Python with `py_compile` before anything is copied, copies
`src/` onto `/usr/local`, puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, Reporting
without), and stops the agent, or starts it again where sFlow is on: nothing is sent until sFlow is
turned on in Settings with a collector. Safe to run again: the settings in config.xml are kept, and an
agent that runs is started again on the new code, its sequence numbers from 1. Where the disk has no room
for the new files, the ones before stay as they were.

`sh install/uninstall.sh` stops the agent and removes its files, its menu entry and what it last did.
The settings stay in config.xml.

**From a package**, attached to each release: `tools/make-package.sh` builds it on a firewall, and
`release.yml` in a FreeBSD virtual machine for each release, as os-blocklists does.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its
*Plugins* tab, where an os-xgs-npu that lists this plugin is installed (0.2.0-alpha.2 or later), or by
running `/usr/local/opnsense/scripts/sflow/self-update.py` (`check` to ask). A release is installed only as
signed with the project's release key (`release.json` and its Ed25519 signature, the public key in
`release-keys/`), only forward, by the `install/install.sh` it carries. No cron entry runs it. Where
no release is published, a check says "no release is published yet" (status `none`), not a failure.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense, where every frame crosses the firewall and the interfaces' own counters count it. OPNsense's Reporting: NetFlow is left as it is.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, sFlow looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl sflow selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `sflow`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| Export to the collectors | Nothing is sent to the collectors: their graphs stop rather than draw counters read wrongly. The agent goes on reading; the page shows what it reads, and says above its tabs that nothing is sent. | FreeBSD's netstat answering in the JSON the agent reads its counters from, each link row with its counters. |

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-sflow/selfcheck.json`. It cannot see what no file and no command shows: how OPNsense
behaves with real traffic.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).
