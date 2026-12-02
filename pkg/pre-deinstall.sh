#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-sflow (https://github.com/AbdelmonemAwad/os-sflow). Any copy, port, translation or
# rewrite of this file, by any person or tool, must keep these lines and the BSD-2-Clause licence
# text; removing them infringes the author's copyright.
#
# Run by pkg(8) before the files of os-sflow are removed. The rc script that stops the agent is a
# packaged file: by post-deinstall it is gone. So the agent is stopped here.
#
# pkg runs the old package's pre-deinstall in an upgrade too, where nothing is to go: the agent goes
# on, and the new package's post-install starts it again with the new code. PKG_UPGRADE is set in that
# case and no other.
if [ -n "${PKG_UPGRADE}" ]; then
	exit 0
fi

if [ -x /usr/local/etc/rc.d/sflow ]; then
	/usr/local/etc/rc.d/sflow onestop > /dev/null 2>&1 || true
fi
# daemon(8) first, which would start the agent again; the brackets keep the patterns from matching the
# shell that runs this text
/bin/pkill -f 'daemon: [s]flow\[' 2> /dev/null || true
/bin/pkill -f '/usr/local/opnsense/scripts/[s]flow/' 2> /dev/null || true
