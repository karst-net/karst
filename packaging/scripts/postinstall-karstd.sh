#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the Karst contributors.
#
# The node agent's postinstall: tell systemd the unit file appeared and, on an
# upgrade, restart a karstd that is already running, so the new binary is the
# one that runs.
#
# ## Why it restarts on upgrade
#
# Without it, `apt upgrade` or `dnf upgrade` replaces /usr/bin/karstd and the
# old process keeps running: `karst version` reports the old release until
# someone restarts the service by hand or the machine reboots. That is the
# opposite of what an upgrade is for, and it is what Debian's own
# dh_installsystemd does by default for packaged services.
#
# ## Why it still never starts anything
#
# `try-restart` only acts on a unit that is already running. A fresh install
# leaves karstd stopped and disabled, as postinstall.sh explains for every
# Karst package: an unconfigured karstd exits non-zero, and enablement is the
# step after configuration. A node an administrator stopped on purpose also
# stays stopped.
#
# ## Telling an upgrade from an install
#
# The two packaging systems say which through their arguments in different
# dialects, as preremove-karstd.sh describes for the other end: dpkg runs
# `postinst configure <old-version>`, with the old version empty on a first
# install; rpm passes the number of instances installed once this transaction
# completes, so `1` for an install and `2` or more for an upgrade.

set -e

upgrade=
case "${1:-}" in
  configure) [ -n "${2:-}" ] && upgrade=1 ;;
  [2-9] | [1-9][0-9]*) upgrade=1 ;;
esac

# A container, a chroot, or an image build has no manager to talk to.
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [ -n "$upgrade" ]; then
    systemctl try-restart karstd.service >/dev/null 2>&1 || true
  fi
fi

exit 0
