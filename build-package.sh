#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# Builds the package with the official OPNsense plugin framework:
#   HOST=<ssh host> [SSH_CONFIG=<file>] ./build-package.sh
# HOST must be an OPNsense or FreeBSD machine with pkg. Nothing is installed on it.
# On such a machine itself, run build-helpers.sh, copy net/tunnel-guard into a checkout of
# opnsense/plugins and run "make package PLUGIN_DEVEL=" there.
set -eu
cd "$(dirname "$0")"
: "${HOST:?set HOST to a build machine}"
S="ssh ${SSH_CONFIG:+-F $SSH_CONFIG} $HOST"
./build-helpers.sh
P=${PLUGINS:-$PWD/dist/plugins}
[ -d "$P/Mk" ] || git clone -q --depth 1 https://github.com/opnsense/plugins "$P"
D=$($S 'mktemp -d /tmp/tgbuild.XXXXXX')
trap '$S "sudo rm -rf $D"' EXIT
tar -C "$P" -cf - Mk Scripts Templates | $S "tar -xf - -C $D"
tar --exclude=work -cf - net/tunnel-guard | $S "tar -xf - -C $D"
$S "sudo sh -ec 'cd $D/net/tunnel-guard; chown -R root:wheel .; make package PLUGIN_DEVEL='" >&2
name=$($S "cd $D/net/tunnel-guard/work/pkg && ls os-tunnel-guard-*.pkg")
mkdir -p dist
$S "cat $D/net/tunnel-guard/work/pkg/$name" > "dist/$name"
(cd dist && sha256sum "$name" | tee "$name.sha256")
