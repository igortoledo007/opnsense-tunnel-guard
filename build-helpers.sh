#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# Cross-compiles the three helpers for OPNsense (freebsd/amd64) into the plugin
# tree, with the official Go toolchain of the version below (the go command
# downloads and verifies it when needed). Same source, same bytes: no paths, no
# build id, no version control data.
set -eu
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}" GOFLAGS=-mod=readonly
cd "$(dirname "$0")"
out=$PWD/net/tunnel-guard/src/libexec/tunnelguard
mkdir -p "$out"
for name in pqpsk pqproton pqsurf; do
	(cd "helpers/$name" && CGO_ENABLED=0 GOOS=freebsd GOARCH="${GOARCH:-amd64}" \
		go build -trimpath -buildvcs=false -ldflags '-s -w -buildid=' -o "$out/$name" .)
	chmod 755 "$out/$name"
done
(cd "$out" && sha256sum pqpsk pqproton pqsurf)
