#!/bin/sh
# SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only
# Builds jsdec against the uninstalled rizin build: the rizin plugin (<out>/jsdec-build/libcore_pdd.so),
# the standalone binary of the old testsuite (<out>/jsdec-sa/jsdec-standalone) and a venv with
# jsonschema for tools/mlil_check.py (<out>/venv). Reruns only ninja when they already exist.
# usage: build.sh <out-dir>
set -e
OUT=${1:?usage: build.sh <out-dir>}
# JSDEC_ROOT and RIZIN_ROOT are the checkouts of jsdec and rizin (built in rizin/build).
JSDEC=${JSDEC_ROOT:?set JSDEC_ROOT to the jsdec checkout}
RIZIN=${RIZIN_ROOT:?set RIZIN_ROOT to the rizin checkout}
mkdir -p "$OUT"
if [ ! -f "$OUT/jsdec-build/build.ninja" ]; then
	PKG_CONFIG_PATH="$RIZIN/build/meson-uninstalled" meson setup "$OUT/jsdec-build" "$JSDEC" -Drizin_plugdir="$OUT/plugdir" >/dev/null
fi
ninja -C "$OUT/jsdec-build" | tail -1
if [ ! -f "$OUT/jsdec-sa/build.ninja" ]; then
	meson setup "$OUT/jsdec-sa" "$JSDEC" -Dbuild_type=standalone >/dev/null
fi
ninja -C "$OUT/jsdec-sa" | tail -1
if [ ! -x "$OUT/venv/bin/python" ]; then
	python3 -m venv "$OUT/venv"
	"$OUT/venv/bin/pip" -q install jsonschema
fi
echo "plugin: $OUT/jsdec-build/libcore_pdd.so"
