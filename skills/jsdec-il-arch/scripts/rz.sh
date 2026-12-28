#!/bin/sh
# SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only
# Runs the uninstalled rizin (no rizinrc, no plugins) with the libraries of its build.
# usage: rz.sh [rizin arguments]   e.g. rz.sh -q -c "L <out>/jsdec-build/libcore_pdd.so; aa; s main; pdd" <binary>
# RIZIN_ROOT is the rizin checkout, built in rizin/build.
RIZIN=${RIZIN_ROOT:?set RIZIN_ROOT to the rizin checkout}
LD_LIBRARY_PATH=$(find "$RIZIN/build/librz" -name '*.so' -printf '%h\n' | sort -u | tr '\n' ':')
export LD_LIBRARY_PATH
exec "$RIZIN/build/binrz/rizin/rizin" -NN "$@"
