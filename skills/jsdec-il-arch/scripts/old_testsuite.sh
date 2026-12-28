#!/bin/sh
# SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only
# Runs the testsuite of the old decompiler (js/old) with the standalone binary of build.sh.
# JSDEC_TEST is a clone of https://github.com/rizinorg/jsdec-test.
# usage: old_testsuite.sh <out-dir>
OUT=${1:?usage: old_testsuite.sh <out-dir>}
TESTS=${JSDEC_TEST:?set JSDEC_TEST to a clone of https://github.com/rizinorg/jsdec-test}
BIN="$OUT/jsdec-sa/jsdec-standalone"
pass=0
fail=0
cd "$TESTS" || exit 1
for j in tests/*.json; do
	e=${j%.json}
	if "$BIN" "$j" 2>&1 | diff -q "$e.output.txt" - >/dev/null; then
		pass=$((pass + 1))
	else
		fail=$((fail + 1))
		echo "FAIL $e"
	fi
done
echo "old testsuite pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
