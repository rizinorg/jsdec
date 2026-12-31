// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * C166 rules (see arch.js).
 *
 * The rizin lifter (librz/arch/isa/c166/c166_il.c) has only the word registers, while
 * the ISA uses also the bytes of r0-r7 (rl0 and rh0 are the low and the high byte of r0):
 * movb rl4, x is lifted as r4 = (r4 & 0xff00) | x. Here r0-r7 are kept as their bytes:
 * a read of rN is APPEND(rhN, rlN), a write of a byte sets only that byte and a write of
 * the word sets both (see halves.js); the folding joins the bytes again where the word
 * is used.
 */

import registerHalves from './halves.js';

// rN => [rlN, rhN], for r0-r7
const HALVES = new Map([0, 1, 2, 3, 4, 5, 6, 7].map(n => ['r' + n, ['rl' + n, 'rh' + n]]));
const BYTE = 8;

export default function c166(h) {
	return registerHalves(h, HALVES, BYTE);
}
