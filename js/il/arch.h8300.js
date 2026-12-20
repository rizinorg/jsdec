// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * H8/300 rules (see arch.js).
 *
 * The rizin lifter (librz/arch/isa/h8300/h8300_il.c) has only the halves of the 32 bits
 * registers of the H8/300H (er0 is e0:r0): they are rebuilt by pairs.js.
 * The flags are bits of ccr, each one is a register of its own (see statusbits.js); ccr
 * has also the interrupt masks.
 */

import registerPairs from './pairs.js';
import statusBits from './statusbits.js';

const CCR = 'ccr';

// name of the flag => bit of ccr: carry, overflow, zero, negative and half carry
const FLAGS = { cf: 0, vf: 1, zf: 2, nf: 3, hf: 5 };

const PAIRS = Object.fromEntries([0, 1, 2, 3, 4, 5, 6, 7].map(n => ['er' + n, ['r' + n, 'e' + n]]));

export default function h8300(h) {
	const pairs = registerPairs(h, PAIRS, 16);
	const status = statusBits(h, CCR, FLAGS, 8);
	return {
		registers: pairs.registers.concat(status.registers),
		pair: pairs.pair,
		entry: status.entry,
		system: name => name === CCR,
		effect: il => status.effect(pairs.effect(il)),
	};
}
