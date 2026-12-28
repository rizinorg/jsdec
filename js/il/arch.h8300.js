// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * H8/300 rules (see arch.js).
 *
 * The rizin lifter (librz/arch/isa/h8300/h8300_il.c) has only the halves of the 32 bits
 * registers of the H8/300H (er0 is e0:r0): they are rebuilt by pairs.js.
 * The flags are bits of ccr, each one is a register of its own (see statusbits.js); ccr
 * has also the interrupt masks. The formulas mirror the ones of the lifter (ccr_add and
 * ccr_sub).
 */

import registerPairs from './pairs.js';
import statusBits from './statusbits.js';

const CCR = 'ccr';

// name of the flag => bit of ccr: carry, overflow, zero, negative and half carry
const FLAGS = { cf: 0, vf: 1, zf: 2, nf: 3, hf: 5 };

const PAIRS = Object.fromEntries([0, 1, 2, 3, 4, 5, 6, 7].map(n => ['er' + n, ['r' + n, 'e' + n]]));

export default function h8300(h) {
	const { msb, xor, slt, and, inv } = h;
	// a register, a number or a part of a register (i.e. r3l)
	const simple = e => h.isSimple(e) || (e.op === 'cast' && h.isSimple(e.x));
	const pairs = registerPairs(h, PAIRS, 16);
	const status = statusBits(h, CCR, FLAGS, 8);
	const flags = h.flags([
		// vf = (msb (x) != msb (y)) && (msb (x) != msb (r)) => (x <s y) != msb (r)
		{ flag: 'vf', kind: 'sub', template: and(xor(msb('$x'), msb('$y')), xor(msb('$x'), msb('$r'))), value: o => xor(slt(o.x, o.y), msb(o.r)) },
		// vf = (msb (x) == msb (y)) && (msb (x) != msb (r)) => (r <s x) != msb (y)
		{ flag: 'vf', kind: 'add', template: and(inv(xor(msb('$x'), msb('$y'))), xor(msb('$x'), msb('$r'))), value: o => xor(slt(o.r, o.x), msb(o.y)) },
		// zf = (x - y) == 0 => x == y
		{
			flag: 'zf',
			template: h.isZero('$r'),
			value: (o, follow) => {
				const r = follow(o.r);
				return r && r.op === 'sub' && simple(r.x) && simple(r.y) ? h.eq(r.x, r.y) : null;
			},
		},
	]);
	return {
		registers: pairs.registers.concat(status.registers),
		pair: pairs.pair,
		entry: status.entry,
		system: name => name === CCR,
		effect: il => status.effect(pairs.effect(il)),
		set: flags,
	};
}
