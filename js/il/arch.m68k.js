// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Motorola 68000 rules (see arch.js).
 *
 * The flags are the lower bits of sr, each one is a register of its own (see statusbits.js).
 * The formulas mirror the ones of the rizin lifter (librz/arch/isa/m68k/m68k_il_helpers.c).
 */

import statusBits from './statusbits.js';

const SR = 'sr';

// name of the flag => bit of sr: carry, overflow, zero, negative and extend
const FLAGS = { cf: 0, vf: 1, zf: 2, nf: 3, xf: 4 };

// registers which control the CPU: the status, the stack pointers, the cache and the MMU
const SYSTEM = [SR, 'sfc', 'dfc', 'vbr', 'cacr', 'caar', 'usp', 'msp', 'isp', 'tc', 'itt0', 'itt1', 'dtt0', 'dtt1', 'mmusr', 'urp', 'srp', 'tt0', 'tt1', 'crp'];

export default function m68k(h) {
	const { msb, xor, slt } = h;
	const status = statusBits(h, SR, FLAGS, 16);

	// the signs are compared as numbers of 1 bit
	const sign = x => ({ op: 'ite', cond: msb(x), x: { op: 'bitv', value: 1n }, y: { op: 'bitv', value: 0n } });
	const sameSign = (x, y) => h.eq(sign(x), sign(y));
	const diffSign = (x, y) => h.inv(sameSign(x, y));
	const flags = h.flags([
		// vf = (x <s y) != msb (r) (m68k_sub_overflow)
		{ flag: 'vf', kind: 'sub', template: h.and(diffSign('$x', '$y'), diffSign('$x', '$r')), value: o => xor(slt(o.x, o.y), msb(o.r)) },
		// vf = (r <s x) != msb (y) (m68k_add_overflow)
		{ flag: 'vf', kind: 'add', template: h.and(sameSign('$x', '$y'), diffSign('$x', '$r')), value: o => xor(slt(o.r, o.x), msb(o.y)) },
		// zf = (a - b) == 0 => a == b
		{
			flag: 'zf',
			template: h.isZero('$r'),
			value: (o, follow) => {
				const cast = o.r.op === 'cast' ? o.r : null;
				const r = follow(cast ? cast.x : o.r);
				if (!r || r.op !== 'sub' || !h.isSimple(r.x) || !h.isSimple(r.y)) {
					return null;
				}
				if (cast) {
					const cut = x => ({ op: 'cast', bits: cast.bits, fill: { op: 'b0' }, x });
					return h.eq(cut(r.x), cut(r.y));
				}
				return h.eq(r.x, r.y);
			},
		},
	]);

	return {
		registers: status.registers,
		entry: status.entry,
		system: name => SYSTEM.includes(name),
		effect: status.effect,
		set: flags,
	};
}
