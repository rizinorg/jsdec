// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * MSP430 rules (see arch.js).
 *
 * The flags are bits of sr, each one is a register of its own (see statusbits.js); sr has
 * also the bits which control the CPU (the interrupts and the low power modes).
 * The formulas mirror the ones of the rizin lifter (librz/arch/isa/msp430/msp430_il_flags.h):
 * sub and cmp compute r = op1 + dst, where op1 = 1 + ~src.
 */

import statusBits from './statusbits.js';

const SR = 'sr';

// name of the flag => bit of sr: carry, zero, negative and overflow
const FLAGS = { c: 0, z: 1, n: 2, v: 8 };

export default function msp430(h) {
	const { msb, inv, and, or, xor, eq, slt, ult } = h;
	const status = statusBits(h, SR, FLAGS, 16);

	// carry of x + y = r (update_sr_c_flag_add)
	const carry = (x, y, r) => or(or(and(msb(x), msb(y)), and(inv(msb(r)), msb(x))), and(msb(y), inv(msb(r))));
	// overflow of x + y = r (update_sr_v_flag_add)
	const overflow = (x, y, r) => and(inv(xor(msb(x), msb(y))), xor(msb(r), msb(x)));

	// true when the bindings are r = op1 + dst with op1 = 1 + ~src (sub and cmp)
	const isSub = (o, follow) => {
		const r = follow(o.r);
		const op1 = follow(o.op1);
		return !!r && !!op1 && r.op === 'add' && h.equal(follow(r.x), op1) && h.equal(follow(r.y), follow(o.dst)) &&
			op1.op === 'add' && op1.x.op === 'bitv' && op1.x.value === 1n && op1.y.op === 'lognot' && h.equal(follow(op1.y.x), follow(o.src));
	};
	const isConst = (e, value) => !!e && e.op === 'bitv' && e.value === value;
	// the most negative number of the width of a constant (0x8000 or 0x80)
	const isMinimum = e => !!e && e.op === 'bitv' && !!e.bits && e.value === 1n << BigInt(e.bits - 1);

	const flags = h.flags([
		// c = carry (op1, dst, r) | src == 0 => src <=u dst
		{
			flag: 'c',
			template: or(carry('$op1', '$dst', '$r'), eq('$src', '$k')),
			value: (o, follow) => (isConst(o.k, 0n) && isSub(o, follow) ? { op: 'ule', x: o.src, y: o.dst } : null),
		},
		// c = carry (x, y, r) => r <u x
		{ flag: 'c', kind: 'add', template: carry('$x', '$y', '$r'), value: o => ult(o.r, o.x) },
		// v = overflow (op1, dst, r) | src == min => ((dst <s src) != msb (r)) | src == min
		{
			flag: 'v',
			template: or(overflow('$op1', '$dst', '$r'), eq('$src', '$k')),
			value: (o, follow) => (isMinimum(o.k) && isSub(o, follow) ? or(xor(slt(o.dst, o.src), msb(o.r)), eq(o.src, o.k)) : null),
		},
		// v = overflow (x, y, r) => (r <s x) != msb (y)
		{ flag: 'v', kind: 'add', template: overflow('$x', '$y', '$r'), value: o => xor(slt(o.r, o.x), msb(o.y)) },
		// z = (dst + 1 + ~src) == 0 => dst == src
		{
			flag: 'z',
			template: h.isZero('$r'),
			value: (o, follow) => {
				const r = follow(o.r);
				if (!r || r.op !== 'add') {
					return null;
				}
				const op1 = follow(r.x);
				if (!op1 || op1.op !== 'add' || !isConst(op1.x, 1n) || op1.y.op !== 'lognot') {
					return null;
				}
				return eq(r.y, op1.y.x);
			},
		},
	]);

	return {
		registers: status.registers,
		entry: status.entry,
		system: name => name === SR,
		effect: status.effect,
		set: flags,
	};
}
