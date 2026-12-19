// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * ARM (32 bits) rules (see arch.js): the formulas mirror the ones of the
 * rizin lifter (librz/arch/isa/arm/arm_il_common.inc), which are shared with
 * AArch64. The carry of a subtraction is already a comparison (ule).
 */

/**
 * Flag formulas of arm_il_common.inc.
 */
export function formulas(h) {
	const { msb, inv, and, xor, add, ult, slt } = h;
	const b0 = { op: 'b0' };
	// add_carry (a, b, false, bits) = msb ((bits + 1)a + (bits + 1)b)
	const addCarry = msb(add({ op: 'cast', bits: '$n', fill: b0, x: '$x' }, { op: 'cast', bits: '$n', fill: b0, x: '$y' }));
	return [
		// vf = (x <s y) != msb (r) (sub_overflow)
		{ flag: 'vf', kind: 'sub', template: and(xor(msb('$x'), msb('$y')), xor(msb('$x'), msb('$r'))), value: o => xor(slt(o.x, o.y), msb(o.r)) },
		// vf = (r <s x) != msb (y) (add_overflow)
		{ flag: 'vf', kind: 'add', template: and(inv(xor(msb('$x'), msb('$y'))), xor(msb('$x'), msb('$r'))), value: o => xor(slt(o.r, o.x), msb(o.y)) },
		// cf = (x + y) <u x (add_carry without carry in)
		{ flag: 'cf', template: addCarry, value: o => ult(add(o.x, o.y), o.x) },
		// zf = (a - b) == 0 => a == b
		{
			flag: 'zf',
			template: h.isZero('$r'),
			value: (o, follow) => {
				const r = follow(o.r);
				return r && r.op === 'sub' && h.isSimple(r.x) && h.isSimple(r.y) ? h.eq(r.x, r.y) : null;
			},
		},
	];
}

export default function arm(h) {
	return { set: h.flags(formulas(h)) };
}
