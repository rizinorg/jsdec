// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * ARM (32 bits) rules (see arch.js): the formulas mirror the ones of the
 * rizin lifter (librz/arch/isa/arm/arm_il_common.inc), which are shared with
 * AArch64. The carry of a subtraction is already a comparison (ule),
 * the one of an addition is handled by widths.js.
 */

/**
 * Flag formulas of arm_il_common.inc.
 */
export function formulas(h) {
	const { msb, inv, and, xor, slt } = h;
	return [
		// vf = (x <s y) != msb (r) (sub_overflow)
		{ flag: 'vf', kind: 'sub', template: and(xor(msb('$x'), msb('$y')), xor(msb('$x'), msb('$r'))), value: o => xor(slt(o.x, o.y), msb(o.r)) },
		// vf = (r <s x) != msb (y) (add_overflow)
		{ flag: 'vf', kind: 'add', template: and(inv(xor(msb('$x'), msb('$y'))), xor(msb('$x'), msb('$r'))), value: o => xor(slt(o.r, o.x), msb(o.y)) },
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
