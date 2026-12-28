// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * V850 rules (see arch.js).
 *
 * The flags are bits of PSW, each one is a register of its own (see statusbits.js).
 * The formulas mirror the ones of the rizin lifter (librz/arch/isa/v850/v850_il.c).
 */

import statusBits from './statusbits.js';

const PSW = 'PSW';

// name of the flag => bit of PSW
const FLAGS = { z: 0, s: 1, ov: 2, cy: 3, sat: 4 };

const isFalse = e => !!e && e.op === 'b0';

/**
 * The rules of the architectures with the PSW of the V850 (i.e. V810 too).
 * @param {Object} h - the helpers of arch.js
 * @param {Object} bits - { name of the flag: its bit in PSW }
 * @returns {Object} the rules (see arch.js)
 */
export function pswRules(h, bits) {
	const { msb, xor, slt } = h;
	const status = statusBits(h, PSW, bits);

	const ZERO = { op: 'bitv', value: 0n };
	const xorOf = (x, y) => ({ op: 'logxor', x, y });
	const flags = h.flags([
		// ov = (x <s y) != msb (r) (sub_overflow)
		{ flag: 'ov', kind: 'sub', template: msb({ op: 'logand', x: xorOf('$x', '$y'), y: xorOf('$x', '$r') }), value: o => xor(slt(o.x, o.y), msb(o.r)) },
		// ov = (r <s x) != msb (y) (add_overflow)
		{ flag: 'ov', kind: 'add', template: msb({ op: 'logand', x: xorOf('$x', '$r'), y: xorOf('$y', '$r') }), value: o => xor(slt(o.r, o.x), msb(o.y)) },
		// s = r <s 0
		{ flag: 's', template: h.and({ op: 'sle', x: '$r', y: ZERO }, h.inv({ op: 'eq', x: '$r', y: ZERO })), value: o => msb(o.r) },
		// z = (a - b) == 0 => a == b
		{
			flag: 'z',
			template: h.isZero('$r'),
			value: (o, follow) => {
				const r = follow(o.r);
				return r && r.op === 'sub' && h.isSimple(r.x) && h.isSimple(r.y) ? h.eq(r.x, r.y) : null;
			},
		},
	]);

	return {
		registers: status.registers,
		entry: status.entry,
		system: name => name === PSW,
		effect: status.effect,
		set: (e, follow) => (isFalse(e.x) ? null : flags(e, follow)),
	};
}

export default function v850(h) {
	return pswRules(h, FLAGS);
}
