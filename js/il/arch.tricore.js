// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * TriCore rules (see arch.js).
 *
 * The flags are the upper bits of PSW, each one is a register of its own (see statusbits.js).
 * The formulas mirror the ones of the rizin lifter (librz/arch/isa/tricore/tricore_il.c).
 */

import statusBits from './statusbits.js';

const PSW = 'PSW';

// name of the flag => bit of PSW: carry, overflow, sticky overflow, advanced overflow, sticky
// advanced overflow and FPU inexact (the FPU uses also the others, with other meanings)
const FLAGS = { C: 31, V: 30, SV: 29, AV: 28, SAV: 27, FX: 26 };

// registers which control the CPU: the status and the interrupts
const SYSTEM = [PSW, 'ICR', 'BIV', 'BTV', 'ISP', 'SYSCON'];

export default function tricore(h) {
	const status = statusBits(h, PSW, FLAGS);
	const extend = x => ({ op: 'cast', bits: 64, x });

	// carry = bit 32 of (x + y + carry_in) (e_arith_carry)
	const CARRY = h.inv(h.isZero({
		op: 'logand',
		x: { op: 'shiftr', x: h.add(h.add(extend('$x'), extend('$y')), extend('$in')), y: { op: 'bitv', value: 32n } },
		y: { op: 'bitv', value: 1n },
	}));

	const flags = h.flags([{
		flag: 'carry_out',
		template: CARRY,
		value: (o, follow) => {
			const input = follow(o.in);
			if (!input || input.op !== 'bitv') {
				return null;
			} else if (input.value === 0n) {
				// the sum is smaller than its operands
				return h.ult(h.add(o.x, o.y), o.x);
			}
			// x + ~y + 1 => no borrow: x >= y
			return input.value === 1n && o.y.op === 'lognot' ? h.inv(h.ult(o.x, o.y.x)) : null;
		},
	}]);

	// ret restores the registers saved by call in the context of the caller (with PSW and
	// the list of the contexts), which is a detail of the calls: only its jump is needed.
	function effect(il) {
		if (il.op === 'seq' && h.writes(il).includes('new_PSW')) {
			return { op: 'seq', list: il.list.flatMap(e => (e.op === 'seq' ? e.list : [e])).filter(e => e.op === 'jmp' || (e.op === 'set' && e.name === 'PC')) };
		}
		return status.effect(il);
	}

	// EABI: the pointers are in a4-a7 and the integers in d4-d7 (a pair of them when they are
	// larger than 32 bits), which the calling conventions of rizin cannot describe.
	function parameters(args) {
		const used = { a: 4, d: 4 };
		let isKnown = true;
		return args.map(a => {
			if (!a.exact) {
				// found by the analysis in the code
				return a;
			}
			isKnown = isKnown && (a.is_pointer || a.bits > 0);
			const isPair = !a.is_pointer && a.bits > 32;
			const bank = a.is_pointer ? 'a' : 'd';
			const index = isPair ? (used.d + 1) & ~1 : used[bank];
			used[bank] = index + (isPair ? 2 : 1);
			return Object.assign({}, a, { reg: isKnown && !isPair && index < 8 ? bank + index : null });
		});
	}

	return {
		parameters,
		returned: (reg, isPointer) => (isPointer ? 'a2' : reg),
		registers: status.registers,
		entry: status.entry,
		system: name => SYSTEM.includes(name),
		effect,
		set: flags,
	};
}
