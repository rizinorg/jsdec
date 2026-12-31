// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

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

// registers with the arguments of a call, four for the integers and four for the pointers
const ARGS = ['d4', 'd5', 'd6', 'd7', 'a4', 'a5', 'a6', 'a7'];

// the segment 0xF of the addresses is the one of the peripherals (their special function registers)
const PERIPHERALS = [[0xf0000000, 0xffffffff]];

// registers which are not saved by a call (the lower context)
const CLOBBERS = ['d0', 'd1', 'd2', 'd3', 'a2', 'a3'].concat(ARGS);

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

	/**
	 * EABI: the pointers are in a4-a7, the integers (and the floats) in d4-d7, a pair of them
	 * when they are larger than 32 bits, and the others on the stack. The calling conventions
	 * of rizin cannot describe it. Returns for each argument { regs: [low, high?] }, { stack },
	 * or null when its place is unknown.
	 */
	function place(args) {
		const used = { a: 4, d: 4 };
		let stack = 0;
		// a pair starts from an even register: what uses the skipped one is not known
		let isSkipped = false;
		let isKnown = true;
		const next = bank => {
			if (used[bank] < 8) {
				return { regs: [bank + used[bank]++] };
			}
			stack += 4;
			return { stack: stack - 4 };
		};
		return args.map(a => {
			const bits = a.is_pointer ? 32 : a.size;
			isKnown = isKnown && bits > 0 && bits <= 64;
			if (!isKnown) {
				return null;
			} else if (a.is_pointer) {
				return next('a');
			} else if (bits <= 32) {
				return isSkipped ? null : next('d');
			}
			const first = (used.d + 1) & ~1;
			isSkipped = isSkipped || first !== used.d;
			isKnown = first < 8;
			used.d = first + 2;
			return isKnown ? { regs: ['d' + first, 'd' + (first + 1)] } : null;
		});
	}

	function parameters(args) {
		if (!args.every(a => a.exact)) {
			// found by the analysis in the code
			return args;
		}
		const places = place(args);
		return args.map((a, i) => {
			const regs = (a.bits > 0 && places[i] && places[i].regs) || [];
			return Object.assign({}, a, { reg: regs.length === 1 ? regs[0] : null });
		});
	}

	// e4 => [d4, d5]
	function pair(name) {
		const e = /^e(\d+)$/.exec(name);
		return e ? ['d' + e[1], 'd' + (Number(e[1]) + 1)] : null;
	}

	/**
	 * The arguments of a call and the registers with its result.
	 */
	function call(info, isSet) {
		const set = ARGS.filter(isSet);
		const others = args => set.filter(r => !args.some(a => a.regs && a.regs.includes(r)));
		// registers which can have the result, the first one which is used has it
		const result = ['d2', 'a2'];
		if (info && info.exact) {
			const places = place(info.args);
			const unknown = places.indexOf(null);
			const args = unknown < 0 ? places : places.slice(0, unknown);
			const { ret } = info;
			return {
				args,
				hidden: unknown < 0 ? [] : others(args),
				// the variable arguments are always on the stack, after the others
				variadic: info.variadic && unknown < 0 ? args.filter(a => a.stack !== undefined).length * 4 : null,
				result: ret.is_void ? [] : ret.is_pointer ? ['a2'] : ret.bits > 32 && ret.bits <= 64 ? ['e2'] : ret.bits > 0 && ret.bits <= 32 ? ['d2'] : result,
			};
		}
		let args = [];
		if (info && info.nargs > 0) {
			// registers read by the callee, which are arguments up to the last one set by the caller
			args = info.args.filter(a => a.reg).map(a => ({ regs: pair(a.reg) || [a.reg] }));
			while (args.length && !args[args.length - 1].regs.some(isSet)) {
				args.pop();
			}
		} else {
			const isArgument = (r, i) => ARGS.slice(i & ~3, i + 1).every(isSet);
			args = ARGS.filter(isArgument).map(r => ({ regs: [r] }));
		}
		return { args, hidden: others(args), variadic: null, result };
	}

	return {
		parameters,
		call,
		pair,
		clobbers: CLOBBERS,
		returned: (reg, isPointer) => (isPointer ? 'a2' : reg),
		registers: status.registers,
		entry: status.entry,
		system: name => SYSTEM.includes(name),
		volatile: PERIPHERALS,
		effect,
		set: flags,
	};
}
