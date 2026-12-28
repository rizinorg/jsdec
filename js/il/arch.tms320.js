// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * TMS320 rules (see arch.js), selected by asm.cpu.
 *
 * C54x: the data memory is word addressed (16 bits words with 16 bits addresses), while
 * the RzIL addresses count bytes (librz/arch/isa/tms320/c55_ir.c multiplies each data
 * address by 2). The flags of st0 (tc, c, ova, ovb) are registers of their own (see
 * statusbits.js); st1 and pmst control the CPU.
 * The direct addressing (@dma) is relative to sp in compiler mode (st1.CPL = 1) and to
 * the page dp otherwise: the code of the C compiler always runs in compiler mode, so CPL
 * is assumed to be set. The sign-extension mode (st1.SXM) is set by the C runtime, and
 * the compiler changes it before the instructions whose result depends on it, so it is
 * assumed to be set at the start of the functions.
 * The accumulators a and b have 40 bits, but the C compiler keeps in them the sign
 * extension of its values (long has 32 bits): they become 64 bits registers with the
 * sign extension of their 40 bits value, so their values need no masks.
 *
 * C55x: the data memory is word addressed too (16 bits words with 23 bits addresses, held
 * by the 23 bits registers xar0-xar7). The flags of st0_55 (tc1, tc2, carry, acov0-3) are
 * registers of their own; st1_55-st3_55 control the CPU. The accumulators ac0-ac3 have
 * 40 bits and the extended auxiliary registers 23 bits: both keep the values of the C
 * types (long has 32 bits, the pointers 23 bits), so they become 64 and 32 bits registers.
 * The C compiler runs in control mode (st2_55.ARMS = 1), where some modifiers of the
 * indirect addressing are *ARn(short(#k)): ARMS is assumed to be set at the start of the
 * functions.
 * These modes are the ones of the C compiler only when jsdec.il.tms320.compiler.mode is
 * true: when false (i.e. code written in assembly), the direct addressing keeps the check
 * of CPL, and SXM and ARMS are unknown at the start of the functions.
 * The calling convention of the TI compiler cannot be described by the ones of rizin:
 * the pointers are in xar0-xar4, the 16 bits values in t0, t1, then ar0-ar4 (the ones of
 * the pointers come first), the 32 bits ones in ac0-ac2; the result is in t0, ac0 when it
 * has 32 bits and xar0 when it is a pointer.
 */

import statusBits from './statusbits.js';

// name of the flag => bit of st0
const C54X_FLAGS = { ovb: 9, ova: 10, c: 11, tc: 12 };
// the modes of st1 which the RzIL never reads (the others control the CPU, or are the
// fields asm and cpl)
const C54X_MODES = { cmpt: 5, frct: 6, c16: 7, sxm: 8, ovm: 9, braf: 15 };
const C54X_SYSTEM = new Set(['st0', 'st1', 'pmst', 'imr', 'ifr', 'xpc']);
// st1.CPL
const C54X_CPL = 0x4000n;
const C54X_ACCUMULATOR_BITS = 40;
const C54X_ACCUMULATORS = ['a', 'b'];

function c54x(h, compiler) {
	const status = statusBits(h, 'st0', C54X_FLAGS, 16);
	const modes = statusBits(h, 'st1', C54X_MODES, 16);

	// st1 & 0x4000 != 0
	const isCompilerMode = e => !!e && e.op === 'inv' && !!e.x && e.x.op === 'is_zero' && !!e.x.x && e.x.x.op === 'logand' &&
		e.x.x.x.op === 'var' && e.x.x.x.name === 'st1' && e.x.x.y.op === 'bitv' && e.x.x.y.value === C54X_CPL;

	// the direct addressing in compiler mode: (CPL ? sp + off : dp | off) => sp + off
	function compilerMode(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(compilerMode);
		} else if (e.op === 'ite' && isCompilerMode(e.cond)) {
			return compilerMode(e.x);
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : compilerMode(e[k]);
		});
		return n;
	}

	// the 40 bits values (the accumulators) => the sign extension of them to 64 bits
	const sign = 1n << BigInt(C54X_ACCUMULATOR_BITS - 1);
	function widen(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(widen);
		} else if (e.op === 'bitv' && e.bits === C54X_ACCUMULATOR_BITS) {
			return h.bitv(BigInt.asUintN(64, (e.value ^ sign) - sign), 64);
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : widen(e[k]);
		});
		if (n.op === 'cast' && n.bits === C54X_ACCUMULATOR_BITS) {
			n.bits = 64;
		}
		return n;
	}

	return {
		registers: status.registers.concat(modes.registers, C54X_ACCUMULATORS.map(name => ({ name, bits: 64 }))),
		entry: compiler ? [status.entry, modes.entry, { values: [{ name: 'sxm', x: { op: 'b1' } }] }] : [status.entry, modes.entry],
		system: name => C54X_SYSTEM.has(name),
		effect: il => modes.effect(status.effect(widen(compiler ? compilerMode(il) : il))),
		memory: { unit: 2, bits: 16 },
	};
}

// name of the flag => bit of st0_55
const C55X_FLAGS = { acov2: 15, acov3: 14, tc1: 13, tc2: 12, carry: 11, acov0: 10, acov1: 9 };
// the mode of st2_55 which selects the indirect addressing modes *ARn(short(#k))
const C55X_MODES = { arms: 15 };
const C55X_SYSTEM = new Set(['st0_55', 'st1_55', 'st2_55', 'st3_55', 'ier0', 'ier1', 'ifr0', 'ifr1', 'ivpd', 'ivph', 'dbier0', 'dbier1']);
const C55X_ACCUMULATORS = ['ac0', 'ac1', 'ac2', 'ac3'];
const C55X_POINTERS = ['xar0', 'xar1', 'xar2', 'xar3', 'xar4', 'xar5', 'xar6', 'xar7', 'xcdp'];
// registers of the arguments: the pointers and the 16 bits values after t0 and t1 share
// the auxiliary registers (arN is the low half of xarN)
const C55X_AUXILIARY = 5;
const C55X_DATA = ['t0', 't1'];
const C55X_LONGS = ['ac0', 'ac1', 'ac2'];
// registers which are not saved by a call
const C55X_CLOBBERS = C55X_ACCUMULATORS.concat(C55X_DATA, [0, 1, 2, 3, 4].flatMap(i => ['ar' + i, 'xar' + i]));

/**
 * Turns the values of a width into the ones of a larger width, with their sign extension
 * (or zero extension) and the casts to the width into casts to the larger one.
 */
function widener(h, from, to, signed) {
	const sign = 1n << BigInt(from - 1);
	const value = v => (signed ? BigInt.asUintN(to, (v ^ sign) - sign) : v);
	const widen = e => {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(widen);
		} else if (e.op === 'bitv' && e.bits === from) {
			return h.bitv(value(e.value), to);
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : widen(e[k]);
		});
		if (n.op === 'cast' && n.bits === from) {
			n.bits = to;
		}
		return n;
	};
	return widen;
}

function c55x(h, compiler) {
	const status = statusBits(h, 'st0_55', C55X_FLAGS, 16);
	const modes = statusBits(h, 'st2_55', C55X_MODES, 16);
	const accumulators = widener(h, 40, 64, true);
	const widenPointers = widener(h, 23, 32, false);
	const isPointer = e => !!e && e.op === 'var' && C55X_POINTERS.includes(e.name);
	// the byte address of a pointer register, truncated to 24 bits, is the register itself
	// once it is wider (i.e. amar *ar3, xar0)
	function pointers(e) {
		const w = widenPointers(e);
		const visit = n => {
			if (!n || typeof n !== 'object') {
				return n;
			} else if (Array.isArray(n)) {
				return n.map(visit);
			} else if (n.op === 'set' && C55X_POINTERS.includes(n.name) && n.x && n.x.op === 'cast' && n.x.bits === 32 &&
				n.x.x && n.x.x.op === 'cast' && n.x.x.bits === 24 && (!n.x.x.fill || n.x.x.fill.op === 'b0') && isPointer(n.x.x.x)) {
				return Object.assign({}, n, { x: n.x.x.x });
			}
			const c = {};
			Object.keys(n).forEach(k => {
				c[k] = k === 'op' ? n[k] : visit(n[k]);
			});
			return c;
		};
		return visit(w);
	}

	/**
	 * The register of each argument: { regs: [name] }, or null when it is not known (i.e.
	 * on the stack, which is not described here).
	 */
	function place(args) {
		let auxiliary = 0;
		let data = 0;
		let longs = 0;
		let isKnown = true;
		return args.map(a => {
			const bits = a.is_pointer ? 23 : a.size;
			isKnown = isKnown && bits > 0;
			let reg = null;
			if (!isKnown) {
				return null;
			} else if (a.is_pointer) {
				reg = auxiliary < C55X_AUXILIARY ? 'xar' + auxiliary++ : null;
			} else if (bits <= 16) {
				reg = data < C55X_DATA.length ? C55X_DATA[data++] : auxiliary < C55X_AUXILIARY ? 'ar' + auxiliary++ : null;
			} else if (bits <= 40) {
				reg = longs < C55X_LONGS.length ? C55X_LONGS[longs++] : null;
			}
			isKnown = !!reg;
			return reg ? { regs: [reg] } : null;
		});
	}

	function parameters(args) {
		if (!args.every(a => a.exact)) {
			// found by the analysis in the code
			return args;
		}
		const places = place(args);
		return args.map((a, i) => Object.assign({}, a, { reg: places[i] ? places[i].regs[0] : null }));
	}

	// the register of the result of a function
	const result = (isPointer, bits) => (isPointer ? 'xar0' : bits > 16 ? 'ac0' : 't0');

	function call(info, isSet) {
		const names = C55X_DATA.concat([0, 1, 2, 3, 4].map(i => 'xar' + i), C55X_LONGS);
		const others = args => names.filter(isSet).filter(r => !args.some(a => a.regs && a.regs.includes(r)));
		if (info && info.exact) {
			const places = place(info.args);
			const unknown = places.indexOf(null);
			const args = unknown < 0 ? places : places.slice(0, unknown);
			const { ret } = info;
			return {
				args,
				hidden: unknown < 0 ? [] : others(args),
				variadic: null,
				result: ret.is_void ? [] : ret.bits > 0 || ret.is_pointer ? [result(ret.is_pointer, ret.bits)] : ['t0', 'ac0', 'xar0'],
			};
		}
		// registers read by the callee, which are arguments when the caller sets them
		const args = info && info.nargs > 0 ? info.args.filter(a => a.reg && isSet(a.reg)).map(a => ({ regs: [a.reg] })) : [];
		return { args, hidden: others(args), variadic: null, result: ['t0', 'ac0', 'xar0'] };
	}

	return {
		registers: status.registers.concat(modes.registers, C55X_ACCUMULATORS.map(name => ({ name, bits: 64 })), C55X_POINTERS.map(name => ({ name, bits: 32 }))),
		entry: compiler ? [status.entry, modes.entry, { values: [{ name: 'arms', x: { op: 'b1' } }] }] : [status.entry, modes.entry],
		system: name => C55X_SYSTEM.has(name),
		effect: il => modes.effect(status.effect(pointers(accumulators(il)))),
		memory: { unit: 2, bits: 32 },
		parameters,
		call,
		clobbers: C55X_CLOBBERS,
		returned: (reg, isPointer, bits) => (isPointer || bits ? result(isPointer, bits) : reg),
	};
}

/**
 * @param {string} cpu - asm.cpu
 * @param {boolean} compiler - jsdec.il.tms320.compiler.mode: the modes of the C compiler are set
 */
export default function tms320(h, cpu, compiler) {
	switch (cpu) {
		case 'c54x':
			return c54x(h, compiler);
		case 'c55x':
			return c55x(h, compiler);
		default:
			return {};
	}
}
