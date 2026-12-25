// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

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

function c54x(h) {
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
		entry: [status.entry, modes.entry, { values: [{ name: 'sxm', x: { op: 'b1' } }] }],
		system: name => C54X_SYSTEM.has(name),
		effect: il => modes.effect(status.effect(widen(compilerMode(il)))),
		memory: { unit: 2, bits: 16 },
	};
}

export default function tms320(h, cpu) {
	switch (cpu) {
		case 'c54x':
			return c54x(h);
		default:
			return {};
	}
}
