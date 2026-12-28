// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * MIPS rules (see arch.js).
 *
 * The calling conventions are the ones of the ABI of the file (analysis.cc, which rizin
 * takes from the flags of the ELF):
 *  - o32: the arguments are in slots of 32 bits, the first four in a0-a3 and the others on
 *    the stack after the space where the callee can save a0-a3; one of 64 bits starts from
 *    an even slot and uses two of them, as the result in v0 and v1 (the word at the lower
 *    address is in the first register).
 *  - o64: the same with slots of 64 bits, which are a register each.
 *  - n32 and n64: eight registers for the arguments, a0-a3 and t0-t3 (a4-a7 of the ABI,
 *    t0-t3 in the register profile of rizin), and no space for them on the stack.
 *  - p32 (nanoMIPS): eight registers for the arguments, a0-a7, and no space for them on the
 *    stack; the result is in a0. How a 64 bits argument uses the registers is not known
 *    here, so a function with one of them has the arguments up to it.
 * The floating point arguments are in the fpu registers, which are not known here: a
 * function with one of them has the arguments up to it.
 *
 * gp points to the small data and to the GOT. Each function computes it from its own address
 * in t9 (or from ra, after a bal) and restores it from the stack after a call, but its value
 * is always the one of the file (analysis.gp), which rizin finds in the symbol _gp or in
 * the .reginfo section (in an object, rizin defines a GOT and gp for it): its reads are that
 * address, and the accesses to the GOT become loads of constant addresses.
 * A function may instead keep gp in another register (i.e. s0 with clang), which it computes
 * from t9: at the start of a function, which is called through t9 by the ABI, t9 is the
 * address of the function (with the ISA bit of microMIPS), so that register is gp too.
 * Code which is not position independent may call a function without t9: then
 * jsdec.il.mips.t9.entry is false, and t9 is unknown at the start of the functions.
 *
 * In microMIPS the bit 0 of a code address in a register is the ISA bit (the return
 * addresses and the function pointers have it set), which a jump to a register clears (x & ~1
 * in the RzIL): a constant address is folded without it, and the target of a call through an
 * unknown value (i.e. a pointer loaded from the GOT) is the value itself.
 */

// registers which are not saved by a call, other than the arguments, the result and ra
const CLOBBERS = ['at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6', 't7', 't8', 't9', 'hi', 'lo'];

// the same for nanoMIPS, whose register profile has the names of its ABI (no v0, v1, t6, t7)
const NANOMIPS_CLOBBERS = ['at', 't4', 't5', 'a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7', 't0', 't1', 't2', 't3', 't8', 't9', 'hi', 'lo'];

// the registers of the 64 bits values of o32: the result and the arguments in a0-a3
const PAIRS = [
	['v0', 'v1'],
	['a0', 'a1'],
	['a2', 'a3'],
];

const FLOATING = /\b(float|double)\b/;

/**
 * The address where a jump of microMIPS to x & ~1 goes, when x is not a constant: x without
 * the clearing of its ISA bit.
 */
function isaTarget(e, bits) {
	const isaMask = ((1n << BigInt(bits)) - 1n) & ~1n;
	const isMask = y => !!y && y.op === 'bitv' && y.value === isaMask;
	return e.op === 'logand' && isMask(e.y) && e.x.op !== 'bitv' ? e.x : e;
}

export default function mips(h, bits, cc, bigEndian, gp, isMicro, t9Entry) {
	// the registers of the arguments, the stack offset of the slot after them and the size of a slot
	const conventions = {
		o32: { regs: ['a0', 'a1', 'a2', 'a3'], stack: 16, slot: 4 },
		o64: { regs: ['a0', 'a1', 'a2', 'a3'], stack: 32, slot: 8 },
		n32: { regs: ['a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3'], stack: 0, slot: 8 },
		n64: { regs: ['a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3'], stack: 0, slot: 8 },
		p32: { regs: ['a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7'], stack: 0, slot: 4, result: 'a0', clobbers: NANOMIPS_CLOBBERS, isWideUnknown: true },
	};
	const convention = conventions[cc] || (bits === 32 ? conventions.o32 : conventions.n64);
	// the 64 bits values are in a pair of registers only when they have 32 bits
	const isPaired = bits === 32 && convention.slot === 4 && !convention.isWideUnknown;
	const pairName = regs => regs.join('_');
	// [low, high]: the first register has the word at the lower address
	const ordered = regs => (bigEndian ? [regs[1], regs[0]] : regs);

	/**
	 * Place of each argument: { regs: [low, high?] }, { stack } or null when it is unknown
	 * (and the ones after it).
	 */
	function place(args) {
		const { regs } = convention;
		let slot = 0;
		let isKnown = true;
		return args.map(a => {
			const size = a.is_pointer ? bits : a.size;
			isKnown = isKnown && size > 0 && size <= 64 && !FLOATING.test(a.before || '') && !(convention.isWideUnknown && size > bits);
			if (!isKnown) {
				return null;
			} else if (isPaired && size > 32) {
				slot = (slot + 1) & ~1;
				if (slot + 2 > regs.length) {
					// on the stack, in two slots
					isKnown = false;
					return null;
				}
				slot += 2;
				return { regs: ordered([regs[slot - 2], regs[slot - 1]]) };
			} else if (slot < regs.length) {
				return { regs: [regs[slot++]] };
			}
			const offset = convention.stack + (slot++ - regs.length) * convention.slot;
			return { stack: offset };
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

	/**
	 * The arguments of a call and the registers with its result.
	 */
	function call(info, isSet) {
		const { regs } = convention;
		const others = args => regs.filter(isSet).filter(r => !args.some(a => a.regs && a.regs.includes(r)));
		if (!info || !info.exact) {
			// the registers of the calling convention, which are enough without the pairs
			return null;
		}
		const places = place(info.args);
		const unknown = places.indexOf(null);
		const args = unknown < 0 ? places : places.slice(0, unknown);
		if (info.variadic && unknown < 0) {
			// the variable arguments follow the others, in the registers which the caller sets
			const used = args.reduce((n, p) => (p.regs ? regs.indexOf(p.regs[p.regs.length - 1]) + 1 : n), 0);
			for (let i = used; i < regs.length && isSet(regs[i]); i++) {
				args.push({ regs: [regs[i]] });
			}
		}
		const { ret } = info;
		let result = [convention.result || 'v0'];
		if (ret.is_void) {
			result = [];
		} else if (isPaired && !ret.is_pointer && ret.bits > 32 && ret.bits <= 64) {
			result = [pairName(PAIRS[0])];
		}
		return {
			args,
			hidden: unknown < 0 ? [] : others(args),
			variadic: null,
			result,
		};
	}

	const rules = {
		parameters,
		call,
		clobbers: convention.clobbers || CLOBBERS,
	};
	if (isPaired) {
		// a result of 64 bits is in v0 and v1
		rules.returned = (reg, isPointer, size) => (!isPointer && size > 32 && size <= 64 ? pairName(PAIRS[0]) : reg);
		rules.registers = PAIRS.map(regs => ({ name: pairName(regs), bits: 64 }));
		rules.pair = name => {
			const regs = PAIRS.find(r => pairName(r) === name);
			return regs ? ordered(regs) : null;
		};
	}
	if (gp) {
		const value = h.bitv(BigInt(gp), bits);
		rules.variable = node => (node.name === 'gp' ? value : null);
	}
	if (isMicro) {
		rules.codeTarget = e => isaTarget(e, bits);
	}
	if (t9Entry) {
		// the address of the function in t9 at its start (see above)
		rules.entry = address => ({ values: [{ name: 't9', x: h.bitv(isMicro ? address | 1n : address, bits), bits }] });
	}
	return rules;
}
