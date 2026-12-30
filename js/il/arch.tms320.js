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
 *
 * C28x: the data memory is word addressed (16 bits words with 22 bits addresses, held by
 * the 32 bits registers xar0-xar7; librz/arch/isa/tms320/c28x/c28x_il.c multiplies each
 * data address by 2). The lifter has only acc, p and xt, while the ISA uses also their
 * halves (al and ah, pl and ph, tl and t): the halves are kept with them (see halves.js
 * keptHalves).
 * The flags (n, z, c, v, tc) are registers of the lifter already; st0 and st1 are only
 * read and written whole (push, pop, interrupts).
 * The C compiler runs with the overflow mode off (st0.OVM = 0), so the additions of acc
 * never saturate, and with the product shift mode st0.PM = 1, so the products are not
 * shifted (SPRU514W, "Status Register Fields"; the sign extension mode SXM has no presumed
 * value): OVM and PM are assumed to be these at the start of the functions when
 * jsdec.il.tms320.compiler.mode is true, and unknown otherwise.
 * The calling convention of the TI compiler (SPRU514, "Function Structure and Calling
 * Conventions") is by type, which the ones of rizin cannot describe: the first 32 bits
 * value is in acc, the first two pointers in xar4 and xar5, then the 16 bits values in
 * al, ah, xar4 and xar5, the ones which are still free; the others are on the stack. The
 * result is in al, acc when it has 32 bits and xar4 when it is a pointer; xar1-xar3 are
 * saved by the called function.
 * The compares (cmp, cmpb, cmpl) set n = x <s y, z = x == y and c = !(x <=u y && x != y)
 * (the lifter of rizin; older ones set z = is_zero(x - y)): they are rewritten as x == y and
 * y <=u x, so the conditions (i.e. hi = c && !z) are folded into a single comparison of the
 * operands. A RPT is lifted together with the instruction which it repeats, as a loop on
 * rptc: rizin sizes its op to both (sizedPackets), so the repeated one is not lifted twice.
 * TRAP and INTR save the context and jump to their vector; the interrupt routine restores it,
 * so they are calls of an intrinsic, __trap (vector), which keeps every register.
 *
 * C2x and C5x: the data memory is word addressed and separate from the program memory; the
 * direct addressing uses the page dp and the indirect one the auxiliary register selected by
 * arp. The modes and the calling convention depend on the C compiler, which
 * jsdec.il.tms320.c2x.compiler selects: ti (SPRU024, the default) or tms320-rs (see
 * C2X_COMPILERS).
 *
 * C6x (c62x, c64x, c67x, c674x, c66x): VLIW, with execute packets of parallel instructions and
 * delayed branches. librz/arch/isa/tms320/c6x lifts each instruction with the code which runs
 * from it until its effects have landed (the rest of its packet, the delay slots): the packets
 * are asked to rizin (sizedPackets, see main.js splitPackets), so each one is lifted once. The
 * return address is in b3 (=LR of the register profile; the compiler may copy it, i.e. to a13,
 * before returning through the copy). b14 is the data page pointer: the C runtime sets it to
 * the static base (__TI_STATIC_BASE, $bss in TI COFF), which it is at the start of the
 * functions when jsdec.il.tms320.compiler.mode is true. The calling convention of rizin (a4,
 * b4, a6, b6, ...; the result in a4) is the one of the TI compiler (SPRU187).
 */

import statusBits from './statusbits.js';
import { keptHalves } from './halves.js';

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
		callsKeep: true,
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
		callsKeep: true,
		returned: (reg, isPointer, bits) => (isPointer || bits ? result(isPointer, bits) : reg),
	};
}

// the registers of the lifter which the ISA uses also as their 16 bits halves
const C28X_HALVES = new Map([
	['acc', ['al', 'ah']],
	['p', ['pl', 'ph']],
	['xt', ['tl', 't']],
]);
const C28X_HALF = 16;
// width of the product shift mode (st0.PM)
const C28X_PM_BITS = 3;
const C28X_SYSTEM = new Set(['st0', 'st1', 'ier', 'ifr', 'dbgier', 'intm', 'dbgm', 'vmap', 'page0', 'amode', 'objmode', 'm0m1map', 'xf', 'spa', 'eallow', 'idlestat', 'loop', 'dbgstat']);
// the registers of the pointers which are arguments, then the free ones of the 16 bits values
const C28X_POINTERS = ['xar4', 'xar5'];
const C28X_DATA = ['al', 'ah', 'xar4', 'xar5'];
// the flags, and the registers which are not saved by a called function
const C28X_FLAGS = ['n', 'z', 'c', 'v', 'tc', 'ovc'];
const C28X_CLOBBERS = ['acc', 'al', 'ah', 'p', 'pl', 'ph', 'xt', 'tl', 't', 'xar0', 'xar4', 'xar5', 'xar6', 'xar7'].concat(C28X_FLAGS);
// the registers which an interrupt routine can read: the ones of the context it saves (their
// halves are kept with them, see halves.js keptHalves)
const C28X_CONTEXT = ['acc', 'p', 'xt', 'xar0', 'xar1', 'xar2', 'xar3', 'xar4', 'xar5', 'xar6', 'xar7', 'dp'];
// the vector table when VMAP is set (SPRU430F, "Interrupt Vectors"); otherwise it is at 0
const C28X_VECTORS_HIGH = 0x3fffc0n;

/**
 * TRAP #n and INTR (see c28x_take_interrupt of librz/arch/isa/tms320/c28x/c28x_il.c) save
 * the context on the stack, read the vector n from the table which VMAP selects, at
 * 0x3fffc0 + 2n or 2n, and jump to it: the interrupt routine restores the context (IRET),
 * IER included, so for the code which follows it is a call of the vector which keeps every
 * register. They become `goto trap` with the vector (see the labels of the rules); the IFR
 * bit which INTR clears is kept.
 * @param {Object} il - the RzIL of the instruction
 * @returns {?Object} the replacement, or null when it is not an interrupt
 */
function c28xInterrupt(il) {
	const list = il && il.op === 'seq' ? il.list : [];
	const jmp = list[list.length - 1];
	const vec = list[list.length - 2];
	if (!jmp || jmp.op !== 'jmp' || !vec || vec.op !== 'set' || !vec.x || vec.x.op !== 'loadw') {
		return null;
	}
	// ite (vmap) (high table) (low table), within the address of the vector
	const find = e => {
		if (!e || typeof e !== 'object') {
			return null;
		} else if (e.op === 'ite' && e.cond && e.cond.op === 'var' && e.cond.name === 'vmap') {
			return e;
		}
		return ['x', 'y', 'key'].map(k => find(e[k])).find(x => !!x) || null;
	};
	const table = find(vec.x.key);
	const isBitv = e => !!e && e.op === 'bitv';
	if (!table || !isBitv(table.x) || !isBitv(table.y) || table.x.value !== C28X_VECTORS_HIGH + table.y.value) {
		return null;
	}
	const vector = { op: 'bitv', bits: 8, value: table.y.value / 2n };
	const ifr = list.filter(e => e.op === 'set' && e.name === 'ifr');
	return { op: 'seq', list: ifr.concat([{ op: 'goto', label: 'trap', args: [vector] }]) };
}

function c28x(h, compiler) {
	const halves = keptHalves(h, C28X_HALVES, C28X_HALF);

	const flags = h.flags([
		// z = (x - y) == 0 => x == y
		{
			flag: 'z',
			template: h.isZero('$r'),
			value: (o, follow) => {
				const r = follow(o.r);
				return r && r.op === 'sub' ? h.eq(r.x, r.y) : null;
			},
		},
		// c = !(x <=u y && x != y) (no borrow of x - y) => y <=u x
		{
			flag: 'c',
			template: h.inv(h.and({ op: 'ule', x: '$x', y: '$y' }, h.inv(h.eq('$x', '$y')))),
			value: o => ({ op: 'ule', x: o.y, y: o.x }),
		},
	]);

	/**
	 * The registers of each argument: { regs: [low, high?] }, or null when it is not known
	 * (i.e. on the stack, which is not described here). The pointers and the 32 bits value
	 * take their registers first, the 16 bits values the free ones after.
	 */
	function place(args) {
		const used = new Set();
		let pointers = 0;
		let isLongPlaced = false;
		const places = args.map(a => {
			if (a.is_pointer) {
				const reg = pointers < C28X_POINTERS.length ? C28X_POINTERS[pointers++] : null;
				if (reg) {
					used.add(reg);
				}
				return reg ? { regs: [reg] } : null;
			} else if (a.size > C28X_HALF && a.size <= 2 * C28X_HALF && !isLongPlaced) {
				isLongPlaced = true;
				used.add('al').add('ah');
				return { regs: ['al', 'ah'] };
			}
			return undefined;
		});
		return places.map((place, i) => {
			const a = args[i];
			if (place !== undefined) {
				return place;
			} else if (a.size > 0 && a.size <= C28X_HALF) {
				const reg = C28X_DATA.find(r => !used.has(r));
				if (reg) {
					used.add(reg);
					return { regs: [reg] };
				}
			}
			return null;
		});
	}

	function parameters(args) {
		if (!args.every(a => a.exact)) {
			// found by the analysis in the code
			return args;
		}
		const places = place(args);
		const name = p => (!p ? null : p.regs.length > 1 ? 'acc' : p.regs[0]);
		return args.map((a, i) => Object.assign({}, a, { reg: name(places[i]) }));
	}

	// the register of the result of a function
	const result = (isPointer, bits) => (isPointer ? 'xar4' : bits > C28X_HALF ? 'acc' : 'al');

	function call(info, isSet) {
		const names = ['al', 'ah', 'xar4', 'xar5'];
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
				result: ret.is_void ? [] : ret.bits > 0 || ret.is_pointer ? [result(ret.is_pointer, ret.bits)] : ['acc', 'xar4'],
			};
		}
		// registers read by the callee, which are arguments when the caller sets them
		const read = info && info.nargs > 0 ? info.args.filter(a => a.reg && isSet(a.reg)).map(a => ({ regs: [a.reg] })) : [];
		// without them (i.e. the callee is not analyzed), the ones set by the caller: the
		// pointers, then acc (its halves are set with it); their order depends on the types
		const args = read.length ? read : C28X_POINTERS.concat(['acc']).filter(isSet).map(reg => ({ regs: [reg] }));
		return { args, hidden: others(args), variadic: null, result: ['acc', 'xar4'] };
	}

	return {
		registers: halves.registers,
		pair: halves.pair,
		keepsPairs: halves.keepsPairs,
		// the modes of the C runtime (SPRU514W, "Status Register Fields"): OVM = 0, PM = 1
		entry: compiler ? [{ values: [{ name: 'ovm', x: { op: 'b0' } }, { name: 'pm', x: h.bitv(1n, C28X_PM_BITS) }] }] : [],
		system: name => C28X_SYSTEM.has(name),
		effect: il => c28xInterrupt(il) || halves.effect(il),
		set: flags,
		memory: { unit: 2, bits: 32 },
		parameters,
		call,
		// TRAP and INTR call their vector (see c28xInterrupt), which keeps every register
		labels: { trap: { name: '__trap', hidden: C28X_CONTEXT } },
		clobbers: C28X_CLOBBERS,
		callsKeep: true,
		// a RPT is lifted with the instruction which it repeats
		sizedPackets: true,
		returned: (reg, isPointer, bits) => (isPointer || bits ? result(isPointer, bits) : reg),
	};
}

// the registers which a caller can set for the called function (not printed as arguments)
const C2X_REGISTERS = ['acc', 'p', 't', 'ar0', 'ar1', 'ar2', 'ar3', 'ar4', 'ar5', 'ar6', 'ar7'];
// the flags and the registers of the CPU which no compiler keeps across the calls
const C2X_SCRATCH = ['c', 'ov', 'tc', 'arb', 'rptc'];
// the modes and the pointers of the status registers
const C2X_MODES = ['arp', 'dp', 'ovm', 'sxm', 'pm'];
// width of the product shift mode (st1.PM)
const C2X_PM_BITS = 2;
// the memory mapped registers in the page 0 of the data memory: DRR, DXR, TIM, PRD, IMR and
// GREG of the TMS320C2x (SPRU014), the CPU and peripheral registers and the I/O ports of the C5x
const C2X_MMRS = [[0x0, 0x5]];
const C5X_MMRS = [[0x0, 0x5f]];

/**
 * The conventions of the C compilers of the C2x and C5x (jsdec.il.tms320.c2x.compiler), used
 * when jsdec.il.tms320.compiler.mode is true: entry are the values of the modes at the start of
 * the functions, which the calls keep, and clobbers the registers changed by a call.
 * - ti, the TI compiler (SPRU024E, "Register Conventions", "Status Register Fields" and
 *   "Function Structure and Calling Conventions"): the arguments are pushed on the software
 *   stack (ar1, which grows up), which is not described here; ar0 (the frame pointer), ar1 (the
 *   stack pointer), ar6 and ar7 are kept by the calls, the result is in acc. ARP is 1 (ar1) at
 *   the start and at the return of the functions, OVM and PM are 0 and never changed; SXM and DP
 *   have no presumed value and the code changes them.
 * - tms320-rs: the parameters and the locals are allocated statically, in the page 0, so the
 *   arguments are stored in memory, never in registers; the result is in acc and no register is
 *   kept by a call. Its startup code sets SXM = 1 and OVM = 0 before main, and its code never
 *   sets DP, ARP or PM: it runs with them at 0 (its statics are in the page 0, its indirect
 *   accesses use ar0 without a LARP).
 */
const C2X_COMPILERS = {
	ti: {
		entry: { arp: 1n, ovm: 0n, pm: 0n },
		clobbers: ['acc', 'p', 't', 'ar2', 'ar3', 'ar4', 'ar5', 'sxm', 'dp'].concat(C2X_SCRATCH),
	},
	'tms320-rs': {
		entry: { sxm: 1n, ovm: 0n, pm: 0n, dp: 0n, arp: 0n },
		clobbers: C2X_REGISTERS.concat(C2X_SCRATCH),
	},
};

/**
 * C2x and C5x: the data memory is word addressed (16 bits words with 16 bits addresses), while
 * the RzIL addresses count bytes (librz/arch/isa/tms320/c2x/c2x_il.c multiplies each data address
 * by 2), and it is not the program memory, which is the one of the binary (harvard). The direct
 * addressing is the page dp with the offset of the instruction, the indirect one the auxiliary
 * register selected by arp: both are known when dp and arp are, i.e. at the start of the
 * functions in the modes of the C compiler (see C2X_COMPILERS). When
 * jsdec.il.tms320.compiler.mode is false the modes are unknown and the calls can change them.
 * No argument is in a register; the result is in acc. The C5x has also the accumulator
 * buffer accb, which no call keeps.
 * @param {Object} h - the helpers of arch.js
 * @param {boolean} compiler - jsdec.il.tms320.compiler.mode
 * @param {string} cpu - c2x or c5x
 * @param {string} name - jsdec.il.tms320.c2x.compiler: ti or tms320-rs
 */
function c2x(h, compiler, cpu, name) {
	const convention = C2X_COMPILERS[name] || C2X_COMPILERS.ti;
	const extra = cpu === 'c5x' ? ['accb'] : [];
	const registers = C2X_REGISTERS.concat(extra);
	const bits = { arp: 16, dp: 16, pm: C2X_PM_BITS };
	const value = (reg, v) => (bits[reg] ? h.bitv(v, bits[reg]) : { op: v ? 'b1' : 'b0' });
	const modes = Object.keys(convention.entry).map(reg => ({ name: reg, x: value(reg, convention.entry[reg]) }));
	const clobbers = convention.clobbers.concat(extra, compiler ? [] : C2X_MODES);
	return {
		entry: compiler ? [{ values: modes }] : [],
		memory: { unit: 2, bits: 16 },
		// the data memory is not the program memory of the binary
		harvard: true,
		volatile: cpu === 'c5x' ? C5X_MMRS : C2X_MMRS,
		// no argument in registers (see above)
		parameters: args => (args.every(a => a.exact) ? args.map(a => Object.assign({}, a, { reg: null })) : args),
		call: (info, isSet) => ({ args: [], hidden: registers.filter(isSet), variadic: null, result: ['acc'] }),
		clobbers: Array.from(new Set(clobbers)),
		returned: () => 'acc',
	};
}

function c6x(h, compiler, staticBase) {
	// b14 is the data page pointer, set to the static base by the C runtime (SPRU187)
	const dp = compiler && staticBase !== null ? [{ values: [{ name: 'b14', x: { op: 'bitv', bits: 32, value: BigInt(staticBase) } }] }] : [];
	return { sizedPackets: true, callsKeep: true, entry: dp };
}

/**
 * @param {string} cpu - asm.cpu
 * @param {boolean} compiler - jsdec.il.tms320.compiler.mode: the modes of the C compiler are set
 * @param {?bigint} staticBase - the address of the static data of the C6x (b14), or null
 * @param {string} c2xCompiler - jsdec.il.tms320.c2x.compiler: the C compiler of the C2x and C5x
 */
export default function tms320(h, cpu, compiler, staticBase, c2xCompiler) {
	switch (cpu) {
		case 'c54x':
			return c54x(h, compiler);
		case 'c55x':
			return c55x(h, compiler);
		case 'c28x':
			return c28x(h, compiler);
		case 'c2x':
		case 'c5x':
			return c2x(h, compiler, cpu, c2xCompiler);
		case 'c62x':
		case 'c64x':
		case 'c67x':
		case 'c674x':
		case 'c66x':
			return c6x(h, compiler, staticBase);
		default:
			return {};
	}
}
