// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Architecture specific rules, applied to the RzIL of each instruction before
 * any other transformation (folding, lowering, SSA). The rules of each
 * architecture are in arch.<arch>.js; this file only has the generic parts.
 *
 * An architecture module exports a factory, which receives the helpers below
 * and returns:
 *   variable(node, bits) => a replacement expression for a variable read, or null
 *   set(e, follow, bits) => a replacement value for a `set` of the instruction, or null;
 *                           follow(e) returns the value of the variables set before it
 *                           within the instruction (i.e. the locals)
 *   scan(list) => receives the RzIL of all the instructions of the function, before
 *                 the other rules are applied
 *   effect(il) => the replacement of the whole effect of the instruction; a `set` with copy: true
 *                 gives another name to a register, which is an argument only if it was one before
 *   packets => true when the first instruction of a packet has the RzIL of all of them
 *   sizedPackets => true when the RzIL of a packet is asked to rizin (RZ_ANALYSIS_OP_MASK_INSN_PKT,
 *                   see rizin.il_graph), because each instruction lifts the code from itself (i.e.
 *                   tms320 c6x): the first instruction of a packet has the RzIL of the code it
 *                   covers, delay slots included, and the others an empty one; implies packets
 *   args(names) => the registers which a caller sets for the arguments of a call
 *   parameters(args) => the arguments of the function (see signature.js), with the registers
 *                       where its caller puts them
 *   call(info, isSet, il) => { args, hidden, variadic, stack?, result, clobbers? } of a call to the function described
 *                  by info (rizin.il_callee or null), only when the calling convention of rizin is
 *                  not enough: args are { regs: [low, high?] } or { stack: offset from sp }, hidden
 *                  the other registers set for the call, variadic the offset of the variable
 *                  arguments on the stack (or null), stack, when present, { offset, count, min } of the
 *                  arguments stored on the stack before the call (count is -1 when it is variable,
 *                  then at least min), and result the registers which can have the
 *                  result; isSet(reg) is true when the caller sets the register, il is the effect of
 *                  the call and clobbers, when present, replaces all the registers changed by it
 *   pair(name) => [low, high] when the register is a pair of them, or null
 *   keepsPairs => true when the instructions keep also the register of a pair, together with its
 *                 halves (see halves.js keptHalves): a pair is then returned as it is
 *   clobbers => the registers changed by a call which are not in the calling convention
 *   callsKeep => true when the compiler reads after a call the registers which it knows that the
 *                callee keeps, even if the calling convention lets the callee change them (i.e.
 *                the TI ones, which allocate the registers across the functions of a file): such
 *                a read is of the value before the call (see lower.js keeps and ssa.js preserved)
 *   returned(reg, isPointer, bits) => the register of the returned value, from the one of the calling
 *                                     convention and the type (bits is 0 when its size is unknown)
 *   isTailCall(slot) => true when the delay slot of a call makes the called function return to
 *                       the caller of this one
 *   inlineCall(target, address) => the effect of the called function, which replaces the call at
 *                                  the address, or null
 *   isCallData(il) => true when the instruction after a call is data for the called function
 *   codeTarget(e) => the address where a call or a jump to the expression e goes, when it is
 *                    not e itself (i.e. without the ISA bit of microMIPS, which the jump clears)
 *   harvard => true when the data memory is not the memory of the code (i.e. the one of the
 *              binary): the loads of constant addresses are never read from the binary
 *   analysisJumps => true when the direct jumps and calls go to the target found by the
 *                    analysis, because the RzIL computes it from a register which only
 *                    selects the page (i.e. pic goto and call read pclath)
 *   usesRegisters => true when there is no calling convention: the arguments and the results are
 *                    the registers which the functions really use (see registers.js)
 *   stackBias => offset of the top of the stack from the stack pointer
 *   system(name) => true when a register controls the CPU (i.e. it disables the
 *                   interrupts): its writes are never removed
 *   registers => [{ name, bits }] registers which exist only here (i.e. the flags of
 *                a status register, when the rules split it), or the new width of a
 *                register of the context (when the rules rewrite its values)
 *   entry => { status, values: [{ name, x }] } the values of these registers at the start
 *            of a function, used when it reads the whole register (status) or always, when
 *            there is no status; or a list of them; or a function of the address of the
 *            function (a BigInt) which returns them
 *   labels => { [label]: { name?, args?, hidden?, results?, clobbers? } } the `goto label` effects
 *             of the RzIL (an effect of the VM outside the code: i.e. a system call, see the labels
 *             of RzAnalysisILConfig) which are calls of an intrinsic: name (the label when missing),
 *             args the registers printed as its arguments, after the operands of the goto (an
 *             effect rule can give them, as `args` of the goto node), hidden the registers which
 *             it can read without printing them (the ones set before it are kept), results the
 *             registers which can have its result and clobbers the other registers it changes;
 *             the other labels are printed as a goto
 *   volatile => [[first, last]] the data addresses (in units of the memory, see memory) where
 *               a read can differ from the value written before (i.e. memory mapped registers):
 *               their loads never get the value of a store (see forward in ssa.js)
 *   memory => { unit, bits } when the data memory is word addressed: the RzIL addresses count
 *             bytes, the data addresses count units of `unit` bytes and have `bits` bits
 *             (i.e. the 16 bits word addresses of the TMS320C54x, or the registers of the
 *             pointers when they are wider than the RzIL addresses); the accesses are
 *             rewritten to use the data addresses (see units)
 * Everything else is generic and must not be added here.
 */

import X86 from './arch.x86.js';
import ARM from './arch.arm.js';
import ARM64 from './arch.arm64.js';
import RISCV from './arch.riscv.js';
import PPC from './arch.ppc.js';
import SUPERH from './arch.sh.js';
import HEXAGON from './arch.hexagon.js';
import SPARC from './arch.sparc.js';
import V850 from './arch.v850.js';
import V810 from './arch.v810.js';
import TRICORE from './arch.tricore.js';
import M68K from './arch.m68k.js';
import XTENSA from './arch.xtensa.js';
import GB from './arch.gb.js';
import AVR from './arch.avr.js';
import H8300 from './arch.h8300.js';
import PIC from './arch.pic.js';
import MSP430 from './arch.msp430.js';
import TMS320 from './arch.tms320.js';
import MIPS from './arch.mips.js';
import C166 from './arch.c166.js';
import Fold from './fold.js';

/* ---- expression helpers ---- */

const node = op => (x, y) => (y === undefined ? { op, x } : { op, x, y });
const bitv = (value, bits) => ({ op: 'bitv', bits, value });

const equal = Fold.equal;

/**
 * Matches a template against a tree: '$name' strings in the template are
 * placeholders (for nodes or fields), bound to the first value they meet and
 * compared with the bound value after. Fields missing from the template are ignored.
 * Returns the bindings ({ name: value }) or null.
 */
function match(template, tree, bindings = {}) {
	const unify = (p, t) => {
		if (typeof p === 'string' && p[0] === '$') {
			const name = p.slice(1);
			if (name in bindings) {
				return equal(bindings[name], t);
			}
			bindings[name] = t;
			return true;
		}
		if (!p || typeof p !== 'object') {
			return p === t;
		}
		return !!t && typeof t === 'object' && Object.keys(p).every(k => unify(p[k], t[k]));
	};
	return unify(template, tree) ? bindings : null;
}

const isSimple = e => !!e && (e.op === 'var' || e.op === 'bitv');

/**
 * Set hook which replaces the flag formulas: a formula is
 *   { flag, template, kind?, value(bindings, follow) => replacement or null }
 * where kind ('add' or 'sub') requires the binding r to be x + y or x - y.
 */
function flags(formulas) {
	return (e, follow) => {
		for (const f of formulas) {
			if (e.name !== f.flag) {
				continue;
			}
			const o = match(f.template, e.x);
			if (!o) {
				continue;
			}
			if (f.kind) {
				const r = follow(o.r);
				if (!r || r.op !== f.kind || !equal(follow(r.x), follow(o.x)) || !equal(follow(r.y), follow(o.y))) {
					continue;
				}
			}
			const value = f.value(o, follow);
			if (value) {
				return value;
			}
		}
		return null;
	};
}

const HELPERS = {
	bitv,
	equal,
	match,
	isSimple,
	flags,
	writes: il => writes(il),
	reads: il => reads(il),
	contains,
	flatten,
	bind: Fold.bind,
	msb: node('msb'),
	inv: node('inv'),
	and: node('and'),
	or: node('or'),
	xor: node('xor'),
	add: node('add'),
	eq: node('eq'),
	ult: node('ult'),
	slt: node('slt'),
	isZero: node('is_zero'),
};

/* ---- rules of the architectures (asm.arch, asm.bits) ---- */

// the flags of the address of the static data of the TMS320 C6x (b14): EABI, then TI COFF ($bss)
const TMS320_STATIC_BASE = ['loc.__TI_STATIC_BASE', 'sym.__TI_STATIC_BASE', 'sym._bss'];

// the address of the static data of the TMS320 C6x, or null when the binary has none.
function tms320StaticBase() {
	for (const name of TMS320_STATIC_BASE) {
		const address = rizin.flag_offset(name);
		if (address !== null) {
			return address;
		}
	}
	return null;
}

function rulesOf(arch, bits) {
	switch (arch) {
		case 'x86':
			return X86(HELPERS, bits, rizin.cc_default());
		case 'arm':
			return bits === 64 ? ARM64(HELPERS) : ARM(HELPERS);
		case 'riscv':
			return RISCV(HELPERS);
		case 'ppc':
			return PPC();
		case 'sparc':
			return SPARC(HELPERS, bits);
		case 'v850':
			return V850(HELPERS);
		case 'v810':
			return V810(HELPERS);
		case 'tricore':
			return TRICORE(HELPERS);
		case 'm68k':
			return M68K(HELPERS);
		case 'xtensa':
			return XTENSA(HELPERS);
		case 'hexagon':
			return HEXAGON();
		case 'gb':
			return GB(HELPERS);
		case 'avr':
			return AVR(HELPERS);
		case 'h8300':
			return H8300(HELPERS);
		case 'msp430':
			return MSP430(HELPERS);
		case 'pic':
			return PIC(HELPERS, rizin.config_string('asm.cpu'));
		case 'mips':
			return MIPS(HELPERS, bits, rizin.cc_default(), rizin.config_bool('cfg.bigendian'), rizin.config_int('analysis.gp'), /micro/.test(rizin.config_string('asm.cpu')), rizin.config_bool('jsdec.il.mips.t9.entry'));
		case 'tms320':
			return TMS320(HELPERS, rizin.config_string('asm.cpu'), rizin.config_bool('jsdec.il.tms320.compiler.mode'), tms320StaticBase(), rizin.config_string('jsdec.il.tms320.c2x.compiler'));
		case 'c166':
			return C166(HELPERS);
		case 'sh':
			return SUPERH(HELPERS, rizin.config_bool('jsdec.il.sh.fixed.bank'));
		default:
			return {};
	}
}

// the effects of an instruction in their order, without the nested sequences.
function flatten(il) {
	return il.op === 'seq' ? il.list.flatMap(flatten) : [il];
}

// variables written by an effect (nested ones included).
function writes(e, out = []) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (e.op === 'set') {
		out.push(e.name);
	}
	Object.keys(e).forEach(k => k !== 'op' && writes(e[k], out));
	return out;
}

// variables read by an expression or effect.
function reads(e, out = []) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (e.op === 'var') {
		out.push(e.name);
	}
	Object.keys(e).forEach(k => k !== 'op' && reads(e[k], out));
	return out;
}

// true when the effect contains the operation.
function contains(e, op) {
	return !!e && typeof e === 'object' && (e.op === op || Object.keys(e).some(k => k !== 'op' && contains(e[k], op)));
}

// rebuilds the expression/effect replacing the variable reads.
function rewrite(e, fn) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (Array.isArray(e)) {
		return e.map(x => rewrite(x, fn));
	}
	if (e.op === 'var' && e.kind !== 'let') {
		return fn(e) || e;
	}
	const n = {};
	Object.keys(e).forEach(k => {
		n[k] = k === 'op' ? e[k] : rewrite(e[k], fn);
	});
	return n;
}

/**
 * Rewrites the accesses of a word addressed memory: a byte address a * unit becomes the
 * data address a, truncated to its bits and zero extended to the width of the RzIL
 * addresses; the access is marked with the unit (the constant loads read unit * address).
 * The addresses which are not a multiple of the unit are kept.
 */
function units(e, memory) {
	const unit = BigInt(memory.unit);
	const bits = memory.bits;
	const isZeroFill = x => !x.fill || x.fill.op === 'b0';
	// the data address of a byte address and the width of the byte address, or null
	const scale = k => {
		if (!k || typeof k !== 'object') {
			return null;
		}
		switch (k.op) {
			case 'bitv':
				return k.value % unit === 0n ? { x: bitv(k.value / unit, k.bits), width: k.bits } : null;
			case 'mul': {
				const [c, x] = k.y && k.y.op === 'bitv' ? [k.y, k.x] : [k.x, k.y];
				return c && c.op === 'bitv' && c.value === unit ? { x, width: c.bits } : null;
			}
			case 'shiftl':
				return k.y && k.y.op === 'bitv' && isZeroFill(k) && 1n << k.y.value === unit && k.x.op === 'cast' ? { x: k.x, width: k.x.bits } : null;
			case 'add':
			case 'sub': {
				const x = scale(k.x);
				const y = scale(k.y);
				return x && y && x.width === y.width ? { x: { op: k.op, x: x.x, y: y.x }, width: x.width } : null;
			}
			default:
				return null;
		}
	};
	// the value truncated to the bits of the data addresses (the additions are exact modulo 2^bits)
	const truncate = x => {
		if (x.op === 'bitv') {
			return bitv(x.value & ((1n << BigInt(bits)) - 1n), bits);
		} else if (x.op === 'cast' && isZeroFill(x) && x.x.op === 'var') {
			// the zero extension of a register: the register when it has the bits (otherwise extended to them)
			return { op: 'cast', bits, fill: { op: 'b0' }, x: x.x };
		} else if (['add', 'sub', 'mul', 'logand', 'logor', 'logxor'].includes(x.op)) {
			return { op: x.op, x: truncate(x.x), y: truncate(x.y) };
		} else if (x.op === 'shiftl' && x.y.op === 'bitv' && isZeroFill(x)) {
			return { op: 'shiftl', x: truncate(x.x), y: x.y, fill: x.fill };
		} else if (x.op === 'ite') {
			// an address which depends on a mode (i.e. the TMS320C55x ARMS)
			return { op: 'ite', cond: x.cond, x: truncate(x.x), y: truncate(x.y) };
		}
		return { op: 'cast', bits, fill: { op: 'b0' }, x };
	};
	const visit = n => {
		if (!n || typeof n !== 'object') {
			return n;
		} else if (Array.isArray(n)) {
			return n.map(visit);
		}
		const copy = {};
		Object.keys(n).forEach(k => {
			copy[k] = k === 'op' ? n[k] : visit(n[k]);
		});
		if (['load', 'loadw', 'store', 'storew'].includes(n.op)) {
			const scaled = scale(copy.key);
			if (scaled) {
				// a data address wider than the byte address is the value of a register
				// (i.e. a pointer), which the byte address only truncates
				const x = truncate(scaled.x);
				copy.key = bits < scaled.width ? { op: 'cast', bits: scaled.width, fill: { op: 'b0' }, x } : x;
				copy.unit = memory.unit;
			}
		}
		return copy;
	};
	return visit(e);
}

/**
 * Renames the locals of an instruction (setl) which have the name of a register (i.e. the
 * t of the TMS320C28x banz, which is not the register t): the decompiler knows the
 * variables by their names, so the local would be the register.
 */
function renameLocals(il, registers) {
	const renamed = new Map();
	const rename = name => {
		if (!renamed.has(name)) {
			let unique = name;
			for (let i = 2; registers.has(unique); i++) {
				unique = name + '_' + i;
			}
			renamed.set(name, unique);
		}
		return renamed.get(name);
	};
	const visit = n => {
		if (!n || typeof n !== 'object') {
			return n;
		} else if (Array.isArray(n)) {
			return n.map(visit);
		}
		const copy = {};
		Object.keys(n).forEach(k => {
			copy[k] = k === 'op' ? n[k] : visit(n[k]);
		});
		const isLocal = (n.op === 'set' && n.local) || (n.op === 'var' && n.kind === 'local');
		if (isLocal && registers.has(n.name)) {
			copy.name = rename(n.name);
		}
		return copy;
	};
	return visit(il);
}

// marks the names of the variables whose value does not exist anymore (see apply).
const OVERWRITTEN = '@';

export default class ArchRules {
	/**
	 * @param {string} arch - asm.arch
	 * @param {number} bits - asm.bits
	 */
	constructor(arch, bits) {
		this.bits = bits;
		this.rules = rulesOf(arch, bits);
		// names of the registers of the context (see registers and renameLocals)
		this.registerNames = new Set();
	}

	// registers set by a caller, from the ones of the calling convention.
	args(names) {
		return this.rules.args ? this.rules.args(names) : names;
	}

	// the arguments of the function with their registers at its start.
	parameters(args) {
		return this.rules.parameters ? this.rules.parameters(args) : args;
	}

	returned(reg, isPointer, bits) {
		return this.rules.returned ? this.rules.returned(reg, isPointer, bits) : reg;
	}

	// null when the registers are the ones of the calling convention.
	call(info, isSet, il) {
		return this.rules.call ? this.rules.call(info, isSet, il) : null;
	}

	isTailCall(slot) {
		return !!this.rules.isTailCall && this.rules.isTailCall(slot);
	}

	inlineCall(target, address) {
		return this.rules.inlineCall ? this.rules.inlineCall(target, address) : null;
	}

	isCallData(il) {
		return !!il && !!this.rules.isCallData && this.rules.isCallData(il);
	}

	// the address where a call or a jump to the expression goes (see codeTarget above).
	codeTarget(e) {
		return e && this.rules.codeTarget ? this.rules.codeTarget(e) : e;
	}

	get stackBias() {
		return this.rules.stackBias || 0;
	}

	// the registers of a pair ([low, high]), or null.
	pair(name) {
		return this.rules.pair ? this.rules.pair(name) : null;
	}

	// the register of a pair is kept with its halves (see halves.js keptHalves)
	get keepsPairs() {
		return !!this.rules.keepsPairs;
	}

	get clobbers() {
		return this.rules.clobbers || [];
	}

	get callsKeep() {
		return !!this.rules.callsKeep;
	}

	/**
	 * The intrinsic called by the `goto label` effect (see labels), or null.
	 * @param {string} label - the label of the goto
	 * @returns {?{ name: string, args: string[], hidden: string[], results: string[], clobbers: string[] }}
	 */
	label(label) {
		const labels = this.rules.labels || {};
		if (!Object.prototype.hasOwnProperty.call(labels, label)) {
			return null;
		}
		const { name, args, hidden, results, clobbers } = labels[label];
		return { name: name || label, args: args || [], hidden: hidden || [], results: results || [], clobbers: clobbers || [] };
	}

	// the registers of the context with the ones added (or changed) by the rules.
	registers(regs) {
		const rules = new Map((this.rules.registers || []).map(r => [r.name, r]));
		const known = new Set(regs.map(r => r.name));
		const all = regs.map(r => (rules.has(r.name) ? Object.assign({}, r, rules.get(r.name)) : r)).concat([...rules.values()].filter(r => !known.has(r.name)));
		this.registerNames = new Set(all.map(r => r.name));
		return all;
	}

	get entry() {
		return this.rules.entry || null;
	}

	get harvard() {
		return !!this.rules.harvard;
	}

	// true when the data address is volatile (i.e. a memory mapped register)
	isVolatile(address) {
		return (this.rules.volatile || []).some(([first, last]) => address >= BigInt(first) && address <= BigInt(last));
	}

	// bytes of each data address (see units)
	get addressUnit() {
		return this.rules.memory ? this.rules.memory.unit : 1;
	}

	get analysisJumps() {
		return !!this.rules.analysisJumps;
	}

	get usesRegisters() {
		return !!this.rules.usesRegisters;
	}

	get packets() {
		return !!this.rules.packets || this.sizedPackets;
	}

	get sizedPackets() {
		return !!this.rules.sizedPackets;
	}

	/**
	 * Returns the names of the registers (of the context) which control the CPU.
	 */
	systemRegisters(regs) {
		const { system } = this.rules;
		return new Set(system ? regs.map(r => r.name).filter(system) : []);
	}

	/**
	 * Must be called before apply, with the RzIL of all the instructions of the function.
	 */
	scan(list) {
		if (this.rules.scan) {
			this.rules.scan(list.filter(il => !!il));
		}
	}

	/**
	 * Applies the rules to the RzIL of an instruction; returns a new object.
	 */
	apply(il) {
		if (!il) {
			return il;
		}
		if (this.registerNames.size) {
			il = renameLocals(il, this.registerNames);
		}
		const { variable, set, effect } = this.rules;
		if (variable) {
			il = rewrite(il, n => variable(n, this.bits));
		}
		if (effect) {
			il = effect(il);
		}
		if (this.rules.memory) {
			il = units(il, this.rules.memory);
		}
		if (!set) {
			return il;
		}
		// values of the variables set by the instruction, in order.
		const env = new Map();
		// after r3 = r3 - 1 the r3 of the value is the old one: it is renamed, so the
		// values can still be compared, but a replacement which reads it is rejected.
		let writesCount = 0;
		const overwrite = (name, value) => {
			const old = { op: 'var', name: name + OVERWRITTEN + writesCount++ };
			const rename = x => rewrite(x, n => (n.name === name ? Object.assign({}, n, old) : null));
			env.delete(name);
			env.forEach((x, key) => env.set(key, rename(x)));
			if (value) {
				env.set(name, rename(value));
			}
		};
		const follow = e => {
			for (let i = 0; e && e.op === 'var' && env.has(e.name) && i < 16; i++) {
				e = env.get(e.name);
			}
			return e;
		};
		const list = (il.op === 'seq' ? il.list : [il]).map(e => {
			if (e.op !== 'set') {
				// a nested set is not tracked.
				writes(e).forEach(name => overwrite(name));
				return e;
			}
			const x = set(e, follow, this.bits);
			overwrite(e.name, e.x);
			return x && !reads(x).some(name => name.includes(OVERWRITTEN)) ? Object.assign({}, e, { x }) : e;
		});
		return list.length === 1 ? list[0] : { op: 'seq', list };
	}
}
