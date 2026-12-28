// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * SPARC rules (see arch.js).
 *
 * The calling convention has the registers seen by the called function, after its
 * save (i0-i5); the caller sets the same ones as o0-o5, in its register window.
 *
 * save and restore change the register window: the lifter stores the registers of the
 * caller in the memory of the windows (indexed by cwp) and loads them back. Here they are
 * copied into variables, which are removed when nothing uses them.
 *
 * The condition codes are the bits of ccr, each one is a register of its own (see
 * statusbits.js). The lifter computes them from a result of 128 bits; here they are computed
 * with the size of the operands. The formulas mirror the ones of the rizin lifter
 * (librz/arch/isa/sparc/sparc_il.c, rz_sparc_2args_ccr).
 */

import statusBits from './statusbits.js';

const CCR = 'ccr';

// name of the flag => bit of ccr: carry, overflow, zero and negative of the lower 32 bits (icc)
// and of the 64 bits (xcc)
const FLAGS = { icc_c: 0, icc_v: 1, icc_z: 2, icc_n: 3, xcc_c: 4, xcc_v: 5, xcc_z: 6, xcc_n: 7 };

// name => [negative, overflow]: signed less than (negative != overflow), which is what the
// branches read. It is kept in its own register, because it is simpler than the other two.
const LESS = { icc_lt: ['icc_n', 'icc_v'], xcc_lt: ['xcc_n', 'xcc_v'] };

// operations which set the condition codes and whose result does not depend on the upper bits
const ARITHMETIC = ['add', 'sub', 'logand', 'logor', 'logxor'];

// registers of the window of the caller, which are not visible after save
const CALLER = ['l0', 'l1', 'l2', 'l3', 'l4', 'l5', 'l6', 'l7', 'i0', 'i1', 'i2', 'i3', 'i4', 'i5', 'fp', 'i7'];

// registers of the new window, which have no value after save (the lifter sets them to 0)
const UNSET = new Set(['l0', 'l1', 'l2', 'l3', 'l4', 'l5', 'l6', 'l7', 'o0', 'o1', 'o2', 'o3', 'o4', 'o5', 'sp', 'o7']);

// registers of two windows, with a different name in each one
const SHARED = /^([io][0-7]|fp|sp)$/;

// retl (jmpl %o7 + 8, %g0), the first instruction of the function which adds its return address to a register
const RETL = 0x81c3e008n;

// address of the window, a temporary of the lifter
const WINDOW = 'wbase';

// registers which are not saved by a call, other than the arguments
const CLOBBERS = ['o0', 'o1', 'o2', 'o3', 'o4', 'o5', 'o7', 'g1', 'g2', 'g3', 'g4', 'g5'];

export default function sparc(h, bits) {
	// the arguments are in the o registers, which become the i ones after save
	const atCall = name => name.replace(/^i(?=[0-5]$)/, 'o');
	const saved = name => ({ op: 'var', name: 'caller_' + name, kind: 'global', bits });

	const status = statusBits(h, CCR, FLAGS, 8);
	const local = (name, size) => ({ op: 'var', name, kind: 'local', bits: size });
	const resize = (x, from, to) => (from === to ? x : { op: 'cast', bits: to, fill: { op: 'b0' }, x });

	// size of an operand of the lifter: (cast n ...), also when it is inverted (andn, orn, xnor),
	// shifted or conditional (mulscc, where the shifted one is a variable of the instruction)
	function sizeOf(e, list) {
		switch (e.op) {
			case 'cast':
			case 'bitv':
				return e.bits;
			case 'lognot':
			case 'shiftr':
			case 'ite':
				return sizeOf(e.x, list);
			case 'var': {
				const def = list.find(s => s.op === 'set' && s.local && s.name === e.name);
				return def ? sizeOf(def.x, list) : undefined;
			}
			default:
				return undefined;
		}
	}

	// condition codes of x op y (and the carry, or null) = r, for the operands of the given size
	function conditions(op, { x, y, r, carry: input, constant }, size) {
		const zero = 'is_zero' + size;
		const carry = 'carry' + size;
		const overflow = 'overflow' + size;
		// x + y + 1 and x - y - 1 have a carry also when r (or x) is the same as x (or y)
		const withCarry = (lower, same) => (input ? h.or(lower, h.and(input, same)) : lower);
		if (input && (op === 'sub' || op === 'add')) {
			return { [carry]: op === 'sub' ? withCarry(h.ult(x, y), h.eq(x, y)) : withCarry(h.ult(r, x), h.eq(r, x)) };
		} else if (op === 'sub') {
			return {
				[zero]: h.eq(x, y),
				[carry]: h.ult(x, y),
				[overflow]: h.xor(h.slt(x, y), h.msb(r)),
			};
		} else if (op === 'add') {
			// x + c == 0 => x == -c
			return Object.assign(constant ? { [zero]: h.eq(x, { op: 'neg', x: y }) } : {}, {
				[carry]: h.ult(r, x),
				[overflow]: h.xor(h.slt(r, x), h.msb(y)),
			});
		}
		return {};
	}

	/**
	 * The operands and the result of the instructions which set the condition codes are
	 * extended to 128 bits by the lifter: adds the same operation with their real size, and
	 * uses it in place of the other one (which disappears when nothing needs its upper bits).
	 */
	function narrow(il) {
		const list = h.flatten(il);
		const find = name => list.findIndex(e => e.op === 'set' && e.name === name);
		const last = find('res128');
		const middle = find('res128_mid');
		if (last < 0 || middle < 0 || !ARITHMETIC.includes(list[middle].x.op)) {
			return il;
		}
		const a0 = find('arg0');
		const a1 = find('arg1');
		if (a0 < 0 || a1 < 0) {
			return il;
		}
		const operands = [list[a0].x, list[a1].x];
		const isExtended = e => e.op === 'cast' && e.fill.op === 'b0';
		const size = isExtended(operands[0]) ? sizeOf(operands[0].x, list) : undefined;
		if (!size || !isExtended(operands[1]) || sizeOf(operands[1].x, list) !== size) {
			return il;
		}
		const { op } = list[middle].x;
		const x = local('operand0', size);
		const y = local('operand1', size);
		const r = local('result', size);
		const names = { arg0: x, arg1: y, res128: r };
		// add with carry and subtract with carry: the carry is the third operand
		const input = find('carry_bit') >= 0 ? list[find('carry_bit')].x.cond : null;
		const one = h.bitv(1n, size);
		const zero = h.bitv(0n, size);
		const carry = input ? { op: 'ite', cond: input, x: one, y: zero } : null;
		const sum = { op, x, y };

		const replace = e => {
			if (!e || typeof e !== 'object') {
				return e;
			}
			if (Array.isArray(e)) {
				return e.map(replace);
			}
			const name = e.op === 'cast' && e.x.op === 'var' && e.fill.op === 'b0' ? e.x.name : null;
			if (names[name] && (e.bits <= size || name !== 'res128')) {
				return resize(names[name], size, e.bits);
			}
			const n = {};
			Object.keys(e).forEach(k => {
				n[k] = k === 'op' ? e[k] : replace(e[k]);
			});
			return n;
		};
		const codes = {};
		// the second operand is a number
		const constant = operands[1].x.op === 'cast' && operands[1].x.x.op === 'bitv';
		[32, 64].filter(n => n <= size).forEach(n => {
			const cut = v => resize(v, size, n);
			Object.assign(codes, conditions(op, { x: cut(x), y: cut(y), r: cut(r), carry: input, constant }, n));
		});
		const set = (v, value) => ({ op: 'set', name: v.name, local: true, x: value });
		return {
			op: 'seq',
			list: list.slice(0, last + 1).concat([
				set(x, operands[0].x),
				set(y, operands[1].x),
				set(r, carry ? { op, x: sum, y: carry } : sum),
			], list.slice(last + 1).map(e => {
				if (e.op === 'set' && e.local && codes[e.name]) {
					return Object.assign({}, e, { x: codes[e.name] });
				}
				return replace(e);
			})),
		};
	}

	const flag = name => ({ op: 'var', name, kind: 'global', bits: 1 });

	// replaces negative != overflow with the register which has its value
	function readLess(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(readLess);
		} else if (e.op === 'xor' && e.x.op === 'var' && e.y.op === 'var') {
			const name = Object.keys(LESS).find(less => LESS[less].includes(e.x.name) && LESS[less].includes(e.y.name) && e.x.name !== e.y.name);
			return name ? flag(name) : e;
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : readLess(e[k]);
		});
		return n;
	}

	// updates the registers of LESS after the flags they depend on
	function writeLess(il) {
		if (il.op === 'branch') {
			return Object.assign({}, il, { t: writeLess(il.t), f: writeLess(il.f) });
		} else if (il.op !== 'seq' && il.op !== 'set') {
			return il;
		}
		const list = h.flatten(il).map(e => (e.op === 'set' ? e : writeLess(e)));
		Object.entries(LESS).forEach(([name, flags]) => {
			const last = list.findLastIndex(e => e.op === 'set' && flags.includes(e.name));
			if (last >= 0) {
				// a branch can follow, when this is its delay slot
				list.splice(last + 1, 0, { op: 'set', name, local: false, x: h.xor(...flags.map(flag)) });
			}
		});
		return { op: 'seq', list };
	}

	function windows(il) {
		if (!h.writes(il).includes(WINDOW)) {
			return il;
		}
		const isSave = h.contains(il, 'storew');
		const list = [];
		h.flatten(il).forEach(e => {
			if (e.op === 'storew' || (e.op === 'set' && (e.name === WINDOW || e.name === 'cwp'))) {
				return;
			} else if (isSave && e.op === 'set' && UNSET.has(e.name) && e.x.op === 'bitv') {
				return;
			}
			if (e.op === 'set' && e.x.op === 'var' && SHARED.test(e.name) && SHARED.test(e.x.name)) {
				// o0 = i0: the same register with another name
				list.push(Object.assign({}, e, { copy: true }));
				return;
			}
			const isLoad = !isSave && e.op === 'set' && h.reads(e.x).includes(WINDOW);
			list.push(isLoad ? Object.assign({}, e, { x: saved(e.name) }) : e);
		});
		if (isSave) {
			list.unshift(...CALLER.map(name => ({ op: 'set', name: saved(name).name, x: { op: 'var', name, kind: 'global' } })));
		}
		return { op: 'seq', list };
	}

	// call f; restore: the delay slot replaces the return address (o7) with the one of the
	// caller, so f returns to it and the instructions after the call are never executed.
	function isTailCall(slot) {
		const set = h.flatten(slot).filter(e => e.op === 'set' && e.name === 'o7').pop();
		return !!set && !h.contains(set.x, 'add') && h.reads(set.x).some(name => name !== 'o7' && name !== 'g0');
	}

	/**
	 * The position independent code gets its address with a call to:
	 *   retl; add %o7, %l7, %l7
	 * which changes a register that the other functions preserve. Returns its effect when it is
	 * the function at the target, where address is the one of the call, or null.
	 */
	function inlineCall(target, address) {
		const code = rizin.il_read_constant(target, 8);
		if (code === null || code >> 32n !== RETL) {
			return null;
		}
		const add = code & 0xffffffffn;
		const index = Number(add & 0x1fn);
		// add %o7, rs2, rd, with the same register in rs2 and rd
		if (add !== (0x8003c000n | (BigInt(index) << 25n) | BigInt(index)) || index < 16 || index > 23) {
			return null;
		}
		const name = 'l' + (index - 16);
		return { op: 'set', name, x: h.add({ op: 'var', name, kind: 'global' }, h.bitv(address, bits)) };
	}

	// the size of a returned struct, which the caller puts after the call as an invalid
	// instruction (unimp): the called function returns after it.
	const isCallData = il => h.contains(il, 'goto');

	return {
		isTailCall,
		isCallData,
		inlineCall,
		args: names => names.map(atCall),
		parameters: args => args.map(a => Object.assign({}, a, { reg: a.reg ? atCall(a.reg) : a.reg })),
		registers: status.registers.concat(Object.keys(LESS).map(name => ({ name, bits: 1 }))),
		entry: {
			status: CCR,
			values: status.entry.values.concat(Object.keys(LESS).map(name => {
				const [negative, overflow] = LESS[name].map(n => status.entry.values.find(v => v.name === n).x);
				return { name, x: h.xor(negative, overflow) };
			})),
		},
		effect: il => writeLess(readLess(status.effect(narrow(windows(il))))),
		clobbers: CLOBBERS,
		// the stack pointer of the 64 bits ABI is 2047 bytes below the top of the stack
		stackBias: bits === 64 ? 2047 : 0,
	};
}
