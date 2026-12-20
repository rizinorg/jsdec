// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * SPARC rules (see arch.js).
 *
 * The calling convention has the registers seen by the called function, after its
 * save (i0-i5); the caller sets the same ones as o0-o5, in its register window.
 *
 * save and restore change the register window: the lifter stores the registers of the
 * caller in the memory of the windows (indexed by cwp) and loads them back. Here they are
 * copied into variables, which are removed when nothing uses them.
 */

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

	function effect(il) {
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
		effect,
		clobbers: CLOBBERS,
		// the stack pointer of the 64 bits ABI is 2047 bytes below the top of the stack
		stackBias: bits === 64 ? 2047 : 0,
	};
}
