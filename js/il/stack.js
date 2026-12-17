// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Stack variables: the memory accesses at a constant offset from the stack
 * pointer at the function entry become variables (var_<hex> below it,
 * arg_<hex> above it), when the address of the slot never escapes.
 *
 * Runs on the SSA form: every version of every variable gets its offset from
 * the entry stack pointer (when it has one), then the accesses are collected
 * and the promotable slots are rewritten. The SSA has to be built again after.
 */

import { isVar } from './lower.js';

const key = (name, ver) => name + '#' + ver;
// lattice of the offsets: undefined (not known yet), null (not an offset), BigInt
const BOTTOM = null;

// calls fn(node, parent, k) on every node of the expression (parent[k] === node).
function walk(parent, k, fn) {
	const e = parent[k];
	if (!e || typeof e !== 'object') {
		return;
	}
	if (fn(e, parent, k) === false) {
		return;
	}
	Object.keys(e).forEach(c => c !== 'op' && walk(e, c, fn));
}

function hexName(prefix, offset) {
	const abs = offset < 0n ? -offset : offset;
	return prefix + abs.toString(16);
}

export default class StackVariables {
	/**
	 * @param {SSA} ssa - in SSA form
	 * @param {Function} roots - roots(stmt) => [[object, key]] of the expressions read
	 * @param {string} sp - name of the stack pointer
	 * @param {number} bits - width of the stack pointer
	 * @param {boolean} stackArgs - the calls take their arguments from the stack
	 */
	constructor(ssa, roots, sp, bits, stackArgs) {
		this.ssa = ssa;
		this.stackArgs = stackArgs;
		this.bits = bits;
		this.roots = roots;
		this.sp = sp;
		this.offsets = new Map();
	}

	// offset of the expression from the entry stack pointer: BigInt, null or undefined.
	offset(e) {
		if (!e) {
			return BOTTOM;
		}
		if (isVar(e)) {
			if (e.name === this.sp && e.ver === 0) {
				return 0n;
			}
			const k = key(e.name, e.ver);
			return this.offsets.has(k) ? this.offsets.get(k) : this.ssa.defs.has(k) ? undefined : BOTTOM;
		}
		if (e.op === 'cast' && e.bits === this.bits && (!e.fill || e.fill.op === 'b0')) {
			// same width as the stack pointer (i.e. the result of an addition)
			return this.offset(e.x);
		}
		if ((e.op === 'add' || e.op === 'sub') && e.y && e.y.op === 'bitv') {
			const base = this.offset(e.x);
			if (typeof base !== 'bigint') {
				return base;
			}
			const value = BigInt.asIntN(e.y.bits, e.y.value);
			return e.op === 'add' ? base + value : base - value;
		}
		return BOTTOM;
	}

	// optimistic propagation of the offsets through the assignments and the phis.
	propagate() {
		const defs = Array.from(this.ssa.defs.entries());
		for (let round = 0, changed = true; changed && round < 64; round++) {
			changed = false;
			for (const [k, s] of defs) {
				let value;
				const name = k.slice(0, k.lastIndexOf('#'));
				if (s.kind === 'assign' && s.name === name) {
					value = this.offset(s.x);
				} else if (s.kind === 'phi') {
					const args = Array.from(s.args.values()).map(a => this.offset(a));
					const known = args.filter(a => a !== undefined);
					if (known.length < 1) {
						value = undefined;
					} else if (known.every(a => typeof a === 'bigint' && a === known[0])) {
						value = known[0];
					} else {
						value = BOTTOM;
					}
				} else {
					value = BOTTOM;
				}
				if (value !== undefined && this.offsets.get(k) !== value) {
					// the values only go down (unknown => offset => bottom).
					const old = this.offsets.get(k);
					this.offsets.set(k, old === undefined || old === value ? value : BOTTOM);
					changed = changed || old !== this.offsets.get(k);
				}
			}
		}
		this.offsets.forEach((v, k) => v === undefined && this.offsets.set(k, BOTTOM));
	}

	/**
	 * Collects the accesses and the escaping addresses; returns false when the
	 * stack cannot be analyzed (the stack pointer gets an unknown value or an
	 * opaque instruction uses a stack address).
	 */
	collect() {
		this.accesses = [];
		this.escapes = [];
		let ok = true;
		const stackish = e => typeof this.offset(e) === 'bigint';
		const expression = (parent, k) => walk(parent, k, (e, p, c) => {
			if (e.op === 'load' || e.op === 'loadw') {
				const offset = this.offset(e.key);
				if (typeof offset === 'bigint') {
					this.accesses.push({ offset, bits: e.op === 'load' ? 8 : e.bits, node: e, parent: p, k: c });
					return false;
				}
				return true;
			}
			if (isVar(e) && e.name === this.sp && this.offset(e) === BOTTOM) {
				ok = false;
			}
			if (stackish(e)) {
				this.escapes.push(this.offset(e));
				return false;
			}
			return true;
		});
		for (const a of this.ssa.rpo) {
			const block = this.ssa.blocks.get(a);
			const stmts = block.stmts.concat(block.term ? [block.term] : []);
			for (const s of stmts) {
				if (s.kind === 'effect') {
					if (s.uses.some(stackish) || s.uses.some(u => u.name === this.sp)) {
						return false;
					}
					if (s.cond) {
						expression(s, 'cond');
					}
					continue;
				}
				if (s.kind === 'assign' && stackish(s.x)) {
					// a copy of a stack address (i.e. the frame pointer): followed by its uses.
					walk(s, 'x', e => !stackish(e));
					continue;
				}
				if (s.kind === 'store') {
					const offset = this.offset(s.key);
					if (typeof offset === 'bigint') {
						this.accesses.push({ offset, bits: s.bits || 8, store: s });
					} else {
						expression(s, 'key');
					}
					expression(s, 'value');
					continue;
				}
				this.roots(s).forEach(([o, k]) => expression(o, k));
			}
		}
		return ok;
	}

	/**
	 * Slots which can become variables: same size in all the accesses, no
	 * overlap with other accesses, and not part of an object whose address
	 * escapes. The size of such object is unknown, so it covers everything from
	 * the escaping address to the next escaping one, to the area where the
	 * registers are saved (stores of entry values) or to the entry stack pointer.
	 * With the arguments on the stack, the slots which are never read stay in
	 * memory, because they can be arguments of a call.
	 */
	slots() {
		const saved = new Set();
		const other = new Set();
		const loaded = new Set();
		this.accesses.forEach(a => {
			if (!a.store) {
				loaded.add(a.offset);
				return;
			}
			// i.e. *(sp - 8) = rbp or *(sp - 0x14) = (uint32_t)edi
			const v = a.store.value && a.store.value.op === 'cast' ? a.store.value.x : a.store.value;
			(isVar(v) && v.ver === 0 && v.name !== this.sp ? saved : other).add(a.offset);
		});
		const saves = Array.from(saved).filter(o => !other.has(o));
		const escapes = this.escapes.slice().sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
		const sizes = new Map();
		this.accesses.forEach(a => {
			if (!sizes.has(a.offset)) {
				sizes.set(a.offset, new Set());
			}
			sizes.get(a.offset).add(a.bits);
		});
		const offsets = Array.from(sizes.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
		const bad = new Set();
		escapes.forEach(o => {
			const ends = escapes.filter(x => x > o).concat(saves.filter(x => x > o), o < 0n ? [0n] : []);
			const end = ends.length ? ends.reduce((a, b) => (a < b ? a : b)) : null;
			offsets.forEach(x => x >= o && (end === null || x < end) && bad.add(x));
		});
		if (this.stackArgs) {
			offsets.forEach(x => !loaded.has(x) && bad.add(x));
		}
		const slots = new Map();
		offsets.forEach((o, i) => {
			const bits = Array.from(sizes.get(o));
			if (bad.has(o) || bits.length !== 1 || bits[0] % 8 !== 0) {
				return;
			}
			const end = o + BigInt(bits[0] / 8);
			const prev = offsets[i - 1];
			const next = offsets[i + 1];
			const prevEnd = prev === undefined ? null : prev + BigInt(Math.max(...sizes.get(prev)) / 8);
			if ((next !== undefined && next < end) || (prevEnd !== null && prevEnd > o)) {
				return;
			}
			slots.set(o, { name: hexName(o < 0n ? 'var_' : 'arg_', o), bits: bits[0] });
		});
		return slots;
	}

	/**
	 * Rewrites the accesses to the promotable slots; returns the promoted
	 * variables (name => bits), empty when nothing changed.
	 */
	run() {
		const promoted = new Map();
		if (!this.sp) {
			return promoted;
		}
		this.propagate();
		if (!this.collect()) {
			return promoted;
		}
		const slots = this.slots();
		this.accesses.forEach(a => {
			const slot = slots.get(a.offset);
			if (!slot) {
				return;
			}
			promoted.set(slot.name, slot.bits);
			if (a.store) {
				const s = a.store;
				s.kind = 'assign';
				s.name = slot.name;
				s.x = s.value;
				s.bits = slot.bits;
				delete s.key;
				delete s.value;
				return;
			}
			a.parent[a.k] = { op: 'var', name: slot.name, kind: 'local', bits: slot.bits };
		});
		return promoted;
	}
}
