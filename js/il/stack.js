// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Stack variables: the memory accesses at a constant offset from the stack
 * pointer at the function entry become variables, when the address of the slot
 * never escapes. A slot has the name of the variable of rizin at the same offset
 * (which is also relative to the stack pointer at the entry), otherwise the one
 * rizin would give it: var_<hex>h below the entry stack pointer, arg_<hex>h above it.
 * The slots whose address escapes keep their memory semantics, but they are
 * named too: their accesses print as the variable and their address as &var.
 *
 * Runs on the SSA form: every version of every variable gets its offset from
 * the entry stack pointer (when it has one), then the accesses are collected
 * and the slots are rewritten. The SSA has to be built again after.
 *
 * Offsets are { off, anchor }: anchor is null for the entry stack pointer,
 * otherwise it names an aligned stack pointer (and esp, 0xfffffff0), which is
 * below its offset by 0..slack bytes. Offsets of the same anchor are exact
 * between them; offsets of different anchors are compared as ranges.
 */

import { isVar } from './lower.js';
import Fold from './fold.js';

const key = (name, ver) => name + '#' + ver;
// lattice of the offsets: undefined (not known yet), null (not an offset), { off, anchor }
const BOTTOM = null;
const MAX_ALIGNMENT = 0x1000n;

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

// name given by rizin to a stack variable (see rz_analysis_extract_vars)
function hexName(offset) {
	const abs = offset < 0n ? -offset : offset;
	return (offset < 0n ? 'var_' : 'arg_') + abs.toString(16) + 'h';
}

const same = (a, b) => a === b || (!!a && !!b && a.off === b.off && a.anchor === b.anchor && a.low === b.low);
// narrowest truncation of a stack address which still addresses the stack (the 16 bits
// addresses of the H8/300H in normal mode, whose registers have 32 bits)
const MIN_ADDRESS_BITS = 16;
const min = list => list.reduce((a, b) => (a < b ? a : b));
const json = e => JSON.stringify(e, (k, v) => (typeof v === 'bigint' ? v.toString() : v));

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
		this.roots = roots;
		this.sp = sp;
		this.bits = bits;
		this.stackArgs = stackArgs;
		this.offsets = new Map();
		// anchor => slack (the aligned value is up to slack bytes below its offset)
		this.anchors = new Map();
	}

	slack(anchor) {
		return anchor === null ? 0n : this.anchors.get(anchor);
	}

	// alignment mask (~(2^k - 1)) => 2^k - 1, otherwise null
	alignment(mask) {
		if (!mask || mask.op !== 'bitv') {
			return null;
		}
		const all = (1n << BigInt(mask.bits)) - 1n;
		const low = ~mask.value & all;
		return low > 0n && low < MAX_ALIGNMENT && (low & (low + 1n)) === 0n ? low : null;
	}

	// offset of the expression from the entry stack pointer: { off, anchor }, null or undefined.
	offset(e) {
		const at = this.partial(e);
		return at && at.low ? BOTTOM : at;
	}

	/*
	 * As offset(), but the result can have only its lower bits valid: { off, anchor, low }
	 * (i.e. er6 of the H8/300H, whose lower half is a copy of the one of the stack pointer).
	 */
	partial(e) {
		if (!e) {
			return BOTTOM;
		}
		if (isVar(e)) {
			if (e.name === this.sp && e.ver === 0) {
				return { off: 0n, anchor: null };
			}
			const k = key(e.name, e.ver);
			return this.offsets.has(k) ? this.offsets.get(k) : this.ssa.defs.has(k) ? undefined : BOTTOM;
		}
		if (e.op === 'cast' && e.bits >= this.bits && (!e.fill || e.fill.op === 'b0')) {
			// same width as the stack pointer (i.e. the result of an addition), or its zero
			// extension to the width of the addresses (i.e. the 16 bits pointers of the AVR)
			return this.offset(e.x);
		}
		if (e.op === 'cast' && e.bits >= MIN_ADDRESS_BITS && (!e.fill || e.fill.op === 'b0')) {
			// the lower bits of a stack address, which address the stack when the lifter
			// extends them to an address (i.e. the normal mode of the H8/300H)
			const base = this.partial(e.x);
			if (!base) {
				return base;
			}
			return base.low && base.low < e.bits ? BOTTOM : { off: base.off, anchor: base.anchor };
		}
		if ((e.op === 'add' || e.op === 'sub') && e.y && e.y.op === 'bitv') {
			const base = this.partial(e.x);
			if (!base) {
				return base;
			}
			const value = BigInt.asIntN(e.y.bits, e.y.value);
			const at = { off: e.op === 'add' ? base.off + value : base.off - value, anchor: base.anchor };
			return base.low ? Object.assign(at, { low: base.low }) : at;
		}
		if (e.op === 'append') {
			// the halves of a pointer written one at a time (i.e. Y of the AVR is r29:r28)
			const value = x => {
				const s = isVar(x) ? this.ssa.defs.get(key(x.name, x.ver)) : null;
				return s && s.kind === 'assign' && s.name === x.name ? s.x : x;
			};
			const whole = Fold.pure({ op: 'append', x: value(e.x), y: value(e.y) });
			if (whole.op !== 'append') {
				return this.offset(whole);
			}
			// only the lower half is a stack address (i.e. mov.w r7,r6 of the H8/300H)
			const low = e.y.bits >= MIN_ADDRESS_BITS ? this.offset(e.y) : BOTTOM;
			return low ? { off: low.off, anchor: low.anchor, low: e.y.bits } : low;
		}
		const low = e.op === 'logand' ? this.alignment(e.y) : null;
		if (low !== null) {
			// aligned stack pointer: a new anchor, below the offset by 0..low bytes.
			const base = this.offset(e.x);
			if (!base) {
				return base;
			}
			const anchor = json(e);
			this.anchors.set(anchor, this.slack(base.anchor) + low);
			return { off: base.off, anchor };
		}
		return BOTTOM;
	}

	// optimistic propagation of the offsets through the assignments and the phis.
	propagate() {
		const defs = Array.from(this.ssa.defs.entries());
		let changed = true;
		for (let round = 0; changed && round < 64; round++) {
			changed = false;
			for (const [k, s] of defs) {
				let value;
				const name = k.slice(0, k.lastIndexOf('#'));
				if (s.kind === 'assign' && s.name === name) {
					value = this.partial(s.x);
				} else if (s.kind === 'phi') {
					const known = Array.from(s.args.values())
						.map(a => this.partial(a))
						.filter(a => a !== undefined);
					if (known.length < 1) {
						value = undefined;
					} else {
						value = known.every(a => a && same(a, known[0])) ? known[0] : BOTTOM;
					}
				} else {
					value = BOTTOM;
				}
				if (value === undefined) {
					continue;
				}
				// the values only go down (unknown => offset => bottom).
				const old = this.offsets.get(k);
				const next = old === undefined || same(old, value) ? value : BOTTOM;
				if (!same(old, next)) {
					this.offsets.set(k, next);
					changed = true;
				}
			}
		}
		if (changed) {
			return false;
		}
		for (const [k] of defs) {
			if (!this.offsets.has(k)) {
				this.offsets.set(k, BOTTOM);
			}
		}
		return true;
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
		const stackish = e => !!this.offset(e);
		const expression = (parent, k) =>
			walk(parent, k, (e, p, c) => {
				if (e.op === 'load' || e.op === 'loadw') {
					const at = this.offset(e.key);
					if (at) {
						this.accesses.push({ at, bits: e.op === 'load' ? 8 : e.bits, load: e, parent: p, k: c });
						return false;
					}
					return true;
				}
				if (isVar(e) && e.name === this.sp && this.offset(e) === BOTTOM) {
					ok = false;
				}
				if (stackish(e)) {
					this.escapes.push({ at: this.offset(e), parent: p, k: c });
					return false;
				}
				return true;
			});
		for (const a of this.ssa.rpo) {
			const block = this.ssa.blocks.get(a);
			// stack addresses merged into a non-constant phi (i.e. p = cond ? &x : &y or loop pointer) escape.
			for (const phi of block.phis) {
				const phiOff = this.offsets.get(key(phi.name, phi.vers[phi.name]));
				if (phiOff) {
					continue;
				}
				for (const arg of phi.args.values()) {
					const at = this.offset(arg);
					if (at && arg.name !== this.sp) {
						this.escapes.push({ at, parent: null, k: null });
					}
				}
			}
			const stmts = block.stmts.concat(block.term ? [block.term] : []);
			for (const s of stmts) {
				if (s.kind === 'live') {
					// like the hidden registers of a call, they are not accesses.
					continue;
				}
				if (s.kind === 'effect') {
					if (!s.il || s.uses.some(stackish) || s.uses.some(u => u.name === this.sp)) {
						return false;
					}
					if (s.cond) {
						expression(s, 'cond');
					}
					continue;
				}
				if (s.kind === 'assign' && stackish(s.x)) {
					// a copy of a stack address (i.e. the frame pointer): followed by its uses.
					continue;
				}
				if (s.kind === 'store') {
					const at = this.offset(s.key);
					if (at) {
						this.accesses.push({ at, bits: s.bits || 8, store: s });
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
	 * Groups the accesses by slot (anchor and offset) and decides what each
	 * slot becomes:
	 * - promoted: same size in all the accesses, no overlap with other slots,
	 *   not part of an object whose address escapes; with the arguments on the
	 *   stack it must be read too (otherwise it can be an argument of a call),
	 *   except the saved registers;
	 * - named: like promoted, but part of an escaping object (memory semantics);
	 * - nothing: the accesses stay as they are.
	 * The size of an escaping object is unknown, so it covers everything from
	 * the escaping address to the next escaping one, to the area where the
	 * registers are saved (stores of entry values) or to the entry stack pointer.
	 */
	classify() {
		const slots = new Map();
		const slotOf = at => {
			const id = (at.anchor || '') + '@' + at.off;
			if (!slots.has(id)) {
				slots.set(id, { id, off: at.off, anchor: at.anchor, sizes: new Set(), loaded: false, saved: 0, other: 0 });
			}
			return slots.get(id);
		};
		this.accesses.forEach(a => {
			const slot = slotOf(a.at);
			slot.sizes.add(a.bits);
			if (a.load) {
				slot.loaded = true;
				return;
			}
			// i.e. *(sp - 8) = rbp or *(sp - 0x14) = (uint32_t)edi
			const v = a.store.value && a.store.value.op === 'cast' ? a.store.value.x : a.store.value;
			if (isVar(v) && v.ver === 0 && v.name !== this.sp) {
				slot.saved++;
				if (this.ssa.args && this.ssa.args.has(v.name)) {
					slot.isArgSave = true;
				}
			} else {
				slot.other++;
			}
		});
		const list = Array.from(slots.values());
		list.forEach(s => {
			s.maxBits = Math.max(...s.sizes);
			s.size = BigInt(Math.ceil(s.maxBits / this.ssa.unitBits));
			// the possible bytes, from the entry stack pointer
			s.lo = s.off - this.slack(s.anchor);
			s.hi = s.off + s.size;
		});
		const overlap = (a, b) => (a.anchor === b.anchor ? a.off < b.hi && b.off < a.hi : a.lo < b.hi && b.lo < a.hi);
		const bad = new Set();
		const escaped = new Set();
		list.forEach(s => {
			if (s.sizes.size !== 1 || Number(s.size) * this.ssa.unitBits !== s.maxBits || list.some(o => o !== s && overlap(s, o))) {
				bad.add(s);
			}
		});
		// escaping objects, as ranges of possible bytes (exclude argument-register stores which can initialize struct fields)
		const saves = list.filter(s => s.saved > 0 && s.other < 1 && !s.isArgSave).map(s => s.lo);
		const starts = this.escapes.map(e => e.at.off - this.slack(e.at.anchor));
		starts.forEach(start => {
			const ends = starts.filter(x => x > start).concat(saves.filter(x => x > start), start < 0n ? [0n] : []);
			const end = ends.length ? min(ends) : null;
			list.forEach(s => s.hi > start && (end === null || s.lo < end) && escaped.add(s));
		});
		list.forEach(s => {
			if (bad.has(s)) {
				s.kind = null;
			} else if (escaped.has(s) || (this.stackArgs && !s.loaded && !(s.saved > 0 && s.other < 1))) {
				s.kind = 'named';
			} else {
				s.kind = 'promoted';
			}
		});
		this.slots = slots;
		this.names(list);
	}

	// names of the slots and of the escaping addresses (unique).
	names(list) {
		const used = new Map();
		// the arguments on the stack have their own names. When an argument comes in a register,
		// its slot is a copy: they share the name only if the slot is a simple variable, which
		// has versions (the memory of an object can change while the register does not).
		const argument = (off, anchor, isVariable) => {
			const param = anchor ? null : this.ssa.params.get(off);
			return param && (isVariable || !param.isCopy) ? param.name : null;
		};
		// the offsets of an aligned stack pointer are not the ones of rizin.
		const rizinName = (off, anchor) => (anchor ? null : this.ssa.stackNames.get(off) || null);
		const name = (off, anchor, isVariable) => {
			const id = (anchor || '') + '@' + off;
			const position = anchor ? off : off - this.ssa.stackBias;
			const base = argument(position, anchor, isVariable) || rizinName(position, anchor) || hexName(position);
			let n = base;
			for (let i = 1; used.has(n) && used.get(n) !== id; i++) {
				n = base + '_' + i;
			}
			used.set(n, id);
			return n;
		};
		list.filter(s => s.kind).forEach(s => {
			s.name = name(s.off, s.anchor, s.kind === 'promoted');
		});
		this.escapes.forEach(e => {
			const slot = this.slots.get((e.at.anchor || '') + '@' + e.at.off);
			e.name = slot && slot.name ? slot.name : name(e.at.off, e.at.anchor, false);
			e.slot = slot && slot.kind ? slot : null;
		});
	}

	/**
	 * Size in bytes of an object known only by its address: up to the next
	 * slot or escaping address with the same anchor, or up to the entry stack pointer.
	 */
	objectSize(at) {
		const above = Array.from(this.slots.values())
			.filter(s => s.anchor === at.anchor && s.off > at.off)
			.map(s => s.off)
			.concat(this.escapes.filter(e => e.at.anchor === at.anchor && e.at.off > at.off).map(e => e.at.off));
		const end = above.length ? min(above) : at.off < 0n ? 0n : at.off + 1n;
		return end - at.off;
	}

	/**
	 * Rewrites the accesses; returns { promoted: name => bits, named: name => { bits, size },
	 * at: name => { off, anchor } }.
	 */
	run() {
		const result = { promoted: new Map(), named: new Map(), at: new Map() };
		if (!this.sp) {
			return result;
		}
		if (!this.propagate() || !this.collect()) {
			return result;
		}
		this.classify();
		const position = at => (at.anchor || '') + '@' + at.off;
		// size (bits) of the variable of an escape, 0 for the arrays.
		const unitBits = this.ssa.unitBits;
		const sizeOf = e => (e.slot ? Number(e.slot.size) * unitBits : this.objectSize(e.at) ? 0 : unitBits);
		const objects = new Map(this.escapes.filter(e => !e.slot).map(e => [position(e.at), e]));
		// the stores become assignments at the end: their value can be a load or an address to rewrite.
		const stores = [];
		this.accesses.forEach(a => {
			const slot = this.slots.get(position(a.at));
			if (!slot || !slot.kind) {
				// accessed with different sizes: the address is still the one of a known object.
				const object = objects.get(position(a.at));
				if (object) {
					(a.store || a.load).key = { op: 'addrof', name: object.name, bits: this.bits, size: sizeOf(object) };
				}
				return;
			}
			const bits = Number(slot.size) * unitBits;
			result.at.set(slot.name, { off: slot.off, anchor: slot.anchor });
			if (slot.kind === 'named') {
				result.named.set(slot.name, { bits, size: null });
				const address = { op: 'addrof', name: slot.name, bits: this.bits, size: bits };
				if (a.store) {
					a.store.key = address;
				} else {
					a.load.key = address;
				}
				return;
			}
			result.promoted.set(slot.name, bits);
			if (a.store) {
				stores.push({ s: a.store, name: slot.name, bits });
				return;
			}
			a.parent[a.k] = { op: 'var', name: slot.name, kind: 'local', bits };
		});
		this.escapes.forEach(e => {
			if (!e.parent) {
				return;
			}
			result.at.set(e.name, e.at);
			if (!e.slot) {
				// only the address is known (i.e. a buffer): an array up to the next object.
				result.named.set(e.name, { bits: unitBits, size: this.objectSize(e.at) });
			} else if (!result.named.has(e.name)) {
				result.named.set(e.name, { bits: Number(e.slot.size) * unitBits, size: null });
			}
			const address = { op: 'addrof', name: e.name, bits: this.bits, size: sizeOf(e) };
			const node = e.parent[e.k];
			const def = isVar(node) && node.name !== this.sp ? this.ssa.defs.get(key(node.name, node.ver)) : null;
			if (def && def.kind === 'assign' && def.name === node.name) {
				// a register holding the address (i.e. a hidden call argument): its assignment shows it.
				def.x = address;
			} else if (!def || def.kind === 'phi') {
				e.parent[e.k] = address;
			}
		});
		stores.forEach(({ s, name, bits }) => {
			s.kind = 'assign';
			s.name = name;
			s.x = s.value;
			s.bits = bits;
			delete s.key;
			delete s.value;
		});
		return result;
	}
}
