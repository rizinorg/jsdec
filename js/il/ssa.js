// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * SSA form of the lowered blocks (see lower.js), used to remove the dead code
 * and to inline the expressions into their uses.
 *
 * - every variable use gets `ver` (0 is the value at the function entry)
 *   and every definition gets a new version (stmt.vers maps name => version);
 * - phi nodes are kept separately in block.phis;
 * - the output is printed without versions and phis, which is correct because
 *   the inlining never moves a use after a redefinition of what it reads.
 */

import Fold from './fold.js';
import { clone, isVar, reads } from './lower.js';
import StackVariables from './stack.js';

const key = (name, ver) => name + '#' + ver;

// [object, key] pairs holding the expressions read by a statement or terminator.
function roots(s) {
	if (!s) {
		return [];
	}
	switch (s.kind) {
		case 'assign':
			return [[s, 'x']];
		case 'store':
			return [[s, 'key'], [s, 'value']];
		case 'call':
			return [[s, 'target']].concat(
				s.args.map((_, i) => [s.args, i]),
				(s.hidden || []).map((_, i) => [s.hidden, i]),
				s.sp ? [[s, 'sp']] : []
			);
		case 'live':
			return s.uses.map((_, i) => [s.uses, i]);
		case 'effect':
			return s.uses.map((_, i) => [s.uses, i]).concat(s.cond ? [[s, 'cond']] : []);
		case 'switch':
			return s.guard ? [[s, 'x'], [s, 'guard']] : [[s, 'x']];
		case 'return':
			return [[s, 'x']].concat((s.outputs || []).map((_, i) => [s.outputs, i]));
		case 'cond':
		case 'goto':
			return [[s, 'x']];
		default:
			return [];
	}
}

// expressions where the definitions can be inlined (the uses of an effect are not).
function inlineRoots(s) {
	if (s.kind === 'effect') {
		return s.cond ? [[s, 'cond']] : [];
	} else if (s.kind === 'live') {
		return [];
	} else if (s.kind === 'call') {
		// the hidden registers are not printed.
		return roots(s).filter(([o]) => o !== s.hidden);
	} else if (s.kind === 'return') {
		// the other results are only kept
		return [[s, 'x']];
	}
	return roots(s);
}

// true when the use of name#ver can receive an inlined expression.
function canReceive(s, name, ver) {
	const used = list => list.some(x => x.name === name && x.ver === ver);
	if (s.kind === 'phi' || s.kind === 'live') {
		return false;
	} else if (s.kind === 'effect') {
		return !!s.cond && !used(s.uses);
	} else if (s.kind === 'call') {
		return !used(s.hidden || []);
	} else if (s.kind === 'return') {
		return !used(s.outputs || []);
	}
	return true;
}

function defsOf(s) {
	switch (s.kind) {
		case 'assign':
		case 'phi':
			return [s.name];
		case 'call':
		case 'effect':
			return s.defs;
		default:
			return [];
	}
}

// calls fn on every variable node of the expression.
function visit(e, fn) {
	if (!e || typeof e !== 'object') {
		return;
	}
	if (isVar(e)) {
		fn(e);
		return;
	}
	Object.keys(e).forEach(k => k !== 'op' && visit(e[k], fn));
}

// true when the expression reads only the arguments of the function (the variables of the
// signature, which are never set: a register keeps its name in all its versions) and no memory.
function isEntryOnly(e) {
	let entry = true;
	visit(e, v => {
		entry = entry && v.ver === 0 && v.kind === 'local';
	});
	return entry && loads(e).length === 0;
}

// replaces the uses of name#ver with a copy of value.
function substitute(e, name, ver, value) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (isVar(e)) {
		return e.name === name && e.ver === ver ? clone(value) : e;
	}
	const n = Array.isArray(e) ? [] : {};
	Object.keys(e).forEach(k => {
		n[k] = k === 'op' ? e[k] : substitute(e[k], name, ver, value);
	});
	return n;
}

const isConstant = e => !!e && (e.op === 'bitv' || e.op === 'b0' || e.op === 'b1');

// cheap expressions are inlined in every use (i.e. x, 1, x + 1).
function isCheap(e) {
	const leaf = x => x && (isVar(x) || x.op === 'bitv' || x.op === 'b0' || x.op === 'b1');
	if (leaf(e)) {
		return true;
	}
	if (e.op === 'cast') {
		return leaf(e.x);
	}
	if (['add', 'sub', 'logand', 'logor', 'logxor', 'shiftl', 'shiftr'].includes(e.op)) {
		return isVar(e.x) && e.y && e.y.op === 'bitv';
	}
	if (['eq', 'ule', 'ult', 'sle', 'slt'].includes(e.op)) {
		// comparisons of variables and constants (i.e. flags)
		return leaf(e.x) && leaf(e.y);
	}
	if (e.op === 'inv') {
		return isCheap(e.x);
	}
	return false;
}

// loads of an expression: [{ key, bits }]
function loads(e, out = []) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (e.op === 'load') {
		out.push({ key: e.key, bits: 8 });
	} else if (e.op === 'loadw') {
		out.push({ key: e.key, bits: e.bits });
	}
	Object.keys(e).forEach(k => k !== 'op' && loads(e[k], out));
	return out;
}

// true when the effect can leave the instruction.
function hasJump(e) {
	return !!e && typeof e === 'object' && (e.op === 'jmp' || Object.keys(e).some(k => k !== 'op' && hasJump(e[k])));
}

const isNop = e => !e || e.op === 'nop' || e.op === 'empty';

// the effect without the writes of the variables.
function withoutSets(e, names) {
	if (isNop(e)) {
		return { op: 'nop' };
	}
	switch (e.op) {
		case 'set':
			return names.has(e.name) ? { op: 'nop' } : e;
		case 'seq': {
			const list = e.list.map(x => withoutSets(x, names)).filter(x => !isNop(x));
			return list.length > 1 ? { op: 'seq', list } : list[0] || { op: 'nop' };
		}
		case 'branch': {
			const t = withoutSets(e.t, names);
			const f = withoutSets(e.f, names);
			return isNop(t) && isNop(f) ? { op: 'nop' } : Object.assign({}, e, { t, f });
		}
		case 'repeat':
			return Object.assign({}, e, { body: withoutSets(e.body, names) });
		default:
			return e;
	}
}

// address as { base, offset }: base is null for constant addresses.
function decompose(key) {
	if (key && key.op === 'bitv') {
		return { base: null, offset: key.value };
	}
	if (key && (key.op === 'add' || key.op === 'sub') && key.y && key.y.op === 'bitv') {
		const value = BigInt.asIntN(key.y.bits, key.y.value);
		return { base: key.x, offset: key.op === 'add' ? value : -value };
	}
	return { base: key, offset: 0n };
}

// x, &var, x + c, x - c (and their casts): the values which can be a stack address.
function mayBeAddress(e) {
	if (e && e.op === 'cast') {
		e = e.x;
	}
	if (e && (e.op === 'add' || e.op === 'sub') && e.y && e.y.op === 'bitv') {
		e = e.x;
	}
	return isVar(e) || (!!e && e.op === 'addrof');
}

// nodes of an expression, used to limit the copies of the local variables.
function size(e) {
	if (!e || typeof e !== 'object') {
		return 0;
	}
	return 1 + Object.keys(e).reduce((n, k) => n + (k === 'op' ? 0 : size(e[k])), 0);
}

// maximum number of nodes added by copying a local variable in its uses.
const LOCAL_COPY_BUDGET = 24;

// cheap boolean comparisons (i.e. the flags)
function isComparison(e) {
	return isCheap(e) && ['eq', 'ule', 'ult', 'sle', 'slt', 'inv'].includes(e.op);
}

function isSideEffect(s) {
	return s.kind === 'store' || s.kind === 'call' || s.kind === 'effect' || s.kind === 'live' || !!s.system;
}

export default class SSA {
	/**
	 * @param {Map} blocks - address => block with stmts, term, jump, fail, cases
	 * @param {BigInt} entry
	 * @param {ILPrinter} printer - used for the register widths
	 */
	constructor(blocks, entry, printer, context) {
		this.blocks = blocks;
		this.entry = entry;
		this.printer = printer;
		this.defs = new Map();
		// stack pointer: its memory is not the one of constant addresses.
		this.stack = new Set([context.sp].filter(x => !!x));
		this.sp = context.sp;
		this.args = new Set(context.args || []);
		this.outputs = context.outputs || [];
		this.stackArgs = !!context.stack_args;
		this.lr = context.lr;
		// the type of the returned value is not known
		this.returnsUnknown = !!context.returnsUnknown;
		this.ret = context.returnsVoid ? null : context.returned;
		this.pc = context.pc;
		// offset from the entry stack pointer => { name, isCopy } of the argument
		this.params = context.params || new Map();
		// offset from the entry stack pointer => name of the stack variable of rizin
		this.stackNames = context.stackNames || new Map();
		// offset of the top of the stack from the stack pointer (see arch.js)
		this.stackBias = BigInt(context.stackBias || 0);
		// isFunction(address) => true when a function starts there
		this.isFunction = context.isFunction || (() => false);
		// isVolatile(address) => true when a read of the data address can differ from the value
		// written there before (i.e. a memory mapped register, see volatile in arch.js)
		this.isVolatile = context.isVolatile || (() => false);
		// width of the addresses
		this.addressBits = context.mem_key_bits || context.pc_bits || 32;
		// bits of each address of the memory: 8, unless it is word addressed (see units in arch.js)
		this.unitBits = 8 * (context.addressUnit || 1);
		// size of a stack slot in addresses: one word for a word addressed memory, otherwise a pointer
		this.slot = context.addressUnit > 1 ? 1 : this.addressBits / 8;
	}

	/**
	 * True when the two memory accesses may overlap.
	 */
	mayAlias(a, b) {
		const x = decompose(a.key);
		const y = decompose(b.key);
		const overlap = () => {
			const xs = x.offset;
			const ys = y.offset;
			const size = bits => BigInt(Math.ceil(Math.max(bits, this.unitBits) / this.unitBits));
			return xs < ys + size(b.bits) && ys < xs + size(a.bits);
		};
		if (!x.base && !y.base) {
			return overlap();
		}
		if (x.base && y.base && Fold.equal(x.base, y.base)) {
			return overlap();
		}
		const isStack = base => !!base && ((isVar(base) && this.stack.has(base.name)) || base.op === 'addrof');
		if ((!x.base && isStack(y.base)) || (!y.base && isStack(x.base))) {
			return false;
		}
		return true;
	}

	/**
	 * True when the statement may change the memory read by the expression.
	 */
	clobbersMemory(s, read) {
		if (s.kind === 'call' || s.kind === 'effect' || s.system) {
			// a system register can change how the memory is accessed (i.e. interrupts, address translation).
			return true;
		}
		if (s.kind !== 'store') {
			return false;
		}
		const store = { key: s.key, bits: s.bits || 8 };
		return read.some(l => this.mayAlias(l, store));
	}

	run() {
		const hasLive = this.addLive();
		this.construct();
		this.dropUnsetReturns();
		if (hasLive) {
			this.keepHiddenWrites();
		}
		this.simplify();
		this.updateLive(false);
		if (this.stackArguments()) {
			this.simplify();
		}
		// the stack slots which become variables need their own versions.
		this.locals = new StackVariables(this, roots, this.sp, this.addressBits, this.stackArgs).run();
		if (this.locals.promoted.size + this.locals.named.size > 0) {
			this.construct();
			this.simplify();
			this.updateLive(false);
		}
		if (this.returns()) {
			this.construct();
			this.dropUnsetReturns();
			this.simplify();
		}
		this.updateLive(true);
		this.blocks.forEach(b => {
			b.stmts = b.stmts.filter(s => s.kind !== 'live');
		});
		this.used = this.uses();
	}

	/**
	 * When the type of the function is unknown, a return register which is never written is not
	 * a result (an argument which is moved there is one). The copies between the names that a
	 * register has in two windows are not writes (see effect in arch.js).
	 */
	dropUnsetReturns() {
		if (!this.returnsUnknown) {
			return;
		}
		const isUnset = (x, seen) => {
			if (!isVar(x) || this.isEntryValue(x)) {
				return isVar(x);
			}
			const k = key(x.name, x.ver);
			if (seen.has(k)) {
				// a loop: the other values decide
				return true;
			}
			seen.add(k);
			const def = this.defs.get(k);
			if (def && def.kind === 'phi') {
				return Array.from(def.args.values()).every(arg => isUnset(arg, seen));
			}
			return !!def && def.kind === 'assign' && !!def.copy && isUnset(def.x, seen);
		};
		this.blocks.forEach(b => {
			if (b.term && b.term.kind === 'return' && b.term.x && isUnset(b.term.x, new Set())) {
				b.term.x = null;
			}
		});
	}

	/**
	 * The code outside the function where a block jumps can read any register, so the
	 * values which are not used by the function are kept there; the flags (less than a
	 * byte) are not. The destination of an indirect jump is known only after the
	 * simplifications (see updateLive). Returns false when there are no such jumps.
	 */
	addLive() {
		const isExit = t => !!t && (t.kind === 'goto' || (t.kind === 'tail' && t.target.op === 'bitv' && !this.isFunction(t.target.value)));
		const exits = Array.from(this.blocks.values()).filter(b => isExit(b.term));
		if (!exits.length) {
			return false;
		}
		const names = new Set();
		this.blocks.forEach(b => b.stmts.forEach(s => defsOf(s).forEach(name => names.add(name))));
		const regs = Array.from(names).filter(name => name !== this.pc && this.printer.regs.get(name) >= 8);
		exits.forEach(b => b.stmts.push({ kind: 'live', uses: regs.map(name => ({ op: 'var', name, kind: 'global' })), op: b.term.op }));
		return true;
	}

	/**
	 * Keeps at the jumps outside the function only the registers whose writes would not
	 * be visible, i.e. a0 = 0x1000: the other values are already part of the output. A
	 * phi is not output: a value carried around a loop and read only there and outside
	 * the function would else be dropped with the loop's copy of it.
	 */
	keepHiddenWrites() {
		const uses = this.uses();
		const isHidden = e => {
			const k = key(e.name, e.ver);
			const def = this.defs.get(k);
			return !!def && (def.kind === 'assign' || def.kind === 'phi') && uses.get(k).every(u => u.stmt.kind === 'live' || u.stmt.kind === 'phi');
		};
		this.blocks.forEach(b => {
			b.stmts.filter(s => s.kind === 'live').forEach(s => {
				s.uses = s.uses.filter(isHidden);
			});
			b.stmts = b.stmts.filter(s => s.kind !== 'live' || s.uses.length > 0);
		});
		this.construct();
	}

	/**
	 * Removes the registers which are not needed after the function: the ones with the same
	 * value they had at its start, and all of them when the jump stays in the function, goes
	 * to another one or its destination is unknown (i.e. a call through a pointer).
	 */
	updateLive(final = true) {
		const isEntry = e => {
			const def = this.defs.get(key(e.name, e.ver));
			return e.ver === 0 || (!!def && def.kind === 'assign' && (!!def.isEntry || (isVar(def.x) && def.x.name === e.name && def.x.ver === 0)));
		};
		const returnRegs = new Set([this.ret].concat(this.outputs).filter(Boolean));
		let changed = false;
		this.blocks.forEach(b => {
			const live = b.stmts.find(s => s.kind === 'live');
			if (!live) {
				return;
			}
			const dst = b.term.kind === 'tail' ? b.term.target : b.term.x;
			// 0 is a relocation which is not resolved
			const isOutside = dst.op === 'bitv' && dst.value !== 0n && !this.blocks.has(dst.value) && !this.isFunction(dst.value);
			let uses;
			if (isOutside) {
				uses = live.uses.filter(e => !isEntry(e));
			} else if (!final && b.term.kind === 'goto' && this.lr && returnRegs.size) {
				// indirect jump may turn into a return after stack promotion (i.e. restored lr).
				uses = live.uses.filter(e => returnRegs.has(e.name));
			} else {
				uses = [];
			}
			if (uses.length === live.uses.length) {
				return;
			}
			changed = true;
			live.uses = uses;
			if (!uses.length) {
				b.stmts = b.stmts.filter(s => s !== live);
			}
		});
		if (changed) {
			this.construct();
			this.simplify();
		}
	}

	/**
	 * Jumps to the return address of the function (i.e. restored from the
	 * stack: var_8 = ra; ... goto *var_8) become returns.
	 * Returns true when something changed.
	 */
	returns() {
		if (!this.lr) {
			return false;
		}
		const entry = e => isVar(e) && e.name === this.lr && e.ver === 0;
		// the copies followed back to the entry value (i.e. tms320 c6x: a13 = b3; ...; _bg0 = a13; goto *_bg0)
		const MAX_COPIES = 8;
		const returnAddress = (e, depth = 0) => {
			if (e && e.op === 'logand' && e.x && e.y && (e.x.op === 'bitv' || e.y.op === 'bitv')) {
				// the lowest bits are not part of the address (i.e. arm/thumb, ppc)
				e = e.y.op === 'bitv' ? e.x : e.y;
			}
			if (entry(e)) {
				return true;
			}
			const def = isVar(e) ? this.defs.get(key(e.name, e.ver)) : null;
			return !!def && def.kind === 'assign' && depth < MAX_COPIES && returnAddress(def.x, depth + 1);
		};
		let changed = false;
		this.blocks.forEach(b => {
			if (b.term && b.term.kind === 'goto' && returnAddress(b.term.x)) {
				b.term = {
					kind: 'return',
					x: this.ret ? { op: 'var', name: this.ret, kind: 'global' } : null,
					outputs: this.outputs.map(name => ({ op: 'var', name, kind: 'global' })),
					op: b.term.op,
				};
				b.stmts = b.stmts.filter(s => s.kind !== 'live');
				changed = true;
			}
		});
		return changed;
	}

	/**
	 * Builds the SSA form of the statements (again: the versions and the phis are replaced).
	 */
	construct() {
		this.defs = new Map();
		this.blocks.forEach(b => b.stmts.forEach(s => delete s.vers));
		this.cfg();
		this.dominators();
		this.placePhis();
		this.rename();
		this.preserved();
		this.deadCode();
	}

	/**
	 * Variables still used after the simplifications, i.e. the stack ones and the
	 * temporaries (which are not registers): [{ name, bits, size }]; size is set for the
	 * arrays (objects known only by their address). The stack variables come first, sorted
	 * by their offset (the ones of an aligned stack pointer after the others, by anchor),
	 * then the temporaries sorted by name. With printed (a set of block addresses), only
	 * the variables of those blocks.
	 */
	variables(printed = null) {
		const names = new Set();
		// name => bits
		const temporaries = new Map();
		const temporary = (name, bits) => {
			if (bits && !this.printer.regs.has(name) && !this.printer.params.has(name)) {
				temporaries.set(name, Math.max(bits, temporaries.get(name) || 0));
			}
		};
		const sets = e => {
			if (!e || typeof e !== 'object') {
				return;
			}
			if (e.op === 'set') {
				temporary(e.name, this.printer.width(e.x));
			}
			Object.keys(e).forEach(k => k !== 'op' && sets(e[k]));
		};
		const found = e => {
			if (!e || typeof e !== 'object') {
				return;
			}
			if (isVar(e) || e.op === 'addrof') {
				names.add(e.name);
			}
			Object.keys(e).forEach(k => k !== 'op' && found(e[k]));
		};
		this.blocks.forEach((b, address) =>
			// a block dropped by the folding of its branch (see main.js unreached) declares nothing
			(printed && !printed.has(address) ? [] : b.stmts.concat(b.term ? [b.term] : [])).forEach(s => {
				defsOf(s).forEach(n => names.add(n));
				if (s.kind === 'assign') {
					temporary(s.name, s.bits || this.printer.width(s.x));
				} else if (s.kind === 'effect') {
					sets(s.il);
				}
				roots(s).forEach(([o, k]) => found(o[k]));
			})
		);
		const promoted = Array.from(this.locals.promoted).map(([name, bits]) => ({ name, bits, size: null }));
		const named = Array.from(this.locals.named).map(([name, v]) => ({ name, bits: v.bits, size: v.size }));
		const stack = promoted.concat(named);
		stack.forEach(v => temporaries.delete(v.name));
		const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
		const order = (a, b) => {
			const x = this.locals.at.get(a.name);
			const y = this.locals.at.get(b.name);
			if (!x || !y) {
				// the temporaries after the stack variables
				return compare(!x, !y) || compare(a.name, b.name);
			}
			return compare(x.anchor !== null, y.anchor !== null) || compare(x.anchor || '', y.anchor || '') || compare(x.off, y.off) || compare(a.name, b.name);
		};
		return stack
			.concat(Array.from(temporaries).map(([name, bits]) => ({ name, bits, size: null })))
			.filter(v => names.has(v.name) && !this.printer.params.has(v.name))
			.sort(order);
	}

	simplify() {
		for (let i = 0; i < 16; i++) {
			const inlined = this.inline();
			const forwarded = this.forward();
			const changed = this.extensions() || inlined || forwarded;
			// the inlining can leave unused definitions, which can block the next inlining.
			this.deadCode();
			if (!changed) {
				break;
			}
		}
	}

	/**
	 * Store-to-load forwarding: a load of a constant address written by an earlier store of a
	 * constant of the same width is that constant (i.e. a status register loaded from the word
	 * where the code has just written it). The store is searched backwards in the block of the
	 * load and in its only predecessors; it is used when nothing between the two can change
	 * that memory (a store which may alias it, a call, an effect). Only constants are copied:
	 * a copied variable would get one more use, which can keep it as a temporary, and the
	 * stack slots are left to StackVariables. The stores are kept, and the volatile addresses
	 * (memory mapped registers) are never forwarded.
	 * Returns true when something changed.
	 */
	forward() {
		let changed = false;
		const isLoad = e => !!e && (e.op === 'load' || e.op === 'loadw');
		// the store which the load at j of the block reads, or null
		const source = (load, block, j) => {
			const address = decompose(load.key);
			if (address.base || this.isVolatile(address.offset)) {
				return null;
			}
			const bits = load.op === 'load' ? 8 : load.bits;
			const read = [{ key: load.key, bits }];
			const seen = new Set();
			let a = block;
			let stmts = this.blocks.get(a).stmts.slice(0, j);
			for (;;) {
				seen.add(a);
				for (let k = stmts.length - 1; k >= 0; k--) {
					const s = stmts[k];
					const same = s.kind === 'store' && s.bits === bits && s.mem === (load.mem || 0) && s.unit === load.unit && Fold.equal(s.key, load.key);
					if (same) {
						return isConstant(s.value) ? s.value : null;
					}
					if (this.clobbersMemory(s, read)) {
						return null;
					}
				}
				const preds = this.preds.get(a) || [];
				if (a === this.entry || preds.length !== 1 || seen.has(preds[0])) {
					return null;
				}
				a = preds[0];
				stmts = this.blocks.get(a).stmts;
			}
		};
		const rewrite = (e, block, j) => {
			if (!e || typeof e !== 'object' || isVar(e)) {
				return e;
			}
			let n = e;
			Object.keys(e).forEach(k => {
				const x = k === 'op' ? e[k] : rewrite(e[k], block, j);
				if (x !== e[k]) {
					n = n === e ? (Array.isArray(e) ? e.slice() : Object.assign({}, e)) : n;
					n[k] = x;
				}
			});
			if (!isLoad(n)) {
				return n;
			}
			const value = source(n, block, j);
			if (!value) {
				return n;
			}
			changed = true;
			return clone(value);
		};
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			const all = block.stmts.concat(block.term ? [block.term] : []);
			all.forEach((s, j) => inlineRoots(s).forEach(([o, k]) => {
				const x = rewrite(o[k], a, j);
				if (x !== o[k]) {
					o[k] = Fold.pure(x);
				}
			}));
		}
		return changed;
	}

	/**
	 * Stack arguments (i.e. cdecl): the stores at sp, sp + slot, ... before a
	 * call become its arguments. Returns true when something changed.
	 */
	stackArguments() {
		const slot = BigInt(Math.max(this.slot, 1));
		let changed = false;
		for (const a of this.rpo) {
			const stmts = this.blocks.get(a).stmts;
			for (let c = 0; c < stmts.length; c++) {
				const call = stmts[c];
				if (call.kind !== 'call' || !call.sp) {
					continue;
				}
				const sp = decompose(call.sp);
				// latest store of each slot before the call
				const found = new Map();
				const blocked = new Set();
				const slotBits = Number(slot) * this.unitBits;
				for (let k = c - 1; k >= 0; k--) {
					const s = stmts[k];
					if (s.kind === 'call' || s.kind === 'effect') {
						break;
					}
					if (s.kind !== 'store') {
						continue;
					}
					const d = decompose(s.key);
					const delta = d.offset - sp.offset;
					const bits = s.bits || this.unitBits;
					if (this.isRelativeTo(s.key, sp) && delta >= 0n && delta % slot === 0n && bits === slotBits) {
						const index = Number(delta / slot);
						if (index < 16 && !found.has(index) && !blocked.has(index)) {
							found.set(index, k);
						}
						continue;
					}
					// an unaligned, wider, or aliasing store invalidates overlapping argument slots.
					const store = { key: s.key, bits };
					for (let index = 0; index < 16; index++) {
						if (!found.has(index) && !blocked.has(index)) {
							const slotKey = { op: 'add', x: call.sp, y: { op: 'bitv', bits: slotBits, value: BigInt(index) * slot } };
							if (this.mayAlias({ key: slotKey, bits: slotBits }, store)) {
								blocked.add(index);
							}
						}
					}
				}
				let count = call.stack.count;
				if (count < 0) {
					count = 0;
					while (found.has(count)) {
						count++;
					}
					count = Math.max(count, call.stack.min);
				}
				const args = [];
				const removed = [];
				for (let index = 0; index < count; index++) {
					const k = found.get(index);
					// the other arguments are on the top of the stack, where only the callee reads them.
					const others = new Set([...found].filter(([i]) => i < count).map(([, n]) => stmts[n]));
					const isOther = s => others.has(s) && !this.clobbersMemory(s, loads(stmts[k].value).filter(l => this.isRelativeTo(l.key, sp)));
					if (k === undefined || !this.safe(stmts, k, c, stmts[k].value, isOther)) {
						break;
					}
					args.push(stmts[k].value);
					const slotStore = { key: stmts[k].key, bits: stmts[k].bits || 8 };
					let readBeforeCall = false;
					for (let m = k + 1; m < c; m++) {
						if (roots(stmts[m]).some(([o, field]) => loads(o[field]).some(l => this.mayAlias(l, slotStore)))) {
							readBeforeCall = true;
							break;
						}
					}
					if (!readBeforeCall) {
						removed.push(stmts[k]);
					}
				}
				call.args = call.args.concat(args);
				call.sp = null;
				removed.forEach(s => stmts.splice(stmts.indexOf(s), 1));
				c -= removed.length;
				changed = true;
			}
		}
		return changed;
	}

	// true when the address is an offset from the base of another one (see decompose).
	isRelativeTo(address, { base }) {
		const d = decompose(address);
		return (!d.base && !base) || (!!d.base && !!base && Fold.equal(d.base, base));
	}

	/**
	 * The targets of the calls without a known callee, with the variables replaced by
	 * their definitions: Map offset of the call => target.
	 */
	callTargets() {
		const resolve = e => {
			// the definitions are followed only for a few copies
			for (let i = 0; i < 8 && isVar(e); i++) {
				const def = this.defs.get(key(e.name, e.ver));
				if (!def || def.kind !== 'assign') {
					return e;
				}
				e = def.x;
			}
			return e;
		};
		const targets = new Map();
		this.blocks.forEach(b => b.stmts.forEach(s => {
			if (s.kind === 'call' && !s.name && s.target && s.op) {
				targets.set(s.op.offset, resolve(s.target));
			}
		}));
		return targets;
	}

	/**
	 * Returns the register with the result of the call when it is used, otherwise null.
	 */
	callResult(stmt) {
		return stmt.rets.find(ret => !!stmt.vers && this.used.has(key(ret, stmt.vers[ret]))) || null;
	}

	/**
	 * Returns true when the expression reads a variable only defined at the function entry.
	 */
	isEntryValue(e) {
		return isVar(e) && e.ver === 0;
	}

	/* ---- control flow graph ---- */

	cfg() {
		const succs = b => {
			const out = [];
			[b.jump, b.fail].concat(b.cases.map(c => c.jump)).forEach(x => {
				if (x !== undefined && this.blocks.has(x) && !out.includes(x)) {
					out.push(x);
				}
			});
			return out;
		};
		this.succs = new Map();
		this.preds = new Map();
		// results of between()
		this.regions = new Map();
		this.blocks.forEach((b, a) => {
			this.succs.set(a, succs(b));
			this.preds.set(a, []);
		});
		// reverse post order of the blocks reachable from the entry.
		const order = [];
		const seen = new Set([this.entry]);
		const stack = [[this.entry, 0]];
		while (stack.length) {
			const top = stack[stack.length - 1];
			const next = this.succs.get(top[0])[top[1]++];
			if (next === undefined) {
				order.push(top[0]);
				stack.pop();
			} else if (!seen.has(next)) {
				seen.add(next);
				stack.push([next, 0]);
			}
		}
		this.rpo = order.reverse();
		this.reachable = seen;
		this.rpo.forEach(a => this.succs.get(a).forEach(s => this.preds.get(s).push(a)));
	}

	// Cooper, Harvey, Kennedy: "A Simple, Fast Dominance Algorithm"
	dominators() {
		const index = new Map(this.rpo.map((a, i) => [a, i]));
		const idom = new Map([[this.entry, this.entry]]);
		const intersect = (a, b) => {
			while (a !== b) {
				while (index.get(a) > index.get(b)) {
					a = idom.get(a);
				}
				while (index.get(b) > index.get(a)) {
					b = idom.get(b);
				}
			}
			return a;
		};
		for (let changed = true; changed;) {
			changed = false;
			for (const a of this.rpo) {
				if (a === this.entry) {
					continue;
				}
				let dom = null;
				for (const p of this.preds.get(a)) {
					if (idom.has(p)) {
						dom = dom === null ? p : intersect(p, dom);
					}
				}
				if (dom !== null && idom.get(a) !== dom) {
					idom.set(a, dom);
					changed = true;
				}
			}
		}
		this.idom = idom;
		this.children = new Map(this.rpo.map(a => [a, []]));
		this.rpo.forEach(a => a !== this.entry && this.children.get(idom.get(a)).push(a));
		this.frontier = new Map(this.rpo.map(a => [a, new Set()]));
		for (const a of this.rpo) {
			const preds = this.preds.get(a);
			if (a === this.entry) {
				// a loop to the entry block: it is also reached by the caller, so every
				// dominator of its predecessors (the entry included) has it in its frontier.
				for (const p of preds) {
					for (let r = p; ; r = idom.get(r)) {
						this.frontier.get(r).add(a);
						if (r === a) {
							break;
						}
					}
				}
				continue;
			}
			if (preds.length < 2) {
				continue;
			}
			for (const p of preds) {
				for (let r = p; r !== idom.get(a); r = idom.get(r)) {
					this.frontier.get(r).add(a);
				}
			}
		}
	}

	/* ---- construction ---- */

	placePhis() {
		const sites = new Map();
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			block.phis = [];
			block.stmts.forEach(s => defsOf(s).forEach(name => {
				if (!sites.has(name)) {
					sites.set(name, new Set());
				}
				sites.get(name).add(a);
			}));
		}
		// the local variables of the instructions never live across the blocks: no phis.
		const locals = new Set();
		const globals = new Set();
		this.rpo.forEach(a => this.blocks.get(a).stmts.forEach(s => defsOf(s).forEach(name => (s.kind === 'assign' && s.local ? locals : globals).add(name))));
		sites.forEach((defined, name) => {
			if (locals.has(name) && !globals.has(name)) {
				return;
			}
			const work = Array.from(defined);
			const placed = new Set();
			while (work.length) {
				const x = work.pop();
				for (const y of this.frontier.get(x)) {
					if (placed.has(y)) {
						continue;
					}
					placed.add(y);
					// the entry block gets also the value set by the caller (version 0).
					const bits = this.printer.regs.get(name);
					const entryArg = bits ? { op: 'var', name, kind: 'global', ver: 0, bits } : { op: 'var', name, kind: 'global', ver: 0 };
					const args = y === this.entry ? [[null, entryArg]] : [];
					this.blocks.get(y).phis.push({ kind: 'phi', name, args: new Map(args), vers: {} });
					if (!defined.has(y)) {
						work.push(y);
					}
				}
			}
		});
	}

	rename() {
		// name#ver set by a call => version of the register before the call (see preserved)
		this.kept = new Map();
		const stacks = new Map();
		const counter = new Map();
		const top = name => {
			const stack = stacks.get(name);
			return stack && stack.length ? stack[stack.length - 1] : 0;
		};
		const define = (stmt, name, pushed) => {
			const ver = (counter.get(name) || 0) + 1;
			counter.set(name, ver);
			if (!stacks.has(name)) {
				stacks.set(name, []);
			}
			stacks.get(name).push(ver);
			pushed.push(name);
			stmt.vers = stmt.vers || {};
			stmt.vers[name] = ver;
			this.defs.set(key(name, ver), stmt);
		};
		const widthOf = (name, ver) => {
			const def = this.defs.get(key(name, ver));
			if (def && def.kind === 'assign' && def.bits) {
				return def.bits;
			}
			return this.printer.regs.get(name);
		};
		const use = node => {
			node.ver = top(node.name);
			const bits = widthOf(node.name, node.ver);
			if (bits) {
				node.bits = bits;
			}
		};
		const renameUses = s => roots(s).forEach(([o, k]) => visit(o[k], use));

		// iterative walk of the dominator tree
		const work = [{ block: this.entry, enter: true }];
		while (work.length) {
			const item = work.pop();
			if (!item.enter) {
				item.pushed.forEach(name => stacks.get(name).pop());
				continue;
			}
			const block = this.blocks.get(item.block);
			const pushed = [];
			block.phis.forEach(phi => define(phi, phi.name, pushed));
			block.stmts.forEach(s => {
				renameUses(s);
				// the versions before the call of the registers which it can keep
				const before = s.kind === 'call' && s.keeps ? new Map(s.keeps.map(name => [name, top(name)])) : null;
				defsOf(s).forEach(name => define(s, name, pushed));
				if (before) {
					before.forEach((ver, name) => this.kept.set(key(name, s.vers[name]), ver));
				}
			});
			renameUses(block.term);
			for (const succ of this.succs.get(item.block)) {
				this.blocks.get(succ).phis.forEach(phi => {
					const ver = top(phi.name);
					const bits = widthOf(phi.name, ver);
					const arg = { op: 'var', name: phi.name, kind: 'global', ver };
					if (bits) {
						arg.bits = bits;
					}
					phi.args.set(item.block, arg);
				});
			}
			work.push({ enter: false, pushed });
			this.children.get(item.block).slice().reverse().forEach(c => work.push({ block: c, enter: true }));
		}
	}

	/**
	 * The reads of a register changed by a call (see lower.js keeps) are of the value before
	 * the call: compiled code reads such a register only when it knows that the callee keeps
	 * it (i.e. `movl xar7, *+xar4[2]; lcr c_strlen; movl xar4, @xar7` of the TI C28x).
	 * Only the reads printed in the code change: the hidden registers, the outputs, the
	 * registers live outside the function and the value returned (a guess of the result, not
	 * a read of the compiled code) keep the value set by the call.
	 */
	preserved() {
		if (!this.kept.size) {
			return;
		}
		const resolve = node => {
			// a register kept by more calls in a row
			for (let ver = this.kept.get(key(node.name, node.ver)); ver !== undefined; ver = this.kept.get(key(node.name, node.ver))) {
				node.ver = ver;
				const def = this.defs.get(key(node.name, ver));
				if (def && def.kind === 'assign' && def.bits) {
					node.bits = def.bits;
				}
			}
		};
		this.rpo.forEach(a => {
			const block = this.blocks.get(a);
			block.phis.forEach(phi => phi.args.forEach(resolve));
			block.stmts.concat(block.term && block.term.kind !== 'return' ? [block.term] : []).forEach(s => {
				inlineRoots(s).forEach(([o, k]) => visit(o[k], resolve));
			});
		});
	}

	/* ---- analysis ---- */

	// returns name#ver => [{ stmt, block }]
	uses() {
		const uses = new Map();
		const add = (node, stmt, block) => {
			const k = key(node.name, node.ver);
			if (!uses.has(k)) {
				uses.set(k, []);
			}
			uses.get(k).push({ stmt, block });
		};
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			block.phis.forEach(phi => phi.args.forEach(node => add(node, phi, a)));
			block.stmts.concat(block.term ? [block.term] : []).forEach(s => {
				roots(s).forEach(([o, k]) => visit(o[k], node => add(node, s, a)));
			});
		}
		return uses;
	}

	/**
	 * Mark & sweep: the side effects and the terminators are alive, as
	 * everything they (transitively) use.
	 */
	deadCode() {
		const alive = new Set();
		const work = [];
		// versions of the variables which are read
		const needed = new Set();
		const mark = s => {
			if (!alive.has(s)) {
				alive.add(s);
				work.push(s);
			}
		};
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			block.stmts.forEach(s => isSideEffect(s) && mark(s));
			if (block.term) {
				mark(block.term);
			}
		}
		while (work.length) {
			const s = work.pop();
			const used = node => {
				const k = key(node.name, node.ver);
				const def = this.defs.get(k);
				needed.add(k);
				if (def) {
					mark(def);
				}
			};
			if (s.kind === 'phi') {
				s.args.forEach(used);
			} else if (s.kind === 'call') {
				inlineRoots(s).forEach(([o, k]) => visit(o[k], used));
				// the hidden registers matter only when they can hold a stack address, or when
				// the call reads them (an intrinsic, see lower.js intrinsic).
				(s.hidden || []).forEach(node => {
					const def = this.defs.get(key(node.name, node.ver));
					if (def && (s.readsHidden || def.kind !== 'assign' || mayBeAddress(def.x))) {
						needed.add(key(node.name, node.ver));
						mark(def);
					}
				});
			} else {
				roots(s).forEach(([o, k]) => visit(o[k], used));
			}
		}
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			block.phis = block.phis.filter(p => alive.has(p));
			block.stmts = block.stmts.filter(s => alive.has(s));
		}
		if (this.deadEffects(needed)) {
			// the values read only by the removed ones are unused too.
			this.deadCode();
		}
	}

	/**
	 * Removes from the effects which are printed as they are (i.e. a branch within an
	 * instruction) the variables which are not read; returns true when something changed.
	 */
	deadEffects(needed) {
		let changed = false;
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			block.stmts = block.stmts.filter(s => {
				if (s.kind !== 'effect' || !s.il || !s.vers || hasJump(s.il)) {
					return true;
				}
				const read = reads(s.il);
				const dead = new Set(s.defs.filter(name => !needed.has(key(name, s.vers[name])) && !read.has(name) && !s.kept.includes(name)));
				if (!dead.size) {
					return true;
				}
				changed = true;
				s.il = withoutSets(s.il, dead);
				s.defs = s.defs.filter(name => !dead.has(name));
				const left = reads(s.il);
				// a conditional write keeps the old value: the written variables are used too.
				s.uses = s.uses.filter(node => left.has(node.name) || s.defs.includes(node.name));
				return s.il.op !== 'nop';
			});
		}
		return changed;
	}

	/**
	 * Inlines the assignments into their uses within the same block; returns true when something changed.
	 */
	inline() {
		const uses = this.uses();
		let changed = false;
		// index of each statement in its block; a removed statement becomes null
		// until the end, so the indexes do not change.
		const positions = new Map();
		this.rpo.forEach(a => this.blocks.get(a).stmts.forEach((s, i) => positions.set(s, i)));
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			const stmts = block.stmts;
			for (let i = 0; i < stmts.length; i++) {
				const s = stmts[i];
				if (!s || s.kind !== 'assign' || s.system) {
					continue;
				}
				const ver = s.vers[s.name];
				// a hidden register of a call is a use only when it can hold a stack address, or
				// when the call reads it (an intrinsic).
				const hidden = u => u.stmt.kind === 'call' && !u.stmt.readsHidden && !inlineRoots(u.stmt).some(([o, k]) => reads(o[k]).has(s.name));
				const list = (uses.get(key(s.name, ver)) || []).filter(u => mayBeAddress(s.x) || !hidden(u));
				if (this.propagateConstant(s, ver, list)) {
					changed = true;
					if (!(uses.get(key(s.name, ver)) || []).some(u => !u.done)) {
						stmts[i] = null;
					}
					continue;
				}
				// a local variable of an instruction is copied in all its uses when they are few and small.
				const copies = s.local && size(s.x) * (list.length - 1) <= LOCAL_COPY_BUDGET;
				if (!isCheap(s.x) && list.length > 1 && !copies) {
					continue;
				}
				const position = u => {
					const target = this.blocks.get(u.block);
					return u.stmt === target.term ? target.stmts.length : (positions.has(u.stmt) ? positions.get(u.stmt) : -1);
				};
				const inlinable = list.filter(u => {
					if (!canReceive(u.stmt, s.name, ver)) {
						return false;
					}
					const j = position(u);
					if (u.block !== a) {
						return j >= 0 && this.safeAcross(a, i, u.block, j, s.x);
					}
					return j > i && this.safe(stmts, i, j, s.x);
				});
				const all = list.length > 0 && inlinable.length === list.length;
				// an assignment used more than once is inlined only when it disappears,
				// except comparisons (flags), which are always inlined into the conditions.
				if (!all && list.length > 1 && (copies || !isComparison(s.x))) {
					continue;
				}
				if (!all && list.length > 1) {
					inlinable.splice(0, inlinable.length, ...inlinable.filter(u => ['cond', 'switch', 'effect'].includes(u.stmt.kind)));
				}
				// when the assignment stays, its value cannot be read after it (x = x + 1).
				if (!all && reads(s.x).has(s.name)) {
					continue;
				}
				inlinable.forEach(u => {
					inlineRoots(u.stmt).forEach(([o, k]) => {
						o[k] = Fold.pure(substitute(o[k], s.name, ver, s.x));
					});
					changed = true;
				});
				if (all) {
					stmts[i] = null;
					changed = true;
				}
			}
		}
		if (changed) {
			this.rpo.forEach(a => {
				const block = this.blocks.get(a);
				block.stmts = block.stmts.filter(s => s !== null);
			});
		}
		return changed;
	}

	/**
	 * True when all the values which can reach the variable do not change if
	 * they are cut to `bits` and extended again.
	 */
	fitsIn(node, bits, isSigned, seen = new Set()) {
		const k = key(node.name, node.ver);
		if (seen.has(k)) {
			// a loop does not add other values.
			return true;
		}
		seen.add(k);
		const def = this.defs.get(k);
		if (!def) {
			return false;
		}
		if (def.kind === 'phi') {
			return Array.from(def.args.values()).every(x => this.fitsIn(x, bits, isSigned, seen));
		}
		if (def.kind !== 'assign') {
			return false;
		}
		const value = e => {
			if (e.op === 'ite') {
				return value(e.x) && value(e.y);
			}
			return isVar(e) && !!node.bits && e.bits === node.bits ? this.fitsIn(e, bits, isSigned, seen) : Fold.fitsIn(e, bits, isSigned);
		};
		return value(def.x);
	}

	/**
	 * Removes the extensions which do nothing: (int64_t)(int32_t)x => x, when all
	 * the values of x fit. Returns true when something changed.
	 */
	extensions() {
		let changed = false;
		const remove = e => {
			if (!e || typeof e !== 'object') {
				return e;
			}
			const inner = e.op === 'cast' && e.x && e.x.op === 'cast' ? e.x : null;
			if (inner && isVar(inner.x) && inner.x.bits === e.bits && inner.bits < e.bits) {
				const isSigned = Fold.isSignExtension(e);
				if ((isSigned || Fold.isZeroExtension(e)) && this.fitsIn(inner.x, inner.bits, isSigned)) {
					changed = true;
					return inner.x;
				}
			}
			let n = e;
			Object.keys(e).forEach(k => {
				const x = k === 'op' ? e[k] : remove(e[k]);
				if (x !== e[k]) {
					n = n === e ? Object.assign({}, e) : n;
					n[k] = x;
				}
			});
			return n;
		};
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			block.stmts.concat(block.term ? [block.term] : []).forEach(s => inlineRoots(s).forEach(([o, k]) => {
				const x = remove(o[k]);
				if (x !== o[k]) {
					o[k] = Fold.pure(x);
				}
			}));
		}
		return changed;
	}

	/**
	 * Constants are copied in every use (in any block); the uses which got
	 * the constant are marked as done. Returns true when something changed.
	 */
	propagateConstant(s, ver, list) {
		const e = s.x;
		if (!e || !(e.op === 'bitv' || e.op === 'b0' || e.op === 'b1')) {
			return false;
		}
		let changed = false;
		list.forEach(u => {
			if (u.done || !canReceive(u.stmt, s.name, ver)) {
				return;
			}
			inlineRoots(u.stmt).forEach(([o, k]) => {
				o[k] = Fold.pure(substitute(o[k], s.name, ver, e));
			});
			u.done = true;
			changed = true;
		});
		return changed && list.length > 0;
	}

	/**
	 * Blocks on the paths from the block `from` to the block `to` (both excluded);
	 * null when there is none, when `to` reaches itself without passing through
	 * `from` (a loop) or when the region is too big.
	 */
	between(from, to) {
		if (!this.regions.has(from)) {
			this.regions.set(from, new Map());
		}
		const cache = this.regions.get(from);
		if (!cache.has(to)) {
			cache.set(to, this.findRegion(from, to));
		}
		return cache.get(to);
	}

	findRegion(from, to) {
		const LIMIT = 256;
		const walk = (start, next, stop) => {
			const seen = new Set();
			const work = next(start).slice();
			while (work.length) {
				const b = work.pop();
				if (b === stop || seen.has(b)) {
					continue;
				}
				seen.add(b);
				if (seen.size > LIMIT) {
					return null;
				}
				work.push(...next(b));
			}
			return seen;
		};
		const succs = b => this.succs.get(b) || [];
		const preds = b => this.preds.get(b) || [];
		const forward = walk(from, succs, to);
		// a path going back through `from` executes the definition again, which is fine;
		// a cycle from `to` to itself (not through `from`) would need the value to survive.
		const cycle = walk(to, succs, from);
		if (!forward || !cycle || cycle.has(to)) {
			return null;
		}
		const reaches = succs(from).includes(to) || Array.from(forward).some(b => succs(b).includes(to));
		if (!reaches) {
			return null;
		}
		const backward = walk(to, preds, from);
		if (!backward) {
			return null;
		}
		return Array.from(forward).filter(b => backward.has(b));
	}

	/**
	 * True when the expression computed at i of the block `from` can be moved
	 * at j of the block `to`: no path between them changes what it reads.
	 */
	safeAcross(from, i, to, j, e) {
		if (!this.reachable.has(to)) {
			return false;
		}
		if (isEntryOnly(e)) {
			// the arguments never change (i.e. one used in a loop)
			return true;
		}
		const region = this.between(from, to);
		if (!region) {
			return false;
		}
		const read = reads(e);
		const memory = loads(e);
		const clobbers = s => s !== null && (defsOf(s).some(name => read.has(name)) || (memory.length > 0 && this.clobbersMemory(s, memory)));
		const source = this.blocks.get(from).stmts;
		const target = this.blocks.get(to);
		for (let k = i + 1; k < source.length; k++) {
			if (clobbers(source[k])) {
				return false;
			}
		}
		for (let k = 0; k < j; k++) {
			if (clobbers(target.stmts[k])) {
				return false;
			}
		}
		if ((target.phis || []).some(p => read.has(p.name))) {
			return false;
		}
		return region.every(b => {
			const block = this.blocks.get(b);
			return !(block.phis || []).some(p => read.has(p.name)) && !block.stmts.some(clobbers);
		});
	}

	/**
	 * True when the expression computed at i can be moved to j: nothing in
	 * between changes what it reads (variables or memory).
	 */
	safe(stmts, i, j, e, isIgnored = () => false) {
		const read = reads(e);
		const memory = loads(e);
		for (let k = i + 1; k < j; k++) {
			const s = stmts[k];
			if (s === null || isIgnored(s)) {
				continue;
			}
			if (defsOf(s).some(name => read.has(name))) {
				return false;
			}
			if (memory.length && this.clobbersMemory(s, memory)) {
				return false;
			}
		}
		return true;
	}
}
