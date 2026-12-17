// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Lowers the RzIL effects of a block into a list of statements plus a terminator.
 *
 * Statements:
 *   { kind: 'assign', name, x, bits }          name = x
 *   { kind: 'store', key, value, bits }        *(uintN_t *)key = value
 *   { kind: 'call', target, args, defs, ret }  [ret =] target ()
 *   { kind: 'effect', il, uses, defs, cond? } any other effect, printed as it is; a branch
 *                                              has its condition in cond
 * Terminators:
 *   { kind: 'cond', x }                        conditional block (x true => jump)
 *   { kind: 'switch', x, cases, guard? }    guard: bounds check, the default case falls through
 *   { kind: 'goto', x }                        indirect jump
 *   { kind: 'return', x }                      x is the return register (or null)
 *   { kind: 'tail', target }                   jump to another function
 * Every statement has `op`, which is the instruction it comes from.
 * The expressions are copies, so they can be changed in place.
 */

import Fold from './fold.js';

export function clone(e) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (Array.isArray(e)) {
		return e.map(clone);
	}
	const n = {};
	Object.keys(e).forEach(k => {
		n[k] = clone(e[k]);
	});
	return n;
}

export function flatten(il) {
	if (!il) {
		return [];
	}
	return il.op === 'seq' ? il.list.slice() : [il];
}

export function isVar(e) {
	return e && e.op === 'var' && e.kind !== 'let';
}

// variables (not let bound) read by an expression or effect.
export function reads(e, out = new Set()) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (isVar(e)) {
		out.add(e.name);
	}
	Object.keys(e).forEach(k => k !== 'op' && reads(e[k], out));
	return out;
}

// variables written by an effect.
export function writes(e, out = new Set()) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (e.op === 'set') {
		out.add(e.name);
	}
	Object.keys(e).forEach(k => k !== 'op' && k !== 'x' && writes(e[k], out));
	return out;
}

// true when the effect contains a jmp.
export function hasJump(e) {
	if (!e || typeof e !== 'object') {
		return false;
	}
	return e.op === 'jmp' || Object.keys(e).some(k => k !== 'op' && hasJump(e[k]));
}

function findJump(e) {
	if (!e || typeof e !== 'object') {
		return null;
	}
	if (e.op === 'jmp') {
		return e;
	}
	for (const k of Object.keys(e)) {
		const found = k !== 'op' ? findJump(e[k]) : null;
		if (found) {
			return found;
		}
	}
	return null;
}

// replaces the variables (not let bound) with the given values.
function replaceVars(e, values) {
	if (!e || typeof e !== 'object' || !values.size) {
		return e;
	}
	if (isVar(e)) {
		return values.has(e.name) ? clone(values.get(e.name)) : e;
	}
	const n = Array.isArray(e) ? [] : {};
	Object.keys(e).forEach(k => {
		n[k] = k === 'op' ? e[k] : replaceVars(e[k], values);
	});
	return n;
}

const variable = name => ({ op: 'var', name, kind: 'global' });

export default class Lowering {
	/**
	 * @param {ILPrinter} printer - used for the widths of the expressions
	 * @param {Object} context - rizin.il_context()
	 */
	constructor(printer, context) {
		this.printer = printer;
		const regs = new Set(context.regs.map(r => r.name));
		this.ret = regs.has(context.ret) ? context.ret : null;
		this.args = (context.args || []).filter(r => regs.has(r));
		// registers changed by a call
		this.clobbers = Array.from(new Set([this.ret, context.lr].concat(this.args))).filter(r => r && regs.has(r));
	}

	/**
	 * Lowers the block (see main.js Block) and sets block.stmts and block.term.
	 */
	block(block) {
		this.stmts = [];
		this.term = null;
		const ops = block.ops;
		ops.forEach((op, i) => {
			this.op = op;
			const isLast = i === ops.length - 1;
			if (!op.il) {
				this.push({ kind: 'effect', il: null, uses: [], defs: [] });
				return;
			}
			if (op.call) {
				this.call(op);
				return;
			}
			const list = isLast && block.tail ? block.tail.slice() : flatten(op.il);
			if (isLast && !block.tail && block.jump === undefined) {
				const end = list[list.length - 1];
				if (end && end.op === 'jmp') {
					list.pop();
					this.term = this.jump(block, op, end.dst);
				}
			}
			list.forEach(e => this.effect(e));
		});
		if (block.switchGuard) {
			const guard = block.switchGuard;
			this.term = { kind: 'switch', x: clone(guard.dst), guard: clone(guard.cond), cases: block.cases, op: ops[ops.length - 1] };
		}
		if (block.conditional) {
			let x = block.cond ? clone(block.cond) : null;
			if (x && block.negated) {
				x = Fold.pure({ op: 'inv', x });
			}
			this.term = { kind: 'cond', x, op: ops[ops.length - 1] };
		}
		block.stmts = this.stmts;
		block.term = this.term;
	}

	push(stmt) {
		stmt.op = this.op;
		this.stmts.push(stmt);
	}

	jump(block, op, dst) {
		const x = clone(dst);
		if (op.ret) {
			return { kind: 'return', x: this.ret ? variable(this.ret) : null, op };
		} else if (x.op === 'bitv') {
			return { kind: 'tail', target: x, op };
		} else if (block.cases.length) {
			return { kind: 'switch', x, cases: block.cases, op };
		}
		return { kind: 'goto', x, op };
	}

	call(op) {
		const jmp = findJump(op.il);
		let target = jmp ? jmp.dst : null;
		if (target && isVar(target)) {
			// set x (target); jmp (var x)
			const set = flatten(op.il).filter(e => e.op === 'set' && e.name === target.name).pop();
			target = set ? set.x : target;
		}
		target = target ? clone(target) : null;
		this.push({
			kind: 'call',
			target,
			args: this.args.map(variable),
			defs: this.clobbers.slice(),
			ret: this.ret,
		});
	}

	effect(e) {
		switch (e.op) {
			case 'nop':
			case 'empty':
				break;
			case 'seq':
				e.list.forEach(x => this.effect(x));
				break;
			case 'set': {
				const x = clone(e.x);
				const bits = this.printer.width(x);
				if (e.local) {
					this.printer.locals.set(e.name, bits);
				}
				this.push({ kind: 'assign', name: e.name, x, bits });
				break;
			}
			case 'store':
				this.push({ kind: 'store', key: clone(e.key), value: clone(e.value), bits: 8 });
				break;
			case 'storew': {
				const value = clone(e.value);
				this.push({ kind: 'store', key: clone(e.key), value, bits: this.printer.width(value) });
				break;
			}
			case 'branch':
				if (!this.branch(e)) {
					this.opaque(e);
				}
				break;
			default:
				this.opaque(e);
				break;
		}
	}

	/**
	 * A branch which only sets variables is converted into assignments:
	 * if (c) { x = a; } else { y = b; } => x = c ? a : x; y = c ? y : b;
	 */
	branch(e) {
		const values = this.branchValues(e);
		if (!values) {
			return false;
		}
		values.forEach((x, name) => {
			this.push({ kind: 'assign', name, x, bits: this.printer.width(x) });
		});
		return true;
	}

	/**
	 * Returns name => value of the variables set by a branch (nested branches
	 * included) or null when it does something else, or when the order of the
	 * assignments matters.
	 */
	branchValues(e) {
		// the values set by one side; the later sets see the earlier ones (sequential composition).
		const side = x => {
			const values = new Map();
			for (const s of flatten(x)) {
				if (s.op === 'nop' || s.op === 'empty') {
					continue;
				}
				const inner = s.op === 'set' ? new Map([[s.name, s.x]]) : s.op === 'branch' ? this.branchValues(s) : null;
				if (!inner) {
					return null;
				}
				const composed = new Map();
				for (const [name, value] of inner) {
					composed.set(name, replaceVars(value, values));
				}
				composed.forEach((value, name) => values.set(name, value));
			}
			return values;
		};
		const t = side(e.t);
		const f = side(e.f);
		if (!t || !f) {
			return null;
		}
		const written = new Set([...t.keys(), ...f.keys()]);
		if (Array.from(reads(e.cond)).some(x => written.has(x))) {
			return null;
		}
		const result = new Map();
		for (const name of written) {
			const used = reads(t.get(name), reads(f.get(name)));
			if (Array.from(used).some(x => x !== name && written.has(x))) {
				return null;
			}
			const keep = variable(name);
			result.set(name, Fold.pure({ op: 'ite', cond: clone(e.cond), x: clone(t.get(name) || keep), y: clone(f.get(name) || keep) }));
		}
		return result;
	}

	opaque(e) {
		const defs = Array.from(writes(e));
		if (e.op === 'branch') {
			// the condition is kept apart, so it can be simplified like the other expressions.
			const body = reads(e.t, reads(e.f));
			const uses = Array.from(new Set(Array.from(body).concat(defs))).map(variable);
			this.push({ kind: 'effect', il: e, uses, defs, cond: clone(e.cond) });
			return;
		}
		// a conditional write keeps the old value: the written variables are used too.
		const uses = Array.from(new Set(Array.from(reads(e)).concat(defs))).map(variable);
		this.push({ kind: 'effect', il: e, uses, defs });
	}
}
