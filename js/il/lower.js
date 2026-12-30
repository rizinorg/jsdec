// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Lowers the RzIL effects of a block into a list of statements plus a terminator.
 *
 * Statements:
 *   { kind: 'assign', name, x, bits, local }  name = x (local: a variable of the instruction, setl)
 *   { kind: 'store', key, value, bits, mem, unit? }
 *                                              *(uintN_t *)key = value (mem and unit are the
 *                                              ones of the RzIL store, see units in arch.js)
 *   { kind: 'call', target, name, args, hidden, sp, stack, defs, rets, keeps?, readsHidden? }
 *                                              [ret =] target (args...); sp and stack are
 *                                              set when the arguments are on the stack; rets are the
 *                                              registers which can have the result (the first one used);
 *                                              keeps are the defs which the code can still read
 *                                              after the call (see ssa.js preserved);
 *                                              readsHidden is true when the call reads the
 *                                              hidden registers (an intrinsic, see intrinsic)
 *   { kind: 'live', uses }                     registers used by the code outside the function
 *                                              where the block jumps (only within ssa.js)
 *   { kind: 'effect', il, uses, defs, kept, cond? } any other effect, printed as it is; a branch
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

/**
 * Order of a parallel assignment (name => value) as sequential assignments: a
 * variable is assigned after the values which read it. Returns the names or
 * null when there is a cycle (i.e. a swap).
 */
function sequential(values) {
	const order = [];
	const pending = new Set(values.keys());
	while (pending.size) {
		// a variable can be assigned when no other pending value reads it.
		const next = Array.from(pending).find(name => !Array.from(pending).some(other => other !== name && reads(values.get(other)).has(name)));
		if (next === undefined) {
			return null;
		}
		order.push(next);
		pending.delete(next);
	}
	return order;
}

export function flatten(il) {
	if (!il) {
		return [];
	}
	return il.op === 'seq' ? il.list.slice() : [il];
}

// RZ_ANALYSIS_OP_TYPE_JMP and RZ_ANALYSIS_OP_TYPE_CALL: a target known by the analysis
const OP_TYPE_JMP = 1;
const OP_TYPE_CALL = 3;

/**
 * The jump (or call) whose target the RzIL computes from a register which only selects
 * the page (i.e. pic goto and call read pclath) goes to the target found by the analysis,
 * when the rules of the architecture say so (see analysisJumps in arch.js): elsewhere the
 * analysis can give a target also to the indirect ones.
 */
export function directJump(op, il, rules) {
	const list = flatten(il);
	const jmp = list[list.length - 1];
	if (!rules.analysisJumps || (op.type !== OP_TYPE_JMP && op.type !== OP_TYPE_CALL) || op.jump === undefined || !jmp || jmp.op !== 'jmp' || jmp.dst.op === 'bitv') {
		return il;
	}
	const dst = { op: 'bitv', value: op.jump };
	return list.length === 1 ? Object.assign({}, jmp, { dst }) : { op: 'seq', list: list.slice(0, -1).concat([Object.assign({}, jmp, { dst })]) };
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

export function findJump(e) {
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
export function replaceVars(e, values) {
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

// replaces the reads of a let bound variable (the inner lets can shadow it).
function replaceLet(e, name, value) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (e.op === 'var' && e.kind === 'let') {
		return e.name === name ? clone(value) : e;
	}
	const n = Array.isArray(e) ? [] : {};
	Object.keys(e).forEach(k => {
		const shadowed = e.op === 'let' && e.name === name && k === 'body';
		n[k] = k === 'op' || shadowed ? e[k] : replaceLet(e[k], name, value);
	});
	return n;
}

// rebuilds the expression (or effect) where bind (name, value, body) replaces the lets, the outer ones first.
function removeLets(e, bind) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (e.op === 'let') {
		return removeLets(bind(e.name, removeLets(e.x, bind), e.body), bind);
	}
	const n = Array.isArray(e) ? [] : {};
	Object.keys(e).forEach(k => {
		n[k] = k === 'op' ? e[k] : removeLets(e[k], bind);
	});
	return n;
}

const variable = name => ({ op: 'var', name, kind: 'global' });

// the memory of an access: its index and, in a word addressed memory, its unit (see units in arch.js)
const memoryOf = e => Object.assign({ mem: e.mem || 0 }, e.unit ? { unit: e.unit } : {});

export default class Lowering {
	/**
	 * @param {ILPrinter} printer - used for the widths of the expressions
	 * @param {Object} context - rizin.il_context()
	 * @param {Set} system - names of the system registers used by the function
	 * @param {ArchRules} rules
	 */
	constructor(printer, context, system, rules) {
		this.rules = rules;
		this.printer = printer;
		this.system = system;
		const regs = new Set(context.regs.map(r => r.name));
		this.ret = regs.has(context.ret) ? context.ret : null;
		this.args = (context.args || []).filter(r => regs.has(r));
		// register of the value returned by the function, null when it returns nothing
		this.returned = regs.has(context.returned) && !context.returnsVoid ? context.returned : null;
		// registers changed by a call (the callee can change also the system ones)
		this.clobbers = Array.from(new Set([this.ret, context.lr].concat(this.args, rules.clobbers, Array.from(system)))).filter(r => r && regs.has(r));
		// all the arguments are on the stack (i.e. cdecl)
		this.stackArgs = !!context.stack_args && regs.has(context.sp);
		this.sp = context.sp;
		this.lr = context.lr;
		this.pc = context.pc;
		this.callees = new Map();
		// offset of a call => what is known about the function called through a relocated
		// pointer (i.e. a GOT entry), found after the SSA (see main.js)
		this.relocCallees = context.relocCallees || new Map();
		// RegisterUse, only when there is no calling convention
		this.registers = context.registers || null;
		// the other registers read by the callers of the function
		this.outputs = context.outputs || [];
	}

	/**
	 * The value returned by the function: a pair of registers is made of its halves, which
	 * are the registers set by the instructions (see arch.js pair), unless they keep it too.
	 */
	returnValue() {
		if (!this.returned) {
			return null;
		}
		const pair = this.rules.keepsPairs ? null : this.rules.pair(this.returned);
		return pair ? { op: 'append', x: variable(pair[1]), y: variable(pair[0]) } : variable(this.returned);
	}

	/**
	 * What is known about the function at the address (cached): see il_callee in jsdec-il.c.
	 */
	callee(address) {
		if (!this.callees.has(address)) {
			let info = null;
			try {
				info = rizin.il_callee(address);
			} catch (e) {
				info = null;
			}
			this.callees.set(address, info);
		}
		return this.callees.get(address);
	}

	/**
	 * Number of register arguments: the known one, otherwise (or for variadic
	 * functions) the consecutive argument registers set before the call.
	 */
	argumentsCount(info) {
		let set = 0;
		while (set < this.args.length && this.defined.has(this.args[set])) {
			set++;
		}
		if (!info || info.nargs < 0) {
			return set;
		}
		const count = Math.min(info.nargs, this.args.length);
		if (!info.exact) {
			// derived from the analysis of the callee: the registers it reads, which
			// are arguments only when they are set by the caller.
			return Math.min(count, set);
		}
		return info.variadic ? Math.max(count, set) : count;
	}

	/**
	 * Lowers the block (see main.js Block) and sets block.stmts and block.term.
	 */
	block(block) {
		this.stmts = [];
		this.term = null;
		// registers set in the block, without the ones changed by the last call
		this.defined = new Set();
		const ops = block.ops;
		ops.forEach((op, i) => {
			this.op = op;
			// names which cannot be used by the temporaries of the instruction
			this.names = writes(op.il);
			const isLast = i === ops.length - 1;
			if (!op.il) {
				this.push({ kind: 'effect', il: null, uses: [], defs: [] });
				return;
			}
			if (this.callsNext(op)) {
				return;
			}
			if (op.call) {
				this.call(op);
				if (op.tailCall) {
					this.term = { kind: 'return', x: this.returnValue(), outputs: this.outputs.map(variable), op };
				}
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
		['x', 'guard', 'target'].forEach(k => {
			if (this.term && this.term[k]) {
				this.term[k] = this.hoist(this.term[k]);
			}
		});
		block.stmts = this.stmts;
		block.term = this.term;
	}

	/**
	 * The variables bound within an expression (let) become temporaries, assigned
	 * before the statement: C cannot declare variables in an expression.
	 */
	hoist(e) {
		return removeLets(e, (name, x, body) => {
			let unique = name;
			for (let i = 2; this.names.has(unique) || this.printer.regs.has(unique) || this.printer.params.has(unique); i++) {
				unique = name + '_' + i;
			}
			this.names.add(unique);
			const bits = this.printer.width(x);
			this.printer.locals.set(unique, bits);
			this.push({ kind: 'assign', name: unique, x, bits, local: true });
			return replaceLet(body, name, { op: 'var', name: unique, kind: 'local', bits });
		});
	}

	push(stmt) {
		stmt.op = this.op;
		if (stmt.kind === 'assign' && !stmt.local && this.system.has(stmt.name)) {
			stmt.system = true;
		}
		['x', 'key', 'value', 'target', 'cond'].forEach(k => {
			if (stmt[k]) {
				stmt[k] = this.hoist(stmt[k]);
			}
		});
		this.stmts.push(stmt);
	}

	jump(block, op, dst) {
		const x = clone(dst);
		if (op.ret && x.op !== 'ite') {
			return { kind: 'return', x: this.returnValue(), outputs: this.outputs.map(variable), op };
		} else if (x.op === 'bitv') {
			return { kind: 'tail', target: x, op };
		} else if (block.cases.length) {
			return { kind: 'switch', x, cases: block.cases, op };
		}
		return { kind: 'goto', x, op };
	}

	/**
	 * A call to the next instruction only pushes the return address (i.e. avr
	 * rcall .+0, used to reserve stack space): its jump is dropped. Returns
	 * true when the instruction was lowered.
	 */
	callsNext(op) {
		const list = flatten(op.il);
		const jmp = list[list.length - 1];
		// a push of the return address and an unconditional jump to the next instruction.
		if (!jmp || jmp.op !== 'jmp' || !jmp.dst || jmp.dst.op !== 'bitv' || typeof op.size !== 'number') {
			return false;
		} else if (jmp.dst.value !== op.offset + BigInt(op.size)) {
			return false;
		} else if (!list.slice(0, -1).some(e => e.op === 'store' || e.op === 'storew')) {
			return false;
		}
		list.slice(0, -1).forEach(e => this.effect(e));
		return true;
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
		const info = target && target.op === 'bitv' ? this.callee(target.value) : this.relocCallees.get(op.offset) || null;
		if (this.registers) {
			this.registerCall(target, info);
			return;
		}
		const special = this.rules.call(info, r => this.defined.has(r), op.il);
		if (special) {
			this.specialCall(target, info, special);
			return;
		}
		const known = info && info.nargs >= 0 && !info.variadic ? info.nargs : -1;
		const count = this.stackArgs ? 0 : this.argumentsCount(info);
		this.push({
			kind: 'call',
			target,
			name: info ? info.name : null,
			args: this.stackArgs ? [] : this.args.slice(0, count).map(variable),
			// registers set for the call but not printed (unknown callee): they can hold stack addresses.
			hidden: this.stackArgs || (info && info.exact) ? [] : this.args.slice(count).filter(r => this.defined.has(r)).map(variable),
			// stack arguments: found later (see SSA), from the stores relative to sp.
			sp: this.stackArgs ? variable(this.sp) : null,
			stack: this.stackArgs ? { count: known, min: info && info.nargs > 0 ? info.nargs : 0 } : null,
			defs: this.clobbers.slice(),
			rets: this.ret && !(info && info.exact && info.ret && info.ret.is_void) ? [this.ret] : [],
			keeps: this.keeps(this.clobbers, this.ret ? [this.ret] : []),
		});
		this.clobbers.forEach(name => this.defined.delete(name));
		this.splitResult(this.ret);
	}

	/**
	 * The registers changed by a call of the calling convention which the compiled code can
	 * still read after it, when the compiler knows that the callee keeps them (see arch.js
	 * callsKeep): the ones which hold values (no flags), except the results, the registers
	 * which overlap them, the stack pointer, the link register, the program counter and the
	 * system registers. Such a read is of the value before the call (see ssa.js preserved).
	 * Elsewhere none: after a call the code reads only results (i.e. the remainder in r1 of
	 * the ARM __aeabi_idivmod).
	 * @param {string[]} changed - the registers changed by the call
	 * @param {string[]} results - the registers which can have the result
	 * @returns {string[]}
	 */
	keeps(changed, results) {
		if (!this.rules.callsKeep) {
			return [];
		}
		const overlaps = new Set(results.filter(r => !!r).flatMap(r => [r].concat(this.rules.pair(r) || [])));
		const special = new Set([this.sp, this.lr, this.pc].concat(Array.from(this.system)));
		return changed.filter(name => {
			const pair = this.rules.pair(name) || [];
			return !special.has(name) && !overlaps.has(name) && !pair.some(r => overlaps.has(r)) && (this.printer.regs.get(name) || 0) > 1;
		});
	}

	/**
	 * After a call, the halves of the register of the result, when the instructions use
	 * only its halves (see arch.js pair: i.e. rl4 and rh4 of r4 of the C166).
	 */
	splitResult(ret) {
		const pair = ret ? this.rules.pair(ret) : null;
		if (!pair || pair.includes(ret)) {
			return;
		}
		const bits = this.printer.regs.get(pair[0]);
		const fill = { op: 'b0' };
		const high = { op: 'shiftr', fill, x: variable(ret), y: { op: 'bitv', bits: 32, value: BigInt(bits) } };
		this.push({ kind: 'assign', name: pair[0], x: { op: 'cast', bits, fill, x: variable(ret) }, bits });
		this.push({ kind: 'assign', name: pair[1], x: { op: 'cast', bits, fill, x: high }, bits });
		pair.forEach(name => this.defined.delete(name));
	}

	/**
	 * A call without a calling convention: the registers are the ones used by the function
	 * (see registers.js); when it can be unknown code, also the ones set before it.
	 */
	registerCall(target, info) {
		const used = target && target.op === 'bitv' ? this.registers.of(target.value) : null;
		const set = used && !used.isOpen ? [] : Array.from(this.defined).filter(name => this.registers.names.includes(name) && this.printer.regs.get(name) > 1);
		const args = this.registers.join((used ? this.registers.args(target.value) : []).flatMap(name => this.registers.pairs.get(name) || [name]).concat(set));
		const { pairs } = this.registers;
		const all = used ? Array.from(used.changes) : this.registers.allNames();
		const results = used ? this.registers.results(target.value) : [];
		const halves = new Set(Array.from(pairs.values()).flat());
		// a pair is set by the call only when it is a result: otherwise its halves are
		const isPair = name => pairs.has(name) && results.includes(name);
		const fromPair = all.filter(isPair).flatMap(name => pairs.get(name));
		const changed = all.filter(name => isPair(name) || (!pairs.has(name) && !fromPair.includes(name)));
		this.push({
			kind: 'call',
			target,
			name: info ? info.name : null,
			args: args.map(variable),
			hidden: [],
			sp: null,
			stack: null,
			defs: Array.from(new Set(changed.concat(Array.from(this.system)))),
			// the function returns the first result (see main.js)
			rets: used ? results.slice(0, 1) : changed.filter(name => !halves.has(name)).concat(changed.filter(name => halves.has(name))),
		});
		const cast = x => ({ op: 'cast', bits: this.printer.width(x) / 2, fill: { op: 'b0' }, x });
		all.filter(name => pairs.has(name)).forEach(name => {
			const [low, high] = pairs.get(name);
			const bits = this.printer.regs.get(low);
			if (isPair(name)) {
				const x = { op: 'shiftr', fill: { op: 'b0' }, x: variable(name), y: { op: 'bitv', bits: 8, value: BigInt(bits) } };
				this.push({ kind: 'assign', name: high, x: cast(x), bits });
				this.push({ kind: 'assign', name: low, x: cast(variable(name)), bits });
			} else {
				this.push({ kind: 'assign', name, x: { op: 'append', x: variable(high), y: variable(low) }, bits: this.printer.regs.get(name) });
			}
		});
		all.forEach(name => this.defined.delete(name));
	}

	/**
	 * A call with the registers chosen by the rules of the architecture (see arch.js).
	 */
	specialCall(target, info, { args, hidden, variadic, stack, result, clobbers }) {
		const changed = clobbers ? Array.from(new Set(clobbers.concat(Array.from(this.system)))) : this.clobbers;
		const at = offset => ({ op: 'add', x: variable(this.sp), y: { op: 'bitv', bits: this.printer.regs.get(this.sp), value: BigInt(offset) } });
		const argument = ({ regs, stack }) => {
			if (!regs) {
				return { op: 'loadw', mem: 0, key: at(stack), bits: this.printer.regs.get(this.sp) };
			}
			const [low, high] = regs.map(variable);
			return high ? { op: 'append', x: high, y: low } : low;
		};
		const [ret] = result;
		const pair = this.rules.pair(ret);
		this.push({
			kind: 'call',
			target,
			name: info ? info.name : null,
			args: args.map(argument),
			hidden: hidden.map(variable),
			// the arguments on the stack (see SSA): an exact count, or variable
			sp: stack ? at(stack.offset) : variadic === null ? null : at(variadic),
			stack: stack ? { count: stack.count, min: stack.min } : variadic === null ? null : { count: -1, min: 0 },
			defs: changed.concat(pair ? [ret] : []),
			rets: result,
			keeps: this.keeps(changed, result),
		});
		if (pair) {
			// the result is in two registers
			const bits = this.printer.regs.get(pair[0]);
			const fill = { op: 'b0' };
			this.push({ kind: 'assign', name: pair[0], x: { op: 'cast', bits, fill, x: variable(ret) }, bits });
			const high = { op: 'shiftr', fill: { op: 'b0' }, x: variable(ret), y: { op: 'bitv', bits: 32, value: BigInt(bits) } };
			this.push({ kind: 'assign', name: pair[1], x: { op: 'cast', bits, fill: { op: 'b0' }, x: high }, bits });
		}
		changed.forEach(name => this.defined.delete(name));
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
				// a local variable lives only within the instruction (setl).
				this.push({ kind: 'assign', name: e.name, x, bits, local: !!e.local, copy: !!e.copy });
				if (!e.copy || this.defined.has(e.x.name)) {
					this.defined.add(e.name);
				}
				break;
			}
			case 'store':
				this.push(Object.assign({ kind: 'store', key: clone(e.key), value: clone(e.value), bits: 8 }, memoryOf(e)));
				break;
			case 'storew': {
				const value = clone(e.value);
				this.push(Object.assign({ kind: 'store', key: clone(e.key), value, bits: this.printer.width(value) }, memoryOf(e)));
				break;
			}
			case 'branch':
				if (!this.branch(e)) {
					this.opaque(e);
				}
				break;
			case 'goto': {
				const intrinsic = this.rules.label(e.label);
				if (intrinsic) {
					this.intrinsic(e, intrinsic);
				} else {
					this.opaque(e);
				}
				break;
			}
			default:
				this.opaque(e);
				break;
		}
	}

	/**
	 * A `goto label` of the RzIL which the rules describe as a call of an intrinsic (see
	 * arch.js labels): [result =] name (operands of the goto, args); the registers set
	 * before it which it can read (hidden) are kept, the ones it changes are not.
	 * @param {Object} e - the goto effect, with the operands given by the rules in args
	 * @param {{ name: string, args: string[], hidden: string[], results: string[], clobbers: string[] }} intrinsic
	 */
	intrinsic(e, { name, args, hidden, results, clobbers }) {
		const changed = Array.from(new Set(results.concat(clobbers)));
		this.push({
			kind: 'call',
			target: null,
			name,
			args: (e.args || []).map(clone).concat(args.map(variable)),
			hidden: hidden.filter(r => this.defined.has(r) && !args.includes(r)).map(variable),
			sp: null,
			stack: null,
			defs: changed,
			rets: results,
			keeps: [],
			// the hidden registers are read (see ssa.js)
			readsHidden: true,
		});
		changed.forEach(name => this.defined.delete(name));
	}

	/**
	 * A branch which only sets variables is converted into assignments:
	 * if (c) { x = a; } else { y = b; } => x = c ? a : x; y = c ? y : b;
	 */
	branch(e) {
		if (this.conditionalStore(e)) {
			return true;
		}
		const locals = new Set();
		const values = this.branchValues(e, locals);
		const order = values ? sequential(values) : null;
		if (!order) {
			return false;
		}
		order.forEach(name => {
			const x = values.get(name);
			const bits = this.printer.width(x);
			const local = locals.has(name);
			if (local) {
				this.printer.locals.set(name, bits);
			} else {
				this.defined.add(name);
			}
			this.push({ kind: 'assign', name, x, bits, local });
		});
		return true;
	}

	/**
	 * A branch with a single store on one side (i.e. ARM streq) keeps the old value otherwise:
	 * if (c) { *k = v; } => *k = c ? v : *k;
	 */
	conditionalStore(e) {
		const single = x => {
			const list = flatten(x).filter(s => s.op !== 'nop' && s.op !== 'empty');
			return list.length === 1 ? list[0] : list.length === 0 ? null : undefined;
		};
		const t = single(e.t);
		const f = single(e.f);
		const isStore = x => !!x && (x.op === 'store' || x.op === 'storew');
		if (!((isStore(t) && f === null) || (isStore(f) && t === null))) {
			return false;
		}
		const store = t || f;
		const value = clone(store.value);
		const bits = store.op === 'store' ? 8 : this.printer.width(value);
		if (!bits) {
			return false;
		}
		const old = Object.assign(store.op === 'store' ? { op: 'load', key: clone(store.key) } : { op: 'loadw', key: clone(store.key), bits }, memoryOf(store));
		const ite = t ? { op: 'ite', cond: clone(e.cond), x: value, y: old } : { op: 'ite', cond: clone(e.cond), x: old, y: value };
		this.push(Object.assign({ kind: 'store', key: clone(store.key), value: Fold.pure(ite), bits }, memoryOf(store)));
		return true;
	}

	/**
	 * Returns name => value of the variables set by a branch (nested branches
	 * included) or null when it does something else. The values are computed
	 * from the variables before the branch: it is a parallel assignment.
	 */
	branchValues(e, locals = new Set()) {
		// the values set by one side; the later sets see the earlier ones (sequential composition).
		const side = x => {
			const values = new Map();
			for (const s of flatten(x)) {
				if (s.op === 'nop' || s.op === 'empty') {
					continue;
				}
				if (s.op === 'set' && s.local) {
					locals.add(s.name);
				}
				const inner = s.op === 'set' ? new Map([[s.name, s.x]]) : s.op === 'branch' ? this.branchValues(s, locals) : null;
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
		const result = new Map();
		for (const name of written) {
			const keep = locals.has(name) ? { op: 'var', name, kind: 'local' } : variable(name);
			result.set(name, Fold.pure({ op: 'ite', cond: clone(e.cond), x: clone(t.get(name) || keep), y: clone(f.get(name) || keep) }));
		}
		return result;
	}

	opaque(e) {
		// nothing can be hoisted out of an effect (i.e. a loop), so the values are copied.
		e = removeLets(e, (name, x, body) => replaceLet(body, name, x));
		const defs = Array.from(writes(e));
		// the writes of the system registers are never removed.
		const kept = defs.filter(name => this.system.has(name));
		if (e.op === 'branch') {
			// the condition is kept apart, so it can be simplified like the other expressions.
			const body = reads(e.t, reads(e.f));
			const uses = Array.from(new Set(Array.from(body).concat(defs))).map(variable);
			this.push({ kind: 'effect', il: e, uses, defs, kept, cond: clone(e.cond) });
			return;
		}
		// a conditional write keeps the old value: the written variables are used too.
		const uses = Array.from(new Set(Array.from(reads(e)).concat(defs))).map(variable);
		this.push({ kind: 'effect', il: e, uses, defs, kept });
	}
}
