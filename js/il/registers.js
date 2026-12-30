// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Registers used by the functions, for the architectures without a calling convention:
 * which ones a function reads (its arguments), which ones it changes, and which ones its
 * callers read after the call (its results).
 *
 * The RzIL of the function is executed following each bit of the registers: the bit of a value
 * is 0, 1, the bit of a register at the start ('h.3'), null when it is unknown, or '?a,h' when
 * it is unknown but can be a bit of these registers (two paths with different values). A
 * register which is saved on the stack and restored, also through other ones, has its own bits
 * again.
 * The stack is supposed to be used only through the stack pointer.
 */

import { directJump } from './lower.js';

// limits, after which nothing is known about the functions
const MAX_FUNCTIONS = 400;
// the first callers are enough to know the results
const MAX_CALLERS = 32;
const MAX_STEPS = 20000;

const unknown = bits => ({ bits: new Array(bits).fill(null) });
const constant = (value, bits) => ({ bits: Array.from({ length: bits }, (_, i) => Number((value >> BigInt(i)) & 1n)) });
const isKnown = b => b === 0 || b === 1;
const isMixed = b => typeof b === 'string' && b[0] === '?';
const sameValue = (a, b) => a.sp === b.sp && a.bits.length === b.bits.length && a.bits.every((bit, i) => bit === b.bits[i]);

function toNumber(value) {
	return value.bits.length && value.bits.every(isKnown) ? value.bits.reduceRight((n, b) => (n << 1n) | BigInt(b), 0n) : null;
}

// registers a bit can come from.
function originsOf(b) {
	if (typeof b !== 'string') {
		return [];
	}
	return isMixed(b) ? b.slice(1).split(',') : [b.slice(0, b.lastIndexOf('.'))];
}

// the bit after two paths.
function mergeBits(a, b) {
	if (a === b) {
		return a;
	}
	const origins = new Set(originsOf(a).concat(originsOf(b)));
	return origins.size ? '?' + Array.from(origins).sort().join(',') : null;
}

const sameNames = (a, b) => a.size === b.size && Array.from(a).every(name => b.has(name));

// the registers, the variables of the instruction and the stack (offset => value)
class State {
	constructor(registers, stack, locals) {
		this.registers = new Map(registers);
		this.stack = new Map(stack);
		this.locals = new Map(locals);
	}

	clone() {
		return new State(this.registers, this.stack, this.locals);
	}
}

export default class RegisterUse {
	/**
	 * @param {Object} context - see rizin.il_context(), with the registers of the rules
	 * @param {Function} createRules - returns the rules of the architecture (see arch.js)
	 */
	constructor(context, createRules) {
		this.createRules = createRules;
		this.sp = context.sp;
		this.sizes = new Map(context.regs.filter(r => r.name !== context.pc).map(r => [r.name, r.bits]));
		this.rules = createRules();
		this.pairs = new Map(context.regs.map(r => [r.name, this.rules.pair(r.name)]).filter(([, pair]) => !!pair));
		const system = this.rules.systemRegisters(context.regs);
		// registers which are not a pair
		this.names = Array.from(this.sizes.keys()).filter(name => name !== this.sp && !this.pairs.has(name) && !system.has(name));
		// address => { uses, kept, changes, isOpen }, or null when it is unknown
		this.functions = new Map();
		// the functions which are being analyzed and the ones which call them
		this.pending = null;
		this.returned = new Map();
		this.graphs = new Map();
	}

	// the registers which can be changed, with the pairs.
	allNames() {
		return this.names.concat(Array.from(this.pairs.keys()));
	}

	graph(address) {
		if (!this.graphs.has(address)) {
			const rules = this.createRules();
			const graph = this.graphs.size < MAX_FUNCTIONS ? rizin.il_graph(address, rules.sizedPackets) : null;
			let blocks = null;
			if (graph) {
				rules.scan(graph.blocks.flatMap(b => b.ops.map(op => op.il)));
				blocks = new Map(graph.blocks.map(b => [b.address, Object.assign({}, b, { ops: b.ops.map(op => Object.assign({}, op, { il: op.il ? directJump(op, rules.apply(op.il), rules) : null })) })]));
			}
			this.graphs.set(address, blocks);
		}
		return this.graphs.get(address);
	}

	// joins the halves of the pairs, in the order of the registers.
	join(names) {
		const found = new Set(names);
		this.pairs.forEach((halves, pair) => {
			if (halves.every(half => found.has(half))) {
				halves.forEach(half => found.delete(half));
				found.add(pair);
			}
		});
		return Array.from(this.sizes.keys()).filter(name => found.has(name));
	}

	/**
	 * Registers of the function, or null when it is unknown:
	 *   uses     names of the ones it reads
	 *   kept     names of the ones it changes only sometimes: the old value can be a result
	 *   changes  Set of the ones it changes
	 *   isOpen   it calls unknown functions, which can read any register
	 */
	of(address) {
		if (!this.functions.has(address)) {
			this.solve(address);
		}
		const info = this.functions.get(address);
		return info ? Object.assign({}, info, { uses: this.join(info.uses), kept: this.join(info.kept) }) : null;
	}

	/**
	 * Analyzes the function and the ones it calls, until nothing changes: they can be recursive.
	 */
	solve(address) {
		const none = () => ({ uses: new Set(), kept: new Set(), changes: new Set(), isOpen: false });
		const work = [address];
		const callers = new Map();
		const found = new Map([[address, none()]]);
		this.pending = {
			lookup: (target, from) => {
				if (this.functions.has(target)) {
					return this.functions.get(target);
				}
				if (!found.has(target)) {
					found.set(target, none());
					work.push(target);
				}
				callers.set(target, (callers.get(target) || new Set()).add(from));
				return found.get(target);
			},
		};
		while (work.length) {
			const current = work.pop();
			const old = found.get(current);
			const blocks = this.graph(current);
			const run = blocks && blocks.has(current) ? this.run(blocks, current, 0) : null;
			const info = run && !run.failed ? { uses: run.uses, kept: new Set(Array.from(run.kept).filter(name => run.changes.has(name))), changes: this.withPairs(run.changes), isOpen: run.isOpen } : null;
			found.set(current, info);
			const isSame = !old || !info ? old === info : old.isOpen === info.isOpen && ['uses', 'kept', 'changes'].every(k => sameNames(old[k], info[k]));
			if (!isSame) {
				(callers.get(current) || []).forEach(caller => !work.includes(caller) && work.push(caller));
			}
		}
		this.pending = null;
		found.forEach((info, target) => this.functions.set(target, info));
	}

	withPairs(names) {
		const all = new Set(names);
		this.pairs.forEach((halves, pair) => {
			if (halves.some(half => all.has(half))) {
				all.add(pair);
			}
		});
		return all;
	}

	/**
	 * Arguments of the function: [names]
	 * A result which is changed only sometimes is also an argument: its old value is returned.
	 */
	args(address) {
		const info = this.of(address);
		if (!info) {
			return [];
		}
		const halves = names => names.flatMap(name => this.pairs.get(name) || [name]);
		const results = this.returnedBy(address);
		return this.join(halves(info.uses).concat(halves(info.kept).filter(name => results.has(name))));
	}

	/**
	 * Registers changed by the function which are read by the ones which call it: [names]
	 */
	results(address) {
		return this.join(this.returnedBy(address));
	}

	// Set of the registers (not the pairs) read by the callers, also when they only return them.
	returnedBy(address) {
		if (!this.returned.has(address)) {
			const functions = new Map();
			const work = [address];
			while (work.length) {
				const target = work.pop();
				if (!functions.has(target)) {
					functions.set(target, this.afterCalls(target));
					work.push(...functions.get(target).callers.map(c => c.caller));
				}
			}
			// the callers can be recursive: until nothing changes
			for (let changed = true; changed;) {
				changed = false;
				functions.forEach(({ found, changes, callers }) => {
					const size = found.size;
					callers.forEach(({ caller, passed }) => passed.forEach((origins, name) => {
						if (functions.get(caller).found.has(name)) {
							origins.forEach(origin => (!changes || changes.has(origin)) && found.add(origin));
						}
					}));
					changed = changed || found.size !== size;
				});
			}
			functions.forEach(({ found }, target) => this.returned.set(target, found));
		}
		return this.returned.get(address);
	}

	/**
	 * What follows the calls to the function: { found, changes, callers: [{ caller, passed }] }
	 * where found are the registers which are read and passed the ones returned by the caller.
	 */
	afterCalls(address) {
		const info = this.of(address);
		const changes = info ? info.changes : null;
		const result = { found: new Set(), changes, callers: [] };
		rizin.il_callers(address).slice(0, MAX_CALLERS).forEach(({ caller, offset }) => {
			const blocks = this.graph(caller);
			const block = blocks && Array.from(blocks.values()).find(b => b.ops.some(op => op.offset === offset));
			if (!block) {
				return;
			}
			const run = this.run(blocks, block.address, block.ops.findIndex(op => op.offset === offset) + 1);
			run.uses.forEach(name => (!changes || changes.has(name)) && result.found.add(name));
			result.callers.push({ caller, passed: run.passed });
		});
		return result;
	}

	/**
	 * Executes the function from an instruction: { uses, kept, changes, passed, isOpen, failed }
	 */
	run(blocks, address, first) {
		const result = { uses: new Set(), kept: new Set(), changes: new Set(), passed: new Map(), isOpen: false, failed: false, isPartial: first > 0 };
		const states = new Map();
		const work = [];
		const reach = (target, state) => {
			const old = states.get(target);
			state = state.clone();
			state.locals.clear();
			const next = old ? this.merge(old, state) : state;
			if (next) {
				states.set(target, next);
				work.push(target);
			}
		};
		const start = new State([], [], []);
		const execute = (block, index, state) => {
			const current = { state, blocks, result, address, op: null };
			for (const op of block.ops.slice(index)) {
				current.op = op;
				current.sp = current.state.registers.get(this.sp) || this.initial(this.sp);
				current.state.locals.clear();
				if (!op.il) {
					this.allNames().forEach(name => current.state.registers.set(name, unknown(this.sizes.get(name))));
					continue;
				}
				if (!this.effect(op.il, current)) {
					return;
				}
			}
			const next = [block.jump, block.fail].concat((block.cases || []).map(c => c.jump)).filter(a => a !== undefined);
			next.forEach(a => {
				if (blocks.has(a)) {
					reach(a, current.state);
				} else {
					this.leave(a, Object.assign({}, current, { state: current.state.clone() }));
				}
			});
		};
		if (first > 0) {
			execute(blocks.get(address), first, start);
		} else {
			reach(address, start);
		}
		for (let i = 0; work.length; i++) {
			if (i > MAX_STEPS) {
				result.failed = true;
				break;
			}
			const target = work.pop();
			execute(blocks.get(target), 0, states.get(target).clone());
		}
		return result;
	}

	// the values which are the same in both states, or null when nothing changed.
	merge(old, state) {
		const next = old.clone();
		let changed = false;
		['registers', 'stack', 'locals'].forEach(kind => {
			new Set([...old[kind].keys(), ...state[kind].keys()]).forEach(name => {
				const initial = kind === 'registers' ? this.initial(name) : { bits: [] };
				const [a, b] = [old[kind].get(name) || initial, state[kind].get(name) || initial];
				if (sameValue(a, b)) {
					return;
				}
				const size = kind === 'registers' ? this.sizes.get(name) || 0 : Math.max(a.bits.length, b.bits.length);
				const value = { bits: Array.from({ length: size }, (_, i) => mergeBits(...[a, b].map(v => (v.bits[i] === undefined ? null : v.bits[i])))) };
				if (!sameValue(a, value)) {
					changed = true;
					next[kind].set(name, value);
				}
			});
		});
		return changed ? next : null;
	}

	// value of a register at the start of the function.
	initial(name) {
		if (name === this.sp) {
			return { sp: 0n, bits: [] };
		}
		const pair = this.pairs.get(name);
		if (pair) {
			return { bits: pair.flatMap(half => this.initial(half).bits) };
		}
		return { bits: Array.from({ length: this.sizes.get(name) || 0 }, (_, i) => name + '.' + i) };
	}

	// the registers of the bits are read.
	use(value, { result }) {
		value.bits.forEach(b => originsOf(b).forEach(name => result.uses.add(name)));
	}

	// the end of the function: the registers with another value are changed.
	exit(current) {
		const { state, result } = current;
		this.names.forEach(name => {
			const value = state.registers.get(name);
			if (result.isPartial) {
				// what follows is in the caller of the function
				const origins = new Set((value || this.initial(name)).bits.flatMap(originsOf));
				result.passed.set(name, new Set([...(result.passed.get(name) || []), ...origins]));
				return;
			}
			if (!value || sameValue(value, this.initial(name))) {
				result.kept.add(name);
				return;
			}
			result.changes.add(name);
			// a copy of another register is a result
			value.bits.forEach(b => originsOf(b).forEach(origin => (origin === name ? result.kept : result.uses).add(origin)));
		});
	}

	lookup(address, { address: from }) {
		if (address === null) {
			return null;
		}
		if (this.pending) {
			return this.pending.lookup(address, from);
		}
		if (!this.functions.has(address)) {
			this.solve(address);
		}
		return this.functions.get(address);
	}

	// a call to the address (null when it is unknown).
	called(address, current) {
		const { state, result } = current;
		const info = this.lookup(address, current);
		const valueOf = name => state.registers.get(name) || this.initial(name);
		result.isOpen = result.isOpen || !info || info.isOpen;
		(info ? info.uses : []).forEach(name => this.use(valueOf(name), current));
		const changes = info ? info.changes : new Set(this.allNames());
		const after = name => {
			const { bits } = valueOf(name);
			if (!changes.has(name)) {
				return bits;
			}
			return bits.map(b => (info && info.kept.has(name) ? mergeBits(b, null) : null));
		};
		const next = new Map();
		changes.forEach(name => next.set(name, { bits: (this.pairs.get(name) || [name]).flatMap(after) }));
		next.forEach((value, name) => state.registers.set(name, value));
	}

	// a jump outside the function: a tail call.
	leave(address, current) {
		this.called(address, current);
		this.exit(current);
	}

	/**
	 * Executes an effect; returns false when what follows is not executed.
	 */
	effect(e, current) {
		const { state, op } = current;
		switch (e.op) {
			case 'seq':
				return e.list.every(x => this.effect(x, current));
			case 'set': {
				const value = this.value(e.x, current);
				const isRegister = !e.local && this.sizes.has(e.name);
				const size = isRegister ? this.sizes.get(e.name) : value.bits.length;
				(isRegister ? state.registers : state.locals).set(e.name, value.sp !== undefined || value.bits.length === size ? value : unknown(size));
				return true;
			}
			case 'store':
			case 'storew': {
				const key = this.value(e.key, current);
				const value = this.value(e.value, current);
				if (key.sp === undefined) {
					this.use(key, current);
					this.use(value, current);
					return true;
				}
				const byteSpan = len => BigInt(Math.max(Math.ceil(len / 8), 1));
				const bytes = byteSpan(value.bits.length);
				state.stack.forEach((old, offset) => {
					if (offset < key.sp + bytes && key.sp < offset + byteSpan(old.bits.length)) {
						state.stack.delete(offset);
					}
				});
				state.stack.set(key.sp, value);
				return true;
			}
			case 'jmp': {
				const target = this.value(e.dst, current);
				const address = toNumber(target);
				if (op.call) {
					this.use(target, current);
					this.called(address, current);
					// the called function removes the return address from the stack
					state.registers.set(this.sp, current.sp);
					return true;
				} else if (op.ret) {
					this.exit(current);
					return false;
				}
				this.use(target, current);
				if (address === null || !current.blocks.has(address)) {
					this.leave(address, current);
					return false;
				}
				return true;
			}
			case 'branch':
				return this.branch(e, current);
			case 'nop':
			case 'empty':
				return true;
			default:
				// i.e. a loop within an instruction
				this.other(e, current);
				return true;
		}
	}

	branch(e, current) {
		const { state } = current;
		this.use(this.value(e.cond, current), current);
		const sides = [e.t, e.f].map(x => {
			current.state = state.clone();
			// a jump within the function is an edge of the block
			const isEdge = !current.op.call && !current.op.ret && x && x.op === 'jmp' && x.dst.op === 'bitv';
			return isEdge || !x || this.effect(x, current) ? current.state : null;
		});
		current.state = sides[0] && sides[1] ? this.merge(sides[0], sides[1]) || sides[0] : sides[0] || sides[1] || state;
		return !!(sides[0] || sides[1]);
	}

	// an effect which is not executed: what it reads is used and what it writes is unknown.
	other(e, current) {
		if (!e || typeof e !== 'object') {
			return;
		}
		if (e.op === 'var') {
			this.use(this.value(e, current), current);
		} else if (e.op === 'set') {
			this.other(e.x, current);
			const registers = !e.local && this.sizes.has(e.name) ? current.state.registers : current.state.locals;
			registers.set(e.name, unknown(this.sizes.get(e.name) || 0));
			return;
		}
		Object.keys(e).forEach(k => k !== 'op' && this.other(e[k], current));
	}

	/**
	 * Value of an expression; the registers it reads are used, unless the result has their bits.
	 */
	value(e, current) {
		const { state } = current;
		const valueOf = x => this.value(x, current);
		switch (e.op) {
			case 'var': {
				if (e.kind !== 'let' && e.kind !== 'local' && this.sizes.has(e.name)) {
					if (e.name === this.sp && !state.registers.has(e.name)) {
						return this.initial(e.name);
					}
					return state.registers.get(e.name) || this.initial(e.name);
				}
				return state.locals.get(e.name) || unknown(0);
			}
			case 'let': {
				const old = state.locals.get(e.name);
				state.locals.set(e.name, valueOf(e.x));
				const value = valueOf(e.body);
				if (old) {
					state.locals.set(e.name, old);
				} else {
					state.locals.delete(e.name);
				}
				return value;
			}
			case 'bitv':
				return constant(e.value, e.bits);
			case 'b0':
			case 'b1':
				return { bits: [e.op === 'b1' ? 1 : 0] };
			case 'cast': {
				const { bits } = valueOf(e.x);
				const fill = e.fill && bits.length < e.bits ? valueOf(e.fill).bits[0] : 0;
				return { bits: Array.from({ length: e.bits }, (_, i) => (i < bits.length ? bits[i] : bits.length ? fill : null)) };
			}
			case 'append': {
				const [high, low] = [valueOf(e.x), valueOf(e.y)];
				return { bits: low.bits.concat(high.bits) };
			}
			case 'msb':
			case 'lsb': {
				const { bits } = valueOf(e.x);
				const bit = bits[e.op === 'msb' ? bits.length - 1 : 0];
				return { bits: [bit === undefined ? null : bit] };
			}
			case 'shiftl':
			case 'shiftr':
				return this.shift(e, current);
			case 'inv':
			case 'lognot': {
				const value = valueOf(e.x);
				this.use(value, current);
				return { bits: value.bits.map(b => (isKnown(b) ? 1 - b : null)) };
			}
			case 'and':
			case 'or':
			case 'xor':
			case 'logand':
			case 'logor':
			case 'logxor':
				return this.bitwise(e.op.replace('log', ''), valueOf(e.x), valueOf(e.y), current);
			case 'ite':
				return this.choose(valueOf(e.cond), valueOf(e.x), valueOf(e.y), current);
			case 'add':
			case 'sub': {
				const [x, y] = [valueOf(e.x), valueOf(e.y)];
				const offset = toNumber(y);
				if (x.sp !== undefined && offset !== null) {
					const signed = BigInt.asIntN(y.bits.length, offset);
					return { sp: e.op === 'add' ? x.sp + signed : x.sp - signed, bits: [] };
				}
				[x, y].forEach(v => this.use(v, current));
				return unknown(x.bits.length);
			}
			case 'load':
			case 'loadw': {
				const bits = e.op === 'load' ? 8 : e.bits;
				const key = valueOf(e.key);
				const value = key.sp !== undefined ? state.stack.get(key.sp) : null;
				this.use(key, current);
				if (value && value.bits.length === bits) {
					return value;
				}
				if (key.sp !== undefined) {
					// only a part of what is on the stack
					const byteSpan = len => BigInt(Math.max(Math.ceil(len / 8), 1));
					state.stack.forEach((old, offset) => offset < key.sp + byteSpan(bits) && key.sp < offset + byteSpan(old.bits.length) && this.use(old, current));
				}
				return unknown(bits);
			}
			default: {
				const values = Object.keys(e).filter(k => e[k] && typeof e[k] === 'object').map(k => valueOf(e[k]));
				values.forEach(v => this.use(v, current));
				const first = e.x && e.x.op ? values[0] : null;
				const isBoolean = /^(is_|eq$|[su]l[et]$)/.test(e.op);
				return unknown(isBoolean ? 1 : first ? first.bits.length : 0);
			}
		}
	}

	shift(e, current) {
		const { bits } = this.value(e.x, current);
		const count = this.value(e.y, current);
		const fill = e.fill ? this.value(e.fill, current) : { bits: [0] };
		const n = toNumber(count);
		if (n === null) {
			[{ bits }, count, fill].forEach(v => this.use(v, current));
			return unknown(bits.length);
		}
		const size = bits.length;
		const from = i => (e.op === 'shiftl' ? i - Number(n) : i + Number(n));
		return { bits: bits.map((_, i) => (from(i) >= 0 && from(i) < size ? bits[from(i)] : fill.bits[0])) };
	}

	bitwise(op, x, y, current) {
		// bits for which the result is the other operand, and the result itself
		const neutral = op === 'and' ? 1 : 0;
		const absorbing = op === 'xor' ? undefined : 1 - neutral;
		const size = Math.max(x.bits.length, y.bits.length);
		return {
			bits: Array.from({ length: size }, (_, i) => {
				const [a, b] = [x.bits[i], y.bits[i]].map(v => (v === undefined ? null : v));
				if (a === absorbing || b === absorbing) {
					return absorbing;
				} else if (a === neutral || b === neutral) {
					return a === neutral ? b : a;
				} else if (a !== null && a === b && !(op === 'xor' && isMixed(a))) {
					return op === 'xor' ? 0 : a;
				}
				this.use({ bits: [a, b] }, current);
				return null;
			}),
		};
	}

	choose(cond, x, y, current) {
		const [c] = cond.bits;
		if (isKnown(c)) {
			return c ? x : y;
		}
		if (!x.bits.length || x.bits.length !== y.bits.length) {
			// i.e. stack addresses
			[cond, x, y].forEach(v => this.use(v, current));
			return unknown(Math.max(x.bits.length, y.bits.length));
		}
		return {
			bits: x.bits.map((a, i) => {
				const b = y.bits[i];
				if (a === b && a !== null && !isMixed(a)) {
					return a;
				} else if (a === 1 && b === 0) {
					return c;
				}
				this.use({ bits: [c, a, b] }, current);
				return null;
			}),
		};
	}
}
