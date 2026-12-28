// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Medium level IL of a function (pddj): the blocks of the function after all the passes
 * (folded, lowered, without the dead code), as a JSON object documented in doc/mlil.md.
 *
 * The expressions and the effects keep the RzIL ops, in the same objects of
 * rizin.il_graph(), so whoever reads RzIL can read them; the statements (assign, store,
 * call, ...) are the only layer above RzIL, which has no calls, arguments or returns.
 * The nodes created by the passes are converted back to RzIL when RzIL has an equivalent
 * (ult, slt); the others (fcmp, addrof) keep their name and are documented in doc/mlil.md.
 *
 * The addresses are hex strings and the constants objects with their value as a string,
 * because JSON numbers cannot hold 64 bits values.
 */

import Floats from './floats.js';
import Fold from './fold.js';
import Structurer from './structurer.js';
import { plain } from './tokens.js';
import { uint, negative } from './printer.js';

const FORMAT = 'jsdec-mlil';
const VERSION = 1;

// results of a float comparison (see floats.js)
const RESULTS = [[Floats.LESS, 'less'], [Floats.EQUAL, 'equal'], [Floats.GREATER, 'greater'], [Floats.UNORDERED, 'unordered']];

// the formats of the floats which are decoded (RzFloatFormat): binary32 and binary64.
const DECODED = { 0: 32, 1: 64 };

// the operands of these ops are signed numbers.
const SIGNED = new Set(['sdiv', 'smod', 'sle']);

const hex = value => (value < 0n ? '-0x' + (-value).toString(16) : '0x' + value.toString(16));

/**
 * Decimal text of a decoded float constant (binary32 or binary64): the C literal of
 * floats.js without its suffix, or nan, inf, -inf.
 */
function floatText(e) {
	const literal = Floats.literal(e);
	if (literal) {
		return literal.replace(/f$/, '').replace(/\.0$/, '');
	}
	const view = new DataView(new ArrayBuffer(8));
	view.setBigUint64(0, e.x.value << BigInt(64 - e.x.bits));
	const value = e.x.bits === 32 ? view.getFloat32(0) : view.getFloat64(0);
	return Number.isNaN(value) ? 'nan' : value > 0 ? 'inf' : '-inf';
}

// an integer constant; signed when its context says that it is a signed number.
function integer(e, signed) {
	const value = signed ? BigInt.asIntN(e.bits, e.value) : e.value;
	return { op: 'bitv', bits: e.bits, value: signed ? value.toString() : hex(value), signed, kind: 'int' };
}

export default class MLIL {
	/**
	 * @param {Object} decompiler - the Decompiler of main.js, after its passes
	 * @param {Object} options - { ssa }: true to keep the versions and the phis
	 */
	constructor(decompiler, options) {
		this.dec = decompiler;
		this.ssa = !!options.ssa;
		// name => { id, ... } of the variables table
		this.vars = new Map();
		// address of the block => id, only for the blocks which can be reached
		this.ids = new Map();
		this.reachable().forEach((address, i) => this.ids.set(address, i));
		// the labels already printed in the AST
		this.printed = new Set();
		// the addresses of the blocks of the analysis (the others are made by the passes)
		this.real = new Set(this.dec.graph.blocks.map(b => b.address));
	}

	/**
	 * Addresses of the blocks reached from the entry, through the successors, the cases of
	 * the switches and the labels; the others were cut by the passes (i.e. a branch which is
	 * never taken), as pdd does not print them.
	 */
	reachable() {
		const dec = this.dec;
		const found = new Set([dec.graph.entry].concat(dec.structure().unreached));
		for (const address of found) {
			const b = dec.blocks.get(address);
			const cases = b.term && b.term.kind === 'switch' ? b.cases.map(c => c.jump) : [];
			[b.jump, b.fail].concat(cases).forEach(x => x !== undefined && dec.blocks.has(x) && found.add(x));
		}
		return Array.from(dec.blocks.keys()).filter(a => found.has(a));
	}

	/**
	 * @returns {Object} the function, as described by doc/mlil.md
	 */
	build() {
		const dec = this.dec;
		const signature = dec.signature;
		const bits = dec.returnBits();
		// the arguments come first in the table, in their order.
		const args = signature.args.map(a => this.variable(a.name).id);
		const blocks = Array.from(this.ids.keys()).map(a => this.block(dec.blocks.get(a)));
		const body = this.ast();
		const ret = signature.ret || (bits ? uint(bits) : 'void');
		return {
			format: FORMAT,
			version: VERSION,
			ssa: this.ssa,
			arch: rizin.config_string('asm.arch'),
			bits: rizin.config_int('asm.bits'),
			endian: dec.context.big_endian ? 'big' : 'little',
			name: dec.graph.name,
			address: hex(dec.graph.entry),
			declaration: {
				ret,
				ret_bits: signature.retBits || bits,
				variadic: signature.variadic,
				known: signature.known,
				args,
				text: plain(dec.signature.declaration(dec.graph.name, bits)).replace(/ \{$/, ''),
			},
			cc: this.cc(),
			variables: Array.from(this.vars.values()),
			entry: this.ids.get(dec.graph.entry),
			blocks,
			ast: body,
		};
	}

	/* ---- variables ---- */

	// the entry of the variables table of a name, added when it is new.
	variable(name) {
		if (this.vars.has(name)) {
			return this.vars.get(name);
		}
		const dec = this.dec;
		const entry = { id: this.vars.size, name };
		const arg = dec.signature.args.find(a => a.name === name);
		const at = dec.ssa.locals ? dec.ssa.locals.at.get(name) : null;
		const local = dec.locals.find(v => v.name === name);
		if (arg) {
			Object.assign(entry, { kind: 'argument', bits: arg.bits || arg.size || 0, signed: !!arg.is_signed });
			const type = ((arg.before || '') + (arg.after || '')).trim();
			if (type) {
				entry.type = type;
			}
			if (arg.reg) {
				entry.reg = arg.reg;
			}
			if (arg.stack !== undefined) {
				entry.stack = Number(arg.stack);
			}
		} else if (at) {
			Object.assign(entry, { kind: 'local', bits: local ? local.bits : 0, stack: Number(at.off) });
			if (at.anchor) {
				// the offset is from an aligned stack pointer (see stack.js)
				entry.anchor = at.anchor;
			}
		} else if (dec.printer.regs.has(name)) {
			Object.assign(entry, { kind: 'register', bits: dec.printer.regs.get(name) });
		} else {
			Object.assign(entry, { kind: 'temp', bits: local ? local.bits : dec.printer.locals.get(name) || 0 });
		}
		if (local && local.size) {
			// an array of size elements of bits: the variable is known only by its address
			entry.size = Number(local.size);
		}
		this.vars.set(name, entry);
		return entry;
	}

	// a variable written by a statement: { var, ver? }
	defined(name, s) {
		const out = { var: this.variable(name).id };
		if (this.ssa && s.vers && s.vers[name] !== undefined) {
			out.ver = s.vers[name];
		}
		return out;
	}

	/* ---- expressions ---- */

	/**
	 * Converts an expression or an effect; bound has the names of the let of the
	 * enclosing expressions, which are not variables of the function.
	 */
	expr(e, signed = false, bound = new Set()) {
		if (e === null || e === undefined) {
			return null;
		}
		switch (e.op) {
			case 'bitv':
				return integer(e, signed);
			case 'float':
				if (e.x && e.x.op === 'bitv' && DECODED[e.format] && e.x.bits === DECODED[e.format]) {
					return { op: 'bitv', bits: e.x.bits, value: floatText(e), signed: true, kind: 'float', raw: hex(e.x.value) };
				}
				break;
			case 'ult':
			case 'slt':
				// x < y is !(y <= x)
				return { op: 'inv', x: this.expr({ op: e.op === 'ult' ? 'ule' : 'sle', x: e.y, y: e.x }, signed, bound) };
			case 'var': {
				const out = { op: 'var', name: e.name };
				if (!bound.has(e.name)) {
					out.id = this.variable(e.name).id;
				}
				if (e.bits) {
					out.bits = e.bits;
				}
				if (this.ssa && e.ver !== undefined) {
					out.ver = e.ver;
				}
				return out;
			}
			case 'addrof': {
				const out = { op: 'addrof', name: e.name, id: this.variable(e.name).id, bits: e.bits };
				if (e.size) {
					// bits of the object at the address
					out.size = e.size;
				}
				return out;
			}
			case 'fcmp':
				return { op: 'fcmp', x: this.expr(e.x, false, bound), y: this.expr(e.y, false, bound), when: RESULTS.filter(([bit]) => e.when & bit).map(([, name]) => name) };
			case 'let': {
				const inner = new Set(bound).add(e.name);
				return { op: 'let', name: e.name, x: this.expr(e.x, signed, bound), body: this.expr(e.body, signed, inner) };
			}
			case 'cast':
				// the value of a sign extension is a signed number.
				return Object.assign(this.fields(e, false, bound), { x: this.expr(e.x, this.dec.printer.isSignFill(e), bound) });
			case 'set':
				// the variable written by an effect (also the local ones of the instruction)
				return Object.assign(this.fields(e, false, bound), { id: this.variable(e.name).id });
			case 'add':
			case 'sub':
				return Object.assign(this.fields(e, false, bound), { x: this.expr(e.x, false, bound), y: this.expr(e.y, negative(e.y), bound) });
			default:
				break;
		}
		return this.fields(e, SIGNED.has(e.op), bound);
	}

	// copies the fields of a node, converting the expressions within it.
	fields(e, signed, bound) {
		const out = {};
		Object.keys(e).forEach(key => {
			const value = e[key];
			if (key === 'ver' || value === undefined) {
				return;
			} else if (typeof value === 'bigint') {
				out[key] = hex(value);
			} else if (Array.isArray(value)) {
				out[key] = value.map(x => (x && typeof x === 'object' ? this.expr(x, signed, bound) : x));
			} else if (value && typeof value === 'object') {
				out[key] = this.expr(value, signed, bound);
			} else {
				out[key] = value;
			}
		});
		return out;
	}

	/* ---- statements ---- */

	// the C code printed by pdd for the lines (informative only).
	text(lines) {
		return lines.map(line => plain(line).trim()).filter(x => x).join(' ');
	}

	statement(s) {
		const dec = this.dec;
		const base = s.op ? { address: hex(s.op.offset) } : {};
		const text = () => this.text(dec.stmt(s, ''));
		switch (s.kind) {
			case 'assign':
				return Object.assign({ kind: 'assign', dst: this.defined(s.name, s), x: this.expr(s.x), bits: s.bits || dec.printer.width(s.x) }, base, { text: text() });
			case 'store':
				return Object.assign({ kind: 'store', key: this.expr(s.key), value: this.expr(s.value), bits: s.bits }, base, { text: text() });
			case 'call': {
				const ret = dec.ssa.callResult(s);
				const out = { kind: 'call', target: this.expr(s.target), name: s.name || null, args: s.args.map(x => this.expr(x)) };
				out.result = ret ? this.defined(ret, s) : null;
				// the registers changed by the call
				out.clobbers = (s.defs || []).filter(name => name !== ret).map(name => this.defined(name, s));
				return Object.assign(out, base, { text: text() });
			}
			case 'effect': {
				const out = { kind: 'effect', il: this.expr(s.il) };
				if (s.cond) {
					out.cond = this.expr(s.cond);
				}
				if (this.ssa) {
					// the RzIL of the effect has no versions: these are the ones it reads and writes.
					out.uses = (s.uses || []).map(x => this.expr(x));
					out.defs = (s.defs || []).map(name => this.defined(name, s));
				}
				return Object.assign(out, base, { text: text() });
			}
			default:
				return Object.assign({ kind: s.kind }, base);
		}
	}

	terminator(b) {
		const dec = this.dec;
		const t = b.term;
		if (!t) {
			return { kind: b.jump === undefined ? 'end' : 'jump' };
		}
		const base = t.op ? { address: hex(t.op.offset) } : {};
		const text = () => this.text(dec.terminator(t, ''));
		switch (t.kind) {
			case 'cond':
				return Object.assign({ kind: 'branch', cond: this.expr(t.x) }, base, { text: t.x ? plain(dec.printer.expr(t.x)) : '' });
			case 'return': {
				const out = { kind: 'return', x: dec.returnsValue(t) ? this.expr(t.x) : null };
				if (this.ssa) {
					out.outputs = (t.outputs || []).map(x => this.expr(x));
				}
				return Object.assign(out, base, { text: text() });
			}
			case 'tail':
				return Object.assign({ kind: 'tail', target: this.expr(t.target) }, base, { text: text() });
			case 'goto':
				return Object.assign({ kind: 'goto', x: this.expr(t.x) }, base, { text: text() });
			case 'switch': {
				const out = { kind: 'switch', x: this.expr(t.x) };
				if (t.guard) {
					out.guard = this.expr(t.guard);
				}
				return Object.assign(out, base, { text: text() });
			}
			default:
				return Object.assign({ kind: t.kind }, base);
		}
	}

	/* ---- blocks ---- */

	succs(b) {
		const out = [];
		if (b.jump !== undefined) {
			out.push({ id: this.ids.get(b.jump), kind: 'jump' });
		}
		if (b.fail !== undefined) {
			out.push({ id: this.ids.get(b.fail), kind: 'fail' });
		}
		if (b.term && b.term.kind === 'switch') {
			b.cases.forEach(c => out.push({ id: this.ids.has(c.jump) ? this.ids.get(c.jump) : null, kind: 'case', value: hex(c.value), address: hex(c.jump) }));
		}
		return out;
	}

	// the statements of a block; without the versions, x = x (a copy kept for a phi) does nothing.
	statements(b) {
		return b.stmts.filter(s => this.ssa || !(s.kind === 'assign' && s.x.op === 'var' && s.x.name === s.name)).map(s => this.statement(s));
	}

	block(b) {
		const stmts = this.statements(b);
		const out = { id: this.ids.get(b.address), address: this.real.has(b.address) ? hex(b.address) : null };
		if (this.ssa) {
			out.phis = (b.phis || []).map(phi => ({
				dst: this.defined(phi.name, phi),
				// the values coming from the blocks which cannot be reached are not listed.
				args: Array.from(phi.args)
					.filter(([pred]) => pred === null || this.ids.has(pred))
					.map(([pred, x]) => ({ block: pred === null ? null : this.ids.get(pred), ver: x.ver })),
			}));
		}
		return Object.assign(out, { stmts, term: this.terminator(b), succs: this.succs(b) });
	}

	/* ---- structured view: the code printed by pdd ---- */

	// name of the label of a structurer node, as pdd prints it.
	labelName(node) {
		return plain(this.dec.label(node));
	}

	// a label node, only when the label is used and it is the first time it is printed (see labelLine of main.js).
	labelNode(node) {
		if (!this.dec.labels.has(node) || this.printed.has(node)) {
			return [];
		}
		this.printed.add(node);
		return [{ type: 'label', name: this.labelName(node) }];
	}

	// the condition of a structurer node: { cond, text }, with cond a RzIL boolean.
	condition(e) {
		const dec = this.dec;
		const rzil = x => {
			switch (x.type) {
				case 'true':
					return { op: 'b1' };
				case 'false':
					return { op: 'b0' };
				case 'not':
					if (x.arg.type === 'cond') {
						// as notCond of main.js
						const block = dec.blocks.get(dec.blockOf(x.arg.block));
						return block.term && block.term.x ? this.expr(Fold.pure({ op: 'inv', x: block.term.x })) : { op: 'b0' };
					}
					return { op: 'inv', x: rzil(x.arg) };
				case 'and':
				case 'or':
					return x.args.map(rzil).reduce((l, r) => ({ op: x.type, x: l, y: r }));
				case 'cond': {
					const block = dec.blocks.get(dec.blockOf(x.block));
					return block.term && block.term.x ? this.expr(block.term.x) : { op: 'b1' };
				}
				default:
					return null;
			}
		};
		const hooks = { cond: node => dec.cond(node), notCond: node => dec.notCond(node) };
		return { cond: rzil(e), text: plain(Structurer.exprToString(e, hooks)) };
	}

	// the statements of a block as pdd prints them, with the terminator when it is printed as a statement.
	code(address) {
		const b = this.dec.blocks.get(address);
		const stmts = this.statements(b).filter(s => s.text !== '');
		if (b.term && ['return', 'tail', 'goto', 'switch'].includes(b.term.kind)) {
			const t = this.terminator(b);
			if (t.kind === 'switch') {
				t.cases = b.cases.map(c => ({ value: hex(c.value), block: this.ids.has(c.jump) ? this.ids.get(c.jump) : null, address: hex(c.jump) }));
			}
			stmts.push(t);
		}
		return stmts;
	}

	// a block of the structurer: its label, then its statements (when it prints something).
	blockNodes(name) {
		const address = this.dec.blockOf(name);
		const stmts = this.code(address);
		const out = this.labelNode(address);
		return stmts.length ? out.concat([{ type: 'block', block: this.ids.get(address), stmts }]) : out;
	}

	/**
	 * Converts the AST of the structurer as printAst() of structurer.js prints it: the sides
	 * of an if which print nothing are removed, and the labels are where pdd prints them.
	 */
	nodes(stmts) {
		const out = [];
		stmts.forEach(s => {
			if (s.entry !== undefined) {
				out.push(...this.labelNode(s.entry));
			}
			switch (s.type) {
				case 'block':
					out.push(...this.blockNodes(s.name));
					break;
				case 'break':
				case 'continue':
				case 'return':
					out.push({ type: s.type });
					break;
				case 'goto':
					out.push({ type: 'goto', label: this.labelName(s.target) });
					break;
				case 'if': {
					const then = this.nodes(s.then);
					const other = this.nodes(s.else);
					if (then.length) {
						out.push(Object.assign({ type: 'if' }, this.condition(s.cond), { then, else: other }));
					} else if (other.length) {
						// only the other side prints something
						out.push(Object.assign({ type: 'if' }, this.condition(Structurer.mkNot(s.cond)), { then: other, else: [] }));
					}
					break;
				}
				case 'while':
					out.push(Object.assign({ type: 'while' }, this.condition(s.cond), { body: this.nodes(s.body) }));
					break;
				case 'doWhile': {
					// the condition can be the target of a goto: its label is the last of the body
					const body = this.nodes(s.body).concat(this.labelNode(s.test));
					out.push(Object.assign({ type: 'doWhile' }, this.condition(s.cond), { body }));
					break;
				}
				case 'loop':
					out.push({ type: 'loop', body: this.nodes(s.body) });
					break;
				default:
					break;
			}
		});
		return out;
	}

	// the AST of the function, as decompile() of main.js prints it.
	ast() {
		const dec = this.dec;
		const { ast, unreached } = dec.structure();
		const body = this.nodes(ast);
		const last = ast[ast.length - 1];
		if (unreached.length && last && !last.terminates && !['goto', 'return'].includes(last.type)) {
			// do not fall into the blocks below.
			body.push({ type: 'return' });
		}
		// the blocks which only labels reach (i.e. the cases of a switch)
		unreached.forEach((a, i) => {
			const block = dec.blocks.get(a);
			body.push(...this.blockNodes(a));
			const jumps = dec.jumps(a, unreached[i + 1]).map(x => ({ type: 'goto', label: this.labelName(x) }));
			if (!block.conditional) {
				body.push(...jumps);
				const terminates = !!block.term && ['return', 'tail', 'goto'].includes(block.term.kind);
				if (i + 1 < unreached.length && block.jump === undefined && block.fail === undefined && !terminates) {
					body.push({ type: 'return' });
				}
				return;
			}
			const cond = { type: 'cond', block: a };
			const negated = jumps.length === 1 && block.jump === unreached[i + 1];
			body.push(Object.assign({ type: 'if' }, this.condition(negated ? Structurer.mkNot(cond) : cond), { then: jumps.slice(0, 1), else: jumps.slice(1) }));
		});
		return body;
	}

	/* ---- calling convention ---- */

	cc() {
		const dec = this.dec;
		const context = dec.context;
		if (dec.hasRegisters) {
			// no calling convention: the registers which the function really uses (see registers.js)
			return { name: null, args: dec.registerArgs || [], ret: dec.returned || null, results: dec.results || [], stack_args: false };
		}
		return { name: context.cc || null, args: context.args || [], ret: context.ret || null, results: dec.returned ? [dec.returned] : [], stack_args: !!context.stack_args };
	}
}

export { FORMAT, VERSION };
