// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Experimental RzIL decompiler (jsdec.il); this does not use any code from libdec.
 *
 * - rizin.il_graph() returns the function blocks with the RzIL of each instruction
 * - the structurer converts the control flow graph into an AST
 * - the printer converts the RzIL of each block into C-like statements
 */

import Structurer from './structurer.js';
import ILPrinter, { INDENT, hex } from './printer.js';
import Fold from './fold.js';

function flatten(il) {
	if (!il) {
		return [];
	}
	return il.op === 'seq' ? il.list.slice() : [il];
}

// true when the effect is (or ends with) a jump to the given address.
function jumpsTo(effect, address) {
	const last = flatten(effect).pop();
	return !!last && last.op === 'jmp' && last.dst.op === 'bitv' && last.dst.value === address;
}

function functionName(address) {
	try {
		const fcn = rizin.function_at(address);
		return fcn ? fcn.name : null;
	} catch (e) {
		return null;
	}
}

// names of the variables read by an expression or effect.
function reads(e, out = new Set()) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (e.op === 'var') {
		out.add(e.name);
	}
	Object.keys(e).forEach(k => k !== 'op' && reads(e[k], out));
	return out;
}

// true when the effect contains a jmp.
function hasJump(e) {
	if (!e || typeof e !== 'object') {
		return false;
	}
	return e.op === 'jmp' || Object.keys(e).some(k => k !== 'op' && hasJump(e[k]));
}

// names of the variables written by an effect.
function writes(e, out = new Set()) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (e.op === 'set') {
		out.add(e.name);
	}
	Object.keys(e).forEach(k => k !== 'op' && k !== 'x' && writes(e[k], out));
	return out;
}

class Block {
	constructor(block, addresses) {
		this.address = block.address;
		this.ops = block.ops.map(op => Object.assign({}, op, { il: op.il ? Fold.effect(op.il) : null }));
		this.cases = block.cases || [];
		this.jump = addresses.has(block.jump) ? block.jump : undefined;
		this.fail = addresses.has(block.fail) ? block.fail : undefined;
		if (this.jump === undefined && this.fail !== undefined) {
			this.jump = this.fail;
			this.fail = undefined;
		}
		if (this.jump === this.fail) {
			this.fail = undefined;
		}
		// the effects of the last instruction which are not control flow.
		this.tail = null;
		// condition of a conditional block (true => jump)
		this.cond = null;
		this.negated = false;
		// true when the block has no statements besides its condition.
		this.pure = false;
		// addresses of the delay slots of the last instruction.
		this.slots = [];
		this.reorderDelaySlots();
		this.terminal();
	}

	get conditional() {
		return this.fail !== undefined;
	}

	/**
	 * The delay slots are executed before the branch (or call) takes effect,
	 * so they are moved before it.
	 */
	reorderDelaySlots() {
		const ops = this.ops;
		for (let i = 0; i < ops.length; i++) {
			const op = ops[i];
			// mips sets also the load delay slot, which can be ignored.
			if (!op.delay || i + op.delay >= ops.length || !hasJump(op.il)) {
				continue;
			}
			const slots = ops.slice(i + 1, i + 1 + op.delay);
			ops.splice(i, 1 + op.delay, ...slots, op);
			if (i + op.delay === ops.length - 1) {
				this.slots = slots;
			}
			i += op.delay;
		}
	}

	terminal() {
		const last = this.ops[this.ops.length - 1];
		if (!last || !last.il) {
			return;
		}
		const list = flatten(last.il);
		const end = list[list.length - 1];
		if (!this.conditional) {
			if (jumpsTo(end, this.jump)) {
				list.pop();
				this.tail = list;
			}
			return;
		}
		const found = this.branch(list, end);
		if (!found) {
			return;
		}
		this.cond = found.cond;
		this.negated = found.negated;
		this.tail = list;
		this.protectCondition();
	}

	/**
	 * Finds the condition of the terminator and removes it from the list:
	 * - branch (cond, jmp a, jmp b)
	 * - jmp (ite (cond, a, b))
	 * - set x (ite (cond, a, b)); jmp (var x)
	 */
	branch(list, end) {
		const match = (cond, t, f) => {
			if (t === this.jump || f === this.fail) {
				return { cond, negated: false };
			} else if (f === this.jump || t === this.fail) {
				return { cond, negated: true };
			}
			return null;
		};
		const target = e => {
			const last = flatten(e).pop();
			return last && last.op === 'jmp' && last.dst.op === 'bitv' ? last.dst.value : undefined;
		};
		const constant = e => (e && e.op === 'bitv' ? e.value : null);
		if (end.op === 'branch') {
			const found = match(end.cond, target(end.t), target(end.f));
			if (found) {
				list.pop();
			}
			return found;
		}
		if (end.op !== 'jmp') {
			return null;
		}
		let dst = end.dst;
		let set = -1;
		if (dst.op === 'var') {
			set = list.findLastIndex(e => e.op === 'set' && e.name === dst.name);
			dst = set >= 0 ? list[set].x : dst;
		}
		if (dst.op !== 'ite') {
			return null;
		}
		const found = match(dst.cond, constant(dst.x), constant(dst.y));
		if (found) {
			list.pop();
			if (set >= 0) {
				list.splice(set, 1);
			}
		}
		return found;
	}

	/**
	 * When the delay slots change a variable read by the condition, the
	 * condition is saved before the delay slots.
	 */
	protectCondition() {
		if (!this.slots.length) {
			return;
		}
		const changed = new Set();
		this.slots.forEach(op => writes(op.il, changed));
		const used = Array.from(reads(this.cond)).filter(x => changed.has(x));
		if (!used.length) {
			return;
		}
		const name = 'cond_' + this.address.toString(16);
		const first = this.ops.indexOf(this.slots[0]);
		const save = { offset: this.slots[0].offset, disasm: '(condition saved before the delay slot)', il: { op: 'set', name, local: true, x: this.cond } };
		this.ops.splice(first, 0, save);
		this.cond = { op: 'var', name, kind: 'local' };
	}
}

class Decompiler {
	constructor(context, graph) {
		this.graph = graph;
		this.printer = new ILPrinter(context);
		const addresses = new Set(graph.blocks.map(b => b.address));
		this.blocks = new Map(graph.blocks.map(b => [b.address, new Block(b, addresses)]));
		this.blocks.forEach(b => this.skipDelaySlotBlock(b));
		// structurer node of the condition of a conditional block with statements
		this.condNodes = new Map();
		this.labels = new Set();
		this.blocks.forEach(b => {
			b.pure = b.conditional && b.cond && this.lines(b, '').length === 0;
		});
		// the dry run above may have added labels.
		this.labels.clear();
	}

	/**
	 * The fail edge of a branch with delay slots goes to a block made only of
	 * the delay slots, which are already part of the branching block.
	 */
	skipDelaySlotBlock(block) {
		if (!block.conditional || !block.slots.length || block.fail !== block.slots[0].offset) {
			return;
		}
		const fail = this.blocks.get(block.fail);
		const slots = block.slots.length;
		const prefix = fail.ops.length >= slots && block.slots.every((op, i) => op.offset === fail.ops[i].offset);
		if (!prefix) {
			return;
		}
		if (fail.ops.length === slots && !fail.conditional && fail.jump !== undefined) {
			// the fail block is made only of the delay slots.
			block.fail = fail.jump;
			if (block.fail === block.jump) {
				block.fail = undefined;
				block.cond = null;
			}
			return;
		}
		const preds = Array.from(this.blocks.values()).filter(b => b.jump === fail.address || b.fail === fail.address || b.cases.some(c => c.jump === fail.address));
		if (preds.length === 1 && fail.ops.length > slots) {
			// the delay slots are already executed by the branching block.
			fail.ops.splice(0, slots);
		}
	}

	label(address) {
		return 'label_' + address.toString(16);
	}

	cond(node) {
		const block = this.blocks.get(this.condNodes.get(node) || node);
		if (!block.cond) {
			return '/* unknown condition */ true';
		}
		const s = this.printer.expr(block.cond);
		return block.negated ? '!(' + s + ')' : s;
	}

	// renders a jmp which is not the block terminator.
	jump(block, op, isLast, dst) {
		if (dst.op === 'bitv') {
			if (op.call) {
				const name = functionName(dst.value);
				return (name || 'fcn_' + dst.value.toString(16)) + ' ();';
			}
			if (this.blocks.has(dst.value)) {
				this.labels.add(dst.value);
				return 'goto ' + this.label(dst.value) + ';';
			}
			return 'goto ' + hex(dst.value) + '; // tail call';
		}
		const target = this.printer.expr(dst);
		if (op.call) {
			return '(*' + target + ') ();';
		}
		if (isLast && block.cases.length) {
			return 'switch (' + target + ') { ' + block.cases.map(c => 'case ' + c.value + ': goto ' + this.label(c.jump) + ';').join(' ') + ' }';
		}
		if (isLast && block.jump === undefined) {
			return 'return; // jmp ' + target;
		}
		return 'goto *' + target + ';';
	}

	// statements of a block; comments (disassembly) are added only when asm is true.
	lines(block, ind, asm) {
		const lines = [];
		block.ops.forEach((op, i) => {
			const isLast = i === block.ops.length - 1;
			if (asm) {
				lines.push(ind + '// ' + hex(op.offset) + ': ' + op.disasm);
			}
			if (!op.il) {
				lines.push(ind + '/* no il: ' + op.disasm + ' */');
				return;
			}
			const effects = isLast && block.tail ? block.tail : [op.il];
			const jump = dst => this.jump(block, op, isLast, dst);
			effects.forEach(e => this.printer.effect(e, ind, jump, lines));
		});
		return lines;
	}

	blockLines(address, ind) {
		const block = this.blocks.get(address);
		const lines = [];
		if (this.labels.has(address)) {
			lines.push(ind.slice(INDENT.length) + this.label(address) + ':');
		}
		return lines.concat(this.lines(block, ind, true));
	}

	flow() {
		const flow = [];
		this.blocks.forEach(b => {
			if (!b.conditional || b.pure) {
				flow.push({ address: b.address, jump: b.jump, fail: b.fail });
				return;
			}
			// statements first, then the condition (which can be part of a cluster).
			const node = 'cond_' + b.address.toString(16);
			this.condNodes.set(node, b.address);
			flow.push({ address: b.address, jump: node });
			flow.push({ address: node, jump: b.jump, fail: b.fail });
		});
		return flow;
	}

	decompile() {
		const ast = Structurer.buildAst(this.flow(), this.graph.entry);
		const emitted = new Set();
		collect(ast, this.labels, emitted);
		// blocks the structurer cannot reach yet (i.e. switch cases)
		const referenced = new Set();
		this.blocks.forEach(b => {
			[b.jump, b.fail].forEach(x => x !== undefined && referenced.add(x));
			b.cases.forEach(c => referenced.add(c.jump));
		});
		const unreached = Array.from(this.blocks.keys()).filter(a => !emitted.has(a) && referenced.has(a) && !this.blocks.get(a).pure);
		unreached.forEach(a => {
			const block = this.blocks.get(a);
			this.labels.add(a);
			[block.jump, block.fail].forEach(x => x !== undefined && this.labels.add(x));
		});
		const hooks = {
			cond: node => this.cond(node),
			block: (address, ind) => this.blockLines(address, ind),
			label: node => this.label(this.condNodes.get(node) || node),
		};
		const body = Structurer.printAst(ast, hooks, INDENT);
		unreached.forEach(a => {
			const block = this.blocks.get(a);
			body.push(...this.blockLines(a, INDENT));
			if (block.conditional) {
				body.push(INDENT + 'if (' + this.cond(a) + ') goto ' + this.label(block.jump) + '; else goto ' + this.label(block.fail) + ';');
			} else if (block.jump !== undefined) {
				body.push(INDENT + 'goto ' + this.label(block.jump) + ';');
			}
		});
		return ['void ' + this.graph.name + ' (void) {'].concat(body, ['}']);
	}
}

function collect(stmts, labels, emitted) {
	for (const s of stmts) {
		if (s.type === 'goto') {
			labels.add(s.target);
		} else if (s.type === 'block') {
			emitted.add(s.name);
		}
		collectExpr(s.cond, emitted);
		for (const key of ['then', 'else', 'body']) {
			if (s[key]) {
				collect(s[key], labels, emitted);
			}
		}
	}
}

function collectExpr(e, emitted) {
	if (!e) {
		return;
	} else if (e.type === 'cond') {
		emitted.add(e.block);
	} else if (e.arg) {
		collectExpr(e.arg, emitted);
	} else if (e.args) {
		e.args.forEach(x => collectExpr(x, emitted));
	}
}

export default function main() {
	try {
		const context = rizin.il_context();
		if (!context) {
			console.log('jsdec.il: this architecture does not support RzIL.');
			return;
		}
		const graph = rizin.il_graph();
		if (!graph.blocks.length) {
			console.log('jsdec.il: no blocks found, please analyze the function first.');
			return;
		}
		const decompiler = new Decompiler(context, graph);
		const lines = ['/* jsdec pseudo code output (RzIL, experimental) */'].concat(decompiler.decompile());
		console.log(lines.join('\n'));
	} catch (e) {
		console.log('jsdec.il: ' + e + '\n' + (e.stack || ''));
	}
}
