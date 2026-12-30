// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * RzIL decompiler (jsdec.il); this does not use any code from libdec.
 *
 * - rizin.il_graph() returns the function blocks with the RzIL of each instruction
 * - arch.js applies the architecture specific rules, fold.js folds the constants
 * - lower.js converts the RzIL into statements, ssa.js removes the dead code
 *   and inlines the expressions
 * - the structurer converts the control flow graph into an AST
 * - the printer converts the statements into C-like code
 * - assembly.js adds the instructions next to the code (pdda)
 * - annotation.js converts the code into the annotated code (pddA, cutter)
 */

import Structurer from './structurer.js';
import ILPrinter, { INDENT, hex, uint } from './printer.js';
import Fold from './fold.js';
import Lowering, { clone, flatten, findJump, reads, writes, hasJump, isVar, replaceVars, directJump } from './lower.js';
import SSA from './ssa.js';
import ArchRules from './arch.js';
import evaluateConstants from './loops.js';
import Widths from './widths.js';
import RegisterUse from './registers.js';
import Signature from './signature.js';
import Assembly from './assembly.js';
import annotate, { lineOffsets } from './annotation.js';
import MLIL, { FORMAT, VERSION } from './mlil.js';
import { K, cat, tok, join, plain, Theme } from './tokens.js';

const kw = text => tok(K.keyword, text);
const comment = text => tok(K.comment, text);

// true when the effect is (or ends with) a jump to the given address.
function jumpsTo(effect, address) {
	const last = flatten(effect).pop();
	return !!last && last.op === 'jmp' && last.dst.op === 'bitv' && last.dst.value === address;
}

// name of the function which starts at the address.
function functionName(address) {
	try {
		const fcn = rizin.function_at(address);
		return fcn && fcn.offset === address ? fcn.name : null;
	} catch (e) {
		return null;
	}
}

// true when the address is within a function.
function functionAround(address) {
	try {
		return !!rizin.function_at(address);
	} catch (e) {
		return false;
	}
}

// name of a called address: the function, or its symbol when it is not analyzed.
function calleeName(address) {
	const name = functionName(address);
	if (name || address === 0n) {
		// the symbols at 0 are not code (i.e. absolute values)
		return name;
	}
	try {
		return rizin.flag_at(address);
	} catch (e) {
		return null;
	}
}

// { name, address } of the relocation of the bits read at the address (in bytes), or null.
function relocAt(address, bits) {
	try {
		const name = rizin.reloc_at(address, bits);
		return name ? { name, address } : null;
	} catch (e) {
		return null;
	}
}

/**
 * What is known about the functions called through relocated pointers (i.e. the GOT
 * entries): the target of such a call is a register, whose value is known only after the
 * SSA. A first decompilation of a copy of the graph finds them: Map offset of the call =>
 * il_callee of the import.
 */
function relocCallees(context, graph, options) {
	const callees = new Map();
	const indirect = graph.blocks.some(b => b.ops.some(op => {
		const jmp = op.call && op.il ? findJump(op.il) : null;
		return !!jmp && jmp.dst.op !== 'bitv';
	}));
	if (!indirect) {
		return callees;
	}
	const probe = new Decompiler(context, clone(graph), Object.assign({}, options, { assembly: false, annotation: false }));
	const unit = probe.addressUnit;
	probe.ssa.callTargets().forEach((found, offset) => {
		const target = probe.codeTarget(found);
		if ((target.op !== 'load' && target.op !== 'loadw') || !target.key || target.key.op !== 'bitv') {
			return;
		}
		const bits = target.op === 'load' ? 8 : target.bits;
		if (!relocAt(target.key.value * unit, bits)) {
			return;
		}
		try {
			const info = rizin.il_reloc_callee(target.key.value * unit);
			if (info) {
				callees.set(offset, info);
			}
		} catch (e) {
			// the callee stays unknown
		}
	});
	return callees;
}

// true when a function starts at the address (the other symbols can be labels or data).
function isFunction(address) {
	return !!functionName(address) || /^sym\./.test(calleeName(address) || '');
}

const isNop = e => e.op === 'nop' || e.op === 'empty';

// offset from the entry stack pointer => name, of the stack variables of rizin (see stack.js)
function stackNames() {
	return new Map(rizin.variables()
		.filter(v => v.stack !== undefined)
		.map(v => [BigInt(v.stack), v.name]));
}

// true when the expression or effect accesses the memory (load or store).
function accessesMemory(e) {
	if (!e || typeof e !== 'object') {
		return false;
	}
	return ['load', 'loadw', 'store', 'storew'].includes(e.op) || Object.keys(e).some(k => k !== 'op' && accessesMemory(e[k]));
}

/**
 * Resolves the destination of the final jump of an instruction when it is a
 * local variable: set NIA (x); jmp (var NIA) => jmp (x). Returns a new object.
 * The effects between them (i.e. the delay slots of the tms320 c6x) stay, when they
 * change neither the local nor what x reads.
 */
function resolveJump(il) {
	const list = flatten(il);
	const jmp = list[list.length - 1];
	if (!jmp || jmp.op !== 'jmp' || !isVar(jmp.dst)) {
		return il;
	}
	const index = list.findLastIndex(e => e.op === 'set' && e.local && e.name === jmp.dst.name);
	const rest = index < 0 ? [] : list.slice(index + 1, -1);
	if (index < 0) {
		return il;
	}
	const name = jmp.dst.name;
	const read = reads(list[index].x);
	const memory = accessesMemory(list[index].x);
	const keeps = e => isNop(e) || (!hasJump(e) && !reads(e).has(name) && ![...writes(e)].some(n => n === name || read.has(n)) && !(memory && accessesMemory(e)));
	if (!rest.every(keeps)) {
		return il;
	}
	// the other constants of the instruction (i.e. its address)
	const constants = new Map();
	list.slice(0, index).forEach(e => {
		writes(e).forEach(name => constants.delete(name));
		if (e.op === 'set' && e.x.op === 'bitv') {
			constants.set(e.name, e.x);
		}
	});
	const dst = Fold.pure(replaceVars(list[index].x, constants));
	return { op: 'seq', list: list.slice(0, index).concat(rest.filter(e => !isNop(e)), [Object.assign({}, jmp, { dst })]) };
}


// control flow of a block without successors
const EMPTY_BLOCK = { jump: undefined, fail: undefined, tail: null, cond: null, negated: false, pure: false, switchGuard: null };

class Block {
	constructor(block, addresses, rules, widths) {
		this.address = block.address;
		this.ops = block.ops.map(op => Object.assign({}, op, { il: op.il ? directJump(op, resolveJump(Fold.effect(widths.apply(evaluateConstants(rules.apply(op.il))))), rules) : null }));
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
		// jump table with a bounds check: { cond, dst }
		this.switchGuard = null;
		// effects executed only when the block goes to one of its successors (see splitEdges)
		this.edges = { jump: [], fail: [] };
		if (rules.packets) {
			this.splitPackets();
		}
		this.takeDelayedJumps(rules);
		this.dropFallThrough();
		this.reorderDelaySlots();
		this.terminal();
	}

	get conditional() {
		return this.fail !== undefined;
	}

	/**
	 * The jump of a packet is moved from its first instruction, which has the RzIL
	 * of the whole packet, to the call or to the last instruction of the packet;
	 * the other effects (i.e. the arguments of the call) stay before it. The instruction
	 * with the jump ends the packet, after the empty ones (i.e. the delay slots of the
	 * tms320 c6x, which the RzIL of the packet contains).
	 */
	splitPackets() {
		const isEmpty = op => !!op.il && !op.synthetic && flatten(op.il).every(isNop);
		const ops = [];
		for (let i = 0; i < this.ops.length; i++) {
			const op = this.ops[i];
			const list = flatten(op.il);
			const jump = list.length && hasJump(list[list.length - 1]) ? list.pop() : null;
			const packet = [op];
			while (jump && i + 1 < this.ops.length && isEmpty(this.ops[i + 1])) {
				packet.push(this.ops[++i]);
			}
			const owner = packet.find(x => x.call || x.ret) || packet[packet.length - 1];
			const empty = packet.filter(x => x !== op && x !== owner);
			if (!jump || packet.length === 1) {
				// nothing to move: the instruction stays whole (i.e. a call of the tms320 c28x,
				// whose push of the return address is part of the call)
				ops.push(...packet);
			} else if (owner === op && (!op.call || !list.length)) {
				ops.push(...empty, op);
			} else {
				ops.push(Object.assign({}, op, { call: false, il: { op: 'seq', list } }), ...empty, Object.assign({}, owner, { il: jump }));
			}
		}
		this.ops = ops;
	}

	/**
	 * Some lifters (i.e. sparc) give the jump of an instruction to its delay slot:
	 *   call f => o7 = pc;  slot => EA = f; (slot); jmp EA
	 * The jump goes back to its instruction, executed after the slot; the
	 * destination is still computed before it, because the slot can change the
	 * registers it uses (i.e. ret; restore). What follows a tail call is never executed.
	 */
	takeDelayedJumps(rules) {
		for (let i = 0; i + 1 < this.ops.length; i++) {
			const op = this.ops[i];
			const slot = this.ops[i + 1];
			const list = flatten(slot.il);
			// mips sets also the load delay slot, which is not a jump.
			if (!(op.call || op.ret) || op.delay !== 1 || !op.il || hasJump(op.il) || !list.length || list[list.length - 1].op !== 'jmp') {
				continue;
			}
			const jump = list.pop();
			const set = isVar(jump.dst) ? list.findLast(e => e.op === 'set' && e.name === jump.dst.name) : null;
			const target = set ? set.x : jump.dst;
			const inlined = op.call && target.op === 'bitv' ? rules.inlineCall(target.value, op.offset) : null;
			const callJump = op.call && target && target.op === 'bitv' ? Object.assign({}, jump, { dst: target }) : jump;
			const moved = [Object.assign({}, slot, { il: { op: 'seq', list } }), Object.assign({}, op, inlined ? { il: inlined, delay: 0, call: false } : { il: callJump, delay: 0 })];
			if (!flatten(op.il).every(isNop)) {
				moved.unshift(Object.assign({}, op, { call: false, ret: false, delay: 0 }));
			}
			this.ops.splice(i, 2, ...moved);
			i += moved.length - 1;
			if (op.call && rules.isTailCall(moved[moved.length - 2].il)) {
				this.ops[i].tailCall = true;
				this.ops.splice(i + 1);
				this.cases = [];
				this.jump = undefined;
				this.fail = undefined;
			} else if (op.call && this.ops[i + 1] && rules.isCallData(this.ops[i + 1].il)) {
				this.ops.splice(i + 1, 1);
			}
		}
	}

	/**
	 * Some lifters (i.e. hexagon, for each packet) end also the instructions in the
	 * middle of a block with a jump to the next one, which does nothing.
	 */
	dropFallThrough() {
		this.ops.forEach((op, i) => {
			const next = this.ops[i + 1];
			if (!next || !op.il || op.call || op.delay || !jumpsTo(op.il, next.offset)) {
				return;
			}
			const list = flatten(op.il);
			if (list[list.length - 1].op === 'jmp' && !list.some(e => e.op === 'store' || e.op === 'storew')) {
				op.il = { op: 'seq', list: list.slice(0, -1) };
			}
		});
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
		if (!end) {
			return;
		}
		if (this.cases.length && end.op === 'branch' && this.guardedSwitch(end)) {
			list.pop();
			this.tail = list;
			return;
		}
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
	 * Jump table with a bounds check: branch (guard, jmp (table), nop), where
	 * the default case is the fall through.
	 */
	guardedSwitch(end) {
		const side = e => {
			const list = flatten(e).filter(x => x.op !== 'nop' && x.op !== 'empty');
			return list.length === 1 && list[0].op === 'jmp' && list[0].dst.op !== 'bitv' ? list[0] : null;
		};
		const empty = e => flatten(e).every(x => x.op === 'nop' || x.op === 'empty');
		if (side(end.t) && empty(end.f)) {
			this.switchGuard = { cond: end.cond, dst: side(end.t).dst };
		} else if (side(end.f) && empty(end.t)) {
			this.switchGuard = { cond: Fold.pure({ op: 'inv', x: end.cond }), dst: side(end.f).dst };
		}
		return !!this.switchGuard;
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
				const [jump, fail] = found.negated ? [end.f, end.t] : [end.t, end.f];
				this.edges = { jump: Block.edgeEffects(jump), fail: Block.edgeEffects(fail) };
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
				const written = new Set();
				list.slice(set + 1).forEach(e => writes(e, written));
				if (Array.from(reads(found.cond)).some(name => written.has(name))) {
					// intervening effects modify a variable read by the condition: save it at the original position.
					const name = 'cond_' + this.address.toString(16);
					list.splice(set, 1, { op: 'set', name, local: true, x: found.cond });
					found.cond = { op: 'var', name, kind: 'local' };
				} else {
					list.splice(set, 1);
				}
			}
		}
		return found;
	}

	/**
	 * The effects of one side of a branch, without its jump: the instruction in an annulled
	 * delay slot is executed only when the branch is taken (or not taken).
	 */
	static edgeEffects(side) {
		const list = flatten(side).filter(e => e.op !== 'jmp' && !isNop(e));
		// the variables of the instruction do not live after it
		return list.some(e => e.op !== 'set' || !e.local) ? list : [];
	}

	/**
	 * The effects of the edges become blocks between this one and its successors, where
	 * unused returns an address which is not used by a block. Returns the new blocks.
	 */
	splitEdges(unused) {
		const last = this.ops[this.ops.length - 1];
		return ['jump', 'fail'].filter(k => this.edges[k].length).map(k => {
			const address = unused();
			const ops = [Object.assign({}, last, { il: { op: 'seq', list: this.edges[k] }, call: false, ret: false, delay: 0 })];
			const block = Object.assign(Object.create(Block.prototype), this, EMPTY_BLOCK, { address, ops, cases: [], slots: [], edges: { jump: [], fail: [] }, jump: this[k] });
			this[k] = address;
			return block;
		});
	}

	/**
	 * Finds the conditional exit of an instruction, where next is the address
	 * reached when the exit is not taken:
	 * - jmp (ite (cond, exit, next))
	 * - branch (cond, { ...; jmp exit }, nop)
	 * - branch (cond, jmp next, nop), where the exit is the instruction after this one
	 * Returns { cond, negated, exit, rest } (exit: effects, rest: effects before the branch) or null.
	 */
	static conditionalExit(op, next) {
		if (!op || !op.il || op.call || op.delay || next === undefined) {
			return null;
		}
		const rest = flatten(op.il);
		const end = rest.pop();
		const jmp = dst => ({ op: 'jmp', dst });
		let sides = null;
		let cond = null;
		if (end && end.op === 'jmp' && end.dst.op === 'ite') {
			cond = end.dst.cond;
			sides = [[jmp(end.dst.x)], [jmp(end.dst.y)]];
		} else if (end && end.op === 'branch') {
			cond = end.cond;
			const after = op.offset + BigInt(op.size);
			const fallThrough = after === next ? [] : [jmp({ op: 'bitv', bits: 64, value: after })];
			sides = [end.t, end.f].map(e => {
				const list = flatten(e).filter(x => !isNop(x));
				return list.length ? list : fallThrough;
			});
		} else {
			return null;
		}
		const isNext = side => (side.length === 0 || (side.length === 1 && jumpsTo(side[0], next)));
		const isExit = side => side.length > 0 && side[side.length - 1].op === 'jmp' && !side.slice(0, -1).some(hasJump);
		const index = sides.findIndex((side, i) => isExit(side) && !isNext(side) && isNext(sides[1 - i]));
		return index < 0 ? null : { cond, negated: index === 1, exit: sides[index], rest };
	}

	/**
	 * Conditional returns do not always end a block: the instructions after the
	 * first one are moved to a new block, which is returned (or null).
	 */
	splitMiddle() {
		const ops = this.ops;
		const index = ops.findIndex((op, i) => {
			const found = i + 1 < ops.length ? Block.conditionalExit(op, ops[i + 1].offset) : null;
			return !!found && found.exit[found.exit.length - 1].dst.op !== 'bitv';
		});
		if (index < 0) {
			return null;
		}
		const address = ops[index + 1].offset;
		const rest = Object.assign(Object.create(Block.prototype), this, { address, ops: ops.slice(index + 1) });
		Object.assign(this, EMPTY_BLOCK, { cases: [], slots: [], ops: ops.slice(0, index + 1), jump: address });
		return rest;
	}

	/**
	 * A conditional return (or tail call) at the end of the block has only the
	 * edge of the next instruction: the exit becomes a block (with the given
	 * address), which is returned (or null).
	 */
	splitExit(address) {
		const last = this.ops[this.ops.length - 1];
		if (this.tail || this.conditional || this.cases.length || this.slots.length) {
			return null;
		}
		const found = Block.conditionalExit(last, this.jump);
		if (!found) {
			return null;
		}
		const ops = [Object.assign({}, last, { il: { op: 'seq', list: found.exit } })];
		const exit = Object.assign(Object.create(Block.prototype), EMPTY_BLOCK, { address, ops, cases: [], slots: [] });
		this.cond = found.cond;
		this.negated = found.negated;
		this.tail = found.rest;
		this.fail = this.jump;
		this.jump = address;
		return exit;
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
		const save = { synthetic: true, offset: this.slots[0].offset, disasm: '(condition saved before the delay slot)', il: { op: 'set', name, local: true, x: this.cond } };
		this.ops.splice(first, 0, save);
		this.cond = { op: 'var', name, kind: 'local' };
	}
}

class Decompiler {
	constructor(context, graph, options) {
		this.graph = graph;
		const rules = new ArchRules(rizin.config_string('asm.arch'), rizin.config_int('asm.bits'));
		context = Object.assign({}, context, { regs: rules.registers(context.regs) });
		this.context = context;
		// bytes of each data address (see arch.js)
		this.addressUnit = BigInt(rules.addressUnit);
		this.codeTarget = e => rules.codeTarget(e);
		const widths = new Widths(context);
		this.printer = new ILPrinter(context);
		this.printer.reloc = (address, bits) => relocAt(address * this.addressUnit, bits);
		const addresses = new Set(graph.blocks.map(b => b.address));
		rules.scan(graph.blocks.flatMap(b => b.ops.map(op => op.il)));
		this.blocks = new Map(graph.blocks.map(b => [b.address, new Block(b, addresses, rules, widths)]));
		const preds = new Map();
		this.blocks.forEach(b => [b.jump, b.fail].concat(b.cases.map(c => c.jump)).forEach(a => {
			if (a !== undefined) {
				preds.set(a, (preds.get(a) || new Set()).add(b.address));
			}
		}));
		this.blocks.forEach(b => this.skipDelaySlotBlock(b, preds));
		this.splitEdges();
		this.splitExits();
		// structurer node of the condition of a conditional block with statements
		this.condNodes = new Map();
		this.labels = new Set();
		this.printed = new Set();
		// the marks of the instructions are used by the assembly and by the annotations.
		this.asm = options.assembly || options.annotation || options.codeline ? new Assembly(graph, options.color ? op => rizin.il_color_asm(op.disasm, op.type) : null) : null;
		const system = rules.systemRegisters(context.regs);
		const used = new Set();
		if (system.size) {
			this.blocks.forEach(b => b.ops.forEach(op => {
				reads(op.il).forEach(name => used.add(name));
				writes(op.il).forEach(name => used.add(name));
			}));
		}
		this.signature = new Signature(rizin.il_signature(), new Set(context.regs.map(r => r.name)), this.printer.regs, rules);
		this.renameTemporaries(this.signature.names);
		this.printer.setParams(this.signature.names);
		const registers = context.cc || !rules.usesRegisters ? null : new RegisterUse(context, () => new ArchRules(rizin.config_string('asm.arch'), rizin.config_int('asm.bits')));
		const results = registers ? registers.results(graph.entry) : [];
		// the registers which can have the results (see registers.js)
		this.results = results;
		this.returned = registers ? results[0] : rules.returned(context.ret, this.signature.returnsPointer, this.signature.retBits);
		// the results and the arguments are the registers which are used (see registers.js)
		this.hasRegisters = !!registers;
		if (registers) {
			// the registers which the function reads (see registers.js)
			this.registerArgs = registers.args(graph.entry);
			this.signature.useRegisters(this.registerArgs);
			this.printer.setParams(this.signature.names);
			context = Object.assign({}, context, { registers, outputs: results.slice(1) });
		}
		context = Object.assign({}, context, { returned: this.returned, returnsVoid: this.signature.returnsVoid, returnsUnknown: !this.signature.ret && !registers, params: this.signature.stack, stackNames: stackNames(), stackBias: rules.stackBias, addressUnit: rules.addressUnit, isFunction, isVolatile: address => rules.isVolatile(address) });
		const lowering = new Lowering(this.printer, Object.assign({}, context, { args: rules.args(context.args || []) }), new Set(Array.from(system).filter(name => used.has(name))), rules);
		this.blocks.forEach(b => lowering.block(b));
		this.setEntryValues(rules.entry);
		this.ssa = new SSA(this.blocks, graph.entry, this.printer, context);
		this.ssa.run();
		this.blocks.forEach(b => {
			if (b.conditional && b.term && b.term.kind === 'cond' && b.term.x && (b.term.x.op === 'b1' || b.term.x.op === 'b0')) {
				// the simplifications found the side which is taken (i.e. the check of a
				// counted loop before its first iteration): the other one is not reached.
				b.jump = b.term.x.op === 'b1' ? b.jump : b.fail;
				b.fail = undefined;
				b.term = null;
			}
			b.pure = b.conditional && !!b.term.x && b.stmts.length === 0;
		});
	}

	/**
	 * Renames the variables of the IL (i.e. a and b of the ARM lifter) with the name of an
	 * argument, which has a meaning for the user.
	 */
	renameTemporaries(params) {
		const ils = Array.from(this.blocks.values()).flatMap(b => b.ops.map(op => op.il).concat(b.tail || [], b.cond || [], b.switchGuard ? [b.switchGuard.cond, b.switchGuard.dst] : []));
		const used = new Set();
		const visit = (e, fn) => {
			if (e && typeof e === 'object') {
				if (typeof e.name === 'string') {
					fn(e);
				}
				Object.keys(e).forEach(k => k !== 'op' && visit(e[k], fn));
			}
		};
		ils.forEach(il => visit(il, e => used.add(e.name)));
		const renamed = new Map();
		params.forEach((_, name) => {
			let unique = name + '_tmp';
			for (let i = 2; used.has(unique) || params.has(unique) || this.printer.regs.has(unique); i++) {
				unique = name + '_tmp' + i;
			}
			if (used.has(name)) {
				renamed.set(name, unique);
				used.add(unique);
			}
		});
		if (!renamed.size) {
			return;
		}
		// the same node can be in more than one place: it is renamed once.
		const nodes = new Set();
		ils.forEach(il => visit(il, e => renamed.has(e.name) && nodes.add(e)));
		nodes.forEach(e => {
			e.name = renamed.get(e.name);
		});
	}

	/**
	 * Adds the values of the registers of the arguments at the start of the function, and the
	 * ones of the flags when it reads the register they belong to (the unused ones are
	 * removed with the dead code).
	 */
	setEntryValues(entry) {
		if (typeof entry === 'function') {
			entry = entry(BigInt(this.graph.entry));
		}
		const block = this.blocks.get(this.graph.entry);
		const isUsed = e => !e.status || Array.from(this.blocks.values()).some(b => b.ops.some(op => op.il && reads(op.il).has(e.status)));
		// in a loop the values would be set again
		const isTarget = b => [b.jump, b.fail].concat(b.cases.map(c => c.jump)).includes(this.graph.entry);
		if (!block || !block.ops.length || Array.from(this.blocks.values()).some(isTarget)) {
			return;
		}
		const flags = [].concat(entry || []).filter(isUsed).flatMap(e => e.values.map(v => Object.assign({ bits: 1 }, v)));
		const values = this.signature.registers().concat(flags);
		block.stmts.unshift(...values.map(({ name, x, bits }) => ({ kind: 'assign', name, x: Fold.pure(x), bits, local: false, isEntry: true, op: block.ops[0] })));
	}

	/**
	 * The fail edge of a branch with delay slots goes to a block made only of
	 * the delay slots, which are already part of the branching block.
	 * preds: address => addresses of the blocks which jump to it (updated).
	 */
	skipDelaySlotBlock(block, preds) {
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
			preds.get(fail.address).delete(block.address);
			preds.get(fail.jump).add(block.address);
			block.fail = fail.jump;
			if (block.fail === block.jump) {
				block.fail = undefined;
				block.cond = null;
				block.edges.fail = [];
			}
			return;
		}
		if (fail.address !== this.graph.entry && preds.get(fail.address).size === 1 && fail.ops.length > slots) {
			// the delay slots are already executed by the branching block.
			fail.ops.splice(0, slots);
		}
	}

	// any address which is not used by a block (within the last instruction of the block).
	unusedAddress(block) {
		let address = block.ops.length ? block.ops[block.ops.length - 1].offset + 1n : 0n;
		while (this.blocks.has(address)) {
			address++;
		}
		return address;
	}

	// the effects executed only when a branch is taken (or not taken) get their own block.
	splitEdges() {
		const claimed = new Set();
		const unused = b => {
			let address = this.unusedAddress(b);
			while (claimed.has(address)) {
				address++;
			}
			claimed.add(address);
			return address;
		};
		Array.from(this.blocks.values()).flatMap(b => b.splitEdges(() => unused(b))).forEach(b => this.blocks.set(b.address, b));
	}

	// conditional returns and tail calls get their own block.
	splitExits() {
		const blocks = Array.from(this.blocks.values());
		for (let i = 0; i < blocks.length; i++) {
			const rest = blocks[i].splitMiddle();
			if (rest && !this.blocks.has(rest.address)) {
				this.blocks.set(rest.address, rest);
				blocks.push(rest);
			}
		}
		blocks.forEach(b => {
			const address = this.unusedAddress(b);
			const exit = b.splitExit(address);
			if (exit) {
				this.blocks.set(address, exit);
			}
		});
	}

	// name of the label of a structurer node (the condition of a block with statements has its own).
	label(node) {
		const name = 'label_' + this.blockOf(node).toString(16);
		return tok(K.label, this.condNodes.has(node) ? name + '_cond' : name);
	}

	// line with the label of a node, only when it is used and not yet printed, or null.
	labelLine(node, ind) {
		if (!this.labels.has(node) || this.printed.has(node)) {
			return null;
		}
		this.printed.add(node);
		return cat(ind.slice(INDENT.length), this.label(node), ':');
	}

	// adds the labels used by the statements of a block (the ones of the structurer are found by collect).
	collectLabels(b) {
		const jumps = e => {
			if (!e || typeof e !== 'object') {
				return;
			}
			if (e.op === 'jmp' && e.dst.op === 'bitv' && this.blocks.has(e.dst.value)) {
				this.labels.add(e.dst.value);
			}
			Object.keys(e).forEach(k => k !== 'op' && jumps(e[k]));
		};
		b.stmts.forEach(s => s.kind === 'effect' && jumps(s.il));
		if (b.term && b.term.kind === 'goto') {
			jumps({ op: 'jmp', dst: b.term.x });
		} else if (b.term && b.term.kind === 'tail') {
			if (!(b.term.target.op === 'bitv' && isFunction(b.term.target.value))) {
				jumps({ op: 'jmp', dst: b.term.target });
			}
		} else if (b.term && b.term.kind === 'switch') {
			b.cases.forEach(c => jumps({ op: 'jmp', dst: { op: 'bitv', value: c.jump } }));
		}
	}

	/**
	 * Adds the labels used by the statements of all the printed blocks and returns
	 * the addresses of the blocks which cannot be reached by the structurer, but are
	 * the destination of a label (i.e. switch cases), with the ones they reach.
	 */
	unreached() {
		const reachable = new Set([this.graph.entry]);
		for (const a of reachable) {
			const block = this.blocks.get(a);
			[block.jump, block.fail].forEach(x => x !== undefined && reachable.add(x));
		}
		const found = new Set();
		reachable.forEach(a => this.collectLabels(this.blocks.get(a)));
		// the addresses added while iterating are visited too.
		const work = new Set(this.labels);
		for (const address of work) {
			if (reachable.has(address) || found.has(address)) {
				continue;
			}
			found.add(address);
			const block = this.blocks.get(address);
			this.collectLabels(block);
			this.labels.forEach(x => work.add(x));
			[block.jump, block.fail].forEach(x => x !== undefined && work.add(x));
		}
		const unreached = Array.from(this.blocks.keys()).filter(a => found.has(a));
		// the blocks of the code, whose variables are declared (see locals)
		this.printedBlocks = new Set([...reachable, ...found]);
		// the blocks are printed in this order, so only the other successors need a goto.
		unreached.forEach((a, i) => this.jumps(a, unreached[i + 1]).forEach(x => this.labels.add(x)));
		return unreached;
	}

	// successors of the block, except for the one which is printed after it.
	jumps(address, next) {
		const block = this.blocks.get(address);
		return [block.jump, block.fail].filter(x => x !== undefined && x !== next);
	}

	// address of the block of a structurer node (a block, or the condition of one).
	blockOf(node) {
		return this.condNodes.has(node) ? this.condNodes.get(node) : node;
	}

	cond(node) {
		const block = this.blocks.get(this.blockOf(node));
		const marks = this.asm && block.term ? this.asm.mark(block.term.op) : null;
		if (!block.term || !block.term.x) {
			return cat(marks, comment('/* unknown condition */'), ' ', kw('true'));
		}
		return cat(marks, this.printer.expr(block.term.x));
	}

	// call argument: constants pointing to strings are printed as strings.
	argument(x) {
		if (x.op === 'bitv' && x.bits >= 16 && x.value > 0xffn) {
			// the address of the string in the binary (the data addresses can count words)
			const address = x.value * this.addressUnit;
			let text = null;
			try {
				text = rizin.string_at(address);
			} catch (e) {
				text = null;
			}
			if (text !== null) {
				// preserve valid escape sequences from rizin while escaping quotes and raw backslashes.
				return tok(K.string, '"' + text.replace(/\\([abfnrtv\\'0-7]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})|([\\"])/g, (m, esc, raw) => (raw ? '\\' + raw : m)) + '"', address);
			}
		}
		return this.printer.expr(x);
	}

	// negated condition of a conditional block.
	notCond(node) {
		const block = this.blocks.get(this.blockOf(node));
		const marks = this.asm && block.term ? this.asm.mark(block.term.op) : null;
		if (!block.term || !block.term.x) {
			return cat(marks, comment('/* unknown condition */'), ' ', kw('false'));
		}
		return cat(marks, this.printer.expr(Fold.pure({ op: 'inv', x: block.term.x })));
	}

	callName(found) {
		const target = this.codeTarget(found);
		if (!target) {
			return comment('/* unknown */');
		} else if (target.op === 'bitv') {
			return tok(K.call, calleeName(target.value) || 'fcn_' + target.value.toString(16), target.value);
		}
		const reloc = this.printer.relocOf(target);
		if (reloc) {
			// call through a relocated pointer (i.e. a GOT entry): reloc.name (args)
			return tok(K.variable, reloc.name, reloc.address);
		}
		return cat('(*', this.printer.wrap(target, 14, false), ')');
	}

	// renders a jmp inside an effect which could not be lowered.
	jump(dst) {
		if (dst.op === 'bitv') {
			if (this.blocks.has(dst.value)) {
				return cat(kw('goto'), ' ', this.label(dst.value), ';');
			}
			return cat(kw('goto'), ' ', tok(K.number, hex(dst.value)), ';');
		}
		return cat(kw('goto'), ' *', this.printer.wrap(dst, 14, false), ';');
	}

	stmt(s, ind) {
		const printer = this.printer;
		switch (s.kind) {
			case 'assign':
				if (s.x.op === 'var' && s.x.name === s.name) {
					// x = x: a copy kept for a phi, it does nothing without the versions.
					return [];
				}
				return [cat(ind, printer.variable(s.name), ' = ', printer.assigned(s.x, printer.regs.get(s.name) || s.bits), ';')];
			case 'store':
				if (s.bits > 128 && s.value.op === 'bitv' && s.value.value === 0n) {
					// larger than any type (i.e. ppc dcbz clears a cache line)
					const args = [printer.expr(s.key), printer.number('0'), printer.number(hex(s.bits / 8))];
					return [cat(ind, tok(K.call, 'memset'), ' (', join(args, ', '), ');')];
				}
				return [cat(ind, printer.destination(s.key, s.bits), ' = ', printer.assigned(s.value, s.bits), ';')];
			case 'call': {
				const ret = this.ssa.callResult(s);
				const result = ret ? cat(printer.variable(ret), ' = ') : null;
				const name = s.name ? tok(K.call, s.name, s.target && s.target.op === 'bitv' ? s.target.value : null) : this.callName(s.target);
				return [cat(ind, result, name, ' (', join(s.args.map(x => this.argument(x)), ', '), ');')];
			}
			case 'effect':
				if (!s.il) {
					return [cat(ind, comment('/* no il: ' + s.op.disasm + ' */'))];
				}
				if (s.cond) {
					return printer.branch(printer.expr(s.cond), s.il, ind, dst => this.jump(dst), Fold.pure({ op: 'inv', x: s.cond }));
				}
				return printer.effect(s.il, ind, dst => this.jump(dst));
			default:
				return [cat(ind, comment('/* unknown statement ' + s.kind + ' */'))];
		}
	}

	// false when the returned register has the value it had at the start of the function.
	returnsValue(t) {
		if (!t.x) {
			return false;
		}
		// an argument is returned as it is only when the function is known to return something.
		return !this.ssa.isEntryValue(t.x) || ((!!this.signature.ret || this.hasRegisters) && this.printer.params.has(t.x.name));
	}

	terminator(t, ind) {
		if (!t) {
			return [];
		}
		const printer = this.printer;
		switch (t.kind) {
			case 'return':
				if (!this.returnsValue(t)) {
					return [cat(ind, kw('return'), ';')];
				}
				return [cat(ind, kw('return'), ' ', printer.expr(t.x), ';')];
			case 'tail':
				if (t.target.op === 'bitv' && !isFunction(t.target.value)) {
					// not the start of a function (i.e. shared or cold code)
					return [cat(ind, this.jump(t.target))];
				}
				return [cat(ind, kw('return'), ' ', this.callName(t.target), ' (); ', comment('// tail call'))];
			case 'goto':
				if (t.x.op === 'bitv') {
					// the destination was found by the simplifications.
					return this.blocks.has(t.x.value) ? [cat(ind, this.jump(t.x))] : this.terminator({ kind: 'tail', target: t.x }, ind);
				}
				return [cat(ind, kw('goto'), ' *', printer.wrap(t.x, 14, false), ';')];
			case 'switch': {
				// a guarded switch falls through to the default case (the next block).
				const inner = t.guard ? ind + INDENT : ind;
				const lines = [cat(inner, kw('switch'), ' (', printer.expr(t.x), ') {')];
				t.cases.forEach(c => {
					lines.push(cat(inner, kw('case'), ' ', tok(K.number, String(c.value)), ':'), cat(inner + INDENT, this.jump({ op: 'bitv', value: c.jump })));
				});
				lines.push(cat(inner, '}'));
				return t.guard ? [cat(ind, kw('if'), ' (', printer.expr(t.guard), ') {')].concat(lines, [cat(ind, '}')]) : lines;
			}
			default:
				// cond is printed by the structurer
				return [];
		}
	}

	// statements of a block, with the marks of the instructions when the assembly is enabled.
	lines(block, ind) {
		const groups = block.stmts.map(s => ({ op: s.op, lines: this.stmt(s, ind) }));
		if (block.term) {
			groups.push({ op: block.term.op, lines: this.terminator(block.term, ind) });
		}
		return groups.flatMap(g => (this.asm ? this.asm.lines(g.op, g.lines) : g.lines));
	}

	blockLines(address, ind) {
		const block = this.blocks.get(address);
		const label = this.labelLine(address, ind);
		const lines = this.lines(block, ind);
		if (!label) {
			return lines;
		}
		// C requires a statement after a label.
		return [lines.length ? label : cat(label, ' ;')].concat(lines);
	}

	// max statements of a return block which is copied in place of a goto (jsdec.il.copy.return)
	get copyReturn() {
		return rizin.config_int('jsdec.il.copy.return');
	}

	flow() {
		const flow = [];
		this.blocks.forEach(b => {
			if (!b.conditional || b.pure) {
				const terminates = !!b.term && (['return', 'tail', 'goto'].includes(b.term.kind) || (b.term.kind === 'switch' && !b.term.guard));
				const duplicate = !!b.term && b.term.kind === 'return' && b.stmts.length <= this.copyReturn;
				flow.push({ address: b.address, jump: b.jump, fail: b.fail, terminates, duplicate, empty: !b.stmts.length && !b.term });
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

	/**
	 * The AST of the structurer and the blocks which only labels reach (see unreached),
	 * built once and shared by the code (decompile) and the IL (mlil.js).
	 */
	structure() {
		if (!this.structured) {
			const unreached = this.unreached();
			const ast = Structurer.buildAst(this.flow(), this.graph.entry, this.labels, Math.max(1, rizin.config_int('jsdec.il.max.cluster')));
			collect(ast, this.labels);
			this.structured = { ast, unreached };
		}
		return this.structured;
	}

	// size of the returned value when its type is unknown, 0 when there is none.
	returnBits() {
		const returns = Array.from(this.blocks.values()).some(b => b.term && b.term.kind === 'return' && this.returnsValue(b.term));
		return returns ? this.printer.regs.get(this.returned) || 0 : 0;
	}

	// the variables of the printed blocks of the function which are not arguments (see ssa.variables).
	get locals() {
		if (!this.variables) {
			this.structure();
			this.variables = this.ssa.variables(this.printedBlocks);
		}
		return this.variables;
	}

	decompile() {
		const { ast, unreached } = this.structure();
		const hooks = {
			cond: node => this.cond(node),
			notCond: node => this.notCond(node),
			block: (address, ind) => this.blockLines(address, ind),
			label: node => this.label(node),
			stmtLabel: (node, ind) => this.labelLine(node, ind),
			hasLabel: node => this.labels.has(node) && !this.printed.has(node),
		};
		const body = Structurer.printAst(ast, hooks, INDENT);
		const last = ast[ast.length - 1];
		if (unreached.length && last && !last.terminates && !['goto', 'return'].includes(last.type)) {
			// do not fall into the blocks below.
			body.push(cat(INDENT, kw('return'), ';'));
		}
		unreached.forEach((a, i) => {
			const block = this.blocks.get(a);
			body.push(...this.blockLines(a, INDENT));
			const jumps = this.jumps(a, unreached[i + 1]).map(x => cat(kw('goto'), ' ', this.label(x), ';'));
			if (!block.conditional) {
				jumps.forEach(x => body.push(cat(INDENT, x)));
				const terminates = !!block.term && ['return', 'tail', 'goto'].includes(block.term.kind);
				if (i + 1 < unreached.length && block.jump === undefined && block.fail === undefined && !terminates) {
					body.push(cat(INDENT, kw('return'), ';'));
				}
				return;
			}
			const cond = jumps.length === 1 && block.jump === unreached[i + 1] ? this.notCond(a) : this.cond(a);
			body.push(cat(INDENT, kw('if'), ' (', cond, ') ', jumps[0], jumps.length > 1 ? cat(' ', kw('else'), ' ', jumps[1]) : null));
		});
		const locals = this.locals.map(v => {
			const size = v.size ? cat('[', tok(K.number, hex(v.size)), ']') : null;
			return cat(INDENT, tok(K.type, uint(v.bits)), ' ', tok(K.variable, v.name), size, ';');
		});
		if (locals.length > 0) {
			locals.push(cat(''));
		}
		const header = this.signature.declaration(this.graph.name, this.returnBits());
		return [header].concat(locals, body, [cat('}')]);
	}
}

// labels used by the goto of the AST.
function collect(stmts, labels) {
	for (const s of stmts) {
		if (s.type === 'goto') {
			labels.add(s.target);
		}
		for (const key of ['then', 'else', 'body']) {
			if (s[key]) {
				collect(s[key], labels);
			}
		}
	}
}

// options of the pdd subcommands which are supported by this decompiler.
const OPTIONS = { '--assembly': 'assembly', '--all-functions': 'all', '--annotation': 'annotation', '--as-json': 'json', '--as-code-line': 'codeline' };

// prints the annotated code (i.e. for cutter), converting the addresses to strings.
function printAnnotated(result) {
	console.log(JSON.stringify(result, (key, value) => (typeof value === 'bigint' ? value.toString() : value)));
}

// prints the IL of a function (pddj), converting the addresses to strings.
function printJSON(result) {
	console.log(JSON.stringify(result, (key, value) => (typeof value === 'bigint' ? '0x' + value.toString(16) : value)));
}

// prints a message; the annotated code and the IL are always JSON, so the message becomes a comment or an error.
function report(options, text) {
	if (options.json) {
		printJSON({ format: FORMAT, version: VERSION, errors: [text] });
		return;
	}
	if (!options.annotation) {
		console.log(text);
		return;
	}
	printAnnotated(annotate([cat(comment('/* ' + text.replace(/\*\//g, '* /') + ' */'))], 0n, new Set()));
}

/**
 * @param {string[]} args - options of the command (process.args)
 * @returns {boolean} true when this decompiler supports all the options
 */
export function supports(args) {
	return args.every(x => x === '' || !!OPTIONS[x]);
}

// parses the arguments; returns { assembly, all, color, annotation, json, codeline } or null when there is an unsupported one.
function parse(args) {
	const options = { assembly: false, all: false, color: rizin.config_int('scr.color') > 0, annotation: false, json: false, codeline: false };
	const used = args.filter(x => x !== '');
	const unknown = used.filter(x => !OPTIONS[x]);
	used.forEach(x => {
		options[OPTIONS[x]] = true;
	});
	if (unknown.length) {
		report(options, 'jsdec.il: ' + unknown.join(', ') + ' is not supported; use `e jsdec.il=false` to use the default decompiler.');
		return null;
	}
	if (options.annotation || options.json || options.codeline) {
		// the annotated code, the IL and the code lines are only the ones of one function, without colors.
		options.assembly = false;
		options.all = false;
		options.color = false;
	}
	return options;
}

/**
 * The message of a crash: the exception when jsdec.debug is true, otherwise what
 * is needed to report it.
 * @param {Error} e - the exception
 * @param {BigInt} address - address of the function
 * @returns {string}
 */
function crash(e, address) {
	if (rizin.config_bool('jsdec.debug')) {
		return 'jsdec.il: ' + e + '\n' + (e.stack || '');
	}
	return 'jsdec.il has crashed (info: ' + rizin.file() + ' @ 0x' + address.toString(16) + ').\n' +
		'Please report the bug at https://github.com/rizinorg/jsdec/issues\n' +
		'and attach the binary which produces the crash and the address of the function.';
}

/**
 * pddc: each line of the code becomes a comment of the instruction it comes from, as
 * <function>:<line>:<code>, where line is its number in the output of pdd; a line with the
 * code of more instructions is added to the first one, the lines of no instruction (i.e. a
 * closing brace) are not added.
 */
function addCodeLines(graph, code) {
	code.forEach((line, i) => {
		const ranges = lineOffsets(line, graph.entry);
		const text = plain(line).trim();
		if (ranges.length && text) {
			rizin.append_comment(BigInt(ranges[0][1]), graph.name + ':' + (i + 1) + ':' + text);
		}
	});
}

// decompiles the function at the current offset.
function decompileFunction(context, options) {
	let graph = null;
	try {
		if (!functionAround(rizin.offset())) {
			report(options, 'jsdec.il: no function at the current offset, please analyze it first.');
			return;
		}
		graph = rizin.il_graph(null, new ArchRules(rizin.config_string('asm.arch'), rizin.config_int('asm.bits')).sizedPackets);
		if (!graph || !graph.blocks.length) {
			report(options, 'jsdec.il: no blocks found, please analyze the function first.');
			return;
		}
		const callees = relocCallees(context, graph, options);
		const decompiler = new Decompiler(callees.size ? Object.assign({}, context, { relocCallees: callees }) : context, graph, options);
		if (options.json) {
			printJSON(new MLIL(decompiler, { ssa: rizin.config_bool('jsdec.il.ssa.json') }).build());
			return;
		}
		const code = [cat(comment('/* jsdec pseudo code output (RzIL) */'))].concat(decompiler.decompile());
		if (options.annotation) {
			printAnnotated(annotate(code, graph.entry, decompiler.printer.params));
			return;
		} else if (options.codeline) {
			addCodeLines(graph, code);
			return;
		}
		const lines = options.assembly ? decompiler.asm.layout(code) : code;
		const theme = new Theme(options.color ? key => rizin.il_color(key) : null);
		console.log(lines.map(line => theme.render(line)).join('\n'));
	} catch (e) {
		report(options, crash(e, graph && graph.entry !== undefined ? graph.entry : rizin.offset()));
	}
}

// decompiles the function at the current offset, or all of them (pddf).
function run(args, context) {
	const options = parse(args);
	if (!options) {
		return;
	}
	if (!context) {
		report(options, 'jsdec.il: this architecture does not support RzIL.');
		return;
	}
	const constants = new Map();
	// the loads of constant memory are its values, unless the data memory is not the binary.
	const harvard = new ArchRules(rizin.config_string('asm.arch'), rizin.config_int('asm.bits')).harvard;
	Fold.setMemory(harvard || !rizin.config_bool('jsdec.il.read.constants') ? null : (address, bits) => {
		const key = address.toString() + ':' + bits;
		if (!constants.has(key)) {
			constants.set(key, rizin.il_read_constant(address, bits / 8));
		}
		return constants.get(key);
	});
	if (!options.all) {
		decompileFunction(context, options);
		return;
	}
	const current = rizin.offset();
	try {
		rizin.functions().filter(x => !x.name.startsWith('sym.imp.') && !x.name.startsWith('loc.imp.')).forEach(x => {
			rizin.seek(x.offset);
			decompileFunction(context, options);
		});
	} finally {
		rizin.seek(current);
	}
}

/**
 * Any exception is printed as a crash (see crash()).
 * @param {string[]} args - options of the command (process.args)
 * @param {Object} [context] - rizin.il_context(), when it is already resolved
 */
export default function main(args, context) {
	try {
		run(args, context === undefined ? rizin.il_context() : context);
	} catch (e) {
		// the exception can come from parse(): only the format of the output is needed.
		report({ annotation: args.includes('--annotation'), json: args.includes('--as-json') }, crash(e, rizin.offset()));
	}
}
