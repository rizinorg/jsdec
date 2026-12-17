// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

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
			return [[s, 'target']].concat(s.args.map((_, i) => [s.args, i]));
		case 'effect':
			return s.uses.map((_, i) => [s.uses, i]);
		case 'cond':
		case 'switch':
		case 'goto':
		case 'return':
			return [[s, 'x']];
		default:
			return [];
	}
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

function hasLoad(e) {
	if (!e || typeof e !== 'object') {
		return false;
	}
	return e.op === 'load' || e.op === 'loadw' || Object.keys(e).some(k => k !== 'op' && hasLoad(e[k]));
}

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
	return false;
}

function isSideEffect(s) {
	return s.kind === 'store' || s.kind === 'call' || s.kind === 'effect';
}

export default class SSA {
	/**
	 * @param {Map} blocks - address => block with stmts, term, jump, fail, cases
	 * @param {BigInt} entry
	 * @param {ILPrinter} printer - used for the register widths
	 */
	constructor(blocks, entry, printer) {
		this.blocks = blocks;
		this.entry = entry;
		this.printer = printer;
		this.defs = new Map();
	}

	run() {
		this.cfg();
		this.dominators();
		this.placePhis();
		this.rename();
		this.deadCode();
		for (let i = 0; i < 16 && this.inline(); i++) {
			// until nothing changes.
		}
		this.deadCode();
		this.used = this.uses();
	}

	/**
	 * Returns true when the result of the call is used.
	 */
	callResult(stmt) {
		return !!stmt.ret && !!stmt.vers && this.used.has(key(stmt.ret, stmt.vers[stmt.ret]));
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
		sites.forEach((defined, name) => {
			const work = Array.from(defined);
			const placed = new Set();
			while (work.length) {
				const x = work.pop();
				for (const y of this.frontier.get(x)) {
					if (placed.has(y)) {
						continue;
					}
					placed.add(y);
					this.blocks.get(y).phis.push({ kind: 'phi', name, args: new Map(), vers: {} });
					if (!defined.has(y)) {
						work.push(y);
					}
				}
			}
		});
	}

	rename() {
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
		const use = node => {
			node.ver = top(node.name);
			const def = this.defs.get(key(node.name, node.ver));
			if (def && def.kind === 'assign' && def.bits) {
				node.bits = def.bits;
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
				defsOf(s).forEach(name => define(s, name, pushed));
			});
			renameUses(block.term);
			for (const succ of this.succs.get(item.block)) {
				this.blocks.get(succ).phis.forEach(phi => {
					phi.args.set(item.block, { op: 'var', name: phi.name, kind: 'global', ver: top(phi.name) });
				});
			}
			work.push({ enter: false, pushed });
			this.children.get(item.block).slice().reverse().forEach(c => work.push({ block: c, enter: true }));
		}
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
				const def = this.defs.get(key(node.name, node.ver));
				if (def) {
					mark(def);
				}
			};
			if (s.kind === 'phi') {
				s.args.forEach(used);
			} else {
				roots(s).forEach(([o, k]) => visit(o[k], used));
			}
		}
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			block.phis = block.phis.filter(p => alive.has(p));
			block.stmts = block.stmts.filter(s => alive.has(s));
		}
	}

	/**
	 * Inlines the assignments into their uses within the same block; returns true when something changed.
	 */
	inline() {
		const uses = this.uses();
		let changed = false;
		for (const a of this.rpo) {
			const block = this.blocks.get(a);
			const stmts = block.stmts;
			for (let i = 0; i < stmts.length; i++) {
				const s = stmts[i];
				if (s.kind !== 'assign') {
					continue;
				}
				const ver = s.vers[s.name];
				const list = uses.get(key(s.name, ver)) || [];
				if (this.propagateConstant(s, ver, list)) {
					changed = true;
					if (!(uses.get(key(s.name, ver)) || []).some(u => !u.done)) {
						stmts.splice(i, 1);
						i--;
					}
					continue;
				}
				if (!isCheap(s.x) && list.length > 1) {
					continue;
				}
				const position = u => (u.stmt === block.term ? stmts.length : stmts.indexOf(u.stmt));
				const inlinable = list.filter(u => {
					if (u.block !== a || u.stmt.kind === 'phi' || u.stmt.kind === 'effect') {
						return false;
					}
					// the call arguments are not printed (yet), so they keep their assignments.
					if (u.stmt.kind === 'call' && u.stmt.args.some(x => x.name === s.name && x.ver === ver)) {
						return false;
					}
					const j = position(u);
					return j > i && this.safe(stmts, i, j, s.x);
				});
				const all = list.length > 0 && inlinable.length === list.length;
				// an assignment used more than once is inlined only when it disappears.
				if (!all && list.length > 1) {
					continue;
				}
				// when the assignment stays, its value cannot be read after it (x = x + 1).
				if (!all && reads(s.x).has(s.name)) {
					continue;
				}
				inlinable.forEach(u => {
					roots(u.stmt).forEach(([o, k]) => {
						o[k] = Fold.pure(substitute(o[k], s.name, ver, s.x));
					});
					changed = true;
				});
				if (all) {
					stmts.splice(i, 1);
					i--;
					changed = true;
				}
			}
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
			if (u.done || u.stmt.kind === 'phi' || u.stmt.kind === 'effect') {
				return;
			}
			if (u.stmt.kind === 'call' && u.stmt.args.some(x => x.name === s.name && x.ver === ver)) {
				return;
			}
			roots(u.stmt).forEach(([o, k]) => {
				o[k] = Fold.pure(substitute(o[k], s.name, ver, e));
			});
			u.done = true;
			changed = true;
		});
		return changed && list.length > 0;
	}

	/**
	 * True when the expression computed at i can be moved to j: nothing in
	 * between changes what it reads (variables or memory).
	 */
	safe(stmts, i, j, e) {
		const read = reads(e);
		const memory = hasLoad(e);
		for (let k = i + 1; k < j; k++) {
			const s = stmts[k];
			if (defsOf(s).some(name => read.has(name))) {
				return false;
			}
			if (memory && isSideEffect(s)) {
				return false;
			}
		}
		return true;
	}
}
