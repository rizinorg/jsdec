// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Evaluates the control flow within an instruction which only depends on
 * constants set by the same instruction:
 * - the loops (RzIL repeat), i.e. the rotate masks of PowerPC:
 *     m = 0; while (mstart != mstop) { m |= bit (mstart); mstart = (mstart + 1) % 64; }
 *   are replaced with the final values of their variables;
 * - the branches with a known condition are replaced with the side which is
 *   executed, and the destinations of the jumps with their value, i.e. hexagon:
 *     flag = true; target = pc + 8; if (flag) { jmp target } else { jmp next }
 */

import Fold from './fold.js';
import { clone, flatten, isVar, writes } from './lower.js';

// a loop which needs more iterations is left as it is.
const MAX_ITERATIONS = 256;

const isConstant = e => !!e && (e.op === 'bitv' || e.op === 'b0' || e.op === 'b1');
const varKey = (name, local) => (local ? 'L:' : 'G:') + name;

function replaceScoped(e, values) {
	if (!e || typeof e !== 'object' || !values.size) {
		return e;
	}
	if (isVar(e)) {
		const k = varKey(e.name, e.kind === 'local');
		return values.has(k) ? clone(values.get(k)) : e;
	}
	const n = Array.isArray(e) ? [] : {};
	Object.keys(e).forEach(k => {
		n[k] = k === 'op' ? e[k] : replaceScoped(e[k], values);
	});
	return n;
}

/**
 * Runs the loop over the constants (scoped key => value); returns the sets with the
 * final values or null when something is not constant.
 */
function run(loop, constants) {
	const env = new Map(constants);
	const sets = new Map();
	const body = flatten(loop.body).filter(e => e.op !== 'nop' && e.op !== 'empty');
	if (!body.every(e => e.op === 'set')) {
		return null;
	}
	for (let i = 0; i < MAX_ITERATIONS; i++) {
		const cond = Fold.pure(replaceScoped(loop.cond, env));
		if (cond.op === 'b0') {
			return Array.from(sets.values());
		} else if (cond.op !== 'b1') {
			return null;
		}
		for (const e of body) {
			const x = Fold.pure(replaceScoped(e.x, env));
			if (!isConstant(x)) {
				return null;
			}
			const k = varKey(e.name, !!e.local);
			env.set(k, x);
			sets.set(k, Object.assign({}, e, { x }));
		}
	}
	return null;
}

// constants known after a branch: the ones which are the same on both sides.
function merge(constants, t, f) {
	constants.clear();
	t.forEach((x, name) => {
		if (f.has(name) && Fold.equal(x, f.get(name))) {
			constants.set(name, x);
		}
	});
}

// returns the effect without what was evaluated; constants (scoped key => value) is updated.
function visit(e, constants) {
	switch (e.op) {
		case 'seq': {
			const list = e.list.flatMap(x => flatten(visit(x, constants)));
			return list.length ? Object.assign({}, e, { list }) : { op: 'nop' };
		}
		case 'set': {
			const x = Fold.pure(replaceScoped(e.x, constants));
			const k = varKey(e.name, !!e.local);
			if (isConstant(x)) {
				constants.set(k, x);
			} else {
				constants.delete(k);
			}
			return e;
		}
		case 'branch': {
			const cond = Fold.pure(replaceScoped(e.cond, constants));
			if (cond.op === 'b1' || cond.op === 'b0') {
				return visit(cond.op === 'b1' ? e.t : e.f, constants);
			}
			const [onTrue, onFalse] = [new Map(constants), new Map(constants)];
			const n = Object.assign({}, e, { t: visit(e.t, onTrue), f: visit(e.f, onFalse) });
			merge(constants, onTrue, onFalse);
			return n;
		}
		case 'jmp': {
			const dst = Fold.pure(replaceScoped(e.dst, constants));
			return dst.op === 'bitv' ? Object.assign({}, e, { dst }) : e;
		}
		case 'repeat': {
			const list = run(e, constants);
			if (list) {
				list.forEach(s => constants.set(varKey(s.name, !!s.local), s.x));
				return list.length ? { op: 'seq', list } : { op: 'nop' };
			}
			break;
		}
		default:
			break;
	}
	writes(e).forEach(name => {
		constants.delete(varKey(name, false));
		constants.delete(varKey(name, true));
	});
	return e;
}

/**
 * Evaluates the constant control flow of the RzIL of an instruction; returns a new object.
 */
export default function evaluateConstants(il) {
	return il ? visit(il, new Map()) : il;
}
