// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Evaluates the loops within an instruction (RzIL repeat) which only depend on
 * constants set by the same instruction, i.e. the rotate masks of PowerPC:
 *   m = 0; while (mstart != mstop) { m |= bit (mstart); mstart = (mstart + 1) % 64; }
 * The loop is replaced with the final values of its variables.
 */

import Fold from './fold.js';
import { flatten, replaceVars, writes } from './lower.js';

// a loop which needs more iterations is left as it is.
const MAX_ITERATIONS = 256;

const isConstant = e => !!e && (e.op === 'bitv' || e.op === 'b0' || e.op === 'b1');

/**
 * Runs the loop over the constants (name => value); returns the sets with the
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
		const cond = Fold.pure(replaceVars(loop.cond, env));
		if (cond.op === 'b0') {
			return Array.from(sets.values());
		} else if (cond.op !== 'b1') {
			return null;
		}
		for (const e of body) {
			const x = Fold.pure(replaceVars(e.x, env));
			if (!isConstant(x)) {
				return null;
			}
			env.set(e.name, x);
			sets.set(e.name, Object.assign({}, e, { x }));
		}
	}
	return null;
}

function visit(e, constants) {
	switch (e.op) {
		case 'seq':
			return Object.assign({}, e, { list: e.list.map(x => visit(x, constants)) });
		case 'set': {
			const x = Fold.pure(replaceVars(e.x, constants));
			if (isConstant(x)) {
				constants.set(e.name, x);
			} else {
				constants.delete(e.name);
			}
			return e;
		}
		case 'repeat': {
			const list = run(e, constants);
			if (list) {
				list.forEach(s => constants.set(s.name, s.x));
				return { op: 'seq', list };
			}
			break;
		}
		default:
			break;
	}
	writes(e).forEach(name => constants.delete(name));
	return e;
}

function hasLoop(e) {
	return e.op === 'repeat' || (e.op === 'seq' && e.list.some(hasLoop));
}

/**
 * Evaluates the constant loops of the RzIL of an instruction; returns a new object.
 */
export default function evaluateLoops(il) {
	return il && hasLoop(il) ? visit(il, new Map()) : il;
}
