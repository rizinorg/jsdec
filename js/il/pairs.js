// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Rules of the architectures whose lifter has only the halves of some registers, while the
 * ISA uses the whole pairs (i.e. hl of the GameBoy, X/Y/Z of the AVR, er0 of the H8/300H): the pairs are read as
 * APPEND(high, low) and written one half at a time. Here each pair is also a register:
 * every write of a pair, or of one of its halves, sets both the pair and the halves, and
 * the ones which are not used are removed with the dead code.
 */

const b0 = { op: 'b0' };
const variable = name => ({ op: 'var', name, kind: 'global' });
const set = (name, x) => ({ op: 'set', name, x });

/**
 * Returns { registers, pair, effect } (see arch.js) of the pairs.
 * @param {object} h - the helpers of arch.js
 * @param {object} pairs - name of the pair => [low, high]
 * @param {number} half - bits of each half
 */
export default function registerPairs(h, pairs, half = 8) {
	const HALF = BigInt(half);
	const halves = new Map(Object.keys(pairs).flatMap(pair => pairs[pair].map(name => [name, pair])));
	const lower = x => ({ op: 'cast', bits: half, fill: b0, x });
	const higher = x => lower({ op: 'shiftr', fill: b0, x, y: h.bitv(HALF, 8) });
	const one = { op: 'bitv', bits: half, value: 1n };

	// what the two halves are set to => the value of the pair
	const isLower = (e, x) => e.op === 'cast' && e.bits === half && h.equal(e.x, x);
	const shifted = e => (e.op === 'cast' && e.bits === half && e.x.op === 'shiftr' && e.x.y.op === 'bitv' && e.x.y.value === HALF ? e.x.x : null);
	const same = (e, name) => e.op === 'var' && e.name === name;
	const step = (e, op, name) => e.op === op && same(e.x, name) && h.equal(h.match({ op: 'bitv', bits: '$b', value: '$v' }, e.y), { b: half, v: 1n });

	/**
	 * The value of a pair written by two consecutive effects, or null.
	 */
	function written(first, second) {
		if (!second || first.op !== 'set' || second.op !== 'set' || halves.get(first.name) !== halves.get(second.name) || first.name === second.name) {
			return null;
		}
		const pair = halves.get(first.name);
		if (!pair) {
			return null;
		}
		const [low, high] = pairs[pair];
		const isLowFirst = first.name === low;
		const [l, u] = isLowFirst ? [first.x, second.x] : [second.x, first.x];
		if (l.op === 'bitv' && u.op === 'bitv') {
			return { pair, x: h.bitv((u.value << HALF) | l.value, 2 * half) };
		}
		const whole = shifted(u);
		if (whole && !isLowFirst && isLower(l, whole)) {
			return { pair, x: whole };
		}
		const source = l.op === 'var' && u.op === 'var' ? halves.get(l.name) : null;
		if (source && source !== pair && pairs[source][0] === l.name && pairs[source][1] === u.name) {
			// the halves of another pair (i.e. movw r26, r28 is X = Y)
			return { pair, x: variable(source) };
		}
		// inc: the high half changes when the low one becomes zero; dec: when it was zero
		const op = isLowFirst ? 'add' : 'sub';
		const isStep = step(l, op, low) && u.op === 'ite' && u.cond.op === 'is_zero' && same(u.cond.x, low) && step(u.x, op, high) && same(u.y, high);
		return isStep ? { pair, x: { op, x: variable(pair), y: Object.assign({}, one, { bits: 2 * half }) } } : null;
	}

	// APPEND(high, low) => pair
	function readPairs(e) {
		if (!e || typeof e !== 'object') {
			return e;
		}
		if (Array.isArray(e)) {
			return e.map(readPairs);
		}
		if (e.op === 'append' && e.x.op === 'var' && e.y.op === 'var') {
			const pair = halves.get(e.x.name);
			if (pair && pairs[pair][0] === e.y.name && pairs[pair][1] === e.x.name) {
				return variable(pair);
			}
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : readPairs(e[k]);
		});
		return n;
	}

	const update = pair => set(pair, { op: 'append', x: variable(pairs[pair][1]), y: variable(pairs[pair][0]) });

	function effect(il) {
		const list = h.flatten(il);
		const out = [];
		for (let i = 0; i < list.length; i++) {
			const value = written(list[i], list[i + 1]);
			if (value) {
				const [low, high] = pairs[value.pair];
				const pair = variable(value.pair);
				out.push(set(value.pair, readPairs(value.x)), set(high, higher(pair)), set(low, lower(pair)));
				i++;
				continue;
			}
			out.push(readPairs(list[i]));
			new Set(h.writes(list[i]).map(name => halves.get(name)).filter(pair => !!pair)).forEach(pair => out.push(update(pair)));
		}
		return out.length === 1 ? out[0] : { op: 'seq', list: out };
	}

	return {
		registers: Object.keys(pairs).map(name => ({ name, bits: 2 * half })),
		pair: name => pairs[name] || null,
		effect,
	};
}
