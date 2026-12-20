// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * GameBoy rules (see arch.js).
 *
 * The rizin lifter (librz/arch/isa/gb/gb_il.inc) has only the 8 bits registers, so the pairs
 * are read as APPEND(h, l) and written one half at a time. Here each pair is also a register:
 * every write of a pair, or of one of its halves, sets both the pair and the halves, and the
 * ones which are not used are removed with the dead code.
 */

// name of the pair => [low, high]
const PAIRS = { bc: ['c', 'b'], de: ['e', 'd'], hl: ['l', 'h'] };

const b0 = { op: 'b0' };
const variable = name => ({ op: 'var', name, kind: 'global' });
const set = (name, x) => ({ op: 'set', name, x });

export default function gb(h) {
	const halves = new Map(Object.keys(PAIRS).flatMap(pair => PAIRS[pair].map(half => [half, pair])));
	const lower = x => ({ op: 'cast', bits: 8, fill: b0, x });
	const higher = x => lower({ op: 'shiftr', fill: b0, x, y: h.bitv(8n, 8) });
	const one = { op: 'bitv', bits: 8, value: 1n };

	// what the two halves are set to => the value of the pair
	const isLower = (e, x) => e.op === 'cast' && e.bits === 8 && h.equal(e.x, x);
	const shifted = e => (e.op === 'cast' && e.bits === 8 && e.x.op === 'shiftr' && e.x.y.op === 'bitv' && e.x.y.value === 8n ? e.x.x : null);
	const same = (e, name) => e.op === 'var' && e.name === name;
	const step = (e, op, name) => e.op === op && same(e.x, name) && h.equal(h.match({ op: 'bitv', bits: '$b', value: '$v' }, e.y), { b: 8, v: 1n });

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
		const [low, high] = PAIRS[pair];
		const isLowFirst = first.name === low;
		const [l, u] = isLowFirst ? [first.x, second.x] : [second.x, first.x];
		if (l.op === 'bitv' && u.op === 'bitv') {
			return { pair, x: h.bitv((u.value << 8n) | l.value, 16) };
		}
		const whole = shifted(u);
		if (whole && !isLowFirst && isLower(l, whole)) {
			return { pair, x: whole };
		}
		// inc: the high half changes when the low one becomes zero; dec: when it was zero
		const op = isLowFirst ? 'add' : 'sub';
		const isStep = step(l, op, low) && u.op === 'ite' && u.cond.op === 'is_zero' && same(u.cond.x, low) && step(u.x, op, high) && same(u.y, high);
		return isStep ? { pair, x: { op, x: variable(pair), y: Object.assign({}, one, { bits: 16 }) } } : null;
	}

	// APPEND(h, l) => hl
	function readPairs(e) {
		if (!e || typeof e !== 'object') {
			return e;
		}
		if (Array.isArray(e)) {
			return e.map(readPairs);
		}
		if (e.op === 'append' && e.x.op === 'var' && e.y.op === 'var') {
			const pair = halves.get(e.x.name);
			if (pair && PAIRS[pair][0] === e.y.name && PAIRS[pair][1] === e.x.name) {
				return variable(pair);
			}
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : readPairs(e[k]);
		});
		return n;
	}

	const update = pair => set(pair, { op: 'append', x: variable(PAIRS[pair][1]), y: variable(PAIRS[pair][0]) });

	function effect(il) {
		const list = h.flatten(il);
		const out = [];
		for (let i = 0; i < list.length; i++) {
			const value = written(list[i], list[i + 1]);
			if (value) {
				const [low, high] = PAIRS[value.pair];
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
		registers: Object.keys(PAIRS).map(name => ({ name, bits: 16 })),
		pair: name => PAIRS[name] || null,
		usesRegisters: true,
		// enables the interrupts
		system: name => name === 'ime',
		effect,
	};
}
