// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Splits the flags of a status register, for the architectures where they are bits of a
 * register which has also the bits that control the CPU (i.e. the interrupts).
 *
 * Each flag becomes a register of its own, so the ones which are not used disappear; the
 * status register is written only by the instructions which change its other bits.
 * Used by the rules of the architectures (see arch.js).
 */

const NONE = { op: 'b0' };
const ONE = { op: 'b1' };

/**
 * @param {Object} h - the helpers of arch.js
 * @param {string} status - name of the status register (32 bits)
 * @param {Object} flags - { name of the flag: its bit }
 * @returns {Object} { registers, effect } for the rules of the architecture
 */
export default function statusBits(h, status, flags) {
	const ALL = 0xffffffffn;
	const names = new Map(Object.entries(flags).map(([name, bit]) => [BigInt(bit), name]));
	const FLAGS_MASK = [...names.keys()].reduce((mask, bit) => mask | (1n << bit), 0n);

	const number = value => h.bitv(value, 32);
	const isStatus = e => !!e && e.op === 'var' && e.name === status;
	const isNumber = (e, value) => !!e && e.op === 'bitv' && (value === undefined || e.value === value);
	const flag = name => ({ op: 'var', name, kind: 'global', bits: 1 });
	const toNumber = cond => ({ op: 'ite', cond, x: number(1n), y: number(0n) });
	const set = (name, x) => ({ op: 'set', name, local: false, x });

	// (status >> n) & mask
	const FIELD_READ = { op: 'logand', x: { op: 'shiftr', x: { op: 'var', name: status }, y: { op: 'bitv', value: '$n' }, fill: NONE }, y: { op: 'bitv', value: '$mask' } };
	const NOT_ZERO = h.inv(h.isZero('$x'));
	const FIELD_WRITE = { op: 'shiftl', x: '$x', y: { op: 'bitv', value: '$n' } };

	const readBit = n => h.inv(h.isZero({ op: 'logand', x: { op: 'shiftr', x: flag(status), y: number(n), fill: NONE }, y: number(1n) }));

	// the whole register, with the current values of the flags
	const whole = () => [...names].reduce((e, [n, name]) => ({
		op: 'logor',
		x: e,
		y: { op: 'shiftl', x: toNumber(flag(name)), y: number(n), fill: NONE },
	}), { op: 'logand', x: { op: 'var', name: status, kind: 'global' }, y: number(ALL & ~FLAGS_MASK) });

	// the flag read by (status >> n) & 1, or null
	function flagOf(e) {
		const o = h.match(FIELD_READ, e);
		return o && o.mask === 1n && names.has(o.n) ? flag(names.get(o.n)) : null;
	}

	function read(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(read);
		}
		const test = h.match(NOT_ZERO, e);
		const tested = test && flagOf(test.x);
		if (tested) {
			return tested;
		}
		const name = flagOf(e);
		if (name) {
			return toNumber(name);
		}
		const o = h.match(FIELD_READ, e);
		if (o && !((o.mask << o.n) & FLAGS_MASK)) {
			// only the other bits
			return e;
		} else if (isStatus(e)) {
			return whole();
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : write(e[k]);
		});
		return n;
	}

	// the condition for which the bit 0 of the value is set: x, x & 1 or (c ? 1 : 0)
	function condition(x) {
		if (x.op === 'logand' && isNumber(x.y, 1n)) {
			const c = condition(x.x);
			return c || h.inv(h.isZero(x));
		} else if (x.op === 'ite' && isNumber(x.x, 1n) && isNumber(x.y, 0n)) {
			return x.cond;
		} else if (isNumber(x, 0n) || isNumber(x, 1n)) {
			return x.value ? ONE : NONE;
		}
		return null;
	}

	// adds to the map the bits set by an expression: x0 << n0 | x1 << n1 ...
	function fields(e, bits) {
		if (e.op === 'logor') {
			return fields(e.x, bits) && fields(e.y, bits);
		}
		const o = h.match(FIELD_WRITE, e);
		const cond = o && condition(o.x);
		if (!cond || !bits.has(o.n)) {
			return false;
		}
		bits.set(o.n, cond);
		return true;
	}

	// the bits changed by an expression ((status & mask) | x0 << n0 ...): Map of bit => condition, or null
	function changes(e) {
		if (isStatus(e)) {
			return new Map();
		} else if (e.op === 'logand' && isNumber(e.y)) {
			const bits = changes(e.x);
			for (let n = 0n; bits && n < 32n; n++) {
				if (!((e.y.value >> n) & 1n)) {
					bits.set(n, NONE);
				}
			}
			return bits;
		} else if (e.op === 'logor') {
			const bits = changes(e.x);
			return bits && fields(e.y, bits) ? bits : null;
		}
		return null;
	}

	// true when an expression changes only the other bits: (status & mask) | x, or status & mask
	function keepsFlags(e) {
		const kept = e.op === 'logor' ? e.x : e;
		return kept.op === 'logand' && isStatus(kept.x) && isNumber(kept.y) && (kept.y.value & FLAGS_MASK) === FLAGS_MASK;
	}

	// status = ... => the list of the effects which set the flags and the other bits
	function writeStatus(e) {
		if (keepsFlags(e.x)) {
			return [e.x.op === 'logor' ? set(status, Object.assign({}, e.x, { y: read(e.x.y) })) : set(status, e.x)];
		}
		const bits = changes(e.x);
		if (bits && [...bits.keys()].every(n => names.has(n))) {
			return [...bits].map(([n, cond]) => set(names.get(n), read(cond)));
		}
		return [set(status, read(e.x))].concat([...names].map(([n, name]) => set(name, readBit(n))));
	}

	function write(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (e.op === 'set' && e.name === status && !e.local) {
			const list = writeStatus(e);
			return list.length === 1 ? list[0] : { op: 'seq', list };
		} else if (e.op === 'seq') {
			return { op: 'seq', list: e.list.flatMap(x => {
				const n = write(x);
				return n.op === 'seq' ? n.list : [n];
			}) };
		}
		return read(e);
	}

	return {
		registers: Object.keys(flags).map(name => ({ name, bits: 1 })),
		effect: write,
	};
}
