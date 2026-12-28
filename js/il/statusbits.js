// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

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
 * @param {string} status - name of the status register
 * @param {Object} flags - { name of the flag: its bit }
 * @param {number} width - bits of the status register
 * @returns {Object} { registers, effect, entry } for the rules of the architecture
 */
export default function statusBits(h, status, flags, width = 32) {
	const WIDTH = BigInt(width);
	const ALL = (1n << WIDTH) - 1n;
	const names = new Map(Object.entries(flags).map(([name, bit]) => [BigInt(bit), name]));
	const FLAGS_MASK = [...names.keys()].reduce((mask, bit) => mask | (1n << bit), 0n);

	const number = value => h.bitv(value, width);
	const isStatus = e => !!e && e.op === 'var' && e.name === status;
	const isNumber = (e, value) => !!e && e.op === 'bitv' && (value === undefined || e.value === value);
	const flag = name => ({ op: 'var', name, kind: 'global', bits: 1 });
	const toNumber = cond => ({ op: 'ite', cond, x: number(1n), y: number(0n) });
	const set = (name, x) => ({ op: 'set', name, local: false, x });

	// (status >> n) & mask
	const FIELD_READ = { op: 'logand', x: { op: 'shiftr', x: { op: 'var', name: status }, y: { op: 'bitv', value: '$n' }, fill: NONE }, y: { op: 'bitv', value: '$mask' } };
	const NOT_ZERO = h.inv(h.isZero('$x'));

	const readBit = n => h.inv(h.isZero({ op: 'logand', x: { op: 'shiftr', x: { op: 'var', name: status, kind: 'global', bits: width }, y: number(n), fill: NONE }, y: number(1n) }));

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
		if (e.op === 'let' && isStatus(e.x)) {
			// a copy of the register
			return read(h.bind(e.body, e.name, e.x));
		}
		if (e.op === 'lsb' && h.reads(e.x).includes(status)) {
			// lsb (status >> n)
			const bit = bitOf(e.x, 0n);
			if (bit && (bit.value !== undefined || isFlag(bit))) {
				return condition(bit);
			}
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
		if (o && (o.n >= WIDTH || !((o.mask << o.n) & FLAGS_MASK))) {
			// only the other bits
			return e;
		} else if (isStatus(e)) {
			return whole();
		} else if (e.op === 'is_zero' && h.reads(e.x).includes(status)) {
			// status & (1 << n)
			const bits = bitsOf(e.x, exprWidth(e.x)).filter(b => !b || b.value !== 0n);
			if (bits.length === 1 && bits[0] && isFlag(bits[0])) {
				return h.inv(condition(bits[0]));
			}
		} else if (e.op === 'logand' && h.reads(e).includes(status) && bitsOf(e, exprWidth(e)).every(b => b && b.cond === undefined && !isFlag(b))) {
			return e;
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : write(e[k]);
		});
		return n;
	}

	/**
	 * What the bit n of an expression is: { value } for a constant, { bit } for a bit of
	 * the status register, { cond } for a condition, or null when it is something else.
	 */
	function bitOf(e, n) {
		if (isStatus(e)) {
			return n < WIDTH ? { bit: n } : { value: 0n };
		}
		switch (e.op) {
			case 'bitv':
				return { value: (e.value >> n) & 1n };
			case 'lognot':
				if (e.x.op !== 'bitv') {
					return null;
				}
				return n < BigInt(e.x.bits) ? { value: ((e.x.value >> n) & 1n) ^ 1n } : { value: 0n };
			case 'cast':
				if (n >= BigInt(e.bits)) {
					return { value: 0n };
				}
				return e.fill && e.fill.op !== 'b0' ? null : bitOf(e.x, n);
			case 'shiftl':
				if (e.y.op !== 'bitv') {
					return null;
				}
				if (n < e.y.value) {
					if (!e.fill || e.fill.op === 'b0') {
						return { value: 0n };
					}
					return e.fill.op === 'b1' ? { value: 1n } : { cond: e.fill };
				}
				return bitOf(e.x, n - e.y.value);
			case 'shiftr':
				return e.y.op === 'bitv' && (!e.fill || e.fill.op === 'b0') ? bitOf(e.x, n + e.y.value) : null;
			case 'logand':
			case 'logor': {
				// the constant which decides the result, the other one leaves the bit as it is
				const absorbing = e.op === 'logand' ? 0n : 1n;
				const x = bitOf(e.x, n);
				const y = bitOf(e.y, n);
				if ((x && x.value === absorbing) || (y && y.value === absorbing)) {
					return { value: absorbing };
				} else if (x && y && (x.value !== undefined || y.value !== undefined)) {
					return x.value !== undefined ? y : x;
				}
				// two conditions for the same bit (i.e. a flag set twice: c |= src == 0)
				const cx = x && asCondition(x);
				const cy = y && asCondition(y);
				if (cx && cy) {
					return { cond: e.op === 'logand' ? h.and(cx, cy) : h.or(cx, cy) };
				}
				// x & 1
				return n === 0n && isNumber(e.y, 1n) && e.op === 'logand' ? { cond: h.inv(h.isZero(e)) } : null;
			}
			case 'ite': {
				const x = bitOf(e.x, n);
				const y = bitOf(e.y, n);
				if (x && y && x.bit !== undefined && x.bit === y.bit) {
					// not changed by both
					return x;
				} else if (x && y && x.cond !== undefined && y.cond !== undefined && h.equal(x.cond, y.cond)) {
					// set to the same condition by both
					return x;
				} else if (!x || !y || x.value === undefined || y.value === undefined) {
					return null;
				} else if (x.value === y.value) {
					return x;
				}
				return { cond: x.value ? e.cond : h.inv(e.cond) };
			}
			default:
				return null;
		}
	}

	function exprWidth(e) {
		if (!e || typeof e !== 'object') {
			return width;
		}
		if (isStatus(e)) {
			return width;
		}
		switch (e.op) {
			case 'bitv':
			case 'cast':
			case 'loadw':
				return e.bits;
			case 'lognot':
			case 'shiftl':
			case 'shiftr':
				return exprWidth(e.x);
			case 'logand':
			case 'logor':
			case 'ite':
				return Math.max(exprWidth(e.x), exprWidth(e.y));
			default:
				return width;
		}
	}

	const bitsOf = (e, len = width) => Array.from({ length: Math.max(width, len) }, (_, n) => bitOf(e, BigInt(n)));
	const isFlag = b => b.bit !== undefined && names.has(b.bit);
	// the condition of a bit which is a condition or a flag, otherwise null
	const asCondition = b => (b.cond !== undefined ? b.cond : isFlag(b) ? flag(names.get(b.bit)) : null);

	// the condition of a bit returned by bitOf
	function condition(b) {
		if (b.value !== undefined) {
			return b.value ? ONE : NONE;
		}
		return isFlag(b) ? flag(names.get(b.bit)) : read(b.cond);
	}

	// the flags changed by an expression: Map of bit => condition, or null when it changes also the other bits
	function changes(e) {
		const bits = bitsOf(e);
		const isKnown = (b, i) => {
			const n = BigInt(i);
			return names.has(n) ? !!b && (b.bit === undefined || isFlag(b)) : !!b && b.bit === n;
		};
		if (!bits.every(isKnown)) {
			return null;
		}
		return new Map([...names.keys()].filter(n => bits[n].bit !== n).map(n => [n, condition(bits[n])]));
	}

	// true when an expression changes only the other bits: status | 0xf0, (status & mask) | x, ...
	const keepsFlags = e => [...names.keys()].every(n => {
		const b = bitOf(e, n);
		return !!b && b.bit === n;
	});

	// the value of a write which keeps the flags: the status register is used as it is (its
	// flags are not read, they are not changed), the rest is read.
	function keepStatus(e) {
		if (isStatus(e)) {
			return e;
		} else if (e.op === 'logand' || e.op === 'logor') {
			return Object.assign({}, e, { x: keepStatus(e.x), y: keepStatus(e.y) });
		} else if (e.op === 'ite') {
			return Object.assign({}, e, { cond: read(e.cond), x: keepStatus(e.x), y: keepStatus(e.y) });
		}
		return read(e);
	}

	// sets the flags; the ones which need the old value of another flag are computed before.
	function assign(list) {
		const isOverwritten = ({ cond }, i) => {
			const used = h.reads(cond);
			return list.slice(0, i).some(x => used.includes(x.name));
		};
		const saved = list.filter(isOverwritten);
		return saved.map(x => ({ op: 'set', name: 'new_' + x.name, local: true, x: x.cond }))
			.concat(list.map(x => set(x.name, saved.includes(x) ? { op: 'var', name: 'new_' + x.name, kind: 'local', bits: 1 } : x.cond)));
	}

	// status = ... => the list of the effects which set the flags and the other bits
	function writeStatus(e) {
		if (keepsFlags(e.x)) {
			return [set(status, keepStatus(e.x))];
		}
		const bits = changes(e.x);
		if (bits) {
			return assign([...bits].map(([n, cond]) => ({ name: names.get(n), cond })));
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
		// the flags which a function receives are the bits of the register it receives
		entry: { status, values: [...names].map(([n, name]) => ({ name, x: readBit(n) })) },
	};
}
