// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * RzIL bitvectors can have any width (i.e. the 4 bits of the PowerPC condition
 * registers, or 33 bits for a carry), but the C types cannot. This rewrites the
 * RzIL of an instruction using only the widths of the C types.
 *
 * A value of n bits is stored in the next C type, and its upper bits are always
 * zero: they are masked only after the operations which can set them.
 */

import Floats from './floats.js';
import Fold from './fold.js';

// 80 bits are used by the x87 floats, and are kept.
const TYPES = [1, 8, 16, 32, 64, 80, 128];

// width of the C type which can store the given bits (80 is only used for itself).
function storage(bits) {
	if (!bits || TYPES.includes(bits)) {
		return bits;
	}
	return TYPES.find(t => t !== 80 && t >= bits) || bits;
}

const isOdd = bits => storage(bits) !== bits;

const b0 = { op: 'b0' };
const ones = bits => (1n << BigInt(bits)) - 1n;
const bitv = (value, bits) => ({ op: 'bitv', bits, value });
const zext = (x, from, to) => (from === to ? x : { op: 'cast', bits: to, fill: b0, x });
// keeps only the lowest bits of a value stored in a wider type.
const keep = (x, bits) => (isOdd(bits) ? { op: 'logand', x, y: bitv(ones(bits), storage(bits)) } : x);

// sign extension of a value to the type which stores it.
function signExtend(x, bits) {
	if (!isOdd(bits)) {
		return x;
	}
	const sign = bitv(1n << BigInt(bits - 1), storage(bits));
	return { op: 'sub', x: { op: 'logxor', x, y: sign }, y: sign };
}

const BOOLEAN = ['b0', 'b1', 'inv', 'and', 'or', 'xor', 'eq', 'sle', 'ule', 'slt', 'ult', 'msb', 'lsb', 'is_zero',
	'is_finite', 'is_nan', 'is_inf', 'is_fzero', 'is_fneg', 'is_fpos', 'forder', 'frequal', 'fexcept', 'fcmp'];

export default class Widths {
	/**
	 * @param {Object} context - rizin.il_context(); the registers get the width of their C type.
	 */
	constructor(context) {
		this.regs = new Map(context.regs.map(r => [r.name, r.bits]));
		this.locals = new Map();
		this.lets = new Map();
		context.regs.forEach(r => {
			r.bits = storage(r.bits);
		});
	}

	/**
	 * Rewrites the RzIL of an instruction; returns a new object.
	 */
	apply(il) {
		this.locals = new Map();
		return il ? this.effect(il) : il;
	}

	effect(e) {
		if (!e || typeof e !== 'object') {
			return e;
		}
		switch (e.op) {
			case 'seq':
				return Object.assign({}, e, { list: e.list.map(x => this.effect(x)) });
			case 'set': {
				const [x, bits] = this.pure(e.x);
				if (e.local || !this.regs.has(e.name)) {
					this.locals.set(e.name, bits);
				}
				return Object.assign({}, e, { x });
			}
			case 'storew': {
				const [value, bits] = this.pure(e.value);
				// the width of the value is the one of the store.
				return Object.assign({}, e, { key: this.pure(e.key)[0], value: isOdd(bits) ? { op: 'cast', bits, fill: b0, x: value } : value });
			}
			default: {
				const n = Object.assign({}, e);
				['cond', 'dst', 'key', 'value'].filter(k => n[k]).forEach(k => {
					n[k] = this.pure(n[k])[0];
				});
				['t', 'f', 'data', 'ctrl', 'body'].filter(k => n[k]).forEach(k => {
					n[k] = this.effect(n[k]);
				});
				return n;
			}
		}
	}

	/**
	 * Rewrites an expression; returns [expression, bits], where bits is the
	 * original width (the new one is storage (bits)) or 0 when unknown.
	 */
	pure(e) {
		switch (e.op) {
			case 'var': {
				const known = e.kind === 'let' ? this.lets.get(e.name) : this.locals.has(e.name) ? this.locals.get(e.name) : this.regs.get(e.name);
				return known ? [Object.assign({}, e, { bits: storage(known) }), known] : [e, 0];
			}
			case 'bitv':
				return [bitv(e.value, storage(e.bits)), e.bits];
			case 'load':
				return [Object.assign({}, e, { key: this.pure(e.key)[0] }), 8];
			case 'loadw':
				return [zext(Object.assign({}, e, { key: this.pure(e.key)[0] }), e.bits, storage(e.bits)), e.bits];
			case 'let':
				return this.bind(e);
			case 'cast':
				return this.cast(e);
			case 'append':
				return this.append(e);
			case 'shiftl':
			case 'shiftr':
				return this.shift(e);
			case 'msb':
				return [this.msb(e), 1];
			default:
				return this.operation(e);
		}
	}

	bind(e) {
		const [x, bits] = this.pure(e.x);
		const old = this.lets.get(e.name);
		this.lets.set(e.name, bits);
		const [body, width] = this.pure(e.body);
		this.lets.set(e.name, old);
		return [Object.assign({}, e, { x, body }), width];
	}

	// true when the fill bit is the sign of the value.
	isSigned(e) {
		return !!e.fill && e.fill.op === 'msb' && Fold.equal(e.fill.x, e.x);
	}

	cast(e) {
		const [x, from] = this.pure(e.x);
		const bits = e.bits;
		const fill = e.fill ? this.pure(e.fill)[0] : b0;
		if (!from) {
			return [keep({ op: 'cast', bits: storage(bits), fill, x }, bits), bits];
		} else if (from === bits) {
			return [x, bits];
		} else if (bits === 1) {
			// (bool)x is x != 0 in C
			return [{ op: 'lsb', x }, 1];
		} else if (from > bits) {
			return [keep(zext(x, storage(from), storage(bits)), bits), bits];
		}
		const value = zext(x, storage(from), storage(bits));
		if (fill.op === 'b0') {
			return [value, bits];
		} else if (this.isSigned(e) && from > 1) {
			const signed = signExtend(x, from);
			const wide = storage(from) === storage(bits) ? signed : { op: 'cast', bits: storage(bits), fill: { op: 'msb', x: signed }, x: signed };
			return [keep(wide, bits), bits];
		}
		const high = bitv(ones(bits) & ~ones(from), storage(bits));
		return [{ op: 'logor', x: value, y: { op: 'ite', cond: fill, x: high, y: bitv(0n, storage(bits)) } }, bits];
	}

	append(e) {
		const [x, high] = this.pure(e.x);
		const [y, low] = this.pure(e.y);
		const bits = high && low ? high + low : 0;
		if (!bits || (!isOdd(high) && !isOdd(low) && !isOdd(bits))) {
			return [Object.assign({}, e, { x, y }), bits];
		}
		const type = storage(bits);
		const shifted = { op: 'shiftl', fill: b0, x: zext(x, storage(high), type), y: bitv(BigInt(low), 8) };
		return [{ op: 'logor', x: shifted, y: zext(y, storage(low), type) }, bits];
	}

	shift(e) {
		const [x, bits] = this.pure(e.x);
		const y = this.pure(e.y)[0];
		const fill = e.fill ? this.pure(e.fill)[0] : b0;
		if (!isOdd(bits)) {
			return [Object.assign({}, e, { x, y, fill }), bits];
		}
		const zeros = { op: e.op, fill: b0, x, y };
		if (fill.op === 'b0') {
			return [e.op === 'shiftl' ? keep(zeros, bits) : zeros, bits];
		} else if (e.op === 'shiftr' && this.isSigned(e)) {
			const signed = signExtend(x, bits);
			return [keep({ op: 'shiftr', fill: { op: 'msb', x: signed }, x: signed, y }, bits), bits];
		}
		// filled with ones: ~(~x >> y)
		const not = v => keep({ op: 'lognot', x: v }, bits);
		return [{ op: 'ite', cond: fill, x: not({ op: e.op, fill: b0, x: not(x), y }), y: keep(zeros, bits) }, bits];
	}

	msb(e) {
		const carry = this.carry(e.x);
		if (carry) {
			return carry;
		}
		const [x, bits] = this.pure(e.x);
		if (bits === 1) {
			return x;
		} else if (!isOdd(bits)) {
			return Object.assign({}, e, { x });
		}
		return { op: 'inv', x: { op: 'is_zero', x: { op: 'logand', x, y: bitv(1n << BigInt(bits - 1), storage(bits)) } } };
	}

	/**
	 * Carry of an addition, computed with an additional bit (n):
	 *   msb ((n)a + (n)b)               => a + b < a
	 *   msb ((n)a + (n)b + (c ? 1 : 0)) => c ? a + b + 1 <= a : a + b < a
	 * The smaller types are promoted to int by C, so they are not changed.
	 */
	carry(e) {
		if (e.op !== 'add') {
			return null;
		}
		const isOne = x => x.op === 'ite' && x.x.op === 'bitv' && x.x.value === 1n && x.y.op === 'bitv' && x.y.value === 0n;
		const [sum, carry] = e.x.op === 'add' && isOne(e.y) ? [e.x, e.y] : [e, null];
		const operand = x => {
			if (x.op !== 'cast' || !x.fill || x.fill.op !== 'b0') {
				return null;
			}
			const [value, bits] = this.pure(x.x);
			return x.bits === bits + 1 && bits >= 32 && !isOdd(bits) ? { value, bits } : null;
		};
		const a = operand(sum.x);
		const b = operand(sum.y);
		if (!a || !b || a.bits !== b.bits) {
			return null;
		}
		const result = { op: 'add', x: a.value, y: b.value };
		const without = { op: 'ult', x: result, y: a.value };
		if (!carry) {
			return without;
		}
		const next = { op: 'add', x: result, y: bitv(1n, a.bits) };
		return { op: 'ite', cond: this.pure(carry.cond)[0], x: { op: 'ule', x: next, y: a.value }, y: without };
	}

	operation(e) {
		const n = Object.assign({}, e);
		const widths = {};
		Object.keys(e).forEach(k => {
			if (e[k] && typeof e[k] === 'object') {
				[n[k], widths[k]] = this.pure(e[k]);
			}
		});
		const bits = widths.x || widths.y || 0;
		if (['sdiv', 'smod', 'sle', 'slt'].includes(e.op) && isOdd(bits)) {
			n.x = signExtend(n.x, bits);
			n.y = signExtend(n.y, bits);
		}
		if (BOOLEAN.includes(e.op)) {
			return [n, 1];
		} else if (e.op === 'float' || e.op === 'fconvert' || e.op === 'fcast_float' || e.op === 'fcast_sfloat') {
			return [n, Floats.bitsOf(n) || 0];
		} else if (e.op === 'fbits') {
			return [n, widths.x || 0];
		} else if (e.op === 'fcast_int' || e.op === 'fcast_sint') {
			return [zext(n, e.bits, storage(e.bits)), e.bits];
		} else if (['add', 'sub', 'mul', 'neg', 'lognot', 'sdiv', 'smod'].includes(e.op)) {
			return [keep(n, bits), bits];
		}
		return [n, bits];
	}
}
