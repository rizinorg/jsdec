// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Constant folding of RzIL expressions (bitvectors only); the objects are
 * rebuilt, the input is never modified.
 */

function mask(bits) {
	return (1n << BigInt(bits)) - 1n;
}

function bitv(value, bits) {
	return { op: 'bitv', bits, value: value & mask(bits) };
}

function bool(value) {
	return { op: value ? 'b1' : 'b0' };
}

function signed(value, bits) {
	return BigInt.asIntN(bits, value);
}

const isConst = e => e && e.op === 'bitv';
const isBool = e => e && (e.op === 'b0' || e.op === 'b1');

const BINARY = {
	add: (x, y) => x + y,
	sub: (x, y) => x - y,
	mul: (x, y) => x * y,
	logand: (x, y) => x & y,
	logor: (x, y) => x | y,
	logxor: (x, y) => x ^ y,
};

const COMPARE = {
	eq: (x, y) => x === y,
	ule: (x, y) => x <= y,
	sle: (x, y, bits) => signed(x, bits) <= signed(y, bits),
};

const PURE_KEYS = ['x', 'y', 'z', 'cond', 'fill', 'key', 'body', 'rmode'];
const EFFECT_KEYS = ['t', 'f', 'data', 'ctrl'];

/**
 * Folds a pure expression.
 */
function pure(e) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	const n = Object.assign({}, e);
	PURE_KEYS.forEach(k => {
		if (n[k] && typeof n[k] === 'object') {
			n[k] = pure(n[k]);
		}
	});
	const { x, y } = n;
	if (BINARY[n.op] && isConst(x) && isConst(y)) {
		return bitv(BINARY[n.op](x.value, y.value), x.bits);
	}
	if (COMPARE[n.op] && isConst(x) && isConst(y)) {
		return bool(COMPARE[n.op](x.value, y.value, x.bits));
	}
	switch (n.op) {
		case 'neg':
			return isConst(x) ? bitv(-x.value, x.bits) : n;
		case 'lognot':
			return isConst(x) ? bitv(~x.value, x.bits) : n;
		case 'is_zero':
			return isConst(x) ? bool(x.value === 0n) : n;
		case 'msb':
			return isConst(x) ? bool((x.value >> BigInt(x.bits - 1)) & 1n) : n;
		case 'lsb':
			return isConst(x) ? bool(x.value & 1n) : n;
		case 'inv':
			if (x && x.op === 'inv') {
				return x.x;
			}
			return isBool(x) ? bool(x.op === 'b0') : n;
		case 'and':
			if (isBool(x) || isBool(y)) {
				const [c, o] = isBool(x) ? [x, y] : [y, x];
				return c.op === 'b1' ? o : c;
			}
			return n;
		case 'or':
			if (isBool(x) || isBool(y)) {
				const [c, o] = isBool(x) ? [x, y] : [y, x];
				return c.op === 'b0' ? o : c;
			}
			return n;
		case 'xor':
			if (isBool(x) || isBool(y)) {
				const [c, o] = isBool(x) ? [x, y] : [y, x];
				return c.op === 'b0' ? o : pure({ op: 'inv', x: o });
			}
			return n;
		case 'ite':
			if (isBool(n.cond)) {
				return n.cond.op === 'b1' ? x : y;
			}
			if (isBool(x) && isBool(y) && x.op !== y.op) {
				// c ? true : false => c
				return x.op === 'b1' ? n.cond : pure({ op: 'inv', x: n.cond });
			}
			return n;
		case 'cast':
			if (!isConst(x) || !isBool(n.fill)) {
				return n;
			}
			if (n.bits <= x.bits || n.fill.op === 'b0') {
				return bitv(x.value, n.bits);
			}
			// sign/one extension
			return bitv(x.value | (mask(n.bits) & ~mask(x.bits)), n.bits);
		case 'shiftl':
			return isConst(x) && isConst(y) && n.fill && n.fill.op === 'b0' ? bitv(x.value << y.value, x.bits) : n;
		case 'shiftr':
			return isConst(x) && isConst(y) && n.fill && n.fill.op === 'b0' ? bitv(x.value >> y.value, x.bits) : n;
		default:
			return n;
	}
}

/**
 * Folds every expression of an effect.
 */
function effect(e) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	const n = Object.assign({}, e);
	PURE_KEYS.forEach(k => {
		if (n[k] && typeof n[k] === 'object') {
			n[k] = pure(n[k]);
		}
	});
	['dst', 'value'].forEach(k => {
		if (n[k]) {
			n[k] = pure(n[k]);
		}
	});
	EFFECT_KEYS.forEach(k => {
		if (n[k]) {
			n[k] = effect(n[k]);
		}
	});
	if (n.op === 'repeat') {
		n.body = effect(e.body);
	}
	if (n.op === 'seq') {
		n.list = e.list.map(effect);
	}
	return n;
}

export default { pure, effect };
