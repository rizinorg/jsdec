// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Constant folding of RzIL expressions (see floats.js for the floats); the objects
 * are rebuilt, the input is never modified.
 */

import Floats from './floats.js';

const masks = new Map();

function mask(bits) {
	let value = masks.get(bits);
	if (value === undefined) {
		value = (1n << BigInt(bits)) - 1n;
		masks.set(bits, value);
	}
	return value;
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

// width in bits of an expression, when it is known.
function width(e) {
	switch (e.op) {
		case 'var':
		case 'bitv':
		case 'cast':
		case 'loadw':
			return e.bits;
		case 'load':
			return 8;
		default:
			return undefined;
	}
}

// operations with the width of their first operand
const SAME_WIDTH = new Set(['add', 'sub', 'mul', 'div', 'sdiv', 'mod', 'smod', 'logand', 'logor', 'logxor', 'shiftl', 'shiftr', 'neg', 'lognot']);

// as width(), but also looks into the operations.
function deepWidth(e) {
	if (!e) {
		return undefined;
	} else if (e.op === 'ite') {
		return deepWidth(e.x) || deepWidth(e.y);
	} else if (BOOLEAN_OPS.has(e.op)) {
		return 1;
	} else if (e.op === 'fbits') {
		return Floats.bitsOf(e.x);
	}
	return SAME_WIDTH.has(e.op) ? deepWidth(e.x) : width(e);
}

// structural equality of two expressions.
function equal(a, b) {
	if (a === b) {
		return true;
	}
	if (!a || !b || typeof a !== 'object' || typeof b !== 'object') {
		return false;
	}
	const ka = Object.keys(a);
	return ka.length === Object.keys(b).length && ka.every(k => equal(a[k], b[k]));
}
const isBool = e => e && (e.op === 'b0' || e.op === 'b1');

const BINARY = {
	add: (x, y) => x + y,
	sub: (x, y) => x - y,
	mul: (x, y) => x * y,
	logand: (x, y) => x & y,
	logor: (x, y) => x | y,
	logxor: (x, y) => x ^ y,
};

// the division by zero is never folded.
const DIVISION = {
	div: (x, y) => x / y,
	mod: (x, y) => x % y,
};

/*
 * ult and slt are not RzIL ops: they are added by the condition recovery
 * (x < y unsigned and signed).
 */
const COMPARE = {
	eq: (x, y) => x === y,
	ule: (x, y) => x <= y,
	sle: (x, y, bits) => signed(x, bits) <= signed(y, bits),
	ult: (x, y) => x < y,
	slt: (x, y, bits) => signed(x, bits) < signed(y, bits),
};

// !(a <= b) => b < a, !(a < b) => b <= a
const NEGATED = { ule: 'ult', ult: 'ule', sle: 'slt', slt: 'sle' };

// a == b or b == a
function sameEq(e, a, b) {
	return e && e.op === 'eq' && ((equal(e.x, a) && equal(e.y, b)) || (equal(e.x, b) && equal(e.y, a)));
}

/**
 * Combines comparisons of the same operands:
 *   a <= b && a != b => a < b
 *   a < b || a == b  => a <= b
 */
function combine(n) {
	const mapped = combineCompare({ op: n.op, x: asCompare(n.x), y: asCompare(n.y) });
	return mapped || combineCompare(n);
}

// c and !c
const isOpposite = (a, b) => (!!a && a.op === 'inv' && equal(a.x, b)) || (!!b && b.op === 'inv' && equal(b.x, a));

// msb (x) => x <s 0, x == 0 (is_zero), when the width of x is known.
function asCompare(e) {
	if (!e) {
		return e;
	}
	if (e.op === 'inv') {
		const inner = asCompare(e.x);
		return inner === e.x ? e : pure({ op: 'inv', x: inner });
	}
	const bits = e.x ? width(e.x) : undefined;
	if (!bits || isConst(e.x)) {
		return e;
	}
	if (e.op === 'msb') {
		return { op: 'slt', x: e.x, y: bitv(0n, bits) };
	} else if (e.op === 'is_zero') {
		return { op: 'eq', x: e.x, y: bitv(0n, bits) };
	}
	return e;
}

function combineCompare(n) {
	const [x, y] = [n.x, n.y];
	for (const [cmp, other] of [[x, y], [y, x]]) {
		if (!cmp || !other) {
			continue;
		}
		if (n.op === 'and' && (cmp.op === 'ule' || cmp.op === 'sle') && other.op === 'inv' && sameEq(other.x, cmp.x, cmp.y)) {
			return { op: cmp.op === 'ule' ? 'ult' : 'slt', x: cmp.x, y: cmp.y, mirror: cmp.mirror };
		}
		if (n.op === 'or' && (cmp.op === 'ult' || cmp.op === 'slt') && sameEq(other, cmp.x, cmp.y)) {
			return { op: cmp.op === 'ult' ? 'ule' : 'sle', x: cmp.x, y: cmp.y, mirror: cmp.mirror };
		}
		if (n.op === 'or' && (cmp.op === 'ult' || cmp.op === 'slt') && other.op === (cmp.op === 'ult' ? 'ule' : 'sle') && equal(cmp.x, other.x) && equal(cmp.y, other.y)) {
			// a < b || a <= b => a <= b
			return other;
		}
		if (n.op === 'or' && (cmp.op === 'ult' || cmp.op === 'slt') && other.op === cmp.op && equal(cmp.x, other.y) && equal(cmp.y, other.x)) {
			// a < b || b < a => a != b
			return pure({ op: 'inv', x: { op: 'eq', x: cmp.x, y: cmp.y } });
		}
	}
	return null;
}

// x ^ (y ^ x) => y, also for xor of booleans.
function cancel(n) {
	const xor = n.op;
	for (const [a, b] of [[n.x, n.y], [n.y, n.x]]) {
		if (b && b.op === xor) {
			if (equal(a, b.x)) {
				return b.y;
			} else if (equal(a, b.y)) {
				return b.x;
			}
		}
	}
	return null;
}

// number of uses of a let bound variable.
function uses(e, name) {
	if (!e || typeof e !== 'object') {
		return 0;
	}
	if (e.op === 'var' && e.kind === 'let' && e.name === name) {
		return 1;
	}
	let count = 0;
	for (const k of Object.keys(e)) {
		if (k === 'fill' && e.op === 'cast' && e.fill && e.fill.op === 'msb' && equal(e.fill.x, e.x)) {
			// sign extension, cast(n, msb(v), v): printed as (intN_t)v, v counts once.
			continue;
		}
		if (k === 'op' || (e.op === 'let' && e.name === name && k === 'body')) {
			// the inner let shadows the name.
			continue;
		}
		count += uses(e[k], name);
	}
	return count;
}

// free let-bound variable names occurring in e.
function freeLets(e, bound = new Set(), out = new Set()) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (e.op === 'var' && e.kind === 'let') {
		if (!bound.has(e.name)) {
			out.add(e.name);
		}
		return out;
	}
	if (e.op === 'let') {
		freeLets(e.x, bound, out);
		const inner = new Set(bound);
		inner.add(e.name);
		freeLets(e.body, inner, out);
		return out;
	}
	for (const k of Object.keys(e)) {
		if (k !== 'op') {
			freeLets(e[k], bound, out);
		}
	}
	return out;
}

// true if substituting `name` inside `e` would place any var in `free` under a shadowing let.
function wouldCapture(e, name, free, shadowed = new Set()) {
	if (!e || typeof e !== 'object' || !free.size) {
		return false;
	}
	if (e.op === 'var' && e.kind === 'let' && e.name === name) {
		for (const f of free) {
			if (shadowed.has(f)) {
				return true;
			}
		}
		return false;
	}
	if (e.op === 'let') {
		if (wouldCapture(e.x, name, free, shadowed)) {
			return true;
		}
		if (e.name === name) {
			return false;
		}
		const next = new Set(shadowed);
		next.add(e.name);
		return wouldCapture(e.body, name, free, next);
	}
	for (const k of Object.keys(e)) {
		if (k !== 'op' && wouldCapture(e[k], name, free, shadowed)) {
			return true;
		}
	}
	return false;
}

// replaces the let bound variable with the value.
function bind(e, name, value) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (e.op === 'var' && e.kind === 'let' && e.name === name) {
		return value;
	}
	const n = {};
	for (const k of Object.keys(e)) {
		const shadowed = e.op === 'let' && e.name === name && k === 'body';
		n[k] = k === 'op' || shadowed ? e[k] : bind(e[k], name, value);
	}
	return n;
}

// ops which always produce a boolean
const BOOLEAN_OPS = new Set(['b0', 'b1', 'inv', 'and', 'or', 'xor', 'eq', 'sle', 'ule', 'slt', 'ult', 'msb', 'lsb', 'is_zero', 'ite', 'fcmp']);

const isValue = e => isConst(e) || isBool(e);
// a constant or an ite tree of constants.
const isValueTree = e => isValue(e) || (e && e.op === 'ite' && isValueTree(e.x) && isValueTree(e.y));
// operations which always return a boolean (both sides of an ite can be bitvectors).
const isCondition = e => !!e && e.op !== 'ite' && BOOLEAN_OPS.has(e.op);
const UNARY = ['inv', 'neg', 'lognot', 'is_zero', 'msb', 'lsb', 'cast'];

/**
 * op (c ? a : b, k) => c ? op (a, k) : op (b, k), only when both sides fold to constants.
 */
function distribute(n) {
	const ite = e => e && e.op === 'ite';
	let t = null;
	let f = null;
	let cond = null;
	if (UNARY.includes(n.op) && ite(n.x)) {
		cond = n.x.cond;
		t = pure(Object.assign({}, n, { x: n.x.x }));
		f = pure(Object.assign({}, n, { x: n.x.y }));
	} else if ((BINARY[n.op] || COMPARE[n.op]) && ite(n.x) && isValue(n.y)) {
		cond = n.x.cond;
		t = pure(Object.assign({}, n, { x: n.x.x }));
		f = pure(Object.assign({}, n, { x: n.x.y }));
	} else if ((BINARY[n.op] || COMPARE[n.op]) && ite(n.y) && isValue(n.x)) {
		cond = n.y.cond;
		t = pure(Object.assign({}, n, { y: n.y.x }));
		f = pure(Object.assign({}, n, { y: n.y.y }));
	} else {
		return null;
	}
	const booleans = (isBool(t) || isBool(f)) && BOOLEAN_OPS.has(t.op) && BOOLEAN_OPS.has(f.op);
	if (!(isValueTree(t) && isValueTree(f)) && !booleans) {
		return null;
	}
	return pure({ op: 'ite', cond, x: t, y: f });
}

const BITWISE = new Set(['logand', 'logor', 'logxor']);

/**
 * A half of a bitwise operation of a register pair with a constant, which changes each
 * half by itself (i.e. bset r4.0 of the C166, whose instructions use rl4 and rh4):
 * (k)(APPEND(high, low) op c) => low op (k)c and
 * (k)((APPEND(high, low) op c) >> width(low)) => high op (k)(c >> width(low)),
 * when k is the width of the half. Returns null otherwise.
 */
function halfOfPair(bits, x) {
	const isShifted = x.op === 'shiftr' && isConst(x.y) && (!x.fill || x.fill.op === 'b0');
	const e = isShifted ? x.x : x;
	if (!e || !BITWISE.has(e.op)) {
		return null;
	}
	const [pair, c] = e.x.op === 'append' && isConst(e.y) ? [e.x, e.y] : e.y.op === 'append' && isConst(e.x) ? [e.y, e.x] : [null, null];
	const low = pair ? deepWidth(pair.y) : 0;
	const high = pair ? deepWidth(pair.x) : 0;
	if (!pair || (isShifted ? high !== bits || x.y.value !== BigInt(low) : low !== bits)) {
		return null;
	}
	const value = isShifted ? c.value >> BigInt(low) : c.value;
	return pure({ op: e.op, x: isShifted ? pair.x : pair.y, y: bitv(value & mask(bits), bits) });
}

// x when the two values are its high and its low part: (uint8_t)(x >> 8), (uint8_t)x
function joinHalves(high, low) {
	const isCut = e => e.op === 'cast' && !!e.x && deepWidth(e.x) === 2 * e.bits;
	if (!isCut(high) || !isCut(low) || high.bits !== low.bits || high.x.op !== 'shiftr' || !isConst(high.x.y) || high.x.y.value !== BigInt(high.bits)) {
		return null;
	}
	return equal(high.x.x, low.x) ? low.x : null;
}

/**
 * Shift by a constant with a constant fill bit, when the value is constant or
 * completely shifted out (which is undefined in C).
 */
function shift(n) {
	const { x, y } = n;
	const bits = deepWidth(x);
	if (bits && isConst(y) && y.value === 1n && n.fill && n.fill.op === (n.op === 'shiftl' ? 'msb' : 'lsb') && equal(n.fill.x, x)) {
		// the bit shifted out goes to the other side: a rotate
		const zero = { op: 'b0' };
		const other = { op: n.op === 'shiftl' ? 'shiftr' : 'shiftl', fill: zero, x, y: bitv(BigInt(bits) - 1n, y.bits) };
		return bits > 1 && BigInt(bits) - 1n <= mask(y.bits) ? { op: 'logor', x: Object.assign({}, n, { fill: zero }), y: other } : n;
	}
	if (!bits || !isConst(y) || !isBool(n.fill)) {
		return n;
	}
	const ones = n.fill.op === 'b1';
	if (y.value >= BigInt(bits)) {
		return bitv(ones ? mask(bits) : 0n, bits);
	}
	const possible = !ones && n.op === 'shiftr' ? possibleBits(x) : null;
	if (possible !== null && possible >> y.value === 0n) {
		// all the bits which can be set are shifted out (i.e. (uint16_t)rl7 >> 8)
		return bitv(0n, bits);
	} else if (!isConst(x)) {
		return n;
	}
	// the bits shifted in
	const low = ones ? mask(y.value) : 0n;
	if (n.op === 'shiftl') {
		return bitv((x.value << y.value) | low, bits);
	}
	return bitv((x.value >> y.value) | (low << (BigInt(bits) - y.value)), bits);
}

// bits of the value which can be set, or null when the width is unknown.
function possibleBits(e) {
	const bits = deepWidth(e);
	if (!bits) {
		return null;
	}
	const all = mask(bits);
	const inner = x => {
		const value = possibleBits(x);
		return value === null ? all : value;
	};
	const zeros = !e.fill || e.fill.op === 'b0';
	switch (e.op) {
		case 'bitv':
			return e.value;
		case 'logand':
			return inner(e.x) & inner(e.y);
		case 'logor':
		case 'logxor':
			return (inner(e.x) | inner(e.y)) & all;
		case 'cast':
			return zeros ? inner(e.x) & all : all;
		case 'shiftl':
			return zeros && isConst(e.y) && e.y.value < BigInt(bits) ? (inner(e.x) << e.y.value) & all : all;
		case 'shiftr':
			return zeros && isConst(e.y) ? inner(e.x) >> e.y.value : all;
		case 'div':
		case 'mod':
			// not larger than the dividend (the division by zero is undefined in C)
			return mask(inner(e.x).toString(2).length);
		case 'add': {
			// not larger than the sum of the largest values, when it does not overflow
			const sum = inner(e.x) + inner(e.y);
			return sum <= all ? mask(sum.toString(2).length) : all;
		}
		default:
			return all;
	}
}

/**
 * x as base + k, with k constant, when x is an addition (or its zero extension, when the
 * addition does not overflow): { base, k }, otherwise null.
 */
function offsetOf(x) {
	if (x.op === 'add' && isConst(x.y)) {
		return { base: x.x, k: x.y.value };
	}
	if (!isZeroExtension(x) || x.x.op !== 'add' || !isConst(x.x.y)) {
		return null;
	}
	const inner = deepWidth(x.x);
	const max = possibleBits(x.x.x);
	if (!inner || max === null || max + x.x.y.value > mask(inner)) {
		return null;
	}
	return { base: pure({ op: 'cast', bits: x.bits, fill: { op: 'b0' }, x: x.x.x }), k: x.x.y.value };
}

/**
 * The bit tested by a condition: (x >> n) & 1 != 0, x & (1 << n) != 0 or, for the
 * highest one, x >> n != 0. Returns { x, bit } or null.
 */
function testedBit(cond) {
	if (!cond || cond.op !== 'inv' || !cond.x || cond.x.op !== 'is_zero') {
		return null;
	}
	const isShift = e => !!e && e.op === 'shiftr' && isConst(e.y) && (!e.fill || e.fill.op === 'b0');
	const e = cond.x.x;
	if (isShift(e)) {
		const bits = deepWidth(e.x);
		return bits && e.y.value === BigInt(bits) - 1n ? { x: e.x, bit: e.y.value } : null;
	}
	if (!e || e.op !== 'logand' || !isConst(e.y)) {
		return null;
	}
	const value = e.y.value;
	if (value === 1n && isShift(e.x)) {
		return { x: e.x.x, bit: e.x.y.value };
	}
	// a single bit
	return value > 0n && (value & (value - 1n)) === 0n ? { x: e.x, bit: BigInt(value.toString(2).length - 1) } : null;
}

/**
 * The bits of a value which are kept in their place: x & mask, or a copied bit
 * ((x >> n) & 1 ? 1 : 0) << n. Returns { x, mask } or null.
 */
function fieldOf(e) {
	if (e.op === 'logand' && isConst(e.y)) {
		return { x: e.x, mask: e.y.value };
	}
	const isShifted = e.op === 'shiftl' && isConst(e.y) && (!e.fill || e.fill.op === 'b0');
	const value = isShifted ? e.x : e;
	if (value.op !== 'ite' || !isConst(value.x) || value.x.value !== 1n || !isConst(value.y) || value.y.value !== 0n) {
		return null;
	}
	const tested = testedBit(value.cond);
	if (!tested || tested.bit !== (isShifted ? e.y.value : 0n) || deepWidth(tested.x) !== value.x.bits || tested.bit >= BigInt(value.x.bits)) {
		return null;
	}
	return { x: tested.x, mask: 1n << tested.bit };
}

/**
 * Joins the operands of a chain of ors which are parts of the same value, and the constants:
 *   (x & 0xf0) | ((x & 1) != 0 ? 1 : 0) | 4 | 8 => (x & 0xf1) | 0xc
 * Returns null when there is nothing to join.
 */
function joinFields(n) {
	const operands = e => (e.op === 'logor' ? operands(e.x).concat(operands(e.y)) : [e]);
	const list = operands(n);
	const bits = deepWidth(n);
	if (!bits) {
		return null;
	}
	const joined = [];
	let constant = null;
	let changed = false;
	for (const e of list) {
		if (isConst(e)) {
			changed = changed || !!constant;
			constant = bitv((constant ? constant.value : 0n) | e.value, bits);
			continue;
		}
		const field = fieldOf(e);
		const other = field && joined.find(o => o.field && equal(o.field.x, field.x));
		if (other) {
			other.field.mask |= field.mask;
			other.e = { op: 'logand', x: field.x, y: bitv(other.field.mask, bits) };
			changed = true;
		} else {
			joined.push({ e, field });
		}
	}
	if (!changed) {
		return null;
	}
	return joined.map(o => pure(o.e)).concat(constant ? [constant] : []).reduce((x, y) => ({ op: 'logor', x, y }));
}

const isZeroExtension = e => !!e && e.op === 'cast' && (!e.fill || e.fill.op === 'b0') && deepWidth(e.x) >= 8 && deepWidth(e.x) < e.bits;

// operations which C evaluates without changing the value, also when the operands are promoted to int.
const PROMOTABLE = new Set(['var', 'load', 'loadw', 'logand', 'logor', 'logxor']);

/**
 * x & c: drops the operands of x which do not set any bit of c (i.e. half of a
 * rotate), the useless masks, and masks the value before its zero extension.
 */
function maskValue(n) {
	const { x, y } = n;
	if (y.value === 0n) {
		return bitv(0n, y.bits);
	}
	if (x.op === 'logand' && isConst(x.y) && x.y.bits === y.bits) {
		return pure({ op: 'logand', x: x.x, y: bitv(x.y.value & y.value, y.bits) });
	}
	if (x.op === 'logor' || x.op === 'logxor') {
		for (const [drop, keep] of [[x.x, x.y], [x.y, x.x]]) {
			const bits = possibleBits(drop);
			if (bits !== null && (bits & y.value) === 0n) {
				return pure({ op: 'logand', x: keep, y });
			}
		}
	}
	if (x.op === 'logor' && isConst(x.y) && x.x.op === 'logand' && isConst(x.x.y)) {
		// ((v & m) | c) & k => (v & (m & k)) | (c & k)
		return pure({ op: 'logor', x: pure({ op: 'logand', x: x.x, y }), y: bitv(x.y.value & y.value, y.bits) });
	}
	if (isZeroExtension(x)) {
		const bits = deepWidth(x.x);
		return pure({ op: 'cast', bits: x.bits, fill: { op: 'b0' }, x: pure({ op: 'logand', x: x.x, y: bitv(y.value, bits) }) });
	}
	const low = x.op === 'append' ? deepWidth(x.y) : 0;
	if (low && y.value <= mask(low)) {
		// APPEND(high, low) & c => (k)low & c, when c has only bits of the low part
		return pure({ op: 'logand', x: pure({ op: 'cast', bits: y.bits, fill: { op: 'b0' }, x: x.y }), y });
	}
	const bits = possibleBits(x);
	if (bits !== null && (bits & ~y.value) === 0n) {
		return x;
	}
	return null;
}

/**
 * (uintN_t)(x op y) => (uintN_t)x op (uintN_t)y, when the operands are constants
 * or casts. C promotes the small integers to int, so the operations with a carry
 * are changed only when the result has at least 32 bits.
 */
const isNarrowable = (e, ops) => isConst(e) || (!!e && (e.op === 'cast' || (ops.includes(e.op) && isNarrowable(e.x, ops) && isNarrowable(e.y, ops))));

function narrow(n) {
	const x = n.x;
	if (x && ['div', 'mod', 'sdiv', 'smod'].includes(x.op) && n.bits >= 32 && deepWidth(x) > n.bits) {
		return narrowDivision(n);
	}
	if (x && (x.op === 'logor' || x.op === 'logxor') && deepWidth(x) > n.bits) {
		// (uint8_t)((a & 0xffffff00) | b) => (uint8_t)b: a write to the lower part of a register
		for (const [drop, keep] of [[x.x, x.y], [x.y, x.x]]) {
			const bits = possibleBits(drop);
			if (bits !== null && (bits & mask(n.bits)) === 0n) {
				return pure({ op: 'cast', bits: n.bits, fill: { op: 'b0' }, x: keep });
			}
		}
	}
	const ops = n.bits >= 32 ? ['logand', 'logor', 'logxor', 'add', 'sub', 'mul'] : ['logand', 'logor', 'logxor'];
	if (n.bits < 8 || !x || !ops.includes(x.op) || !isNarrowable(x, ops) || !(deepWidth(x) > n.bits)) {
		return null;
	}
	const side = e => pure({ op: 'cast', bits: n.bits, fill: { op: 'b0' }, x: e });
	return pure({ op: x.op, x: side(x.x), y: side(x.y) });
}

// signed extension of a value: cast (msb (x), x)
const isSignExtension = e => !!e && e.op === 'cast' && !!e.fill && e.fill.op === 'msb' && equal(e.fill.x, e.x) && deepWidth(e.x) < e.bits;

/**
 * (uint32_t)((uint64_t)a / (uint64_t)b) => a / b, when the operands are extended
 * from the size of the result (or smaller); the same for the signed operations,
 * where the only quotient which does not fit (INT_MIN / -1) is undefined in C.
 */
function narrowDivision(n) {
	const x = n.x;
	const isSigned = x.op === 'sdiv' || x.op === 'smod';
	const fits = (e, bits) => {
		if (isConst(e)) {
			return isSigned ? signed(e.value, e.bits) === signed(e.value & mask(bits), bits) : e.value <= mask(bits);
		}
		return (isSigned ? isSignExtension(e) : isZeroExtension(e)) && deepWidth(e.x) <= bits;
	};
	// the smallest type which holds the operands
	const bits = [32, 64].find(w => w >= n.bits && w < deepWidth(x) && fits(x.x, w) && fits(x.y, w));
	if (!bits) {
		return null;
	}
	const side = e => pure({ op: 'cast', bits, fill: e.fill || { op: 'b0' }, x: isConst(e) ? e : e.x });
	return pure({ op: 'cast', bits: n.bits, fill: n.fill, x: { op: x.op, x: side(x.x), y: side(x.y) } });
}

/**
 * The signed values which an expression can have, when they are less than the ones of its
 * type: { min, max } or null.
 */
function signedRange(e) {
	if (isConst(e)) {
		const value = signed(e.value, e.bits);
		return { min: value, max: value };
	} else if (isZeroExtension(e)) {
		return { min: 0n, max: mask(deepWidth(e.x)) };
	} else if (isSignExtension(e)) {
		const max = mask(deepWidth(e.x) - 1);
		return { min: -max - 1n, max };
	} else if (e.op === 'sdiv' && isSignExtension(e.x)) {
		// (-2^(k-1)) / -1 = +2^(k-1) is well-defined when widened beyond k bits.
		const r = signedRange(e.x);
		const bits = deepWidth(e.x);
		const lim = bits ? mask(bits - 1) : null;
		return r ? { min: r.min, max: lim !== null && -r.min <= lim ? -r.min : r.max } : null;
	} else if (e.op === 'smod') {
		// not larger than the dividend, with the same sign
		const x = signedRange(e.x);
		return x && { min: x.min < 0n ? x.min : 0n, max: x.max > 0n ? x.max : 0n };
	}
	return null;
}

/**
 * Comparison with a constant which is outside the values that the other side can have, i.e.
 * the limit of a division which cannot be reached: returns its constant result, or null.
 */
function compareRange(n) {
	const { x, y } = n;
	if (n.op === 'eq' || isConst(x) === isConst(y)) {
		return null;
	}
	const unsignedRange = e => {
		const max = isConst(e) ? e.value : possibleBits(e);
		return max === null ? null : { min: isConst(e) ? max : 0n, max };
	};
	const isSigned = n.op === 'sle' || n.op === 'slt';
	const [a, b] = [x, y].map(isSigned ? signedRange : unsignedRange);
	if (!a || !b) {
		return null;
	}
	if (n.op === 'ule' || n.op === 'sle') {
		return a.max <= b.min ? bool(true) : a.min > b.max ? bool(false) : null;
	}
	return a.max < b.min ? bool(true) : a.min >= b.max ? bool(false) : null;
}

// comparisons of zero extended values: they are never negative.
const UNSIGNED = { eq: 'eq', ule: 'ule', ult: 'ult', sle: 'ule', slt: 'ult' };

/**
 * Comparison of values (or constants) extended in the same way: the original
 * values are compared, because the sign extension keeps both the signed and the
 * unsigned order, and the zero extension the unsigned one:
 *   (int64_t)(int32_t)x == 2 => (uint32_t)x == 2
 *   (uint32_t)a != (uint32_t)b => a != b
 * Returns null when nothing can be removed.
 */
function compareNarrow(n) {
	return compareExtended(n, isSignExtension, n.op) || compareExtended(n, isZeroExtension, UNSIGNED[n.op]);
}

function compareExtended(n, isExtension, op) {
	const extended = [n.x, n.y].filter(isExtension);
	if (!extended.length) {
		return null;
	}
	const bits = deepWidth(extended[0].x);
	const fits = e => {
		if (isConst(e)) {
			return isExtension === isSignExtension ? signed(e.value, e.bits) === signed(e.value & mask(bits), bits) : e.value <= mask(bits);
		}
		// C promotes the operations on small integers to int, which keeps the carry.
		return isExtension(e) && deepWidth(e.x) === bits && (bits >= 32 || e.x.op === 'cast' || PROMOTABLE.has(e.x.op));
	};
	if (bits < 8 || !fits(n.x) || !fits(n.y)) {
		return null;
	}
	const side = e => (isConst(e) ? bitv(e.value, bits) : e.x);
	return pure(Object.assign({}, n, { op, x: side(n.x), y: side(n.y) }));
}

// reader of the constant memory: (address, bits) => BigInt or null
let memory = null;

function setMemory(reader) {
	memory = reader;
}

// operations on bitvectors
const BITVECTOR_OPS = new Set(['append', 'cast', 'add', 'sub', 'mul', 'div', 'sdiv', 'mod', 'smod', 'logand', 'logor', 'logxor', 'shiftl', 'shiftr', 'neg', 'lognot']);

const COMMUTATIVE = new Set(['add', 'mul', 'logand', 'logor', 'logxor']);

// operations where x op 0 is x
const ZERO_IDENTITY = new Set(['add', 'sub', 'logor', 'logxor', 'shiftl', 'shiftr']);

const PURE_KEYS = ['x', 'y', 'z', 'cond', 'fill', 'key', 'body', 'rmode'];
const EFFECT_KEYS = ['t', 'f', 'data', 'ctrl'];

/**
 * Folds a pure expression.
 */
function pure(e) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (e.op === 'bitv' || e.op === 'b0' || e.op === 'b1') {
		return e;
	}
	const n = Object.assign({}, e);
	if (n.op === 'var') {
		return n;
	}
	if (n.op === 'let' && !n.typed) {
		// the variable gets the width of its value, so the body can be folded.
		const bits = deepWidth(n.x);
		n.typed = true;
		n.body = bits ? bind(n.body, n.name, { op: 'var', kind: 'let', name: n.name, bits }) : n.body;
	}
	for (const k of PURE_KEYS) {
		if (n[k] && typeof n[k] === 'object') {
			n[k] = pure(n[k]);
		}
	}
	if (BITVECTOR_OPS.has(n.op)) {
		// a boolean constant used as a bitvector (i.e. c ? 1 : 0 folded to c) is a 1 bit constant.
		if (isBool(n.x)) {
			n.x = bitv(n.x.op === 'b1' ? 1n : 0n, 1);
		}
		if (isBool(n.y)) {
			n.y = bitv(n.y.op === 'b1' ? 1n : 0n, 1);
		}
	}
	if (COMMUTATIVE.has(n.op) && isConst(n.x) && n.y && !isConst(n.y)) {
		// the constants are on the right
		[n.x, n.y] = [n.y, n.x];
	}
	if (n.op === 'eq' && isConst(n.x) && n.y && !isConst(n.y)) {
		[n.x, n.y] = [n.y, n.x];
	}
	if ((n.op === 'shiftl' || n.op === 'shiftr') && n.y && n.y.op === 'cast') {
		// the type of the shift amount does not matter, when the cast does not change it.
		const amount = possibleBits(n.y.x);
		if (amount !== null && amount <= mask(n.y.bits) && (!n.y.fill || n.y.fill.op === 'b0')) {
			n.y = n.y.x;
		}
	}
	const { x, y } = n;
	const distributed = distribute(n);
	if (distributed) {
		return distributed;
	}
	const float = x ? Floats.fold(n, equal) : null;
	if (float) {
		return float;
	}
	if (n.op === 'append' && isConst(x) && isConst(y)) {
		return bitv((x.value << BigInt(y.bits)) | y.value, x.bits + y.bits);
	}
	if (n.op === 'append' && isConst(x) && x.value === 0n && deepWidth(y)) {
		// APPEND(0, x) => zero extension
		return pure({ op: 'cast', bits: x.bits + deepWidth(y), fill: { op: 'b0' }, x: y });
	}
	if (n.op === 'append' && x && x.op === 'shiftr' && x.fill && x.fill.op === 'msb' && equal(x.x, y) && equal(x.fill.x, y) && isConst(x.y) && x.y.value === BigInt(deepWidth(y) || 0) - 1n) {
		// APPEND(x >> (bits - 1), x) => sign extension (i.e. cdq)
		return pure({ op: 'cast', bits: 2 * deepWidth(y), fill: { op: 'msb', x: y }, x: y });
	}
	if (n.op === 'append' && x && y && x.op === 'cast' && y.op === 'cast' && x.x && x.x.op === 'shiftr') {
		// APPEND((k)(v >> k), (k)v) => (2k)v: the high and the low part of the same value;
		// bits k..2k-1 of v >> k are the ones of v when v has at least 2k bits (or an unknown width).
		const v = y.x;
		const k = y.bits;
		const shift = x.x;
		const bits = deepWidth(v);
		const zeroFill = !shift.fill || shift.fill.op === 'b0';
		if (x.bits === k && (zeroFill || (bits && bits >= 2 * k)) && equal(shift.x, v) && isConst(shift.y) && shift.y.value === BigInt(k)) {
			return pure({ op: 'cast', bits: 2 * k, fill: { op: 'b0' }, x: v });
		}
	}
	if (n.op === 'logand' && isConst(y) && x && x.op === 'append' && isConst(x.x) && y.bits > x.x.bits) {
		// APPEND(c, low) & k => constant when k does not select bits of low;
		// k has the width of the append, so low has the remaining bits.
		const low = y.bits - x.x.bits;
		if ((y.value & mask(low)) === 0n) {
			return bitv((x.x.value << BigInt(low)) & y.value, y.bits);
		}
	}
	if (n.op === 'logand' && isConst(y) && x && x.op === 'cast' && x.fill && x.fill.op !== 'b0') {
		// (sign extension of v) & mask of the bits of v => zero extension of v
		const bits = deepWidth(x.x);
		if (bits && bits < x.bits && y.value === mask(bits)) {
			return pure({ op: 'cast', bits: x.bits, fill: { op: 'b0' }, x: x.x });
		}
	}
	if (n.op === 'shiftr' && n.fill && n.fill.op === 'msb' && equal(n.fill.x, x) && isConst(y) && x && x.op === 'shiftl' && (!x.fill || x.fill.op === 'b0') && isConst(x.y) && x.y.value === y.value) {
		// (v << k) >> k (arithmetic) => sign extension of the lowest bits of v (i.e. char arithmetic)
		const bits = deepWidth(x.x);
		const k = Number(y.value);
		if (bits && k > 0 && k < bits) {
			const low = pure({ op: 'cast', bits: bits - k, fill: { op: 'b0' }, x: x.x });
			return pure({ op: 'cast', bits, fill: { op: 'msb', x: low }, x: low });
		}
	}
	if (n.op === 'shiftr' && (!n.fill || n.fill.op === 'b0') && isConst(y) && x && x.op === 'shiftl' && (!x.fill || x.fill.op === 'b0') && isConst(x.y) && x.y.value <= y.value) {
		// (v << a) >> b (logical, b >= a) => (v >> (b - a)) & the lowest bits - b (i.e. tms320 c6x extu)
		const bits = deepWidth(x.x);
		const a = x.y.value;
		const b = y.value;
		if (bits && a > 0n && b < BigInt(bits)) {
			const shifted = b > a ? pure({ op: 'shiftr', fill: { op: 'b0' }, x: x.x, y: bitv(b - a, y.bits) }) : x.x;
			return pure({ op: 'logand', x: shifted, y: bitv(mask(bits - Number(b)), bits) });
		}
	}
	const zero = e => isConst(e) && e.value === 0n;
	if (zero(y) && ZERO_IDENTITY.has(n.op)) {
		// x + 0 => x, x >> 0 => x
		return x;
	}
	if ((n.op === 'add' || n.op === 'logor' || n.op === 'logxor') && zero(x)) {
		return y;
	}
	if (n.op === 'mul' && isConst(y) && y.value === 1n) {
		return x;
	}
	if (n.op === 'logand' && isConst(y) && y.value === mask(y.bits)) {
		return x;
	}
	if (n.op === 'eq' && (isCondition(x) || isCondition(y))) {
		// two conditions (i.e. flags) are equal: !(x ^ y), kept only when it is simpler
		const differ = pure({ op: 'xor', x, y });
		if (differ.op !== 'xor') {
			return pure({ op: 'inv', x: differ });
		}
	}
	if (n.op === 'eq' && zero(y) && x && x.op === 'sub') {
		// a - b == 0 => a == b
		return pure({ op: 'eq', x: x.x, y: x.y });
	}
	if ((n.op === 'logand' || n.op === 'logor') && equal(x, y)) {
		// x & x => x
		return x;
	}
	if (n.op === 'logor' && x && y) {
		const joined = joinFields(n);
		if (joined) {
			return joined;
		}
	}
	if ((n.op === 'logxor' || n.op === 'sub') && equal(x, y) && deepWidth(x)) {
		// x ^ x => 0, x - x => 0 (i.e. xor eax, eax)
		return bitv(0n, deepWidth(x));
	}
	if (n.op === 'cast' && n.fill && n.fill.op === 'b0' && isZeroExtension(x) && x.bits < n.bits) {
		// (uint64_t)(uint32_t)x => (uint64_t)x, when x is smaller than both
		return pure({ op: 'cast', bits: n.bits, fill: n.fill, x: x.x });
	}
	if (n.op === 'cast' && n.fill && n.fill.op === 'msb' && isSignExtension(x) && x.bits < n.bits && equal(n.fill.x, x.x)) {
		// (int64_t)(int32_t)x => (int64_t)x, when x is smaller than both; the sign is already the one of x
		return pure({ op: 'cast', bits: n.bits, fill: n.fill, x: x.x });
	}
	if (n.op === 'cast' && x && x.op === 'cast' && x.bits >= n.bits) {
		// (uint32_t)(uint64_t)y => (uint32_t)y
		// when y is smaller than both, it is extended as by the inner cast.
		const bits = deepWidth(x.x);
		return pure({ op: 'cast', bits: n.bits, fill: bits && bits >= n.bits ? { op: 'b0' } : x.fill, x: x.x });
	}
	if (n.op === 'logand' && isConst(y) && x) {
		const masked = maskValue(n);
		if (masked) {
			return masked;
		}
	}
	if (n.op === 'logor' && isConst(y) && x) {
		// (a + k) | c => a + (k + c), when a + k sets none of the bits of c
		// (i.e. the page or the segment of an address and the offset in it)
		const sum = offsetOf(x);
		const bits = possibleBits(x);
		if (sum && bits !== null && (bits & y.value) === 0n && sum.k + y.value <= mask(y.bits)) {
			return pure({ op: 'add', x: sum.base, y: bitv(sum.k + y.value, y.bits) });
		}
	}
	if (n.op === 'cast') {
		const narrowed = narrow(n);
		if (narrowed) {
			return narrowed;
		}
	}
	if ((n.op === 'eq' || n.op === 'ule' || n.op === 'ult') && isConst(y) && isZeroExtension(x) && PROMOTABLE.has(x.x.op) && y.value <= mask(deepWidth(x.x))) {
		// (uint32_t)x == 1 => x == 1
		return pure(Object.assign({}, n, { x: x.x, y: bitv(y.value, deepWidth(x.x)) }));
	}
	if (COMPARE[n.op]) {
		const narrowed = compareNarrow(n);
		if (narrowed) {
			return narrowed;
		}
		const result = compareRange(n);
		if (result) {
			return result;
		}
		if (n.op === 'ule' && zero(y)) {
			// x <= 0 => x == 0
			return pure({ op: 'eq', x, y });
		} else if (n.op === 'ult' && zero(x)) {
			// 0 < x => x != 0
			return pure({ op: 'inv', x: { op: 'eq', x: y, y: x } });
		} else if (n.op === 'ule' && isConst(x) && possibleBits(y) === x.value) {
			// (x & 0xc0) >= 0xc0 => (x & 0xc0) == 0xc0
			return pure({ op: 'eq', x: y, y: x });
		} else if (n.op === 'ult' && isConst(y) && possibleBits(x) === y.value) {
			return pure({ op: 'inv', x: { op: 'eq', x, y } });
		}
	}
	if (n.op === 'msb' && isZeroExtension(x)) {
		// never negative
		return bool(false);
	}
	if ((n.op === 'is_zero' || n.op === 'msb') && isSignExtension(x) && deepWidth(x.x) >= 8 && (deepWidth(x.x) >= 32 || x.x.op === 'cast' || PROMOTABLE.has(x.x.op))) {
		// the extension changes neither the sign nor if it is zero
		return pure({ op: n.op, x: x.x });
	}
	if (n.op === 'ult' && x && x.op === 'add' && isConst(x.y) && x.y.value !== 0n && (equal(x.x, y) || (isConst(y) && y.value === x.y.value))) {
		// x + c < x, x + c < c (carry) => x >= -c
		return pure({ op: 'ule', x: bitv(-x.y.value, x.y.bits), y: x.x });
	}
	if (n.op === 'is_zero' && isZeroExtension(x) && PROMOTABLE.has(x.x.op)) {
		return pure({ op: 'is_zero', x: x.x });
	}
	if (n.op === 'add') {
		// ~a + c => (c - 1) - a, which is -a when c is 1 (i.e. a subtraction done as dst + ~src + 1)
		const [not, c] = x && x.op === 'lognot' && isConst(y) ? [x, y] : y && y.op === 'lognot' && isConst(x) ? [y, x] : [null, null];
		if (not) {
			const value = (c.value - 1n) & mask(c.bits);
			return value === 0n ? pure({ op: 'neg', x: not.x }) : pure({ op: 'sub', x: bitv(value, c.bits), y: not.x });
		}
		// a + -b => a - b
		if (y && y.op === 'neg') {
			return pure({ op: 'sub', x, y: y.x });
		} else if (x && x.op === 'neg') {
			return pure({ op: 'sub', x: y, y: x.x });
		}
	}
	// (a + c1) + c2 => a + (c1 + c2), also with sub.
	if ((n.op === 'add' || n.op === 'sub') && isConst(y) && x && (x.op === 'add' || x.op === 'sub') && isConst(x.y) && x.y.bits === y.bits) {
		const inner = x.op === 'add' ? x.y.value : -x.y.value;
		const outer = n.op === 'add' ? y.value : -y.value;
		const value = (inner + outer) & mask(y.bits);
		return value === 0n ? x.x : { op: 'add', x: x.x, y: bitv(value, y.bits) };
	}
	if (BINARY[n.op] && isConst(x) && isConst(y)) {
		return bitv(BINARY[n.op](x.value, y.value), x.bits);
	}
	if (DIVISION[n.op] && isConst(x) && isConst(y) && y.value !== 0n) {
		return bitv(DIVISION[n.op](x.value, y.value), x.bits);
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
			if (x && x.op === 'logor') {
				const whole = joinHalves(x.x, x.y) || joinHalves(x.y, x.x);
				return whole ? pure({ op: 'is_zero', x: whole }) : n;
			}
			return isConst(x) ? bool(x.value === 0n) : n;
		case 'msb':
			return isConst(x) ? bool((x.value >> BigInt(x.bits - 1)) & 1n) : n;
		case 'lsb':
			return isConst(x) ? bool(x.value & 1n) : n;
		case 'inv':
			if (x && x.op === 'inv') {
				return x.x;
			}
			if (x && NEGATED[x.op]) {
				// mirrored: printed with the original order of the operands (x > y).
				return { op: NEGATED[x.op], x: x.y, y: x.x, mirror: !x.mirror };
			}
			return isBool(x) ? bool(x.op === 'b0') : n;
		case 'and': {
			const combined = combine(n);
			if (combined) {
				return pure(combined);
			} else if (isOpposite(x, y)) {
				return bool(false);
			}
			if (isBool(x) || isBool(y)) {
				const [c, o] = isBool(x) ? [x, y] : [y, x];
				return c.op === 'b1' ? o : c;
			}
			return n;
		}
		case 'or': {
			const combined = combine(n);
			if (combined) {
				return pure(combined);
			} else if (isOpposite(x, y)) {
				return bool(true);
			}
			if (isBool(x) || isBool(y)) {
				const [c, o] = isBool(x) ? [x, y] : [y, x];
				return c.op === 'b0' ? o : c;
			}
			return n;
		}
		case 'xor': {
			if (equal(asCompare(x), asCompare(y))) {
				// c != c
				return bool(false);
			}
			const other = cancel(n);
			if (other) {
				return other;
			}
			if (isBool(x) || isBool(y)) {
				const [c, o] = isBool(x) ? [x, y] : [y, x];
				return c.op === 'b0' ? o : pure({ op: 'inv', x: o });
			}
			return n;
		}
		case 'load':
		case 'loadw': {
			// loads from constant memory (i.e. literal pools)
			const bits = n.op === 'load' ? 8 : n.bits;
			// a word addressed memory (see units in arch.js) counts n.unit bytes for each address
			const address = isConst(n.key) ? n.key.value * BigInt(n.unit || 1) : null;
			const value = address !== null && memory && [8, 16, 32, 64].includes(bits) ? memory(address, bits) : null;
			return value === null || value === undefined ? n : bitv(value, bits);
		}
		case 'let':
			// let bindings used at most once, or bound to constants/variables, are substituted (when capture-free).
			if ((isConst(x) || isBool(x) || (x && x.op === 'var') || uses(n.body, n.name) <= 1) && !wouldCapture(n.body, n.name, freeLets(x))) {
				return pure(bind(n.body, n.name, x));
			}
			return n;
		case 'ite':
			if (equal(x, y)) {
				return x;
			}
			if (n.cond && n.cond.op === 'msb' && x && y && x.op === 'cast' && y.op === 'cast' && x.bits === y.bits && equal(x.x, n.cond.x) && equal(y.x, n.cond.x)) {
				// msb (v) ? sign extension : zero extension => sign extension
				const signs = x.fill && (x.fill.op === 'b1' || (x.fill.op === 'msb' && equal(x.fill.x, x.x)));
				if (signs && y.fill && y.fill.op === 'b0') {
					return { op: 'cast', bits: x.bits, fill: { op: 'msb', x: x.x }, x: x.x };
				}
			}
			if (x && y && x.op === 'logor' && y.op === 'logor' && isConst(x.y) && equal(x.x, y.x) && isValueTree(y.y)) {
				// c ? v | 1 : v | 2 => v | (c ? 1 : 2)
				return pure({ op: 'logor', x: x.x, y: pure({ op: 'ite', cond: n.cond, x: x.y, y: y.y }) });
			}
			if (isBool(n.cond)) {
				return n.cond.op === 'b1' ? x : y;
			}
			if (isConst(x) && isConst(y) && x.bits === 1 && y.bits === 1 && x.value !== y.value) {
				// c ? 1 : 0 (1 bit) => c
				return x.value ? n.cond : pure({ op: 'inv', x: n.cond });
			}
			if (isBool(x) && isBool(y) && x.op !== y.op) {
				// c ? true : false => c
				return x.op === 'b1' ? n.cond : pure({ op: 'inv', x: n.cond });
			}
			if (isBool(x) && !isConst(y) && BOOLEAN_OPS.has(y.op)) {
				// c ? true : y => c || y, c ? false : y => !c && y
				return x.op === 'b1' ? pure({ op: 'or', x: n.cond, y }) : pure({ op: 'and', x: pure({ op: 'inv', x: n.cond }), y });
			}
			if (isBool(y) && !isConst(x) && BOOLEAN_OPS.has(x.op)) {
				// c ? x : false => c && x, c ? x : true => !c || x
				return y.op === 'b0' ? pure({ op: 'and', x: n.cond, y: x }) : pure({ op: 'or', x: pure({ op: 'inv', x: n.cond }), y: x });
			}
			return n;
		case 'cast':
			if (x && (width(x) || (BOOLEAN_OPS.has(x.op) ? 0 : deepWidth(x))) === n.bits) {
				// same width: the cast does nothing.
				return x;
			}
			if (x && x.op === 'append' && deepWidth(x.y) && n.bits <= deepWidth(x.y)) {
				// (k)APPEND(high, low) => (k)low: only bits of the low part are kept
				return pure({ op: 'cast', bits: n.bits, fill: n.fill, x: x.y });
			}
			if (x && x.op === 'shiftr' && x.x.op === 'append' && isConst(x.y) && x.y.value === BigInt(deepWidth(x.x.y) || -1) && n.bits <= (deepWidth(x.x.x) || 0)) {
				// (k)(APPEND(high, low) >> width(low)) => (k)high (i.e. the halves of a register pair)
				return pure({ op: 'cast', bits: n.bits, fill: n.fill, x: x.x.x });
			}
			if (x) {
				const half = halfOfPair(n.bits, x);
				if (half) {
					return half;
				}
			}
			if (!isConst(x) || !isBool(n.fill)) {
				return n;
			}
			if (n.bits <= x.bits || n.fill.op === 'b0') {
				return bitv(x.value, n.bits);
			}
			// sign/one extension
			return bitv(x.value | (mask(n.bits) & ~mask(x.bits)), n.bits);
		case 'shiftl':
		case 'shiftr':
			return shift(n);
		default:
			return n;
	}
}

/**
 * True when the value does not change if it is cut to `bits` and then extended again.
 */
function fitsIn(e, bits, isSigned) {
	if (isConst(e)) {
		return isSigned ? signed(e.value, e.bits) === signed(e.value & mask(bits), bits) : e.value <= mask(bits);
	}
	if (isSigned && isSignExtension(e) && deepWidth(e.x) <= bits) {
		return true;
	}
	const possible = possibleBits(e);
	return possible !== null && possible <= mask(isSigned ? bits - 1 : bits);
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

export default { pure, effect, bind, equal, fitsIn, isSignExtension, isZeroExtension, setMemory };
