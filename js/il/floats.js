// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Simplifications of the RzIL floats. RzIL compares the floats only with forder
 * (x < y) and tests the NaNs apart, so a comparison becomes a long condition.
 *
 * Here it is replaced by fcmp, which is not a RzIL op: { op: 'fcmp', x, y, when },
 * where `when` has the results of the comparison (see below) for which it is true.
 */

const LESS = 1;
const EQUAL = 2;
const GREATER = 4;
// at least one of the operands is a NaN
const UNORDERED = 8;
const ALWAYS = LESS | EQUAL | GREATER | UNORDERED;

// basic formats (RzFloatFormat): bits and size of the exponent and of the fraction.
const FORMATS = {
	0: { bits: 32, exponent: 8n, fraction: 23n },
	1: { bits: 64, exponent: 11n, fraction: 52n },
};

// bits of the other formats: binary80, binary128 and binary16
const OTHER_BITS = { 2: 80, 3: 128, 4: 16 };

// operations which return a float with the format of their first operand
const SAME_FORMAT = new Set(['fneg', 'fabs', 'fsucc', 'fpred', 'fround', 'fsqrt', 'frsqrt', 'fadd', 'fsub', 'fmul', 'fdiv',
	'fmod', 'fhypot', 'fpow', 'fmad', 'frootn', 'fpown', 'fcompound']);

// format of an expression or undefined when it is not known.
function formatOf(e) {
	return !e ? undefined : SAME_FORMAT.has(e.op) ? formatOf(e.x) : e.format;
}

/**
 * Size in bits of a float, or undefined when its format is not known.
 */
function bitsOf(e) {
	const format = formatOf(e);
	return FORMATS[format] ? FORMATS[format].bits : OTHER_BITS[format];
}

/**
 * Tells if a float is a NaN: true, false or null when it is not known.
 */
function isNan(e) {
	if (e.op === 'fcast_float' || e.op === 'fcast_sfloat') {
		return false;
	}
	const format = e.op === 'float' && e.x.op === 'bitv' ? FORMATS[e.format] : null;
	if (!format) {
		return null;
	}
	const infinity = ((1n << format.exponent) - 1n) << format.fraction;
	return (e.x.value & ((1n << BigInt(format.bits - 1)) - 1n)) > infinity;
}

// the same results with swapped operands.
function swap(when) {
	return (when & (EQUAL | UNORDERED)) | (when & LESS ? GREATER : 0) | (when & GREATER ? LESS : 0);
}

/**
 * Results of the comparison of two floats for which a condition is true, as
 * { x, y, sure, maybe }: the ones where it is always true, and the ones where it can
 * be true (the result of forder is not defined for the NaNs). Returns null when the
 * condition is not about a pair of floats.
 */
function results(e, equal) {
	switch (e.op) {
		case 'fcmp':
			return { x: e.x, y: e.y, sure: e.when, maybe: e.when };
		case 'forder':
			return { x: e.x, y: e.y, sure: LESS, maybe: LESS | UNORDERED };
		case 'inv': {
			const r = results(e.x, equal);
			return r && { x: r.x, y: r.y, sure: ALWAYS & ~r.maybe, maybe: ALWAYS & ~r.sure };
		}
		case 'and':
		case 'or':
			return e.op === 'or' && e.x.op === 'is_nan' && e.y.op === 'is_nan' ?
				{ x: e.x.x, y: e.y.x, sure: UNORDERED, maybe: UNORDERED } : join(e, equal);
		default:
			return null;
	}
}

// the results of is_nan (v), compared with the ones of a pair.
function nanResults(e, pair, equal) {
	const other = e.op !== 'is_nan' ? null : equal(e.x, pair.x) ? pair.y : equal(e.x, pair.y) ? pair.x : null;
	if (!other) {
		return null;
	}
	const sure = equal(pair.x, pair.y) || isNan(other) === false;
	return { x: pair.x, y: pair.y, sure: sure ? UNORDERED : 0, maybe: UNORDERED };
}

function join(e, equal) {
	let a = results(e.x, equal);
	let b = results(e.y, equal);
	a = a || (b && nanResults(e.x, b, equal));
	b = b || (a && nanResults(e.y, a, equal));
	if (!a || !b) {
		return null;
	}
	if (!equal(a.x, b.x) || !equal(a.y, b.y)) {
		if (!equal(a.x, b.y) || !equal(a.y, b.x)) {
			return null;
		}
		b = { sure: swap(b.sure), maybe: swap(b.maybe) };
	}
	const both = e.op === 'and' ? (x, y) => x & y : (x, y) => x | y;
	return { x: a.x, y: a.y, sure: both(a.sure, b.sure), maybe: both(a.maybe, b.maybe) };
}

function compare(e, equal) {
	const r = results(e, equal);
	if (!r || r.sure !== r.maybe) {
		return null;
	} else if (r.sure === 0 || r.sure === ALWAYS) {
		return { op: r.sure ? 'b1' : 'b0' };
	}
	return { op: 'fcmp', x: r.x, y: r.y, when: r.sure };
}

/**
 * Simplifies an expression whose operands are already simplified.
 * @param {Object} e - the expression
 * @param {Function} equal - compares two expressions
 * @returns {Object} the new expression or null when there is nothing to change.
 */
function fold(e, equal) {
	switch (e.op) {
		case 'fbits':
			return e.x.op === 'float' ? e.x.x : null;
		case 'float':
			return e.x.op === 'fbits' && formatOf(e.x.x) === e.format ? e.x.x : null;
		case 'is_nan': {
			const nan = isNan(e.x);
			return nan === null ? null : { op: nan ? 'b1' : 'b0' };
		}
		case 'inv':
			return compare(e, equal);
		case 'and':
		case 'or': {
			const joined = compare(e, equal);
			if (joined || e.x.op !== e.op) {
				return joined;
			}
			// (c && x < y) && x != y
			const right = compare({ op: e.op, x: e.x.y, y: e.y }, equal);
			return right && { op: e.op, x: e.x.x, y: right };
		}
		default:
			return null;
	}
}

/**
 * C literal of a constant float, or null when it has none (NaN, infinity or an
 * extended format).
 */
function literal(e) {
	const format = e.op === 'float' && e.x.op === 'bitv' ? FORMATS[e.format] : null;
	if (!format) {
		return null;
	}
	const view = new DataView(new ArrayBuffer(8));
	view.setBigUint64(0, e.x.value << BigInt(64 - format.bits));
	const value = format.bits === 32 ? view.getFloat32(0) : view.getFloat64(0);
	if (!Number.isFinite(value)) {
		return null;
	}
	let text = Object.is(value, -0) ? '-0' : String(value);
	if (Number.isInteger(value) && Math.abs(value) < 1e21) {
		// all the digits of the integers: 9223372036854775808.0f
		text = Object.is(value, -0) ? '-0' : BigInt(value).toString();
	} else if (format.bits === 32) {
		// the shortest number which gives the same float
		for (let digits = 1; digits <= 9; digits++) {
			const short = Number(value.toPrecision(digits));
			if (Math.fround(short) === value) {
				text = String(short);
				break;
			}
		}
	}
	return (/[.e]/.test(text) ? text : text + '.0') + (format.bits === 32 ? 'f' : '');
}

export default { LESS, EQUAL, GREATER, UNORDERED, ALWAYS, bitsOf, fold, literal };
