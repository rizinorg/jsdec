// SPDX-FileCopyrightText: 2023-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/**
 * Helpers for the 64 bit integers, which are represented as BigInt.
 *
 * A BigInt has no fixed size, so the code must cut the results to 64 bits
 * via `u64` (unsigned) or `s64` (signed) when an operation can overflow,
 * like a left shift, a negation or an addition of an offset to an address.
 */

/**
 * Cuts a value to an unsigned 64 bit integer.
 * @param  {BigInt|number} value
 * @return {BigInt}
 */
function u64(value) {
	return BigInt.asUintN(64, BigInt(value));
}

/**
 * Cuts a value to a signed 64 bit integer.
 * @param  {BigInt|number} value
 * @return {BigInt}
 */
function s64(value) {
	return BigInt.asIntN(64, BigInt(value));
}

/**
 * Converts a BigInt, an integer Number or a String to a 64 bit integer.
 * A String can start with `-`; when base is 16 the `0x` prefix is optional;
 * an empty String is zero.
 * @param  {BigInt|number|string} input
 * @param  {boolean} unsigned
 * @param  {number} [base] - 10 or 16; when not set, the `0x`, `0o` and `0b` prefixes are honored.
 * @return {BigInt}
 */
function from(input, unsigned, base) {
	var value;
	const itype = typeof input;
	if (itype === 'bigint') {
		value = input;
	} else if (itype === 'number') {
		value = BigInt(input);
	} else if (itype === 'string') {
		const isNeg = input.startsWith('-');
		if (isNeg) {
			input = input.substring(1);
		}
		if (base == 16 && !input.startsWith('0x')) {
			input = '0x' + input;
		}
		value = input.length > 0 ? BigInt(input) : 0n;
		if (isNeg) {
			value = -value;
		}
	} else {
		throw new Error('Invalid type for a 64 bit integer (' + itype + ')');
	}
	return unsigned ? u64(value) : s64(value);
}

const _operations = {
	add: function(a, b) {
		return a + b;
	},
	sub: function(a, b) {
		return a - b;
	},
	and: function(a, b) {
		return a & b;
	},
	or: function(a, b) {
		return a | b;
	},
	xor: function(a, b) {
		return a ^ b;
	},
};

/**
 * Applies the named operation (add, sub, and, or, xor) and cuts the result to 64 bits;
 * used when the operation is chosen at runtime, for example from an instruction mnemonic.
 * @param  {string} name - Operation name
 * @param  {BigInt} a
 * @param  {BigInt} b
 * @param  {boolean} unsigned
 * @return {BigInt}
 */
function op(name, a, b, unsigned) {
	const operation = _operations[name];
	if (!operation) {
		throw new TypeError('Unknown 64 bit integer operation: ' + name);
	}
	const value = operation(a, b);
	return unsigned ? u64(value) : s64(value);
}

/**
 * Returns true when the value is a 64 bit integer (a BigInt).
 * @param  {*} value
 * @return {boolean}
 */
function is(value) {
	return typeof value === 'bigint';
}

export default {
	u64: u64,
	s64: s64,
	from: from,
	op: op,
	is: is,
	UT16_MAX: 0xFFFFn,
	UT32_MAX: 0xFFFFFFFFn,
	UT64_MAX: 0xFFFFFFFFFFFFFFFFn,
	ST16_MAX: 0x7FFFn,
	ST32_MAX: 0x7FFFFFFFn,
	ST64_MAX: 0x7FFFFFFFFFFFFFFFn,
};
