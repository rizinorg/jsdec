// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Simple RzIL printer: converts the RzIL objects returned by rizin.il_graph()
 * into C-like statements and expressions, as tokens (see tokens.js).
 *
 * The RzIL values have no sign, but the C ones do: ctype() gives the type of the
 * printed expression, used to add the casts where the sign changes the result.
 * No simplification is done here.
 */

import Floats from './floats.js';
import Fold from './fold.js';
import { K, cat, tok, join } from './tokens.js';

// keywords of C, which cannot be the names of the variables.
const C_KEYWORDS = new Set(['auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do', 'double', 'else', 'enum', 'extern', 'float', 'for', 'goto', 'if', 'inline', 'int', 'long', 'register', 'restrict', 'return', 'short', 'signed', 'sizeof', 'static', 'struct', 'switch', 'typedef', 'union', 'unsigned', 'void', 'volatile', 'while', 'bool', 'true', 'false']);

const INDENT = '    ';

function hex(value) {
	return '0x' + value.toString(16);
}

function constant(value, bits) {
	if (bits === 1) {
		return value ? 'true' : 'false';
	}
	return value < 10n ? value.toString() : hex(value);
}

// true for constants (wider than 8 bits) which are small negative numbers.
function negative(e) {
	if (!e || e.op !== 'bitv' || e.bits < 16) {
		return false;
	}
	const value = BigInt.asIntN(e.bits, e.value);
	return value < 0n && value > -0x10000n;
}

function uint(bits) {
	return bits === 1 ? 'bool' : 'uint' + bits + '_t';
}

function sint(bits) {
	return 'int' + bits + '_t';
}

// C operator precedence
const P = { comma: 1, ternary: 3, lor: 4, land: 5, bor: 6, bxor: 7, band: 8, equality: 9, relational: 10, shift: 11, add: 12, mul: 13, unary: 14, primary: 16 };

const BINARY = {
	and: ['&&', P.land], or: ['||', P.lor], xor: ['!=', P.equality],
	add: ['+', P.add], sub: ['-', P.add], mul: ['*', P.mul], div: ['/', P.mul], mod: ['%', P.mul],
	logand: ['&', P.band], logor: ['|', P.bor], logxor: ['^', P.bxor],
	eq: ['==', P.equality], ule: ['<=', P.relational], ult: ['<', P.relational],
};

const SIGNED = { sdiv: ['/', P.mul], smod: ['%', P.mul], sle: ['<=', P.relational], slt: ['<', P.relational] };

// comparisons of floats: in C only != is true when one of them is a NaN.
const { LESS, EQUAL, GREATER, UNORDERED, ALWAYS } = Floats;
const FLOAT_COMPARE = new Map([
	[LESS, ['<', P.relational]], [LESS | EQUAL, ['<=', P.relational]],
	[GREATER, ['>', P.relational]], [GREATER | EQUAL, ['>=', P.relational]],
	[EQUAL, ['==', P.equality]], [ALWAYS & ~EQUAL, ['!=', P.equality]],
]);
// the ones of math.h
const FLOAT_MACRO = new Map([[UNORDERED, 'isunordered'], [LESS | GREATER, 'islessgreater']]);

// comparisons with the constant on the left are printed mirrored (1 < x => x > 1).
const MIRROR = { ule: ['>=', 'uge'], ult: ['>', 'ugt'], sle: ['>=', 'sge'], slt: ['>', 'sgt'], eq: ['==', 'eq'] };

// operators which are always wrapped when mixed with other binary operators.
const PICKY = [P.lor, P.bor, P.bxor, P.band, P.shift];

const COMPARISONS = [P.equality, P.relational];

// operators whose result depends on the sign of the operands
const RELATIONAL = ['<', '<=', '>', '>='];
const DIVISION = ['/', '%'];

// operators whose result needs all the bits of the operands
const ARITHMETIC = ['+', '-', '*'];

// the C value is the unsigned one, the signed one, or it has also bits over the width (i.e. the carry of small integers).
const UNSIGNED = 'unsigned';
const NEGATIVE = 'signed';
const DIRTY = 'dirty';

const BOOLEAN = ['b0', 'b1', 'inv', 'and', 'or', 'xor', 'eq', 'sle', 'ule', 'slt', 'ult', 'msb', 'lsb', 'is_zero',
	'is_finite', 'is_nan', 'is_inf', 'is_fzero', 'is_fneg', 'is_fpos', 'forder', 'frequal', 'fexcept', 'fcmp'];

// returns x when the expression is x != 0 and x is only one bit (y & 1), otherwise null.
function testedBit(e) {
	const x = e.op === 'inv' && e.x.op === 'is_zero' ? e.x.x : null;
	return x && x.op === 'logand' && x.y.op === 'bitv' && x.y.value === 1n ? x : null;
}

export default class ILPrinter {
	/**
	 * @param {Object} context - rizin.il_context()
	 */
	constructor(context) {
		this.regs = new Map();
		if (context) {
			context.regs.forEach(r => this.regs.set(r.name, r.bits));
		}
		// let and local variables widths
		this.locals = new Map();
		// names of the arguments of the function
		this.params = new Set();
		// (address, bits) => { name, address } of the relocated value read there
		// (i.e. a GOT entry), with the address in bytes, or null
		this.reloc = () => null;
	}

	/**
	 * Adds the arguments of the function: Map of name => bits.
	 */
	setParams(params) {
		params.forEach((bits, name) => {
			this.params.add(name);
			this.locals.set(name, bits);
		});
	}

	/**
	 * Returns the width in bits of a pure expression or 0 when unknown.
	 */
	width(e) {
		if (!e) {
			return 0;
		}
		if (BOOLEAN.includes(e.op)) {
			return 1;
		}
		switch (e.op) {
			case 'var':
				return e.bits || this.regs.get(e.name) || this.locals.get(e.name) || 0;
			case 'bitv':
			case 'cast':
			case 'loadw':
			case 'fcast_int':
			case 'fcast_sint':
				return e.bits;
			case 'load':
				return 8;
			case 'addrof':
				return e.bits;
			case 'float':
			case 'fconvert':
			case 'fcast_float':
			case 'fcast_sfloat':
				return Floats.bitsOf(e) || 0;
			case 'append': {
				const high = this.width(e.x);
				const low = this.width(e.y);
				return high && low ? high + low : 0;
			}
			case 'ite':
				return this.width(e.x) || this.width(e.y);
			case 'let':
				return this.withLet(e, () => this.width(e.body));
			default:
				return this.width(e.x);
		}
	}

	isSignFill(e) {
		return !!e && !!e.fill && e.fill.op === 'msb' && Fold.equal(e.fill.x, e.x);
	}

	/**
	 * Type of the C expression printed for a pure expression: { signed, bits, value }
	 * where bits are the ones of the C type (after the promotion to int) and value
	 * tells how it represents the RzIL value (UNSIGNED, NEGATIVE or DIRTY).
	 */
	ctype(e) {
		const width = this.width(e);
		const bits = Math.max(width, 32);
		const small = !!width && width < 32;
		const asUnsigned = { signed: small, bits, value: UNSIGNED };
		const asSigned = { signed: true, bits, value: NEGATIVE };
		switch (e ? e.op : null) {
			case 'bitv': {
				const size = e.value > 0xffffffffn ? 64 : 32;
				return { signed: e.value < (1n << BigInt(size - 1)), bits: size, value: UNSIGNED };
			}
			case 'cast':
				if (this.width(e.x) === e.bits) {
					return this.ctype(e.x);
				}
				return this.isSignFill(e) && this.width(e.x) < e.bits ? asSigned : asUnsigned;
			case 'sdiv':
			case 'smod':
				return asSigned;
			case 'shiftr': {
				if (e.fill && e.fill.op !== 'b0') {
					if (this.isSignFill(e)) {
						return asSigned;
					}
					// filledShift uses ~((uintN_t)~x >> y) for non-constant y, setting upper bits on small widths.
					return small && e.y && e.y.op !== 'bitv' ? { signed: true, bits, value: DIRTY } : asUnsigned;
				}
				// the result has the type of the operand, i.e. (c ? 2 : 4) >> 1 is an int
				const t = this.ctype(e.x);
				return t.signed && t.bits === bits && t.value === UNSIGNED ? { signed: true, bits, value: UNSIGNED } : asUnsigned;
			}
			case 'shiftl':
			case 'neg':
			case 'lognot': {
				const t = this.ctype(e.x);
				if (small) {
					return { signed: true, bits, value: DIRTY };
				}
				return t.signed && t.bits === bits ? asSigned : asUnsigned;
			}
			case 'add':
			case 'sub':
			case 'mul':
			case 'logand':
			case 'logor':
			case 'logxor':
			case 'ite': {
				const x = this.ctype(e.x);
				// x + 0xff..f8 is printed as x - 8
				const minus = (e.op === 'add' || e.op === 'sub') && negative(e.y);
				const y = minus ? { signed: true, bits: 32, value: UNSIGNED } : this.ctype(e.y);
				if (small) {
					const keeps = !['add', 'sub', 'mul'].includes(e.op) && x.value === y.value;
					return { signed: true, bits, value: keeps ? x.value : DIRTY };
				}
				const wide = Math.max(x.bits, y.bits);
				const signed = x.bits === y.bits ? x.signed && y.signed : (x.bits > y.bits ? x : y).signed;
				if (e.op === 'ite') {
					const value = signed && (x.value === NEGATIVE || y.value === NEGATIVE) ? NEGATIVE : UNSIGNED;
					return { signed, bits: wide, value };
				}
				// when both are smaller than the width, one is casted (see operands)
				return signed && wide === bits ? asSigned : asUnsigned;
			}
			default:
				return asUnsigned;
		}
	}

	// wraps the expression, with a cast when its C value is not the unsigned one.
	unsigned(e, required, picky) {
		const bits = this.width(e);
		if (bits < 8 || this.ctype(e).value === UNSIGNED) {
			return this.wrap(e, required, picky);
		}
		return cat(this.castTo(uint(bits)), this.wrap(e, P.unary, false));
	}

	/**
	 * Returns which operands of a C binary operator must be casted to unsigned: [x, y]
	 */
	needsUnsigned(x, y, operator) {
		const bits = this.width(x) || this.width(y);
		if (bits < 8) {
			return [false, false];
		}
		const tx = this.ctype(x);
		const ty = this.ctype(y);
		const changed = [tx.value !== UNSIGNED, ty.value !== UNSIGNED];
		// an unsigned operand with all the bits converts also the other one.
		const converted = bits >= 32 && [tx, ty].some(t => !t.signed && t.bits === bits);
		if (DIVISION.includes(operator) || RELATIONAL.includes(operator)) {
			return converted ? [false, false] : changed;
		} else if (operator === '==' || operator === '!=') {
			const same = tx.value === ty.value && tx.value !== DIRTY;
			return bits >= 32 || same ? [false, false] : changed;
		}
		return [false, false];
	}

	withLet(e, fn) {
		const old = this.locals.get(e.name);
		this.locals.set(e.name, this.width(e.x));
		const result = fn();
		if (old === undefined) {
			this.locals.delete(e.name);
		} else {
			this.locals.set(e.name, old);
		}
		return result;
	}

	/**
	 * Converts a pure expression into tokens.
	 */
	expr(e) {
		return this.node(e).s;
	}

	// a variable: registers and the other variables (stack, temporaries) have different colors;
	// a register named as a keyword of C (i.e. the if flag of the AVR) gets a suffix.
	variable(name) {
		return tok(this.regs.has(name) ? K.register : K.variable, C_KEYWORDS.has(name) ? name + '_' : name);
	}

	number(text) {
		return tok(K.number, text);
	}

	type(text) {
		return tok(K.type, text);
	}

	// (type)
	castTo(text) {
		return cat('(', this.type(text), ')');
	}

	/**
	 * Returns { s, p, binary } where s are the tokens and p is the C precedence of the expression.
	 */
	node(e) {
		const primary = s => ({ s: cat(s), p: P.primary });
		const unary = (op, x) => {
			if ((op === '-' || op === '~') && this.width(x) === 64 && this.ctype(x).bits < 64) {
				return { s: cat(op, this.castTo(uint(64)), this.wrap(x, P.unary, false)), p: P.unary };
			}
			if (op === '-' && x && (x.op === 'neg' || (x.op === 'float' && (Floats.literal(x) || '').startsWith('-')))) {
				return { s: cat('-(', this.node(x).s, ')'), p: P.unary };
			}
			return { s: cat(op, this.wrap(x, P.unary, false)), p: P.unary };
		};
		if (!e) {
			return primary(tok(K.comment, '/* null */'));
		}
		if ((e.op === 'add' || e.op === 'sub') && negative(e.y)) {
			// x + 0xff..f8 => x - 8
			const y = { op: 'bitv', bits: e.y.bits, value: BigInt.asUintN(e.y.bits, -e.y.value) };
			return this.binary(e.x, y, BINARY[e.op === 'add' ? 'sub' : 'add']);
		}
		const isOne = x => !!x && x.op === 'bitv' && x.value === 1n;
		if ((e.op === 'ule' && isOne(e.x)) || (e.op === 'ult' && isOne(e.y))) {
			// x >= 1 => x != 0, x < 1 => x == 0 (unsigned)
			const [x, one] = e.op === 'ule' ? [e.y, e.x] : [e.x, e.y];
			return this.binary(x, Object.assign({}, one, { value: 0n }), [e.op === 'ule' ? '!=' : '==', P.equality]);
		}
		const constLeft = e.x && e.x.op === 'bitv' && !(e.y && e.y.op === 'bitv');
		const constRight = e.y && e.y.op === 'bitv';
		if (MIRROR[e.op] && (constLeft || (e.mirror && !constRight))) {
			const [operator] = MIRROR[e.op];
			const info = [operator, e.op === 'eq' ? P.equality : P.relational];
			if (SIGNED[e.op]) {
				return this.signed(e.y, e.x, info);
			}
			return this.binary(e.y, e.x, info);
		}
		if (e.op === 'inv' && e.x && e.x.op === 'msb' && this.width(e.x.x) > 1) {
			// !MSB(x) => (intN_t)x >= 0
			return this.signed(e.x.x, { op: 'bitv', bits: this.width(e.x.x), value: 0n }, ['>=', P.relational]);
		}
		if (e.op === 'inv' && e.x && e.x.op === 'is_zero') {
			// !(x == 0) => x != 0
			return { s: cat(this.clean(e.x.x, P.equality), ' != ', this.number('0')), p: P.equality, binary: true };
		}
		if (e.op === 'inv' && e.x && e.x.op === 'eq') {
			// !(a == b) => a != b
			return this.binary(e.x.x, e.x.y, ['!=', P.equality]);
		}
		if (e.op === 'xor') {
			const [x, y] = [testedBit(e.x), testedBit(e.y)];
			if (x && y && this.width(x) === this.width(y)) {
				// ((a & 1) != 0) != ((b & 1) != 0) => (a & 1) != (b & 1)
				return this.binary(x, y, BINARY.xor);
			}
		}
		if (BINARY[e.op]) {
			return this.binary(e.x, e.y, BINARY[e.op]);
		}
		if (SIGNED[e.op]) {
			return this.signed(e.x, e.y, SIGNED[e.op]);
		}
		switch (e.op) {
			case 'var':
				return primary(this.variable(e.name));
			case 'bitv':
				return primary(e.bits === 1 ? tok(K.keyword, e.value ? 'true' : 'false') : this.number(constant(e.value, e.bits)));
			case 'b0':
				return primary(tok(K.keyword, 'false'));
			case 'b1':
				return primary(tok(K.keyword, 'true'));
			case 'inv':
				return unary('!', e.x);
			case 'neg':
				return unary('-', e.x);
			case 'lognot':
				return unary('~', e.x);
			case 'is_zero':
				return { s: cat(this.clean(e.x, P.equality), ' == ', this.number('0')), p: P.equality, binary: true };
			case 'msb':
				// sign of x: (intN_t)x < 0
				if (this.width(e.x) > 1) {
					return { s: this.signed(e.x, { op: 'bitv', bits: this.width(e.x), value: 0n }, ['<', P.relational]).s, p: P.relational, binary: true };
				}
				return primary(this.macro('MSB', [this.expr(e.x)]));
			case 'lsb':
				return { s: cat(this.wrap(e.x, P.band, true), ' & ', this.number('1')), p: P.band, binary: true };
			case 'shiftl':
				return this.shift(e, '<<');
			case 'shiftr':
				return this.shift(e, '>>');
			case 'cast':
				return this.cast(e);
			case 'append':
				return this.append(e);
			case 'ite':
				return {
					s: cat(this.wrap(e.cond, P.ternary + 1, false), ' ? ', this.wrap(e.x, P.ternary + 1, false), ' : ', this.wrap(e.y, P.ternary, false)),
					p: P.ternary,
				};
			case 'let':
				return this.withLet(e, () => primary(cat('(', tok(K.variable, e.name), ' = ', this.expr(e.x), ', ', this.expr(e.body), ')')));
			case 'load':
			case 'loadw': {
				const bits = e.op === 'load' ? 8 : e.bits;
				if (e.key && e.key.op === 'addrof' && e.key.size === bits) {
					// stack variable whose address escapes
					return primary(tok(K.variable, e.key.name));
				}
				const reloc = this.relocOf(e);
				if (reloc) {
					// the value written by the loader, i.e. the address of an import
					return primary(tok(K.variable, reloc.name, reloc.address));
				}
				return { s: cat('*(', this.type(uint(bits)), ' *)', this.address(e.key)), p: P.unary };
			}
			case 'addrof':
				return { s: cat('&', tok(K.variable, e.name)), p: P.unary };
			case 'fcmp':
				return this.compareFloats(e);
			case 'float': {
				const text = Floats.literal(e);
				return text ? { s: this.number(text), p: text[0] === '-' ? P.unary : P.primary } : primary(this.call(e));
			}
			default:
				return primary(this.call(e));
		}
	}

	/**
	 * Concatenation of two bitvectors (x is the high part):
	 * APPEND(x, y) => ((uintN_t)x << width(y)) | y, with N = width(x) + width(y);
	 * a constant high part is already shifted: APPEND(0xff, c) => 0xff00 | (uint16_t)c
	 */
	append(e) {
		const high = this.width(e.x);
		const low = this.width(e.y);
		if (!high || !low) {
			return { s: this.macro('APPEND', [this.expr(e.x), this.expr(e.y)]), p: P.primary };
		}
		const bits = high + low;
		const zext = x => ({ op: 'cast', bits, fill: { op: 'b0' }, x });
		const mask = (from, to) => ({ op: 'bitv', bits, value: (1n << BigInt(to)) - (1n << BigInt(from)) });
		// the upper half of a value of the same width, which is kept (i.e. r3l = x writes r3)
		const zero = { op: 'b0' };
		const isCut = x => x.op === 'cast' && (!x.fill || x.fill.op === 'b0') && this.width(x.x) === bits;
		const highOf = x => (isCut(x) && x.x.op === 'shiftr' && (!x.x.fill || x.x.fill.op === 'b0') && x.x.y.op === 'bitv' && x.x.y.value === BigInt(low) && this.width(x.x.x) === bits ? x.x.x : null);
		const kept = highOf(e.x);
		const isConstant = e.x.op === 'bitv' && bits <= 64;
		const shifted = kept
			? { op: 'logand', x: kept, y: mask(low, bits) }
			: isConstant
				? { op: 'bitv', bits, value: e.x.value << BigInt(low) }
				: { op: 'shiftl', fill: zero, x: zext(e.x), y: { op: 'bitv', bits: 32, value: BigInt(low) } };
		if (e.y.op === 'bitv' && e.y.value === 0n) {
			return this.node(shifted);
		}
		return this.node({ op: 'logor', x: shifted, y: zext(e.y) });
	}

	// NAME(args...), for what C cannot express directly
	macro(name, args) {
		return cat(tok(K.call, name), '(', join(args, ', '), ')');
	}

	// wraps the expression in parenthesis when its precedence is lower than the required one.
	wrap(e, required, picky) {
		const n = this.node(e);
		const mixed = picky && n.binary && n.p !== required;
		// a comparison used as operand of another one: a != b != c => (a != b) != c
		const nested = COMPARISONS.includes(n.p) && COMPARISONS.includes(required);
		return n.p < required || mixed || nested ? cat('(', n.s, ')') : n.s;
	}

	// as wrap, but without the bits over the width of the value.
	clean(e, required) {
		return this.ctype(e).value === DIRTY ? this.unsigned(e, required, false) : this.wrap(e, required, false);
	}

	// signed operation: the variables are casted, the constants are printed as signed numbers.
	signed(x, y, info) {
		const bits = this.width(x) || this.width(y);
		const cast = this.castTo(bits ? sint(bits) : 'signed');
		const operand = e => {
			if (e && e.op === 'bitv') {
				const value = BigInt.asIntN(e.bits, e.value);
				if (value < -0x7fffffffn && (value >= -0xffffffffn || value === -(1n << 63n))) {
					// -0x80000000 is positive, because 0x80000000 is an unsigned int
					return cat(this.castTo(sint(e.bits)), this.number(constant(e.value, e.bits)));
				}
				return this.number(value < 0n ? '-' + constant(-value, e.bits) : constant(value, e.bits));
			}
			if (e && e.op === 'cast' && e.bits === bits && (!e.fill || e.fill.op === 'b0')) {
				// (int32_t)(uint32_t)x => (int32_t)x
				if (this.width(e.x) < bits) {
					return cat(cast, this.unsigned(e.x, P.unary, false));
				}
				e = e.x;
			}
			if (e && e.op === 'cast' && e.bits === bits && this.isSignFill(e) && this.width(e.x) < bits) {
				// already signed
				return this.expr(e);
			}
			return cat(cast, this.wrap(e, P.unary, false));
		};
		return { s: cat(operand(x), ' ' + info[0] + ' ', operand(y)), p: info[1], binary: true };
	}

	binary(x, y, info) {
		const [operator, p] = info;
		const picky = PICKY.includes(p);
		const [castX, castY] = this.needsUnsigned(x, y, operator);
		const bits = this.width(x);
		let left = castX ? this.unsigned(x, p, picky) : this.wrap(x, p, picky);
		if (bits === 64 && ARITHMETIC.includes(operator) && this.ctype(x).bits < bits && this.ctype(y).bits < bits) {
			// i.e. the sum of two small constants chosen by conditions
			left = cat(this.castTo(uint(bits)), this.wrap(x, P.unary, false));
		}
		const right = castY ? this.unsigned(y, p + 1, picky) : this.wrap(y, p + 1, picky);
		return { s: cat(left, ' ' + operator + ' ', right), p, binary: true };
	}

	// cut: true when the bits shifted in are not used.
	shift(e, operator, cut = false) {
		const fill = e.fill;
		const size = this.width(e.x);
		let left = operator === '>>' && !(cut && size >= 32) ? this.unsigned(e.x, P.shift, true) : this.wrap(e.x, P.shift, true);
		if (size === 64 && this.ctype(e.x).bits < size) {
			// a small constant is an int
			left = cat(this.castTo(uint(size)), this.wrap(e.x, P.unary, false));
		}
		if (operator === '>>' && this.isSignFill(e)) {
			left = cat(this.castTo(size ? sint(size) : 'signed'), this.wrap(e.x, P.unary, false));
		} else if (fill && fill.op !== 'b0') {
			return this.filledShift(e, operator);
		}
		return { s: cat(left, ' ' + operator + ' ', this.unsigned(e.y, P.shift + 1, true)), p: P.shift, binary: true };
	}

	/**
	 * Shift which fills with ones or with a non constant bit (i.e. ARM rrx); C
	 * only fills with zeros, so the bits shifted in are added after:
	 *   SHIFT(x, >>, 1, c)    => ((uintN_t)c << (N - 1)) | (x >> 1)
	 *   SHIFT(x, >>, n, c)    => (c ? ones : 0) | (x >> n), n constant
	 *   SHIFT(x, >>, n, true) => ~(~x >> n), n not constant
	 */
	filledShift(e, operator) {
		const { x, y, fill } = e;
		const bits = this.width(x);
		if (!bits) {
			return { s: this.macro('SHIFT', [this.expr(x), operator, this.expr(y), this.expr(fill)]), p: P.primary };
		}
		const b0 = { op: 'b0' };
		const bitv = value => ({ op: 'bitv', bits, value });
		const choose = (ones, zeros) => (fill.op === 'b1' ? ones : { op: 'ite', cond: fill, x: ones, y: zeros });
		const zeros = { op: e.op, fill: b0, x, y };
		if (y.op !== 'bitv') {
			const lognot = v => ({ op: 'lognot', x: v });
			return this.node(choose(lognot({ op: e.op, fill: b0, x: lognot(x), y }), zeros));
		}
		const all = (1n << BigInt(bits)) - 1n;
		if (y.value >= BigInt(bits)) {
			return this.node(choose(bitv(all), bitv(0n)));
		} else if (y.value === 0n) {
			return this.node(x);
		}
		// position of the lowest bit shifted in
		const position = operator === '>>' ? BigInt(bits) - y.value : 0n;
		if (y.value === 1n && fill.op !== 'b1') {
			const bit = { op: 'cast', bits, fill: b0, x: fill };
			const placed = position ? { op: 'shiftl', fill: b0, x: bit, y: bitv(position) } : bit;
			return this.node({ op: 'logor', x: placed, y: zeros });
		}
		const ones = ((1n << y.value) - 1n) << position;
		return this.node({ op: 'logor', x: choose(bitv(ones), bitv(0n)), y: zeros });
	}

	cast(e) {
		const fill = e.fill;
		const from = this.width(e.x);
		if (from === e.bits) {
			// same width: the cast does nothing.
			return this.node(e.x);
		}
		if (e.bits === 1) {
			return { s: cat(this.wrap(e.x, P.band, true), ' & ', this.number('1')), p: P.band, binary: true };
		}
		if (!fill || fill.op === 'b0' || from > e.bits) {
			const shift = e.x.op === 'shiftr' && e.x.fill && e.x.fill.op === 'b0' && e.x.y.op === 'bitv';
			if (shift && e.x.y.value + BigInt(e.bits) <= BigInt(from)) {
				// the bits shifted in are cut, so the sign does not matter: (uint32_t)((int64_t)x >> 32)
				return { s: cat(this.castTo(uint(e.bits)), '(', this.shift(e.x, '>>', true).s, ')'), p: P.unary };
			}
			const x = from < e.bits ? this.unsigned(e.x, P.unary, false) : this.wrap(e.x, P.unary, false);
			return { s: cat(this.castTo(uint(e.bits)), x), p: P.unary };
		}
		if (this.isSignFill(e)) {
			const value = this.signExtended(e);
			// the small integers are always promoted to int, which extends the sign.
			const promoted = e.bits <= 32 && (from === 8 || from === 16);
			return { s: promoted ? value : cat(this.castTo(sint(e.bits)), value), p: P.unary };
		}
		return { s: this.macro('CAST', [this.number(String(e.bits)), this.expr(fill), this.expr(e.x)]), p: P.primary };
	}

	// the value of a sign extension with its original size: (int8_t)x
	signExtended(e) {
		const from = this.width(e.x);
		if (!from) {
			return this.wrap(e.x, P.unary, false);
		}
		// (int32_t)(uint32_t)x => (int32_t)x
		const zero = e.x.op === 'cast' && (!e.x.fill || e.x.fill.op === 'b0');
		const x = zero && this.width(e.x.x) >= from ? e.x.x : e.x;
		return cat(this.castTo(sint(from)), this.wrap(x, P.unary, false));
	}

	/**
	 * Value assigned to a variable (or memory) of the given size: the assignment
	 * already extends the sign, x = (int64_t)(int32_t)y => x = (int32_t)y
	 */
	assigned(e, bits) {
		const from = e && e.op === 'cast' ? this.width(e.x) : 0;
		if (from >= 8 && from < e.bits && e.bits === bits && this.isSignFill(e)) {
			return this.signExtended(e);
		}
		return this.expr(e);
	}

	/**
	 * Comparison of floats (see floats.js); the ones which are true also for the NaNs
	 * are the opposite of a C operator: !(x < y)
	 */
	compareFloats(e) {
		const operator = FLOAT_COMPARE.get(e.when);
		if (operator) {
			const [symbol, p] = operator;
			return { s: cat(this.clean(e.x, p), ' ', symbol, ' ', this.clean(e.y, p)), p, binary: true };
		}
		const macro = FLOAT_MACRO.get(e.when);
		if (macro) {
			return { s: this.macro(macro, [this.expr(e.x), this.expr(e.y)]), p: P.primary };
		}
		const opposite = this.compareFloats(Object.assign({}, e, { when: ALWAYS & ~e.when }));
		return { s: opposite.binary ? cat('!(', opposite.s, ')') : cat('!', opposite.s), p: P.unary };
	}

	// any other op (mostly floats) is printed as a function call.
	call(e) {
		const args = [];
		for (const key of ['rmode', 'format', 'bits', 'x', 'y', 'z']) {
			if (e[key] === undefined || e[key] === null) {
				continue;
			}
			args.push(typeof e[key] === 'object' ? this.expr(e[key]) : String(e[key]));
		}
		return this.macro(e.op.toUpperCase(), args);
	}

	/**
	 * Converts an effect into lines (tokens) of code; `jmp` is rendered by the
	 * jump callback, which receives the destination and returns tokens or null.
	 */
	effect(e, ind, jump, lines = []) {
		if (!e) {
			return lines;
		}
		switch (e.op) {
			case 'nop':
			case 'empty':
				break;
			case 'seq':
				e.list.forEach(x => this.effect(x, ind, jump, lines));
				break;
			case 'set':
				if (e.local) {
					this.locals.set(e.name, this.width(e.x));
				}
				lines.push(cat(ind, this.variable(e.name), ' = ', this.expr(e.x), ';'));
				break;
			case 'store':
				lines.push(cat(ind, this.destination(e.key, 8), ' = ', this.expr(e.value), ';'));
				break;
			case 'storew':
				lines.push(cat(ind, this.destination(e.key, this.width(e.value)), ' = ', this.expr(e.value), ';'));
				break;
			case 'jmp': {
				const line = jump(e.dst);
				if (line) {
					lines.push(cat(ind, line));
				}
				break;
			}
			case 'goto':
				lines.push(cat(ind, tok(K.keyword, 'goto'), ' ', tok(K.label, e.label), ';'));
				break;
			case 'blk':
				lines.push(cat(ind, tok(K.label, e.label), ':'));
				this.effect(e.data, ind, jump, lines);
				this.effect(e.ctrl, ind, jump, lines);
				break;
			case 'repeat':
				lines.push(cat(ind, tok(K.keyword, 'while'), ' (', this.expr(e.cond), ') {'));
				this.effect(e.body, ind + INDENT, jump, lines);
				lines.push(cat(ind, '}'));
				break;
			case 'branch':
				lines.push(...this.branch(this.expr(e.cond), e, ind, jump, Fold.pure({ op: 'inv', x: e.cond })));
				break;
			default:
				lines.push(cat(ind, tok(K.comment, '/* unknown effect ' + e.op + ' */')));
				break;
		}
		return lines;
	}

	/**
	 * Lines of a branch effect with the given condition (tokens); negated is the
	 * negated condition (expression), used when only the false side has code.
	 */
	branch(cond, e, ind, jump, negated) {
		const t = this.effect(e.t, ind + INDENT, jump);
		const f = this.effect(e.f, ind + INDENT, jump);
		const IF = tok(K.keyword, 'if');
		if (!t.length && !f.length) {
			return [];
		}
		if (!t.length) {
			const not = negated ? this.expr(negated) : cat('!(', cond, ')');
			return [cat(ind, IF, ' (', not, ') {'), ...f, cat(ind, '}')];
		}
		const lines = [cat(ind, IF, ' (', cond, ') {'), ...t];
		if (f.length) {
			lines.push(cat(ind, '} ', tok(K.keyword, 'else'), ' {'), ...f);
		}
		lines.push(cat(ind, '}'));
		return lines;
	}

	address(key) {
		// a pointer is the zero extension of a narrower unsigned value (i.e. the 16 bits
		// addresses of the H8/300H in normal mode, in an address space of 24 bits)
		const narrow = key && key.op === 'cast' && (!key.fill || key.fill.op === 'b0') && this.width(key.x) < key.bits;
		if (narrow && this.width(key.x) && this.ctype(key.x).value !== NEGATIVE) {
			return this.clean(key.x, P.unary);
		}
		return this.wrap(key, P.unary, false);
	}

	/**
	 * The relocation of the value read by a load from a constant address (i.e. a
	 * GOT entry): { name, address } or null.
	 */
	relocOf(e) {
		if (!e || (e.op !== 'load' && e.op !== 'loadw') || !e.key || e.key.op !== 'bitv') {
			return null;
		}
		return this.reloc(e.key.value, e.op === 'load' ? 8 : e.bits);
	}

	/**
	 * Destination of a store of bits: the variable for a stack variable whose
	 * address escapes, otherwise *(uintN_t *)key.
	 */
	destination(key, bits) {
		if (key && key.op === 'addrof' && key.size === bits) {
			return tok(K.variable, key.name);
		}
		return cat('*(', this.type(bits ? uint(bits) : 'void'), ' *)', this.address(key));
	}
}

export { INDENT, hex, uint, negative };
