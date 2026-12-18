// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Simple RzIL printer: converts the RzIL objects returned by rizin.il_graph()
 * into C-like statements and expressions. No simplification is done here.
 */

import Fold from './fold.js';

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

// comparisons with the constant on the left are printed mirrored (1 < x => x > 1).
const MIRROR = { ule: ['>=', 'uge'], ult: ['>', 'ugt'], sle: ['>=', 'sge'], slt: ['>', 'sgt'], eq: ['==', 'eq'] };

// operators which are always wrapped when mixed with other binary operators.
const PICKY = [P.lor, P.bor, P.bxor, P.band, P.shift];

const BOOLEAN = ['b0', 'b1', 'inv', 'and', 'or', 'xor', 'eq', 'sle', 'ule', 'slt', 'ult', 'msb', 'lsb', 'is_zero',
	'is_finite', 'is_nan', 'is_inf', 'is_fzero', 'is_fneg', 'is_fpos', 'forder', 'frequal', 'fexcept'];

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
			case 'append':
				return this.width(e.x) + this.width(e.y);
			case 'ite':
				return this.width(e.x) || this.width(e.y);
			case 'let':
				return this.withLet(e, () => this.width(e.body));
			default:
				return this.width(e.x);
		}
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
	 * Converts a pure expression into a string.
	 */
	expr(e) {
		return this.node(e).s;
	}

	/**
	 * Returns { s, p, binary } where p is the C precedence of the expression.
	 */
	node(e) {
		const primary = s => ({ s, p: P.primary });
		const unary = (op, x) => ({ s: op + this.wrap(x, P.unary, false), p: P.unary });
		if (!e) {
			return primary('/* null */');
		}
		if ((e.op === 'add' || e.op === 'sub') && negative(e.y)) {
			// x + 0xff..f8 => x - 8
			const y = { op: 'bitv', bits: e.y.bits, value: BigInt.asUintN(e.y.bits, -e.y.value) };
			return this.binary(e.x, y, BINARY[e.op === 'add' ? 'sub' : 'add'], '', '');
		}
		const constLeft = e.x && e.x.op === 'bitv' && !(e.y && e.y.op === 'bitv');
		const constRight = e.y && e.y.op === 'bitv';
		if (MIRROR[e.op] && (constLeft || (e.mirror && !constRight))) {
			const [operator] = MIRROR[e.op];
			const info = [operator, e.op === 'eq' ? P.equality : P.relational];
			if (SIGNED[e.op]) {
				return this.signed(e.y, e.x, info);
			}
			return this.binary(e.y, e.x, info, '', '');
		}
		if (e.op === 'inv' && e.x && e.x.op === 'msb' && this.width(e.x.x) > 1) {
			// !MSB(x) => (intN_t)x >= 0
			return this.signed(e.x.x, { op: 'bitv', bits: this.width(e.x.x), value: 0n }, ['>=', P.relational]);
		}
		if (e.op === 'inv' && e.x && e.x.op === 'is_zero') {
			// !(x == 0) => x != 0
			return { s: this.wrap(e.x.x, P.equality, false) + ' != 0', p: P.equality, binary: true };
		}
		if (e.op === 'inv' && e.x && e.x.op === 'eq') {
			// !(a == b) => a != b
			return this.binary(e.x.x, e.x.y, ['!=', P.equality], '', '');
		}
		if (BINARY[e.op]) {
			return this.binary(e.x, e.y, BINARY[e.op], '', '');
		}
		if (SIGNED[e.op]) {
			return this.signed(e.x, e.y, SIGNED[e.op]);
		}
		switch (e.op) {
			case 'var':
				return primary(e.name);
			case 'bitv':
				return primary(constant(e.value, e.bits));
			case 'b0':
				return primary('false');
			case 'b1':
				return primary('true');
			case 'inv':
				return unary('!', e.x);
			case 'neg':
				return unary('-', e.x);
			case 'lognot':
				return unary('~', e.x);
			case 'is_zero':
				return { s: this.wrap(e.x, P.equality, false) + ' == 0', p: P.equality, binary: true };
			case 'msb':
				// sign of x: (intN_t)x < 0
				if (this.width(e.x) > 1) {
					return { s: this.signed(e.x, { op: 'bitv', bits: this.width(e.x), value: 0n }, ['<', P.relational]).s, p: P.relational, binary: true };
				}
				return primary('MSB(' + this.expr(e.x) + ')');
			case 'lsb':
				return { s: this.wrap(e.x, P.band, true) + ' & 1', p: P.band, binary: true };
			case 'shiftl':
				return this.shift(e, '<<');
			case 'shiftr':
				return this.shift(e, '>>');
			case 'cast':
				return this.cast(e);
			case 'append':
				return primary('APPEND(' + this.expr(e.x) + ', ' + this.expr(e.y) + ')');
			case 'ite':
				return {
					s: this.wrap(e.cond, P.ternary + 1, false) + ' ? ' + this.wrap(e.x, P.ternary + 1, false) + ' : ' + this.wrap(e.y, P.ternary, false),
					p: P.ternary,
				};
			case 'let':
				return this.withLet(e, () => primary('(' + e.name + ' = ' + this.expr(e.x) + ', ' + this.expr(e.body) + ')'));
			case 'load':
			case 'loadw': {
				const bits = e.op === 'load' ? 8 : e.bits;
				if (e.key && e.key.op === 'addrof' && e.key.size === bits) {
					// stack variable whose address escapes
					return primary(e.key.name);
				}
				return { s: '*(' + uint(bits) + ' *)' + this.wrap(e.key, P.unary, false), p: P.unary };
			}
			case 'addrof':
				return { s: '&' + e.name, p: P.unary };
			default:
				return primary(this.call(e));
		}
	}

	// wraps the expression in parenthesis when its precedence is lower than the required one.
	wrap(e, required, picky) {
		const n = this.node(e);
		const mixed = picky && n.binary && n.p !== required;
		return n.p < required || mixed ? '(' + n.s + ')' : n.s;
	}

	// signed operation: the variables are casted, the constants are printed as signed numbers.
	signed(x, y, info) {
		const bits = this.width(x) || this.width(y);
		const cast = '(' + (bits ? sint(bits) : 'signed') + ')';
		const operand = e => {
			if (e && e.op === 'bitv') {
				const value = BigInt.asIntN(e.bits, e.value);
				return value < 0n ? '-' + constant(-value, e.bits) : constant(value, e.bits);
			}
			if (e && e.op === 'cast' && e.bits === bits && (!e.fill || e.fill.op === 'b0')) {
				// (int32_t)(uint32_t)x => (int32_t)x
				e = e.x;
			}
			return cast + this.wrap(e, P.unary, false);
		};
		return { s: operand(x) + ' ' + info[0] + ' ' + operand(y), p: info[1], binary: true };
	}

	binary(x, y, info, castx, casty) {
		const [operator, p] = info;
		const picky = PICKY.includes(p);
		const left = castx ? castx + this.wrap(x, P.unary, false) : this.wrap(x, p, picky);
		const right = casty ? casty + this.wrap(y, P.unary, false) : this.wrap(y, p + 1, picky);
		return { s: left + ' ' + operator + ' ' + right, p, binary: true };
	}

	shift(e, operator) {
		const fill = e.fill;
		let left = this.wrap(e.x, P.shift, true);
		if (operator === '>>' && fill && fill.op === 'msb') {
			const bits = this.width(e.x);
			left = '(' + (bits ? sint(bits) : 'signed') + ')' + this.wrap(e.x, P.unary, false);
		} else if (fill && fill.op !== 'b0') {
			// fill with a non constant bit (or ones)
			return { s: 'SHIFT(' + this.expr(e.x) + ', ' + operator + ', ' + this.expr(e.y) + ', ' + this.expr(fill) + ')', p: P.primary };
		}
		return { s: left + ' ' + operator + ' ' + this.wrap(e.y, P.shift + 1, true), p: P.shift, binary: true };
	}

	cast(e) {
		const fill = e.fill;
		const from = this.width(e.x);
		if (from === e.bits) {
			// same width: the cast does nothing.
			return this.node(e.x);
		}
		if (!fill || fill.op === 'b0' || e.bits === 1 || from > e.bits) {
			return { s: '(' + uint(e.bits) + ')' + this.wrap(e.x, P.unary, false), p: P.unary };
		}
		if (fill.op === 'msb') {
			return { s: '(' + sint(e.bits) + ')' + this.wrap(e.x, P.unary, false), p: P.unary };
		}
		return { s: 'CAST(' + e.bits + ', ' + this.expr(fill) + ', ' + this.expr(e.x) + ')', p: P.primary };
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
		return e.op.toUpperCase() + '(' + args.join(', ') + ')';
	}

	/**
	 * Converts an effect into lines of code; `jmp` is rendered by the jump callback,
	 * which receives the destination and returns a line or null.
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
				lines.push(ind + e.name + ' = ' + this.expr(e.x) + ';');
				break;
			case 'store':
				lines.push(ind + '*(uint8_t *)' + this.address(e.key) + ' = ' + this.expr(e.value) + ';');
				break;
			case 'storew': {
				const bits = this.width(e.value);
				const type = bits ? uint(bits) : 'void';
				lines.push(ind + '*(' + type + ' *)' + this.address(e.key) + ' = ' + this.expr(e.value) + ';');
				break;
			}
			case 'jmp': {
				const line = jump(e.dst);
				if (line) {
					lines.push(ind + line);
				}
				break;
			}
			case 'goto':
				lines.push(ind + 'goto ' + e.label + ';');
				break;
			case 'blk':
				lines.push(ind + e.label + ':');
				this.effect(e.data, ind, jump, lines);
				this.effect(e.ctrl, ind, jump, lines);
				break;
			case 'repeat':
				lines.push(ind + 'while (' + this.expr(e.cond) + ') {');
				this.effect(e.body, ind + INDENT, jump, lines);
				lines.push(ind + '}');
				break;
			case 'branch':
				lines.push(...this.branch(this.expr(e.cond), e, ind, jump, Fold.pure({ op: 'inv', x: e.cond })));
				break;
			default:
				lines.push(ind + '/* unknown effect ' + e.op + ' */');
				break;
		}
		return lines;
	}

	/**
	 * Lines of a branch effect with the given condition (string); negated is the
	 * negated condition (expression), used when only the false side has code.
	 */
	branch(cond, e, ind, jump, negated) {
		const t = this.effect(e.t, ind + INDENT, jump);
		const f = this.effect(e.f, ind + INDENT, jump);
		if (!t.length && !f.length) {
			return [];
		}
		if (!t.length) {
			const not = negated ? this.expr(negated) : '!(' + cond + ')';
			return [ind + 'if (' + not + ') {', ...f, ind + '}'];
		}
		const lines = [ind + 'if (' + cond + ') {', ...t];
		if (f.length) {
			lines.push(ind + '} else {', ...f);
		}
		lines.push(ind + '}');
		return lines;
	}

	address(key) {
		return this.wrap(key, P.unary, false);
	}

	/**
	 * Destination of a store of bits: the variable for a stack variable whose
	 * address escapes, otherwise *(uintN_t *)key.
	 */
	destination(key, bits) {
		if (key && key.op === 'addrof' && key.size === bits) {
			return key.name;
		}
		return '*(' + (bits ? uint(bits) : 'void') + ' *)' + this.address(key);
	}
}

export { INDENT, hex, uint };
