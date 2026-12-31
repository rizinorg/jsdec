// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Declaration of the function: its returned type and its arguments, from the debug
 * data, the types database or the analysis of rizin (see rizin.il_signature()).
 *
 * The arguments on the stack give their names to the stack slots (see stack.js); the ones
 * in the registers are copied at the start of the function (r0 = argc), so the SSA passes
 * replace the register with the argument where it still has that value.
 */

import { K, cat, tok, join } from './tokens.js';
import { uint } from './printer.js';

const isType = bits => [8, 16, 32, 64].includes(bits);

// the arguments found by the analysis are in the order of their use: the ones in the
// registers come first, then the ones on the stack by their position.
function sorted(info) {
	if (!info || info.known) {
		return info ? info.args : [];
	}
	const isStack = a => !a.reg && a.stack !== undefined;
	return info.args.filter(a => !isStack(a)).concat(info.args.filter(isStack).sort((a, b) => (a.stack < b.stack ? -1 : a.stack > b.stack ? 1 : 0)));
}

export default class Signature {
	/**
	 * @param {Object} info - result of rizin.il_signature()
	 * @param {Set} used - names which cannot be used for the arguments (the registers)
	 * @param {Map} regs - name of the registers => bits
	 * @param {ArchRules} rules
	 */
	constructor(info, used, regs, rules) {
		this.known = !!info && info.known;
		this.ret = info && info.ret ? info.ret : null;
		// size of the returned integer or pointer, 0 when it is unknown
		this.retBits = info && info.ret_bits ? info.ret_bits : 0;
		this.variadic = !!info && info.variadic;
		const names = new Set(used);
		let isKnown = true;
		this.args = rules.parameters(sorted(info)).map((arg, i) => {
			const base = arg.name || 'arg' + (i + 1);
			let name = base;
			for (let n = 2; names.has(name); n++) {
				name = base + '_' + n;
			}
			names.add(name);
			const size = regs.get(arg.reg) || 0;
			const a = Object.assign({}, arg, { name, reg: size > 1 ? arg.reg : null, size });
			if (a.is_pointer && a.reg) {
				a.bits = size;
			}
			if (a.reg && !a.exact && a.bits !== size && isType(size)) {
				// the type is a guess: it cannot cut or exceed the value of the register.
				Object.assign(a, { before: uint(size) + ' ', after: '', bits: size, is_signed: false });
			}
			if (this.known) {
				// an integer larger than a register uses more of them: these and the next ones are unknown.
				isKnown = isKnown && (!a.reg || a.bits <= size);
				if (!isKnown) {
					a.reg = null;
				}
			} else if (a.reg && a.bits > size) {
				a.reg = null;
			}
			return a;
		});
		this.sizes = regs;
		this.rules = rules;
		// names of the arguments => bits
		this.names = new Map(this.args.map(a => [a.name, a.bits]));
	}

	/**
	 * The arguments are in these registers: there is no calling convention (see registers.js).
	 */
	useRegisters(names) {
		if (!this.args.length && !this.ret) {
			this.args = names.map(name => ({ name, before: uint(this.sizes.get(name)) + ' ', after: '', bits: this.sizes.get(name), size: this.sizes.get(name), reg: null }));
			this.names = new Map(this.args.map(a => [a.name, a.bits]));
		}
	}

	get returnsVoid() {
		return this.ret === 'void';
	}

	get returnsPointer() {
		return !!this.ret && this.ret.endsWith('*');
	}

	// offset from the stack pointer at the start of the function => { name, isCopy }, where
	// isCopy is true when the argument is in a register and the function saves it there.
	get stack() {
		return new Map(this.args.filter(a => a.stack !== undefined).map(a => [a.stack, { name: a.name, isCopy: !!a.reg }]));
	}

	/**
	 * The registers of the arguments at the start of the function: [{ name, x, bits }]. A
	 * register which the instructions use as its halves (see arch.js pair) sets also them.
	 */
	registers() {
		const b0 = { op: 'b0' };
		return this.args
			.filter(a => a.reg && isType(a.bits) && a.bits <= a.size)
			.flatMap(a => {
				const x = { op: 'var', name: a.name, kind: 'local', bits: a.bits };
				const fill = a.is_signed ? { op: 'msb', x: Object.assign({}, x) } : b0;
				const value = a.bits < a.size ? { op: 'cast', bits: a.size, fill, x } : x;
				const pair = this.rules.pair(a.reg);
				const half = pair ? this.sizes.get(pair[0]) : 0;
				if (!pair || pair.includes(a.reg) || !half) {
					return [{ name: a.reg, bits: a.size, x: value }];
				}
				const high = { op: 'shiftr', fill: b0, x: value, y: { op: 'bitv', bits: 8, value: BigInt(half) } };
				return [
					{ name: a.reg, bits: a.size, x: value },
					{ name: pair[0], bits: half, x: { op: 'cast', bits: half, fill: b0, x: value } },
					{ name: pair[1], bits: half, x: { op: 'cast', bits: half, fill: b0, x: high } },
				];
			});
	}

	/**
	 * @param {string} name - name of the function
	 * @param {number} bits - size of the returned value when its type is unknown, 0 when there is none
	 */
	declaration(name, bits) {
		const VOID = tok(K.type, 'void');
		const ret = this.ret || (bits ? uint(bits) : 'void');
		const args = this.args.map(a => cat(tok(K.type, a.before), tok(K.variable, a.name), a.after ? tok(K.type, a.after) : null));
		if (this.variadic) {
			args.push(cat('...'));
		}
		return cat(tok(K.type, ret), ret.endsWith('*') ? '' : ' ', tok(K.function, name), ' (', args.length ? join(args, ', ') : VOID, ') {');
	}
}
