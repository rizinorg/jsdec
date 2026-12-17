// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Architecture specific rules, applied to the RzIL of each instruction before
 * any other transformation (folding, lowering, SSA).
 *
 * Each architecture can define:
 *   variable(node, op, bits) => a replacement expression for a variable read, or null
 * where op is the instruction ({ offset, size, disasm, ... }) and bits is asm.bits.
 * Everything else is generic and must not be added here.
 */

const bitv = (value, bits) => ({ op: 'bitv', bits, value });

const X86_SEGMENTS = ['cs', 'ds', 'es', 'ss'];

const RULES = {
	x86: {
		// flat memory model: the segment bases are zero (fs and gs are used for TLS, so they are kept).
		variable(node, op, bits) {
			// the real mode (16 bits) uses the segments.
			return bits >= 32 && X86_SEGMENTS.includes(node.name) ? bitv(0n, 16) : null;
		},
	},
};

// rebuilds the expression/effect replacing the variable reads.
function rewrite(e, fn) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (Array.isArray(e)) {
		return e.map(x => rewrite(x, fn));
	}
	if (e.op === 'var' && e.kind !== 'let') {
		return fn(e) || e;
	}
	const n = {};
	Object.keys(e).forEach(k => {
		n[k] = k === 'op' ? e[k] : rewrite(e[k], fn);
	});
	return n;
}

export default class ArchRules {
	/**
	 * @param {string} arch - asm.arch
	 * @param {number} bits - asm.bits
	 */
	constructor(arch, bits) {
		this.arch = arch;
		this.bits = bits;
		this.rules = RULES[arch] || {};
	}

	/**
	 * Applies the rules to the RzIL of an instruction; returns a new object.
	 */
	apply(il, op) {
		if (!il || !this.rules.variable) {
			return il;
		}
		return rewrite(il, node => this.rules.variable(node, op, this.bits));
	}
}
