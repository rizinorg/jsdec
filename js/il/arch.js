// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Architecture specific rules, applied to the RzIL of each instruction before
 * any other transformation (folding, lowering, SSA).
 *
 * Each architecture can define:
 *   variable(node, op, bits) => a replacement expression for a variable read, or null
 *   effects(list, op, bits)  => the list of effects (the flattened seq) of the instruction,
 *                               with the rewritten ones (i.e. flags into comparisons)
 * where op is the instruction ({ offset, size, disasm, ... }) and bits is asm.bits.
 * Everything else is generic and must not be added here.
 */

const bitv = (value, bits) => ({ op: 'bitv', bits, value });

const X86_SEGMENTS = ['cs', 'ds', 'es', 'ss'];

/* ---- flags of the arithmetic instructions (x86, arm) ---- */

const msb = x => ({ op: 'msb', x });
const inv = x => ({ op: 'inv', x });
const and = (x, y) => ({ op: 'and', x, y });
const or = (x, y) => ({ op: 'or', x, y });

// x86_il_is_sub_borrow (res, x, y) from rizin (librz/arch/isa/x86/common.c)
const subBorrow = (r, x, y) => or(or(and(inv(msb(x)), msb(y)), and(msb(y), msb(r))), and(msb(r), inv(msb(x))));
// x86_il_is_sub_underflow (res, x, y)
const subUnderflow = (r, x, y) => or(and(and(inv(msb(r)), msb(x)), inv(msb(y))), and(and(msb(r), inv(msb(x))), msb(y)));
// x86_il_is_add_carry (res, x, y)
const addCarry = (r, x, y) => or(or(and(msb(x), msb(y)), and(inv(msb(r)), msb(y))), and(msb(x), inv(msb(r))));

// returns the operands (r, x, y) of a flag formula, or null.
function operands(e, path) {
	const get = p => p.reduce((n, k) => (n ? n[k] : undefined), e);
	const r = get(path.r);
	const x = get(path.x);
	const y = get(path.y);
	return r && x && y ? { r, x, y } : null;
}

const X86_FORMULAS = [
	// cf = x <u y (sub)
	{
		flag: 'cf', make: subBorrow, kind: 'sub',
		path: { x: ['x', 'x', 'x', 'x', 'x'], y: ['x', 'x', 'y', 'x'], r: ['x', 'y', 'y', 'x'] },
		value: o => ({ op: 'ult', x: o.x, y: o.y }),
	},
	// of = (x <s y) != msb (r) (sub)
	{
		flag: 'of', make: subUnderflow, kind: 'sub',
		path: { r: ['x', 'x', 'x', 'x', 'x'], x: ['x', 'x', 'y', 'x'], y: ['x', 'y', 'x', 'x'] },
		value: o => ({ op: 'xor', x: { op: 'slt', x: o.x, y: o.y }, y: msb(o.r) }),
	},
	// cf = r <u x (add)
	{
		flag: 'cf', make: addCarry, kind: 'add',
		path: { x: ['x', 'x', 'x', 'x'], y: ['x', 'x', 'y', 'x'], r: ['x', 'y', 'x', 'x', 'x'] },
		value: o => ({ op: 'ult', x: o.r, y: o.x }),
	},
];

const xor = (x, y) => ({ op: 'xor', x, y });

// sub_overflow (a, b, res) from rizin (librz/arch/isa/arm/arm_il_common.inc)
const armSubOverflow = (r, x, y) => and(xor(msb(x), msb(y)), xor(msb(x), msb(r)));

const ARM_FORMULAS = [
	// vf = (x <s y) != msb (r) (sub); cf is already ule (y, x)
	{
		flag: 'vf', make: armSubOverflow, kind: 'sub',
		path: { x: ['x', 'x', 'x'], y: ['x', 'y', 'x'], r: ['y', 'y', 'x'] },
		value: o => ({ op: 'xor', x: { op: 'slt', x: o.x, y: o.y }, y: msb(o.r) }),
	},
];

const equalTree = (a, b) => JSON.stringify(a, bigint) === JSON.stringify(b, bigint);
function bigint(key, value) {
	return typeof value === 'bigint' ? value.toString() + 'n' : value;
}

/**
 * Returns a rule which replaces the flag formulas with comparisons, when the
 * result is really the subtraction (or addition) of the two operands.
 */
const flagRules = formulas => list => {
	// local variables set by the instruction: name => value
	const env = new Map();
	const follow = e => {
		for (let i = 0; e && e.op === 'var' && env.has(e.name) && i < 16; i++) {
			e = env.get(e.name);
		}
		return e;
	};
	// res is x - y (or x + y)
	const isResult = (kind, o) => {
		const r = follow(o.r);
		return !!r && r.op === kind && equalTree(follow(r.x), follow(o.x)) && equalTree(follow(r.y), follow(o.y));
	};
	return list.map(e => {
		if (e.op !== 'set') {
			// a nested set is not tracked.
			flagsWrites(e).forEach(name => env.delete(name));
			return e;
		}
		let x = e.x;
		for (const f of formulas) {
			if (e.name !== f.flag) {
				continue;
			}
			const o = operands(x, f.path);
			if (o && equalTree(x, f.make(o.r, o.x, o.y)) && isResult(f.kind, o)) {
				x = f.value(o);
				break;
			}
		}
		if (e.name === 'zf' && x.op === 'is_zero') {
			// zf = (a - b) == 0 => a == b
			const r = follow(x.x);
			if (r && r.op === 'sub' && isSimple(r.x) && isSimple(r.y)) {
				x = { op: 'eq', x: r.x, y: r.y };
			}
		}
		env.set(e.name, e.x);
		return x === e.x ? e : Object.assign({}, e, { x });
	});
};

const isSimple = e => e && (e.op === 'var' || e.op === 'bitv');

function flagsWrites(e, out = []) {
	if (!e || typeof e !== 'object') {
		return out;
	}
	if (e.op === 'set') {
		out.push(e.name);
	}
	Object.keys(e).forEach(k => k !== 'op' && flagsWrites(e[k], out));
	return out;
}

const RULES = {
	arm: {
		effects: flagRules(ARM_FORMULAS),
	},
	x86: {
		effects: flagRules(X86_FORMULAS),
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
		if (!il) {
			return il;
		}
		if (this.rules.variable) {
			il = rewrite(il, node => this.rules.variable(node, op, this.bits));
		}
		if (this.rules.effects) {
			const list = il.op === 'seq' ? il.list : [il];
			const changed = this.rules.effects(list, op, this.bits);
			il = changed.length === 1 ? changed[0] : { op: 'seq', list: changed };
		}
		return il;
	}
}
