// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * x86 rules (see arch.js): the formulas mirror the ones of the rizin lifter
 * (librz/arch/isa/x86/common.c and il_ops.inc).
 */

const SEGMENTS = ['cs', 'ds', 'es', 'ss'];

// 64 bits: the registers of the integer arguments and the stack offset of the next ones,
// which is after the space where the callee can save the registers (ms)
const CONVENTIONS = {
	amd64: { regs: ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'], stack: 0 },
	swift: { regs: ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'], stack: 0 },
	ms: { regs: ['rcx', 'rdx', 'r8', 'r9'], stack: 32 },
};

/**
 * The arguments of a call to a function with a known type, when some of them are on the
 * stack (otherwise the registers of the calling convention are enough). The floats use
 * other registers, and the structures can be split or copied: their place stays unknown.
 */
function stackCall(convention, info, isSet) {
	if (!convention || !info || !info.exact || info.args.some(a => !(a.bits > 0 && a.bits <= 64) || /\b(float|double)\b/.test(a.before || ''))) {
		return null;
	}
	const { regs } = convention;
	const named = info.args.length;
	const args = regs.slice(0, Math.min(named, regs.length)).map(r => ({ regs: [r] }));
	const onStack = Math.max(0, named - regs.length);
	let stack = onStack > 0 ? { offset: convention.stack, count: onStack, min: onStack } : null;
	if (info.variadic) {
		// the variable arguments follow the others, in the registers set by the caller
		while (args.length < regs.length && isSet(regs[args.length])) {
			args.push({ regs: [regs[args.length]] });
		}
		if (args.length === regs.length) {
			// and then on the stack: the stores before the call
			stack = { offset: convention.stack, count: -1, min: onStack };
		}
	}
	if (!stack) {
		return null;
	}
	return { args, hidden: [], variadic: null, stack, result: info.ret && info.ret.is_void ? [] : ['rax'] };
}

export default function x86(h, bits, cc) {
	const { msb, inv, and, or, xor, ult, slt } = h;

	// x86_il_is_sub_borrow (res, x, y)
	const subBorrow = (r, x, y) => or(or(and(inv(msb(x)), msb(y)), and(msb(y), msb(r))), and(msb(r), inv(msb(x))));
	// x86_il_is_sub_underflow (res, x, y)
	const subUnderflow = (r, x, y) => or(and(and(inv(msb(r)), msb(x)), inv(msb(y))), and(and(msb(r), inv(msb(x))), msb(y)));
	// x86_il_is_add_carry (res, x, y)
	const addCarry = (r, x, y) => or(or(and(msb(x), msb(y)), and(inv(msb(r)), msb(y))), and(msb(x), inv(msb(r))));

	const flags = h.flags([
		// cf = x <u y (sub)
		{ flag: 'cf', kind: 'sub', template: subBorrow('$r', '$x', '$y'), value: o => ult(o.x, o.y) },
		// of = (x <s y) != msb (r) (sub)
		{ flag: 'of', kind: 'sub', template: subUnderflow('$r', '$x', '$y'), value: o => xor(slt(o.x, o.y), msb(o.r)) },
		// cf = r <u x (add)
		{ flag: 'cf', kind: 'add', template: addCarry('$r', '$x', '$y'), value: o => ult(o.r, o.x) },
		// zf = (a - b) == 0 => a == b
		{
			flag: 'zf',
			template: h.isZero('$r'),
			value: (o, follow) => {
				const r = follow(o.r);
				return r && r.op === 'sub' && h.isSimple(r.x) && h.isSimple(r.y) ? h.eq(r.x, r.y) : null;
			},
		},
	]);

	const b0 = { op: 'b0' };
	// shr/sar: _shifted = APPEND(x, cf) >> n; _dest = (w)(_shifted >> 1) => _dest = x >> n
	const SHIFT_RIGHT = { op: 'cast', bits: '$w', fill: b0, x: { op: 'shiftr', x: '$s', y: { op: 'bitv', value: 1n }, fill: b0 } };
	const SHIFTED_RIGHT = { op: 'shiftr', x: { op: 'append', x: '$x', y: '$c' }, y: '$n', fill: '$f' };
	// shl: _shifted = (w + 1)x << n; _dest = (w)_shifted => _dest = x << n
	const SHIFT_LEFT = { op: 'cast', bits: '$w', fill: b0, x: '$s' };
	const SHIFTED_LEFT = { op: 'shiftl', x: { op: 'cast', bits: '$iw', fill: b0, x: '$x' }, y: '$n', fill: b0 };

	// the carry flag is shifted in and out of the value, but the result does not use it.
	function shift(e, follow) {
		let o = h.match(SHIFT_RIGHT, e.x);
		const right = o && h.match(SHIFTED_RIGHT, follow(o.s));
		const isCarryBit = c => !!c && ((c.op === 'var' && c.name === 'cf') || (c.op === 'bitv' && c.bits === 1) || c.op === 'b0' || c.op === 'b1');
		if (right && isCarryBit(right.c)) {
			return { op: 'cast', bits: o.w, fill: b0, x: { op: 'shiftr', x: right.x, y: right.n, fill: right.f } };
		}
		o = h.match(SHIFT_LEFT, e.x);
		const left = o && o.s && o.s.op === 'var' && h.match(SHIFTED_LEFT, follow(o.s));
		if (left && left.iw === o.w + 1) {
			return { op: 'cast', bits: o.w, fill: b0, x: { op: 'shiftl', x: left.x, y: left.n, fill: b0 } };
		}
		return null;
	}

	const isNop = e => e.op === 'nop' || e.op === 'empty';
	const variable = name => ({ op: 'var', name });
	const DIVISOR_IS_ZERO = { op: 'is_zero', x: variable('_src') };
	const QUOTIENT_FITS = { op: 'eq', y: variable('_quotient') };

	const REMAINDER = { op: 'sub', x: variable('_dividend'), y: { op: 'mul', x: variable('_quotient'), y: variable('_src') } };

	// idiv: _dividend - _quotient * _src => _dividend % _src (with the sign of the dividend, as in C)
	function remainder(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (h.match(REMAINDER, e)) {
			return { op: 'smod', x: e.x, y: e.y.y };
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = remainder(e[k]);
		});
		return n;
	}

	// div/idiv: the CPU raises #DE when the divisor is zero or when the quotient does not
	// fit, so the instructions after it are executed only when the registers are set.
	function division(e) {
		if (e.op === 'seq') {
			const list = [];
			e.list.forEach(x => {
				const n = division(x);
				list.push(...(n.op === 'seq' ? n.list : [n]));
			});
			return { op: 'seq', list };
		} else if (e.op === 'branch' && isNop(e.t) && h.match(DIVISOR_IS_ZERO, e.cond)) {
			return division(e.f);
		} else if (e.op === 'branch' && isNop(e.f) && h.match(QUOTIENT_FITS, e.cond)) {
			return division(e.t);
		} else if (e.op === 'set') {
			return Object.assign({}, e, { x: remainder(e.x) });
		}
		return e;
	}

	return {
		effect: il => (il.op === 'seq' && il.list.length && il.list[0].op === 'set' && il.list[0].name === '_src' ? division(il) : il),
		// flat memory model: the segment bases are zero (fs and gs are used for TLS, so they are kept);
		// the real mode (16 bits) uses the segments.
		variable: (n, bits) => (bits >= 32 && SEGMENTS.includes(n.name) ? h.bitv(0n, 16) : null),
		set: (e, follow) => flags(e, follow) || shift(e, follow),
		call: (info, isSet) => (bits === 64 ? stackCall(CONVENTIONS[cc], info, isSet) : null),
	};
}
