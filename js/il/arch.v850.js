// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * V850 rules (see arch.js).
 *
 * The flags are bits of PSW, which has also the bits that control the CPU (i.e. the
 * interrupts). Here each flag is a register of its own, so the ones which are not used
 * disappear; PSW is written only by the instructions which change the other bits.
 * The formulas mirror the ones of the rizin lifter (librz/arch/isa/v850/v850_il.c).
 */

const PSW = 'PSW';

// bit of PSW => name of the flag
const FLAGS = ['z', 's', 'ov', 'cy', 'sat'];
const FLAGS_MASK = 0x1fn;
const ALL = 0xffffffffn;

const isPSW = e => !!e && e.op === 'var' && e.name === PSW;
const isFalse = e => !!e && e.op === 'b0';

export default function v850(h) {
	const { msb, xor, slt } = h;
	const number = value => h.bitv(value, 32);
	const flag = name => ({ op: 'var', name, kind: 'global', bits: 1 });
	const set = (name, x) => ({ op: 'set', name, local: false, x });

	// (PSW >> n) & 1
	const FLAG_READ = h.inv(h.isZero({ op: 'logand', x: { op: 'shiftr', x: { op: 'var', name: PSW }, y: { op: 'bitv', value: '$n' }, fill: { op: 'b0' } }, y: { op: 'bitv', value: 1n } }));
	const readBit = n => h.inv(h.isZero({ op: 'logand', x: { op: 'shiftr', x: flag(PSW), y: number(BigInt(n)), fill: { op: 'b0' } }, y: number(1n) }));
	// PSW & mask
	const KEPT = { op: 'logand', x: { op: 'var', name: PSW }, y: { op: 'bitv', value: '$mask' } };
	// (c ? 1 : 0) << n
	const FIELD = { op: 'shiftl', x: { op: 'ite', cond: '$c', x: { op: 'bitv', value: 1n }, y: { op: 'bitv', value: 0n } }, y: { op: 'bitv', value: '$n' } };

	// the whole PSW, with the current values of the flags
	const wholePSW = () => FLAGS.reduce((e, name, i) => ({
		op: 'logor',
		x: e,
		y: { op: 'shiftl', x: { op: 'ite', cond: flag(name), x: number(1n), y: number(0n) }, y: number(BigInt(i)), fill: { op: 'b0' } },
	}), { op: 'logand', x: { op: 'var', name: PSW, kind: 'global' }, y: number(ALL & ~FLAGS_MASK) });

	function read(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(read);
		}
		const o = h.match(FLAG_READ, e);
		if (o && FLAGS[Number(o.n)]) {
			return flag(FLAGS[Number(o.n)]);
		} else if (isPSW(e)) {
			return wholePSW();
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : write(e[k]);
		});
		return n;
	}

	// (c0 ? 1 : 0) << n0 | (c1 ? 1 : 0) << n1 ... => Map of n => c, or null
	function fields(e, out = new Map()) {
		if (e.op === 'logor') {
			return fields(e.x, out) && fields(e.y, out);
		}
		const o = h.match(FIELD, e);
		return o ? out.set(o.n, o.c) : null;
	}

	// PSW = ... => the list of the effects which set the flags and the other bits
	function writePSW(e) {
		const other = e.x.op === 'logor' ? e.x.y : null;
		const kept = h.match(KEPT, other ? e.x.x : e.x);
		const values = kept && (other ? fields(other) : new Map());
		const changed = kept ? ALL & ~kept.mask : ALL;
		if (values && !(changed & FLAGS_MASK)) {
			// only the bits which control the CPU
			return [set(PSW, e.x)];
		} else if (values && !(changed & ~FLAGS_MASK)) {
			return FLAGS.map((name, i) => [name, BigInt(i)])
				.filter(([, i]) => (changed >> i) & 1n)
				.map(([name, i]) => set(name, values.has(i) ? read(values.get(i)) : { op: 'b0' }));
		}
		return [set(PSW, read(e.x))].concat(FLAGS.map((name, i) => set(name, readBit(i))));
	}

	function write(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (e.op === 'set' && e.name === PSW && !e.local) {
			const list = writePSW(e);
			return list.length === 1 ? list[0] : { op: 'seq', list };
		} else if (e.op === 'seq') {
			return { op: 'seq', list: e.list.flatMap(x => {
				const n = write(x);
				return n.op === 'seq' ? n.list : [n];
			}) };
		}
		return read(e);
	}

	const ZERO = { op: 'bitv', value: 0n };
	const xorOf = (x, y) => ({ op: 'logxor', x, y });
	const flags = h.flags([
		// ov = (x <s y) != msb (r) (sub_overflow)
		{ flag: 'ov', kind: 'sub', template: msb({ op: 'logand', x: xorOf('$x', '$y'), y: xorOf('$x', '$r') }), value: o => xor(slt(o.x, o.y), msb(o.r)) },
		// ov = (r <s x) != msb (y) (add_overflow)
		{ flag: 'ov', kind: 'add', template: msb({ op: 'logand', x: xorOf('$x', '$r'), y: xorOf('$y', '$r') }), value: o => xor(slt(o.r, o.x), msb(o.y)) },
		// s = r <s 0
		{ flag: 's', template: h.and({ op: 'sle', x: '$r', y: ZERO }, h.inv({ op: 'eq', x: '$r', y: ZERO })), value: o => msb(o.r) },
		// z = (a - b) == 0 => a == b
		{
			flag: 'z',
			template: h.isZero('$r'),
			value: (o, follow) => {
				const r = follow(o.r);
				return r && r.op === 'sub' && h.isSimple(r.x) && h.isSimple(r.y) ? h.eq(r.x, r.y) : null;
			},
		},
	]);

	return {
		registers: FLAGS.map(name => ({ name, bits: 1 })),
		system: name => name === PSW,
		effect: write,
		set: (e, follow) => (isFalse(e.x) ? null : flags(e, follow)),
	};
}
