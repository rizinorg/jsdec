// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Rules of the architectures whose lifter has only the whole registers, while the ISA
 * uses also their halves (i.e. rl4 and rh4 of r4 of the C166, al and ah of acc of the
 * TMS320C28x): a write of a half is lifted as r = (r & keep) | x, a read of it as
 * (cast half r) or (cast half (r >> half)).
 *
 * registerHalves keeps such a register as its halves: a read of it is APPEND(high, low),
 * a write of a half sets only that half and a write of the whole register sets both; the
 * folding joins the halves again where the whole register is used.
 *
 * keptHalves keeps both the register and its halves, for the code which uses mostly the
 * whole register: a read of a half is the half, a write of a half sets the half and then
 * the register from it, a write of the register sets it and then both halves; the ones
 * which are not used are removed with the dead code.
 */

const b0 = { op: 'b0' };
const variable = name => ({ op: 'var', name, kind: 'global' });
const set = (name, x) => ({ op: 'set', name, x });

/**
 * Replaces the locals of the instruction with their values (already resolved when they
 * were set: a local can be set again from its old value), to match the writes.
 */
function resolve(e, locals) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (e.op === 'var' && e.kind === 'local' && locals.has(e.name)) {
		return locals.get(e.name);
	}
	const n = Array.isArray(e) ? [] : {};
	Object.keys(e).forEach(k => {
		n[k] = resolve(e[k], locals);
	});
	return n;
}

/**
 * Returns { registers, pair, returned, variable, effect } (see arch.js) of the halves.
 * @param {object} h - the helpers of arch.js
 * @param {Map} halves - name of the register => [low, high]
 * @param {number} half - bits of each half
 */
export default function registerHalves(h, halves, half) {
	const HALF = BigInt(half);
	const LOW = (1n << HALF) - 1n;
	const lower = x => ({ op: 'cast', bits: half, fill: b0, x });
	const higher = x => lower({ op: 'shiftr', fill: b0, x, y: h.bitv(HALF, 8) });
	const isMask = (e, value) => !!e && e.op === 'bitv' && e.value === value;
	// APPEND(high, low), which is how the register is read
	const isWhole = (e, name) => {
		const [low, high] = halves.get(name);
		return !!e && e.op === 'append' && e.x.op === 'var' && e.x.name === high && e.y.op === 'var' && e.y.name === low;
	};
	// the operand which is not the other half of the register: (r & keep) | x => x
	const halfOf = (e, name, keep) => {
		if (!e || e.op !== 'logor') {
			return null;
		}
		const kept = y => y.op === 'logand' && ((isWhole(y.x, name) && isMask(y.y, keep)) || (isWhole(y.y, name) && isMask(y.x, keep)));
		if (kept(e.x)) {
			return e.y;
		}
		return kept(e.y) ? e.x : null;
	};

	/**
	 * The writes of the registers: a write of the low half sets the low register, one of
	 * the high half sets the high register and one of the whole register sets both.
	 */
	function effect(il) {
		const locals = new Map();
		const out = [];
		for (const e of h.flatten(il)) {
			if (e.op === 'set' && e.local) {
				locals.set(e.name, resolve(e.x, locals));
			}
			if (e.op !== 'set' || e.local || !halves.has(e.name)) {
				out.push(e);
				continue;
			}
			const [low, high] = halves.get(e.name);
			const x = resolve(e.x, locals);
			const bits = 2 * half;
			const part = halfOf(x, e.name, ((1n << BigInt(bits)) - 1n) ^ LOW);
			if (part) {
				// r = (r & high mask) | x => low = x
				out.push(set(low, lower(part)));
				continue;
			}
			const upper = halfOf(x, e.name, LOW);
			if (upper && upper.op === 'shiftl' && isMask(upper.y, HALF)) {
				// r = (r & low mask) | (x << half) => high = x
				out.push(set(high, lower(upper.x)));
				continue;
			}
			out.push(set(low, lower(e.x)), set(high, higher(e.x)));
		}
		return out.length === 1 ? out[0] : { op: 'seq', list: out };
	}

	return {
		registers: [...halves.values()].flat().map(name => ({ name, bits: half })),
		pair: name => halves.get(name) || null,
		// a result which fits in a half is in the low one (i.e. rl4 of an unsigned char)
		returned: (reg, isPointer, bits) => (!isPointer && bits > 0 && bits <= half && halves.has(reg) ? halves.get(reg)[0] : reg),
		// r => APPEND(high, low)
		variable: node => {
			if (node.op !== 'var' || node.kind === 'local' || !halves.has(node.name)) {
				return null;
			}
			const [low, high] = halves.get(node.name);
			return { op: 'append', x: variable(high), y: variable(low) };
		},
		effect,
	};
}

/**
 * Returns { registers, pair, keepsPairs, returned, effect } (see arch.js) of the halves,
 * kept together with their registers.
 * @param {object} h - the helpers of arch.js
 * @param {Map} halves - name of the register => [low, high]
 * @param {number} half - bits of each half
 */
export function keptHalves(h, halves, half) {
	const HALF = BigInt(half);
	const LOW = (1n << HALF) - 1n;
	const HIGH = ((1n << (2n * HALF)) - 1n) ^ LOW;
	const bits = 2 * half;
	const lower = x => ({ op: 'cast', bits: half, fill: b0, x });
	const higher = x => lower({ op: 'shiftr', fill: b0, x, y: h.bitv(HALF, 8) });
	const wider = x => ({ op: 'cast', bits, fill: b0, x });
	const isMask = (e, value) => !!e && e.op === 'bitv' && e.value === value;
	const isRegister = (e, name) => !!e && e.op === 'var' && e.kind !== 'local' && e.name === name;
	const owner = e => (e && e.op === 'var' && e.kind !== 'local' && halves.has(e.name) ? e.name : null);

	// the half read by the expression: (cast half r) => low, (cast half (r >> half)) => high
	function readOf(e) {
		if (e.op !== 'cast' || e.bits !== half) {
			return null;
		}
		const low = owner(e.x);
		if (low) {
			return halves.get(low)[0];
		}
		const shifted = e.x.op === 'shiftr' && isMask(e.x.y, HALF) && (!e.x.fill || e.x.fill.op === 'b0') ? owner(e.x.x) : null;
		return shifted ? halves.get(shifted)[1] : null;
	}

	// the reads of the halves become the halves
	function reads(e) {
		if (!e || typeof e !== 'object') {
			return e;
		}
		if (Array.isArray(e)) {
			return e.map(reads);
		}
		const name = readOf(e);
		if (name) {
			return variable(name);
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : reads(e[k]);
		});
		return n;
	}

	// the operand which is not the kept half of the register: (r & keep) | x => x
	const halfOf = (e, name, keep) => {
		if (!e || e.op !== 'logor') {
			return null;
		}
		const kept = y => y.op === 'logand' && ((isRegister(y.x, name) && isMask(y.y, keep)) || (isRegister(y.y, name) && isMask(y.x, keep)));
		if (kept(e.x)) {
			return e.y;
		}
		return kept(e.y) ? e.x : null;
	};

	/**
	 * The writes of the registers and of their halves (see keptHalves).
	 */
	function effect(il) {
		const locals = new Map();
		const out = [];
		for (const original of h.flatten(il)) {
			const e = reads(original);
			if (e.op === 'set' && e.local) {
				locals.set(e.name, resolve(e.x, locals));
			}
			if (e.op !== 'set' || e.local || !halves.has(e.name)) {
				out.push(e);
				continue;
			}
			const name = e.name;
			const [low, high] = halves.get(name);
			const x = resolve(e.x, locals);
			const part = halfOf(x, name, HIGH);
			if (part) {
				// r = (r & high mask) | x => low = x; r = (r & high mask) | low
				out.push(set(low, lower(part)));
				out.push(set(name, { op: 'logor', x: { op: 'logand', x: variable(name), y: h.bitv(HIGH, bits) }, y: wider(variable(low)) }));
				continue;
			}
			const upper = halfOf(x, name, LOW);
			if (upper && upper.op === 'shiftl' && isMask(upper.y, HALF)) {
				// r = (r & low mask) | (x << half) => high = x; r = (r & low mask) | (high << half)
				out.push(set(high, lower(upper.x)));
				const shifted = { op: 'shiftl', fill: b0, x: wider(variable(high)), y: h.bitv(HALF, 8) };
				out.push(set(name, { op: 'logor', x: { op: 'logand', x: variable(name), y: h.bitv(LOW, bits) }, y: shifted }));
				continue;
			}
			out.push(e, set(low, lower(variable(name))), set(high, higher(variable(name))));
		}
		return out.length === 1 ? out[0] : { op: 'seq', list: out };
	}

	return {
		registers: [...halves.values()].flat().map(name => ({ name, bits: half })),
		pair: name => halves.get(name) || null,
		keepsPairs: true,
		// a result which fits in a half is in the low one (i.e. al of an int of the C28x)
		returned: (reg, isPointer, bits) => (!isPointer && bits > 0 && bits <= half && halves.has(reg) ? halves.get(reg)[0] : reg),
		effect,
	};
}
