// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * C166 rules (see arch.js).
 *
 * The rizin lifter (librz/arch/isa/c166/c166_il.c) has only the word registers, while
 * the ISA uses also the bytes of r0-r7 (rl0 and rh0 are the low and the high byte of r0):
 * movb rl4, x is lifted as r4 = (r4 & 0xff00) | x. Here r0-r7 are kept as their bytes:
 * a read of rN is APPEND(rhN, rlN), a write of a byte sets only that byte and a write of
 * the word sets both; the folding joins the bytes again where the word is used.
 */

const b0 = { op: 'b0' };
const BYTES = 8;
const variable = name => ({ op: 'var', name, kind: 'global' });
const set = (name, x) => ({ op: 'set', name, x });
const lower = x => ({ op: 'cast', bits: BYTES, fill: b0, x });
const higher = x => lower({ op: 'shiftr', fill: b0, x, y: { op: 'bitv', bits: 8, value: 8n } });

// rN => [rlN, rhN], for r0-r7
const HALVES = new Map([0, 1, 2, 3, 4, 5, 6, 7].map(n => ['r' + n, ['rl' + n, 'rh' + n]]));

export default function c166(h) {
	const isMask = (e, value) => !!e && e.op === 'bitv' && e.value === value;
	// APPEND(rhN, rlN), which is how rN is read
	const isWord = (e, name) => {
		const [low, high] = HALVES.get(name);
		return !!e && e.op === 'append' && e.x.op === 'var' && e.x.name === high && e.y.op === 'var' && e.y.name === low;
	};
	// the operand which is not the other byte of rN: (rN & keep) | x => x
	const byteOf = (e, name, keep) => {
		if (!e || e.op !== 'logor') {
			return null;
		}
		const kept = y => y.op === 'logand' && ((isWord(y.x, name) && isMask(y.y, keep)) || (isWord(y.y, name) && isMask(y.x, keep)));
		if (kept(e.x)) {
			return e.y;
		}
		return kept(e.y) ? e.x : null;
	};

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
	 * The writes of rN: a write of the low byte sets rlN, one of the high byte sets rhN
	 * and one of the whole word sets both.
	 */
	function effect(il) {
		const locals = new Map();
		const out = [];
		for (const e of h.flatten(il)) {
			if (e.op === 'set' && e.local) {
				locals.set(e.name, resolve(e.x, locals));
			}
			if (e.op !== 'set' || e.local || !HALVES.has(e.name)) {
				out.push(e);
				continue;
			}
			const [low, high] = HALVES.get(e.name);
			const x = resolve(e.x, locals);
			const byte = byteOf(x, e.name, 0xff00n);
			if (byte) {
				// rN = (rN & 0xff00) | x => rlN = x
				out.push(set(low, lower(byte)));
				continue;
			}
			const upper = byteOf(x, e.name, 0xffn);
			if (upper && upper.op === 'shiftl' && isMask(upper.y, 8n)) {
				// rN = (rN & 0xff) | (x << 8) => rhN = x
				out.push(set(high, lower(upper.x)));
				continue;
			}
			out.push(set(low, lower(e.x)), set(high, higher(e.x)));
		}
		return out.length === 1 ? out[0] : { op: 'seq', list: out };
	}

	return {
		registers: [...HALVES.values()].flat().map(name => ({ name, bits: BYTES })),
		pair: name => HALVES.get(name) || null,
		// a result of 8 bits is in the low byte (i.e. rl4 of an unsigned char)
		returned: (reg, isPointer, bits) => (!isPointer && bits > 0 && bits <= BYTES && HALVES.has(reg) ? HALVES.get(reg)[0] : reg),
		// rN => APPEND(rhN, rlN)
		variable: node => {
			if (node.op !== 'var' || node.kind === 'local' || !HALVES.has(node.name)) {
				return null;
			}
			const [low, high] = HALVES.get(node.name);
			return { op: 'append', x: variable(high), y: variable(low) };
		},
		effect,
	};
}
