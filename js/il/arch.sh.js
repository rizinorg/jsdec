// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * SuperH rules (see arch.js).
 *
 * r0-r7 have two banks, selected by the status register (SR.MD and SR.RB), so the
 * rizin lifter (librz/arch/isa/sh/sh_il.c) checks them on each access:
 *   read:  _priv ? r1b : r1
 *   write: if (_priv) { r1b = _regv; } else { r1 = _regv; }
 * and the opposite for the registers of the other bank (Rn_BANK of ldc and stc).
 * Which bank is selected is known only at runtime, but it cannot change within a
 * function which does not write SR: there r1 is the register of the selected bank
 * (whichever it is) and r1b the one of the other bank. When the function writes
 * SR, the checks are kept; the same for any other use of the privileged mode.
 * The checks are always kept when jsdec.il.sh.fixed.bank is false.
 */

const PRIVILEGED = '_priv';
const BANK_SELECTION = ['sr_r', 'sr_d'];

const BANKED = /^r[0-7]b?$/;
const OTHER_BANK = /^r[0-7]b$/;

// registers (and bits of SR) which control the CPU: exceptions, interrupts, FPU and register bank.
const SYSTEM = /^(vbr|ssr|spc|sgr|dbr|sr_[ibfrd])$/;

const isPrivileged = e => !!e && e.op === 'var' && e.name === PRIVILEGED;

// true when the names are the same register in the two banks (in any order).
const isBanked = (a, b) => BANKED.test(a) && BANKED.test(b) && (a === b + 'b' || b === a + 'b');

/**
 * Replaces the checks with their result when _priv is false: the names are
 * relative to the selected bank, so this is not an assumption on its value.
 */
function selectBank(e) {
	if (!e || typeof e !== 'object') {
		return e;
	}
	if (Array.isArray(e)) {
		return e.map(selectBank);
	}
	if (e.op === 'ite' && isPrivileged(e.cond) && e.x.op === 'var' && e.y.op === 'var' && isBanked(e.x.name, e.y.name)) {
		return e.y;
	}
	if (e.op === 'branch' && isPrivileged(e.cond) && e.t && e.f && e.t.op === 'set' && e.f.op === 'set' && isBanked(e.t.name, e.f.name)) {
		return selectBank(e.f);
	}
	const n = {};
	Object.keys(e).forEach(k => {
		n[k] = k === 'op' ? e[k] : selectBank(e[k]);
	});
	return n;
}

/**
 * @param {Object} h - helpers of arch.js
 * @param {boolean} enabled - jsdec.il.sh.fixed.bank
 */
export default function superh(h, enabled) {
	let fixedBank = enabled;
	return {
		scan: list => {
			fixedBank = enabled && !list.some((il, i) => {
				const names = h.writes(il);
				if (!BANK_SELECTION.some(name => names.includes(name))) {
					return false;
				}
				// rte leaves the function, but its delay slot already uses the restored SR.
				const slot = list[i + 1];
				return !h.contains(il, 'jmp') || (!!slot && h.writes(slot).concat(h.reads(slot)).some(name => BANKED.test(name)));
			});
		},
		effect: il => (fixedBank ? selectBank(il) : il),
		// the other bank is used only to share values with the rest of the system.
		system: name => SYSTEM.test(name) || (fixedBank && OTHER_BANK.test(name)),
	};
}
