// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * GameBoy rules (see arch.js).
 *
 * The rizin lifter (librz/arch/isa/gb/gb_il.inc) has only the 8 bits registers: the pairs
 * are rebuilt by pairs.js.
 */

import registerPairs from './pairs.js';

export default function gb(h) {
	return Object.assign(registerPairs(h, { bc: ['c', 'b'], de: ['e', 'd'], hl: ['l', 'h'] }), {
		usesRegisters: true,
		// enables the interrupts
		system: name => name === 'ime',
	});
}
