// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * AVR rules (see arch.js).
 *
 * The rizin lifter (librz/arch/isa/avr/avr_il.c) has only the 8 bits registers: the
 * pointers X, Y and Z are rebuilt by pairs.js.
 * The data memory is not the program memory, which is the one of the binary.
 */

import registerPairs from './pairs.js';

export default function avr(h) {
	return Object.assign(registerPairs(h, { X: ['r26', 'r27'], Y: ['r28', 'r29'], Z: ['r30', 'r31'] }), {
		harvard: true,
		// enables or disables the interrupts
		system: name => name === 'if',
	});
}
