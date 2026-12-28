// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Rules for PowerPC.
 */

// registers which hold only values of the program; the others (i.e. msr, hid0,
// the BATs) control the CPU.
const PROGRAM = /^(0|(r|f|v|vr|vs|q)\d+|cr[0-7]?|lr|ctr|tar|xer|so|ov|ca|fpscr|vscr|vrsave|pc)$/;

export default function() {
	return {
		system: name => !PROGRAM.test(name),
	};
}
