// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * PowerPC rules (see arch.js): some instructions (i.e. lwbrx) use the value 0
 * instead of the register when rA is r0, which the rizin lifter
 * (librz/arch/isa/ppc) reads as a variable named "0".
 */

export default function ppc(h) {
	return {
		variable: (n, bits) => (n.name === '0' ? h.bitv(0n, bits) : null),
	};
}
