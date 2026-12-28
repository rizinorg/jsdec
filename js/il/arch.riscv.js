// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * RISC-V rules (see arch.js): the architecture has no flags and the rizin
 * lifter (librz/arch/isa/riscv) does not bind the zero register (x0) as a
 * variable, so nothing is needed yet.
 */

export default function riscv() {
	return {};
}
