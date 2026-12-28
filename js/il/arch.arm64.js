// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * AArch64 rules (see arch.js): the rizin lifter (librz/arch/isa/arm/arm_il64.c)
 * uses the same flag helpers of ARM (arm_il_common.inc).
 */

import { formulas } from './arch.arm.js';

export default function arm64(h) {
	return { set: h.flags(formulas(h)) };
}
