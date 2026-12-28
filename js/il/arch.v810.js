// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * V810 rules (see arch.js).
 *
 * PSW has the same flags of the V850 (without the saturation one) and the rizin lifter
 * (librz/arch/isa/v810/v810_il.c) uses the same formulas, so the rules are the ones of V850.
 */

import { pswRules } from './arch.v850.js';

// name of the flag => bit of PSW
const FLAGS = { z: 0, s: 1, ov: 2, cy: 3 };

export default function v810(h) {
	return pswRules(h, FLAGS);
}
