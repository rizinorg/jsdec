// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Xtensa rules (see arch.js).
 */

export default function xtensa(h) {
	// true when the function rotates the register windows (entry)
	let isWindowed = false;
	return {
		scan: list => {
			isWindowed = list.some(il => h.writes(il).includes('windowbase'));
		},
		// the registers have other names before the window is rotated by entry, which
		// depend on the caller (call4, call8 or call12).
		parameters: args => (isWindowed ? args.map(a => Object.assign({}, a, { reg: null })) : args),
	};
}
