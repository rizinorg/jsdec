// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * SPARC rules (see arch.js).
 *
 * The calling convention has the registers seen by the called function, after its
 * save (i0-i5); the caller sets the same ones as o0-o5, in its register window.
 */

export default function sparc() {
	return {
		args: names => names.map(name => name.replace(/^i(?=[0-5]$)/, 'o')),
	};
}
