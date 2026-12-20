// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * SPARC rules (see arch.js).
 *
 * The calling convention has the registers seen by the called function, after its
 * save (i0-i5); the caller sets the same ones as o0-o5, in its register window.
 */

export default function sparc() {
	// the arguments are in the o registers, which become the i ones after save
	const atCall = name => name.replace(/^i(?=[0-5]$)/, 'o');
	return {
		args: names => names.map(atCall),
		parameters: args => args.map(a => Object.assign({}, a, { reg: a.reg ? atCall(a.reg) : a.reg })),
	};
}
