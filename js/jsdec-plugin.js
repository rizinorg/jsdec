// SPDX-FileCopyrightText: 2017-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2017-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: BSD-3-Clause

import libdec_oldmain from './old/main.js';
import ildec_main, { supports as ilsupports } from './il/main.js';

/**
 * The RzIL context of the current architecture, when the RzIL decompiler
 * can be used with these options, otherwise null.
 * @param {string[]} args - options of the command (process.args)
 * @returns {Object|null}
 */
function il_context(args) {
	if (!rizin.config_bool('jsdec.il') || !ilsupports(args)) {
		return null;
	}
	return rizin.il_context();
}

function main() {
	var context = il_context(process.args);
	if (context) {
		ildec_main(process.args, context);
	} else {
		libdec_oldmain();
	}
}

main();
