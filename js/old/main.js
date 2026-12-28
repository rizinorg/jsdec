// SPDX-FileCopyrightText: 2017-2023 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2017-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: BSD-3-Clause

import libdec from './libdec.js';
import rzutil from './rzutil.js';
import Warning from './warning.js';
import Printer from './printer.js';

/**
 * Shared data accessible from everywhere.
 * @type {Object}
 */
var Shared = Global();
Shared.evars = null;
Shared.context = null;
Shared.printer = null;
Shared.argdb = null;
Shared.xrefs = null;
Shared.warning = Warning;

/**
 * pddc: each line printed by pdd becomes a comment of the instruction it comes from, as
 * <function>:<line>:<code>; the lines without code (empty, braces, comments, macros) are
 * not added.
 */
function add_code_lines(name, lines) {
	lines.forEach(function(line, i) {
		var text = line.str.trim();
		if (line.offset === undefined || /^[{}\s]*$/.test(text) || /^\/\*.*\*\/$/.test(text) || text.startsWith('#')) {
			return;
		}
		rizin.append_comment(line.offset, name + ':' + (i + 1) + ':' + text);
	});
}

function decompile_offset(architecture, fcnname) {
	var data = new rzutil.data();
	Shared.fcnname = data.graph ? data.graph.name : null;
	Shared.argdb = data.signatures;
	// af seems to break renaming.
	/* asm.pseudo breaks things.. */
	if (data.graph && data.graph.blocks.length > 0) {
		var p = new libdec.core.session(data, architecture);
		var arch_context = architecture.context(data);
		libdec.core.analysis.pre(p, architecture, arch_context);
		libdec.core.decompile(p, architecture, arch_context);
		libdec.core.analysis.post(p, architecture, arch_context);
		libdec.core.print(p);
	} else if (Shared.evars.extra.allfunctions) {
		Shared.context.printLog('Error: Please analyze the ' + fcnname + ' first.', true);
	} else {
		Shared.context.printLog('Error: no data available.\nPlease analyze the function/binary first.', true);
	}
}

// old decompiler (libdec), used when the architecture does not support RzIL.
export default function libdec_oldmain() {
	var lines = null;
	var errors = [];
	var log = [];
	try {
		Shared.evars = rzutil.evars(process.args);
		rzutil.sanitize(true, Shared.evars);
		if (rzutil.check_args(process.args)) {
			rzutil.sanitize(false, Shared.evars);
			return;
		}

		// theme (requires to be initialized after evars)
		Shared.printer = new Printer();

		var architecture = libdec.archs[Shared.evars.arch];

		if (architecture) {
			Shared.context = new libdec.context();
			var current = rizin.offset();
			if (Shared.evars.extra.allfunctions) {
				var functions = rizin.functions();
				functions.forEach(function(x) {
					if (x.name.startsWith('sym.imp.') || x.name.startsWith('loc.imp.')) {
						return;
					}
					rizin.seek(x.offset);
					Shared.context.printLine("", x.offset);
					Shared.context.printLine(Shared.printer.theme.comment('/* name: ' + x.name + ' @ 0x' + x.offset.toString(16) + ' */'), x.offset);
					decompile_offset(architecture, x.name);
				});
				rizin.seek(current);
				var o = Shared.context;
				Shared.context = new libdec.context();
				Shared.context.macros = o.macros;
				Shared.context.dependencies = o.dependencies;
				Shared.context.printLine(Shared.printer.theme.comment('/* jsdec pseudo code output */'), current);
				Shared.context.printLine(Shared.printer.theme.comment('/* ' + Shared.evars.extra.file + ' */'), current);
				if (['java', 'dalvik'].indexOf(Shared.evars.arch) < 0) {
					Shared.context.printMacros(true);
					Shared.context.printDependencies(true);
				}
				o.lines = Shared.context.lines.concat(o.lines);
				Shared.context = o;
			} else {
				decompile_offset(architecture, null);
			}
			errors = errors.concat(Shared.context.errors);
			log = log.concat(Shared.context.log);
			lines = Shared.context.lines;
		} else {
			errors.push(Shared.evars.arch + ' is not currently supported.\n' +
				'Please open an enhancement issue at https://github.com/rizinorg/jsdec/issues\n' +
				libdec.supported());
		}
		rzutil.sanitize(false, Shared.evars);
	} catch (e) {
		errors.push(rzutil.debug(Shared.evars, e));
	}

	if (!Shared.printer) {
		Shared.printer = new Printer();
	}
	if (lines && Shared.evars && Shared.evars.extra.ascodeline) {
		add_code_lines(Shared.fcnname, lines);
		lines = null;
	}
	Shared.printer.flushOutput(lines, errors, log);
}
