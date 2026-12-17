// SPDX-FileCopyrightText: 2018-2023 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

import JSONex from './JSONex.js';
import Long from './long.js';
import libdec from './libdec.js';

export default (function() {
	var __line_cnt = 0;

	function jsdec_sanitize(enable, evar, oldstatus, newstatus) {
		rizin.config_set(evar, enable ? newstatus : oldstatus);
	}

	var padding = '                   ';
	var usages = {
		"--help": "this help message",
		"--architectures": "lists the supported architectures",
		"--all-functions": "decompile all functions",
		"--assembly": "shows pseudo next to the assembly",
		"--blocks": "shows only scopes blocks",
		"--casts": "shows all casts in the pseudo code",
		"--colors": "enables syntax colors",
		"--debug": "do not catch exceptions",
		"--issue": "generates the json used for the test suite",
		"--offsets": "shows pseudo next to the assembly offset",
		"--paddr": "all xrefs uses physical addresses instead of virtual addresses",
		"--xrefs": "shows also instruction xrefs in the pseudo code",
		"--highlight-current": "highlights the current address.",
		"--as-comment": "the decompiled code is returned to r2 as comment (via CCu)",
		"--as-code-line": "the decompiled code is returned to r2 as 'file:line code' (via CL)",
		"--as-json": "the decompiled code lines are returned as JSON",
		"--annotation": "the decompiled code lines are returned with the annotation format"
	};

	function has_option(args, name) {
		return (args.indexOf(name) >= 0);
	}

	function has_invalid_args(args) {
		for (var i = 0; i < args.length; i++) {
			if (args[i] != '' && !usages[args[i]]) {
				console.log('Invalid argument \'' + args[i] + '\'\n');
				return true;
			}
		}
		return false;
	}

	function usage() {
		console.log("jsdec [options]");
		for (var key in usages) {
			var cmd = key + padding.substr(key.length, padding.length);
			console.log("       " + cmd + " | " + usages[key]);
		}
	}

	function print_issue() {
		console.log(JSONex.stringify({
			name: 'issue_' + (new Date()).getTime(),
			arch: rizin.config_string('asm.arch'),
			archbits: rizin.config_int('asm.bits'),
			graph: rizin.graph(),
			isj: rizin.symbols(),
			Csj: rizin.strings(),
			icj: rizin.classes(),
			afvj: rizin.variables(),
			afcfj: rizin.signatures(),
			aflj: rizin.functions(),
		}));
	}

	function print_archs() {
		var archs = Object.keys(libdec.archs);
		archs.sort();
		console.log('Supported architectures: ' + archs.join(', '));
	}

	var rzutil = {
		check_args: function(args) {
			if (has_invalid_args(args)) {
				args.push('--help');
			}
			if (has_option(args, '--help')) {
				usage();
				return true;
			}
			if (has_option(args, '--issue')) {
				print_issue();
				return true;
			}
			if (has_option(args, '--architectures')) {
				print_archs();
				return true;
			}
			return false;
		},
		evars: function(args) {
			let o = {};
			o.arch = rizin.config_string('asm.arch');
			o.archbits = rizin.config_int('asm.bits');
			o.honor = {
				casts: rizin.config_bool('jsdec.casts') || has_option(args, '--casts'),
				assembly: rizin.config_bool('jsdec.asm') || has_option(args, '--assembly'),
				blocks: rizin.config_bool('jsdec.blocks') || has_option(args, '--blocks'),
				xrefs: rizin.config_bool('jsdec.xrefs') || has_option(args, '--xrefs'),
				paddr: rizin.config_bool('jsdec.paddr') || has_option(args, '--paddr'),
				offsets: has_option(args, '--offsets'),
				color: rizin.config_int('scr.color') > 0 || has_option(args, '--colors')
			};
			o.sanitize = {
				ucase: rizin.config_bool('asm.ucase'),
				pseudo: rizin.config_bool('asm.pseudo'),
				capitalize: rizin.config_bool('asm.capitalize'),
				html: rizin.config_bool('scr.html'),
				syntax: rizin.config_string('asm.syntax'),
			};
			o.extra = {
				allfunctions: has_option(args, '--all-functions'),
				ascodeline: has_option(args, '--as-code-line'),
				ascomment: has_option(args, '--as-comment'),
				debug: rizin.config_bool('jsdec.debug') || has_option(args, '--debug'),
				file: rizin.file(),
				highlights: rizin.config_bool('jsdec.highlight') || has_option(args, '--highlight-current'),
				json: has_option(args, '--as-json'),
				offset: Long.from(rizin.offset(), true),
				slow: rizin.config_bool('jsdec.slow'),
				annotation: has_option(args, '--annotation'),
			};
			o.add_comment = function(comment, offset) {
				if (!comment || comment.length < 1) {
					return;
				}
				rizin.set_comment(Long.from(offset, true).value, comment);
			};
			o.add_code_line = function(comment, offset) {
				if (comment.trim().length < 1) {
					return;
				}
				var line = __line_cnt++;
				rizin.append_comment(Long.from(offset, true).value, 'jsdec.c:' + line + ' ' + comment.replace(/\n/g, '; ') + ';');
			};

			if (o.extra.ascomment || o.extra.ascodeline) {
				o.honor.assembly = false;
				o.honor.blocks = false;
				o.honor.offsets = false;
				o.extra.json = false;
				o.honor.color = false;
				o.extra.highlights = false;
				o.extra.annotation = false;
			}

			if (o.extra.allfunctions) {
				o.extra.ascomment = false;
				o.extra.ascodeline = false;
				o.honor.assembly = false;
				o.honor.blocks = false;
				o.honor.offsets = false;
				o.extra.json = false;
				o.extra.highlights = false;
				o.extra.annotation = false;
			}

			if (o.extra.annotation) {
				o.extra.ascodeline = false;
				o.extra.ascomment = false;
				o.extra.highlights = false;
				o.extra.html = false;
				o.extra.json = false;
				o.honor.assembly = false;
				o.honor.blocks = false;
				o.honor.color = false;
				o.honor.offsets = false;
			}

			if (o.sanitize.html || !o.honor.color) {
				o.extra.highlights = false;
			}
			return o;
		},
		data: function(isfast) {
			if (isfast === undefined) {
				isfast = !rizin.config_bool('jsdec.slow');
			}
			this.arch = rizin.config_string('asm.arch');
			this.bits = rizin.config_int('asm.bits');
			this.xrefs = {
				symbols: (isfast ? [] : rizin.symbols()),
				strings: (isfast ? [] : rizin.strings()),
				functions: (isfast ? [] : rizin.functions()),
				classes: rizin.classes(),
				arguments: rizin.variables()
			};
			this.xrefs.arguments.stack = this.xrefs.arguments.stack || [];
			this.xrefs.arguments.reg = this.xrefs.arguments.reg || [];
			this.graph = rizin.graph();
			this.argdb = rizin.signatures();
		},
		sanitize: function(enable, evars) {
			if (!evars) {
				return;
			}
			var s = evars.sanitize;
			jsdec_sanitize(enable, 'asm.ucase', s.ucase, 'false');
			jsdec_sanitize(enable, 'asm.pseudo', s.pseudo, 'false');
			jsdec_sanitize(enable, 'asm.capitalize', s.capitalize, 'false');
			jsdec_sanitize(enable, 'scr.html', s.html, 'false');
			if (evars.arch == 'x86') {
				jsdec_sanitize(enable, 'asm.syntax', s.syntax, 'intel');
			}
		},
		debug: function(evars, exception) {
			rzutil.sanitize(false, evars);
			if (!evars || evars.extra.debug) {
				var msg = exception.message + ' (' + exception.name + ')';
				return 'Exception: ' + msg + '\n' + exception.stack;
			} else {
				return '\n\njsdec has crashed (info: ' + rizin.file() + ' @ ' + '0x' + rizin.offset().toString(16) + ').\n' +
					'Please report the bug at https://github.com/rizinorg/jsdec/issues\n' +
					'Use the option \'--issue\' or the command \'pddi\' to generate \n' +
					'the needed data for the issue.';
			}
		}
	};
	return rzutil;
})();
