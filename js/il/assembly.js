// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Side by side view of the assembly and of the pseudo code (pdda, jsdec.asm).
 *
 * The lines of code contain marks, which are tokens without text that tell the
 * instructions they come from; layout() moves them to the left column.
 * Each instruction is shown once, next to the first line which has its mark; the
 * ones without code (i.e. simplified or inlined) are not shown.
 */

import { K, cat, tok, plain } from './tokens.js';

const TITLE = '; assembly';
const MARGIN = '    ';

const isMark = token => token[0] === K.mark;

// number of characters (not of UTF-16 units)
const length = text => Array.from(text).length;

class Assembly {
	/**
	 * @param {Object} graph - result of rizin.il_graph()
	 * @param {Function|null} color - color(op) => colored disassembly; null for no colors
	 */
	constructor(graph, color) {
		this.name = graph.name;
		this.color = color;
		// address (string) => instruction
		this.ops = new Map();
		graph.blocks.forEach(b => b.ops.forEach(op => this.ops.set(op.offset.toString(), op)));
	}

	// mark of an instruction, or null when it was added by the decompiler.
	mark(op) {
		return op && !op.synthetic ? tok(K.mark, op.offset.toString()) : null;
	}

	// adds the mark to the lines of the code of an instruction (layout() shows it only once).
	lines(op, lines) {
		const mark = this.mark(op);
		return mark ? lines.map(line => cat(mark, line)) : lines;
	}

	/**
	 * Adds the left column to the lines; the first two are the header and the
	 * declaration of the function.
	 */
	layout(lines) {
		const shown = new Set();
		// [address (string) or null, code]
		const rows = [];
		lines.forEach(line => {
			const code = line.filter(t => !isMark(t));
			// the same branch can be used more than once by a condition.
			const marks = Array.from(new Set(line.filter(isMark).map(t => t[1]))).filter(a => !shown.has(a));
			marks.forEach(a => shown.add(a));
			const last = marks.pop() || null;
			// a condition can come from many branches (i.e. a && b)
			marks.forEach(a => rows.push([a, []]));
			rows.push([last, code]);
		});

		const digits = rows.reduce((n, [a]) => (a ? Math.max(n, BigInt(a).toString(16).length) : n), 8);
		const cells = rows.map(([a]) => {
			if (!a) {
				return { text: [], size: 0 };
			}
			const op = this.ops.get(a);
			const disasm = op.disasm || '(invalid)';
			const address = '0x' + BigInt(a).toString(16).padStart(digits, '0');
			return {
				text: cat(tok(K.offset, address), ' ', (op.disasm && this.color && this.color(op)) || disasm),
				size: address.length + 1 + length(disasm),
			};
		});
		const width = cells.reduce((n, c) => Math.max(n, c.size), TITLE.length);
		[TITLE, '; (fcn) ' + this.name + ' ()'].forEach((title, i) => {
			// the name can be longer than any instruction, and it is already in the code.
			if (length(title) <= width) {
				cells[i] = { text: cat(tok(K.comment, title)), size: length(title) };
			}
		});
		return rows.map(([, code], i) => cat(MARGIN, cells[i].text, ' '.repeat(width - cells[i].size), code.length && plain(code) ? ' | ' : ' |', code));
	}
}

export default Assembly;
