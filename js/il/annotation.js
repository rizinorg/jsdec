// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Annotated code (pddA, used by cutter): the text of the code plus the annotations,
 * { code, annotations }, in the same format of the default decompiler (see
 * c/jsdec-cutter.c, which converts them to RzAnnotatedCode).
 *
 * The annotations are built from the tokens (see tokens.js), nothing is parsed back
 * from the text:
 * - a mark starts the range of the code of its instruction (type offset), which ends
 *   at the next mark or at the end of the line; the first mark of a line starts at
 *   the start of the line; the declaration of the function (the line with its name
 *   and without marks) is the code of its entry;
 * - the kind of a token gives its syntax highlight, and the tokens which refer to
 *   something (a function, a string, a number, a variable) have also a reference.
 *
 * start and end are offsets in bytes of the UTF-8 code, as RzAnnotatedCode expects;
 * the addresses are decimal strings, because they can be larger than 2^53.
 */

import { K, cat } from './tokens.js';

// syntax highlight of the token kinds; the others (i.e. plain, label) have none.
const HIGHLIGHT = {
	keyword: 'keyword',
	type: 'datatype',
	comment: 'comment',
	number: 'constant_variable',
	string: 'global_variable',
	call: 'function_name',
	function: 'function_name',
	register: 'local_variable',
	variable: 'local_variable',
};

// bytes of a string in UTF-8
function utf8(text) {
	let size = 0;
	for (const c of text) {
		const cp = c.codePointAt(0);
		size += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
	}
	return size;
}

// value of a number printed by the decompiler (i.e. 5, 0x10, -1), or null (i.e. a float).
function number(text) {
	if (!/^-?(0x[0-9a-fA-F]+|[0-9]+)$/.test(text)) {
		return null;
	}
	const negative = text[0] === '-';
	const value = BigInt(negative ? text.substring(1) : text);
	return BigInt.asUintN(64, negative ? -value : value);
}

/**
 * The code of each instruction in a line (token list with marks): [[start, address]], where
 * start is in bytes from the start of the line and address is a decimal string. The code
 * before the first mark belongs to it; the declaration of the function (the line with its
 * name and without marks) is the code of its entry.
 * @param {Array} tokens - the line
 * @param {BigInt} entry - address of the function
 * @returns {Array}
 */
export function lineOffsets(tokens, entry) {
	const ranges = [];
	let size = 0;
	let declaration = false;
	for (const [kind, text] of cat(tokens)) {
		declaration = declaration || kind === K.function;
		if (kind !== K.mark) {
			size += utf8(text);
			continue;
		}
		const last = ranges[ranges.length - 1];
		if (!last) {
			ranges.push([0, text]);
		} else if (last[0] === size) {
			// two marks at the same place: the last one is the code which follows.
			last[1] = text;
		} else if (last[1] !== text) {
			ranges.push([size, text]);
		}
	}
	if (declaration && !ranges.length) {
		ranges.push([0, entry.toString()]);
	}
	return ranges;
}

class Annotations {
	/**
	 * @param {BigInt} entry - address of the function
	 * @param {Map} variables - name => true when it is an argument, of the variables of rizin
	 * @param {Set} params - names of the arguments of the function
	 */
	constructor(entry, variables, params) {
		this.entry = entry;
		this.variables = variables;
		this.params = params;
		this.code = '';
		this.size = 0;
		this.list = [];
	}

	add(start, end, type, extra) {
		if (end > start) {
			this.list.push(Object.assign({ start, end, type }, extra));
		}
	}

	// annotations of a token which starts at the given offset.
	token(start, kind, text, address) {
		const end = start + utf8(text);
		let highlight = HIGHLIGHT[kind];
		if (kind === K.number) {
			const value = number(text);
			if (value !== null) {
				this.add(start, end, 'constant_variable', { offset: value.toString() });
			}
		} else if (kind === K.string && address !== undefined) {
			this.add(start, end, 'global_variable', { offset: address.toString() });
		} else if (kind === K.call && address !== undefined) {
			this.add(start, end, 'function_name', { name: text, offset: address.toString() });
		} else if (kind === K.function) {
			this.add(start, end, 'function_name', { name: text, offset: this.entry.toString() });
		} else if (kind === K.variable && address !== undefined) {
			// a global variable, i.e. a relocated value
			highlight = 'global_variable';
			this.add(start, end, 'global_variable', { offset: address.toString() });
		} else if (kind === K.variable) {
			// only the variables of rizin can be renamed or retyped.
			const isArg = this.variables.has(text) ? this.variables.get(text) : this.params.has(text);
			highlight = isArg ? 'function_parameter' : 'local_variable';
			if (this.variables.has(text)) {
				this.add(start, end, highlight, { name: text });
			}
		}
		if (highlight) {
			this.add(start, end, 'syntax_highlight', { syntax_highlight: highlight });
		}
	}

	// adds a line (token list) to the code.
	line(tokens) {
		const begin = this.size;
		const ranges = lineOffsets(tokens, this.entry);
		for (const [kind, text, address] of cat(tokens)) {
			if (kind === K.mark) {
				continue;
			}
			this.token(this.size, kind, text, address);
			this.code += text;
			this.size += utf8(text);
		}
		ranges.forEach(([start, offset], i) => {
			const end = i + 1 < ranges.length ? begin + ranges[i + 1][0] : this.size;
			this.add(begin + start, end, 'offset', { offset });
		});
		this.code += '\n';
		this.size += 1;
	}

	result() {
		// the offsets first, then the references and the highlights of the same range.
		const order = a => (a.type === 'offset' ? 0 : a.type === 'syntax_highlight' ? 2 : 1);
		this.list.sort((a, b) => a.start - b.start || order(a) - order(b));
		return { code: this.code, annotations: this.list };
	}
}

/**
 * Annotated code of the lines (token lists with marks).
 * @param {Array} lines - the lines of code
 * @param {BigInt} entry - address of the function
 * @param {Set} params - names of the arguments of the function
 * @returns {Object} { code, annotations }
 */
export default function annotate(lines, entry, params) {
	const variables = new Map(rizin.variables().map(v => [v.name, !!v.arg]));
	const annotations = new Annotations(entry, variables, params);
	lines.forEach(line => annotations.line(line));
	return annotations.result();
}
