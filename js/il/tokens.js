// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Tokens of the output: the printers build each line as a list of tokens,
 * [kind, text] pairs, and the theme renders them (with or without colors).
 * A token can have a third element, the address it refers to (i.e. the one of
 * a called function or of a string), used by the annotations (annotation.js).
 * Nothing is ever parsed back from the text.
 */

// token kinds
const K = {
	plain: 'plain',
	keyword: 'keyword',
	type: 'type',
	number: 'number',
	string: 'string',
	comment: 'comment',
	register: 'register',
	variable: 'variable',
	call: 'call',
	function: 'function',
	label: 'label',
	offset: 'offset',
	// address of an instruction, which is not part of the text (see assembly.js)
	mark: 'mark',
};

/**
 * Concatenates tokens, token lists and strings (plain text) into one token list.
 * @returns {Array} [[kind, text, address?], ...]
 */
function cat(...parts) {
	const out = [];
	const add = p => {
		if (p === null || p === undefined || p === '') {
			return;
		} else if (typeof p === 'string') {
			out.push([K.plain, p]);
		} else if ((p.length === 2 || p.length === 3) && typeof p[0] === 'string' && typeof p[1] === 'string' && K[p[0]] === p[0]) {
			// a single token
			out.push(p);
		} else {
			p.forEach(add);
		}
	};
	parts.forEach(add);
	return out;
}

// a single token; address (BigInt) is what it refers to, when it is known.
function tok(kind, text, address) {
	return address === undefined || address === null ? [kind, text] : [kind, text, address];
}

// joins token lists with a separator (string or tokens)
function join(list, separator) {
	const out = [];
	list.forEach((x, i) => {
		if (i > 0) {
			out.push(...cat(separator));
		}
		out.push(...cat(x));
	});
	return out;
}

// the text of a token list, without colors
function plain(tokens) {
	return cat(tokens)
		.filter(t => t[0] !== K.mark)
		.map(t => t[1])
		.join('');
}

// rizin palette keys of the kinds
const PALETTE = {
	keyword: 'flow',
	type: 'func_var_type',
	number: 'num',
	string: 'usrcmt',
	comment: 'comment',
	register: 'reg',
	variable: 'func_var',
	call: 'call',
	function: 'fname',
	label: 'label',
	offset: 'offset',
};

const RESET = '\x1b[0m';

class Theme {
	/**
	 * @param {Function|null} color - color(paletteKey) => escape sequence; null for no colors
	 */
	constructor(color) {
		this.escapes = new Map();
		if (!color) {
			return;
		}
		for (const kind of Object.keys(PALETTE)) {
			const escape = color(PALETTE[kind]);
			// a palette entry without a color is only a reset.
			if (escape && escape !== RESET) {
				this.escapes.set(kind, escape);
			}
		}
	}

	// renders a line (token list) into a string.
	render(tokens) {
		let out = '';
		let open = null;
		for (const [kind, text] of cat(tokens)) {
			if (kind === K.mark) {
				continue;
			}
			const escape = this.escapes.get(kind) || null;
			if (escape !== open) {
				out += (open ? RESET : '') + (escape || '');
				open = escape;
			}
			out += text;
		}
		return open ? out + RESET : out;
	}
}

export { K, cat, tok, join, plain, Theme };
