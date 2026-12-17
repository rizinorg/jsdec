// SPDX-FileCopyrightText: 2019-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

import Int64 from '../int64.js';

// some architectures compute signed addresses, but rizin addresses are unsigned.
function _address(value) {
	return Int64.is(value) ? Int64.u64(value) : value;
}

export default function(strings, symbols, classes) {
	this.db_strings = strings;
	this.db_symbols = symbols;
	this.db_classes = classes;
	this.find_symbol = function(address) {
		return this.db_symbols.search(_address(address));
	};
	this.find_string = function(value) {
		if (typeof value == 'string') {
			return this.db_strings.search_by_flag(value);
		}
		return this.db_strings.search(_address(value));
	};
	this.find_class = function(address) {
		return this.db_classes.search(_address(address));
	};
}
