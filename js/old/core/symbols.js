// SPDX-FileCopyrightText: 2018-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

import Utils from './utils.js';
import Int64 from '../int64.js';

var _compare = function(a, b) {
	if (a == b.location) {
		return 0;
	} else if (a < b.location) {
		return 1;
	}
	return -1;
};

var _compare_locations = function(a, b) {
	return a.location < b.location ? -1 : (a.location == b.location ? 0 : 1);
};

/*
 * Expects the rizin.symbols() data as input; when running within rizin
 * the symbols are requested via rizin.symbol_at(address, paddr).
 */
export default function(symbols) {
	const paddr = Global().evars.honor.paddr;
	this.data = symbols.map(function(x) {
		return {
			location: paddr ? x.paddr : x.vaddr,
			value: x.name,
		};
	}).filter(function(x) {
		return x.location != Int64.UT64_MAX;
	}).sort(_compare_locations);
	this.search = function(address) {
		if (!address) {
			return null;
		} else if (rizin) {
			return rizin.symbol_at(address, paddr);
		}
		var r = Utils.search(address, this.data, _compare);
		return r ? r.value : null;
	};
}
