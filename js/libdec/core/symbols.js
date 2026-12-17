// SPDX-FileCopyrightText: 2018-2023 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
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

var _virtual_compare = function(a, b) {
	return a.vaddr < b.vaddr ? -1 : (a.vaddr == b.vaddr ? 0 : 1);
};

var _physical_compare = function(a, b) {
	return a.paddr < b.paddr ? -1 : (a.paddr == b.paddr ? 0 : 1);
};

var _sanitize = function(x) {
	return x.paddr !== undefined || x.vaddr !== undefined;
};

/*
 * Expects the isj json as input; when running within rizin
 * the symbols are requested via rizin.symbols(address).
 */
export default function(isj) {
	this.data = isj.filter(_sanitize).sort(Global().evars.honor.paddr ? _physical_compare : _virtual_compare).map(function(x) {
		return {
			location: Global().evars.honor.paddr ? x.paddr : x.vaddr,
			value: (x.demname && x.demname.length > 0) ? x.demname : x.name,
		};
	});
	this.search = function(address) {
		const evars = Global().evars;
		if (!address) {
			return null;
		} else if (!Int64.is(address)) {
			address = Int64.from(address, true);
		}
		if (rizin) {
			var x = rizin.symbols(address);
			if (x.length != 1) {
				return null;
			}
			x = x[0];
			var loc = (evars.honor.paddr ? x.paddr : x.vaddr) || Int64.UT64_MAX;
			return address == loc && Int64.UT64_MAX != loc ? ((x.demname && x.demname.length > 0) ? x.demname : x.name) : null;
		}
		var r = Utils.search(address, this.data, _compare);
		return r ? r.value : null;
	};
}