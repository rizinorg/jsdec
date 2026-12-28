// SPDX-FileCopyrightText: 2019-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/*
 * Expects the rizin.classes() data as input ({ name, offset }).
 */
export default function(classes) {
	var data = {};
	classes.forEach(function(x) {
		data[x.offset.toString()] = x.name;
	});
	this.data = data;
	this.search = function(address) {
		if (address) {
			return this.data[address.toString()];
		}
		return null;
	};
}
