// SPDX-FileCopyrightText: 2017-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

import Utils from './utils.js';

var _compare_search = function(a, b) {
    if (a == b.offset) {
        return 0;
    } else if (a < b.offset) {
        return 1;
    }
    return -1;
};

var _compare_offsets = function(a, b) {
    return a.offset < b.offset ? -1 : (a.offset == b.offset ? 0 : 1);
};

var _compare_name = function(a, b) {
    return a.name < b.name ? -1 : (a.name == b.name ? 0 : 1);
};

/*
 * Expects the rizin.functions() data as input ({ offset, name, calltype, nargs });
 * when running within rizin the functions are requested via rizin.function_at(offset).
 */
export default function(functions, sort_by_name) {
    this.data = functions.slice().sort(sort_by_name ? _compare_name : _compare_offsets);

    this.search = function(offset) {
        if (!offset) {
            return null;
        } else if (rizin) {
            return rizin.function_at(offset);
        }
        return Utils.search(offset, this.data, _compare_search);
    };
}
