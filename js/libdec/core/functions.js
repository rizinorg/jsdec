// SPDX-FileCopyrightText: 2017-2023 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

import Long from '../long.js';
import Utils from './utils.js';

var _compare_search = function(a, b) {
    if (a.eq(b.offset)) {
        return 0;
    } else if (a.lt(b.offset)) {
        return 1;
    }
    return -1;
};

var _compare_offsets = function(a, b) {
    return a.offset.lt(b.offset) ? -1 : (a.offset.eq(b.offset) ? 0 : 1);
};

var _compare_name = function(a, b) {
    return a.name < b.name ? -1 : (a.name == b.name ? 0 : 1);
};

var create_fcn_data = function(x) {
    if (!x) {
        return null;
    }
    return {
        offset: Long.from(x.offset, true),
        name: x.name,
        calltype: x.calltype,
        nargs: x.nargs
    };
};

/*
 * Expects the aflj json as input.
 */
export default function(aflj, sort_by_name) {
    this.data = aflj.map(function(x) {
        return create_fcn_data(x);
    }).sort(sort_by_name ? _compare_name : _compare_offsets);

    this.search = function(offset) {
        if (!Global().evars.extra.slow && offset) {
            var x = rizin.function_at(Long.from(offset, true).value);
            return create_fcn_data(x);
        }
        return offset ? Utils.search(offset, this.data, _compare_search) : null;
    };
}