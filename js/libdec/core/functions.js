// SPDX-FileCopyrightText: 2017-2023 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

import Utils from './utils.js';
import Int64 from '../int64.js';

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

var create_fcn_data = function(x) {
    if (!x) {
        return null;
    }
    return {
        offset: x.offset,
        name: x.name,
        calltype: x.calltype,
        // a count, not an address: the json data decodes it as BigInt.
        nargs: x.nargs !== undefined ? Number(x.nargs) : undefined
    };
};

/*
 * Expects the aflj json as input; when running within rizin
 * the functions are requested via rizin.function_at(offset).
 */
export default function(aflj, sort_by_name) {
    this.data = aflj.map(function(x) {
        return create_fcn_data(x);
    }).sort(sort_by_name ? _compare_name : _compare_offsets);

    this.search = function(offset) {
        if (rizin) {
            return offset ? create_fcn_data(rizin.function_at(Int64.from(offset, true))) : null;
        }
        return offset ? Utils.search(offset, this.data, _compare_search) : null;
    };
}