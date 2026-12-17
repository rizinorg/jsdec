// SPDX-FileCopyrightText: 2023-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

import JSONex from './JSONex.js';
import Int64 from './int64.js';

function _new_evars(data) {
    let evars = {};
    evars.arch = data.arch;
    evars.archbits = data.bits;
    evars.honor = {
        assembly: true,
        blocks: false,
        casts: true,
        offsets: false,
        paddr: false,
        pseudo: false,
        xrefs: false,
    };
    evars.extra = {
        allfuncs: false,
        ascodeline: false,
        ascomment: false,
        debug: true,
        file: 'testsuite',
        highlights: false,
        offset: 0n,
        theme: 'default',
        annotation: false,
    };
    return evars;
}

// JSONex decodes every integer as an unsigned BigInt.
function _number(value) {
    return Number(Int64.s64(value));
}

/**
 * Converts the json generated via `pddi` to the same layout and types
 * returned by the rizin native functions (see c/jsdec-rizin.c).
 */
function _new_data(issue) {
    if (!issue.arch) {
        throw new Error('missing architecture in JSON.');
    } else if (!issue.graph) {
        throw new Error('missing graph in JSON.');
    }
    return {
        arch: issue.arch,
        bits: issue.bits ? _number(issue.bits) : 32,
        graph: issue.graph,
        symbols: issue.symbols || [],
        strings: issue.strings || [],
        classes: issue.classes || [],
        variables: (issue.variables || []).map(function(x) {
            if (x.stack !== undefined) {
                x.stack = _number(x.stack);
            }
            return x;
        }),
        signatures: (issue.signatures || []).map(function(x) {
            x.nargs = _number(x.nargs);
            return x;
        }),
        functions: (issue.functions || []).map(function(x) {
            x.nargs = _number(x.nargs);
            return x;
        }),
    };
}

export default function() {
    const issue = JSONex.parse(unit.raw);
    this.data = _new_data(issue);
    this.evars = _new_evars(this.data);
}
