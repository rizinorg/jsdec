#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only

"""
Checks the output of pddj (the medium level IL, see doc/mlil.md):

- it validates against doc/mlil.schema.json (when the jsonschema module is installed);
- every op is a RzIL op or one of the ops listed in doc/mlil.md;
- the ids of the variables and of the blocks exist;
- in SSA form (jsdec.il.ssa.json), every version which is read is defined exactly once.

Usage: mlil_check.py [--schema] file.json [file.json ...]
       --schema fails when the jsonschema module is not installed.
"""

import json
import os
import sys

RZIL = {
    # pure
    'var', 'ite', 'let', 'b0', 'b1', 'inv', 'and', 'or', 'xor', 'bitv', 'msb', 'lsb', 'is_zero', 'neg', 'lognot',
    'add', 'sub', 'mul', 'div', 'sdiv', 'mod', 'smod', 'logand', 'logor', 'logxor', 'shiftr', 'shiftl', 'eq', 'sle',
    'ule', 'cast', 'append', 'float', 'fbits', 'is_finite', 'is_nan', 'is_inf', 'is_fzero', 'is_fneg', 'is_fpos',
    'fneg', 'fabs', 'fcast_int', 'fcast_sint', 'fcast_float', 'fcast_sfloat', 'fconvert', 'frequal', 'fsucc', 'fpred',
    'forder', 'fround', 'fsqrt', 'frsqrt', 'fadd', 'fsub', 'fmul', 'fdiv', 'fmod', 'fhypot', 'fpow', 'fmad', 'frootn',
    'fpown', 'fcompound', 'fexcept', 'load', 'loadw',
    # effects
    'store', 'storew', 'empty', 'nop', 'set', 'jmp', 'goto', 'seq', 'blk', 'repeat', 'branch',
}

# the ops which are not RzIL, documented in doc/mlil.md
EXTENSIONS = {'fcmp', 'addrof'}

SCHEMA = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'doc', 'mlil.schema.json')


def walk(node, fn):
    if isinstance(node, list):
        for x in node:
            walk(x, fn)
    elif isinstance(node, dict):
        fn(node)
        for x in node.values():
            walk(x, fn)


def check_schema(fcn, required):
    try:
        import jsonschema
    except ImportError:
        return ['the jsonschema module is not installed'] if required else []
    with open(SCHEMA) as f:
        schema = json.load(f)
    validator = jsonschema.Draft202012Validator(schema)
    errors = []
    for e in validator.iter_errors(fcn):
        # the message of oneOf has the whole instance: the deepest error tells what is wrong
        best = jsonschema.exceptions.best_match([e]) if not e.context else min(e.context, key=lambda x: -len(x.absolute_path))
        message = best.message if len(best.message) < 200 else best.message[:200] + '...'
        errors.append('schema: {} at /{}'.format(message, '/'.join(str(p) for p in best.absolute_path)))
    return errors


def check_ops(fcn):
    found = set()

    def visit(node):
        op = node.get('op')
        if isinstance(op, str) and op not in RZIL and op not in EXTENSIONS:
            found.add(op)

    walk([fcn['blocks'], fcn['ast']], visit)
    return ['unknown op: ' + op for op in sorted(found)]


def check_ids(fcn):
    errors = []
    nvars = len(fcn['variables'])
    blocks = {b['id'] for b in fcn['blocks']}
    if [v['id'] for v in fcn['variables']] != list(range(nvars)):
        errors.append('the ids of the variables are not 0..n-1')
    if fcn['entry'] not in blocks:
        errors.append('unknown entry block {}'.format(fcn['entry']))

    def visit(node):
        if node.get('op') in ('var', 'addrof', 'set') and 'id' in node and not 0 <= node['id'] < nvars:
            errors.append('unknown variable id {}'.format(node['id']))
        if 'var' in node and isinstance(node['var'], int) and not 0 <= node['var'] < nvars:
            errors.append('unknown variable id {}'.format(node['var']))

    walk(fcn['blocks'], visit)
    for arg in fcn['declaration']['args']:
        if not 0 <= arg < nvars:
            errors.append('unknown argument id {}'.format(arg))
    for b in fcn['blocks']:
        for s in b['succs']:
            if s['id'] is not None and s['id'] not in blocks:
                errors.append('block {}: unknown successor {}'.format(b['id'], s['id']))

    labels = set()
    gotos = set()

    def node(n):
        kind = n.get('type')
        if kind == 'block' and n['block'] not in blocks:
            errors.append('ast: unknown block {}'.format(n['block']))
        elif kind == 'label':
            if n['name'] in labels:
                errors.append('ast: label {} is defined twice'.format(n['name']))
            labels.add(n['name'])
        elif kind == 'goto':
            gotos.add(n['label'])

    walk(fcn['ast'], node)
    for name in sorted(gotos - labels):
        errors.append('ast: goto {} has no label'.format(name))
    return errors


def check_ssa(fcn):
    if not fcn['ssa']:
        return []
    errors = []
    defs = {}

    def define(d, where):
        if 'ver' not in d:
            errors.append('{}: definition of {} without a version'.format(where, d['var']))
            return
        k = (d['var'], d['ver'])
        if k in defs:
            errors.append('{}: {}#{} is defined twice'.format(where, d['var'], d['ver']))
        defs[k] = where

    for b in fcn['blocks']:
        where = 'block {}'.format(b['id'])
        for phi in b.get('phis', []):
            define(phi['dst'], where)
        for s in b['stmts']:
            if s['kind'] == 'assign':
                define(s['dst'], where)
            elif s['kind'] == 'call':
                if s['result']:
                    define(s['result'], where)
                for d in s['clobbers']:
                    define(d, where)
            elif s['kind'] == 'effect':
                for d in s.get('defs', []):
                    define(d, where)
    reads = []

    def visit(node):
        if node.get('op') == 'var' and 'id' in node:
            reads.append(node)

    for b in fcn['blocks']:
        stmts = b['stmts'] + [b['term']]
        for s in stmts:
            # the RzIL of an effect has no versions: its reads are in uses
            parts = [v for k, v in s.items() if k not in ('il',)]
            walk(parts, visit)
        for phi in b.get('phis', []):
            for arg in phi['args']:
                if arg['ver'] and (phi['dst']['var'], arg['ver']) not in defs:
                    errors.append('block {}: phi of {} reads version {}, which is not defined'.format(b['id'], phi['dst']['var'], arg['ver']))
    for node in reads:
        if 'ver' not in node:
            errors.append('read of {} without a version'.format(node['name']))
        elif node['ver'] and (node['id'], node['ver']) not in defs:
            errors.append('read of {}#{}, which is not defined'.format(node['name'], node['ver']))
    return errors


def check(fcn, schema):
    errors = check_schema(fcn, schema)
    if 'errors' in fcn:
        return errors
    return errors + check_ops(fcn) + check_ids(fcn) + check_ssa(fcn)


def main(argv):
    schema = '--schema' in argv
    files = [x for x in argv if x != '--schema']
    if not files:
        print(__doc__.strip())
        return 1
    failed = False
    for path in files:
        with open(path) as f:
            fcn = json.load(f)
        errors = check(fcn, schema)
        for e in sorted(set(errors)):
            print('{}: {}'.format(path, e))
        failed = failed or bool(errors)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
