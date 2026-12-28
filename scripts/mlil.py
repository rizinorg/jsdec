#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only
"""
Reads the medium level IL of jsdec (pddj) for a function and prints it as a readable
listing, or as JSON. It can also be imported: load() returns the parsed object, and
sexpr(), walk(), calls() help to analyse it.

usage: mlil.py <binary> <function or address> [--ssa] [--json] [--rizin PATH]
               [--plugin libcore_pdd.so] [--analysis CMD] [-- rizin arguments]

  --ssa        e jsdec.il.ssa.json=true: versions and phis
  --json       print the JSON of pddj instead of the listing
  --rizin      the rizin binary (default: rizin from PATH)
  --plugin     load this jsdec plugin with L before decompiling (for a jsdec which is
               not installed, or a rizin started without plugins)
  --analysis   the analysis command (default: aa)
  after --     arguments for rizin before the binary (i.e. -a avr, -b 16)
"""
import json, subprocess, sys


def load(binary, function, ssa=False, rizin='rizin', plugin=None, analysis='aa', args=()):
    """runs pddj on the function and returns the parsed object (raises on errors)"""
    cmds = (['L ' + plugin] if plugin else []) + [analysis, 'e jsdec.il.ssa.json=' + ('true' if ssa else 'false'), 's ' + function, 'pddj']
    out = subprocess.run([rizin, '-q', '-e', 'scr.color=0'] + list(args) + ['-c', '; '.join(cmds), binary],
                         capture_output=True, text=True, check=False).stdout
    line = next((l for l in reversed(out.splitlines()) if l.startswith('{')), None)
    if line is None:
        raise RuntimeError('pddj printed no JSON (is jsdec loaded?):\n' + out[-2000:])
    data = json.loads(line)
    if 'errors' in data:
        raise RuntimeError('\n'.join(data['errors']))
    if data.get('format') != 'jsdec-mlil':
        raise RuntimeError('not the RzIL decompiler (old decompiler output?): ' + line[:200])
    return data


def walk(e):
    """yields every node of an expression or effect, depth first"""
    if isinstance(e, dict):
        if 'op' in e:
            yield e
        for v in e.values():
            yield from walk(v)
    elif isinstance(e, list):
        for v in e:
            yield from walk(v)


def sexpr(e):
    """compact text of an expression: (add rbx:64 0x4)"""
    if e is None:
        return 'null'
    if not isinstance(e, dict):
        return str(e)
    op = e['op']
    if op == 'bitv':
        return e['value'] + ('f' if e['kind'] == 'float' else '')
    if op == 'var':
        return e['name'] + ('.%d' % e['ver'] if 'ver' in e else '')
    if op == 'addrof':
        return '&' + e['name']
    if op == 'fcmp':
        return '(fcmp %s %s %s)' % ('|'.join(e['when']), sexpr(e['x']), sexpr(e['y']))
    if op == 'seq':
        return '(seq ' + ' '.join(sexpr(x) for x in e['list']) + ')'
    if op in ('set', 'let'):
        rest = [sexpr(e[k]) for k in ('x', 'body') if k in e]
        return '(%s %s %s)' % (op, e['name'], ' '.join(rest))
    keys = [k for k in ('cond', 'key', 'x', 'y', 'z', 'value', 'fill', 't', 'f', 'dst') if k in e]
    extra = [str(e[k]) for k in ('bits', 'format') if k in e and op not in ('var',)]
    return '(' + ' '.join([op] + extra + [sexpr(e[k]) for k in keys]) + ')'


def var(data, d):
    v = data['variables'][d['var']]
    return v['name'] + ('.%d' % d['ver'] if 'ver' in d else '')


def calls(data):
    """[(block id, statement)] of the calls"""
    return [(b['id'], s) for b in data['blocks'] for s in b['stmts'] if s['kind'] == 'call']


def stmt(data, s):
    k = s['kind']
    if k == 'assign':
        return '%s = %s' % (var(data, s['dst']), sexpr(s['x']))
    if k == 'store':
        return 'store%d [%s] = %s' % (s['bits'], sexpr(s['key']), sexpr(s['value']))
    if k == 'call':
        res = var(data, s['result']) + ' = ' if s['result'] else ''
        return '%scall %s(%s)' % (res, s['name'] or sexpr(s['target']), ', '.join(sexpr(a) for a in s['args']))
    if k == 'effect':
        return 'effect %s%s' % (sexpr(s['il']), ' if ' + sexpr(s['cond']) if s.get('cond') else '')
    return k


def term(t):
    k = t['kind']
    if k == 'branch':
        return 'branch ' + sexpr(t['cond'])
    if k in ('return', 'goto'):
        return k + ' ' + sexpr(t['x'])
    if k == 'tail':
        return 'tail ' + sexpr(t['target'])
    if k == 'switch':
        return 'switch ' + sexpr(t['x']) + (' guard ' + sexpr(t['guard']) if 'guard' in t else '')
    return k


def listing(data):
    d, cc = data['declaration'], data['cc']
    out = ['%s @ %s  (%s, %d bits, %s endian, cc %s%s)' % (data['name'], data['address'], data['arch'], data['bits'],
           data['endian'], cc['name'], ', ssa' if data['ssa'] else ''), d['text'], '', 'variables:']
    for v in data['variables']:
        where = ' reg ' + v['reg'] if 'reg' in v else ' stack %d' % v['stack'] if 'stack' in v else ''
        out.append('  %3d %-12s %-8s %3d bits%s' % (v['id'], v['name'], v['kind'], v['bits'], where))
    for b in data['blocks']:
        succ = ', '.join('%s %s' % (s['kind'], s['id'] if s['kind'] != 'case' else '%s=%s' % (s['value'], s['id'])) for s in b['succs'])
        out += ['', 'block %d @ %s%s' % (b['id'], b['address'] or '(added)', '  -> ' + succ if succ else '')]
        for p in b.get('phis', []):
            out.append('  %s = phi(%s)' % (var(data, p['dst']), ', '.join('%s:%s' % (a['block'], a['ver']) for a in p['args'])))
        for s in b['stmts']:
            out.append('  %-10s %s' % (s.get('address', ''), stmt(data, s)))
        out.append('  %-10s %s' % (b['term'].get('address', ''), term(b['term'])))
    return '\n'.join(out)


def main(argv):
    if '--' in argv:
        i = argv.index('--')
        argv, args = argv[:i], argv[i + 1:]
    else:
        args = []
    opts = {'--rizin': 'rizin', '--plugin': None, '--analysis': 'aa'}
    pos = []
    it = iter(argv)
    for a in it:
        if a in opts:
            opts[a] = next(it)
        elif a in ('--ssa', '--json'):
            opts[a] = True
        else:
            pos.append(a)
    if len(pos) != 2:
        sys.exit(__doc__)
    try:
        data = load(pos[0], pos[1], ssa=opts.get('--ssa', False), rizin=opts['--rizin'], plugin=opts['--plugin'], analysis=opts['--analysis'], args=args)
    except RuntimeError as e:
        sys.exit(str(e))
    print(json.dumps(data, indent=1) if opts.get('--json') else listing(data))


if __name__ == '__main__':
    main(sys.argv[1:])
