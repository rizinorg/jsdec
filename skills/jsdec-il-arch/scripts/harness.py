#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only
"""
Checks the RzIL decompiler of jsdec on real binaries of rizin/test/bins:
  - pddj and pddj with jsdec.il.ssa.json=true: valid JSON, right `ssa`, tools/mlil_check.py --schema,
    and the `ast`, rendered as C, equal to the body printed by pdd (whitespace ignored);
  - pddc: each <func>:<line>:<code> comment equal to line <line> of pdd, for the RzIL
    decompiler and, on the binaries it supports, for the old one (jsdec.il=false).

usage: harness.py <out-dir of build.sh> [target...] [--list]
       JSDEC_ROOT and RIZIN_ROOT must be the checkouts of jsdec and rizin (built in rizin/build).
The outputs of pddj are written to <out-dir>/harness/<target>-<addr>-{J,S}.json.
"""
import glob, json, os, re, subprocess, sys

if len(sys.argv) < 2 or sys.argv[1].startswith('-'):
    sys.exit(__doc__)
BUILD = os.path.abspath(sys.argv[1])
JSDEC = os.environ.get('JSDEC_ROOT', '')
RIZIN = os.environ.get('RIZIN_ROOT', '')
if not JSDEC or not RIZIN:
    raise RuntimeError('set JSDEC_ROOT and RIZIN_ROOT to the checkouts of jsdec and rizin')
R = RIZIN + '/build/binrz/rizin/rizin'
SO = BUILD + '/jsdec-build/libcore_pdd.so'
PY = BUILD + '/venv/bin/python'
CHECK = JSDEC + '/tools/mlil_check.py'
OUT = BUILD + '/harness'
B = RIZIN + '/test/bins'

# name, rizin arguments, binary, max functions, check the old decompiler too
TARGETS = [
    ('x86-bomb', [], B + '/elf/bomb', 40, True),
    ('x86-switch', [], B + '/elf/analysis/bigswitch_x86_64', 10, True),
    ('x86-ls', [], B + '/elf/analysis/ls-linux64', 25, False),
    ('arm', [], B + '/elf/bashbot.arm.gcc.O0.elf', 25, True),
    ('arm64', [], B + '/elf/emulateme.arm64', 10, True),
    ('mips', [], B + '/elf/boa-mips', 25, True),
    ('ppc', [], B + '/elf/a6ppc.out', 15, True),
    ('sparc', [], B + '/elf/elf-Linux-SparcV8-bash', 15, False),
    ('gb', [], B + '/gb/emulateme.gb', 15, False),
    ('avr', ['-a', 'avr'], B + '/avr/ATmega16_WIFI.hex', 15, False),
    ('tms320-c54x', [], B + '/tms320/emulateme_nostd.ccsv5.c54x.ticoff2.dbg.coff', 15, False),
    ('tms320-c55x', [], B + '/tms320/emulateme_nostd.ccsv5.c55x.ticoff2.dbg.coff', 15, False),
    ('float-arm-ex1', [], B + '/elf/float_ex1/float_ex1_arm', 20, False),
    ('float-tricore', [], B + '/elf/float_ex1/float_ex1_tricore_gcc', 20, False),
    ('float-point', [], B + '/elf/float_point', 20, False),
    ('float-arm', [], B + '/elf/emulateme_vfp.arm32', 20, False),
    ('float-riscv', [], B + '/elf/riscv_float_rounding', 20, False),
]

env = dict(os.environ)
env['LD_LIBRARY_PATH'] = ':'.join(sorted({os.path.dirname(p) for p in glob.glob(RIZIN + '/build/librz/**/*.so', recursive=True)}))


def rizin(args, binary, cmds, timeout=900):
    full = ['L ' + SO, 'aa'] + cmds
    p = subprocess.run([R, '-NN', '-q', '-e', 'scr.color=0'] + args + ['-c', '; '.join(full), binary],
                       capture_output=True, text=True, env=env, timeout=timeout, errors='replace')
    return p.stdout


def sections(text):
    """MARK<kind> <addr> lines split the output: {(kind, addr): lines}"""
    out, key = {}, None
    for line in text.split('\n'):
        m = re.match(r'^MARK([A-Z]+) (0x[0-9a-f]+)$', line)
        if m:
            key = (m.group(1), m.group(2))
            out[key] = []
        elif key:
            out[key].append(line)
    for k in out:
        while out[k] and out[k][-1] == '':
            out[k].pop()
    return out


def functions(args, binary, limit):
    fcns = json.loads(rizin(args, binary, ['aflj']).strip().split('\n')[-1] or '[]')
    fcns = [f for f in fcns if not f['name'].startswith(('sym.imp.', 'loc.imp.'))]
    return [(hex(f['offset']), f['name']) for f in fcns[:limit]]


# ---- AST rendering ----

def render(nodes):
    return ''.join(node(n) for n in nodes)


def node(n):
    t = n['type']
    if t == 'block':
        return ''.join(s.get('text', '') for s in n['stmts'])
    if t == 'label':
        return n['name'] + ':'
    if t == 'if':
        out = 'if(' + n['text'] + '){' + render(n['then']) + '}'
        other = n.get('else') or []
        if len(other) == 1 and other[0]['type'] == 'if':
            out += 'else' + node(other[0])
        elif other:
            out += 'else{' + render(other) + '}'
        return out
    if t == 'while':
        # pdd prints an empty loop as while (c);
        body = render(n['body'])
        return 'while(' + n['text'] + ')' + ('{' + body + '}' if body else ';')
    if t == 'doWhile':
        return 'do{' + render(n['body']) + '}while(' + n['text'] + ');'
    if t == 'loop':
        body = render(n['body'])
        return 'while(true)' + ('{' + body + '}' if body else ';')
    if t == 'goto':
        return 'goto ' + n['label'] + ';'
    if t in ('break', 'continue', 'return'):
        return t + ';'
    raise ValueError('unknown node ' + t)


def balanced(text, i, open_, close):
    """index after the bracket closing the one at text[i]"""
    depth = 0
    for j in range(i, len(text)):
        depth += text[j] == open_
        depth -= text[j] == close
        if not depth:
            return j + 1
    return -1


def if_end(text, i):
    """index after the if statement (with its else) at text[i], or -1"""
    if not text.startswith('if(', i):
        return -1
    j = balanced(text, i + 2, '(', ')')
    if j < 0:
        return -1
    if text.startswith('{', j):
        j = balanced(text, j, '{', '}')
    else:
        # if (c) goto a;
        j = text.find(';', j) + 1 or -1
    if j < 0 or not text.startswith('else', j):
        return j
    if text.startswith('elseif(', j):
        return if_end(text, j + 4)
    if text.startswith('else{', j):
        return balanced(text, j + 4, '{', '}')
    return text.find(';', j) + 1 or -1


def else_if(text):
    """else { if ... } => else if ...: pdd chains them unless the if starts at a label"""
    i = 0
    while True:
        i = text.find('else{if(', i)
        if i < 0:
            return text
        end = balanced(text, i + 4, '{', '}')
        if end > 0 and if_end(text, i + 5) == end - 1:
            text = text[:i] + 'else' + text[i + 5:end - 1] + text[end:]
        else:
            i += 1


def norm(text):
    text = else_if(''.join(text.split()).replace(':;', ':'))
    # pdd prints a goto alone without braces: if (c) goto a; else goto b;
    return re.sub(r'\{(goto[A-Za-z0-9_.]+;)\}', r'\1', text).replace('else{goto', 'elsegoto')


def pdd_body(lines):
    """the code of the function: without the header, the declaration, the locals and the last }"""
    body = lines[2:-1]
    if '' in body:
        i = body.index('')
        if all(l.rstrip().endswith(';') and '(' not in l and '=' not in l for l in body[:i]):
            body = body[i + 1:]
    return '\n'.join(body)


def first_diff(a, b):
    i = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
    return i, a[max(0, i - 60):i + 60], b[max(0, i - 60):i + 60]


# ---- pddc ----

def code_lines(comments, names):
    """{name: [(offset, line, code)]} of the func:line:code pieces of the comments"""
    alt = '|'.join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    piece = re.compile(r'(?:^| )(' + alt + r'):(\d+):')
    out = {n: [] for n in names}
    for c in comments:
        text = c['name']
        found = list(piece.finditer(text))
        for i, m in enumerate(found):
            end = found[i + 1].start() if i + 1 < len(found) else len(text)
            out[m.group(1)].append((c['offset'], int(m.group(2)), text[m.end():end]))
    return out


def check_pddc(label, fcns, pdds, comments):
    """returns [(name, error)]"""
    errors = []
    pieces = code_lines(comments, [n for _, n in fcns])
    total = 0
    for addr, name in fcns:
        lines = pdds.get(addr)
        if lines is None or any('crashed' in l or 'not currently supported' in l for l in lines):
            continue
        seen = set()
        for offset, line, code in pieces[name]:
            total += 1
            if line in seen:
                errors.append((name, '%s: line %d added twice' % (label, line)))
            seen.add(line)
            expected = lines[line - 1].strip() if 0 < line <= len(lines) else None
            # CClj escapes the backslashes twice (the comment itself is right, see CC.)
            if expected is None or (code != expected and code.replace('\\\\', '\\') != expected):
                errors.append((name, '%s: 0x%x line %d %r != %r' % (label, offset, line, code, expected)))
        if not pieces[name] and len([l for l in lines if l.strip()]) > 3:
            errors.append((name, '%s: no comment added' % label))
    return errors, total


def main():
    if '--list' in sys.argv:
        print('\n'.join(t[0] for t in TARGETS))
        return 0
    for path in (R, SO, PY):
        if not os.path.exists(path):
            sys.exit('missing %s: build rizin, then run build.sh %s' % (path, BUILD))
    os.makedirs(OUT, exist_ok=True)
    wanted = sys.argv[2:]
    stats = {'functions': 0, 'failed': 0, 'pddc_il': 0, 'pddc_old': 0}
    for name, args, binary, limit, old in TARGETS:
        if wanted and name not in wanted:
            continue
        fcns = functions(args, binary, limit)
        cmds = []
        for a, _ in fcns:
            cmds += ['s ' + a, 'echo MARKPDD ' + a, 'pdd', 'echo MARKJ ' + a, 'pddj',
                     'e jsdec.il.ssa.json=true', 'echo MARKS ' + a, 'pddj', 'e jsdec.il.ssa.json=false']
        out = sections(rizin(args, binary, cmds))
        failures = []
        pdds = {}
        for a, fname in fcns:
            stats['functions'] += 1
            pdd = out.get(('PDD', a), [])
            pdds[a] = pdd
            errors = []
            for kind in ('J', 'S'):
                text = '\n'.join(out.get((kind, a), []))
                path = '%s/%s-%s-%s.json' % (OUT, name, a, kind)
                open(path, 'w').write(text)
                try:
                    data = json.loads(text)
                except ValueError as e:
                    errors.append('%s: invalid json: %s' % (kind, e))
                    continue
                if 'errors' in data:
                    errors.append('%s: %s' % (kind, data['errors']))
                    continue
                if data['ssa'] != (kind == 'S'):
                    errors.append('%s: ssa is %s' % (kind, data['ssa']))
                p = subprocess.run([PY, CHECK, '--schema', path], capture_output=True, text=True)
                if p.returncode:
                    errors.append('%s: %s' % (kind, (p.stdout + p.stderr).strip()[:400]))
                if kind == 'J':
                    ast, code = norm(render(data['ast'])), norm(pdd_body(pdd))
                    if ast != code:
                        i, x, y = first_diff(ast, code)
                        errors.append('ast differs from pdd at %d:\n      ast: ...%s\n      pdd: ...%s' % (i, x, y))
            if errors:
                failures.append((fname, a, errors))
        # pddc, RzIL decompiler
        cmds = ['s %s; pddc' % a for a, _ in fcns] + ['echo MARKCC 0x0', 'CClj']
        cc = json.loads(sections(rizin(args, binary, cmds)).get(('CC', '0x0'), ['[]'])[-1] or '[]')
        errors, total = check_pddc('pddc', fcns, pdds, cc)
        stats['pddc_il'] += total
        if old:
            # the old pdd prints the comments: all the pdd first, then the pddc
            cmds = ['e jsdec.il=false'] + ['s %s; echo MARKPDD %s; pdd' % (a, a) for a, _ in fcns]
            cmds += ['s %s; pddc' % a for a, _ in fcns] + ['echo MARKCC 0x0', 'CClj']
            o = sections(rizin(args, binary, cmds))
            old_pdds = {a: o.get(('PDD', a), []) for a, _ in fcns}
            cc = json.loads(o.get(('CC', '0x0'), ['[]'])[-1] or '[]')
            e2, t2 = check_pddc('old pddc', fcns, old_pdds, cc)
            errors += e2
            stats['pddc_old'] += t2
        addr = {n: a for a, n in fcns}
        for fname, err in errors:
            failures.append((fname, addr[fname], [err]))
        bad = sorted({f for f, _, _ in failures})
        stats['failed'] += len(bad)
        print('%-14s functions=%-3d failed=%d' % (name, len(fcns), len(bad)), flush=True)
        for fname, a, errs in failures[:10]:
            print('  FAIL %s %s %s' % (name, a, fname))
            for e in errs[:3]:
                print('    ' + e)
    print('functions=%(functions)d failed=%(failed)d pddc comments: il=%(pddc_il)d old=%(pddc_old)d' % stats)
    return 1 if stats['failed'] else 0


if __name__ == '__main__':
    sys.exit(main())
