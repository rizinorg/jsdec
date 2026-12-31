---
name: jsdec-usage
description: How to use jsdec, the decompiler plugin of rizin (the pdd commands), to read pseudo C of a function, put it next to the assembly or into comments, decompile a whole binary, and get its medium level IL as JSON (pddj, format jsdec-mlil, optionally in SSA form) to analyse it with scripts. Use whenever the user wants to decompile a function or binary with rizin/jsdec, mentions pdd, pdda, pddA, pddc, pddf or pddj, asks for an IL, MLIL, SSA or AST of a function from rizin, wants to script analyses over decompiled code (calls, variables, constants, control flow), or reports that the decompiler output looks wrong and needs to file an issue.
---

# Using jsdec

jsdec adds the `pdd` commands to rizin (and the decompiler widget of Cutter). For the
architectures where rizin has an RzIL lifter it decompiles the RzIL; for the others it uses
an older decompiler. `rz-asm -L` shows the architectures: the `I` flag means RzIL.

## Before decompiling

* Check that the plugin is there: `pdd?` lists the commands. If it is not installed, load
  it with `L /path/to/libcore_pdd.so` (or install jsdec: `meson setup build --prefix=~/.local`
  and `ninja -C build install`).
* The functions must be analyzed: `aa` (or `aaa`), then seek to one: `s main`,
  `s sym.foo`, `s 0x401000`. Without a function at the offset jsdec says so.
* From a shell, run the commands in batch mode and without colors:
  ```sh
  rizin -q -e scr.color=0 -c "aa; s main; pdd" ./binary
  ```
  Use rizin commands (`echo`, `aflq`, `CCl`...), not radare2 ones. In `-c`, `#` starts a
  comment and `@@` is an iterator.

## Commands

| command | output |
| --- | --- |
| `pdd` | the pseudo C of the current function |
| `pdda` | the same, with the assembly next to each line |
| `pddA` | JSON `{ code, annotations }`: offsets, syntax highlight, references (used by Cutter) |
| `pddc` | adds each line of `pdd` as a comment `<func>:<line>:<code>` to the instruction it comes from; prints nothing |
| `pddf` | the pseudo C of every analyzed function |
| `pddj` | JSON: the medium level IL of the function (see below) |
| `pddi` | data for an issue (old decompiler only) |

`pddc` appends: running it twice adds the lines twice (`CC-` removes the comment of an
address). Its line numbers are the ones of `pdd` before the comments were added.

## Settings

Set them with `e <name>=<value>` after the plugin is loaded:

| setting | default | meaning |
| --- | --- | --- |
| `jsdec.il` | true | use the RzIL decompiler when the architecture has RzIL (false: always the old one) |
| `jsdec.il.ssa.json` | false | `pddj` in SSA form: versions and phis |
| `jsdec.il.read.constants` | true | loads from read-only memory (and the MIPS GOT) become their values |
| `jsdec.il.copy.return` | 2 | max statements of a return block copied in place of a goto |
| `jsdec.il.max.cluster` | 10 | max conditional blocks merged into one `&&`/`||` condition (1: none) |
| `jsdec.il.mips.t9.entry` | true | MIPS: t9 holds the function address at its start (PIC ABI) |
| `jsdec.il.sh.fixed.bank` | true | SuperH: hide the r0-r7 bank checks in functions which do not write SR |
| `jsdec.il.tms320.compiler.mode` | true | TMS320: assume the modes of the C compiler (CPL, SXM, ARMS, OVM) and the C6x b14 = static base |
| `jsdec.debug` | false | show the exception instead of the crash message |
| `scr.color` | | 0 for plain text |

The architecture settings are assumptions which make the code shorter: set one to false
when the code does not follow it (hand written assembly, non PIC MIPS code), and the
checks it hides are printed instead.

## The medium level IL (pddj)

`pddj` returns one JSON object, `format: "jsdec-mlil"`, `version: 1`. The complete
reference is `doc/mlil.md` of the jsdec repository (with `doc/mlil.schema.json` and
`tools/mlil_check.py`, which validates an output). The essentials:

* **Function**: `name`, `address`, `arch`, `bits`, `endian`, `declaration` (`text`, `ret`,
  `args` as variable ids), `cc` (calling convention: `name`, `args`, `ret`), `variables`,
  `entry` (block id), `blocks`, `ast`.
* **Numbers**: addresses are hex strings; constants are
  `{ "op": "bitv", "bits", "value", "signed", "kind" }` with `value` a string (hex when
  unsigned, decimal when signed), `kind` `int` or `float` (floats also have `raw`, their
  exact bits). Ids, sizes and stack offsets are JSON numbers.
* **Variables**: referenced by `id` (their index); `kind` is `argument`, `local` (stack,
  with `stack` offset), `register` or `temp`.
* **Blocks**: a control flow graph of the reachable code: `stmts`, `term`, `succs`
  (`jump`, `fail`, `case`). Statements: `assign` (`dst`, `x`), `store` (`key`, `value`),
  `call` (`target`, `name`, `args`, `result`, `clobbers`), `effect` (RzIL left as is).
  Terminators: `jump`, `end`, `branch` (`cond`), `switch`, `return` (`x`), `tail`, `goto`.
  Each statement has `address` and `text` (the line of `pdd`, informative only).
* **Expressions** are RzIL op trees (`op` plus `x`, `y`, `cond`, `key`...): the ops of
  rizin's `doc/rzil.md`, written the RzIL way (`x != y` is `inv(eq x y)`, `x < y` is
  `inv(ule y x)`). Only two ops are not RzIL: `fcmp` (float comparison, `when` is a list
  of `less`/`equal`/`greater`/`unordered`) and `addrof` (address of a stack variable).
* **SSA** (`e jsdec.il.ssa.json=true`): every read has `ver` (0 is the value at the
  start), every definition (`dst`, `result`, `clobbers`) its `ver`, and blocks have
  `phis` `{ dst, args: [{ block, ver }] }`.
* **ast**: what `pdd` prints, as nodes (`block`, `label`, `if`, `while`, `doWhile`,
  `loop`, `goto`, `break`, `continue`, `return`), with the conditions both as RzIL
  (`cond`) and as printed (`text`). Use it for the structure, `blocks` for data flow.
* **Errors**: `{ "format", "version", "errors": [...] }` instead of the function. The
  old decompiler (architectures without RzIL, or `jsdec.il=false`) prints another shape
  (`{ lines, errors, log }`): check `format` before reading.

### Reading it from a script

`scripts/mlil.py` of the jsdec repository runs `pddj` and prints a readable listing of the
variables and blocks, or the JSON:

```sh
python3 scripts/mlil.py ./binary sym.main               # listing
python3 scripts/mlil.py ./binary 0x401000 --ssa --json  # JSON in SSA form
python3 scripts/mlil.py ./fw.hex main -- -a avr         # rizin arguments after --
python3 scripts/mlil.py ./binary main --rizin /path/to/rizin --plugin /path/to/libcore_pdd.so
```

Import it to analyse the IL: `load()` returns the object, `walk(e)` yields the nodes of an
expression, `sexpr(e)` prints one as `(add rbx 0x4)`, `calls(data)` lists the calls:

```python
import sys; sys.path.insert(0, '<jsdec>/scripts')
import mlil
data = mlil.load('./binary', 'sym.main')
for block, call in mlil.calls(data):
    print(call['address'], call['name'], [mlil.sexpr(a) for a in call['args']])
consts = {n['value'] for b in data['blocks'] for s in b['stmts'] for n in mlil.walk(s) if n['op'] == 'bitv'}
```

For many functions, list them with `aflj` and run `pddj` for each in one rizin session
(`s <addr>; pddj` repeated in `-c`, with an `echo` marker before each), or use rzpipe
(`rzpipe.open(path).cmdj('pddj')`) to avoid starting rizin once per function.

## When the output is wrong

* `pdda` shows which instruction gives each line, `aoip <n>` the RzIL of the next
  instructions: a wrong RzIL is a bug of rizin's lifter, not of jsdec.
* A crash prints a message asking for a report: open an issue at
  https://github.com/rizinorg/jsdec/issues with the binary and the address of the function
  (`e jsdec.debug=true` shows the exception). With the old decompiler, attach the output
  of `pddi`.
