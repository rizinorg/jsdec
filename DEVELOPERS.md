# Developing on jsdec

jsdec decompiles the [RzIL](https://github.com/rizinorg/rizin/blob/dev/doc/rzil.md) of
rizin: it never parses the assembly. It is written in javascript and runs on
[QuickJS](https://bellard.org/quickjs/), embedded in the rizin plugin.

The RzIL decompiler is in `js/il` and its natives in `c/jsdec-il.c`. The old decompiler,
used only for the architectures without RzIL, is in `js/old` (see
[its DEVELOPERS.md](js/old/DEVELOPERS.md)): the RzIL decompiler never imports anything
from there.

## Layout

```
c/jsdec-plugin.c     rizin core plugin: the pdd commands
c/jsdec-rizin.c      the `rizin` global object (natives shared by both decompilers)
c/jsdec-il.c         natives of the RzIL decompiler (included by jsdec-rizin.c)
js/jsdec-plugin.js   entry point: chooses the RzIL or the old decompiler
js/il/main.js        entry point of the RzIL decompiler and the Decompiler class
js/il/arch.js        generic part of the architecture rules
js/il/arch.<x>.js    rules of one architecture
js/il/*.js           the passes (see below)
doc/mlil.md          format of the medium level IL of pddj (and mlil.schema.json)
tools/mlil_check.py  checks an output of pddj
scripts/mlil.py      prints the pddj of a function as a listing (or JSON), importable
skills/              skills for AI agents: jsdec-il-arch (add or fix an architecture),
                     jsdec-usage (use jsdec and pddj)
js/old/              the old decompiler
```

`js/jsdec-plugin.js` uses the RzIL decompiler when `jsdec.il` is true, the options are
supported by it (`supports()` of `js/il/main.js`) and `rizin.il_context()` is not null,
which means that the analysis plugin of `asm.arch` has an RzIL lifter.

## How it works

`rizin.il_graph()` returns the blocks of the function with the RzIL of each instruction:

```
{ name, entry, blocks: [{ address, jump?, fail?, cases?, ops: [{ offset, size, type, disasm, il, call?, ret?, jump?, delay? }] }] }
```

With `rizin.il_graph(address, true)` (the rule `sizedPackets`, i.e. TMS320 C6x), the packets
are lifted with `RZ_ANALYSIS_OP_MASK_INSN_PKT`: the first instruction of a packet has the RzIL
of the code it covers, delay slots included, and the other instructions an empty one.

The RzIL trees are plain javascript objects, with the field names of the RzIL ops:

```js
{ op: 'set', name: 'rax', local: false, x: { op: 'add', x: { op: 'var', name: 'rax', kind: 'global' }, y: { op: 'bitv', bits: 64, value: 1n } } }
```

* every node has `op`, the name of the RzIL op (`add`, `set`, `branch`, `loadw`, ...);
* the constants are `{ op: 'bitv', bits, value }`, where `value` is a `BigInt`;
* the `seq` chains are flattened as `{ op: 'seq', list: [...] }`;
* all the addresses are `BigInt`.

`aoi` and `aoip` print the same RzIL in rizin.

Then each function goes through these passes, in this order (see the `Decompiler`
constructor in `js/il/main.js`):

| File | Pass |
| --- | --- |
| `arch.js`, `arch.<x>.js` | rules of the architecture, applied to the RzIL of each instruction |
| `loops.js` | evaluates the loops and the branches of an instruction which depend only on its constants |
| `widths.js` | rewrites the bitvectors with the widths of the C types (i.e. a 33 bits carry) |
| `fold.js`, `floats.js` | constant folding and simplification of the float comparisons |
| `main.js` (`Block`) | delay slots, packets, conditions and terminators of the blocks |
| `signature.js` | declaration of the function, from the debug data, the types or the analysis |
| `registers.js` | arguments and results, for the architectures without a calling convention |
| `lower.js` | converts the RzIL into statements (`assign`, `store`, `call`, ...) plus a terminator |
| `ssa.js` | SSA form: dead code removal and inlining of the expressions |
| `stack.js` | the stack slots which become variables (`var_10h`, `arg_8h`) |
| `structurer.js` | converts the control flow graph into an AST (`if`, `while`, `goto`, ...) |
| `printer.js` | converts the statements into C-like code, as tokens |
| `assembly.js` | the assembly next to the code (`pdda`) |
| `annotation.js` | the annotated code (`pddA`, used by cutter) and the offsets of a line (`pddc`) |
| `mlil.js` | the medium level IL in JSON (`pddj`, see doc/mlil.md) |

The printers never build strings: each line is a list of tokens (see `tokens.js`),
`[kind, text, address?]`, which the theme renders with or without colors and which
`annotation.js` converts into annotations. Nothing is ever parsed back from the text.

## Adding an architecture

An architecture with an RzIL lifter is already decompiled without any rule: the rules are
needed only when the generic passes are not enough (i.e. the flags, the calling convention,
the register windows, the delay slots).

1. Create `js/il/arch.<name>.js`, which exports a factory: it receives the helpers of
   `arch.js` and returns the rules.

   ```js
   // SPDX-FileCopyrightText: 2026 Your Name <your@email>
   // SPDX-License-Identifier: LGPL-3.0-only

   /*
    * Foo rules (see arch.js).
    *
    * The flags are bits of PSW, each one is a register of its own (see statusbits.js).
    * The formulas mirror the ones of the rizin lifter (librz/arch/isa/foo/foo_il.c).
    */

   import statusBits from './statusbits.js';

   export default function foo(h) {
   	const status = statusBits(h, 'psw', { z: 0, c: 1 });
   	return {
   		registers: status.registers,
   		entry: status.entry,
   		effect: status.effect,
   		// enables the interrupts
   		system: name => name === 'psw',
   	};
   }
   ```

2. Import it in `js/il/arch.js` and add it to `rulesOf()`, under the name of `asm.arch`
   (use `bits` and `asm.cpu` when the rules depend on them).

The list of the rules is in the comment at the top of `js/il/arch.js`, which is the
reference: keep it updated when a rule is added. The most used ones are:

* `set(e, follow, bits)`: replaces the value of a `set`, i.e. the flag formulas; `h.flags()`
  builds it from templates matched against the RzIL (`'$x'` binds a node);
* `variable(node, bits)`: replaces the read of a variable;
* `effect(il)`: replaces the whole effect of the instruction;
* `call(info, isSet, il)` and `parameters(args)`: the calling convention, when the one of
  rizin is not enough;
* `usesRegisters`: there is no calling convention, the arguments and the results are the
  registers which the functions really use (see `registers.js`);
* `system(name)`: a register which controls the CPU, whose writes are never removed;
* `harvard`: the data memory is not the memory of the binary;
* `volatile`: the data addresses whose reads can differ from the value written before
  (memory mapped registers), which never get the constant of a store (`forward` in `ssa.js`).

Some helpers are shared by more architectures:

* `statusbits.js` splits a status register into one register per flag;
* `pairs.js` rebuilds the register pairs of a lifter which has only their halves
  (i.e. `hl` of the GameBoy, `X/Y/Z` of the AVR).

The architecture specific code goes only in its `arch.<name>.js`: the other files are
generic and must never check `asm.arch`.

## Rules of the code

* **The RzIL is the only source**: never parse the disassembly, `disasm` is only shown
  by `pdda`.
* **Wrong RzIL is fixed in rizin**: when the lifter gives the wrong RzIL for an
  instruction, fix the lifter in rizin, never work around it in jsdec.
* **The objects are never modified**: the passes rebuild the expressions (i.e. `fold.js`
  returns new objects), unless the file says that its input is a copy.
* **Addresses and constants are `BigInt`**: `0x10n`, never numbers, because they can be
  larger than 2^53.
* **The natives can throw**: call them in a `try`/`catch` when the result is optional
  (i.e. `rizin.function_at()`); the errors of a function are printed as
  `jsdec.il: <error>` and its decompilation stops.
* **Each file starts with a comment** which says what it does, and each exported function
  or class has a JSDoc comment. The comments of the rules name the file of the rizin lifter
  they mirror (`librz/arch/isa/...`).
* **Style**: ES modules, tabs, single quotes, semicolons, `const`/`let` and arrow
  functions, braces on every `if`; run `./eslint-check.sh`.
* **License**: the new files in `js/il` and `c/jsdec-il.c` are `LGPL-3.0-only`, with an
  SPDX header.
* **Assumptions are options**: code which assumes something which is known only at runtime
  (i.e. the register bank of SuperH, the modes of the TMS320 compiler) or which only
  changes how the code looks (i.e. how many conditions are merged) is controlled by an
  option named `jsdec.il.<name>` (`jsdec.il.<arch>.<name>` for one architecture), whose
  default keeps the current output. Register it in `jsdec_config_register()` of
  `c/jsdec-rizin.c` and list it in the settings of the README; an architecture receives
  its value from `arch.js` as an argument (i.e. `jsdec.il.sh.fixed.bank`).
* **New natives** go in `c/jsdec-il.c` with a comment which describes the returned object,
  and are added to `rizin_natives` in `c/jsdec-rizin.c`. Format the C files with
  `clang-format --assume-filename=x.cpp -i c/*.c`.

## The medium level IL (pddj)

`mlil.js` converts the `Decompiler` of `main.js`, after all its passes, into the JSON of
`pddj` (see [doc/mlil.md](doc/mlil.md)); it never runs a pass of its own:

* the blocks and the statements are the ones which `pdd` prints, with their RzIL;
* the nodes created by the passes which RzIL can express are converted back to RzIL
  (`ult x y` is `inv (ule y x)`); the others (`fcmp`, `addrof`) are listed in
  doc/mlil.md;
* the `ast` follows `printAst()` of `structurer.js` and `decompile()` of `main.js`: a change
  to how they print the code must be done also there, or the two outputs differ.

A change to the format must update doc/mlil.md, doc/mlil.schema.json and
`tools/mlil_check.py`, and increment `VERSION` of `mlil.js` when it is not compatible.

## Testing

There is no test suite for the RzIL decompiler yet: test a change by decompiling the
functions of real binaries of the architecture (`pdda` shows which instruction gives each
line), and compare the output of `pddf` before and after the change on the other
architectures, which share all the generic passes. For `pddj`, check the outputs with
`python3 tools/mlil_check.py --schema <file.json>`.
