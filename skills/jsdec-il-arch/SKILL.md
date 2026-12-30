---
name: jsdec-il-arch
description: How to add a new architecture to the RzIL decompiler of jsdec (js/il, the pdd command of rizin) or fix the pseudo code of an existing one - reading the RzIL, deciding between a rizin lifter fix and a jsdec rule, writing js/il/arch.<name>.js with the hooks of arch.js, building against the local rizin and verifying with the bundled harness. Use whenever the user wants jsdec/pdd to support an architecture, says the decompiled code of some CPU is wrong, ugly or full of flags/registers, mentions arch.<name>.js, statusbits, register pairs, calling conventions, delay slots or register windows in jsdec, or asks to check jsdec on a binary of a given architecture.
---

# jsdec: adding or fixing an architecture (RzIL)

jsdec decompiles the RzIL which rizin lifts for each instruction, so an architecture with
an RzIL lifter in rizin already works without any rule. `js/il/arch.<name>.js` exists
only to simplify **correct** RzIL where the generic passes are not enough: the flags, the
calling convention, register pairs, delay slots, register windows, word addressed memory.

Read `DEVELOPERS.md` of jsdec before the first change (layout, passes, rules of the code;
"Adding an architecture" has a skeleton). The reference of the hooks is the comment at the
top of `js/il/arch.js`. For changes in rizin, follow its `DEVELOPERS.md` (and the
`rizin-code-rules` skill, where it is available).

Paths: the scripts in this skill's `scripts/` folder have no default paths and stop when
one is missing; export them first:

```sh
export JSDEC_ROOT=/path/to/jsdec        # this repository
export RIZIN_ROOT=/path/to/rizin        # built in $RIZIN_ROOT/build
export JSDEC_TEST=/path/to/jsdec-test   # https://github.com/rizinorg/jsdec-test (old testsuite)
```

## Setup

* **Never commit**: the maintainer commits; git only to read.
* **rizin** must be built (`ninja -C rizin/build`) and installed once (`ninja -C rizin/build
  install`): the uninstalled binary reads its calling conventions and types from the
  install prefix, which is fixed when the build is configured. With a prefix which does
  not exist (i.e. a wiped scratchpad) `afcl` is empty and every signature becomes
  `void f (void)`: configure a lasting prefix (`meson configure build --prefix=...`).
* **Build** with `scripts/build.sh <scratchpad>` after every change. It is idempotent and
  rebuilds everything when the scratchpad was wiped. Format the C files first:
  `clang-format --assume-filename=x.cpp -i c/<file>.c`.
* **Run rizin** with `scripts/rz.sh` (the uninstalled build with `-NN`):
  `scripts/rz.sh -q -e scr.color=0 -c "L <out>/jsdec-build/libcore_pdd.so; aa; s main; pdd" <binary>`.
  Rizin commands, not radare2 ones (`echo`, never `?e`; check `<cmd>?`). The `jsdec.*`
  options exist only after `L`, so set them after it. Keep `#` and `@@` out of `-c` text.

## 1. Is there RzIL?

`rz-asm -L` lists the architectures; the `I` flag means that the plugin has an RzIL lifter
(`rizin.il_context()` is not null). Without it jsdec falls back to the old decompiler
(`js/old`, deprecated): supporting such an architecture means writing its lifter in rizin
first. Some plugins depend on `asm.cpu` or `asm.bits` (i.e. `tms320` with `c54x`/`c55x`).

## 2. Get code to decompile

* Real binaries: `rizin/test/bins` (search with `file` / `rz-bin -I`). It is read-only:
  build new fixtures in the scratchpad.
* A few instructions written by hand on an empty buffer, to isolate one behaviour:
  ```sh
  scripts/rz.sh -q -a mips -b 32 -m 0x400000 -c "L <so>; wa \"addiu v0, t9, 0x10\" @ 0x400000; wa \"jr ra\" @ 0x400004; af @ 0x400000; s 0x400000; pdd" malloc://16
  ```

## 3. Read the RzIL before blaming jsdec

* `pdda` shows which instruction gives each line of the code.
* `aoip <n>` pretty prints the RzIL of the next instructions, `plf` the RzIL of the function.
* Classify each problem:
  * **The RzIL is wrong** (wrong value, missing write, wrong register profile or role):
    fix the lifter in rizin (`librz/arch/isa/<arch>/...`) with its tests. Never work
    around it in jsdec: every RzIL consumer gets the fix.
  * **The RzIL is right but the code is verbose** (flag formulas, `ite` on a mode bit,
    halves of a pair, stack windows): a rule in `arch.<name>.js`.
  * **A generic pass is wrong** (`fold.js`, `ssa.js`, `structurer.js`...): fix it there,
    without checking `asm.arch` (generic files never do), and verify every architecture.
  * **The calling convention**: first check whether rizin's one (`afc`, the cc of the
    analysis plugin) can describe it and fix it there; the `call`/`parameters` hooks are
    for conventions which rizin cannot express (i.e. TMS320 by type, xtensa windows).

## 4. Write the rules

Create `js/il/arch.<name>.js` (LGPL-3.0-only SPDX header, a comment which says what it does
and names the lifter file it mirrors), import it in `js/il/arch.js` and add it to
`rulesOf()` under the name of `asm.arch` (pass `bits`, `asm.cpu` or options as arguments).
When a new kind of hook is needed, add it to the generic code and document it in the
comment at the top of `arch.js`.

Symptom and the hook which handles it (read an existing file which uses it first):

| symptom | hook / helper | example |
| --- | --- | --- |
| flags of a status register | `statusBits()` of `statusbits.js` (`registers`, `entry`, `effect`) | `arch.msp430.js`, `arch.h8300.js` |
| flag formulas instead of comparisons | `set` with `h.flags([{ flag, template, kind, value }])` | `arch.x86.js`, `arch.v850.js` |
| a pair written as two halves | `pairs.js`, `pair(name)` | `arch.gb.js`, `arch.avr.js` |
| a convention rizin cannot describe | `call`, `parameters`, `returned`, `clobbers` | `arch.tms320.js`, `arch.mips.js` |
| no calling convention at all | `usesRegisters: true` (see `registers.js`) | `arch.pic.js`, `arch.gb.js` |
| register windows | `effect`, and `args`/`parameters` to rename the registers of the caller | `arch.xtensa.js`, `arch.sparc.js` |
| tail calls in a delay slot, calls to helpers, data after a call | `isTailCall`, `inlineCall`, `isCallData` | `arch.sparc.js` |
| a mode bit in every access | `effect` rewriting the `ite` | `arch.tms320.js`, `arch.sh.js` |
| word addressed data memory | `memory: { unit, bits }` | `arch.tms320.js` |
| data memory which is not the binary | `harvard: true` | `arch.avr.js`, `arch.pic.js` |
| memory mapped registers in the data memory | `volatile: [[first, last]]` | `arch.tms320.js` |
| jumps computed from a page register | `analysisJumps: true` | `arch.pic.js` |
| writes which must stay (interrupts, CPU modes) | `system(name)` | most files |
| known register values at the start | `entry` (or a function of the address) | `arch.mips.js` (t9) |
| packets (one RzIL for many instructions) | `packets: true` | `arch.hexagon.js` |
| packets lifted by rizin from each instruction (`RZ_ANALYSIS_OP_MASK_INSN_PKT`) | `sizedPackets: true` | `arch.tms320.js` (c6x) |
| `goto <label>` of the RzIL (system calls, traps) printed as a goto | `labels: { <label>: { name, args, hidden, results, clobbers } }`; an `effect` rule can turn other IL into such a goto, with its operands in `args` | `arch.tms320.js` (c28x trap) |

**Assumptions are options.** A rule which assumes something known only at runtime (the
SuperH register bank, the TMS320 compiler modes, t9 = the function address on MIPS) is
controlled by an option `jsdec.il.<arch>.<name>` whose default keeps the current output:
register it in `jsdec_config_register()` of `c/jsdec-rizin.c` (`rz_config_add_bool` or
`rz_config_add_integer`), list it in the settings of `README.md`, and pass its value to the
factory from `arch.js` (see `jsdec.il.sh.fixed.bank`). Explain in the comment of the file
what the option assumes and what is printed when it is false.

Keep the rules minimal and faithful: they rewrite the RzIL into an equivalent form, they
never guess. When a value cannot be known, leave the register in the code.

## 5. Verify

1. The functions which showed the problem, with `pdd` and `pdda`, and `pddj` when the
   IL changed shape.
2. Add a binary of the architecture to `TARGETS` of `scripts/harness.py` (name, rizin
   arguments such as `['-a', 'avr']`, path, max functions, whether the old decompiler
   supports it), then run `python3 scripts/harness.py <out-dir>` on **all** targets: it
   must end with `failed=0`. It checks `pddj` (schema, ids, SSA, its AST equal to `pdd`)
   and `pddc` on every target, so it also catches a rule which breaks the other passes.
3. For a change in a generic file, compare `pddf` before and after on several
   architectures: they share every generic pass.
4. `scripts/old_testsuite.sh <out-dir>` when the C code or `js/jsdec-plugin.js` changed.

Report what ran and its result. An architecture which was not run is not verified: say
so. A harness failure "ast differs from pdd" means that `pdd` prints something which
`js/il/mlil.js` does not describe, or a form the harness does not render yet: see the
comments of `render()`/`norm()` in the harness.

## Docs

No emoji. The supported architectures are not listed by jsdec: the README says that they
are the ones of rizin with RzIL (`rz-asm -L`). Nothing is called experimental.
