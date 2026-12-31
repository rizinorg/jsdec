[![License](https://img.shields.io/badge/License-LGPL_3.0--only-blue.svg)](https://www.gnu.org/licenses/lgpl-3.0.html)
[![License](https://img.shields.io/badge/License-BSD_3--Clause-blue.svg)](https://opensource.org/licenses/BSD-3-Clause)

![jsdec](https://raw.githubusercontent.com/rizinorg/jsdec/dev/.github/logo.png)

Converts asm to pseudo-C code, using the [RzIL](https://github.com/rizinorg/rizin/blob/dev/doc/rzil.md) of [rizin](https://github.com/rizinorg/rizin).

```c
/* jsdec pseudo code output (RzIL) */
uint64_t sym.phase_4 (const char *s) {
    uint32_t var_10h;
    uint32_t var_ch;

    rax = sym.imp.__isoc99_sscanf (s, 0x4025cf, &var_10h);
    if ((uint32_t)rax != 2 || var_10h > 0xe) {
        sym.explode_bomb ();
    }
    rax = sym.func4 ((uint64_t)var_10h, 0, 0xe);
    if ((uint32_t)rax != 0 || var_ch != 0) {
        rax = sym.explode_bomb ();
    }
    return rax;
}
```

# Software Requirements

Requires [rizin](https://github.com/rizinorg/rizin).

# Install in home folder (or in other paths)

If you want to install in the HOME folder or in other non standard paths, just
set the `prefix` to a different value
 - Run `meson setup build --prefix=~/.local`
 - Run `ninja -C build install`

# Install system wide

Follow the following steps to install jsdec
 - clone this repository
 - Run `meson setup build --prefix=/usr` to create the build folder
 - Run `ninja -C build install` to build the shared library and to install it

# Usage

* Open your file with rizin
* Analyze the function you want to decompile (`af`)
* Run the plugin via `pdd`

# Arguments

```
[0x00000000]> pdd?
Usage: pdd[?]   # Core plugin for jsdec
| pdd  # decompile current function
| pdda # decompile current function with side assembly
| pddA # decompile current function with annotation output
| pddc # decompiled code is returned as comments ('func:line:code')
| pddf # decompile all functions
| pddj # decompile current function as json (medium level IL)
```

`pdda` shows the assembly next to the code:

```
    ; assembly                         | /* jsdec pseudo code output (RzIL) */
    ; (fcn) sym.phase_4 ()             | uint64_t sym.phase_4 (const char *s) {
                                       |     uint32_t var_10h;
                                       |     uint32_t var_ch;
                                       |
    0x00401024 call 0x0000000000400BF0 |     rax = sym.imp.__isoc99_sscanf (s, 0x4025cf, &var_10h);
    0x0040102c jnz 0x0000000000401035  |
    0x00401033 jbe 0x000000000040103A  |     if ((uint32_t)rax != 2 || var_10h > 0xe) {
    0x00401035 call 0x000000000040143A |         sym.explode_bomb ();
                                       |     }
    0x00401048 call 0x0000000000400FCE |     rax = sym.func4 ((uint64_t)var_10h, 0, 0xe);
    0x0040104f jnz 0x0000000000401058  |
    0x00401056 jz 0x000000000040105D   |     if ((uint32_t)rax != 0 || var_ch != 0) {
    0x00401058 call 0x000000000040143A |         rax = sym.explode_bomb ();
                                       |     }
    0x00401061 ret                     |     return rax;
                                       | }
```

`pddA` returns the code with its annotations (syntax highlight and the address of each line) as JSON; it is used by the [cutter](https://github.com/rizinorg/cutter) plugin.

`pddc` adds each line of the code as a comment of the instruction it comes from, as
`<function>:<line>:<code>` (i.e. `sym.phase_4:6:rax = sym.imp.__isoc99_sscanf (s, 0x4025cf, &var_10h);`),
where `<line>` is the number of the line in the output of `pdd`; a line with the code of
more instructions is added to the first one.

`pddj` returns the function as a medium level IL in JSON: the RzIL of rizin after all the
passes of jsdec (blocks, statements, variables, calling convention), plus an AST of the
code printed by `pdd`. The format is documented in [doc/mlil.md](doc/mlil.md).

# Evaluable vars

You can use these in your `.rizinrc` file.

```
jsdec.il                       | if true, decompiles via RzIL when the architecture supports it.
jsdec.il.copy.return           | max statements of a return block which is copied in place of a goto (0: only the empty ones).
jsdec.il.max.cluster           | max conditional blocks merged into one && / || condition (1: none).
jsdec.il.read.constants        | if true, the loads from read-only memory (and the MIPS GOT) are replaced by their values.
jsdec.il.mips.t9.entry         | MIPS: if true, t9 holds the address of the function at its start (PIC ABI).
jsdec.il.sh.fixed.bank         | SuperH: if true, hides the r0-r7 bank checks in the functions which do not write SR.
jsdec.il.tms320.c2x.compiler   | TMS320 C2x/C5x: the C compiler of the code (ti: SPRU024, the arguments on the stack; tms320-rs: the arguments in static memory), see jsdec.il.tms320.compiler.mode.
jsdec.il.tms320.compiler.mode  | TMS320: if true, the functions run in the modes of the C compiler (C54x CPL and SXM, C55x ARMS, C28x OVM and PM, C2x/C5x the ones of jsdec.il.tms320.c2x.compiler) and the C6x b14 is the static base.
jsdec.debug                    | if true, shows the exception when jsdec crashes.
jsdec.il.ssa.json              | if true, pddj returns the IL in SSA form (versions and phis).
e scr.color                    | enables syntax colors.
```

# Supported Arch

jsdec decompiles any architecture which has an RzIL lifter in rizin, so the supported
architectures depend on the rizin version: `rz-asm -L` lists them with `I` in the flags.

```
$ rz-asm -L
_dAeI 8 16       6502        LGPL3   6502/NES/C64/Tamagotchi/T-1000 CPU
adAeI 8          8051        PD      Intel 8051 disassembler
_dA__ 32 64      alpha       LGPL3   DEC Alpha Capstone-based disassembler
...
```

# Old decompiler

The architectures without RzIL, and `pddi`, use the old decompiler, which is in `js/old`
and is no longer developed: see [its README](js/old/README.md). `e jsdec.il=false` always uses it.

# Report an Issue

Open an issue at https://github.com/rizinorg/jsdec/issues and attach:

* the binary which produces the crash (or the wrong code)
* the address of the function

When jsdec crashes, it prints both of them; `e jsdec.debug=true` shows the exception instead.

When the RzIL of an instruction is wrong (see `aoip`), the issue is in the rizin lifter:
please open it at https://github.com/rizinorg/rizin/issues.

# Developing on jsdec

[Read DEVELOPERS.md](DEVELOPERS.md)

# License

* The RzIL decompiler (`js/il` and `c/jsdec-il.c`) is under [LGPL-3.0-only](LICENSES/LGPL-3.0-only.txt).
* Everything else is under [BSD-3-Clause](LICENSES/BSD-3-Clause.txt).
