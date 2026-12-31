# jsdec medium level IL (`pddj`)

`pddj` returns the function decompiled by the RzIL decompiler as a JSON object: a medium
level IL which other tools can read. It is the RzIL of rizin after all the passes of jsdec
(folded, lowered into statements, without the dead code, with the stack variables), plus
the structured code which `pdd` prints.

The format is a contract: `format` is always `"jsdec-mlil"` and `version` changes with
any incompatible change. The current version is `1`.
[`mlil.schema.json`](mlil.schema.json) is its JSON Schema and
[`tools/mlil_check.py`](../tools/mlil_check.py) checks an output against it and against
the rules below.

The architectures without RzIL use the old decompiler, whose `pddj` has a different
format (`{ lines, errors, log }`).

## Options

```
jsdec.il.ssa.json | if true, pddj returns the IL in SSA form (versions and phis).
```

## Numbers

JSON numbers cannot hold 64 bits values, so:

* the addresses are hex strings: `"0x40100c"`;
* the constants are objects with their value as a string (see [Constants](#constants));
* the ids, the sizes in bits and the stack offsets are JSON numbers.

## The function

```
{
  "format": "jsdec-mlil",
  "version": 1,
  "ssa": false,                  same value of jsdec.il.ssa.json
  "arch": "x86",                 asm.arch
  "bits": 64,                    asm.bits
  "endian": "little",            "little" or "big"
  "name": "sym.phase_4",
  "address": "0x40100c",         entry of the function
  "declaration": { ... },
  "cc": { ... },
  "variables": [ ... ],
  "entry": 0,                    id of the entry block
  "blocks": [ ... ],             the IL (a control flow graph)
  "ast": [ ... ]                 the code printed by pdd
}
```

When the function cannot be decompiled, the output is only the errors:

```
{ "format": "jsdec-mlil", "version": 1, "errors": [ "jsdec.il has crashed ..." ] }
```

### declaration

```
{
  "ret": "uint64_t",             returned type ("void" when there is none)
  "ret_bits": 64,                size of the returned integer or pointer, 0 when unknown
  "variadic": false,
  "known": false,                true when it comes from the debug data or the types
  "args": [0],                   ids of the arguments in the variables, in their order
  "text": "uint64_t sym.phase_4 (const char *s)"
}
```

### cc

The calling convention used for the function and for its calls:

```
{
  "name": "amd64",               null when the architecture has none
  "args": ["rdi", "rsi", ...],   registers of the arguments
  "ret": "rax",                  register of the returned value, or null
  "results": ["rax"],            registers which can have the result
  "stack_args": false            true when all the arguments are on the stack (i.e. cdecl)
}
```

On the architectures without a calling convention (i.e. the GameBoy or the AVR), `name`
is null, and `args` and `results` are the registers which the function really reads and
sets.

## Variables

Every variable which is read or written has an entry in `variables`, and the expressions
and the statements refer to it by its `id` (its index in the list).

```
{
  "id": 1,
  "name": "var_10h",
  "kind": "local",               see below
  "bits": 32,                    size in bits (the size of an element for an array)
  "signed": false,               arguments only: the type is signed
  "type": "const char *",        arguments only: the C type, when known
  "reg": "rdi",                  arguments only: the register which has it at the start
  "stack": -16,                  offset from the stack pointer at the start of the function
  "anchor": "...",               the offset is from this aligned stack pointer (see stack.js)
  "size": 16                     arrays only: number of elements
}
```

| kind | meaning |
| --- | --- |
| `argument` | an argument of the function |
| `register` | a register of the architecture |
| `local` | a stack slot of the function (`var_<hex>h`, `arg_<hex>h`) |
| `temp` | a variable of the RzIL of an instruction, or one added by jsdec |

## Blocks

`blocks` is the IL: the blocks which can be reached from the entry, after all the passes.
The passes can add blocks (i.e. the effects executed only when a branch is taken): their
`address` is null.

```
{
  "id": 0,
  "address": "0x40100c",
  "phis": [ ... ],               SSA form only
  "stmts": [ ... ],
  "term": { ... },
  "succs": [ { "id": 2, "kind": "jump" }, { "id": 1, "kind": "fail" } ]
}
```

A successor is `jump` (the only one, or the one taken when the condition of a branch is
true), `fail` (taken when it is false) or `case` (a case of a switch, with its `value` and
its `address`; `id` is null when the address is not a block of the function).

### Statements

Every statement has `address`, the instruction it comes from, and `text`, the line which
`pdd` prints for it. `text` is only informative: it is not part of the contract.

| kind | fields | meaning |
| --- | --- | --- |
| `assign` | `dst`, `x`, `bits` | `dst = x` |
| `store` | `key`, `value`, `bits` | the memory at `key` (`bits` wide) is `value` |
| `call` | `target`, `name`, `args`, `result`, `clobbers` | `result = target (args...)` |
| `effect` | `il`, `cond`?, `uses`?, `defs`? | any other RzIL effect, as it is |

`dst`, `result` and the items of `clobbers` are `{ "var": id, "ver": n }` (`ver` only in
SSA form). `name` is the name of the called function, or null; `result` is null when the
result is not used; `clobbers` are the other registers changed by the call. `target` is
null for a call of an intrinsic: a `goto` to a label of the RzIL (an effect of the VM, i.e. a
system call) which the rules of the architecture describe as a call, whose `name` is the
intrinsic (i.e. `__trap` for TRAP and INTR of the TMS320C28x). RzIL has no calls,
arguments or returns: the statements are the only layer above it.

An `effect` is RzIL which jsdec does not lower (i.e. a branch inside an instruction);
`cond`, when present, is the condition under which it is executed. Its RzIL has no
versions: in SSA form `uses` are the variables it reads and `defs` the ones it writes.

### Terminators

| kind | fields | meaning |
| --- | --- | --- |
| `jump` | | goes to the `jump` successor |
| `end` | | no successor: the function does not continue (i.e. a call to exit) |
| `branch` | `cond` | goes to `jump` when `cond` is true, to `fail` otherwise |
| `switch` | `x`, `guard`? | `x` is the address of the jump; the cases are the successors; with `guard`, the switch is executed only when it is true, otherwise the block goes to `jump` |
| `return` | `x`, `outputs`? | returns `x` (null when nothing is returned); in SSA form `outputs` are the other registers read by the caller |
| `tail` | `target` | jumps to another function, which returns to the caller |
| `goto` | `x` | jumps to the address `x` |

## Expressions

The expressions and the effects are RzIL: the ops and their meaning are the ones of
[rzil.md](https://github.com/rizinorg/rizin/blob/dev/doc/rzil.md). Each node is an object
with `op`, the name of the RzIL op, and its operands:

```
{ "op": "add", "x": { "op": "var", "name": "rbx", "id": 9, "bits": 64 },
               "y": { "op": "bitv", "bits": 64, "value": "0x4", "signed": false, "kind": "int" } }
```

The operands use the names of RzIL: `x`, `y`, `z` (the operands), `cond`, `key` (an
address), `value` (the value of a store), `fill` (the bit shifted or extended in), `body`,
`dst` (of a jmp), `t` and `f` (the sides of a branch), `mem` (the memory index), `bits`,
`name`, `format`, `rmode`, ... A `seq` has its effects in `list`.

* `var` has `name`, `id` (the variables, missing for a name bound by a `let`), `bits` and,
  in SSA form, `ver`.
* `set` (an effect) has `name` and `id`.
* Everything which RzIL can express is written with the RzIL ops: `x != y` is
  `inv (eq x y)`, `x < y` (unsigned) is `inv (ule y x)`, an arithmetic shift is `shiftr`
  with the `msb` of the value as `fill`.

### Ops which are not RzIL

The passes create two nodes which RzIL cannot express:

| op | fields | meaning |
| --- | --- | --- |
| `fcmp` | `x`, `y`, `when` | comparison of two floats: true when the result is one of `when`, a list of `less`, `equal`, `greater` and `unordered` (at least one of them is a NaN). RzIL has only `forder` (x < y) and `is_nan`. |
| `addrof` | `name`, `id`, `bits`, `size`? | the address of the stack variable `id` (`&var_10h`), `bits` wide; `size` is the size in bits of the object at the address. The stack variables have no address in RzIL. |

Any other op is RzIL.

### Constants

A constant is a `bitv` with more fields:

```
{ "op": "bitv", "bits": 32, "value": "0xe", "signed": false, "kind": "int" }
{ "op": "bitv", "bits": 32, "value": "-4", "signed": true, "kind": "int" }
{ "op": "bitv", "bits": 32, "value": "1.5", "signed": true, "kind": "float", "raw": "0x3fc00000" }
```

* `kind` is `int` or `float`.
* An unsigned integer has its value in hex, a signed one in decimal with its sign.
* An integer is signed when it is used as a signed number: an operand of `sdiv`, `smod`
  and `sle`, the value of a sign extension (`cast` with the `msb` of the value as `fill`),
  or a small negative number added or subtracted (`x + 0xfffffff8` is `x - 8`).
* A float is the RzIL `float` of a constant, for the binary32 and binary64 formats:
  `value` is the shortest decimal number which gives the same float (or `nan`, `inf`,
  `-inf`), `raw` its exact bits in hex and `bits` its size. The other formats stay a
  RzIL `float` of an integer constant.

## SSA form

With `e jsdec.il.ssa.json=true`:

* every `var` which is read has `ver` (except in the RzIL of an `effect`, see `uses`): 0 is
  the value at the start of the function, the others are defined once, by a statement or
  by a phi;
* every `dst`, `result`, `clobbers` and `defs` has the `ver` it defines;
* the blocks have `phis`:

```
{ "dst": { "var": 9, "ver": 2 }, "args": [ { "block": 6, "ver": 1 }, { "block": 4, "ver": 3 } ] }
```

where each argument is the version which comes from the predecessor `block` (null for the
value set by the caller, at the entry). The phis of the values which come from the blocks
which cannot be reached are not listed.

Without SSA (the default) there are no versions and no phis, as in the code of `pdd`,
and the copies `x = x` which only keep a value for a phi are removed.

## AST

`ast` describes the code printed by `pdd`, in the same order: rendering it gives the same
lines. Each node has `type`:

| type | fields | pdd |
| --- | --- | --- |
| `block` | `block`, `stmts` | the statements of the block `block` |
| `label` | `name` | `name:` (the destination of a goto) |
| `if` | `cond`, `text`, `then`, `else` | `if (text) { then } else { else }` |
| `while` | `cond`, `text`, `body` | `while (text) { body }` |
| `doWhile` | `cond`, `text`, `body` | `do { body } while (text);` |
| `loop` | `body` | `while (true) { body }` |
| `goto` | `label` | `goto label;` |
| `break`, `continue`, `return` | | `break;`, `continue;`, `return;` |

* `cond` is the condition as a RzIL boolean and `text` the condition printed by `pdd`.
* The `stmts` of a `block` are its statements (as in `blocks`) plus its terminator when
  `pdd` prints it as a statement (`return`, `tail`, `goto` and `switch`, which has also
  its `cases`: `{ value, block, address }`). A block which prints nothing has no node.
* An `else` with a single `if` is printed by `pdd` as `else if`, or as `else { if ... }`
  when that `if` starts at a label; a loop with an empty `body` as `while (text);`.
* A block can be in more than one place (i.e. a short return is copied in place of a
  goto).

## Example

The start of `pddj` of `sym.phase_4` of an x86-64 binary (`pdd` prints
`rax = sym.imp.__isoc99_sscanf (s, 0x4025cf, &var_10h);` for the first statement):

```
{
  "format": "jsdec-mlil", "version": 1, "ssa": false, "arch": "x86", "bits": 64, "endian": "little",
  "name": "sym.phase_4", "address": "0x40100c",
  "declaration": { "ret": "uint64_t", "ret_bits": 64, "variadic": false, "known": false, "args": [0],
                   "text": "uint64_t sym.phase_4 (const char *s)" },
  "variables": [
    { "id": 0, "name": "s", "kind": "argument", "bits": 64, "signed": false, "type": "const char *", "reg": "rdi" },
    { "id": 1, "name": "var_10h", "kind": "local", "bits": 32, "stack": -16 },
    { "id": 2, "name": "rax", "kind": "register", "bits": 64 },
    ...
  ],
  "entry": 0,
  "blocks": [
    {
      "id": 0, "address": "0x40100c",
      "stmts": [
        {
          "kind": "call",
          "target": { "op": "bitv", "bits": 64, "value": "0x400bf0", "signed": false, "kind": "int" },
          "name": "sym.imp.__isoc99_sscanf",
          "args": [
            { "op": "var", "name": "s", "id": 0, "bits": 64 },
            { "op": "bitv", "bits": 64, "value": "0x4025cf", "signed": false, "kind": "int" },
            { "op": "addrof", "name": "var_10h", "id": 1, "bits": 64 }
          ],
          "result": { "var": 2 },
          "clobbers": [ { "var": 3 }, ... ],
          "address": "0x401024",
          "text": "rax = sym.imp.__isoc99_sscanf (s, 0x4025cf, &var_10h);"
        }
      ],
      "term": {
        "kind": "branch",
        "cond": { "op": "inv", "x": { "op": "eq",
                  "x": { "op": "cast", "bits": 32, "fill": { "op": "b0" }, "x": { "op": "var", "name": "rax", "id": 2, "bits": 64 } },
                  "y": { "op": "bitv", "bits": 32, "value": "0x2", "signed": false, "kind": "int" } } },
        "address": "0x40102c",
        "text": "(uint32_t)rax != 2"
      },
      "succs": [ { "id": 2, "kind": "jump" }, { "id": 1, "kind": "fail" } ]
    },
    ...
  ],
  "ast": [
    { "type": "block", "block": 0, "stmts": [ ... ] },
    { "type": "if", "cond": { "op": "or", ... }, "text": "(uint32_t)rax != 2 || var_10h > 0xe",
      "then": [ { "type": "block", "block": 2, "stmts": [ ... ] } ], "else": [] },
    ...
  ]
}
```

## Checking an output

```
$ rizin -qc 'aa; s sym.phase_4; pddj' ./bomb > phase_4.json
$ python3 tools/mlil_check.py --schema phase_4.json
```

`tools/mlil_check.py` validates the output against the schema (with the `jsonschema`
module, required by `--schema`), checks that every op is RzIL or one of the ops above,
that the ids exist, that every `goto` has its label and, in SSA form, that every version
which is read is defined exactly once.
