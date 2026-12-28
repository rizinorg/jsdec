// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Microchip PIC rules (see arch.js).
 *
 * The rizin lifters (librz/arch/isa/pic/pic_midrange_il.inc and pic_highend_il.inc)
 * keep the core registers in the data memory, where they are on the hardware: the
 * loads and the stores of their fixed addresses become registers, so their values
 * are propagated and the unused ones disappear. The flags are bits of status, each
 * one is a register of its own (see statusbits.js).
 * The data memory is not the program memory, which is the one of the binary.
 */

import statusBits from './statusbits.js';

const STATUS = 'status';

// PIC18 (highend): the core registers at the top of the access bank
const HIGHEND = {
	registers: {
		0xfff: 'tosu',
		0xffe: 'tosh',
		0xffd: 'tosl',
		0xffc: 'stkptr',
		0xffb: 'pclatu',
		0xffa: 'pclath',
		0xff9: 'pcl',
		0xff8: 'tblptru',
		0xff7: 'tblptrh',
		0xff6: 'tblptrl',
		0xff5: 'tablat',
		0xff4: 'prodh',
		0xff3: 'prodl',
		0xff2: 'intcon',
		0xff1: 'intcon2',
		0xff0: 'intcon3',
		0xfea: 'fsr0h',
		0xfe9: 'fsr0l',
		0xfe8: 'wreg',
		0xfe2: 'fsr1h',
		0xfe1: 'fsr1l',
		0xfe0: 'bsr',
		0xfda: 'fsr2h',
		0xfd9: 'fsr2l',
		0xfd8: STATUS,
	},
	// carry, digit carry, zero, overflow and negative
	flags: { c: 0, dc: 1, z: 2, ov: 3, n: 4 },
};

// midrange (and baseline): the core registers, which are the same in every bank (indf0 and indf1 are
// read and written by the lifter through fsr0 and fsr1)
const MIDRANGE = {
	registers: {
		0x02: 'pcl',
		0x03: STATUS,
		0x04: 'fsr0l',
		0x05: 'fsr0h',
		0x06: 'fsr1l',
		0x07: 'fsr1h',
		0x08: 'bsr',
		0x09: 'wreg',
		0x0a: 'pclath',
		0x0b: 'intcon',
	},
	// carry, digit carry and zero
	flags: { c: 0, dc: 1, z: 2 },
};

// enables the interrupts (intcon) and selects the bank of the data memory (bsr)
const SYSTEM = new Set(['intcon', 'bsr']);

// the return stack of the calls, which is not in the data memory (like the stack pointer
// of the other architectures, the C code never sees it)
const RETURN_STACK = new Set(['stkptr', 'tos', 'tosu', 'tosh', 'tosl']);
// the memory of the return stack (pic18)
const RETURN_STACK_MEMORY = 1;

// copy of status in a local of the lifter (midrange)
const STATUS_COPY = '_status';

export default function pic(h, cpu) {
	// the midrange lifter is used also for the baseline
	const family = cpu === 'midrange' || cpu === 'baseline' ? MIDRANGE : HIGHEND;
	const names = new Map(Object.entries(family.registers).map(([address, name]) => [BigInt(address), name]));
	const status = statusBits(h, STATUS, family.flags, 8);

	const registerAt = key => (key && key.op === 'bitv' && names.has(key.value) ? names.get(key.value) : null);

	// load and store of the address of a register => the register
	function rename(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(rename);
		}
		const name = e.op === 'load' || e.op === 'store' ? registerAt(e.key) : null;
		if (name && e.op === 'load') {
			return { op: 'var', name, kind: 'global', bits: 8 };
		} else if (name) {
			return { op: 'set', name, local: false, x: rename(e.value) };
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : rename(e[k]);
		});
		return n;
	}

	const isVar = (e, name) => !!e && e.op === 'var' && e.name === name;

	// replaces the reads of a variable with a value
	function replaceRead(e, name, value) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(x => replaceRead(x, name, value));
		} else if (isVar(e, name)) {
			return value;
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : replaceRead(e[k], name, value);
		});
		return n;
	}

	/**
	 * The midrange lifter copies status in a local before it sets the flags: the copy is
	 * replaced by status, so the flags of the write can be split.
	 */
	function inlineStatusCopy(list) {
		const at = list.findIndex(e => e.op === 'set' && e.local && e.name === STATUS_COPY && isVar(e.x, STATUS));
		if (at < 0) {
			return list;
		}
		const end = list.findIndex((e, i) => i > at && h.writes(e).includes(STATUS));
		const last = end < 0 ? list.length : end + 1;
		const replace = e => replaceRead(e, STATUS_COPY, { op: 'var', name: STATUS, kind: 'global', bits: 8 });
		const out = list.slice(0, at).concat(list.slice(at + 1, last).map(replace), list.slice(last));
		return list.slice(last).some(e => h.reads(e).includes(STATUS_COPY)) ? list : out;
	}

	// true when the expression loads or stores the memory
	function usesMemory(e, mem) {
		if (!e || typeof e !== 'object') {
			return false;
		} else if (['load', 'loadw', 'store', 'storew'].includes(e.op) && Number(e.mem) === mem) {
			return true;
		}
		return Object.keys(e).some(k => k !== 'op' && usesMemory(e[k], mem));
	}

	// a call or a return without the changes of the return stack
	function dropReturnStack(list) {
		const end = list[list.length - 1];
		if (!end || end.op !== 'jmp') {
			return list;
		}
		const isStack = e => (e.op === 'set' && !e.local && RETURN_STACK.has(e.name)) || usesMemory(e, RETURN_STACK_MEMORY);
		return list.filter(e => !isStack(e));
	}

	function effect(il) {
		const list = dropReturnStack(inlineStatusCopy(h.flatten(rename(il))));
		return status.effect(list.length === 1 ? list[0] : { op: 'seq', list });
	}

	return {
		registers: [...names.values()].filter(name => name !== STATUS).map(name => ({ name, bits: 8 })).concat([{ name: STATUS, bits: 8 }], status.registers),
		entry: status.entry,
		harvard: true,
		analysisJumps: true,
		usesRegisters: true,
		system: name => SYSTEM.has(name),
		effect,
	};
}
