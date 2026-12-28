// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * Xtensa rules (see arch.js).
 *
 * a0-a15 are a window of a larger register file, which the lifter has in its own memory
 * indexed by windowbase. call4, call8 and call12 ask to rotate the window by that many
 * registers, entry does it at the start of the called function and retw undoes it. Within
 * a function the window never changes, so here a0-a15 are registers again; a2-a7 of the
 * called function are a<window + 2>-a<window + 7> of its caller.
 */

// memory with the register file
const REGISTERS = 1;

// number of registers used for the arguments
const ARGS = 6;

// the registers which can have a 64 bits result, after a call of each kind
const PAIRS = [0, 4, 8, 12].map(window => ({ name: pairName(window), bits: 64 }));

function pairName(window) {
	return 'a' + (window + 2) + '_a' + (window + 3);
}

export default function xtensa(h) {
	// (low | ((windowbase + high) << 2)) * 4
	const INDEX = {
		op: 'mul',
		y: {
			op: 'logor',
			x: { op: 'bitv', value: '$low' },
			y: { op: 'shiftl', x: { op: 'add', x: { op: 'var', name: 'windowbase' }, y: { op: 'bitv', value: '$high' } }, y: { op: 'bitv', value: 2n } },
		},
	};

	const register = key => {
		const o = h.match(INDEX, key);
		return o ? 'a' + (o.high * 4n + o.low) : null;
	};

	// the accesses to the register file become registers
	function withRegisters(e) {
		if (!e || typeof e !== 'object') {
			return e;
		} else if (Array.isArray(e)) {
			return e.map(withRegisters);
		}
		const name = (e.op === 'loadw' || e.op === 'storew') && Number(e.mem) === REGISTERS ? register(e.key) : null;
		if (name && e.op === 'loadw') {
			return { op: 'var', name, kind: 'global' };
		} else if (name) {
			return { op: 'set', name, x: withRegisters(e.value) };
		}
		const n = {};
		Object.keys(e).forEach(k => {
			n[k] = k === 'op' ? e[k] : withRegisters(e[k]);
		});
		return n;
	}

	const find = (e, fn) => {
		if (!e || typeof e !== 'object') {
			return null;
		}
		return fn(e) ? e : Object.keys(e).reduce((found, k) => found || (k === 'op' ? null : find(e[k], fn)), null);
	};

	function effect(il) {
		il = withRegisters(il);
		const writes = h.writes(il);
		if (writes.includes('owb')) {
			// retw: the upper bits of a0 are the size of the window of the caller
			return { op: 'jmp', dst: { op: 'var', name: 'a0', kind: 'global' } };
		} else if (writes.includes('cwoe')) {
			if (writes.includes('windowbase') && !h.contains(il, 'jmp')) {
				// entry sp, size: the stack pointer of the caller is copied in the new window
				const frame = find(il, e => e.op === 'sub' && e.x.op === 'var' && /^a\d+$/.test(e.x.name) && e.y.op === 'bitv');
				return frame ? { op: 'set', name: frame.x.name, x: frame } : il;
			}
			// the checks for the overflow of the window and the size of the rotation
			const isWindow = e => (e.op === 'set' && ['cwoe', 'n', 'ps'].includes(e.name)) || (e.op === 'branch' && h.reads(e.cond).includes('cwoe'));
			return { op: 'seq', list: h.flatten(il).filter(e => !isWindow(e)) };
		} else if (il.op === 'branch' && h.reads(il.cond).includes('windowstart')) {
			// movsp: an exception when the window of the caller is not in the registers
			return il.f;
		}
		return il;
	}

	/**
	 * Register of each argument (its index from the first one), a pair of them starting from
	 * an even one when it is larger than 32 bits: { index, count }, { stack } when the
	 * registers are all used, or null when its place is unknown.
	 */
	function place(args) {
		let next = 0;
		let stack = 0;
		let isKnown = true;
		return args.map(a => {
			const bits = a.is_pointer ? 32 : a.size;
			isKnown = isKnown && bits > 0 && bits <= 64;
			if (!isKnown) {
				return null;
			}
			const count = bits > 32 ? 2 : 1;
			const index = count > 1 ? next + (next & 1) : next;
			if (index + count <= ARGS) {
				next = index + count;
				return { index, count };
			}
			next = ARGS;
			isKnown = count === 1;
			stack += 4;
			return isKnown ? { stack: stack - 4 } : null;
		});
	}

	function parameters(args) {
		if (!args.every(a => a.exact)) {
			// found by the analysis in the code
			return args;
		}
		const places = place(args);
		return args.map((a, i) => {
			const p = places[i];
			return Object.assign({}, a, { reg: p && p.count === 1 && a.bits > 0 ? 'a' + (p.index + 2) : null });
		});
	}

	function call(info, isSet, il) {
		// the return address is in the first register of the new window
		const window = [4, 8, 12].find(n => h.writes(il).includes('a' + n)) || 0;
		const name = index => 'a' + (window + 2 + index);
		// call12 leaves only two registers
		const last = Math.min(ARGS, 14 - window);
		const all = Array.from({ length: last }, (_, i) => i);
		let set = 0;
		while (set < last && isSet(name(set))) {
			set++;
		}
		const toArgs = count => all.slice(0, count).map(i => ({ regs: [name(i)] }));
		const callConvention = args => ({
			args,
			hidden: all.map(name).filter(r => isSet(r) && !args.some(a => a.regs && a.regs.includes(r))),
			variadic: null,
			result: [name(0)],
			// a12-a15 are saved by the functions without a window
			clobbers: window ? Array.from({ length: 16 - window }, (_, i) => 'a' + (window + i)) : ['a0', ...Array.from({ length: 10 }, (_, i) => 'a' + (i + 2))],
		});
		if (!info || info.nargs < 0) {
			return callConvention(toArgs(set));
		} else if (!info.exact) {
			// registers read by the callee, which are arguments only when they are set by the caller
			const read = info.args.map(a => (/^a[2-7]$/.test(a.reg || '') ? Number(a.reg.slice(1)) - 1 : 0));
			return callConvention(toArgs(Math.min(set, Math.max(...read, 0))));
		}
		const places = place(info.args);
		const unknown = places.findIndex(p => !p || (p.count && p.index + p.count > last));
		const args = (unknown < 0 ? places : places.slice(0, unknown)).map(p => (p.count ? { regs: [name(p.index), name(p.index + 1)].slice(0, p.count) } : p));
		const used = places.reduce((n, p) => (p && p.count ? p.index + p.count : n), 0);
		if (info.variadic && unknown < 0) {
			// the variable arguments follow the others
			args.push(...toArgs(Math.max(set, used)).slice(used));
		}
		const { ret } = info;
		const result = callConvention(args);
		result.hidden = unknown < 0 ? [] : result.hidden;
		if (ret.is_void) {
			result.result = [];
		} else if (!ret.is_pointer && ret.bits > 32 && ret.bits <= 64) {
			result.result = [pairName(window)];
		}
		return result;
	}

	return {
		effect,
		parameters,
		call,
		registers: PAIRS,
		pair: name => (PAIRS.some(p => p.name === name) ? name.split('_') : null),
	};
}
