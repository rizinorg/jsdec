// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * Natives used by the RzIL decompiler (jsdec.il).
 *
 * This file is not compiled on its own: it is included by jsdec-rizin.c and
 * uses its helpers (RIZIN_NATIVE, js_set_ut64, js_set_string, ...).
 *
 * The RzIL trees are converted to plain javascript objects:
 * - every node has `op`, which is the RzIL op name (add, set, branch, ...);
 * - bitvector constants are `{ op: 'bitv', bits, value }` where value is a BigInt;
 * - `seq` chains are flattened as `{ op: 'seq', list: [...] }`.
 */

#include <rz_il.h>

static JSValue js_il_pure(JSContext *ctx, RzILOpPure *op);
static JSValue js_il_effect(JSContext *ctx, RzILOpEffect *op);

static JSValue js_il_node(JSContext *ctx, const char *name) {
	JSValue node = JS_NewObject(ctx);
	JS_SetPropertyStr(ctx, node, "op", JS_NewString(ctx, name));
	return node;
}

static void js_il_set_pure(JSContext *ctx, JSValue node, const char *key, RzILOpPure *op) {
	JS_SetPropertyStr(ctx, node, key, op ? js_il_pure(ctx, op) : JS_NULL);
}

static void js_il_set_effect(JSContext *ctx, JSValue node, const char *key, RzILOpEffect *op) {
	JS_SetPropertyStr(ctx, node, key, op ? js_il_effect(ctx, op) : JS_NULL);
}

static void js_il_set_u32(JSContext *ctx, JSValue node, const char *key, ut32 value) {
	JS_SetPropertyStr(ctx, node, key, JS_NewUint32(ctx, value));
}

// bitvectors wider than 64 bits are converted via the BigInt() constructor.
static JSValue js_il_bitvector(JSContext *ctx, const RzBitVector *bv) {
	if (rz_bv_len(bv) <= 64) {
		return JS_NewBigUint64(ctx, rz_bv_to_ut64(bv));
	}
	char *hex = rz_bv_as_hex_string(bv, false);
	if (!hex) {
		return JS_ThrowOutOfMemory(ctx);
	}
	JSValue global = JS_GetGlobalObject(ctx);
	JSValue bigint = JS_GetPropertyStr(ctx, global, "BigInt");
	JSValue arg = JS_NewString(ctx, hex);
	JSValue result = JS_Call(ctx, bigint, JS_UNDEFINED, 1, &arg);
	JS_FreeValue(ctx, arg);
	JS_FreeValue(ctx, bigint);
	JS_FreeValue(ctx, global);
	free(hex);
	return result;
}

static const char *il_var_kind(RzILVarKind kind) {
	switch (kind) {
	case RZ_IL_VAR_KIND_GLOBAL:
		return "global";
	case RZ_IL_VAR_KIND_LOCAL:
		return "local";
	case RZ_IL_VAR_KIND_LOCAL_PURE:
		return "let";
	default:
		return "unknown";
	}
}

static void js_il_set_rmode(JSContext *ctx, JSValue node, const RzILOpArgFloatRMode *rmode) {
	if (rmode->kind == RZ_IL_OP_ARG_FLOAT_RMODE_STATIC) {
		js_il_set_u32(ctx, node, "rmode", rmode->value.static_mode);
	} else {
		js_il_set_pure(ctx, node, "rmode", rmode->value.dynamic_mode);
	}
}

static const char *il_pure_name(RzILOpPureCode code) {
	switch (code) {
	case RZ_IL_OP_VAR: return "var";
	case RZ_IL_OP_ITE: return "ite";
	case RZ_IL_OP_LET: return "let";
	case RZ_IL_OP_B0: return "b0";
	case RZ_IL_OP_B1: return "b1";
	case RZ_IL_OP_INV: return "inv";
	case RZ_IL_OP_AND: return "and";
	case RZ_IL_OP_OR: return "or";
	case RZ_IL_OP_XOR: return "xor";
	case RZ_IL_OP_BITV: return "bitv";
	case RZ_IL_OP_MSB: return "msb";
	case RZ_IL_OP_LSB: return "lsb";
	case RZ_IL_OP_IS_ZERO: return "is_zero";
	case RZ_IL_OP_NEG: return "neg";
	case RZ_IL_OP_LOGNOT: return "lognot";
	case RZ_IL_OP_ADD: return "add";
	case RZ_IL_OP_SUB: return "sub";
	case RZ_IL_OP_MUL: return "mul";
	case RZ_IL_OP_DIV: return "div";
	case RZ_IL_OP_SDIV: return "sdiv";
	case RZ_IL_OP_MOD: return "mod";
	case RZ_IL_OP_SMOD: return "smod";
	case RZ_IL_OP_LOGAND: return "logand";
	case RZ_IL_OP_LOGOR: return "logor";
	case RZ_IL_OP_LOGXOR: return "logxor";
	case RZ_IL_OP_SHIFTR: return "shiftr";
	case RZ_IL_OP_SHIFTL: return "shiftl";
	case RZ_IL_OP_EQ: return "eq";
	case RZ_IL_OP_SLE: return "sle";
	case RZ_IL_OP_ULE: return "ule";
	case RZ_IL_OP_CAST: return "cast";
	case RZ_IL_OP_APPEND: return "append";
	case RZ_IL_OP_FLOAT: return "float";
	case RZ_IL_OP_FBITS: return "fbits";
	case RZ_IL_OP_IS_FINITE: return "is_finite";
	case RZ_IL_OP_IS_NAN: return "is_nan";
	case RZ_IL_OP_IS_INF: return "is_inf";
	case RZ_IL_OP_IS_FZERO: return "is_fzero";
	case RZ_IL_OP_IS_FNEG: return "is_fneg";
	case RZ_IL_OP_IS_FPOS: return "is_fpos";
	case RZ_IL_OP_FNEG: return "fneg";
	case RZ_IL_OP_FABS: return "fabs";
	case RZ_IL_OP_FCAST_INT: return "fcast_int";
	case RZ_IL_OP_FCAST_SINT: return "fcast_sint";
	case RZ_IL_OP_FCAST_FLOAT: return "fcast_float";
	case RZ_IL_OP_FCAST_SFLOAT: return "fcast_sfloat";
	case RZ_IL_OP_FCONVERT: return "fconvert";
	case RZ_IL_OP_FREQUAL: return "frequal";
	case RZ_IL_OP_FSUCC: return "fsucc";
	case RZ_IL_OP_FPRED: return "fpred";
	case RZ_IL_OP_FORDER: return "forder";
	case RZ_IL_OP_FROUND: return "fround";
	case RZ_IL_OP_FSQRT: return "fsqrt";
	case RZ_IL_OP_FRSQRT: return "frsqrt";
	case RZ_IL_OP_FADD: return "fadd";
	case RZ_IL_OP_FSUB: return "fsub";
	case RZ_IL_OP_FMUL: return "fmul";
	case RZ_IL_OP_FDIV: return "fdiv";
	case RZ_IL_OP_FMOD: return "fmod";
	case RZ_IL_OP_FHYPOT: return "fhypot";
	case RZ_IL_OP_FPOW: return "fpow";
	case RZ_IL_OP_FMAD: return "fmad";
	case RZ_IL_OP_FROOTN: return "frootn";
	case RZ_IL_OP_FPOWN: return "fpown";
	case RZ_IL_OP_FCOMPOUND: return "fcompound";
	case RZ_IL_OP_FEXCEPT: return "fexcept";
	case RZ_IL_OP_LOAD: return "load";
	case RZ_IL_OP_LOADW: return "loadw";
	default: return "unknown";
	}
}

static JSValue js_il_pure(JSContext *ctx, RzILOpPure *op) {
	JSValue node = js_il_node(ctx, il_pure_name(op->code));
	switch (op->code) {
	case RZ_IL_OP_VAR:
		js_set_string(ctx, node, "name", op->op.var.v);
		js_set_string(ctx, node, "kind", il_var_kind(op->op.var.kind));
		break;
	case RZ_IL_OP_ITE:
		js_il_set_pure(ctx, node, "cond", op->op.ite.condition);
		js_il_set_pure(ctx, node, "x", op->op.ite.x);
		js_il_set_pure(ctx, node, "y", op->op.ite.y);
		break;
	case RZ_IL_OP_LET:
		js_set_string(ctx, node, "name", op->op.let.name);
		js_il_set_pure(ctx, node, "x", op->op.let.exp);
		js_il_set_pure(ctx, node, "body", op->op.let.body);
		break;
	case RZ_IL_OP_B0:
	case RZ_IL_OP_B1:
		break;
	case RZ_IL_OP_BITV:
		js_il_set_u32(ctx, node, "bits", rz_bv_len(op->op.bitv.value));
		JS_SetPropertyStr(ctx, node, "value", js_il_bitvector(ctx, op->op.bitv.value));
		break;
	case RZ_IL_OP_INV:
	case RZ_IL_OP_MSB:
	case RZ_IL_OP_LSB:
	case RZ_IL_OP_IS_ZERO:
	case RZ_IL_OP_NEG:
	case RZ_IL_OP_LOGNOT:
		js_il_set_pure(ctx, node, "x", op->op.unop.x);
		break;
	case RZ_IL_OP_AND:
	case RZ_IL_OP_OR:
	case RZ_IL_OP_XOR:
	case RZ_IL_OP_ADD:
	case RZ_IL_OP_SUB:
	case RZ_IL_OP_MUL:
	case RZ_IL_OP_DIV:
	case RZ_IL_OP_SDIV:
	case RZ_IL_OP_MOD:
	case RZ_IL_OP_SMOD:
	case RZ_IL_OP_LOGAND:
	case RZ_IL_OP_LOGOR:
	case RZ_IL_OP_LOGXOR:
	case RZ_IL_OP_EQ:
	case RZ_IL_OP_SLE:
	case RZ_IL_OP_ULE:
		js_il_set_pure(ctx, node, "x", op->op.binop.x);
		js_il_set_pure(ctx, node, "y", op->op.binop.y);
		break;
	case RZ_IL_OP_SHIFTR:
	case RZ_IL_OP_SHIFTL:
		js_il_set_pure(ctx, node, "fill", op->op.shift.fill_bit);
		js_il_set_pure(ctx, node, "x", op->op.shift.x);
		js_il_set_pure(ctx, node, "y", op->op.shift.y);
		break;
	case RZ_IL_OP_CAST:
		js_il_set_u32(ctx, node, "bits", op->op.cast.length);
		js_il_set_pure(ctx, node, "fill", op->op.cast.fill);
		js_il_set_pure(ctx, node, "x", op->op.cast.val);
		break;
	case RZ_IL_OP_APPEND:
		js_il_set_pure(ctx, node, "x", op->op.append.high);
		js_il_set_pure(ctx, node, "y", op->op.append.low);
		break;
	case RZ_IL_OP_LOAD:
		js_il_set_u32(ctx, node, "mem", op->op.load.mem);
		js_il_set_pure(ctx, node, "key", op->op.load.key);
		break;
	case RZ_IL_OP_LOADW:
		js_il_set_u32(ctx, node, "mem", op->op.loadw.mem);
		js_il_set_u32(ctx, node, "bits", op->op.loadw.n_bits);
		js_il_set_pure(ctx, node, "key", op->op.loadw.key);
		break;
	case RZ_IL_OP_FLOAT:
		js_il_set_u32(ctx, node, "format", op->op.float_.r);
		js_il_set_pure(ctx, node, "x", op->op.float_.bv);
		break;
	case RZ_IL_OP_FBITS:
	case RZ_IL_OP_IS_FINITE:
	case RZ_IL_OP_IS_NAN:
	case RZ_IL_OP_IS_INF:
	case RZ_IL_OP_IS_FZERO:
	case RZ_IL_OP_IS_FNEG:
	case RZ_IL_OP_IS_FPOS:
	case RZ_IL_OP_FNEG:
	case RZ_IL_OP_FABS:
	case RZ_IL_OP_FSUCC:
	case RZ_IL_OP_FPRED:
		js_il_set_pure(ctx, node, "x", op->op.unop_float.f);
		break;
	case RZ_IL_OP_FCAST_INT:
	case RZ_IL_OP_FCAST_SINT:
		js_il_set_u32(ctx, node, "bits", op->op.fcast_int.length);
		js_il_set_rmode(ctx, node, &op->op.fcast_int.rmode);
		js_il_set_pure(ctx, node, "x", op->op.fcast_int.f);
		break;
	case RZ_IL_OP_FCAST_FLOAT:
	case RZ_IL_OP_FCAST_SFLOAT:
		js_il_set_u32(ctx, node, "format", op->op.fcast_float.format);
		js_il_set_rmode(ctx, node, &op->op.fcast_float.rmode);
		js_il_set_pure(ctx, node, "x", op->op.fcast_float.bv);
		break;
	case RZ_IL_OP_FCONVERT:
		js_il_set_u32(ctx, node, "format", op->op.fconvert.format);
		js_il_set_rmode(ctx, node, &op->op.fconvert.rmode);
		js_il_set_pure(ctx, node, "x", op->op.fconvert.f);
		break;
	case RZ_IL_OP_FREQUAL:
		js_il_set_u32(ctx, node, "x", op->op.frequal.x);
		js_il_set_u32(ctx, node, "y", op->op.frequal.y);
		break;
	case RZ_IL_OP_FORDER:
		js_il_set_pure(ctx, node, "x", op->op.forder.x);
		js_il_set_pure(ctx, node, "y", op->op.forder.y);
		break;
	case RZ_IL_OP_FROUND:
	case RZ_IL_OP_FSQRT:
	case RZ_IL_OP_FRSQRT:
		js_il_set_rmode(ctx, node, &op->op.fround.rmode);
		js_il_set_pure(ctx, node, "x", op->op.fround.f);
		break;
	case RZ_IL_OP_FADD:
	case RZ_IL_OP_FSUB:
	case RZ_IL_OP_FMUL:
	case RZ_IL_OP_FDIV:
	case RZ_IL_OP_FMOD:
	case RZ_IL_OP_FHYPOT:
	case RZ_IL_OP_FPOW:
		js_il_set_rmode(ctx, node, &op->op.binop_float_alg.rmode);
		js_il_set_pure(ctx, node, "x", op->op.binop_float_alg.x);
		js_il_set_pure(ctx, node, "y", op->op.binop_float_alg.y);
		break;
	case RZ_IL_OP_FMAD:
		js_il_set_rmode(ctx, node, &op->op.fmad.rmode);
		js_il_set_pure(ctx, node, "x", op->op.fmad.x);
		js_il_set_pure(ctx, node, "y", op->op.fmad.y);
		js_il_set_pure(ctx, node, "z", op->op.fmad.z);
		break;
	case RZ_IL_OP_FROOTN:
	case RZ_IL_OP_FPOWN:
	case RZ_IL_OP_FCOMPOUND:
		js_il_set_rmode(ctx, node, &op->op.binop_float_alg_hybrid.rmode);
		js_il_set_pure(ctx, node, "x", op->op.binop_float_alg_hybrid.f);
		js_il_set_pure(ctx, node, "y", op->op.binop_float_alg_hybrid.n);
		break;
	case RZ_IL_OP_FEXCEPT:
		js_il_set_u32(ctx, node, "exception", op->op.fexcept.e);
		js_il_set_pure(ctx, node, "x", op->op.fexcept.x);
		break;
	default:
		break;
	}
	return node;
}

// seq chains are nested on both sides, so they are flattened into one list.
static void js_il_seq_push(JSContext *ctx, RzILOpEffect *op, JSValue list, st64 *index) {
	while (op && op->code == RZ_IL_OP_SEQ) {
		js_il_seq_push(ctx, op->op.seq.x, list, index);
		op = op->op.seq.y;
	}
	if (op) {
		js_array_push(ctx, list, index, js_il_effect(ctx, op));
	}
}

static JSValue js_il_effect(JSContext *ctx, RzILOpEffect *op) {
	JSValue node = JS_UNDEFINED;
	switch (op->code) {
	case RZ_IL_OP_STORE:
		node = js_il_node(ctx, "store");
		js_il_set_u32(ctx, node, "mem", op->op.store.mem);
		js_il_set_pure(ctx, node, "key", op->op.store.key);
		js_il_set_pure(ctx, node, "value", op->op.store.value);
		break;
	case RZ_IL_OP_STOREW:
		node = js_il_node(ctx, "storew");
		js_il_set_u32(ctx, node, "mem", op->op.storew.mem);
		js_il_set_pure(ctx, node, "key", op->op.storew.key);
		js_il_set_pure(ctx, node, "value", op->op.storew.value);
		break;
	case RZ_IL_OP_EMPTY:
		node = js_il_node(ctx, "empty");
		break;
	case RZ_IL_OP_NOP:
		node = js_il_node(ctx, "nop");
		break;
	case RZ_IL_OP_SET:
		node = js_il_node(ctx, "set");
		js_set_string(ctx, node, "name", op->op.set.v);
		JS_SetPropertyStr(ctx, node, "local", JS_NewBool(ctx, op->op.set.is_local));
		js_il_set_pure(ctx, node, "x", op->op.set.x);
		break;
	case RZ_IL_OP_JMP:
		node = js_il_node(ctx, "jmp");
		js_il_set_pure(ctx, node, "dst", op->op.jmp.dst);
		break;
	case RZ_IL_OP_GOTO:
		node = js_il_node(ctx, "goto");
		js_set_string(ctx, node, "label", op->op.goto_.lbl);
		break;
	case RZ_IL_OP_SEQ: {
		node = js_il_node(ctx, "seq");
		JSValue list = JS_NewArray(ctx);
		st64 index = 0;
		js_il_seq_push(ctx, op, list, &index);
		JS_SetPropertyStr(ctx, node, "list", list);
		break;
	}
	case RZ_IL_OP_BLK:
		node = js_il_node(ctx, "blk");
		js_set_string(ctx, node, "label", op->op.blk.label);
		js_il_set_effect(ctx, node, "data", op->op.blk.data_eff);
		js_il_set_effect(ctx, node, "ctrl", op->op.blk.ctrl_eff);
		break;
	case RZ_IL_OP_REPEAT:
		node = js_il_node(ctx, "repeat");
		js_il_set_pure(ctx, node, "cond", op->op.repeat.condition);
		js_il_set_effect(ctx, node, "body", op->op.repeat.data_eff);
		break;
	case RZ_IL_OP_BRANCH:
		node = js_il_node(ctx, "branch");
		js_il_set_pure(ctx, node, "cond", op->op.branch.condition);
		js_il_set_effect(ctx, node, "t", op->op.branch.true_eff);
		js_il_set_effect(ctx, node, "f", op->op.branch.false_eff);
		break;
	default:
		node = js_il_node(ctx, "unknown");
		break;
	}
	return node;
}

/* ------------------------------------------------------------------------- */
/* il_graph: function graph with the RzIL of each instruction                 */
/* ------------------------------------------------------------------------- */

#define JSDEC_IL_MAX_OP_SIZE 32

// sets the disassembly of the instruction; not all the analysis plugins provide it (i.e. sh).
static void js_il_set_disasm(JSContext *ctx, RzCore *core, JSValue op, const RzAnalysisOp *aop, const ut8 *buffer, size_t length) {
	if (aop->mnemonic) {
		js_set_string(ctx, op, "disasm", aop->mnemonic);
		return;
	}
	RzAsmOp asm_op;
	rz_asm_op_init(&asm_op);
	rz_asm_set_pc(core->rasm, aop->addr);
	const char *text = rz_asm_disassemble(core->rasm, &asm_op, buffer, length) > 0 ? rz_asm_op_get_asm(&asm_op) : NULL;
	js_set_string(ctx, op, "disasm", text);
	rz_asm_op_fini(&asm_op);
}

/**
 * Lifts the packet of instructions which starts at addr: the RzIL of its first instruction,
 * which some analysis plugins (i.e. hexagon, tms320 c6x) give for the whole packet when asked
 * with RZ_ANALYSIS_OP_MASK_INSN_PKT, and the address past the code it covers (*covered, the
 * delay slots included). For the other plugins the packet is the instruction alone.
 * Returns the RzIL (owned by the caller), or NULL.
 */
static RzILOpEffect *js_il_packet(RzCore *core, ut64 addr, const ut8 *buffer, ut64 length, ut64 *covered) {
	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	int size = rz_analysis_op(core->analysis, &aop, addr, buffer, length, RZ_ANALYSIS_OP_MASK_IL | RZ_ANALYSIS_OP_MASK_INSN_PKT);
	RzILOpEffect *il = size > 0 ? aop.il_op : NULL;
	aop.il_op = size > 0 ? NULL : aop.il_op;
	*covered = size > 0 ? addr + (ut64)size : addr;
	rz_analysis_op_fini(&aop);
	return il;
}

/**
 * { offset, size, type, disasm, il, call?, ret?, jump?, delay? }; returns the instruction size or 0.
 * Without covered, il is the RzIL of the instruction. With covered (the packets are lifted,
 * see il_graph), at the start of a packet (*covered <= addr) il is the RzIL of the packet and
 * *covered is set past the code it covers (see js_il_packet); the other instructions of the
 * packet have an empty il and no delay slots, which the RzIL of the packet already contains.
 */
static ut64 js_il_op(JSContext *ctx, RzCore *core, ut64 addr, ut64 end, JSValue ops, st64 *index, ut64 *covered) {
	ut8 buffer[JSDEC_IL_MAX_OP_SIZE];
	ut64 length = RZ_MIN(end - addr, (ut64)sizeof(buffer));
	memset(buffer, 0xff, sizeof(buffer));
	rz_io_read_at_mapped(core->io, addr, buffer, (size_t)length);

	RzAnalysisOp aop = { 0 };
	rz_analysis_op_init(&aop);
	int size = rz_analysis_op(core->analysis, &aop, addr, buffer, length, RZ_ANALYSIS_OP_MASK_DISASM | (covered ? 0 : RZ_ANALYSIS_OP_MASK_IL));
	if (size < 1) {
		rz_analysis_op_fini(&aop);
		return 0;
	}
	bool first = !covered || *covered <= addr;
	RzILOpEffect *il = NULL;
	if (!covered) {
		il = aop.il_op;
		aop.il_op = NULL;
	} else if (first) {
		il = js_il_packet(core, addr, buffer, length, covered);
	}
	// the instruction is part of a packet, whose RzIL contains its delay slots
	bool packed = covered && (!first || *covered > addr + (ut64)size);

	JSValue op = JS_NewObject(ctx);
	js_set_ut64(ctx, op, "offset", addr);
	JS_SetPropertyStr(ctx, op, "size", JS_NewInt32(ctx, size));
	js_il_set_u32(ctx, op, "type", aop.type);
	js_il_set_disasm(ctx, core, op, &aop, buffer, (size_t)length);
	JS_SetPropertyStr(ctx, op, "il", il ? js_il_effect(ctx, il) : (first ? JS_NULL : js_il_node(ctx, "empty")));
	rz_il_op_effect_free(il);
	if (rz_analysis_op_is_call(&aop)) {
		JS_SetPropertyStr(ctx, op, "call", JS_TRUE);
	}
	if (aop.jump != UT64_MAX) {
		js_set_ut64(ctx, op, "jump", aop.jump);
	}
	ut32 type = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
	if (type == RZ_ANALYSIS_OP_TYPE_RET || type == RZ_ANALYSIS_OP_TYPE_CRET) {
		JS_SetPropertyStr(ctx, op, "ret", JS_TRUE);
	}
	if (aop.delay > 0 && !packed) {
		JS_SetPropertyStr(ctx, op, "delay", JS_NewInt32(ctx, aop.delay));
	}
	js_array_push(ctx, ops, index, op);
	rz_analysis_op_fini(&aop);
	return (ut64)size;
}

// { address, jump?, fail?, cases?: [{ value, jump }], ops }; with packets, see js_il_op.
static JSValue js_il_block(JSContext *ctx, RzCore *core, RzAnalysisBlock *bb, bool packets) {
	JSValue block = JS_NewObject(ctx);
	js_set_ut64(ctx, block, "address", bb->addr);
	if (bb->jump != UT64_MAX) {
		js_set_ut64(ctx, block, "jump", bb->jump);
	}
	if (bb->fail != UT64_MAX) {
		js_set_ut64(ctx, block, "fail", bb->fail);
	}

	if (bb->switch_op && bb->switch_op->cases) {
		JSValue cases = JS_NewArray(ctx);
		st64 n_case = 0;
		void **it;
		rz_pvector_foreach (bb->switch_op->cases, it) {
			const RzAnalysisCaseOp *cop = *it;
			JSValue item = JS_NewObject(ctx);
			js_set_ut64(ctx, item, "value", cop->value);
			js_set_ut64(ctx, item, "jump", cop->jump);
			js_array_push(ctx, cases, &n_case, item);
		}
		JS_SetPropertyStr(ctx, block, "cases", cases);
	}

	JSValue ops = JS_NewArray(ctx);
	st64 index = 0;
	ut64 end = bb->addr + bb->size;
	// past the code covered by the RzIL of the last packet
	ut64 covered = 0;
	for (ut64 addr = bb->addr; addr < end;) {
		ut64 size = js_il_op(ctx, core, addr, end, ops, &index, packets ? &covered : NULL);
		if (!size) {
			break;
		}
		addr += size;
	}
	JS_SetPropertyStr(ctx, block, "ops", ops);
	return block;
}

/**
 * Returns the function at the current offset, or the one which starts at the address given as
 * first argument (null when there is none), as
 * { name, entry, blocks: [{ address, jump, fail, cases, ops: [{ offset, size, type, disasm, il }] }] }
 * with the blocks sorted by address. When the second argument is true, the packets are lifted
 * (RZ_ANALYSIS_OP_MASK_INSN_PKT, i.e. tms320 c6x): the first instruction of a packet has the
 * RzIL of the code it covers and the others an empty one (see js_il_op).
 */
RIZIN_NATIVE(il_graph) {
	RzAnalysisFunction *fcn = NULL;
	bool packets = argc > 1 && JS_ToBool(ctx, argv[1]) > 0;
	if (argc > 0 && !JS_IsNull(argv[0]) && !JS_IsUndefined(argv[0])) {
		ut64 addr = 0;
		if (!js_to_ut64(ctx, argv[0], &addr)) {
			return JS_EXCEPTION;
		}
		fcn = rz_analysis_get_function_at(core->analysis, addr);
		if (!fcn) {
			return JS_NULL;
		}
	} else {
		fcn = rz_analysis_get_fcn_in(core->analysis, core->offset, -1);
	}
	if (!fcn) {
		return JS_ThrowInternalError(ctx, "Cannot find function at 0x%08" PFMT64x, core->offset);
	}
	RzPVector *sorted = rz_pvector_new(NULL);
	if (!sorted) {
		return JS_ThrowOutOfMemory(ctx);
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		rz_pvector_push(sorted, *it);
	}
	rz_pvector_sort(sorted, block_cmp_addr, NULL);

	JSValue blocks = JS_NewArray(ctx);
	st64 index = 0;
	rz_pvector_foreach (sorted, it) {
		js_array_push(ctx, blocks, &index, js_il_block(ctx, core, (RzAnalysisBlock *)*it, packets));
	}
	rz_pvector_free(sorted);

	JSValue graph = JS_NewObject(ctx);
	js_set_string(ctx, graph, "name", fcn->name);
	js_set_ut64(ctx, graph, "entry", fcn->addr);
	JS_SetPropertyStr(ctx, graph, "blocks", blocks);
	return graph;
}

/**
 * Returns the calls to the address as [{ caller, offset }], where caller is the address of the
 * function with the call.
 */
RIZIN_NATIVE(il_callers) {
	RIZIN_CHECK_ARGC(1);
	ut64 addr = 0;
	if (!js_to_ut64(ctx, argv[0], &addr)) {
		return JS_EXCEPTION;
	}
	JSValue array = JS_NewArray(ctx);
	st64 index = 0;
	RzList *xrefs = rz_analysis_xrefs_get_to(core->analysis, addr);
	RzListIter *iter;
	RzAnalysisXRef *xref;
	rz_list_foreach (xrefs, iter, xref) {
		if (xref->type != RZ_ANALYSIS_XREF_TYPE_CALL) {
			continue;
		}
		RzList *functions = rz_analysis_get_functions_in(core->analysis, xref->from);
		const RzAnalysisFunction *fcn = rz_list_first_val(functions);
		if (fcn) {
			JSValue item = JS_NewObject(ctx);
			js_set_ut64(ctx, item, "caller", fcn->addr);
			js_set_ut64(ctx, item, "offset", xref->from);
			js_array_push(ctx, array, &index, item);
		}
		rz_list_free(functions);
	}
	rz_list_free(xrefs);
	return array;
}

/* ------------------------------------------------------------------------- */
/* il_context: registers and calling convention                               */
/* ------------------------------------------------------------------------- */

static void js_il_set_reg_role(JSContext *ctx, RzCore *core, JSValue object, const char *key, RzRegisterId role) {
	const char *name = rz_reg_get_name(rz_analysis_get_reg(core->analysis), role);
	if (name) {
		js_set_string(ctx, object, key, name);
	}
}

/**
 * Returns null when the architecture has no RzIL, otherwise
 * { pc_bits, big_endian, mem_key_bits, regs: [{ name, bits }], pc, sp, bp, lr,
 *   cc, args: [names], stack_args, ret }
 */
RIZIN_NATIVE(il_context) {
	RIZIN_CHECK_ARGC(0);
	const RzAnalysisPlugin *plugin = rz_analysis_plugin_current(core->analysis);
	if (!plugin || !plugin->il_config) {
		// the architecture has no RzIL
		return JS_NULL;
	}
	RzAnalysisILContext *ilctx = rz_analysis_il_context_resolve(core->analysis);
	if (!ilctx) {
		return JS_NULL;
	}

	JSValue object = JS_NewObject(ctx);
	js_il_set_u32(ctx, object, "pc_bits", ilctx->config->pc_size);
	JS_SetPropertyStr(ctx, object, "big_endian", JS_NewBool(ctx, ilctx->config->big_endian));
	js_il_set_u32(ctx, object, "mem_key_bits", ilctx->config->mem_key_size);

	JSValue regs = JS_NewArray(ctx);
	st64 index = 0;
	for (size_t i = 0; i < ilctx->reg_binding->regs_count; i++) {
		const RzILRegBindingItem *item = &ilctx->reg_binding->regs[i];
		JSValue reg = JS_NewObject(ctx);
		js_set_string(ctx, reg, "name", item->name);
		js_il_set_u32(ctx, reg, "bits", item->size);
		js_array_push(ctx, regs, &index, reg);
	}
	JS_SetPropertyStr(ctx, object, "regs", regs);
	rz_analysis_il_context_free(ilctx);

	js_il_set_reg_role(ctx, core, object, "pc", RZ_REG_NAME_PC);
	js_il_set_reg_role(ctx, core, object, "sp", RZ_REG_NAME_SP);
	js_il_set_reg_role(ctx, core, object, "bp", RZ_REG_NAME_BP);
	js_il_set_reg_role(ctx, core, object, "lr", RZ_REG_NAME_LR);

	// the arguments are used to model the calls, so the default calling convention is used.
	const char *cc = rz_analysis_cc_default(core->analysis);
	JSValue args = JS_NewArray(ctx);
	index = 0;
	if (cc) {
		js_set_string(ctx, object, "cc", cc);
		int max = rz_analysis_cc_max_arg(core->analysis, cc);
		// i.e. cdecl: all the arguments are on the stack.
		JS_SetPropertyStr(ctx, object, "stack_args", JS_NewBool(ctx, max < 1));
		for (int i = 0; i < max; i++) {
			const char *arg = rz_analysis_cc_arg(core->analysis, cc, i);
			if (!arg) {
				break;
			}
			js_array_push(ctx, args, &index, JS_NewString(ctx, arg));
		}
		const char *ret = rz_analysis_cc_ret(core->analysis, cc);
		if (ret) {
			js_set_string(ctx, object, "ret", ret);
		}
	}
	JS_SetPropertyStr(ctx, object, "args", args);
	return object;
}

/* ------------------------------------------------------------------------- */
/* declarations of the functions                                              */
/* ------------------------------------------------------------------------- */

// size of the type in bits; the database has no size for some enums, which are integers.
static ut32 signature_type_size(const RzTypeDB *typedb, RzType *type, bool scalar) {
	ut64 size = rz_type_db_get_bitsize(typedb, type);
	return size < 1 && scalar ? 32 : (ut32)size;
}

static bool callable_is_void(const RzType *type) {
	return type->kind == RZ_TYPE_KIND_IDENTIFIER && type->identifier.name && !strcmp(type->identifier.name, "void");
}

// true when the parameter name says that the function takes a format string (printf like).
static bool callable_is_variadic(const RzCallable *callable) {
	if (callable->has_unspecified_parameters) {
		return true;
	}
	size_t count = callable->args ? rz_pvector_len(callable->args) : 0;
	if (count < 1) {
		return false;
	}
	const RzCallableArg *last = rz_pvector_at(callable->args, count - 1);
	return last && last->name && (!strcmp(last->name, "format") || !strcmp(last->name, "fmt"));
}

/**
 * Same as rz_analysis_function_clone_type() in librz/arch/fcn.c, which is not
 * declared in the public headers: the type of the function named fcn_name (the name of a
 * function or of its symbol flag, i.e. sym.foo) from the types database.
 */
static RzCallable *callable_from_types(RzAnalysis *analysis, const char *fcn_name) {
	RzTypeDB *typedb = rz_analysis_get_type_db(analysis);
	// rz_analysis_function_name_guess() takes a char *, which it only reads
	char *copy = rz_str_dup(fcn_name);
	if (!copy) {
		return NULL;
	}
	char *name = rz_analysis_function_name_guess(typedb, copy);
	if (name) {
		free(copy);
	} else {
		name = copy;
	}
	RzCallable *callable = rz_type_func_get(typedb, name);
	free(name);
	return callable ? rz_type_callable_clone(callable) : NULL;
}

/* ------------------------------------------------------------------------- */
/* il_signature: declaration of the current function                         */
/* ------------------------------------------------------------------------- */

static RzAnalysisVar *signature_find_var(RzAnalysisFunction *fcn, const char *name) {
	if (!fcn) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (&fcn->vars, it) {
		RzAnalysisVar *var = *it;
		if (name && var->name && !strcmp(var->name, name) && rz_analysis_var_is_arg(var)) {
			return var;
		}
	}
	return NULL;
}

/**
 * True for the types which use a general purpose register: pointers, enums and integers
 * (the class of the basic types can be missing in the database, i.e. int); is_signed is
 * set when the value is extended with its sign. The size of the pointers in the database
 * is the one of the instructions (i.e. 16 bits in thumb), so it must not be used.
 */
static bool signature_is_scalar(const RzTypeDB *typedb, const RzType *type, bool *is_signed, bool *is_pointer) {
	*is_signed = false;
	*is_pointer = false;
	// the limit avoids endless loops in broken databases.
	for (size_t i = 0; i < 16 && type; i++) {
		if (type->kind == RZ_TYPE_KIND_POINTER) {
			*is_pointer = true;
			return true;
		} else if (type->kind != RZ_TYPE_KIND_IDENTIFIER) {
			return false;
		}
		const RzBaseType *base = rz_type_get_base_type(typedb, type);
		if (!base) {
			return false;
		}
		if (base->kind == RZ_BASE_TYPE_KIND_TYPEDEF) {
			type = base->type;
			continue;
		}
		if (base->kind == RZ_BASE_TYPE_KIND_ENUM) {
			return true;
		}
		if (base->kind != RZ_BASE_TYPE_KIND_ATOMIC || rz_base_type_is_floating(typedb, base)) {
			return false;
		}
		*is_signed = rz_base_type_is_integral_signed(typedb, base) || (base->name && !strcmp(base->name, "int"));
		return true;
	}
	return false;
}

/**
 * Returns an argument: { name, before, after, size, bits, is_signed, is_pointer, exact, reg?, stack? }
 * where size is the one of the type in bits, bits is 0 when it is not an integer or a pointer,
 * the declaration is before + name + after, exact is false when the type is only a guess
 * of the analysis, reg is the register which has it at the start of the function and stack
 * the offset of its stack slot from the stack pointer at the start of the function.
 * by_reg is the register of the calling convention, or NULL when it is unknown.
 */
static JSValue js_il_argument(JSContext *ctx, RzCore *core, RzAnalysisFunction *fcn, const RzCallableArg *arg, bool known, const char *by_reg) {
	const RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	JSValue object = JS_NewObject(ctx);
	js_set_string(ctx, object, "name", arg->name ? arg->name : "");
	// the identifier can be in the middle of the type, i.e. int (*name)(int)
	char *decl = rz_type_identifier_declaration_as_string(typedb, arg->type, "@");
	char *after = decl ? strchr(decl, '@') : NULL;
	if (after) {
		*after++ = '\0';
	}
	js_set_string(ctx, object, "before", decl ? decl : "");
	js_set_string(ctx, object, "after", after ? after : "");
	free(decl);

	RzAnalysisVar *var = signature_find_var(fcn, arg->name);
	bool exact = known || (var && var->origin.kind == RZ_ANALYSIS_VAR_ORIGIN_DWARF);
	bool is_signed = false;
	bool is_pointer = false;
	bool scalar = signature_is_scalar(typedb, arg->type, &is_signed, &is_pointer);
	js_il_set_u32(ctx, object, "size", signature_type_size(typedb, arg->type, scalar));
	js_il_set_u32(ctx, object, "bits", scalar ? signature_type_size(typedb, arg->type, true) : 0);
	JS_SetPropertyStr(ctx, object, "is_signed", JS_NewBool(ctx, scalar && is_signed));
	JS_SetPropertyStr(ctx, object, "is_pointer", JS_NewBool(ctx, is_pointer));
	JS_SetPropertyStr(ctx, object, "exact", JS_NewBool(ctx, exact));
	if (var && var->storage.type == RZ_ANALYSIS_VAR_STORAGE_STACK) {
		JS_SetPropertyStr(ctx, object, "stack", JS_NewBigInt64(ctx, var->storage.stack_off));
	}
	// the location in the debug data is the one used for most of the function (i.e. a
	// saved register), which is not where the caller puts the argument.
	bool is_dwarf = var && var->origin.kind == RZ_ANALYSIS_VAR_ORIGIN_DWARF;
	if (!by_reg && !known && !is_dwarf && var && var->storage.type == RZ_ANALYSIS_VAR_STORAGE_REG) {
		by_reg = var->storage.reg;
	}
	if (by_reg) {
		js_set_string(ctx, object, "reg", by_reg);
	}
	return object;
}

/**
 * The declaration in the debug data of the function at the address, which has all the
 * arguments in their order, also the ones without a location.
 */
static RzCallable *callable_from_debug_info(RzAnalysis *analysis, ut64 addr) {
	RzAnalysisDebugInfo *info = rz_analysis_get_debug_info(analysis);
	if (!info) {
		return NULL;
	}
	const RzAnalysisDwarfFunction *function = ht_up_find(info->function_by_addr, addr, NULL);
	const RzCallable *callable = function ? ht_up_find(info->callable_by_offset, function->offset, NULL) : NULL;
	return callable ? rz_type_callable_clone(callable) : NULL;
}

/**
 * Returns the declaration of the function at the current offset as { ret?, ret_bits, known,
 * variadic, args: [argument] } or null; known is true when it comes from the debug data or
 * the types database, ret is missing when the returned type is unknown and ret_bits is the
 * size of the returned integer or pointer (0 when it is something else).
 */
RIZIN_NATIVE(il_signature) {
	RIZIN_CHECK_ARGC(0);
	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, core->offset, -1);
	if (!fcn) {
		return JS_NULL;
	}
	const RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzCallable *callable = callable_from_debug_info(core->analysis, fcn->addr);
	bool has_debug_info = !!callable;
	if (!callable) {
		callable = callable_from_types(core->analysis, fcn->name);
	}
	bool known = !!callable;
	if (!callable) {
		callable = rz_analysis_function_derive_type(core->analysis, fcn);
	}
	if (!callable) {
		return JS_NULL;
	}
	JSValue object = JS_NewObject(ctx);
	char *ret = callable->ret ? rz_type_as_string(typedb, callable->ret) : NULL;
	if (ret) {
		js_set_string(ctx, object, "ret", ret);
		free(ret);
		bool is_signed = false;
		bool is_pointer = false;
		bool scalar = signature_is_scalar(typedb, callable->ret, &is_signed, &is_pointer);
		js_il_set_u32(ctx, object, "ret_bits", scalar ? signature_type_size(typedb, callable->ret, true) : 0);
	} else if (has_debug_info) {
		// DWARF has no type for the functions which return nothing.
		js_set_string(ctx, object, "ret", "void");
	}
	JS_SetPropertyStr(ctx, object, "known", JS_NewBool(ctx, known));
	JS_SetPropertyStr(ctx, object, "variadic", JS_NewBool(ctx, callable->has_unspecified_parameters));

	const char *cc = fcn->cc ? fcn->cc : rz_analysis_cc_default(core->analysis);
	// the registers are the ones of the calling convention only up to the first
	// argument which does not use a single general purpose register.
	size_t max = known && cc ? RZ_MAX(rz_analysis_cc_max_arg(core->analysis, cc), 0) : 0;
	JSValue args = JS_NewArray(ctx);
	st64 index = 0;
	size_t count = callable->args ? rz_pvector_len(callable->args) : 0;
	for (size_t i = 0; i < count; i++) {
		const RzCallableArg *arg = rz_pvector_at(callable->args, i);
		if (!arg || !arg->type) {
			max = 0;
			continue;
		}
		bool is_signed = false;
		bool is_pointer = false;
		if (!signature_is_scalar(typedb, arg->type, &is_signed, &is_pointer)) {
			max = 0;
		}
		const char *reg = i < max ? rz_analysis_cc_arg(core->analysis, cc, i) : NULL;
		js_array_push(ctx, args, &index, js_il_argument(ctx, core, fcn, arg, known, reg));
	}
	JS_SetPropertyStr(ctx, object, "args", args);
	rz_type_callable_free(callable);
	return object;
}

/* ------------------------------------------------------------------------- */
/* il_callee: what is known about a called function                           */
/* ------------------------------------------------------------------------- */

/**
 * Builds the object of il_callee from the type of a function; fcn is the analyzed function,
 * or NULL when only its name is known, and callable is freed.
 */
static JSValue js_il_callee_object(JSContext *ctx, RzCore *core, RzAnalysisFunction *fcn, const char *name, RzCallable *callable, bool has_debug_info, bool exact, bool noreturn) {
	const RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	JSValue object = JS_NewObject(ctx);
	if (name) {
		js_set_string(ctx, object, "name", name);
	} else {
		JS_SetPropertyStr(ctx, object, "name", JS_NULL);
	}
	int nargs = -1;
	bool variadic = false;
	JSValue args = JS_NewArray(ctx);
	JSValue ret = JS_NewObject(ctx);
	if (callable) {
		size_t count = callable->args ? rz_pvector_len(callable->args) : 0;
		nargs = exact || count > 0 ? (int)count : -1;
		variadic = callable_is_variadic(callable);
		noreturn = noreturn || callable->noret;
		st64 index = 0;
		for (size_t i = 0; i < count; i++) {
			const RzCallableArg *arg = rz_pvector_at(callable->args, i);
			js_array_push(ctx, args, &index, arg && arg->type ? js_il_argument(ctx, core, fcn, arg, exact, NULL) : JS_NewObject(ctx));
		}
		// DWARF has no type for the functions which return nothing.
		bool is_void = callable->ret ? callable_is_void(callable->ret) : has_debug_info;
		bool is_signed = false;
		bool is_pointer = false;
		if (callable->ret && !is_void) {
			bool scalar = signature_is_scalar(typedb, callable->ret, &is_signed, &is_pointer);
			js_il_set_u32(ctx, ret, "bits", signature_type_size(typedb, callable->ret, scalar));
		}
		JS_SetPropertyStr(ctx, ret, "is_void", JS_NewBool(ctx, is_void));
		JS_SetPropertyStr(ctx, ret, "is_pointer", JS_NewBool(ctx, is_pointer));
		rz_type_callable_free(callable);
	}
	JS_SetPropertyStr(ctx, object, "args", args);
	JS_SetPropertyStr(ctx, object, "ret", ret);
	JS_SetPropertyStr(ctx, object, "nargs", JS_NewInt32(ctx, nargs));
	JS_SetPropertyStr(ctx, object, "known", JS_NewBool(ctx, exact && !has_debug_info));
	JS_SetPropertyStr(ctx, object, "exact", JS_NewBool(ctx, exact));
	JS_SetPropertyStr(ctx, object, "variadic", JS_NewBool(ctx, variadic));
	JS_SetPropertyStr(ctx, object, "noreturn", JS_NewBool(ctx, noreturn));
	return object;
}

// name of the symbol (or function) flag at the address, or NULL.
static const char *callee_flag_name(RzCore *core, ut64 addr) {
	static const char *const spaces[] = { RZ_FLAGS_FS_SYMBOLS, RZ_FLAGS_FS_FUNCTIONS };
	const RzList *flags = rz_flag_get_list(core->flags, addr);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(spaces); i++) {
		RzListIter *iter = NULL;
		RzFlagItem *flag = NULL;
		rz_list_foreach (flags, iter, flag) {
			if (flag->space && !strcmp(flag->space->name, spaces[i])) {
				return flag->name;
			}
		}
	}
	return NULL;
}

/**
 * The object of il_callee of a function which the analysis has not found yet (i.e. only
 * the caller was analyzed), from its declaration in the debug data or in the types
 * database (by the name of its symbol), or null when there is none.
 */
static JSValue il_callee_declared_at(JSContext *ctx, RzCore *core, ut64 addr) {
	const char *name = callee_flag_name(core, addr);
	RzCallable *callable = callable_from_debug_info(core->analysis, addr);
	bool has_debug_info = !!callable;
	if (!callable && name) {
		callable = callable_from_types(core->analysis, name);
	}
	if (!callable) {
		return JS_NULL;
	}
	return js_il_callee_object(ctx, core, NULL, name, callable, has_debug_info, true, false);
}

// the object of il_callee of the function at the address, or null.
static JSValue il_callee_at(JSContext *ctx, RzCore *core, ut64 addr) {
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, addr);
	if (!fcn) {
		return il_callee_declared_at(ctx, core, addr);
	}
	// a type derived from the analysis without arguments says nothing (i.e. imports), so
	// the count stays unknown.
	RzCallable *callable = callable_from_debug_info(core->analysis, fcn->addr);
	bool has_debug_info = !!callable;
	if (!callable) {
		callable = callable_from_types(core->analysis, fcn->name);
	}
	bool exact = !!callable;
	if (!callable) {
		callable = rz_analysis_function_derive_type(core->analysis, fcn);
	}
	return js_il_callee_object(ctx, core, fcn, fcn->name, callable, has_debug_info, exact, fcn->is_noreturn);
}

/**
 * Returns { name, nargs, known, exact, variadic, noreturn, args, ret } of the function at
 * the address, or null; nargs is -1 when it is unknown, known is true when the type comes
 * from the types database and exact also when it comes from the debug data (otherwise it is
 * derived from the analysis); args are the ones of js_il_argument and ret is { is_void,
 * is_pointer, bits }, where bits is 0 when the type is unknown.
 */
RIZIN_NATIVE(il_callee) {
	RIZIN_CHECK_ARGC(1);
	ut64 addr = 0;
	if (!js_to_ut64(ctx, argv[0], &addr)) {
		return JS_EXCEPTION;
	}
	return il_callee_at(ctx, core, addr);
}

/**
 * Returns what il_callee returns for the function whose address the loader writes at the
 * address (i.e. a GOT entry), from the type of its import, or null when it is unknown; the
 * name is null, as the function is called through the relocated pointer.
 */
RIZIN_NATIVE(il_reloc_callee) {
	RIZIN_CHECK_ARGC(1);
	ut64 addr = 0;
	if (!js_to_ut64(ctx, argv[0], &addr)) {
		return JS_EXCEPTION;
	}
	RzBinReloc *reloc = rz_core_getreloc(core, addr, 1);
	if (!reloc || reloc->vaddr != addr || reloc->addend) {
		return JS_NULL;
	}
	if (reloc->symbol && !reloc->import) {
		// a function of the binary (i.e. a global GOT entry of a defined symbol)
		JSValue object = il_callee_at(ctx, core, rz_bin_object_addr_with_base(rz_bin_cur_object(core->bin), reloc->symbol->vaddr));
		if (JS_IsObject(object)) {
			JS_SetPropertyStr(ctx, object, "name", JS_NULL);
		}
		return object;
	}
	if (!reloc->import || RZ_STR_ISEMPTY(reloc->import->name)) {
		return JS_NULL;
	}
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	char *name = rz_analysis_function_name_guess(typedb, reloc->import->name);
	RzCallable *callable = name ? rz_type_func_get(typedb, name) : NULL;
	free(name);
	if (!callable) {
		return JS_NULL;
	}
	return js_il_callee_object(ctx, core, NULL, NULL, rz_type_callable_clone(callable), false, true, false);
}

/**
 * True when the memory is read only: the permissions of the section are used
 * when the binary has sections, because the maps of the writable segments can
 * be read only; the maps are used only without sections.
 */
// Whether the memory is in one map, readable and not writable.
static bool il_is_constant_map(RzCore *core, ut64 addr, ut64 size) {
	if (addr > UT64_MAX - (size - 1)) {
		return false;
	}
	RzIOMap *first = rz_io_map_get(core->io, addr);
	RzIOMap *last = rz_io_map_get(core->io, addr + size - 1);
	return first && first == last && (first->perm & RZ_PERM_R) && !(first->perm & RZ_PERM_W);
}

static bool il_is_constant_memory(RzCore *core, ut64 addr, ut64 size) {
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *sections = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	if (sections && !rz_pvector_empty(sections)) {
		// outside of the sections there are headers or segment relative accesses (i.e. fs:[0x28]).
		RzBinSection *section = rz_bin_get_section_at(obj, addr, true);
		if (!section || section->is_segment) {
			return false;
		}
		if (addr < section->vaddr || section->vsize < size || addr - section->vaddr > section->vsize - size) {
			return false;
		}
		// the map too: a section which is not loaded can have the address of data (i.e. the
		// .debug_* and build.attributes of a TI COFF, at 0, over the .bss of a tms320 c6x)
		return (section->perm & RZ_PERM_R) && !(section->perm & RZ_PERM_W) && il_is_constant_map(core, addr, size);
	}
	return il_is_constant_map(core, addr, size);
}

/**
 * True when the memory is a local entry of a MIPS GOT: by the ABI, the local entries have no
 * relocation and hold what the linker wrote (i.e. the pages of the data), which is only
 * rebased with the image, while rizin gives each global entry a R_MIPS_GLOB_DAT. The GOT is
 * the .got section, or the one that rizin defines for an object (the map mips.got, see
 * librz/bin/format/elf/elf_mips_got.c). Other architectures are left out: an entry without
 * a relocation in rizin can have one that rizin does not support.
 */
static bool il_is_got_constant(RzCore *core, ut64 addr, ut64 size) {
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzBinInfo *info = obj ? rz_bin_object_get_info(obj) : NULL;
	if (!info || !info->arch || strcmp(info->arch, "mips") || addr > UT64_MAX - (size - 1)) {
		return false;
	}
	ut64 start = 0;
	ut64 length = 0;
	RzBinSection *section = rz_bin_get_section_at(obj, addr, true);
	RzBinMap *map = NULL;
	if (section && !section->is_segment && section->name && !strcmp(section->name, ".got")) {
		start = section->vaddr;
		length = section->vsize;
	} else if ((map = rz_bin_object_get_map_at(obj, addr, true)) && map->name && !strcmp(map->name, "mips.got")) {
		start = map->vaddr;
		length = map->vsize;
	} else {
		return false;
	}
	if (addr < start || length < size || addr - start > length - size) {
		return false;
	}
	return !rz_core_getreloc(core, addr, size);
}

/**
 * Returns the value (BigInt) at the address when its memory is mapped and not
 * writable (i.e. literal pools, constant data) or is a local entry of a MIPS GOT,
 * otherwise null; size is in bytes.
 */
RIZIN_NATIVE(il_read_constant) {
	RIZIN_CHECK_ARGC(2);
	ut64 addr = 0;
	ut64 size = 0;
	if (!js_to_ut64(ctx, argv[0], &addr) || !js_to_ut64(ctx, argv[1], &size)) {
		return JS_EXCEPTION;
	} else if (size != 1 && size != 2 && size != 4 && size != 8) {
		return JS_NULL;
	}
	if (!il_is_constant_memory(core, addr, size) && !il_is_got_constant(core, addr, size)) {
		return JS_NULL;
	}
	ut8 buffer[8] = { 0 };
	if (!rz_io_read_at_mapped(core->io, addr, buffer, (size_t)size)) {
		return JS_NULL;
	}
	bool big_endian = rz_config_get_bool(core->config, "cfg.bigendian");
	return JS_NewBigUint64(ctx, rz_read_ble(buffer, big_endian, (int)(size * 8)));
}

/**
 * Returns the escape sequence of a palette color (i.e. "num") for the current
 * color mode (scr.color), or an empty string.
 */
RIZIN_NATIVE(il_color) {
	RIZIN_CHECK_ARGC(1);
	const char *key = JS_ToCString(ctx, argv[0]);
	if (!key) {
		return JS_EXCEPTION;
	}
	RzColor color = rz_cons_pal_get(core->cons, key);
	JS_FreeCString(ctx, key);
	char escape[64] = { 0 };
	if (!rz_cons_rgb_str(core->cons, escape, sizeof(escape), &color)) {
		return JS_NewString(ctx, "");
	}
	return JS_NewString(ctx, escape);
}

/**
 * Returns the disassembly of an instruction with the colors used by rizin (i.e.
 * by pd), which depend on the type of the instruction (RzAnalysisOpType).
 */
RIZIN_NATIVE(il_color_asm) {
	RIZIN_CHECK_ARGC(2);
	ut32 type = 0;
	if (JS_ToUint32(ctx, &type, argv[1])) {
		return JS_EXCEPTION;
	}
	const char *disasm = JS_ToCString(ctx, argv[0]);
	if (!disasm) {
		return JS_EXCEPTION;
	}
	RzStrBuf text;
	rz_strbuf_init(&text);
	rz_strbuf_set(&text, disasm);
	RzAsmParseParam *param = rz_asm_get_parse_param(rz_analysis_get_reg(core->analysis), type);
	RzStrBuf *colored = rz_asm_colorize_asm_str(&text, core->print, param, NULL);
	JSValue result = JS_NewString(ctx, colored ? rz_strbuf_get(colored) : disasm);
	rz_strbuf_free(colored);
	rz_asm_parse_param_free(param);
	rz_strbuf_fini(&text);
	JS_FreeCString(ctx, disasm);
	return result;
}
