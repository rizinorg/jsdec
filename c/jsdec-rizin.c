// SPDX-FileCopyrightText: 2018-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/**
 * Native functions exposed to the javascript code via the `rizin` global object.
 *
 * This file is not compiled on its own: it is included by jsdec-plugin.c and
 * jsdec-cutter.c after both have defined `ExecContext`, which must contain the
 * `RzCore *core` and `void *bed` fields.
 *
 * Each function returns only the data used by jsdec; addresses are unsigned
 * BigInt values, while counts and stack offsets are Numbers.
 *
 * The same objects are dumped by `pddi` and read back by the testsuite (see
 * js/old/testsuite.js), so any change here must be reflected there.
 */

#include <rz_util/rz_iterator.h>

typedef JSValue (*RizinNative)(JSContext *ctx, RzCore *core, int argc, JSValueConst *argv);

/**
 * Wakes up rizin (it sleeps while javascript runs) before calling a native
 * and puts it back to sleep afterwards.
 */
static inline JSValue rizin_native_call(JSContext *ctx, int argc, JSValueConst *argv, RizinNative native) {
	ExecContext *ectx = (ExecContext *)JS_GetContextOpaque(ctx);
	if (!ectx || !ectx->core) {
		return JS_ThrowInternalError(ctx, "rizin core is not available");
	}
	RzCore *core = ectx->core;
	rz_interrupt_sleep_end(core->intr, ectx->bed);
	JSValue result = native(ctx, core, argc, argv);
	ectx->bed = rz_interrupt_sleep_begin(core->intr);
	return result;
}

#define RIZIN_NATIVE(name) \
	static JSValue rizin_##name(JSContext *ctx, RzCore *core, int argc, JSValueConst *argv); \
	static JSValue js_rizin_##name(JSContext *ctx, JSValueConst jsThis, int argc, JSValueConst *argv) { \
		return rizin_native_call(ctx, argc, argv, rizin_##name); \
	} \
	static JSValue rizin_##name(JSContext *ctx, RzCore *core, int argc, JSValueConst *argv)

#define RIZIN_CHECK_ARGC(n) \
	do { \
		if (argc != (n)) { \
			return JS_ThrowTypeError(ctx, "expected %d argument(s), got %d", (n), argc); \
		} \
	} while (0)

/**
 * Converts a javascript value into an unsigned 64 bit integer.
 * Accepts a BigInt or an integer Number.
 */
static bool js_to_ut64(JSContext *ctx, JSValueConst value, ut64 *result) {
	if (!JS_IsBigInt(ctx, value) && !JS_IsNumber(value)) {
		JS_ThrowTypeError(ctx, "expected a BigInt or a Number");
		return false;
	}
	int64_t number = 0;
	if (JS_ToInt64Ext(ctx, &number, value) < 0) {
		return false;
	}
	*result = (ut64)number;
	return true;
}

static void js_set_ut64(JSContext *ctx, JSValue object, const char *key, ut64 value) {
	JS_SetPropertyStr(ctx, object, key, JS_NewBigUint64(ctx, value));
}

static void js_set_string(JSContext *ctx, JSValue object, const char *key, const char *value) {
	JS_SetPropertyStr(ctx, object, key, JS_NewString(ctx, rz_str_get(value)));
}

static void js_array_push(JSContext *ctx, JSValue array, st64 *index, JSValue value) {
	JS_SetPropertyInt64(ctx, array, *index, value);
	(*index)++;
}

/* ------------------------------------------------------------------------- */
/* agj: function graph                                                        */
/* ------------------------------------------------------------------------- */

// "XREF <type>: 0x<addr>" comments, shown when jsdec.xrefs is enabled.
static JSValue js_op_xrefs(JSContext *ctx, RzCore *core, ut64 addr) {
	RzList *xrefs = rz_analysis_xrefs_get_to(core->analysis, addr);
	if (!xrefs || rz_list_empty(xrefs)) {
		rz_list_free(xrefs);
		return JS_UNDEFINED;
	}
	JSValue array = JS_NewArray(ctx);
	st64 index = 0;
	RzListIter *it;
	RzAnalysisXRef *xref;
	rz_list_foreach (xrefs, it, xref) {
		JSValue object = JS_NewObject(ctx);
		js_set_ut64(ctx, object, "addr", xref->from);
		js_set_string(ctx, object, "type", rz_analysis_xrefs_type_tostring(xref->type));
		js_array_push(ctx, array, &index, object);
	}
	rz_list_free(xrefs);
	return array;
}

static JSValue js_analysis_op(JSContext *ctx, RzCore *core, RzCoreDecodedBytes *cdb) {
	RzAnalysisOp *aop = &cdb->an_op;
	JSValue op = JS_NewObject(ctx);
	js_set_ut64(ctx, op, "offset", aop->addr);
	js_set_string(ctx, op, "opcode", cdb->opcode);
	js_set_string(ctx, op, "disasm", cdb->disasm ? cdb->disasm : cdb->opcode);
	if (aop->ptr != UT64_MAX) {
		js_set_ut64(ctx, op, "ptr", aop->ptr);
	}
	if (aop->jump != UT64_MAX) {
		js_set_ut64(ctx, op, "jump", aop->jump);
	}
	const char *comment = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, aop->addr);
	if (RZ_STR_ISNOTEMPTY(comment)) {
		js_set_string(ctx, op, "comment", comment);
	}
	JSValue xrefs = js_op_xrefs(ctx, core, aop->addr);
	if (!JS_IsUndefined(xrefs)) {
		JS_SetPropertyStr(ctx, op, "xrefs", xrefs);
	}
	return op;
}

static JSValue js_analysis_ops(JSContext *ctx, RzCore *core) {
	JSValue ops = JS_NewArray(ctx);
	RzIterator iter = (RzIterator){ 0 };
	if (!rz_core_analysis_bytes(core, core->offset, core->block, core->blocksize, 0, &iter)) {
		return ops;
	}

	st64 index = 0;
	RzCoreDecodedBytes *cdb;
	rz_iterator_foreach(&iter, cdb) {
		if (!cdb || !cdb->opcode || !strcmp(cdb->opcode, "nop")) {
			continue;
		}
		js_array_push(ctx, ops, &index, js_analysis_op(ctx, core, cdb));
	}
	rz_iterator_fini(&iter);
	return ops;
}

static int block_cmp_addr(const void *a, const void *b, void *user) {
	const RzAnalysisBlock *ba = a;
	const RzAnalysisBlock *bb = b;
	if (ba->addr > bb->addr) {
		return 1;
	} else if (ba->addr == bb->addr) {
		return 0;
	}
	return -1;
}

// the blocks are sorted by address, since jsdec expects the instructions to be sorted.
static JSValue js_function_blocks(JSContext *ctx, RzCore *core, RzAnalysisFunction *fcn) {
	JSValue blocks = JS_NewArray(ctx);
	RzPVector *sorted = rz_pvector_new(NULL);
	if (!sorted) {
		return blocks;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		rz_pvector_push(sorted, *it);
	}
	rz_pvector_sort(sorted, block_cmp_addr, NULL);

	ut64 old_offset = core->offset;
	ut64 old_bsize = core->blocksize;
	st64 index = 0;
	rz_pvector_foreach (sorted, it) {
		RzAnalysisBlock *bb = (RzAnalysisBlock *)*it;
		rz_core_block_size(core, bb->size);
		rz_core_seek(core, bb->addr, true);

		JSValue block = JS_NewObject(ctx);
		if (bb->jump != UT64_MAX) {
			js_set_ut64(ctx, block, "jump", bb->jump);
		}
		JS_SetPropertyStr(ctx, block, "ops", js_analysis_ops(ctx, core));
		js_array_push(ctx, blocks, &index, block);
	}
	rz_pvector_free(sorted);
	rz_core_block_size(core, old_bsize);
	rz_core_seek(core, old_offset, true);
	return blocks;
}

// agj; { name, blocks: [{ jump, ops: [{ offset, opcode, disasm, ptr, jump, comment, xrefs }] }] }
// with the blocks sorted by address and no duplicated instructions.
RIZIN_NATIVE(graph) {
	RIZIN_CHECK_ARGC(0);
	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, core->offset, -1);
	if (!fcn) {
		return JS_ThrowInternalError(ctx, "Cannot find function at 0x%08" PFMT64x, core->offset);
	}

	JSValue graph = JS_NewObject(ctx);
	js_set_string(ctx, graph, "name", fcn->name);
	JS_SetPropertyStr(ctx, graph, "blocks", js_function_blocks(ctx, core, fcn));
	return graph;
}

/* ------------------------------------------------------------------------- */
/* e: configuration                                                           */
/* ------------------------------------------------------------------------- */

/**
 * Registers the jsdec options, including `jsdec.il` (RzIL decompiler).
 */
static void jsdec_config_register(RzConfig *cfg) {
	rz_config_add_bool(cfg, "jsdec.asm", "if true, shows pseudo next to the assembly (old decompiler only, the RzIL one uses pdda).", false);
	rz_config_add_bool(cfg, "jsdec.blocks", "if true, shows only scopes blocks.", false);
	rz_config_add_bool(cfg, "jsdec.casts", "if false, hides all casts in the pseudo code.", false);
	rz_config_add_bool(cfg, "jsdec.debug", "do not catch exceptions in jsdec.", false);
	rz_config_add_bool(cfg, "jsdec.highlight", "highlights the current address.", false);
	rz_config_add_bool(cfg, "jsdec.paddr", "if true, all xrefs uses physical addresses compare.", false);
	rz_config_add_bool(cfg, "jsdec.xrefs", "if true, shows all xrefs in the pseudo code.", false);
	rz_config_add_bool(cfg, "jsdec.il", "if true, decompiles via RzIL when the architecture supports it.", true);
	rz_config_add_bool(cfg, "jsdec.il.ssa.json", "if true, pddj returns the IL in SSA form (versions and phis).", false);
	rz_config_add_bool(cfg, "jsdec.il.sh.fixed.bank", "SuperH: if true, hides the r0-r7 bank checks in the functions which do not write SR.", true);
	rz_config_add_bool(cfg, "jsdec.il.read.constants", "if true, the loads from read-only memory (and the MIPS GOT) are replaced by their values.", true);
	rz_config_add_bool(cfg, "jsdec.il.mips.t9.entry", "MIPS: if true, t9 holds the address of the function at its start (PIC ABI).", true);
	rz_config_add_integer(cfg, "jsdec.il.copy.return", "max statements of a return block which is copied in place of a goto (0: only the empty ones).", 2);
	rz_config_add_integer(cfg, "jsdec.il.max.cluster", "max conditional blocks merged into one && / || condition (1: none).", 10);
	rz_config_add_options(cfg, "jsdec.il.tms320.c2x.compiler", "TMS320 C2x/C5x: the C compiler of the code (ti: SPRU024, the arguments on the stack; tms320-rs: the arguments in static memory), see jsdec.il.tms320.compiler.mode.", "ti", "tms320-rs", NULL);
	rz_config_add_bool(cfg, "jsdec.il.tms320.compiler.mode", "TMS320: if true, the functions run in the modes of the C compiler (C54x CPL and SXM, C55x ARMS, C28x OVM and PM, C2x/C5x the ones of jsdec.il.tms320.c2x.compiler) and the C6x b14 is the static base.", true);
}

/**
 * Returns the value of any option as an owned string (NULL when it does not
 * exist); the options requested by jsdec are not all of the same type, so the
 * typed getters cannot be used.
 */
static bool config_get_arg(JSContext *ctx, RzCore *core, JSValueConst name, char **out) {
	const char *key = JS_ToCString(ctx, name);
	if (!key) {
		return false;
	}
	*out = rz_config_get_as_string(core->config, key);
	JS_FreeCString(ctx, key);
	return true;
}

// e <name>; returns the value as a string.
RIZIN_NATIVE(config_string) {
	RIZIN_CHECK_ARGC(1);
	char *value = NULL;
	if (!config_get_arg(ctx, core, argv[0], &value)) {
		return JS_EXCEPTION;
	}
	JSValue result = JS_NewString(ctx, rz_str_get(value));
	free(value);
	return result;
}

// e <name>; true when the value is `true` or `1`.
RIZIN_NATIVE(config_bool) {
	RIZIN_CHECK_ARGC(1);
	char *value = NULL;
	if (!config_get_arg(ctx, core, argv[0], &value)) {
		return JS_EXCEPTION;
	}
	bool result = value && rz_str_is_true(value);
	free(value);
	return JS_NewBool(ctx, result);
}

// e <name>; returns the value as a Number.
RIZIN_NATIVE(config_int) {
	RIZIN_CHECK_ARGC(1);
	char *value = NULL;
	if (!config_get_arg(ctx, core, argv[0], &value)) {
		return JS_EXCEPTION;
	}
	ut64 result = value ? rz_num_get(NULL, value) : 0;
	free(value);
	return JS_NewInt64(ctx, (int64_t)result);
}

// e <name>=<value>
RIZIN_NATIVE(config_set) {
	RIZIN_CHECK_ARGC(2);
	const char *key = JS_ToCString(ctx, argv[0]);
	if (!key) {
		return JS_EXCEPTION;
	}
	const char *value = JS_ToCString(ctx, argv[1]);
	if (!value) {
		JS_FreeCString(ctx, key);
		return JS_EXCEPTION;
	}
	rz_config_set_any(core->config, key, value);
	JS_FreeCString(ctx, value);
	JS_FreeCString(ctx, key);
	return JS_UNDEFINED;
}

/* ------------------------------------------------------------------------- */
/* s: seek                                                                    */
/* ------------------------------------------------------------------------- */

// s
RIZIN_NATIVE(offset) {
	RIZIN_CHECK_ARGC(0);
	return JS_NewBigUint64(ctx, core->offset);
}

// s <addr>
RIZIN_NATIVE(seek) {
	RIZIN_CHECK_ARGC(1);
	ut64 addr = 0;
	if (!js_to_ut64(ctx, argv[0], &addr)) {
		return JS_EXCEPTION;
	}
	rz_core_seek(core, addr, true);
	return JS_UNDEFINED;
}

// s @ <flag>; returns null when the flag does not exist.
RIZIN_NATIVE(flag_offset) {
	RIZIN_CHECK_ARGC(1);
	const char *name = JS_ToCString(ctx, argv[0]);
	if (!name) {
		return JS_EXCEPTION;
	}
	RzFlagItem *flag = rz_flag_get(core->flags, name);
	JS_FreeCString(ctx, name);
	return flag ? JS_NewBigUint64(ctx, flag->offset) : JS_NULL;
}

// name of the symbol (or function) flag at the address, or null (i.e. strings and sections are ignored).
RIZIN_NATIVE(flag_at) {
	RIZIN_CHECK_ARGC(1);
	static const char *const spaces[] = { RZ_FLAGS_FS_SYMBOLS, RZ_FLAGS_FS_IMPORTS, RZ_FLAGS_FS_RELOCS, RZ_FLAGS_FS_FUNCTIONS };
	ut64 addr = 0;
	if (!js_to_ut64(ctx, argv[0], &addr)) {
		return JS_EXCEPTION;
	}
	const RzList *flags = rz_flag_get_list(core->flags, addr);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(spaces); i++) {
		RzListIter *iter = NULL;
		RzFlagItem *flag = NULL;
		rz_list_foreach (flags, iter, flag) {
			if (flag->space && !strcmp(flag->space->name, spaces[i])) {
				return JS_NewString(ctx, flag->name);
			}
		}
	}
	return JS_NULL;
}

// name of the reloc flag of the relocation which patches exactly the bits at the address
// (i.e. a GOT entry), or null; the reloc.target flags name where other relocations point.
// When another relocation of the same symbol took the reloc flag first (the ones of the
// instructions of an object, or another GOT entry), the flag of the entry has the suffix of
// its address (reloc.foo.8000330), which the name drops: the value is the same symbol.
RIZIN_NATIVE(reloc_at) {
	RIZIN_CHECK_ARGC(2);
	ut64 addr = 0;
	ut32 bits = 0;
	if (!js_to_ut64(ctx, argv[0], &addr) || JS_ToUint32(ctx, &bits, argv[1])) {
		return JS_EXCEPTION;
	}
	if (bits < 8 || bits % 8) {
		return JS_NULL;
	}
	RzBinReloc *reloc = rz_core_getreloc(core, addr, bits / 8);
	// with an addend, the name of the relocation is not the value (i.e. .text + 0x40)
	if (!reloc || reloc->vaddr != addr || rz_bin_reloc_size(reloc) != bits || reloc->addend) {
		return JS_NULL;
	}
	const RzList *flags = rz_flag_get_list(core->flags, addr);
	RzListIter *iter = NULL;
	RzFlagItem *flag = NULL;
	rz_list_foreach (flags, iter, flag) {
		if (!flag->space || strcmp(flag->space->name, RZ_FLAGS_FS_RELOCS) || strstr(flag->name, "reloc.target.")) {
			continue;
		}
		char suffix[32];
		rz_strf(suffix, ".%" PFMT64x, addr);
		size_t length = strlen(flag->name);
		size_t suffix_length = strlen(suffix);
		if (length > suffix_length + strlen("reloc.") && !strcmp(flag->name + length - suffix_length, suffix)) {
			return JS_NewStringLen(ctx, flag->name, length - suffix_length);
		}
		return JS_NewString(ctx, flag->name);
	}
	return JS_NULL;
}

// name of the default calling convention (analysis.cc, or the one of the architecture), or null.
RIZIN_NATIVE(cc_default) {
	RIZIN_CHECK_ARGC(0);
	const char *cc = rz_analysis_cc_default(core->analysis);
	return cc ? JS_NewString(ctx, cc) : JS_NULL;
}

/* ------------------------------------------------------------------------- */
/* i: file info                                                               */
/* ------------------------------------------------------------------------- */

// i~^file[1:0]; same logic as get_filename() in librz/core/cbin.c
RIZIN_NATIVE(file) {
	RIZIN_CHECK_ARGC(0);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzBinInfo *info = obj ? rz_bin_object_get_info(obj) : NULL;
	if (info && info->file) {
		return JS_NewString(ctx, info->file);
	}
	RzIODesc *desc = rz_io_desc_get(core->io, rz_io_fd_get_current(core->io));
	if (desc && desc->name) {
		return JS_NewString(ctx, desc->name);
	} else if (desc && desc->uri) {
		return JS_NewString(ctx, desc->uri);
	}
	return JS_NewString(ctx, "");
}

/* ------------------------------------------------------------------------- */
/* afl/afi: functions                                                         */
/* ------------------------------------------------------------------------- */

// aflj/afij; { offset, name, calltype, nargs }
static JSValue js_function_info(JSContext *ctx, RzCore *core, RzAnalysisFunction *fcn) {
	JSValue object = JS_NewObject(ctx);
	js_set_ut64(ctx, object, "offset", fcn->addr);
	js_set_string(ctx, object, "name", fcn->name);
	// imports have no calling convention, but they are called with the default one.
	js_set_string(ctx, object, "calltype", fcn->cc ? fcn->cc : rz_analysis_cc_default(core->analysis));
	bool has_args = fcn->type == RZ_ANALYSIS_FCN_TYPE_FCN || fcn->type == RZ_ANALYSIS_FCN_TYPE_SYM;
	JS_SetPropertyStr(ctx, object, "nargs", JS_NewInt32(ctx, has_args ? rz_analysis_arg_count(fcn) : -1));
	return object;
}

static int function_cmp_addr(const void *a, const void *b, void *user) {
	const RzAnalysisFunction *fa = a;
	const RzAnalysisFunction *fb = b;
	if (fa->addr > fb->addr) {
		return 1;
	} else if (fa->addr == fb->addr) {
		return 0;
	}
	return -1;
}

// aflj
RIZIN_NATIVE(functions) {
	RIZIN_CHECK_ARGC(0);
	JSValue array = JS_NewArray(ctx);
	RzList *list = rz_analysis_function_list(core->analysis);
	RzList *sorted = list ? rz_list_clone(list) : NULL;
	if (!sorted) {
		return array;
	}
	rz_list_sort(sorted, function_cmp_addr, NULL);

	st64 index = 0;
	RzListIter *it;
	RzAnalysisFunction *fcn;
	rz_list_foreach (sorted, it, fcn) {
		js_array_push(ctx, array, &index, js_function_info(ctx, core, fcn));
	}
	rz_list_free(sorted);
	return array;
}

// afij @ <addr>; returns the first function containing the address or null.
RIZIN_NATIVE(function_at) {
	RIZIN_CHECK_ARGC(1);
	ut64 addr = 0;
	if (!js_to_ut64(ctx, argv[0], &addr)) {
		return JS_EXCEPTION;
	}
	RzList *list = rz_analysis_get_functions_in(core->analysis, addr);
	RzAnalysisFunction *fcn = list ? rz_list_first_val(list) : NULL;
	JSValue result = fcn ? js_function_info(ctx, core, fcn) : JS_NULL;
	rz_list_free(list);
	return result;
}

/**
 * Same as the static analysis_get_function_in() in librz/core/cmd/cmd_analysis.c,
 * without the error logs.
 */
static RzAnalysisFunction *analysis_get_function_in(RzAnalysis *analysis, ut64 offset) {
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, offset);
	if (fcn) {
		return fcn;
	}
	RzList *list = rz_analysis_get_functions_in(analysis, offset);
	if (list && rz_list_length(list) == 1) {
		fcn = rz_list_first_val(list);
	}
	rz_list_free(list);
	return fcn;
}

/* ------------------------------------------------------------------------- */
/* afvl: function variables                                                   */
/* ------------------------------------------------------------------------- */

// { name, type, arg, stack } or { name, type, arg, reg }
static JSValue js_variable(JSContext *ctx, RzCore *core, RzAnalysisVar *var) {
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	char *type = rz_type_as_string(typedb, var->type);
	JSValue object = JS_NewObject(ctx);
	js_set_string(ctx, object, "name", var->name);
	js_set_string(ctx, object, "type", type);
	JS_SetPropertyStr(ctx, object, "arg", JS_NewBool(ctx, rz_analysis_var_is_arg(var)));
	if (var->storage.type == RZ_ANALYSIS_VAR_STORAGE_STACK) {
		JS_SetPropertyStr(ctx, object, "stack", JS_NewInt64(ctx, var->storage.stack_off));
	} else {
		js_set_string(ctx, object, "reg", var->storage.reg);
	}
	free(type);
	return object;
}

static int var_comparator(const void *a, const void *b, void *user) {
	const RzAnalysisVar *va = a;
	const RzAnalysisVar *vb = b;
	if (!va || !vb) {
		return 0;
	}
	return rz_analysis_var_storage_cmp(&va->storage, &vb->storage);
}

static void js_variables_push(JSContext *ctx, RzCore *core, RzAnalysisFunction *fcn, RzAnalysisVarStorageType kind, JSValue array, st64 *index) {
	RzList *list = rz_analysis_var_list(fcn, kind);
	if (!list) {
		return;
	}
	rz_list_sort(list, var_comparator, NULL);
	RzListIter *it;
	RzAnalysisVar *var;
	rz_list_foreach (list, it, var) {
		js_array_push(ctx, array, index, js_variable(ctx, core, var));
	}
	rz_list_free(list);
}

// afvlj; the stack variables (sorted by offset) followed by the register ones.
RIZIN_NATIVE(variables) {
	RIZIN_CHECK_ARGC(0);
	JSValue array = JS_NewArray(ctx);
	RzAnalysisFunction *fcn = analysis_get_function_in(core->analysis, core->offset);
	if (!fcn) {
		return array;
	}
	st64 index = 0;
	js_variables_push(ctx, core, fcn, RZ_ANALYSIS_VAR_STORAGE_STACK, array, &index);
	js_variables_push(ctx, core, fcn, RZ_ANALYSIS_VAR_STORAGE_REG, array, &index);
	return array;
}

/* ------------------------------------------------------------------------- */
/* afs @@ii: signatures of the imported functions                             */
/* ------------------------------------------------------------------------- */

/**
 * Same as rz_analysis_function_get_arg_count() in librz/arch/fcn.c,
 * which is not declared in the public headers.
 */
static int analysis_function_get_arg_count(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	RzCallable *callable = rz_analysis_function_derive_type(analysis, fcn);
	if (!callable) {
		return -1;
	}
	int argc = rz_pvector_len(callable->args);
	// rz_type_func_save() does not take ownership when a callable with the
	// same name is already registered, so free the derived one in that case.
	if (!rz_type_func_save(rz_analysis_get_type_db(analysis), callable)) {
		rz_type_callable_free(callable);
	}
	return argc;
}

// afsj @@ii; { name, nargs } of every imported symbol that has a function.
RIZIN_NATIVE(signatures) {
	RIZIN_CHECK_ARGC(0);
	JSValue array = JS_NewArray(ctx);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *symbols = obj ? rz_bin_object_get_symbols(obj) : NULL;
	if (!symbols) {
		return array;
	}

	st64 index = 0;
	void **it;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *symbol = *it;
		if (!symbol->is_imported || symbol->vaddr == UT64_MAX) {
			continue;
		}
		RzAnalysisFunction *fcn = analysis_get_function_in(core->analysis, symbol->vaddr);
		if (!fcn) {
			continue;
		}
		JSValue object = JS_NewObject(ctx);
		js_set_string(ctx, object, "name", fcn->name);
		JS_SetPropertyStr(ctx, object, "nargs", JS_NewInt32(ctx, analysis_function_get_arg_count(core->analysis, fcn)));
		js_array_push(ctx, array, &index, object);
	}
	return array;
}

/* ------------------------------------------------------------------------- */
/* is: symbols                                                                */
/* ------------------------------------------------------------------------- */

/**
 * Rank of a symbol when more than one symbol is at the same address: functions
 * and objects are preferred to the other symbols, while sections and files are
 * never used.
 */
static ut32 symbol_rank(const RzBinSymbol *symbol) {
	if (!symbol->name) {
		return 0;
	} else if (!symbol->type) {
		return 1;
	} else if (!strcmp(symbol->type, RZ_BIN_TYPE_SECTION_STR) || !strcmp(symbol->type, RZ_BIN_TYPE_FILE_STR)) {
		return 0;
	} else if (!strcmp(symbol->type, RZ_BIN_TYPE_FUNC_STR) || !strcmp(symbol->type, RZ_BIN_TYPE_OBJECT_STR)) {
		return 2;
	}
	return 1;
}

// symbol name, preferring the demangled one; the caller frees it.
static char *symbol_name(RzBinSymbol *symbol, bool demangle) {
	RzBinSymNames sn = { 0 };
	rz_core_sym_name_init(&sn, symbol, demangle);
	char *name = rz_str_dup(RZ_STR_ISNOTEMPTY(sn.demname) ? sn.demname : sn.symbolname);
	rz_core_sym_name_fini(&sn);
	return name;
}

static ut64 symbol_vaddr(RzCore *core, RzBinObject *obj, RzBinSymbol *symbol) {
	bool va = core->io->va || core->bin->is_debugger;
	return va ? rz_bin_object_get_vaddr(obj, symbol->paddr, symbol->vaddr) : symbol->paddr;
}

/**
 * isj; { name, vaddr, paddr } of the symbol chosen for each virtual address
 * (see symbol_rank()), so that each address has at most one symbol.
 */
RIZIN_NATIVE(symbols) {
	RIZIN_CHECK_ARGC(0);
	JSValue array = JS_NewArray(ctx);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *symbols = obj ? rz_bin_object_get_symbols(obj) : NULL;
	HtUP *best = symbols ? ht_up_new(NULL, NULL) : NULL;
	if (!best) {
		return array;
	}

	void **it;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *symbol = *it;
		ut32 rank = symbol_rank(symbol);
		if (!rank) {
			continue;
		}
		ut64 vaddr = symbol_vaddr(core, obj, symbol);
		RzBinSymbol *current = ht_up_find(best, vaddr, NULL);
		if (!current || symbol_rank(current) < rank) {
			ht_up_update(best, vaddr, symbol);
		}
	}

	bool demangle = rz_config_get_bool(core->config, "bin.demangle");
	st64 index = 0;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *symbol = *it;
		ut64 vaddr = symbol_vaddr(core, obj, symbol);
		if (ht_up_find(best, vaddr, NULL) != symbol) {
			continue;
		}
		char *name = symbol_name(symbol, demangle);
		JSValue object = JS_NewObject(ctx);
		js_set_string(ctx, object, "name", name);
		js_set_ut64(ctx, object, "vaddr", vaddr);
		js_set_ut64(ctx, object, "paddr", symbol->paddr);
		free(name);
		js_array_push(ctx, array, &index, object);
	}
	ht_up_free(best);
	return array;
}

/**
 * Returns the name of the symbol at the address (physical when the second
 * argument is true) or null; when more than one symbol is at the address the
 * one chosen by symbol_rank() is used, like for symbols().
 */
RIZIN_NATIVE(symbol_at) {
	RIZIN_CHECK_ARGC(2);
	ut64 addr = 0;
	if (!js_to_ut64(ctx, argv[0], &addr)) {
		return JS_EXCEPTION;
	}
	bool physical = JS_ToBool(ctx, argv[1]);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *symbols = obj ? rz_bin_object_get_symbols(obj) : NULL;
	if (!symbols || addr == UT64_MAX) {
		return JS_NULL;
	}

	RzBinSymbol *found = NULL;
	ut32 found_rank = 0;
	void **it;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *symbol = *it;
		ut64 location = physical ? symbol->paddr : symbol_vaddr(core, obj, symbol);
		ut32 rank = location == addr ? symbol_rank(symbol) : 0;
		if (rank > found_rank) {
			found = symbol;
			found_rank = rank;
		}
	}
	if (!found) {
		return JS_NULL;
	}
	char *name = symbol_name(found, rz_config_get_bool(core->config, "bin.demangle"));
	JSValue result = JS_NewString(ctx, rz_str_get(name));
	free(name);
	return result;
}

/* ------------------------------------------------------------------------- */
/* ic: classes                                                                */
/* ------------------------------------------------------------------------- */

// icj; { name, offset }
RIZIN_NATIVE(classes) {
	RIZIN_CHECK_ARGC(0);
	JSValue array = JS_NewArray(ctx);
	RzBinFile *bf = rz_bin_cur(core->bin);
	const RzPVector *classes = bf && bf->o ? rz_bin_object_get_classes(bf->o) : NULL;
	if (!classes) {
		return array;
	}

	st64 index = 0;
	void **it;
	rz_pvector_foreach (classes, it) {
		RzBinClass *klass = *it;
		JSValue object = JS_NewObject(ctx);
		js_set_string(ctx, object, "name", klass->name);
		js_set_ut64(ctx, object, "offset", klass->addr);
		js_array_push(ctx, array, &index, object);
	}
	return array;
}

/* ------------------------------------------------------------------------- */
/* Cs: strings                                                                */
/* ------------------------------------------------------------------------- */

// Same as meta_string_escape() in librz/core/cmeta.c
static char *meta_string_escape(RzCore *core, RzAnalysisMetaItem *mi) {
	RzStrEscOptions opt = { 0 };
	opt.show_asciidot = false;
	opt.esc_bslash = core->print->esc_bslash;
	opt.keep_printable = true;
	switch (mi->subtype) {
	case RZ_STRING_ENC_UTF16LE:
	case RZ_STRING_ENC_UTF16BE:
	case RZ_STRING_ENC_UTF32LE:
	case RZ_STRING_ENC_UTF32BE:
	case RZ_STRING_ENC_UTF8:
		// All strings that are put into the metadata are already converted
		return rz_str_escape_utf8(mi->str, &opt);
	case RZ_STRING_ENC_IBM037:
	case RZ_STRING_ENC_IBM290:
	case RZ_STRING_ENC_EBCDIC_UK:
	case RZ_STRING_ENC_EBCDIC_US:
	case RZ_STRING_ENC_EBCDIC_ES:
	case RZ_STRING_ENC_8BIT:
		return rz_str_escape_8bit(mi->str, false, &opt);
	default:
		return NULL;
	}
}

static bool meta_in_current_space(RzCore *core, RzAnalysisMetaItem *mi) {
	RzSpaces *spaces = rz_analysis_get_meta_spaces(core->analysis);
	return !mi->space || mi->space == rz_spaces_current(spaces);
}

// Cslj; { offset, value } where value is escaped like string_at() returns it.
RIZIN_NATIVE(strings) {
	RIZIN_CHECK_ARGC(0);
	JSValue array = JS_NewArray(ctx);
	st64 index = 0;
	RzIntervalTreeIter it;
	RzAnalysisMetaItem *item;
	RzIntervalTree *meta = rz_analysis_get_meta(core->analysis);
	rz_interval_tree_foreach (meta, it, item) {
		if (item->type != RZ_META_TYPE_STRING || RZ_STR_ISEMPTY(item->str) || !meta_in_current_space(core, item)) {
			continue;
		}
		char *value = meta_string_escape(core, item);
		if (RZ_STR_ISEMPTY(value)) {
			free(value);
			continue;
		}
		RzIntervalNode *node = rz_interval_tree_iter_get(&it);
		JSValue object = JS_NewObject(ctx);
		js_set_ut64(ctx, object, "offset", node->start);
		js_set_string(ctx, object, "value", value);
		free(value);
		js_array_push(ctx, array, &index, object);
	}
	return array;
}

// Cs.q @ <addr>; returns the escaped string (without quotes) or null.
RIZIN_NATIVE(string_at) {
	RIZIN_CHECK_ARGC(1);
	ut64 addr = 0;
	if (!js_to_ut64(ctx, argv[0], &addr)) {
		return JS_EXCEPTION;
	}
	RzAnalysisMetaItem *mi = rz_meta_get_at(core->analysis, addr, RZ_META_TYPE_STRING, NULL);
	if (!mi || !mi->str || !meta_in_current_space(core, mi)) {
		return JS_NULL;
	}
	char *str = meta_string_escape(core, mi);
	JSValue result = RZ_STR_ISNOTEMPTY(str) ? JS_NewString(ctx, str) : JS_NULL;
	free(str);
	return result;
}

/* ------------------------------------------------------------------------- */
/* CC: comments                                                               */
/* ------------------------------------------------------------------------- */

static bool comment_args(JSContext *ctx, JSValueConst *argv, ut64 *addr, const char **text) {
	if (!js_to_ut64(ctx, argv[0], addr)) {
		return false;
	}
	*text = JS_ToCString(ctx, argv[1]);
	return *text != NULL;
}

// CC- @ <addr> + CCu <text> @ <addr>
RIZIN_NATIVE(set_comment) {
	RIZIN_CHECK_ARGC(2);
	ut64 addr = 0;
	const char *text = NULL;
	if (!comment_args(ctx, argv, &addr, &text)) {
		return JS_EXCEPTION;
	}
	rz_meta_del(core->analysis, RZ_META_TYPE_COMMENT, addr, 1);
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, addr, text);
	JS_FreeCString(ctx, text);
	return JS_UNDEFINED;
}

/**
 * CC <text> @ <addr>; same as the RZ_IPI rz_core_meta_append() in librz/core/cmeta.c
 * except that the text is not unescaped, since it does not come from the shell.
 */
RIZIN_NATIVE(append_comment) {
	RIZIN_CHECK_ARGC(2);
	ut64 addr = 0;
	const char *text = NULL;
	if (!comment_args(ctx, argv, &addr, &text)) {
		return JS_EXCEPTION;
	}
	const char *comment = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, addr);
	if (comment) {
		char *joined = rz_str_newf("%s %s", comment, text);
		if (joined) {
			rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, addr, joined);
			free(joined);
		}
	} else {
		rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, addr, text);
	}
	JS_FreeCString(ctx, text);
	return JS_UNDEFINED;
}

/* ------------------------------------------------------------------------- */
/* px: memory                                                                 */
/* ------------------------------------------------------------------------- */

/**
 * pv<size> @ <addr>; reads an unsigned integer of 1, 2, 4 or 8 bytes with the
 * configured endianness; like px, unmapped bytes read as 0xff.
 */
RIZIN_NATIVE(read_value) {
	RIZIN_CHECK_ARGC(2);
	ut64 addr = 0;
	ut64 size = 0;
	if (!js_to_ut64(ctx, argv[0], &addr) || !js_to_ut64(ctx, argv[1], &size)) {
		return JS_EXCEPTION;
	} else if (size != 1 && size != 2 && size != 4 && size != 8) {
		return JS_ThrowRangeError(ctx, "size must be 1, 2, 4 or 8");
	}

	ut8 buffer[8];
	memset(buffer, 0xff, sizeof(buffer));
	rz_io_read_at_mapped(core->io, addr, buffer, (size_t)size);
	bool big_endian = rz_config_get_bool(core->config, "cfg.bigendian");
	return JS_NewBigUint64(ctx, rz_read_ble(buffer, big_endian, (int)(size * 8)));
}

/* ------------------------------------------------------------------------- */
/* ec: colors                                                                 */
/* ------------------------------------------------------------------------- */

// ecj, for a single palette entry: [r, g, b]
RIZIN_NATIVE(color) {
	RIZIN_CHECK_ARGC(1);
	const char *key = JS_ToCString(ctx, argv[0]);
	if (!key) {
		return JS_EXCEPTION;
	}
	RzColor color = rz_cons_pal_get(core->cons, key);
	JS_FreeCString(ctx, key);

	JSValue rgb = JS_NewArray(ctx);
	JS_SetPropertyInt64(ctx, rgb, 0, JS_NewInt32(ctx, color.r));
	JS_SetPropertyInt64(ctx, rgb, 1, JS_NewInt32(ctx, color.g));
	JS_SetPropertyInt64(ctx, rgb, 2, JS_NewInt32(ctx, color.b));
	return rgb;
}

/* ------------------------------------------------------------------------- */

// natives of the RzIL decompiler (jsdec.il)
#include "jsdec-il.c"

/* ------------------------------------------------------------------------- */

typedef struct {
	const char *name;
	JSCFunction *func;
	int length;
} RizinNativeEntry;

static const RizinNativeEntry rizin_natives[] = {
	{ "graph", js_rizin_graph, 0 },
	{ "config_string", js_rizin_config_string, 1 },
	{ "config_bool", js_rizin_config_bool, 1 },
	{ "config_int", js_rizin_config_int, 1 },
	{ "config_set", js_rizin_config_set, 2 },
	{ "offset", js_rizin_offset, 0 },
	{ "seek", js_rizin_seek, 1 },
	{ "flag_offset", js_rizin_flag_offset, 1 },
	{ "flag_at", js_rizin_flag_at, 1 },
	{ "reloc_at", js_rizin_reloc_at, 2 },
	{ "cc_default", js_rizin_cc_default, 0 },
	{ "file", js_rizin_file, 0 },
	{ "functions", js_rizin_functions, 0 },
	{ "function_at", js_rizin_function_at, 1 },
	{ "variables", js_rizin_variables, 0 },
	{ "signatures", js_rizin_signatures, 0 },
	{ "symbols", js_rizin_symbols, 0 },
	{ "symbol_at", js_rizin_symbol_at, 2 },
	{ "classes", js_rizin_classes, 0 },
	{ "strings", js_rizin_strings, 0 },
	{ "string_at", js_rizin_string_at, 1 },
	{ "set_comment", js_rizin_set_comment, 2 },
	{ "append_comment", js_rizin_append_comment, 2 },
	{ "read_value", js_rizin_read_value, 2 },
	{ "color", js_rizin_color, 1 },
	{ "il_graph", js_rizin_il_graph, 1 },
	{ "il_callers", js_rizin_il_callers, 1 },
	{ "il_context", js_rizin_il_context, 0 },
	{ "il_callee", js_rizin_il_callee, 1 },
	{ "il_reloc_callee", js_rizin_il_reloc_callee, 1 },
	{ "il_signature", js_rizin_il_signature, 0 },
	{ "il_read_constant", js_rizin_il_read_constant, 2 },
	{ "il_color", js_rizin_il_color, 1 },
	{ "il_color_asm", js_rizin_il_color_asm, 2 },
};

/**
 * Creates the `rizin` global object holding all the native functions.
 */
static void jsdec_rizin_register(JSContext *ctx, JSValue global) {
	JSValue rizin = JS_NewObject(ctx);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rizin_natives); i++) {
		const RizinNativeEntry *entry = &rizin_natives[i];
		JS_SetPropertyStr(ctx, rizin, entry->name, JS_NewCFunction(ctx, entry->func, entry->name, entry->length));
	}
	JS_SetPropertyStr(ctx, global, "rizin", rizin);
}
