// SPDX-FileCopyrightText: 2018-2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: BSD-3-Clause

/**
 * Native functions exposed to the javascript code via the `rizin` global object.
 *
 * This file is not compiled on its own: it is included by jsdec-plugin.c and
 * jsdec-cutter.c after both have defined `ExecContext`, which must contain the
 * `RzCore *core` and `void *bed` fields.
 *
 * Each function replaces a rizin command which was executed via `rizin.command`
 * and then decoded from json; the returned objects keep the same field names of
 * the json output of those commands, but every integer is a BigInt.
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
 * Accepts a BigInt, a Number, a numeric String or a Long object (via its `value` field).
 */
static bool js_to_ut64(JSContext *ctx, JSValueConst value, ut64 *result) {
	if (JS_IsString(value)) {
		const char *str = JS_ToCString(ctx, value);
		if (!str) {
			return false;
		}
		bool valid = rz_num_is_valid_input(NULL, str);
		*result = valid ? rz_num_get_input_value(NULL, str) : 0;
		JS_FreeCString(ctx, str);
		if (!valid) {
			JS_ThrowTypeError(ctx, "invalid number");
		}
		return valid;
	} else if (JS_IsObject(value)) {
		JSValue inner = JS_GetPropertyStr(ctx, value, "value");
		if (JS_IsException(inner)) {
			return false;
		} else if (!JS_IsBigInt(ctx, inner) && !JS_IsNumber(inner)) {
			JS_FreeValue(ctx, inner);
			JS_ThrowTypeError(ctx, "expected a BigInt, a Number or a Long");
			return false;
		}
		bool ret = js_to_ut64(ctx, inner, result);
		JS_FreeValue(ctx, inner);
		return ret;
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

static JSValue js_analysis_bytes(JSContext *ctx, RzCore *core, RzCoreDecodedBytes *cdb) {
	RzAnalysisOp *aop = &cdb->an_op;
	JSValue op = JS_NewObject(ctx);
	js_set_ut64(ctx, op, "offset", aop->addr);
	if (aop->ptr != UT64_MAX) {
		js_set_ut64(ctx, op, "ptr", aop->ptr);
	}
	if (aop->val != UT64_MAX) {
		js_set_ut64(ctx, op, "val", aop->val);
	}
	JS_SetPropertyStr(ctx, op, "opcode", JS_NewString(ctx, rz_str_get_null(cdb->opcode)));
	JS_SetPropertyStr(ctx, op, "disasm", JS_NewString(ctx, rz_str_get_null(cdb->disasm)));
	JS_SetPropertyStr(ctx, op, "type", JS_NewString(ctx, rz_analysis_optype_to_string(aop->type)));
	if (aop->jump != UT64_MAX) {
		JS_SetPropertyStr(ctx, op, "jump", JS_NewBigInt64(ctx, aop->jump));
	}
	if (aop->fail != UT64_MAX) {
		js_set_ut64(ctx, op, "fail", aop->fail);
	}
	const char *comment = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, aop->addr);
	if (RZ_STR_ISNOTEMPTY(comment)) {
		JS_SetPropertyStr(ctx, op, "comment", JS_NewString(ctx, comment));
	}
	return op;
}

static JSValue js_analysis_opcodes(JSContext *ctx, RzCore *core) {
	RzCoreDecodedBytes *cdb;
	JSValue ops = JS_NewArray(ctx);
	st64 op_idx = 0;

	RzIterator iter = (RzIterator){ 0 };
	if (!rz_core_analysis_bytes(core, core->offset, core->block, core->blocksize, 0, &iter)) {
		return ops;
	}
	rz_iterator_foreach(&iter, cdb) {
		if (!cdb || !strcmp(cdb->opcode, "nop")) {
			continue;
		}
		js_array_push(ctx, ops, &op_idx, js_analysis_bytes(ctx, core, cdb));
	}
	rz_iterator_fini(&iter);
	return ops;
}

static JSValue js_function_bbs(JSContext *ctx, RzCore *core, RzAnalysisFunction *fcn) {
	JSValue bbs = JS_NewArray(ctx);
	RzAnalysisBlock *bbi;
	void **iter;
	st64 bbs_idx = 0;
	ut64 old_offset = core->offset;
	ut64 old_bsize = core->blocksize;
	rz_pvector_foreach (fcn->bbs, iter) {
		bbi = (RzAnalysisBlock *)*iter;
		rz_core_block_size(core, bbi->size);
		rz_core_seek(core, bbi->addr, true);

		JSValue bb = JS_NewObject(ctx);
		js_set_ut64(ctx, bb, "address", bbi->addr);
		if (bbi->jump != UT64_MAX) {
			js_set_ut64(ctx, bb, "jump", bbi->jump);
		}
		if (bbi->fail != UT64_MAX) {
			js_set_ut64(ctx, bb, "fail", bbi->fail);
		}
		JS_SetPropertyStr(ctx, bb, "ops", js_analysis_opcodes(ctx, core));
		js_array_push(ctx, bbs, &bbs_idx, bb);
	}
	rz_core_block_size(core, old_bsize);
	rz_core_seek(core, old_offset, true);
	return bbs;
}

RIZIN_NATIVE(graph) {
	RIZIN_CHECK_ARGC(0);
	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, core->offset, -1);
	if (!fcn) {
		return JS_ThrowInternalError(ctx, "Cannot find function at 0x%08" PFMT64x, core->offset);
	}

	JSValue graph = JS_NewArray(ctx);
	JSValue object = JS_NewObject(ctx);
	JS_SetPropertyInt64(ctx, graph, 0, object);
	JS_SetPropertyStr(ctx, object, "name", JS_NewString(ctx, rz_str_get_null(fcn->name)));
	JS_SetPropertyStr(ctx, object, "blocks", js_function_bbs(ctx, core, fcn));
	return graph;
}

/* ------------------------------------------------------------------------- */
/* e: configuration                                                           */
/* ------------------------------------------------------------------------- */

static const char *config_get_arg(JSContext *ctx, RzCore *core, JSValueConst name) {
	const char *key = JS_ToCString(ctx, name);
	if (!key) {
		return NULL;
	}
	const char *value = rz_config_get(core->config, key);
	JS_FreeCString(ctx, key);
	return rz_str_get(value);
}

// e <name>; returns the value as a string.
RIZIN_NATIVE(config_string) {
	RIZIN_CHECK_ARGC(1);
	const char *value = config_get_arg(ctx, core, argv[0]);
	return value ? JS_NewString(ctx, value) : JS_EXCEPTION;
}

// e <name>; true when the value is `true` or `1`.
RIZIN_NATIVE(config_bool) {
	RIZIN_CHECK_ARGC(1);
	const char *value = config_get_arg(ctx, core, argv[0]);
	if (!value) {
		return JS_EXCEPTION;
	}
	return JS_NewBool(ctx, !strcmp(value, "true") || !strcmp(value, "1"));
}

// e <name>; returns the value as a Number.
RIZIN_NATIVE(config_int) {
	RIZIN_CHECK_ARGC(1);
	const char *key = JS_ToCString(ctx, argv[0]);
	if (!key) {
		return JS_EXCEPTION;
	}
	ut64 value = rz_config_get_i(core->config, key);
	JS_FreeCString(ctx, key);
	return JS_NewInt64(ctx, (int64_t)value);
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
	rz_config_set(core->config, key, value);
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

// fields of aflj/afij used by jsdec
static JSValue js_function_info(JSContext *ctx, RzAnalysisFunction *fcn) {
	JSValue object = JS_NewObject(ctx);
	js_set_ut64(ctx, object, "offset", fcn->addr);
	if (fcn->name) {
		js_set_string(ctx, object, "name", fcn->name);
	}
	js_set_ut64(ctx, object, "size", rz_analysis_function_linear_size(fcn));
	if (fcn->cc) {
		js_set_string(ctx, object, "calltype", fcn->cc);
	}
	if (fcn->type == RZ_ANALYSIS_FCN_TYPE_FCN || fcn->type == RZ_ANALYSIS_FCN_TYPE_SYM) {
		js_set_ut64(ctx, object, "nargs", rz_analysis_arg_count(fcn));
	}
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
		js_array_push(ctx, array, &index, js_function_info(ctx, fcn));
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
	JSValue result = fcn ? js_function_info(ctx, fcn) : JS_NULL;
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

// Same as rz_analysis_var_storage_dump_pj() in librz/arch/var.c
static JSValue js_var_storage(JSContext *ctx, const RzAnalysisVar *var, const RzAnalysisVarStorage *storage) {
	JSValue object = JS_NewObject(ctx);
	const char *type = rz_analysis_var_storage_type_to_string(storage->type);
	JS_SetPropertyStr(ctx, object, "type", JS_NewString(ctx, rz_str_get_null(type)));
	if (!type) {
		return object;
	}

	switch (storage->type) {
	case RZ_ANALYSIS_VAR_STORAGE_STACK:
		JS_SetPropertyStr(ctx, object, type, JS_NewBigInt64(ctx, storage->stack_off));
		break;
	case RZ_ANALYSIS_VAR_STORAGE_REG:
		js_set_string(ctx, object, type, storage->reg);
		break;
	case RZ_ANALYSIS_VAR_STORAGE_COMPOSITE: {
		JSValue pieces = JS_NewArray(ctx);
		st64 index = 0;
		RzAnalysisVarStoragePiece *piece = NULL;
		rz_vector_foreach(storage->composite, piece) {
			JSValue element = JS_NewObject(ctx);
			js_set_ut64(ctx, element, "offset_in_bits", piece->offset_in_bits);
			js_set_ut64(ctx, element, "size_in_bits", piece->size_in_bits);
			JS_SetPropertyStr(ctx, element, "storage", js_var_storage(ctx, var, piece->storage));
			js_array_push(ctx, pieces, &index, element);
		}
		JS_SetPropertyStr(ctx, object, type, pieces);
		break;
	}
	case RZ_ANALYSIS_VAR_STORAGE_EVAL_PENDING:
		if (var->origin.kind == RZ_ANALYSIS_VAR_ORIGIN_DWARF) {
			js_set_ut64(ctx, object, type, var->origin.dw_var->offset);
		}
		break;
	default:
		break;
	}
	return object;
}

static JSValue js_variable(JSContext *ctx, RzCore *core, RzAnalysisVar *var) {
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	char *type = rz_type_as_string(typedb, var->type);
	JSValue object = JS_NewObject(ctx);
	js_set_string(ctx, object, "name", var->name);
	JS_SetPropertyStr(ctx, object, "arg", JS_NewBool(ctx, rz_analysis_var_is_arg(var)));
	js_set_string(ctx, object, "type", type);
	JS_SetPropertyStr(ctx, object, "storage", js_var_storage(ctx, var, &var->storage));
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

// afvlj; each storage type with variables is a key of the returned object.
RIZIN_NATIVE(variables) {
	RIZIN_CHECK_ARGC(0);
	JSValue object = JS_NewObject(ctx);
	RzAnalysisFunction *fcn = analysis_get_function_in(core->analysis, core->offset);
	if (!fcn) {
		return object;
	}

	for (RzAnalysisVarStorageType kind = 0; kind <= RZ_ANALYSIS_VAR_STORAGE_EVAL_PENDING; ++kind) {
		RzList *list = rz_analysis_var_list(fcn, kind);
		if (!list || rz_list_empty(list)) {
			rz_list_free(list);
			continue;
		}
		rz_list_sort(list, var_comparator, NULL);

		JSValue vars = JS_NewArray(ctx);
		st64 index = 0;
		RzListIter *it;
		RzAnalysisVar *var;
		rz_list_foreach (list, it, var) {
			js_array_push(ctx, vars, &index, js_variable(ctx, core, var));
		}
		JS_SetPropertyStr(ctx, object, rz_analysis_var_storage_type_to_string(kind), vars);
		rz_list_free(list);
	}
	return object;
}

/* ------------------------------------------------------------------------- */
/* afs @@i: signatures of the imported functions                              */
/* ------------------------------------------------------------------------- */

// Same as the RZ_IPI rz_analysis_fcn_sig_arg_var() in librz/arch/var.c
static RzAnalysisVar *analysis_fcn_sig_arg_var(RzAnalysisFunction *fcn, const char *name, const RzType *type) {
	if (!name || !type) {
		return NULL;
	}
	RzAnalysisVar *var = rz_analysis_function_get_var_byname(fcn, name);
	return var && var->type && rz_analysis_var_is_arg(var) && rz_types_equal(var->type, type) ? var : NULL;
}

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

// Same as function_json(fcn, true) in librz/arch/fcn.c, used by afsj
static JSValue js_function_signature(JSContext *ctx, RzAnalysisFunction *fcn) {
	RzAnalysis *analysis = fcn->analysis;
	RzTypeDB *typedb = rz_analysis_get_type_db(analysis);
	RzType *ret_type = rz_type_func_ret(typedb, fcn->name);
	char *ret_type_str = ret_type ? rz_type_as_string(typedb, ret_type) : NULL;
	int argc = analysis_function_get_arg_count(analysis, fcn);

	JSValue object = JS_NewObject(ctx);
	js_set_string(ctx, object, "name", fcn->name);
	JS_SetPropertyStr(ctx, object, "noreturn", JS_NewBool(ctx, rz_analysis_noreturn_at_addr(analysis, fcn->addr)));
	js_set_string(ctx, object, "ret", ret_type_str ? ret_type_str : "void");
	if (fcn->cc) {
		js_set_string(ctx, object, "cc", fcn->cc);
	}
	free(ret_type_str);

	JSValue args = JS_NewArray(ctx);
	st64 index = 0;
	for (int i = 0; i < argc; i++) {
		JSValue arg = JS_NewObject(ctx);
		const char *arg_name = rz_type_func_args_name(typedb, fcn->name, i);
		RzType *arg_type = rz_type_func_args_type(typedb, fcn->name, i);
		char *arg_type_str = rz_type_as_string(typedb, arg_type);
		js_set_string(ctx, arg, "name", arg_name);
		js_set_string(ctx, arg, "type", arg_type_str);
		free(arg_type_str);

		char reg_role[32];
		rz_strf(reg_role, "A%d", i);
		const char *cc_arg = rz_reg_get_name(rz_analysis_get_reg(analysis), rz_reg_get_name_idx(reg_role));
		if (cc_arg) {
			js_set_string(ctx, arg, "cc", cc_arg);
		}
		RzAnalysisVar *var = analysis_fcn_sig_arg_var(fcn, arg_name, arg_type);
		if (var) {
			JS_SetPropertyStr(ctx, arg, "storage", js_var_storage(ctx, var, &var->storage));
		}
		js_array_push(ctx, args, &index, arg);
	}
	JS_SetPropertyStr(ctx, object, "args", args);
	return object;
}

// afsj @@i; one signature per imported symbol that has a function.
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
		js_array_push(ctx, array, &index, js_function_signature(ctx, fcn));
	}
	return array;
}

/* ------------------------------------------------------------------------- */
/* is: symbols                                                                */
/* ------------------------------------------------------------------------- */

// Same as is_in_symbol_range() in librz/core/cbin.c
static bool is_in_symbol_range(ut64 sym_addr, ut64 sym_size, ut64 addr) {
	if (addr == sym_addr && sym_size == 0) {
		return true;
	}
	if (sym_size == 0) {
		return false;
	}
	return RZ_BETWEEN(sym_addr, addr, sym_addr + sym_size - 1);
}

/**
 * isj (no argument) or is.j @ <addr> (one argument); same logic as
 * symbols_print() in librz/core/cbin.c
 */
RIZIN_NATIVE(symbols) {
	if (argc > 1) {
		return JS_ThrowTypeError(ctx, "expected at most 1 argument, got %d", argc);
	}
	ut64 filter = UT64_MAX;
	if (argc == 1 && !js_to_ut64(ctx, argv[0], &filter)) {
		return JS_EXCEPTION;
	}

	JSValue array = JS_NewArray(ctx);
	RzBinFile *bf = rz_bin_cur(core->bin);
	RzBinObject *obj = bf ? bf->o : NULL;
	const RzPVector *symbols = obj ? rz_bin_object_get_symbols(obj) : NULL;
	if (!symbols) {
		return array;
	}
	bool va = core->io->va || core->bin->is_debugger;
	bool demangle = rz_config_get_b(core->config, "bin.demangle");

	st64 index = 0;
	void **it;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *symbol = *it;
		if (!symbol->name) {
			continue;
		}
		ut64 addr = va ? rz_bin_object_get_vaddr(obj, symbol->paddr, symbol->vaddr) : symbol->paddr;
		if (filter != UT64_MAX &&
			!is_in_symbol_range(symbol->paddr, symbol->size, filter) &&
			!is_in_symbol_range(addr, symbol->size, filter)) {
			continue;
		}

		RzBinSymNames sn = { 0 };
		rz_core_sym_name_init(&sn, symbol, demangle);
		JSValue object = JS_NewObject(ctx);
		js_set_string(ctx, object, "name", sn.symbolname);
		if (sn.demname) {
			js_set_string(ctx, object, "demname", sn.demname);
		}
		if (addr != UT64_MAX) {
			js_set_ut64(ctx, object, "vaddr", addr);
		}
		if (symbol->paddr != UT64_MAX) {
			js_set_ut64(ctx, object, "paddr", symbol->paddr);
		}
		rz_core_sym_name_fini(&sn);
		js_array_push(ctx, array, &index, object);
	}
	return array;
}

/* ------------------------------------------------------------------------- */
/* ic: classes                                                                */
/* ------------------------------------------------------------------------- */

// icj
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
		js_set_string(ctx, object, "classname", klass->name);
		js_set_ut64(ctx, object, "addr", klass->addr);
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

/**
 * Cslj; `value` holds the string as it is stored in the metadata
 * (Cslj stores it base64 encoded in `name`).
 */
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
		RzIntervalNode *node = rz_interval_tree_iter_get(&it);
		JSValue object = JS_NewObject(ctx);
		js_set_ut64(ctx, object, "offset", node->start);
		js_set_string(ctx, object, "value", item->str);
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

#define JSDEC_READ_BYTES_MAX 0x1000

// pxj <size> @ <addr>; returns an array of numbers.
RIZIN_NATIVE(read_bytes) {
	RIZIN_CHECK_ARGC(2);
	ut64 addr = 0;
	ut64 size = 0;
	if (!js_to_ut64(ctx, argv[0], &addr) || !js_to_ut64(ctx, argv[1], &size)) {
		return JS_EXCEPTION;
	} else if (size < 1 || size > JSDEC_READ_BYTES_MAX) {
		return JS_ThrowRangeError(ctx, "size must be between 1 and %d", JSDEC_READ_BYTES_MAX);
	}

	ut8 buffer[JSDEC_READ_BYTES_MAX];
	if (!rz_io_read_at_mapped(core->io, addr, buffer, (size_t)size)) {
		return JS_ThrowInternalError(ctx, "cannot read %" PFMT64u " bytes at 0x%" PFMT64x, size, addr);
	}
	JSValue array = JS_NewArray(ctx);
	for (ut64 i = 0; i < size; i++) {
		JS_SetPropertyInt64(ctx, array, (int64_t)i, JS_NewInt32(ctx, buffer[i]));
	}
	return array;
}

/* ------------------------------------------------------------------------- */
/* ec: colors                                                                 */
/* ------------------------------------------------------------------------- */

// ecj, for a single palette entry: { rgb: [r, g, b] }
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
	JSValue object = JS_NewObject(ctx);
	JS_SetPropertyStr(ctx, object, "rgb", rgb);
	return object;
}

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
	{ "file", js_rizin_file, 0 },
	{ "functions", js_rizin_functions, 0 },
	{ "function_at", js_rizin_function_at, 1 },
	{ "variables", js_rizin_variables, 0 },
	{ "signatures", js_rizin_signatures, 0 },
	{ "symbols", js_rizin_symbols, 1 },
	{ "classes", js_rizin_classes, 0 },
	{ "strings", js_rizin_strings, 0 },
	{ "string_at", js_rizin_string_at, 1 },
	{ "set_comment", js_rizin_set_comment, 2 },
	{ "append_comment", js_rizin_append_comment, 2 },
	{ "read_bytes", js_rizin_read_bytes, 2 },
	{ "color", js_rizin_color, 1 },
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
