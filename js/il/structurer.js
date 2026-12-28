// SPDX-FileCopyrightText: 2026 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

/*
 * CFG -> AST structurer.
 *
 * Input : array of basic blocks { address, jump?, fail? } where address, jump
 *         and fail are BigInt values (the block key), plus the entry address.
 *           - jump + fail  => conditional block (jump = condition true, fail = false)
 *           - only one of them => unconditional goto
 *           - neither => leaf / exit (terminates: true when its statements already
 *             leave the function, so no return is added after them)
 *           - empty: true when the block has no statements
 *           - duplicate: true when a goto to this leaf is replaced by a copy of it
 *         every jump/fail must be the address of one of the blocks.
 * Output: AST (statements + boolean expressions).
 *
 * Statements: block | if | while | doWhile | loop | break | continue | goto
 * Expressions: cond | not | and | or | true | false
 *
 * `block` and `cond` refer to a block by its address; printAst() renders them
 * via hooks, so the caller decides how a block and its condition are printed.
 */

import { K, cat, tok, join } from './tokens.js';

const EXIT = '__exit__';
// default of the max conditional blocks merged into one expression (jsdec.il.max.cluster)
const MAX_CLUSTER = 10;
const TRUE = { type: 'true' };
const FALSE = { type: 'false' };

/* ------------------------------------------------------------------ */
/* 1. CFG model                                                        */
/* ------------------------------------------------------------------ */

function buildCfg(flowGraph, entry) {
    const info = new Map();
    for (const n of flowGraph) {
        const hasT = n.jump !== undefined;
        const hasF = n.fail !== undefined;
        const cond = hasT && hasF && n.jump !== n.fail;
        const succs = cond ? [n.jump, n.fail] : [hasT ? n.jump : n.fail].filter(s => s !== undefined);
        info.set(n.address, {
            name: n.address, address: n.address, cond,
            t: cond ? n.jump : null, f: cond ? n.fail : null,
            succs, preds: [], terminates: !!n.terminates,
            duplicate: !!n.duplicate && !succs.length && !!n.terminates,
            empty: !!n.empty && !n.terminates,
        });
    }
    if (!info.has(entry)) {throw new Error(`unknown entry block ${entry}`);}

    // drop unreachable blocks
    const reach = new Set();
    const work = [entry];
    while (work.length) {
        const x = work.pop();
        if (reach.has(x)) {continue;}
        reach.add(x);
        for (const s of info.get(x).succs) {
            if (!info.has(s)) {throw new Error(`block ${x} targets unknown block ${s}`);}
            work.push(s);
        }
    }
    for (const k of [...info.keys()]) {if (!reach.has(k)) {info.delete(k);}}

    for (const i of info.values()) {for (const s of i.succs) {info.get(s).preds.push(i.name);}}
    return { entry, info };
}

/* ------------------------------------------------------------------ */
/* 2. Dominators, post-dominators, loops                               */
/* ------------------------------------------------------------------ */

function reversePostOrder(entry, succsOf) {
    const seen = new Set([entry]), order = [];
    const stack = [[entry, succsOf(entry), 0]];
    while (stack.length) {
        const top = stack[stack.length - 1];
        const next = top[1][top[2]++];
        if (next === undefined) {
            order.push(top[0]);
            stack.pop();
        } else if (!seen.has(next)) {
            seen.add(next);
            stack.push([next, succsOf(next), 0]);
        }
    }
    return order.reverse();
}

// Cooper-Harvey-Kennedy iterative dominator algorithm
function computeIdom(entry, succsOf, predsOf) {
    const rpo = reversePostOrder(entry, succsOf);
    const idx = new Map(rpo.map((n, i) => [n, i]));
    const idom = new Map([[entry, entry]]);
    const intersect = (a, b) => {
        while (a !== b) {
            while (idx.get(a) > idx.get(b)) {a = idom.get(a);}
            while (idx.get(b) > idx.get(a)) {b = idom.get(b);}
        }
        return a;
    };
    let changed = true;
    while (changed) {
        changed = false;
        for (const n of rpo) {
            if (n === entry) {continue;}
            let nd = null;
            for (const p of predsOf(n)) {
                if (!idom.has(p)) {continue;}
                nd = nd === null ? p : intersect(p, nd);
            }
            if (nd !== null && idom.get(n) !== nd) { idom.set(n, nd); changed = true; }
        }
    }
    const children = new Map(rpo.map(n => [n, []]));
    for (const [n, p] of idom) {
        if (n !== entry && children.has(p)) {children.get(p).push(n);}
    }
    const tin = new Map(), tout = new Map();
    let timer = 0;
    const walk = [[entry, 0]];
    tin.set(entry, timer++);
    while (walk.length) {
        const top = walk[walk.length - 1];
        const kids = children.get(top[0]);
        if (top[1] < kids.length) {
            const c = kids[top[1]++];
            tin.set(c, timer++);
            walk.push([c, 0]);
        } else {
            tout.set(top[0], timer++);
            walk.pop();
        }
    }
    return { idom, idx, tin, tout };
}

function dominates(dom, a, b) {
    const ta = dom.tin.get(a), tb = dom.tin.get(b);
    return ta !== undefined && tb !== undefined && ta <= tb && dom.tout.get(b) <= dom.tout.get(a);
}

function analyse(cfg) {
    const { entry, info } = cfg;
    const succsOf = n => info.get(n).succs;
    const predsOf = n => info.get(n).preds;

    const dom = computeIdom(entry, succsOf, predsOf);

    // post-dominators: reverse graph with a virtual exit node
    const leaves = [...info.values()].filter(i => i.succs.length === 0).map(i => i.name);
    const pdom = computeIdom(
        EXIT,
        n => (n === EXIT ? leaves : predsOf(n)),
        n => (n === EXIT ? [] : (succsOf(n).length ? succsOf(n) : [EXIT])));
    const ipdom = n => {
        const p = pdom.idom.get(n);
        return p === undefined || p === EXIT || p === n ? null : p;
    };

    // natural loops (one per header, back edges merged)
    const loops = new Map();
    for (const n of info.values()) {
        for (const s of n.succs) {
            if (!dominates(dom, s, n.name)) {continue;} // not a back edge
            let L = loops.get(s);
            if (!L) {loops.set(s, L = { header: s, latches: [], body: new Set([s]), exits: new Map() });}
            L.latches.push(n.name);
        }
    }
    for (const L of loops.values()) {
        const work = [...L.latches];
        while (work.length) {
            const x = work.pop();
            if (L.body.has(x)) {continue;}
            L.body.add(x);
            for (const p of predsOf(x)) {work.push(p);}
        }
        for (const n of L.body)
            {for (const s of succsOf(n))
                {if (!L.body.has(s)) {L.exits.set(s, (L.exits.get(s) || 0) + 1);}}}
    }
    // innermost loop of every node = smallest body containing it
    const innermost = new Map();
    for (const L of loops.values())
        {for (const n of L.body) {
            const cur = innermost.get(n);
            if (!cur || L.body.size < cur.body.size) {innermost.set(n, L);}
        }}

    return { loops, innermost, ipdom, rpo: dom.idx };
}

/* ------------------------------------------------------------------ */
/* 3. Boolean expressions + Quine-McCluskey minimisation              */
/* ------------------------------------------------------------------ */

function mkNot(e) {
    switch (e.type) {
        case 'not': return e.arg;
        case 'true': return FALSE;
        case 'false': return TRUE;
        case 'and': return { type: 'or', args: e.args.map(mkNot) };
        case 'or': return { type: 'and', args: e.args.map(mkNot) };
        default: return { type: 'not', arg: e };
    }
}

function exprSize(e) {
    switch (e.type) {
        case 'cond': return 1;
        case 'not': return exprSize(e.arg);
        case 'and': case 'or': return e.args.reduce((s, a) => s + exprSize(a), 0);
        default: return 0;
    }
}

function popcount(x) {
    let c = 0;
    for (; x; x &= x - 1) {c++;}
    return c;
}

// minterms: ints, bit i set <=> variable i is true. Returns chosen prime implicants.
function minimize(minterms) {
    let cur = new Map(minterms.map(m => [m + '/0', { bits: m, dc: 0 }]));
    const primes = [];
    while (cur.size) {
        const list = [...cur.values()];
        const used = new Array(list.length).fill(false);
        const next = new Map();
        const groups = new Map();
        for (let i = 0; i < list.length; i++) {
            const t = list[i];
            let byPop = groups.get(t.dc);
            if (!byPop) { groups.set(t.dc, byPop = new Map()); }
            const pc = popcount(t.bits);
            let bucket = byPop.get(pc);
            if (!bucket) { byPop.set(pc, bucket = []); }
            bucket.push(i);
        }
        for (const byPop of groups.values()) {
            for (const [pc, bucketA] of byPop) {
                const bucketB = byPop.get(pc + 1);
                if (!bucketB) {continue;}
                for (const i of bucketA) {
                    const a = list[i];
                    for (const j of bucketB) {
                        const b = list[j];
                        const diff = a.bits ^ b.bits;
                        if ((diff & (diff - 1)) !== 0) {continue;} // must differ in exactly one bit
                        const t = { bits: a.bits & ~diff, dc: a.dc | diff };
                        next.set(t.bits + '/' + t.dc, t);
                        used[i] = used[j] = true;
                    }
                }
            }
        }
        list.forEach((t, i) => { if (!used[i]) {primes.push(t);} });
        cur = next;
    }
    const covers = (p, m) => (m & ~p.dc) === p.bits;
    const left = new Set(minterms);
    const chosen = [];
    for (const m of minterms) { // essential primes
        const ps = primes.filter(p => covers(p, m));
        if (ps.length === 1 && !chosen.includes(ps[0])) {chosen.push(ps[0]);}
    }
    for (const p of chosen) {for (const m of minterms) {if (covers(p, m)) {left.delete(m);}}}
    while (left.size) { // greedy cover for the rest
        let best = null, bestN = -1;
        for (const p of primes) {
            if (chosen.includes(p)) {continue;}
            let c = 0;
            for (const m of left) {if (covers(p, m)) {c++;}}
            if (c > bestN) { best = p; bestN = c; }
        }
        chosen.push(best);
        for (const m of [...left]) {if (covers(best, m)) {left.delete(m);}}
    }
    return chosen;
}

function implicantsToExpr(imps, vars) {
    if (!imps.length) {return FALSE;}
    const terms = imps.map(p => {
        const lits = [];
        vars.forEach((name, i) => {
            if ((p.dc >> i) & 1) {return;}
            const c = { type: 'cond', block: name };
            lits.push((p.bits >> i) & 1 ? c : { type: 'not', arg: c });
        });
        return { lits, first: vars.findIndex((_, i) => !((p.dc >> i) & 1)) };
    });
    if (terms.some(t => t.lits.length === 0)) {return TRUE;}
    terms.sort((a, b) => a.first - b.first);
    const ands = terms.map(t => (t.lits.length === 1 ? t.lits[0] : { type: 'and', args: t.lits }));
    return ands.length === 1 ? ands[0] : { type: 'or', args: ands };
}

/* ------------------------------------------------------------------ */
/* 4. Structuring                                                      */
/* ------------------------------------------------------------------ */

/*
 * targets: optional set of block addresses which are the destination of a jump
 * from outside of the graph (i.e. switch cases); they are never merged into the
 * condition of another block, where they cannot have a label.
 * maxCluster: the max conditional blocks merged into one expression (1: none).
 */
function buildAst(flowGraph, entry, targets = new Set(), maxCluster = MAX_CLUSTER) {
    const cfg = buildCfg(flowGraph, entry);
    const { info } = cfg;
    const { loops, innermost, ipdom, rpo } = analyse(cfg);
    const emitted = new Set();

    const block = n => ({ type: 'block', name: n, address: info.get(n).address, terminates: info.get(n).terminates, empty: info.get(n).empty });

    // jump to a block which is (or will be) somewhere else: the short returns are copied instead.
    const jumpTo = n => (info.get(n).duplicate ? block(n) : { type: 'goto', target: n });

    /*
     * Condition cluster: a single-entry group of conditional blocks that are
     * only reachable from inside the group (so they are evaluated with
     * short-circuit semantics). Returns every growth step as a snapshot.
     */
    function clusterSnapshots(start, loop) {
        const nodes = [start];
        const inSet = new Set(nodes);
        const snaps = [];
        const snap = () => {
            const exits = [];
            for (const m of nodes)
                {for (const s of info.get(m).succs)
                    {if (!inSet.has(s) && !exits.includes(s)) {exits.push(s);}}}
            snaps.push({ nodes: [...nodes], exits });
        };
        snap();
        while (nodes.length < maxCluster) {
            let added = null;
            search:
            for (const m of nodes) {
                for (const s of info.get(m).succs) {
                    const si = info.get(s);
                    if (inSet.has(s) || !si.cond || loops.has(s) || emitted.has(s) || targets.has(s)) {continue;}
                    if (innermost.get(s) !== loop) {continue;}
                    if (!si.preds.every(p => inSet.has(p))) {continue;}
                    added = s;
                    break search;
                }
            }
            if (!added) {break;}
            nodes.push(added);
            inSet.add(added);
            snap();
        }
        return snaps;
    }

    // For every assignment of the cluster's conditions, which exit is reached?
    // isLoop: jumping back to the first node is an exit too.
    function evalCluster(nodes, isLoop = false) {
        const idx = new Map(nodes.map((n, i) => [n, i]));
        const byExit = new Map();
        for (let mask = 0; mask < (1 << nodes.length); mask++) {
            let x = nodes[0], steps = 0;
            while (idx.has(x)) {
                if (steps++ > nodes.length) {return null;} // cycle inside the cluster
                const i = info.get(x);
                x = (mask >> idx.get(x)) & 1 ? i.t : i.f;
                if (isLoop && x === nodes[0]) {break;}
            }
            if (!byExit.has(x)) {byExit.set(x, []);}
            byExit.get(x).push(mask);
        }
        return byExit;
    }

    const exprFor = (snap, exit) => {
        const list = snap.byExit.get(exit) || [];
        if (snap.byExit.size === 2 && list.length > (1 << (snap.nodes.length - 1))) {
            const other = [...snap.byExit.keys()].find(k => k !== exit);
            return mkNot(implicantsToExpr(minimize(snap.byExit.get(other) || []), snap.nodes));
        }
        return implicantsToExpr(minimize(list), snap.nodes);
    };

    // largest cluster that has exactly two exits (and passes `accept`)
    function bestSnapshot(start, loop, accept) {
        const snaps = clusterSnapshots(start, loop);
        for (let k = snaps.length - 1; k >= 0; k--) {
            const s = snaps[k];
            if (s.exits.length !== 2 || (accept && !accept(s))) {continue;}
            const byExit = evalCluster(s.nodes);
            if (byExit) {return { ...s, byExit };}
        }
        return null;
    }

    function chooseFollow(L) {
        let best = null, bc = -1;
        for (const [e, c] of L.exits)
            {if (c > bc || (c === bc && rpo.get(e) < rpo.get(best))) { best = e; bc = c; }}
        return best;
    }

    /* ---- loops ---- */

    function containsContinue(stmts, header, insideNested) {
        return stmts.some(s => {
            if (s.type === 'continue') {return !insideNested;}
            if (s.type === 'goto') {return s.target === header;}
            if (s.type === 'if') {return containsContinue(s.then, header, insideNested) || containsContinue(s.else, header, insideNested);}
            if (s.type === 'while' || s.type === 'doWhile' || s.type === 'loop') {return containsContinue(s.body, header, true);}
            return false;
        });
    }

    function finishLoop(body, header) {
        // while(true){ if(c) break; rest }  ->  while(!c){ rest }
        if (body.length === 1 && body[0].type === 'if') {
            const s = body[0];
            if (s.then.length === 1 && s.then[0].type === 'break')
                {return { type: 'while', entry: header, cond: mkNot(s.cond), body: s.else };}
            if (s.else.length === 1 && s.else[0].type === 'break')
                {return { type: 'while', entry: header, cond: s.cond, body: s.then };}
        }
        // ...; if(c) continue; else break;  ->  do { ... } while(c)
        // (or with the last jump after the if)
        const end = body[body.length - 1];
        const trailing = end && (end.type === 'break' || end.type === 'continue') ? end : null;
        const last = body[body.length - (trailing ? 2 : 1)];
        const other = last && last.type === 'if' ? (trailing && !last.else.length ? [trailing] : trailing ? [] : last.else) : [];
        if (last && last.type === 'if' && last.then.length === 1 && other.length === 1) {
            const [a, b] = [last.then[0].type, other[0].type];
            const head = body.slice(0, trailing ? -2 : -1);
            if (!containsContinue(head, header, false)) {
                if (a === 'continue' && b === 'break') {return { type: 'doWhile', entry: header, test: last.entry, cond: last.cond, body: head };}
                if (a === 'break' && b === 'continue') {return { type: 'doWhile', entry: header, test: last.entry, cond: mkNot(last.cond), body: head };}
            }
        }
        // a continue at the end of the loop does nothing
        return { type: 'loop', entry: header, body: end && end.type === 'continue' ? body.slice(0, -1) : body };
    }

    // loop made only of conditions, with a single exit: while (cond);
    function waitLoop(L) {
        const H = L.header;
        if (!info.get(H).cond || L.exits.size !== 1) {return null;}
        const snap = clusterSnapshots(H, L).find(s => s.nodes.length === L.body.size);
        const byExit = snap && snap.exits.length === 1 ? evalCluster(snap.nodes, true) : null;
        if (!byExit) {return null;}
        snap.nodes.forEach(n => emitted.add(n));
        return { stmt: { type: 'while', entry: H, cond: exprFor({ nodes: snap.nodes, byExit }, H), body: [] }, follow: snap.exits[0] };
    }

    function structureLoop(L, loopStack, depth = 0) {
        const H = L.header;
        const wait = waitLoop(L);
        if (wait) {return wait;}

        // pre-test loop: header cluster has one exit inside the loop (body) and one outside (follow)
        const accept = s => s.exits.filter(e => L.body.has(e)).length === 1;
        const snap = info.get(H).cond ? bestSnapshot(H, L, accept) : null;
        if (snap) {
            const bodyEntry = snap.exits.find(e => L.body.has(e));
            const follow = snap.exits.find(e => !L.body.has(e));
            snap.nodes.forEach(n => emitted.add(n));
            const cond = exprFor(snap, bodyEntry);
            const body = seq(bodyEntry, H, [...loopStack, { header: H, follow, loop: L }], false, depth + 1);
            return { stmt: { type: 'while', entry: H, cond, body }, follow };
        }

        // otherwise: generic loop with explicit break/continue, then pattern-match do-while
        const follow = chooseFollow(L);
        const body = seq(H, null, [...loopStack, { header: H, follow, loop: L }], true, depth + 1);
        return { stmt: finishLoop(body, H), follow };
    }

    /* ---- conditionals ---- */

    const isJump = s => ['break', 'continue', 'goto', 'return'].includes(s.type) || (s.type === 'block' && s.terminates);
    const endsWithJump = list => list.length && isJump(list[list.length - 1]);

    const MAX_DEPTH = 48;

    function branchJump(target, loopStack) {
        if (target === null || target === undefined) {
            return { type: 'return' };
        }
        const top = loopStack.length - 1;
        for (let k = top; k >= 0; k--) {
            const d = loopStack[k];
            if (target === d.header) { return k === top ? { type: 'continue' } : { type: 'goto', target }; }
            if (target === d.follow) { return k === top ? { type: 'break' } : jumpTo(target); }
        }
        return jumpTo(target);
    }

    function structureIf(n, next, loopStack, depth) {
        const cur = loopStack[loopStack.length - 1];
        const snap = bestSnapshot(n, innermost.get(n), null);
        if (!snap) {
            // a block which jumps to itself within a larger loop: only one exit is left.
            emitted.add(n);
            const i = info.get(n);
            const then = seq(i.t, i.f, loopStack, false, depth + 1);
            return { stmt: { type: 'if', entry: n, cond: { type: 'cond', block: n }, then, else: [] }, after: i.f };
        }
        snap.nodes.forEach(x => emitted.add(x));

        // join point = immediate post-dominator, if it is usable as a "fall through" target
        let j = ipdom(n);
        if (j && snap.nodes.includes(j)) {j = null;}
        const isJumpTarget = x => loopStack.some(d => d.header === x || d.follow === x);
        const usable = j !== null && (j === next || (!isJumpTarget(j) && (!cur || cur.loop.body.has(j))));
        const fall = usable ? j : next;

        const [A, B] = snap.exits;
        const eA = exprFor(snap, A), eB = mkNot(eA);
        let thenExit, elseExit, cond;
        if (A === fall && B !== fall) { thenExit = B; elseExit = A; cond = eB; }
        else if (B === fall && A !== fall) { thenExit = A; elseExit = B; cond = eA; }
        else if (exprSize(eB) < exprSize(eA)) { thenExit = B; elseExit = A; cond = eB; }
        else { thenExit = A; elseExit = B; cond = eA; }

        // flatten `if (c) continue;` inside a loop instead of nesting the remainder of the loop body.
        if (!usable && cur && elseExit === cur.header && thenExit !== cur.header && fall === cur.header) {
            return { stmt: { type: 'if', entry: n, cond: mkNot(cond), then: [{ type: 'continue' }], else: [] }, after: thenExit };
        }
        // cap recursion depth on huge flat guard chains (e.g. thousands of sequential test-and-fail blocks).
        if (depth >= MAX_DEPTH) {
            if (elseExit === fall && thenExit !== fall) {
                return { stmt: { type: 'if', entry: n, cond: mkNot(cond), then: [branchJump(fall, loopStack)], else: [] }, after: thenExit };
            }
            if (thenExit !== fall && elseExit !== fall) {
                return { stmt: { type: 'if', entry: n, cond, then: [branchJump(thenExit, loopStack)], else: [] }, after: elseExit };
            }
        }

        let thenBody = seq(thenExit, fall, loopStack, false, depth + 1);
        if (!usable && endsWithJump(thenBody)) {
            return { stmt: { type: 'if', entry: n, cond, then: thenBody, else: [] }, after: elseExit };
        }
        let elseBody = seq(elseExit, fall, loopStack, false, depth + 1);
        if (!thenBody.length && elseBody.length) { [thenBody, elseBody] = [elseBody, thenBody]; cond = mkNot(cond); }
        return { stmt: { type: 'if', entry: n, cond, then: thenBody, else: elseBody }, after: usable ? j : null };
    }

    /* ---- sequences ---- */

    // `next` = the block control naturally falls into after this sequence (so no statement is emitted for it)
    function seq(n, next, loopStack, loopEntry, depth = 0) {
        const out = [];
        let first = true;
        while (n !== null && n !== undefined) {
            if (n === next) {break;}
            const skip = first && loopEntry; // the loop's own header, first time through
            first = false;

            if (!skip) {
                const top = loopStack.length - 1;
                let jumped = false;
                for (let k = top; k >= 0; k--) {
                    const d = loopStack[k];
                    if (n === d.header) { out.push(k === top ? { type: 'continue' } : { type: 'goto', target: n }); jumped = true; break; }
                    if (n === d.follow) { out.push(k === top ? { type: 'break' } : jumpTo(n)); jumped = true; break; }
                }
                if (jumped) {break;}
                if (emitted.has(n)) { out.push(jumpTo(n)); break; }
                const L = loops.get(n);
                if (L) {
                    const r = structureLoop(L, loopStack, depth);
                    out.push(r.stmt);
                    n = r.follow;
                    continue;
                }
            }

            const i = info.get(n);
            if (!i.cond) {
                emitted.add(n);
                out.push(block(n));
                if (i.succs.length) {
                    n = i.succs[0];
                    continue;
                }
                if ((loopStack.length || next !== null) && !i.terminates) {
                    out.push({ type: 'return' });
                }
                break;
            }
            const r = structureIf(n, next, loopStack, depth);
            out.push(r.stmt);
            if (r.after === null) {break;}
            n = r.after;
        }
        return out;
    }

    /* ---- cosmetic clean-up ---- */

    function normalize(stmts) {
        const out = [];
        for (const s of stmts) {
            if (s.type === 'if') {
                s.then = normalize(s.then);
                s.else = normalize(s.else);
                if (s.else.length && endsWithJump(s.then)) { // if(c){...break} else {rest} -> if(c){...break} rest
                    out.push({ type: 'if', entry: s.entry, cond: s.cond, then: s.then, else: [] });
                    out.push(...s.else);
                    continue;
                }
                if (s.then.length && endsWithJump(s.else) && !endsWithJump(s.then)) {
                    out.push({ type: 'if', entry: s.entry, cond: mkNot(s.cond), then: s.else, else: [] });
                    out.push(...s.then);
                    continue;
                }
            } else if (s.body) {
                s.body = normalize(s.body);
            }
            out.push(s);
        }
        return out;
    }

    // counts goto references per target (plus external targets) for O(1) isTarget checks.
    function countTargets(stmts, counts) {
        for (const s of stmts) {
            if (s.type === 'goto') {
                counts.set(s.target, (counts.get(s.target) || 0) + 1);
            } else {
                if (s.then) {countTargets(s.then, counts);}
                if (s.else) {countTargets(s.else, counts);}
                if (s.body) {countTargets(s.body, counts);}
            }
        }
    }

    // node where the statement begins, or null.
    const nodeOf = s => (s.type === 'block' ? s.name : s.entry !== undefined ? s.entry : null);

    // nodes reached from the position of the list without executing any code.
    function nodesAt(stmts, position, follow) {
        const nodes = [];
        for (let k = position; k < stmts.length; k++) {
            const node = nodeOf(stmts[k]);
            if (node !== null) {
                nodes.push(node);
            }
            if (stmts[k].type !== 'block' || !info.get(node).empty) {
                return nodes;
            }
        }
        return nodes.concat(follow);
    }

    /*
     * Removes the jumps to the statement which is executed anyway after them:
     *   if (c) { ...; goto X; } X: ...  -> if (c) { ... } X: ...
     *   if (c) { goto X; } rest; X: ... -> if (!c) { rest; } X: ...
     * `follow` = the nodes executed after the list (more than one when the first ones are empty).
     */
    function dropJumps(stmts, follow, gotoCounts) {
        const isTargeted = node => targets.has(node) || (gotoCounts.get(node) || 0) > 0;
        const dropGoto = target => gotoCounts.set(target, (gotoCounts.get(target) || 0) - 1);
        for (let k = stmts.length - 1; k >= 0; k--) {
            const s = stmts[k];
            const next = nodesAt(stmts, k + 1, follow);
            if (s.type === 'goto' && next.includes(s.target)) {
                dropGoto(s.target);
                stmts.splice(k, 1);
            } else if (s.type === 'if') {
                dropJumps(s.then, next, gotoCounts);
                dropJumps(s.else, next, gotoCounts);
                if (!s.else.length && s.then.length === 1 && s.then[0].type === 'goto') {
                    const target = s.then[0].target;
                    let end = stmts.findIndex((x, i) => i > k + 1 && nodeOf(x) === target);
                    end = end < 0 && follow.includes(target) ? stmts.length : end;
                    if (end > 0) {
                        dropGoto(target);
                        s.then = stmts.splice(k + 1, end - k - 1);
                        s.cond = mkNot(s.cond);
                        continue;
                    }
                }
                if (!s.then.length && s.else.length) {
                    [s.then, s.else, s.cond] = [s.else, s.then, mkNot(s.cond)];
                } else if (!s.then.length && !isTargeted(s.entry)) {
                    // both sides only went to the next statement
                    stmts.splice(k, 1);
                }
            } else if (s.body) {
                // the end of a loop goes back to its start
                dropJumps(s.body, [], gotoCounts);
            }
        }
    }

    const ast = normalize(seq(cfg.entry, null, [], false, 0));
    const gotoCounts = new Map();
    countTargets(ast, gotoCounts);
    dropJumps(ast, [], gotoCounts);
    return ast;
}

/* ------------------------------------------------------------------ */
/* 5. Pretty printer                                                   */
/* ------------------------------------------------------------------ */

const PREC = { or: 1, and: 2, not: 3, cond: 4, true: 4, false: 4 };

/*
 * The output is made of tokens (see tokens.js); hooks:
 *   cond(address)          -> tokens, the condition of a conditional block (true => jump)
 *   block(address, indent) -> array of lines (tokens), the statements of a block
 *   label(address)         -> tokens, the name used by goto
 *   notCond(address)       -> tokens, optional: the negated condition
 */
const DEFAULT_HOOKS = {
    cond: address => cat(tok(K.call, 'cond'), '(', tok(K.number, '0x' + address.toString(16)), ')'),
    block: (address, ind) => [cat(ind, tok(K.call, 'block_' + address.toString(16)), '();')],
    label: address => tok(K.label, 'block_' + address.toString(16)),
};

const kw = text => tok(K.keyword, text);

function exprToString(e, hooks = DEFAULT_HOOKS, parent = 0) {
    let s;
    switch (e.type) {
        case 'cond': s = hooks.cond(e.block); break;
        case 'true': s = kw('true'); break;
        case 'false': s = kw('false'); break;
        case 'not':
            if (e.arg.type === 'cond' && hooks.notCond) { s = hooks.notCond(e.arg.block); return parent > PREC.or ? cat('(', s, ')') : cat(s); }
            s = cat('!', exprToString(e.arg, hooks, PREC.not)); break;
        case 'and': s = join(e.args.map(a => exprToString(a, hooks, PREC.and)), ' && '); break;
        case 'or': s = join(e.args.map(a => exprToString(a, hooks, PREC.or)), ' || '); break;
    }
    return PREC[e.type] < parent ? cat('(', s, ')') : cat(s);
}

function printAst(stmts, hooks = DEFAULT_HOOKS, ind = '') {
    const lines = [];
    const expr = e => exprToString(e, hooks);
    const inner = ind + '    ';
    stmts.forEach((s) => {
        const lbl = s.entry !== undefined && hooks.stmtLabel ? hooks.stmtLabel(s.entry, ind) : null;
        if (lbl) {
            lines.push(lbl);
        }
        switch (s.type) {
            case 'block': lines.push(...hooks.block(s.name, ind)); break;
            case 'break': case 'continue': case 'return': lines.push(cat(ind, kw(s.type), ';')); break;
            case 'goto': lines.push(cat(ind, kw('goto'), ' ', hooks.label(s.target), ';')); break;
            case 'if': {
                // if (cond) { lines } else if (cond) { lines } ... else { other }
                const sides = [];
                let cur = s, other = [];
                for (; ;) {
                    const then = printAst(cur.then, hooks, inner);
                    const next = cur.else.length === 1 && cur.else[0].type === 'if' ? cur.else[0] : null;
                    if (then.length && next && !(hooks.hasLabel && hooks.hasLabel(next.entry))) {
                        sides.push({ cond: cur.cond, lines: then });
                        cur = next; continue;
                    }
                    other = printAst(cur.else, hooks, inner);
                    if (then.length) {
                        sides.push({ cond: cur.cond, lines: then });
                    } else if (other.length) {
                        // the blocks of a side can have nothing to print: only the other side is shown.
                        sides.push({ cond: mkNot(cur.cond), lines: other });
                        other = [];
                    }
                    break;
                }
                if (!sides.length) {
                    // nothing depends on the condition
                    if (lbl) {
                        lines.push(cat(lines.pop(), ' ;'));
                    }
                    break;
                }
                sides.forEach((side, i) => {
                    const head = i ? cat('} ', kw('else'), ' ', kw('if')) : kw('if');
                    lines.push(cat(ind, head, ' (', expr(side.cond), ') {'), ...side.lines);
                });
                if (other.length) { lines.push(cat(ind, '} ', kw('else'), ' {'), ...other); }
                lines.push(cat(ind, '}'));
                break;
            }
            case 'while': {
                const body = printAst(s.body, hooks, inner);
                if (!body.length) {
                    lines.push(cat(ind, kw('while'), ' (', expr(s.cond), ');'));
                    break;
                }
                lines.push(cat(ind, kw('while'), ' (', expr(s.cond), ') {'), ...body, cat(ind, '}'));
                break;
            }
            case 'doWhile': {
                lines.push(cat(ind, kw('do'), ' {'), ...printAst(s.body, hooks, inner));
                // the condition can be the target of a goto
                const label = hooks.stmtLabel ? hooks.stmtLabel(s.test, inner) : null;
                if (label) {
                    lines.push(cat(label, ' ;'));
                }
                lines.push(cat(ind, '} ', kw('while'), ' (', expr(s.cond), ');'));
                break;
            }
            case 'loop': {
                const body = printAst(s.body, hooks, inner);
                if (!body.length) {
                    lines.push(cat(ind, kw('while'), ' (', kw('true'), ');'));
                    break;
                }
                lines.push(cat(ind, kw('while'), ' (', kw('true'), ') {'), ...body, cat(ind, '}'));
                break;
            }
        }
    });
    return lines;
}

/* ------------------------------------------------------------------ */
/* 6. Verification: execute CFG and AST with identical branch oracle   */
/* ------------------------------------------------------------------ */

function hashBit(name, tick, salt) {
    let h = (2166136261 ^ salt) >>> 0;
    for (const ch of `${name}:${tick}`) { h ^= ch.charCodeAt(0); h = Math.imul(h, 16777619); }
    h ^= h >>> 13; h = Math.imul(h, 0x5bd1e995); h ^= h >>> 15;
    return (h & 1) === 1;
}

function simulateCfg(flowGraph, entry, salt, limit) {
    const cfg = buildCfg(flowGraph, entry);
    const trace = [];
    let n = cfg.entry, tick = 0, steps = 0;
    while (trace.length < limit && steps++ < 20000) {
        const i = cfg.info.get(n);
        if (!i.cond) {
            if (!i.empty) {trace.push(n); tick++;}
            if (!i.succs.length) {return { trace, done: true };}
            n = i.succs[0];
        } else {
            n = hashBit(n, tick, salt) ? i.t : i.f;
        }
    }
    return { trace, done: false };
}

function simulateAst(ast, salt, limit) {
    const trace = [];
    let tick = 0, steps = 0;
    const LIMIT = Symbol('limit');
    const ev = e => {
        if (steps++ > 20000) {throw LIMIT;}
        switch (e.type) {
            case 'cond': return hashBit(e.block, tick, salt);
            case 'true': return true;
            case 'false': return false;
            case 'not': return !ev(e.arg);
            case 'and': return e.args.every(ev);
            case 'or': return e.args.some(ev);
        }
    };
    const run = list => {
        for (const s of list) {
            if (steps++ > 20000) {throw LIMIT;}
            switch (s.type) {
                case 'block': if (!s.empty) {trace.push(s.name); tick++; if (trace.length >= limit) {throw LIMIT;}} if (s.terminates) {return 'return';} break;
                case 'break': return 'break';
                case 'continue': return 'continue';
                case 'return': return 'return';
                case 'goto': throw new Error('goto not simulated');
                case 'if': { const r = run(ev(s.cond) ? s.then : s.else); if (r) {return r;} break; }
                case 'while': while (ev(s.cond)) { const r = run(s.body); if (r === 'return') {return r;} if (r === 'break') {break;} } break;
                case 'doWhile': for (; ;) { const r = run(s.body); if (r === 'return') {return r;} if (r === 'break') {break;} if (!ev(s.cond)) {break;} } break;
                case 'loop': for (; ;) { const r = run(s.body); if (r === 'return') {return r;} if (r === 'break') {break;} } break;
            }
        }
        return null;
    };
    try { run(ast); } catch (e) { if (e !== LIMIT) {throw e;} return { trace, done: false }; }
    return { trace, done: true };
}

function verify(flowGraph, entry, ast, runs = 2000, limit = 80) {
    for (let salt = 0; salt < runs; salt++) {
        const a = simulateCfg(flowGraph, entry, salt, limit);
        const b = simulateAst(ast, salt, limit);
        const m = Math.min(a.trace.length, b.trace.length);
        let ok = a.done === b.done && a.trace.slice(0, m).every((x, i) => x === b.trace[i]);
        if (a.done && b.done) {ok = ok && a.trace.length === b.trace.length;}
        if (!ok) {return { ok: false, salt, cfg: a.trace, ast: b.trace };}
    }
    return { ok: true, runs };
}

export default { buildAst, printAst, exprToString, mkNot, verify };
