/* Import-free, CRT-free, position-independent x86 persistent worker dispatcher (see native_worker_dispatch.h).
 *
 * Team model: `workers` persistent Win32 threads sleep on one private auto-reset event each; optional bounded
 * pre-park polling and barrier spinning are disabled when their config budgets are zero. A
 * dispatch publishes {body, ctx, chunks}, resets the atomic claim counter, signals min(workers, chunks-1)
 * events and then claims chunks itself.  Every participant claims the next unclaimed chunk with one
 * interlocked increment, so each index in [0, chunks) runs exactly once.  The barrier is a counter holding one
 * token for the dispatching thread plus one per woken worker; a worker releases its token only after it
 * stopped claiming, and the dispatching thread returns only when the counter is zero, so no worker can still
 * be inside the job (or read stale job fields) when the next dispatch re-publishes it.  Interlocked operations
 * are full barriers, so every body store is visible to the caller after the barrier.
 *
 * No heap, no globals, no string/jump-table data, no CRT calls (zeroing uses __stosd): the .text section is
 * copied verbatim into the game.  Every Win32 function arrives through the init table.
 *
 * Build (x86 MSVC; CMake target kntwr_worker_dispatch, flags recorded in the top-level CMakeLists.txt):
 *   cl /nologo /c /TC /O2 /GS- /Gy /Zl /W4 native_worker_dispatch.c
 *   standalone payload DLL: CMake target kntwr_payload_worker_dispatch (/DLL /NOENTRY /NODEFAULTLIB /MACHINE:X86 /OPT:REF)
 */
#include <intrin.h>
#include <xmmintrin.h>
#include "native_worker_dispatch.h"

#pragma intrinsic(__stosd)
#pragma intrinsic(__rdtsc)
#pragma intrinsic(_ReadWriteBarrier)

#define NTW_INFINITE 0xFFFFFFFFu
#define NTW_WAIT_OBJECT_0 0u
#define NTW_WAIT_TIMEOUT 258u
#define NTW_STACK_SIZE_PARAM_IS_A_RESERVATION 0x00010000u

typedef ntw_u32(__stdcall* ntw_fn_create_event)(ntw_u32 attrs, ntw_u32 manual, ntw_u32 initial, ntw_u32 name);
typedef ntw_u32(__stdcall* ntw_fn_handle)(ntw_u32 handle);
typedef ntw_u32(__stdcall* ntw_fn_wait)(ntw_u32 handle, ntw_u32 ms);
typedef ntw_u32(__stdcall* ntw_fn_create_thread)(ntw_u32 attrs, ntw_u32 stack, ntw_u32 start, ntw_u32 param,
                                                 ntw_u32 flags, ntw_u32 id);
typedef void(__fastcall* ntw_fn_body)(void* ctx, ntw_u32 chunk);
typedef ntw_u32(__stdcall* ntw_fn_thread_init)(ntw_u32 context, ntw_u32 worker_index);

#define LONGP(x) ((volatile long*)&(x))
#define RD(x) (*(volatile ntw_u32*)&(x))
#define AINC(x) ((ntw_u32)_InterlockedIncrement(LONGP(x)))
#define ADEC(x) ((ntw_u32)_InterlockedDecrement(LONGP(x)))
#define AXCHG(x, v) ((ntw_u32)_InterlockedExchange(LONGP(x), (long)(v)))
#define ACAS(x, nv, cmp) ((ntw_u32)_InterlockedCompareExchange(LONGP(x), (long)(nv), (long)(cmp)))

/* Exactly one optional measurement branch per chunk, with no timestamps on the disabled path. */
static __forceinline void ntw_body(ntw_fn_body fn, void* ctx, ntw_u32 i, ntw_pool* p, ntw_u32 lane,
                                  ntw_u32* count, ntw_u64* sum, ntw_u64* maximum)
{
    if (p->census_enabled != 0u) {
        ntw_u64 start;
        ntw_u64 elapsed;
        if (p->observe) p->observe(p->observation, lane, NTW_POOL_CHUNK_BEGIN, i);
        _ReadWriteBarrier();
        start = __rdtsc();
        _ReadWriteBarrier();
        fn(ctx, i);
        _ReadWriteBarrier();
        elapsed = __rdtsc() - start;
        _ReadWriteBarrier();
        if (p->observe) p->observe(p->observation, lane, NTW_POOL_CHUNK_END, i);
        ++*count;
        *sum += elapsed;
        if (elapsed > *maximum) {
            *maximum = elapsed;
        }
    } else {
        fn(ctx, i);
    }
}

/* Claim and run chunks until none is left; returns how many this thread ran. */
static ntw_u32 ntw_run(ntw_pool* p, ntw_u32 lane, ntw_u32* count, ntw_u64* sum, ntw_u64* maximum)
{
    ntw_fn_body fn = (ntw_fn_body)RD(p->body);
    void* ctx = (void*)RD(p->ctx);
    ntw_u32 chunks = RD(p->chunks);
    ntw_u32 n = 0;
    ntw_u32 i;

    if (p->observe) p->observe(p->observation, lane, NTW_POOL_ENTER, 0u);
    if (lane == 0u && p->observe_owner && !p->census_enabled && p->observe) {
        while ((i = AINC(p->next) - 1u) < chunks) {
            p->observe(p->observation, lane, NTW_POOL_CHUNK_BEGIN, i);
            fn(ctx, i);
            p->observe(p->observation, lane, NTW_POOL_CHUNK_END, i);
            ++n;
        }
    } else for (;;) {
        i = AINC(p->next) - 1u;
        if (i >= chunks) {
            break;
        }
        ntw_body(fn, ctx, i, p, lane, count, sum, maximum);
        ++n;
    }
    if (p->observe) p->observe(p->observation, lane, NTW_POOL_LEAVE, n);
    return n;
}

/* Persistent worker.  Parameter = the worker's own slot inside the pool storage. */
ntw_u32 __stdcall ntw_pool_worker_start(void* param)
{
    ntw_pool_slot* s = (ntw_pool_slot*)param;
    ntw_pool* p = (ntw_pool*)s->pool;
    ntw_u32 result = 0u;

    if (p->thread_init != 0u) {
        result = ((ntw_fn_thread_init)p->thread_init)(p->thread_init_context, s->index);
    }
    s->init_result = result;
    if (result != 0u) {
        AINC(p->init_failed);
    }
    AINC(p->init_completed);
    if (ADEC(p->outstanding) == 0u) {
        ((ntw_fn_handle)p->api.set_event)(p->done);
    }
    if (result != 0u) {
        return 0u; /* startup failed normally; init joins us and preserves the callback result */
    }

    for (;;) {
        result = NTW_WAIT_TIMEOUT;
        if (p->spin_worker_polls != 0u) {
            ntw_u32 n;
            for (n = 0u; n < p->spin_worker_polls; ++n) {
                ntw_u32 pause;
                result = ((ntw_fn_wait)p->api.wait_single)(s->wake, 0u);
                if (result != NTW_WAIT_TIMEOUT) {
                    break; /* success consumed the event; an error uses the original wait path */
                }
                if (n + 1u < p->spin_worker_polls) {
                    for (pause = 0u; pause < 64u; ++pause) {
                        _mm_pause();
                    }
                }
            }
            if (result == NTW_WAIT_OBJECT_0) {
                AINC(p->st_worker_poll_hits);
            } else {
                AINC(p->st_worker_poll_fallbacks);
            }
        }
        if (result != NTW_WAIT_OBJECT_0 &&
            ((ntw_fn_wait)p->api.wait_single)(s->wake, NTW_INFINITE) != NTW_WAIT_OBJECT_0) {
            AXCHG(s->dead, 1u); /* unwaitable handle: leave; dispatch stops waking this slot */
            return 1u;
        }
        if (RD(p->stop) != 0) {
            return 0u;
        }
        s->chunks += ntw_run(p, s->index + 1u, &s->dispatch_chunk_count, &s->dispatch_chunk_sum, &s->dispatch_chunk_max);
        s->wakes++;
        /* A late signal can overlap the next dispatch. Only this persistent
         * worker owns its marker; never access the old callback after ADEC. */
        if (p->observe_owner) RD(s->releasing) = 1u;
        if (ADEC(p->outstanding) == 0u) {
            ((ntw_fn_handle)p->api.set_event)(p->done); /* last token: release the dispatching thread */
        }
        if (p->observe_owner) RD(s->releasing) = 0u;
    }
}

/* Join and release everything init created (range slots[0..created)), retaining enabled census rows
 * and optionally startup diagnostics. No storage is cleared until every worker is joined.
 * Returns 0 on success; nonzero (nothing closed for the unjoinable thread) when a join wait failed. */
static ntw_u32 ntw_teardown(ntw_pool* p, ntw_u32 preserve_init)
{
    ntw_fn_handle set_event = (ntw_fn_handle)p->api.set_event;
    ntw_fn_handle close_handle = (ntw_fn_handle)p->api.close_handle;
    ntw_fn_wait wait = (ntw_fn_wait)p->api.wait_single;
    ntw_u32 created = p->created;
    ntw_u32 bad = 0u;
    ntw_u32 i;

    AXCHG(p->stop, 1u);
    for (i = 0; i < created; ++i) {
        if (p->slots[i].thread != 0u) {
            set_event(p->slots[i].wake);
        }
    }
    for (i = 0; i < created; ++i) {
        if (p->slots[i].thread != 0u) {
            if (wait(p->slots[i].thread, NTW_INFINITE) == NTW_WAIT_OBJECT_0) {
                close_handle(p->slots[i].thread);
                p->slots[i].thread = 0u;
            } else {
                bad = 1u;
            }
        }
    }
    if (bad != 0u) {
        return 1u;
    }
    for (i = 0; i < created; ++i) {
        if (p->slots[i].wake != 0u) {
            close_handle(p->slots[i].wake);
        }
    }
    if (p->done != 0u) {
        close_handle(p->done);
    }
    if (preserve_init != 0u || p->census_enabled != 0u) {
        ntw_u32 completed = preserve_init != 0u ? p->init_completed : 0u;
        ntw_u32 failed = preserve_init != 0u ? p->init_failed : 0u;
        __stosd((unsigned long*)p, 0ul, offsetof(ntw_pool, slots) / 4u);
        p->init_completed = completed;
        p->init_failed = failed;
        for (i = 0; i < NTW_POOL_MAX_WORKERS; ++i) {
            ntw_u32 result = preserve_init != 0u ? p->slots[i].init_result : 0u;
            __stosd((unsigned long*)&p->slots[i], 0ul, sizeof(ntw_pool_slot) / 4u);
            p->slots[i].init_result = result;
        }
        __stosd((unsigned long*)p->pad5, 0ul, sizeof(p->pad5) / 4u);
    } else {
        __stosd((unsigned long*)p, 0ul, NTW_POOL_BYTES / 4u);
    }
    return 0u;
}

ntw_u32 __stdcall ntw_pool_init(ntw_pool* pool, const ntw_pool_config* cfg)
{
    ntw_fn_create_event create_event;
    ntw_fn_create_thread create_thread;
    ntw_u32 i;
    ntw_u32 err;

    if (pool == 0 || cfg == 0) {
        return NTW_POOL_E_ARG;
    }
    if (((ntw_u32)pool & (NTW_POOL_ALIGN - 1u)) != 0u) {
        return NTW_POOL_E_ALIGN;
    }
    if (cfg->abi != NTW_POOL_ABI || cfg->workers > NTW_POOL_MAX_WORKERS || cfg->api.create_event == 0u ||
        cfg->api.close_handle == 0u || cfg->api.set_event == 0u || cfg->api.wait_single == 0u ||
        cfg->api.create_thread == 0u || cfg->api.worker_entry == 0u) {
        return NTW_POOL_E_ARG;
    }
    if (ACAS(pool->state, NTW_POOL_S_INIT, NTW_POOL_S_UNINIT) != NTW_POOL_S_UNINIT) {
        return NTW_POOL_E_STATE;
    }
    /* The state word was claimed; a never-initialised or shut-down pool may carry statistics bumped by
     * serial fallbacks, so start every other word from zero (workers, created and stop included). */
    __stosd((unsigned long*)pool + 1, 0ul, NTW_POOL_BYTES / 4u - 1u);
    pool->abi = NTW_POOL_ABI;
    pool->stack_bytes = cfg->stack_bytes;
    pool->api.create_event = cfg->api.create_event;
    pool->api.close_handle = cfg->api.close_handle;
    pool->api.set_event = cfg->api.set_event;
    pool->api.wait_single = cfg->api.wait_single;
    pool->api.create_thread = cfg->api.create_thread;
    pool->api.worker_entry = cfg->api.worker_entry;
    pool->thread_init = cfg->thread_init;
    pool->thread_init_context = cfg->thread_init_context;
    pool->spin_barrier = cfg->spin_barrier;
    pool->spin_worker_polls = cfg->spin_worker_polls;
    pool->census_enabled = cfg->census_enabled != 0u;
    create_event = (ntw_fn_create_event)pool->api.create_event;
    create_thread = (ntw_fn_create_thread)pool->api.create_thread;

    pool->done = create_event(0u, 0u, 0u, 0u);
    if (pool->done == 0u) {
        err = NTW_POOL_E_EVENT;
        goto fail;
    }
    AXCHG(pool->outstanding, 1u); /* startup token: workers cannot finish the barrier while we create */
    for (i = 0; i < cfg->workers; ++i) {
        ntw_pool_slot* s = &pool->slots[i];

        pool->created = i + 1u;
        s->pool = (ntw_u32)pool;
        s->index = i;
        s->wake = create_event(0u, 0u, 0u, 0u);
        if (s->wake == 0u) {
            err = NTW_POOL_E_EVENT;
            goto fail;
        }
        AINC(pool->outstanding);
        s->thread = create_thread(0u, pool->stack_bytes, pool->api.worker_entry, (ntw_u32)s,
                                  pool->stack_bytes != 0u ? NTW_STACK_SIZE_PARAM_IS_A_RESERVATION : 0u, 0u);
        if (s->thread == 0u) {
            ADEC(pool->outstanding); /* no worker exists to release this startup token */
            err = NTW_POOL_E_THREAD;
            goto fail;
        }
    }
    ADEC(pool->outstanding); /* release init's startup token */
    while (RD(pool->outstanding) != 0u) {
        if (((ntw_fn_wait)pool->api.wait_single)(pool->done, NTW_INFINITE) != NTW_WAIT_OBJECT_0) {
            err = NTW_POOL_E_JOIN;
            goto fail;
        }
    }
    if (pool->init_failed != 0u) {
        err = NTW_POOL_E_INIT;
        goto fail;
    }
    pool->workers = cfg->workers;
    AXCHG(pool->state, NTW_POOL_S_READY); /* publish */
    return NTW_POOL_OK;

fail:
    if (ntw_teardown(pool, pool->thread_init != 0u) != 0u) {
        AXCHG(pool->state, NTW_POOL_S_BROKEN);
        return NTW_POOL_E_JOIN;
    }
    return err;
}

ntw_u32 __stdcall ntw_pool_shutdown(ntw_pool* pool)
{
    ntw_u32 prev;
    ntw_u32 retry = 0u;

    if (pool == 0) {
        return NTW_POOL_E_ARG;
    }
    prev = ACAS(pool->state, NTW_POOL_S_STOPPING, NTW_POOL_S_READY);
    if (prev == NTW_POOL_S_BUSY) {
        return NTW_POOL_E_BUSY;
    }
    if (prev == NTW_POOL_S_BROKEN) { /* retry a teardown that could not join every worker */
        prev = ACAS(pool->state, NTW_POOL_S_STOPPING, NTW_POOL_S_BROKEN);
        retry = 1u;
    }
    if (prev != NTW_POOL_S_READY && !(retry != 0u && prev == NTW_POOL_S_BROKEN)) {
        return NTW_POOL_E_STATE;
    }
    if (ntw_teardown(pool, retry != 0u && pool->thread_init != 0u) != 0u) {
        AXCHG(pool->state, NTW_POOL_S_BROKEN);
        return NTW_POOL_E_JOIN;
    }
    return NTW_POOL_OK;
}

/* Only the dispatch owner writes rows, after every worker has published its totals at the barrier.
 * Epoch stores plus compiler barriers let an external reader retry torn 64-bit x86 snapshots. */
static void ntw_census(ntw_pool* p, ntw_u32 body, ntw_u32 chunks, ntw_u64 wall,
                       ntw_u64 chunk_sum, ntw_u64 chunk_max)
{
    ntw_u32 i;
    ntw_pool_census_row* row = &p->census_rows[NTW_POOL_CENSUS_KEYED_ROWS];
    ++p->census_epoch;
    _ReadWriteBarrier();
    for (i = 0u; i < NTW_POOL_CENSUS_KEYED_ROWS; ++i) {
        if (p->census_rows[i].body == body || p->census_rows[i].dispatches == 0u) {
            row = &p->census_rows[i];
            break;
        }
    }
    if (row->dispatches == 0u) {
        ++p->census_row_count;
        row->body = i < NTW_POOL_CENSUS_KEYED_ROWS ? body : 0u;
        row->min_chunks = chunks;
    }
    ++row->dispatches;
    row->chunks += chunks;
    row->wall_sum += wall;
    if (wall > row->wall_max) {
        row->wall_max = wall;
    }
    row->chunk_sum += chunk_sum;
    row->straggler_sum += chunk_max;
    if (chunk_max > row->straggler_max) {
        row->straggler_max = chunk_max;
    }
    if (chunks < row->min_chunks) {
        row->min_chunks = chunks;
    }
    if (chunks > row->max_chunks) {
        row->max_chunks = chunks;
    }
    _ReadWriteBarrier();
    ++p->census_epoch;
}

/* One scheduling implementation for measured and unmeasured owning dispatches. */
static void ntw_dispatch_owned(ntw_pool* pool, ntw_u32 first, ntw_u32 body, ntw_u32 chunks, void* ctx,
                               ntw_u64* main_sum, ntw_u64* main_max)
{
    ntw_fn_body fn = (ntw_fn_body)body;
    ntw_u32 i;
    ntw_u32 k;
    ntw_u32 woken = 0u;
    ntw_u32 main_count = 0u;
    pool->st_calls++;
    k = chunks - first - 1u;
    if (k > pool->workers) {
        k = pool->workers;
    }
    if (k == 0u) {
        pool->st_serial++;
        if (pool->observe) pool->observe(pool->observation, 0u, NTW_POOL_ENTER, 0u);
        for (i = first; i < chunks; ++i) {
            ntw_body(fn, ctx, i, pool, 0u, &main_count, main_sum, main_max);
        }
        if (pool->observe) pool->observe(pool->observation, 0u, NTW_POOL_LEAVE, chunks - first);
        pool->st_main_chunks += chunks - first;
    } else {
        pool->ctx = (ntw_u32)ctx;
        pool->chunks = chunks;
        AXCHG(pool->next, first);
        AXCHG(pool->outstanding, 1u); /* dispatching thread's token */
        for (i = 0; i < pool->workers && woken < k; ++i) {
            ntw_pool_slot* s = &pool->slots[i];

            if (RD(s->dead) != 0u) {
                continue;
            }
            AINC(pool->outstanding); /* before the wake: a fast worker may release it at once */
            if (((ntw_fn_handle)pool->api.set_event)(s->wake) != 0u) {
                ++woken;
            } else {
                ADEC(pool->outstanding);
                pool->st_wake_fail++;
            }
        }
        pool->st_woken += woken;
        pool->st_team++;
        pool->st_main_chunks += ntw_run(pool, 0u, &main_count, main_sum, main_max);
        if (ADEC(pool->outstanding) != 0u) {
            /* Barrier.  Re-test after every wake: a late SetEvent of an earlier dispatch may leave the
             * event signalled, the counter is the truth. */
            if (pool->spin_barrier != 0u) {
                ntw_u32 n = 0u;
                pool->st_barrier_spins_entered++;
                while (RD(pool->outstanding) != 0u && ++n < pool->spin_barrier) {
                    _mm_pause();
                }
                if (RD(pool->outstanding) == 0u) {
                    pool->st_barrier_spin_hits++;
                }
            }
            while (RD(pool->outstanding) != 0u) {
                if (pool->observe_owner && pool->observe)
                    pool->observe(pool->observation, 0u, NTW_POOL_WAIT_BEGIN, 0u);
                ((ntw_fn_wait)pool->api.wait_single)(pool->done, NTW_INFINITE);
                if (pool->observe_owner && pool->observe)
                    pool->observe(pool->observation, 0u, NTW_POOL_WAIT_END, 0u);
            }
        }
    }
}

/* Called only after READY -> BUSY ownership. Both public entries share exactly
 * the same jobs, barrier, and optional census; refusal never reaches this body. */
static void ntw_dispatch_acquired(ntw_pool* pool, ntw_u32 first, ntw_u32 body, ntw_u32 chunks, void* ctx)
{
    ntw_u32 i;
    pool->body = body;
    _ReadWriteBarrier();
    RD(pool->holder_thread) = __readfsdword(0x24); /* Win32 TEB.ClientId.UniqueThread */
    if (pool->observe) pool->observe(pool->observation, 0u, NTW_POOL_BEGIN, chunks - first);
    /* One census branch per owning dispatch. Disabled dispatches initialize no timing totals and
     * touch neither timestamps nor census storage; the chunk path has its own single opt-in branch. */
    if (pool->census_enabled != 0u) {
        ntw_u64 main_sum = 0u;
        ntw_u64 main_max = 0u;
        ntw_u64 wall_start;
        ntw_u64 wall;
        _ReadWriteBarrier();
        wall_start = __rdtsc();
        _ReadWriteBarrier();
        for (i = 0u; i < pool->workers; ++i) {
            pool->slots[i].dispatch_chunk_count = 0u;
            pool->slots[i].dispatch_chunk_sum = 0u;
            pool->slots[i].dispatch_chunk_max = 0u;
        }
        ntw_dispatch_owned(pool, first, body, chunks, ctx, &main_sum, &main_max);
        _ReadWriteBarrier();
        wall = __rdtsc() - wall_start;
        _ReadWriteBarrier();
        for (i = 0u; i < pool->workers; ++i) {
            main_sum += pool->slots[i].dispatch_chunk_sum;
            if (pool->slots[i].dispatch_chunk_max > main_max) {
                main_max = pool->slots[i].dispatch_chunk_max;
            }
        }
        ntw_census(pool, body, chunks - first, wall, main_sum, main_max);
    } else {
        ntw_dispatch_owned(pool, first, body, chunks, ctx, 0, 0);
    }
    if (pool->observe) pool->observe(pool->observation, 0u, NTW_POOL_JOIN, body);
    RD(pool->holder_thread) = 0u;
    AXCHG(pool->state, NTW_POOL_S_READY);
}

/* Recheck only at useful chunk boundaries, never spin on a possibly nested owner. The
 * prefix is complete before publishing [first,chunks), with the original indices and ctx. */
static void ntw_busy(ntw_pool* pool, ntw_u32 body, ntw_u32 chunks, void* ctx, ntw_u32 strict)
{
    ntw_pool_busy event;
    ntw_pool_busy_fn observe = (ntw_pool_busy_fn)pool->busy_observer;
    ntw_u32 first = 0u;
    if (observe) {
        event.caller = body;
        event.holder_thread = RD(pool->holder_thread);
        event.holder = RD(pool->body);
        /* A handoff racing the snapshot is unknown, not the previous job. */
        if (event.holder_thread == 0u || event.holder_thread != RD(pool->holder_thread)) {
            event.holder = event.holder_thread = 0u;
        }
        event.chunks = chunks;
        event.strict = strict;
        event.inline_chunks = event.acquired = 0u;
        observe(&event, 0u);
    }
    if (!strict) {
        do {
            ((ntw_fn_body)body)(ctx, first++);
            if (first == chunks) break;
        } while (pool->no_rejoin || RD(pool->state) != NTW_POOL_S_READY ||
                 ACAS(pool->state, NTW_POOL_S_BUSY, NTW_POOL_S_READY) != NTW_POOL_S_READY);
        if (first == chunks) AINC(pool->st_inline);
    }
    if (observe) {
        event.inline_chunks = first;
        event.acquired = !strict && first < chunks;
        observe(&event, 1u);
    }
    if (!strict && first < chunks) ntw_dispatch_acquired(pool, first, body, chunks, ctx);
}

ntw_u32 __stdcall ntw_pool_try_dispatch(ntw_u32 user, ntw_u32 body, ntw_u32 chunks, void* ctx)
{
    ntw_pool* pool = (ntw_pool*)user;
    ntw_u32 state;
    ntw_u32 csr;
    unsigned short cw;
    if (chunks == 0u) return NTW_POOL_OK;
    if (pool == 0 || body == 0u || chunks > NTW_POOL_MAX_CHUNKS ||
        (user & (NTW_POOL_ALIGN - 1u)) != 0u) return NTW_POOL_E_ARG;
    state = ACAS(pool->state, NTW_POOL_S_BUSY, NTW_POOL_S_READY);
    if (state != NTW_POOL_S_READY) {
        if (state == NTW_POOL_S_BUSY && pool->busy_observer) ntw_busy(pool, body, chunks, ctx, 1u);
        return state == NTW_POOL_S_BUSY ? NTW_POOL_E_BUSY : NTW_POOL_E_STATE;
    }
    csr = (ntw_u32)_mm_getcsr();
    __asm fnstcw cw
    ntw_dispatch_acquired(pool, 0u, body, chunks, ctx);
    __asm fldcw cw
    _mm_setcsr(csr);
    return NTW_POOL_OK;
}

/* stdcall void dispatch(user, body, chunks, ctx): user = ntw_pool*, body = fastcall void(void* ctx, u32 chunk). */
void __stdcall ntw_pool_dispatch(ntw_u32 user, ntw_u32 body, ntw_u32 chunks, void* ctx)
{
    ntw_pool* pool = (ntw_pool*)user;
    ntw_fn_body fn = (ntw_fn_body)body;
    ntw_u32 i;
    ntw_u32 state;
    ntw_u32 csr;
    unsigned short cw;

    if (chunks == 0u) {
        return;
    }
    csr = (ntw_u32)_mm_getcsr();
    __asm fnstcw cw
    state = pool && chunks <= NTW_POOL_MAX_CHUNKS ?
        ACAS(pool->state, NTW_POOL_S_BUSY, NTW_POOL_S_READY) : NTW_POOL_S_UNINIT;
    if (state == NTW_POOL_S_READY) {
        ntw_dispatch_acquired(pool, 0u, body, chunks, ctx);
    } else if (state == NTW_POOL_S_BUSY) {
        ntw_busy(pool, body, chunks, ctx, 0u);
    } else {
        if (pool != 0) {
            AINC(pool->st_inline);
        }
        for (i = 0; i < chunks; ++i) {
            fn(ctx, i);
        }
    }
    __asm fldcw cw
    _mm_setcsr(csr);
}

/* Exported data contract: abi, pool bytes, pool alignment, max workers, config bytes, max chunks, ready state, 0. */
const ntw_u32 ntw_pool_contract[NTW_POOL_CONTRACT_WORDS] = {
    NTW_POOL_ABI, NTW_POOL_BYTES, NTW_POOL_ALIGN, NTW_POOL_MAX_WORKERS,
    NTW_POOL_CONFIG_BYTES, NTW_POOL_MAX_CHUNKS, NTW_POOL_S_READY, 0u};
