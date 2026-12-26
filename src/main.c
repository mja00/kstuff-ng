
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <ps5/payload.h>
#include <ps5/klog.h>

#include "../include/r0gdb-bootstrap.h"
#include "fpkg/fpkg_manager.h"
#include "shellui_patch.h"
#if KSTUFF_KELF_NO_TF
#include <ps5/kernel.h>
#include "uelf/shared_area.h"
#include "krw_lock.h"

/* The kernel R/W primitive is not thread-safe; unserialized status reads raced the FPKG install's own copies and returned its bytes. */
static int status_copyout(uint64_t kaddr, void* dst, size_t len)
{
    kstuff_krw_lock();
    int rc = kernel_copyout(kaddr, dst, len);
    kstuff_krw_unlock();
    return rc;
}
#if KSTUFF_FSELF_P3
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>
#include "diag.h"
#endif
extern uint64_t kstuff_shared_area_kernel;
#endif

#if KSTUFF_FSELF_P3
/* klog_printf from this process blocks while a game is in the foreground, so the relay loop only queues lines.
   A klog thread and a file thread each drain their own queue; a panic still leaves the synced file. */
struct p3_queue
{
    char buf[16384];
    size_t len;
    uint64_t dropped;
    uint64_t drained;
    pthread_mutex_t lock;
};
static struct p3_queue s_p3_klog = { .lock = PTHREAD_MUTEX_INITIALIZER };
static struct p3_queue s_p3_file = { .lock = PTHREAD_MUTEX_INITIALIZER };

static void p3_queue_put(struct p3_queue* q, const char* s, size_t n)
{
    // trylock: a consumer descheduled mid-take must never stall the relay loop.
    if(pthread_mutex_trylock(&q->lock))
    {
        __atomic_add_fetch(&q->dropped, 1, __ATOMIC_RELAXED);
        return;
    }
    if(q->len + n <= sizeof(q->buf))
    {
        memcpy(q->buf + q->len, s, n);
        q->len += n;
    }
    else
        __atomic_add_fetch(&q->dropped, 1, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&q->lock);
}

static size_t p3_queue_take(struct p3_queue* q, char* out)
{
    pthread_mutex_lock(&q->lock);
    size_t len = q->len;
    memcpy(out, q->buf, len);
    q->len = 0;
    pthread_mutex_unlock(&q->lock);
    return len;
}

static uint64_t p3_now_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

/* The relay loop stalls while a game is in the foreground; the writer's own heartbeat reports which step it is stuck in. */
enum { P3_ST_TOP, P3_ST_PROBE, P3_ST_P2, P3_ST_SCOPES, P3_ST_P3COPY, P3_ST_DRAIN, P3_ST_GETPPID, P3_ST_SLEEP, P3_ST_COUNT };
static const char* const s_p3_stage_names[P3_ST_COUNT] = {
    "top", "probe", "p2", "scopes", "p3copy", "drain", "getppid", "sleep" };
static volatile int s_p3_stage;
static volatile uint64_t s_p3_stage_ms;
static volatile uint64_t s_p3_iter;
static volatile uint64_t s_p3_klog_busy_since;
#define P3_STAGE(s) do { s_p3_stage = (s); s_p3_stage_ms = p3_now_ms(); } while(0)

static void p3_relay(const char* fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if(n <= 0)
        return;
    if((size_t)n >= sizeof(line))
        n = sizeof(line) - 1;
    p3_queue_put(&s_p3_klog, line, (size_t)n);
    uint64_t ms = p3_now_ms();
    char stamped[sizeof(line) + 32];
    int m = snprintf(stamped, sizeof(stamped), "%lu.%03lu %s",
                     (unsigned long)(ms / 1000), (unsigned long)(ms % 1000), line);
    if(m > 0)
        p3_queue_put(&s_p3_file, stamped, (size_t)m < sizeof(stamped) ? (size_t)m : sizeof(stamped) - 1);
}

static void* p3_klog_thread(void* arg)
{
    (void)arg;
    static char batch[sizeof(s_p3_klog.buf)];
    char one[600];
    for(;;)
    {
        usleep(20000);
        size_t len = p3_queue_take(&s_p3_klog, batch);
        // One klog_printf per line: the SDK formats into a bounded buffer.
        for(size_t i = 0; i < len;)
        {
            const char* nl = memchr(batch + i, '\n', len - i);
            size_t end = nl ? (size_t)(nl - batch) + 1 : len;
            size_t n = end - i < sizeof(one) - 1 ? end - i : sizeof(one) - 1;
            memcpy(one, batch + i, n);
            one[n] = 0;
            s_p3_klog_busy_since = p3_now_ms();
            klog_printf("%s", one);
            s_p3_klog_busy_since = 0;
            __atomic_add_fetch(&s_p3_klog.drained, 1, __ATOMIC_RELAXED);
            i = end;
        }
    }
    return 0;
}

static void* p3_writer(void* arg)
{
    (void)arg;
    static char batch[sizeof(s_p3_file.buf)];
    int fd = -1;
    uint64_t last_hb = 0;
    for(;;)
    {
        usleep(100000);
        uint64_t now = p3_now_ms();
        if(now - last_hb >= 2000)
        {
            // Bypasses the relay so it keeps beating while the relay loop is stuck.
            last_hb = now;
            int st = s_p3_stage;
            uint64_t busy = s_p3_klog_busy_since;
            char hb[256];
            int m = snprintf(hb, sizeof(hb),
                "%lu.%03lu kstuff-ng: DIAG P3 writer hb stage=%s for_ms=%lu iter=%lu klog_busy_ms=%lu\n",
                (unsigned long)(now / 1000), (unsigned long)(now % 1000),
                st >= 0 && st < P3_ST_COUNT ? s_p3_stage_names[st] : "?",
                (unsigned long)(now - s_p3_stage_ms), (unsigned long)s_p3_iter,
                (unsigned long)(busy ? now - busy : 0));
            if(m > 0)
            {
                p3_queue_put(&s_p3_file, hb, (size_t)m < sizeof(hb) ? (size_t)m : sizeof(hb) - 1);
                p3_queue_put(&s_p3_klog, hb, (size_t)m < sizeof(hb) ? (size_t)m : sizeof(hb) - 1);
            }
        }
        size_t len = p3_queue_take(&s_p3_file, batch);
        if(!len)
            continue;
        if(fd < 0)
            fd = open("/data/kstuff_p3.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
        if(fd < 0)
            continue;
        uint64_t start = p3_now_ms();
        write(fd, batch, len);
        fsync(fd);
        __atomic_add_fetch(&s_p3_file.drained, 1, __ATOMIC_RELAXED);
        uint64_t took = p3_now_ms() - start;
        if(took >= 1000)
            p3_relay("kstuff-ng: DIAG P3 fsync slow ms=%lu bytes=%lu\n", (unsigned long)took, (unsigned long)len);
    }
    return 0;
}

#define DIAG_PRINTF p3_relay
#else
#define DIAG_PRINTF klog_printf
#define P3_STAGE(s) ((void)0)
#endif

#if KSTUFF_FSELF_P3
/* Prints trace events written since `*seen`; returns whether any were new. */
static int p3_drain_trace(const struct kstuff_fself_p3* p3, uint64_t* seen)
{
    static const char* const outcomes[] = { "native", "emulated", "denied", "swapped", "return", "xo", "stuck", "strand" };
    static const char* const sites[] = { "barrier", "finalize", "loadable", "verify", "segment", "block",
                                         "multi", "x400", "x401", "x600", "x601", "x700" };
    uint64_t end = p3->trace_seq;
    if(end == *seen)
        return 0;
    if(end - *seen > SHARED_FSELF_P3_TRACE_SLOTS)
    {
        p3_relay("kstuff-ng: DIAG P3 trace lost %lu events\n",
                 (unsigned long)(end - *seen - SHARED_FSELF_P3_TRACE_SLOTS));
        *seen = end - SHARED_FSELF_P3_TRACE_SLOTS;
    }
    for(; *seen < end; ++*seen)
    {
        const struct kstuff_fself_p3_event* ev = &p3->trace[*seen % SHARED_FSELF_P3_TRACE_SLOTS];
        p3_relay("kstuff-ng: DIAG P3 ev %lu t=%u %s %s id=%u n=%u v=0x%x\n", (unsigned long)*seen,
                 ev->tsc, ev->site < sizeof(sites) / sizeof(sites[0]) ? sites[ev->site] : "?",
                 ev->outcome < sizeof(outcomes) / sizeof(outcomes[0]) ? outcomes[ev->outcome] : "?",
                 ev->id, ev->count, ev->value);
    }
    return 1;
}
#endif

int core_main(void* ds, int a, int b, uintptr_t c, uintptr_t d);

#if KSTUFF_FPKG_P2
/* 14.22 sleepq_add stores td_wchan at +0xf8 and td_wmesg at +0x100; sx/mtx spin loops read td_state at +0x400 (4 = running). [INFERENCE] same on 14.00. */
enum { TD_WCHAN = 0xf8, TD_WMESG = 0x100, TD_STATE = 0x400 };

struct p2_scope_seen
{
    uint64_t td, state, armed, wchan;
};

/* Names where each FPKG-scoped thread is blocked, so a wedged mount/unmount shows its wait channel instead of just armed=1. */
static void relay_p2_scopes(uint64_t kdata_base, struct p2_scope_seen* seen)
{
    struct kstuff_fpkg_scope scopes[SHARED_FPKG_SCOPE_SLOTS];
    if(status_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, fpkg_scopes),
                      scopes, sizeof(scopes)))
        return;
    for(int i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
    {
        uint64_t td = scopes[i].td, wchan = 0, wmesg = 0;
        uint32_t td_state = 0;
        char name[16] = "-";
        // Thread structs come from a type-stable zone, so a stale td still reads as a thread.
        if(td && (status_copyout(td + TD_STATE, &td_state, sizeof(td_state))
               || status_copyout(td + TD_WCHAN, &wchan, sizeof(wchan))
               || status_copyout(td + TD_WMESG, &wmesg, sizeof(wmesg))))
            continue;
        if(td == seen[i].td && scopes[i].state == seen[i].state
        && scopes[i].p2_armed == seen[i].armed && wchan == seen[i].wchan)
            continue;
        seen[i] = (struct p2_scope_seen){ td, scopes[i].state, scopes[i].p2_armed, wchan };
        char raw[sizeof(name)] = {0};
        if(wmesg >= kdata_base && wmesg < kdata_base + 0x2800000
        && !status_copyout(wmesg, raw, sizeof(raw) - 1))
            memcpy(name, raw, sizeof(name));
        DIAG_PRINTF("kstuff-ng: DIAG P2 scope[%d] td=0x%lx state=0x%lx p2=0x%lx tdstate=%u wchan=0x%lx wmesg=%s\n",
            i, (unsigned long)td, (unsigned long)scopes[i].state, (unsigned long)scopes[i].p2_armed,
            td_state, (unsigned long)wchan, name);
    }
}

static int is_p2_poisoned_word(uint64_t word)
{
    uint64_t owner = word & ~0xfull;
    return owner == KSTUFF_GP_PROBE_POISON || owner == KSTUFF_IDX_LOCK_POISON
        || owner == KSTUFF_IDX_LOCK_HELD;
}
#endif

int patch_app_db(void);


int sceKernelSetProcessName(const char *name);

int main(void)
{
    sceKernelSetProcessName("kstuff.elf");
    load_stamp("start");
    payload_args_t* args = payload_get_args();
    if(!args)
    {
        klog_printf("kstuff-ng: no payload args\n");
        return 1;
    }
    klog_printf("kstuff-ng: args ok rwpair=%d/%d kpipe=%p\n",
                args->rwpair[0], args->rwpair[1], (void*)args->kpipe_addr);

    struct r0gdb_bootstrap bootstrap;
    bootstrap.magic = R0GDB_BOOTSTRAP_MAGIC;
    bootstrap.rwpipe[0] = args->rwpipe[0];
    bootstrap.rwpipe[1] = args->rwpipe[1];
    bootstrap.kpipe_addr = args->kpipe_addr;
	
	int fpkg_supported = fpkg_manager_firmware_supported();
    if(fpkg_supported)
    {
        klog_printf("kstuff-ng: preparing FPKG resume gate\n");
        int fpkg_resume_gate_rv = fpkg_manager_prepare_resume_gate();
        klog_printf("kstuff-ng: fpkg_manager_prepare_resume_gate -> %d\n", fpkg_resume_gate_rv);
        if(fpkg_resume_gate_rv)
            return 1;
    }
    else
        klog_printf("kstuff-ng: FPKG/resume disabled for this firmware/build\n");

    klog_printf("kstuff-ng: entering core_main\n");
    int rv = core_main(args->sys_dynlib_dlsym,
                       args->rwpair[0], args->rwpair[1],
                       (uintptr_t)&bootstrap,
                       args->kdata_base_addr);
    klog_printf("kstuff-ng: core_main returned %d\n", rv);
    load_stamp("core_main returned");
    if(rv != 0)
        return rv;

    if(args->payloadout && *args->payloadout != 0)
    {
        klog_printf("kstuff-ng: core/hook initialization failed; power monitor not started\n");
        return 1;
    }

    if(args->payloadout && *args->payloadout == 0)
    {
        klog_printf("kstuff-ng: patching app db\n");
        int db_rv = patch_app_db();
        *args->payloadout = db_rv;
        klog_printf("kstuff-ng: patch_app_db -> %d\n", db_rv);
    }

    klog_printf("kstuff-ng: main tid=%lu\n", (unsigned long)pthread_self());
    klog_printf("kstuff-ng: starting shellui patch watcher\n");
    int shellui_rv = start_shellui_patch_thread(fpkg_supported);
    klog_printf("kstuff-ng: start_shellui_patch_thread -> %d\n", shellui_rv);

    load_stamp("load complete");
    int fpkg_monitor_rv = 0;
    if(fpkg_supported)
    {
        klog_printf("kstuff-ng: starting FPKG power monitor (async initial install)\n");
        fpkg_monitor_rv = fpkg_manager_start_power_monitor();
        klog_printf("kstuff-ng: fpkg_manager_start_power_monitor -> %d\n", fpkg_monitor_rv);
    }

    if(fpkg_monitor_rv)
    {
        klog_printf("kstuff-ng: running FPKG power monitor on main thread\n");
        fpkg_manager_run_power_monitor();
    }

    /* The SDK unloads payload code when main returns. Both workers live here. */
#if KSTUFF_KELF_NO_TF
    // UELF can't klog, so relay the lock-owner probe record from the shared area.
#if KSTUFF_FPKG_P2
    uint64_t p2_seen[4] = {0};
    uint64_t idx_seen[5] = {0};
    struct kstuff_fpkg_p2_clear_stats clear_seen = {0};
    uint64_t life_seen[5] = {0};
    uint64_t lock_seen[7] = {0};
    uint64_t cleanup_seen[3] = {0};
    struct p2_scope_seen scope_seen[SHARED_FPKG_SCOPE_SLOTS] = {0};
    const uint64_t kdata_base = args->kdata_base_addr;
#endif
#if KSTUFF_FSELF_P3
    uint64_t p3_lock_seen[10] = {0};
    uint64_t p3_watch_seen[5] = {0};
    uint64_t p3_fself_seen[15] = {0};
    int p3_first_fself = 1;
    uint64_t p3_trace_seen = 0;
    pthread_t p3_writer_td, p3_klog_td;
    int p3_writer_rc = pthread_create(&p3_writer_td, 0, p3_writer, 0);
    int p3_klog_rc = pthread_create(&p3_klog_td, 0, p3_klog_thread, 0);
    p3_relay("kstuff-ng: DIAG P3 relay start (deny=%d noxo=%d writer=%d klog=%d)\n", KSTUFF_FSELF_P3_DENY, KSTUFF_FSELF_P3_NOXO, p3_writer_rc, p3_klog_rc);
    // 100 ms idle; 10 ms for 2 s after any trace event, so an FSELF launch is logged before a panic can take the console down.
    enum { P3_POLL_US = 100000, P3_FAST_POLL_US = 10000, P3_FAST_MS = 2000, P3_FULL_PASS_MS = 1000 };
    uint64_t p3_last_full_ms = 0;
    uint64_t p3_last_event_ms = 0;
    // A silent relay cannot tell "nothing took the lock" from "the relay stopped", so it beats every 250 ms for 15 s after the first FSELF event.
    enum { P3_HEARTBEAT_MS = 250, P3_HEARTBEAT_SPAN_MS = 15000 };
    uint64_t p3_first_fself_ms = 0;
    uint64_t p3_last_heartbeat_ms = 0;
    // Proves the relay itself kept running through a game session; a gap here means the thread was not scheduled.
    enum { P3_ALIVE_MS = 5000 };
    uint64_t p3_last_alive_ms = 0;
#endif
#if KSTUFF_KLOGK
    // state, busy, bad, rate, lines/256 last printed: drops are the counters to read when kstuff-k: #n numbers skip.
    uint64_t klogk_seen[5] = {0};
#endif
    for(uint64_t seen = 0;;)
    {
#if KSTUFF_FSELF_P3
        s_p3_iter++;
        P3_STAGE(P3_ST_TOP);
        const uint64_t p3_ms = p3_now_ms();
        const int p3_full_pass = p3_ms - p3_last_full_ms >= P3_FULL_PASS_MS;
        if(p3_full_pass)
            p3_last_full_ms = p3_ms;
#else
        const int p3_full_pass = 1;
#endif
        P3_STAGE(P3_ST_PROBE);
        struct kstuff_gp_probe probe;
        int have_probe = p3_full_pass && kstuff_shared_area_kernel
                      && !status_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, gp_probe),
                                         &probe, sizeof(probe));
        if(have_probe && probe.seq != seen)
        {
            seen = probe.seq;
            DIAG_PRINTF("kstuff-ng: DIAG GP hit rip=0x%lx reg=%lu rbx=0x%lx rbp=0x%lx rsp=0x%lx td=0x%lx\n",
                (unsigned long)probe.rip, (unsigned long)probe.reg, (unsigned long)probe.rbx,
                (unsigned long)probe.rbp, (unsigned long)probe.rsp, (unsigned long)probe.thread);
            DIAG_PRINTF("kstuff-ng: DIAG GP ret 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx\n",
                (unsigned long)probe.ret[0], (unsigned long)probe.ret[1], (unsigned long)probe.ret[2],
                (unsigned long)probe.ret[3], (unsigned long)probe.ret[4], (unsigned long)probe.ret[5]);
        }
#if KSTUFF_FPKG_P2
        if(have_probe
        && (probe.p2_hijacks != p2_seen[0] || probe.p2_emulated != p2_seen[1]
         || probe.p2_last_failure != p2_seen[2] || probe.armed != p2_seen[3]))
        {
            p2_seen[0] = probe.p2_hijacks;
            p2_seen[1] = probe.p2_emulated;
            p2_seen[2] = probe.p2_last_failure;
            p2_seen[3] = probe.armed;
            DIAG_PRINTF("kstuff-ng: DIAG P2 armed=%lu hijacks=%lu pending=%lu emulated=%lu last_fail=0x%lx\n",
                (unsigned long)probe.armed, (unsigned long)probe.p2_hijacks, (unsigned long)probe.p2_pending,
                (unsigned long)probe.p2_emulated, (unsigned long)probe.p2_last_failure);
        }
        if(have_probe
        && (probe.idx_reserved != idx_seen[0] || probe.idx_gp_hits != idx_seen[1]
         || probe.idx_emulated != idx_seen[2] || probe.idx_rereserved != idx_seen[3]
         || probe.idx_last_failure != idx_seen[4]))
        {
            idx_seen[0] = probe.idx_reserved;
            idx_seen[1] = probe.idx_gp_hits;
            idx_seen[2] = probe.idx_emulated;
            idx_seen[3] = probe.idx_rereserved;
            idx_seen[4] = probe.idx_last_failure;
            DIAG_PRINTF("kstuff-ng: DIAG P2 idx reserved=0x%lx gp_hits=%lu emulated=%lu rereserved=%lu last_fail=0x%lx\n",
                (unsigned long)probe.idx_reserved, (unsigned long)probe.idx_gp_hits,
                (unsigned long)probe.idx_emulated, (unsigned long)probe.idx_rereserved,
                (unsigned long)probe.idx_last_failure);
        }
        P3_STAGE(P3_ST_P2);
        struct kstuff_fpkg_p2_clear_stats clear;
        if(kstuff_shared_area_kernel
        && !status_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, p2_clear),
                           &clear, sizeof(clear))
        && (clear.emulated != clear_seen.emulated || clear.stock != clear_seen.stock))
        {
            clear_seen = clear;
            DIAG_PRINTF("kstuff-ng: DIAG P2 clear emulated=%lu stock=%lu\n",
                (unsigned long)clear.emulated, (unsigned long)clear.stock);
        }
        if(have_probe
        && (probe.arm_calls != life_seen[0] || probe.disarm_calls != life_seen[1]
         || probe.exit_hooks != life_seen[2] || probe.armed != life_seen[3]
         || probe.idx_armed != life_seen[4]))
        {
            life_seen[0] = probe.arm_calls;
            life_seen[1] = probe.disarm_calls;
            life_seen[2] = probe.exit_hooks;
            life_seen[3] = probe.armed;
            life_seen[4] = probe.idx_armed;
            DIAG_PRINTF("kstuff-ng: DIAG P2 life arm=%lu disarm=%lu exit=%lu sbl_armed=%lu kms_armed=%lu\n",
                (unsigned long)probe.arm_calls, (unsigned long)probe.disarm_calls,
                (unsigned long)probe.exit_hooks, (unsigned long)probe.armed,
                (unsigned long)probe.idx_armed);
        }
        uint64_t words[2] = {0, 0};
        if(have_probe && probe.lock)
            status_copyout(probe.lock + 0x18, &words[0], sizeof(words[0]));
        if(have_probe && probe.idx_lock)
            status_copyout(probe.idx_lock + 0x18, &words[1], sizeof(words[1]));
        // Owner words churn constantly, so only a poison or HELD tag (the wedge signature when it carries waiter bits) triggers a line.
        int words_flagged = (is_p2_poisoned_word(words[0]) && words[0] != lock_seen[5])
                         || (is_p2_poisoned_word(words[1]) && words[1] != lock_seen[6]);
        if(have_probe
        && (probe.sbl_gp_hits != lock_seen[0] || probe.sbl_foreign != lock_seen[1]
         || probe.idx_gp_hits != lock_seen[2] || probe.idx_foreign != lock_seen[3]
         || probe.heals != lock_seen[4] || words_flagged))
        {
            lock_seen[0] = probe.sbl_gp_hits;
            lock_seen[1] = probe.sbl_foreign;
            lock_seen[2] = probe.idx_gp_hits;
            lock_seen[3] = probe.idx_foreign;
            lock_seen[4] = probe.heals;
            lock_seen[5] = words[0];
            lock_seen[6] = words[1];
            DIAG_PRINTF("kstuff-ng: DIAG P2 locks sbl_gp=%lu sbl_foreign=%lu kms_gp=%lu kms_foreign=%lu heals=%lu sbl_word=0x%lx kms_word=0x%lx\n",
                (unsigned long)probe.sbl_gp_hits, (unsigned long)probe.sbl_foreign,
                (unsigned long)probe.idx_gp_hits, (unsigned long)probe.idx_foreign,
                (unsigned long)probe.heals, (unsigned long)words[0], (unsigned long)words[1]);
        }
        if(have_probe
        && (probe.cleanup_planted != cleanup_seen[0] || probe.cleanup_emulated != cleanup_seen[1]
         || probe.cleanup_last_failure != cleanup_seen[2]))
        {
            cleanup_seen[0] = probe.cleanup_planted;
            cleanup_seen[1] = probe.cleanup_emulated;
            cleanup_seen[2] = probe.cleanup_last_failure;
            DIAG_PRINTF("kstuff-ng: DIAG P2 cleanup planted=%lu emulated=%lu last_fail=0x%lx\n",
                (unsigned long)probe.cleanup_planted, (unsigned long)probe.cleanup_emulated,
                (unsigned long)probe.cleanup_last_failure);
        }
        P3_STAGE(P3_ST_SCOPES);
        if(kstuff_shared_area_kernel && p3_full_pass)
            relay_p2_scopes(kdata_base, scope_seen);
#endif
#if KSTUFF_KLOGK
        struct kstuff_klogk klogk;
        if(p3_full_pass && kstuff_shared_area_kernel
        && !status_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, klogk),
                           &klogk, sizeof(klogk))
        && (klogk.state != klogk_seen[0] || klogk.busy != klogk_seen[1] || klogk.bad != klogk_seen[2]
         || klogk.rate != klogk_seen[3] || klogk.lines >> 8 != klogk_seen[4]))
        {
            klogk_seen[0] = klogk.state;
            klogk_seen[1] = klogk.busy;
            klogk_seen[2] = klogk.bad;
            klogk_seen[3] = klogk.rate;
            klogk_seen[4] = klogk.lines >> 8;
            DIAG_PRINTF("kstuff-ng: DIAG klogk state=%lu refused=0x%lx seq=%lu lines=%lu busy=%lu rate=%lu bad=%lu\n",
                (unsigned long)klogk.state, (unsigned long)klogk.refused, (unsigned long)klogk.seq,
                (unsigned long)klogk.lines, (unsigned long)klogk.busy, (unsigned long)klogk.rate,
                (unsigned long)klogk.bad);
        }
#endif
#if KSTUFF_FSELF_P3
        P3_STAGE(P3_ST_P3COPY);
        struct kstuff_fself_p3 p3;
        const int have_p3 = kstuff_shared_area_kernel
        && !status_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, fself_p3),
                           &p3, sizeof(p3)) && p3.lock;
        if(have_p3)
        {
            const uint64_t lock_now[10] = { p3.acquired, p3.passthrough, p3.returns,
                                            p3.handovers, p3.heals, p3.rearms,
                                            p3.sleeps, p3.wakes, p3.restarts, p3.handoffs };
            // Acquisitions churn constantly, so this line is rate-limited to the 1 s pass.
            if(p3_full_pass && memcmp(lock_now, p3_lock_seen, sizeof(lock_now)))
            {
                uint64_t word = 0;
                status_copyout(p3.lock + 0x18, &word, sizeof(word));
                memcpy(p3_lock_seen, lock_now, sizeof(lock_now));
                p3_relay("kstuff-ng: DIAG P3 lock acquired=%lu pass=%lu returns=%lu sleeps=%lu wakes=%lu restarts=%lu handoffs=%lu spins=%lu handovers=%lu handover_ret=0x%lx heals=%lu rearms=%lu word=0x%lx shadow=0x%lx\n",
                    (unsigned long)p3.acquired, (unsigned long)p3.passthrough, (unsigned long)p3.returns,
                    (unsigned long)p3.sleeps, (unsigned long)p3.wakes, (unsigned long)p3.restarts,
                    (unsigned long)p3.handoffs, (unsigned long)p3.spins, (unsigned long)p3.handovers,
                    (unsigned long)p3.handover_ret, (unsigned long)p3.heals, (unsigned long)p3.rearms,
                    (unsigned long)word, (unsigned long)p3.shadow.word);
            }
            // Watchdog: a held "auth sm sx" past KSTUFF_FSELF_P3_STUCK_MS or stranded shadow sleepers; max hold in whole ms.
            const uint64_t max_hold_ms = p3.tsc_per_ms ? p3.max_hold_ticks / p3.tsc_per_ms : 0;
            const uint64_t watch_now[5] = { p3.stuck_holds, p3.stuck_age_ms / 1000, p3.strands,
                                            max_hold_ms, p3.woken_giant };
            if(memcmp(watch_now, p3_watch_seen, sizeof(watch_now)))
            {
                memcpy(p3_watch_seen, watch_now, sizeof(watch_now));
                p3_relay("kstuff-ng: DIAG P3 watch stuck=%lu td=0x%lx site=%lu age_ms=%lu strands=%lu strand_shadow=0x%lx strand_word=0x%lx max_hold_ms=%lu max_site=%lu woken_giant=%lu holder=0x%lx\n",
                    (unsigned long)p3.stuck_holds, (unsigned long)p3.stuck_td, (unsigned long)p3.stuck_site,
                    (unsigned long)p3.stuck_age_ms, (unsigned long)p3.strands, (unsigned long)p3.strand_shadow,
                    (unsigned long)p3.strand_word, (unsigned long)max_hold_ms,
                    (unsigned long)p3.max_hold_site, (unsigned long)p3.woken_giant, (unsigned long)p3.holder);
            }
            const uint64_t fself_now[15] = { p3.verify_swapped, p3.loadable_emulated, p3.segment_emulated,
                                             p3.block_emulated, p3.multi_emulated, p3.finalized,
                                             p3.live_ctx, p3.last_failure, p3.ctx_alias,
                                             p3.native_loads, p3.denied, p3.copy_tries,
                                             p3.xo_eligible, p3.xo_listed, p3.xo_present };
            if(memcmp(fself_now, p3_fself_seen, sizeof(fself_now)))
            {
                memcpy(p3_fself_seen, fself_now, sizeof(fself_now));
                if(p3_first_fself && (p3.verify_swapped | p3.loadable_emulated | p3.segment_emulated
                                    | p3.block_emulated | p3.multi_emulated | p3.denied))
                {
                    p3_first_fself = 0;
                    p3_first_fself_ms = p3_ms;
                    p3_relay("kstuff-ng: DIAG P3 first FSELF event (lock acquired=%lu sleeps=%lu handoffs=%lu)\n",
                        (unsigned long)p3.acquired, (unsigned long)p3.sleeps, (unsigned long)p3.handoffs);
                }
                p3_relay("kstuff-ng: DIAG P3 fself hdr=%lu auth=%lu seg=%lu blk=%lu mblk=%lu tries=%lu deny=%lu native=%lu alias=%lu fin=%lu live=%lu last_fail=0x%lx\n",
                    (unsigned long)p3.verify_swapped, (unsigned long)p3.loadable_emulated,
                    (unsigned long)p3.segment_emulated, (unsigned long)p3.block_emulated,
                    (unsigned long)p3.multi_emulated, (unsigned long)p3.copy_tries,
                    (unsigned long)p3.denied, (unsigned long)p3.native_loads,
                    (unsigned long)p3.ctx_alias, (unsigned long)p3.finalized,
                    (unsigned long)p3.live_ctx, (unsigned long)p3.last_failure);
#if KSTUFF_FSELF_P3_NOXO
                if(p3.xo_eligible)
                    p3_relay("kstuff-ng: DIAG P3 xo eligible=%lu listed=%lu present=%lu\n",
                        (unsigned long)p3.xo_eligible, (unsigned long)p3.xo_listed,
                        (unsigned long)p3.xo_present);
#endif
            }
        }
        P3_STAGE(P3_ST_DRAIN);
        if(have_p3 && p3_drain_trace(&p3, &p3_trace_seen))
            p3_last_event_ms = p3_ms;
        if(have_p3 && p3_first_fself_ms && p3_ms - p3_first_fself_ms < P3_HEARTBEAT_SPAN_MS
        && p3_ms - p3_last_heartbeat_ms >= P3_HEARTBEAT_MS)
        {
            p3_last_heartbeat_ms = p3_ms;
            p3_relay("kstuff-ng: DIAG P3 hb acquired=%lu pass=%lu returns=%lu sleeps=%lu trace=%lu native=%lu mblk=%lu blk=%lu deny=%lu live=%lu\n",
                (unsigned long)p3.acquired, (unsigned long)p3.passthrough, (unsigned long)p3.returns,
                (unsigned long)p3.sleeps, (unsigned long)p3.trace_seq, (unsigned long)p3.native_loads,
                (unsigned long)p3.multi_emulated, (unsigned long)p3.block_emulated,
                (unsigned long)p3.denied, (unsigned long)p3.live_ctx);
        }
        if(have_p3 && p3_ms - p3_last_alive_ms >= P3_ALIVE_MS)
        {
            p3_last_alive_ms = p3_ms;
            // klog_out/file_out stalling while the other advances shows which sink blocked during a game.
            p3_relay("kstuff-ng: DIAG P3 alive ms=%lu acquired=%lu trace=%lu mblk=%lu blk=%lu live=%lu klog_out=%lu klog_drop=%lu file_out=%lu file_drop=%lu\n",
                (unsigned long)p3_ms, (unsigned long)p3.acquired, (unsigned long)p3.trace_seq,
                (unsigned long)p3.multi_emulated, (unsigned long)p3.block_emulated, (unsigned long)p3.live_ctx,
                (unsigned long)__atomic_load_n(&s_p3_klog.drained, __ATOMIC_RELAXED),
                (unsigned long)__atomic_load_n(&s_p3_klog.dropped, __ATOMIC_RELAXED),
                (unsigned long)__atomic_load_n(&s_p3_file.drained, __ATOMIC_RELAXED),
                (unsigned long)__atomic_load_n(&s_p3_file.dropped, __ATOMIC_RELAXED));
        }
        // getppid is hooked, so this enters UELF, which re-poisons "auth sm sx" after a handover.
        P3_STAGE(P3_ST_GETPPID);
        (void)getppid();
        P3_STAGE(P3_ST_SLEEP);
        usleep(p3_ms - p3_last_event_ms < P3_FAST_MS ? P3_FAST_POLL_US : P3_POLL_US);
#else
        sleep(1);
#endif
    }
#else
    for(;;)
        sleep(1);
#endif
}
