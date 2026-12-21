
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
extern uint64_t kstuff_shared_area_kernel;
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
    if(kernel_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, fpkg_scopes),
                      scopes, sizeof(scopes)))
        return;
    for(int i = 0; i < SHARED_FPKG_SCOPE_SLOTS; i++)
    {
        uint64_t td = scopes[i].td, wchan = 0, wmesg = 0;
        uint32_t td_state = 0;
        char name[16] = "-";
        // Thread structs come from a type-stable zone, so a stale td still reads as a thread.
        if(td && (td >> 48) != 0xffff)
            continue;
        if(td && (kernel_copyout(td + TD_STATE, &td_state, sizeof(td_state))
               || kernel_copyout(td + TD_WCHAN, &wchan, sizeof(wchan))
               || kernel_copyout(td + TD_WMESG, &wmesg, sizeof(wmesg))))
            continue;
        if(td == seen[i].td && scopes[i].state == seen[i].state
        && scopes[i].p2_armed == seen[i].armed && wchan == seen[i].wchan)
            continue;
        seen[i] = (struct p2_scope_seen){ td, scopes[i].state, scopes[i].p2_armed, wchan };
        char raw[sizeof(name)] = {0};
        if(wmesg >= kdata_base && wmesg < kdata_base + 0x2800000
        && !kernel_copyout(wmesg, raw, sizeof(raw) - 1))
            memcpy(name, raw, sizeof(name));
        klog_printf("kstuff-ng: DIAG P2 scope[%d] td=0x%lx state=0x%lx p2=0x%lx tdstate=%u wchan=0x%lx wmesg=%s\n",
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
    for(uint64_t seen = 0;;)
    {
        struct kstuff_gp_probe probe;
        int have_probe = kstuff_shared_area_kernel
                      && !kernel_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, gp_probe),
                                         &probe, sizeof(probe));
        if(have_probe && probe.seq != seen)
        {
            seen = probe.seq;
            klog_printf("kstuff-ng: DIAG GP hit rip=0x%lx reg=%lu rbx=0x%lx rbp=0x%lx rsp=0x%lx td=0x%lx\n",
                (unsigned long)probe.rip, (unsigned long)probe.reg, (unsigned long)probe.rbx,
                (unsigned long)probe.rbp, (unsigned long)probe.rsp, (unsigned long)probe.thread);
            klog_printf("kstuff-ng: DIAG GP ret 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx\n",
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
            klog_printf("kstuff-ng: DIAG P2 armed=%lu hijacks=%lu pending=%lu emulated=%lu last_fail=0x%lx\n",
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
            klog_printf("kstuff-ng: DIAG P2 idx reserved=0x%lx gp_hits=%lu emulated=%lu rereserved=%lu last_fail=0x%lx\n",
                (unsigned long)probe.idx_reserved, (unsigned long)probe.idx_gp_hits,
                (unsigned long)probe.idx_emulated, (unsigned long)probe.idx_rereserved,
                (unsigned long)probe.idx_last_failure);
        }
        struct kstuff_fpkg_p2_clear_stats clear;
        if(kstuff_shared_area_kernel
        && !kernel_copyout(kstuff_shared_area_kernel + __builtin_offsetof(struct shared_area_layout, p2_clear),
                           &clear, sizeof(clear))
        && (clear.emulated != clear_seen.emulated || clear.stock != clear_seen.stock))
        {
            clear_seen = clear;
            klog_printf("kstuff-ng: DIAG P2 clear emulated=%lu stock=%lu\n",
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
            klog_printf("kstuff-ng: DIAG P2 life arm=%lu disarm=%lu exit=%lu sbl_armed=%lu kms_armed=%lu\n",
                (unsigned long)probe.arm_calls, (unsigned long)probe.disarm_calls,
                (unsigned long)probe.exit_hooks, (unsigned long)probe.armed,
                (unsigned long)probe.idx_armed);
        }
        uint64_t words[2] = {0, 0};
        if(have_probe && probe.lock)
            kernel_copyout(probe.lock + 0x18, &words[0], sizeof(words[0]));
        if(have_probe && probe.idx_lock)
            kernel_copyout(probe.idx_lock + 0x18, &words[1], sizeof(words[1]));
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
            klog_printf("kstuff-ng: DIAG P2 locks sbl_gp=%lu sbl_foreign=%lu kms_gp=%lu kms_foreign=%lu heals=%lu sbl_word=0x%lx kms_word=0x%lx\n",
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
            klog_printf("kstuff-ng: DIAG P2 cleanup planted=%lu emulated=%lu last_fail=0x%lx\n",
                (unsigned long)probe.cleanup_planted, (unsigned long)probe.cleanup_emulated,
                (unsigned long)probe.cleanup_last_failure);
        }
        if(kstuff_shared_area_kernel)
            relay_p2_scopes(kdata_base, scope_seen);
#endif
        sleep(1);
    }
#else
    for(;;)
        sleep(1);
#endif
}
