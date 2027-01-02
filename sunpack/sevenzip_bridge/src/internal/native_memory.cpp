#include "native_memory.hpp"
#include "native_cpu_budget.hpp"
#include <Psapi.h>
#include <algorithm>
#include <limits>
#include <unordered_map>
#include <cstdlib>
#include <utility>

namespace {
thread_local void *context = nullptr;
thread_local bool bookkeeping = false;
struct BookkeepingScope {
    BookkeepingScope() { bookkeeping = true; }
    ~BookkeepingScope() { bookkeeping = false; }
};
struct Allocation { sunpack::sevenzip::NativeMemoryJob *job; std::size_t size, borrowed; };
std::atomic<bool> allocations_ready{false};
std::mutex allocations_mutex;
std::unordered_map<void *, Allocation> allocations;
// Global new/delete can run in other static constructors/destructors. A CRT
// address can also be 64 KiB aligned: never probe the table outside its life.
// Declared last, this guard disables lookups before the table frees its own
// storage, and enables them only after the table and mutex are constructed.
struct AllocationLifetime {
    AllocationLifetime() { allocations_ready.store(true, std::memory_order_release); }
    ~AllocationLifetime() { allocations_ready.store(false, std::memory_order_release); }
} allocation_lifetime;
constexpr std::uint64_t quantum = SUNPACK_LARGE_ALLOCATION;
std::uint64_t commitment(std::size_t size) noexcept {
    if (size > UINT64_MAX - 4095) return UINT64_MAX;
    return (static_cast<std::uint64_t>(size) + 4095) & ~std::uint64_t{4095};
}
bool can_fit(std::int64_t headroom, std::uint64_t bytes) noexcept {
    return headroom >= 0 && bytes <= static_cast<std::uint64_t>(headroom);
}
std::int64_t difference(std::uint64_t a, std::uint64_t b) noexcept {
    return a >= b ? static_cast<std::int64_t>((std::min)(a - b, std::uint64_t{INT64_MAX}))
                  : -static_cast<std::int64_t>((std::min)(b - a, std::uint64_t{INT64_MAX}));
}
}

namespace sunpack::sevenzip {
using Workspace = NativeMemoryJob::Workspace;
std::int64_t NativeMemoryManager::query_windows(std::uint64_t reserve) noexcept {
    MEMORYSTATUSEX memory{sizeof(memory)};
    if (!GlobalMemoryStatusEx(&memory)) return INT64_MAX;
    // EX2 is available on current Windows 10/11. Retain the EX fallback for
    // older installations without assuming that shared mappings are private.
    struct Counters { PROCESS_MEMORY_COUNTERS_EX process; SIZE_T private_working_set, shared_commit; } counters{};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS *>(&counters), sizeof(counters)))
        GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS *>(&counters), sizeof(counters.process));
    const auto &process = counters.process;
    // Commit that has not become resident must still fit when the decoder
    // touches it. WorkingSetSize includes shared pages; the physical reserve
    // also covers this conservative fallback's small accounting uncertainty.
    const auto resident = counters.private_working_set ? counters.private_working_set : process.WorkingSetSize;
    const auto debt = process.PrivateUsage > resident ? process.PrivateUsage - resident : 0;
    const auto process_headroom = difference(memory.ullAvailPageFile, 0);
    auto room = (std::min)(difference(memory.ullAvailPhys, reserve + debt), process_headroom);
    // Keep the same reserve against system commit, too.
    PERFORMANCE_INFORMATION system{sizeof(system)};
    if (GetPerformanceInfo(&system, sizeof(system)))
        room = (std::min)(room, difference(system.CommitLimit * system.PageSize,
            system.CommitTotal * system.PageSize + reserve));
    return room;
}

NativeMemoryManager::NativeMemoryManager(std::uint64_t reserve, std::function<void()> reclaim
#ifdef SUP7Z_DEBUG
                                         , Query query
#endif
                                         , std::size_t cpu_credits)
    : reserve_bytes_(reserve),
      optional_limit_(workspace_bytes(cpu_credits ? cpu_credits - 1 : 0)),
      recovery_margin_(static_cast<std::int64_t>((std::min)(reserve, small_workspace_bytes_per_credit))),
      reclaim_(std::move(reclaim))
#ifdef SUP7Z_DEBUG
    , query_(std::move(query))
#endif
{
    change_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!change_) throw std::bad_alloc();
    low_ = CreateMemoryResourceNotification(LowMemoryResourceNotification);
    high_ = CreateMemoryResourceNotification(HighMemoryResourceNotification);
    try { thread_ = std::thread([this] { monitor(); }); }
    catch (...) {
        CloseHandle(change_);
        if (low_) CloseHandle(low_);
        if (high_) CloseHandle(high_);
        throw;
    }
}
NativeMemoryManager::~NativeMemoryManager() {
    stop();
    CloseHandle(change_);
    if (low_) CloseHandle(low_);
    if (high_) CloseHandle(high_);
}
void NativeMemoryManager::stop() noexcept {
    { std::lock_guard<std::mutex> lock(mutex_); stopping_ = true; }
    changed();
    if (thread_.joinable()) thread_.join();
}
void NativeMemoryManager::changed() noexcept {
    resample_.store(true, std::memory_order_release);
    SetEvent(change_);
}
std::int64_t NativeMemoryManager::sample_locked(bool fresh) {
    const auto now = GetTickCount64();
    // Reconcile external changes on the existing active-only observation
    // interval. Between samples every managed commit/free debits/refunds this
    // ledger under the same mutex; concurrent dictionaries cannot spend it twice.
    if (fresh || resample_.load(std::memory_order_acquire) || now - sampled_at_ >= 250) {
        // Clear only when we will query. Requests arriving during the query
        // stay set for the next call.
        resample_.store(false, std::memory_order_release);
#ifdef SUP7Z_DEBUG
        if (query_) cached_headroom_ = query_();
        else
#endif
            cached_headroom_ = query_windows(reserve_bytes_);
        sampled_at_ = now;
    }
    return cached_headroom_ - static_cast<std::int64_t>(reserved_bytes_);
}
void NativeMemoryManager::add_job_locked(NativeMemoryJob &job) {
    if (job.manager_index != SIZE_MAX) return;
    const auto index = jobs_.size();
    jobs_.push_back(&job);
    job.manager_index = index;
}
void NativeMemoryManager::set_admission_locked(NativeMemoryJob &job, std::uint64_t bytes) noexcept {
    reserved_bytes_ = reserved_bytes_ - job.admission + bytes;
    job.admission = bytes;
}
void NativeMemoryManager::begin(NativeMemoryJob &job) {
    std::lock_guard<std::mutex> lock(mutex_);
    const bool was_idle = jobs_.empty() && waiters_.empty();
    job.running = true;
    job.peer_commit_at_failure = UINT64_MAX;
    job.retry_headroom = INT64_MAX;
    if (!job.revoked.load(std::memory_order_acquire)) {
        job.workspace = Workspace::Normal;
        job.required = 0;
        job.retry_floor = 0;
    }
    job.peak = job.committed;
    job.revoked.store(false, std::memory_order_release);
    job.denied.store(false, std::memory_order_release);
    job.cancel->store(false, std::memory_order_release);
    add_job_locked(job);
    if (was_idle) SetEvent(change_);
}
void NativeMemoryManager::end(NativeMemoryJob &job) {
    std::lock_guard<std::mutex> lock(mutex_);
    job.running = false;
    if (job.workspace == Workspace::Expanded && job.revoked.load(std::memory_order_relaxed)) {
        // Concurrent dictionaries may never fit together. Retry without the
        // optional work, keeping the largest mandatory allocation as a floor.
        // A subsequent failure in this mode retains the full recovery gates.
        job.workspace = Workspace::Compact;
        job.required = job.retry_floor;
        job.peer_commit_at_failure = UINT64_MAX;
    }
    set_admission_locked(job, 0);
    job.wake = {};
    if (job.manager_index != SIZE_MAX) {
        auto *last = jobs_.back();
        jobs_[job.manager_index] = last;
        last->manager_index = job.manager_index;
        jobs_.pop_back();
        job.manager_index = SIZE_MAX;
    }
    // A waiter can use the refunded reservation or become the next probe.
    // Wake on the final job too so the monitor can disarm the active timer.
    if (!waiters_.empty() || jobs_.empty()) SetEvent(change_);
}
void NativeMemoryManager::set_wake(NativeMemoryJob &job, std::function<void()> wake) {
    std::lock_guard<std::mutex> lock(mutex_);
    job.wake = std::move(wake);
    if (job.revoked.load(std::memory_order_acquire)) {
        SetEvent(change_);
    }
}
void NativeMemoryManager::revoke_locked(NativeMemoryJob &job) {
    if (job.revoked.exchange(true, std::memory_order_acq_rel)) return;
    job.cancel->store(true, std::memory_order_release);
}
void NativeMemoryManager::failed_locked(NativeMemoryJob &job, std::uint64_t required, std::int64_t headroom,
                                        std::uint64_t denied_bytes) {
    // A replay can be withdrawn before it reaches the allocation that failed
    // last time. Keep that observed workspace instead of relearning a smaller
    // prefix forever under contention. Only a concrete mandatory denial sets
    // the minimum size for a lower-workspace retry.
    job.required = (std::max)(job.required, required);
    job.retry_floor = (std::max)(job.retry_floor, denied_bytes);
    // Compare external capacity after refunding this attempt, not the extra
    // room produced merely by freeing its own dictionaries/admission.
    job.retry_headroom = headroom + static_cast<std::int64_t>(job.committed + job.admission);
}
void NativeMemoryManager::retry(NativeMemoryJob &job) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!job.revoked.load(std::memory_order_acquire) && !job.denied.load(std::memory_order_acquire))
        failed_locked(job, (std::max)(job.peak, job.committed + quantum), sample_locked(true));
    revoke_locked(job);
    SetEvent(change_);
}
void *NativeMemoryManager::allocate(NativeMemoryJob &job, std::size_t size, bool optional,
                                    void *commit_address) noexcept {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        if (job.revoked.load(std::memory_order_acquire) || (optional && !job.may_expand())) return nullptr;
        const auto wanted = commitment(size);
        // A run of small blocks may open many lanes before a large block
        // arrives. Enforce the shared ceiling on actual, page-rounded growth.
        if (optional && wanted > optional_limit_ - optional_bytes_) return nullptr;
        const auto total = wanted > UINT64_MAX - job.committed ? UINT64_MAX : job.committed + wanted;
        if (!optional) job.peak = (std::max)(job.peak, total);
        const auto credit = optional ? 0 : (std::min)(wanted, job.admission);
        const auto unreserved = wanted - credit;
        const auto fits = [&](std::int64_t room) {
            // A funded mandatory allocation can finish rebuilding within the
            // shared recovery margin. New and optional commitments still need
            // room above the normal reserve.
            return !optional && unreserved == 0 ? room >= -recovery_margin_ : can_fit(room, unreserved);
        };
        auto headroom = sample_locked();
        // Do not deny a legal allocation on an old external snapshot. A low
        // Windows notification also bypasses the ledger's normal fast path.
        if (!fits(headroom) ||
            (low_ && WaitForSingleObject(low_, 0) == WAIT_OBJECT_0)) headroom = sample_locked(true);
        if (!fits(headroom)) {
            // Let existing codec fallbacks (e.g. MT -> serial) work first.
            // Only an unsuccessful attempt is replayed for this denial.
            // Reclaim on the monitor: global-new callers may already hold a
            // writer/registry mutex, so inline cache reclaim can deadlock.
            reclaim_requested_ = true;
            if (!optional) {
                failed_locked(job, total, headroom, wanted);
                job.denied.store(true, std::memory_order_release);
            }
            SetEvent(change_);
            return nullptr;
        }
        // Serialize only large commitments: no stale availability snapshot can
        // admit several simultaneous dictionaries against the same free bytes.
        const DWORD type = commit_address ? MEM_COMMIT : MEM_RESERVE | MEM_COMMIT;
        void *result = VirtualAlloc(commit_address, size, type, PAGE_READWRITE);
        if (!result) {
            // Freeing this attempt is not evidence of external recovery. Wait
            // for capacity beyond its fully-refunded budget, avoiding a rapid
            // fail/replay loop when Windows rejects an optimistic sample.
            // External commit may have shrunk since the ledger's last sample.
            // Its old optimistic value must not become a permanent retry gate.
            headroom = sample_locked(true);
            if (!optional) {
                // A process tree can exhaust its Job limit even when the OS
                // sample shows ample space. A peer dictionary refund can then
                // fund a replay without any increase in system headroom.
                job.peer_commit_at_failure = 0;
                for (const auto *peer : jobs_)
                    if (peer != &job) job.peer_commit_at_failure += peer->committed;
                failed_locked(job, total, headroom, wanted);
                job.denied.store(true, std::memory_order_release);
            }
            changed();
            return nullptr;
        }
        if (!commit_address) {
            try {
                std::lock_guard<std::mutex> allocation_lock(allocations_mutex);
                BookkeepingScope bookkeeping_scope;
                allocations.emplace(result, Allocation{&job, size, optional ? wanted : 0});
            } catch (...) { VirtualFree(result, 0, MEM_RELEASE); throw; }
        }
        set_admission_locked(job, job.admission - credit);
        job.committed += wanted;
        if (optional) {
            job.workspace = Workspace::Expanded;
            optional_bytes_ += wanted;
            job.peak = (std::max)(job.peak, total);
        }
        else if (job.retry_floor && wanted >= job.retry_floor && !job.denied.load(std::memory_order_relaxed))
            job.retry_floor = 0;
        cached_headroom_ -= static_cast<std::int64_t>(wanted);
        if (!optional && job.admission && job.committed >= job.required) {
            // The observed dictionary workspace is now funded. Reconcile the
            // small allocations made while rebuilding it, then return the
            // temporary cushion so it cannot suppress useful concurrency.
            set_admission_locked(job, 0);
            sample_locked(true);
        }
        return result;
    } catch (...) { if (!optional) retry(job); return nullptr; }
}
std::size_t NativeMemoryManager::parallel_budget(NativeMemoryJob &job, std::size_t free_credits) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (job.revoked.load(std::memory_order_acquire) || !job.may_expand()) return 0;
    // Size speculative growth by the worker's still-idle CPU workspaces. The
    // OS reserve and all replay admissions remain intact. The actual allocations
    // are charged independently, so concurrent decisions cannot spend OS room twice.
    const auto room = sample_locked();
    const auto capacity = (std::min)(optional_limit_, workspace_bytes(free_credits));
    if (room <= 0 || optional_bytes_ >= capacity) return 0;
    return static_cast<std::size_t>((std::min)(capacity - optional_bytes_, static_cast<std::uint64_t>(room)));
}
void NativeMemoryManager::consume_history(SunpackMemoryReservation &history) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    optional_bytes_ -= std::exchange(history.borrowed, 0);
}
void NativeMemoryManager::released(NativeMemoryJob &job, void *address, std::size_t size, std::size_t borrowed) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    // Keep the OS release and ledger refund indivisible with respect to a
    // fresh sample; otherwise an intervening query could refund it twice.
    if (!VirtualFree(address, 0, MEM_RELEASE)) return;
    const auto bytes = commitment(size);
    job.committed -= bytes;
    optional_bytes_ -= borrowed;
    cached_headroom_ += static_cast<std::int64_t>(bytes);
    // A refund needs an immediate recheck only for parked jobs or live pressure.
    if (!waiters_.empty() || cached_headroom_ < static_cast<std::int64_t>(reserved_bytes_))
        SetEvent(change_);
}
// A helper can outlive its caller. Charge only free headroom, never a
// decoder's admission. A worker shared by the queue has no owning job.
bool NativeMemoryManager::may_start_helper(NativeMemoryJob *job, std::size_t headroom) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (job && (job->revoked.load(std::memory_order_acquire) || !job->may_expand())) return false;
    if (can_fit(sample_locked(headroom != 0), headroom)) {
        if (job) job->workspace = Workspace::Expanded;
        return true;
    }
    reclaim_requested_ = true;
    SetEvent(change_);
    return false;
}
bool NativeMemoryManager::may_start_thread(NativeMemoryJob &job) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (job.revoked.load(std::memory_order_acquire)) return false;
    auto headroom = sample_locked();
    if (headroom + static_cast<std::int64_t>(job.admission) < 0) headroom = sample_locked(true);
    if (headroom + static_cast<std::int64_t>(job.admission) >= 0) return true;
    // No per-thread memory accounting. Avoid entering the Windows loader while
    // already under pressure; its initial stack growth cannot run our callbacks.
    job.denied.store(true, std::memory_order_release);
    failed_locked(job, job.committed + quantum, headroom);
    SetEvent(change_);
    return false;
}
void NativeMemoryManager::park(NativeMemoryJob &job, const std::atomic<bool> &cancel,
                               std::function<void(bool)> ready, WaitNotice notice) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!stopping_) {
            if (job.retry_headroom != INT64_MAX) job.retry_headroom -= static_cast<std::int64_t>(job.committed);
            waiters_.push_back({&job, &cancel, std::move(ready), std::move(notice)});
            changed();
            return;
        }
    }
    // An already-revoked decoder can finish draining after the monitor stops.
    // Return it to the executor to acknowledge cancellation, never strand it.
    ready(false);
}
void NativeMemoryManager::monitor() {
    bool low_seen = false;
    for (;;) {
        bool active;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            active = !jobs_.empty() || !waiters_.empty() || stopping_;
        }
        HANDLE handles[2]{change_, low_seen ? high_ : low_};
        const DWORD count = active && handles[1] ? 2 : 1;
        // Windows notifications have a middle zone and cannot express our
        // reserve. Sampling is active-only; low-memory events bypass the cached
        // ledger immediately. Idle workers have no timer or polling activity.
        const auto event = WaitForMultipleObjects(count, handles, FALSE, active ? 250 : INFINITE);
        BOOL low = FALSE;
        if (low_) QueryMemoryResourceNotification(low_, &low);
        low_seen = low != FALSE;
        std::vector<std::function<void()>> callbacks;
        bool stopped;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            auto headroom = sample_locked(event == WAIT_OBJECT_0 + 1 || event == WAIT_TIMEOUT);
            const bool reclaim = !stopping_ && (reclaim_requested_ || cached_headroom_ < 0);
            reclaim_requested_ = false;
            if (reclaim && reclaim_) {
                lock.unlock();
                try { reclaim_(); }
                catch (const std::bad_alloc &) { /* Reclaim is best effort under pressure. */ }
                lock.lock();
                headroom = sample_locked(true);
            }
            stopped = stopping_;
            // Temporary codec and writer workspace can cross the admission
            // threshold. Use one existing per-credit cushion across the
            // worker before withdrawing funded replays or live dictionaries.
            if (headroom < -recovery_margin_ && reserved_bytes_ != 0) {
                for (auto *job : jobs_) set_admission_locked(*job, 0);
                headroom = cached_headroom_;
            }
            if (!stopped && headroom < -recovery_margin_) {
                std::uint64_t retiring = 0;
                NativeMemoryJob *victim = nullptr;
                for (auto *job : jobs_) {
                    if (job->revoked.load(std::memory_order_acquire)) retiring += job->committed;
                    else if (job->running && job->committed && (!victim || victim->committed < job->committed)) victim = job;
                }
                if (victim && retiring < static_cast<std::uint64_t>(-(headroom + recovery_margin_))) {
                    failed_locked(*victim, victim->peak, headroom);
                    revoke_locked(*victim);
                }
            }
            bool progressing = false;
            std::uint64_t live_commit = 0;
            for (auto *job : jobs_) {
                live_commit += job->committed;
                progressing |= job->running || job->admission != 0;
                if (job->wake && job->revoked.load(std::memory_order_relaxed)) {
                    // The monitor owns this wake now. Run it outside the
                    // memory mutex, since it can take a writer/registry lock.
                    callbacks.push_back(std::exchange(job->wake, {}));
                }
            }
            // Compact once and account for newly admitted jobs in this pass.
            // The mutex keeps all other job reservations stable.
            auto kept = waiters_.begin();
            for (auto it = waiters_.begin(); it != waiters_.end(); ++it) {
                auto &waiter = *it;
                auto &job = *waiter.job;
                const bool canceled = stopped || waiter.cancel->load(std::memory_order_acquire);
                const auto available = cached_headroom_ - static_cast<std::int64_t>(reserved_bytes_);
                // Retained replay metadata is already in process commitment;
                // reserve only the additional workspace, never charge it twice.
                const auto needed = (std::max)(job.retry_floor,
                    job.required > job.committed ? job.required - job.committed : 0);
                // Replays also recreate their small codec/IO workspace. Do not
                // wake a whole wave using dictionary bytes alone. This is the
                // same coarse, measured per-credit cushion as the reserve;
                // ordinary task admission and CPU credits are unchanged.
                const auto reservation = needed > UINT64_MAX - small_workspace_bytes_per_credit
                    ? UINT64_MAX : needed + small_workspace_bytes_per_credit;
                // The observed workspace may include optional buffers. Allow
                // a lower-memory probe after real growth, provided it can fund
                // a known mandatory allocation in full.
                const bool growth = available >= static_cast<std::int64_t>(quantum) &&
                    job.retry_headroom <= available - static_cast<std::int64_t>(quantum);
                // Always permit one otherwise-fitting task even if the extra
                // cushion cannot fit; the fixed reserve protects that probe.
                const bool fits = can_fit(available, job.retry_floor) &&
                    (can_fit(available, reservation) ||
                    (!progressing && can_fit(available, needed)) || growth) &&
                    (job.peer_commit_at_failure == UINT64_MAX || available > job.retry_headroom ||
                     live_commit + reserved_bytes_ < job.peer_commit_at_failure);
                if (canceled || fits) {
                    if (!canceled) {
                        set_admission_locked(job, (std::min)(reservation, static_cast<std::uint64_t>(available)));
                        progressing |= job.admission != 0;
                        add_job_locked(job);
                        live_commit += job.committed;
                    }
                    callbacks.push_back([waiter = std::move(waiter), canceled
#ifdef SUP7Z_DEBUG
                                         , available
#endif
                    ]() mutable {
                        if (waiter.announced && waiter.notice) {
                            waiter.notice(false
#ifdef SUP7Z_DEBUG
                                          , available, waiter.job->required
#endif
                            );
                        }
                        waiter.ready(!canceled);
                    });
                } else {
                    if (!waiter.announced && !progressing && waiter.notice) {
                        waiter.announced = true;
                        callbacks.push_back([notice = waiter.notice
#ifdef SUP7Z_DEBUG
                                             , available, needed = job.required
#endif
                        ] {
                            notice(true
#ifdef SUP7Z_DEBUG
                                   , available, needed
#endif
                            );
                        });
                    }
                    if (kept != it) *kept = std::move(waiter);
                    ++kept;
                }
            }
            waiters_.erase(kept, waiters_.end());
            if (jobs_.empty() && waiters_.empty()) {
                // A burst of withdrawals can grow both vectors to the
                // admission queue's size. Keep a small reusable allocation.
                constexpr std::size_t warm_capacity = 64;
                if (jobs_.capacity() > warm_capacity) decltype(jobs_){}.swap(jobs_);
                if (waiters_.capacity() > warm_capacity) decltype(waiters_){}.swap(waiters_);
            }
        }
        for (auto &callback : callbacks) callback();
        if (stopped) return;
    }
}
}

extern "C" {
void *sunpack_decoder_allocate(void *, size_t size) {
    if (size >= SUNPACK_LARGE_ALLOCATION && context) return sunpack_memory_alloc(size);
    return std::malloc(size);
}
void sunpack_decoder_free(void *, void *address) { if (!sunpack_memory_free(address)) std::free(address); }
void *sunpack_memory_current_context() { return bookkeeping ? nullptr : context; }
void *sunpack_memory_exchange_context(void *value) { auto previous = context; context = value; return previous; }
int sunpack_memory_may_start_thread(void *value) {
    auto *job = static_cast<sunpack::sevenzip::NativeMemoryJob *>(value);
    return !job || job->owner.may_start_thread(*job);
}
int sunpack_memory_can_borrow(size_t size) {
    return sunpack::sevenzip::native_current_job_allows_parallelism(size);
}
size_t sunpack_decoder_cache_share(unsigned streams) {
    // A stream can migrate between cache domains. Do not sum the capacities
    // of unrelated processor groups or assume that workers are pinned.
    static const size_t cache = []() noexcept -> size_t {
        DWORD bytes = 0;
        GetLogicalProcessorInformationEx(RelationCache, nullptr, &bytes);
        if (!bytes) return 0;
        std::unique_ptr<BYTE[]> data(new (std::nothrow) BYTE[bytes]);
        if (!data || !GetLogicalProcessorInformationEx(RelationCache,
                reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(data.get()), &bytes))
            return 0;
        size_t smallest = SIZE_MAX;
        for (size_t offset = 0; offset < bytes;) {
            constexpr size_t minimum = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Cache) +
                                       sizeof(CACHE_RELATIONSHIP);
            if (bytes - offset < minimum) return 0;
            const auto &entry = *reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *>(data.get() + offset);
            if (entry.Size < minimum || entry.Size > bytes - offset) return 0;
            const auto &c = entry.Cache;
            if (c.Level == 3 && (c.Type == CacheUnified || c.Type == CacheData) &&
                c.CacheSize && c.CacheSize != MAXDWORD)
                smallest = (std::min)(smallest, static_cast<size_t>(c.CacheSize));
            offset += entry.Size;
        }
        return smallest == SIZE_MAX ? 0 : smallest;
    }();
    return cache && streams ? cache / streams
                            : sunpack::sevenzip::NativeMemoryManager::small_workspace_bytes_per_credit;
}
size_t sunpack_memory_parallel_budget(void *cpu_context) {
    auto *job = sunpack::sevenzip::current_native_memory_job();
    auto *cpu = static_cast<sunpack::sevenzip::NativeCpuJobContext *>(cpu_context);
    if (!job || !cpu) return SIZE_MAX;
    const auto free = cpu->available_credits();
    return free ? job->owner.parallel_budget(*job, free) : 0;
}
void *sunpack_memory_alloc(size_t size) {
    auto *job = static_cast<sunpack::sevenzip::NativeMemoryJob *>(context);
    return job ? job->owner.allocate(*job, size) : nullptr;
}
void *sunpack_memory_try_alloc(size_t size) {
    auto *job = static_cast<sunpack::sevenzip::NativeMemoryJob *>(sunpack_memory_current_context());
    return job ? job->owner.allocate(*job, size, true) : nullptr;
}
static int reserve_memory(SunpackMemoryReservation *reservation, size_t size) {
    void *base = VirtualAlloc(nullptr, size, MEM_RESERVE, PAGE_NOACCESS);
    if (!base) return 0;
    *reservation = {base, sunpack_memory_current_context(), 0, 0};
    return 1;
}
static int commit_range(SunpackMemoryReservation *reservation, void *address, size_t size, bool optional) {
    auto *job = static_cast<sunpack::sevenzip::NativeMemoryJob *>(reservation->owner);
    void *result = job ? job->owner.allocate(*job, size, optional, address)
                       : VirtualAlloc(address, size, MEM_COMMIT, PAGE_READWRITE);
    if (!result) return 0;
    reservation->committed += size;
    if (optional) reservation->borrowed += commitment(size);
    return 1;
}
static int commit_memory(SunpackMemoryReservation *reservation, void *address, size_t size) {
    return commit_range(reservation, address, size, false);
}
int sunpack_memory_extend(SunpackMemoryReservation *reservation, size_t end, int optional) {
    const auto start = reservation->committed;
    end = commitment(end);
    return end <= start || commit_range(reservation, static_cast<BYTE *>(reservation->base) + start,
                                        end - start, optional != 0);
}
int sunpack_memory_grow_history(SunpackMemoryReservation *r, size_t end, size_t extent) {
    if (end > extent) return 0;
    const auto start = r->committed;
    if (end <= start) return 1;
    // Only the next increment can still be speculative. Grow geometrically
    // up to one allocation quantum, falling back to the exact block on denial.
    auto *job = static_cast<sunpack::sevenzip::NativeMemoryJob *>(r->owner);
    if (job && r->borrowed) job->owner.consume_history(*r);
    const auto ahead = start + (std::min)({start, extent - start, SUNPACK_LARGE_ALLOCATION});
    return (ahead > end && sunpack_memory_extend(r, ahead, true)) ||
           sunpack_memory_extend(r, end, false);
}
static void release_memory(SunpackMemoryReservation *reservation) {
    auto *job = static_cast<sunpack::sevenzip::NativeMemoryJob *>(reservation->owner);
    if (job) job->owner.released(*job, reservation->base, reservation->committed, reservation->borrowed);
    else VirtualFree(reservation->base, 0, MEM_RELEASE);
    *reservation = {};
}
const SunpackMemoryReservationOps sunpack_memory_reservation_ops = {
    reserve_memory, commit_memory, release_memory
};
size_t sunpack_memory_size(void *address) {
    if ((reinterpret_cast<std::uintptr_t>(address) & 65535) != 0 || !address ||
        !allocations_ready.load(std::memory_order_acquire)) return 0;
    std::lock_guard<std::mutex> lock(allocations_mutex);
    const auto found = allocations.find(address);
    return found == allocations.end() ? 0 : found->second.size;
}
int sunpack_memory_free(void *address) {
    if ((reinterpret_cast<std::uintptr_t>(address) & 65535) != 0 || !address || bookkeeping ||
        !allocations_ready.load(std::memory_order_acquire)) return 0;
    Allocation allocation{};
    {
        std::lock_guard<std::mutex> lock(allocations_mutex);
        BookkeepingScope bookkeeping_scope;
        const auto found = allocations.find(address);
        if (found == allocations.end()) return 0;
        allocation = found->second;
        allocations.erase(found);
        // MSVC keeps the bucket array after the last managed allocation drains.
        if (allocations.empty() && allocations.bucket_count() > 256) {
            try { decltype(allocations){}.swap(allocations); }
            catch (const std::bad_alloc &) { /* Keep the reusable empty table under pressure. */ }
        }
    }
    allocation.job->owner.released(*allocation.job, address, allocation.size, allocation.borrowed);
    return 1;
}
}
