#pragma once
#include "decoder_memory.h"
#include <Windows.h>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace sunpack::sevenzip {

class NativeMemoryManager;
struct NativeMemoryJob final {
    explicit NativeMemoryJob(NativeMemoryManager &owner) : owner(owner) {}
    NativeMemoryManager &owner;
    std::shared_ptr<std::atomic<bool>> cancel = std::make_shared<std::atomic<bool>>(false);
    std::atomic<bool> revoked{false};
    std::atomic<bool> denied{false};
    std::function<void()> wake;
    // The manager mutex protects all non-atomic fields.
    enum class Workspace { Normal, Expanded, Compact } workspace = Workspace::Normal;
    bool may_expand() const noexcept {
        return workspace != Workspace::Compact && !denied.load(std::memory_order_relaxed);
    }
    std::uint64_t committed = 0, peak = 0, admission = 0;
    std::uint64_t required = 0; // observed failed workspace, retained across early replay withdrawals
    std::uint64_t retry_floor = 0; // denied mandatory allocation, excluding other live workspace
    // Only a rejected OS commitment needs evidence of a real capacity change.
    std::uint64_t peer_commit_at_failure = UINT64_MAX;
    std::int64_t retry_headroom = INT64_MAX;
    std::size_t manager_index = SIZE_MAX; // index of a running job or its pending admission
    bool running = false;
};

// One arbitrator per worker. No Python scheduling or per-codec memory policy.
class NativeMemoryManager final {
public:
#ifdef SUP7Z_DEBUG
    using WaitNotice = std::function<void(bool, std::int64_t, std::uint64_t)>;
    using Query = std::function<std::int64_t()>; // headroom after reserve and unresident commitment
#else
    using WaitNotice = std::function<void(bool)>;
#endif
    static constexpr std::uint64_t small_workspace_bytes_per_credit = 16ULL << 20;
    static constexpr std::uint64_t fixed_reserve = 128ULL << 20;
    static constexpr std::uint64_t workspace_bytes(std::size_t credits) noexcept {
        constexpr auto maximum = (std::uint64_t{INT64_MAX} - fixed_reserve) / small_workspace_bytes_per_credit;
        return (credits > maximum ? maximum : credits) * small_workspace_bytes_per_credit;
    }
    // Fixed recovery room plus the measured small-workspace growth per CPU
    // credit. Use nominal capacity, not live credits: releasing an attempt
    // must not lower its own recovery threshold or cause reserve oscillation.
    static constexpr std::uint64_t default_reserve_bytes(std::size_t cpu_credits = 1) noexcept {
        return fixed_reserve + workspace_bytes(cpu_credits ? cpu_credits : 1);
    }
    explicit NativeMemoryManager(std::uint64_t reserve_bytes = default_reserve_bytes(),
                                 std::function<void()> reclaim = {}
#ifdef SUP7Z_DEBUG
                                 , Query query = {}
#endif
                                 , std::size_t cpu_credits = SIZE_MAX);
    ~NativeMemoryManager();
    NativeMemoryManager(const NativeMemoryManager &) = delete;
    NativeMemoryManager &operator=(const NativeMemoryManager &) = delete;

    void begin(NativeMemoryJob &job);
    void set_wake(NativeMemoryJob &job, std::function<void()> wake);
    void end(NativeMemoryJob &job);
    void retry(NativeMemoryJob &job); // explicit allocation failure at the task boundary
    // Park without occupying an execution thread. The manager calls ready
    // outside its mutex; a resumed job already owns its next admission credit.
    void park(NativeMemoryJob &job, const std::atomic<bool> &cancel,
              std::function<void(bool)> ready, WaitNotice notice = {});
    void changed() noexcept;
    void stop() noexcept;
    void *allocate(NativeMemoryJob &job, std::size_t size, bool optional = false,
                   void *commit_address = nullptr) noexcept;
    bool may_start_thread(NativeMemoryJob &job) noexcept;
    bool may_start_helper(NativeMemoryJob *job = nullptr, std::size_t headroom = 0) noexcept;
    std::size_t parallel_budget(NativeMemoryJob &job, std::size_t free_credits) noexcept;
    void consume_history(SunpackMemoryReservation &history) noexcept;
    void released(NativeMemoryJob &job, void *address, std::size_t size, std::size_t borrowed) noexcept;
    static std::int64_t query_windows(std::uint64_t reserve_bytes) noexcept;

private:
    std::int64_t sample_locked(bool fresh = false);
    void add_job_locked(NativeMemoryJob &job);
    void set_admission_locked(NativeMemoryJob &job, std::uint64_t bytes) noexcept;
    void failed_locked(NativeMemoryJob &job, std::uint64_t required, std::int64_t headroom,
                       std::uint64_t denied_bytes = 0);
    void revoke_locked(NativeMemoryJob &job);
    void monitor();
    const std::uint64_t reserve_bytes_;
    const std::uint64_t optional_limit_;
    const std::int64_t recovery_margin_;
    std::function<void()> reclaim_;
#ifdef SUP7Z_DEBUG
    Query query_;
#endif
    std::mutex mutex_;
    std::vector<NativeMemoryJob *> jobs_;
    struct Waiter {
        NativeMemoryJob *job;
        const std::atomic<bool> *cancel;
        std::function<void(bool)> ready;
        WaitNotice notice;
        bool announced = false;
    };
    std::vector<Waiter> waiters_;
    HANDLE change_ = nullptr, low_ = nullptr, high_ = nullptr;
    std::thread thread_;
    bool stopping_ = false;
    bool reclaim_requested_ = false;
    std::int64_t cached_headroom_ = 0;
    std::uint64_t reserved_bytes_ = 0;
    std::uint64_t optional_bytes_ = 0;
    ULONGLONG sampled_at_ = 0;
    std::atomic<bool> resample_{true};
};

class NativeMemoryScope final {
public:
    explicit NativeMemoryScope(NativeMemoryJob *job) : previous_(sunpack_memory_exchange_context(job)) {}
    ~NativeMemoryScope() { sunpack_memory_exchange_context(previous_); }
private:
    void *previous_;
};
inline NativeMemoryJob *current_native_memory_job() noexcept {
    return static_cast<NativeMemoryJob *>(sunpack_memory_current_context());
}
inline bool native_current_job_allows_parallelism(std::size_t headroom = 0) noexcept {
    auto *job = current_native_memory_job();
    return !job || job->owner.may_start_helper(job, headroom);
}
inline std::shared_ptr<std::atomic<bool>> native_job_cancel_token() noexcept {
    const auto *job = current_native_memory_job();
    return job ? job->cancel : nullptr;
}
inline bool native_job_cancelled() noexcept {
    const auto *job = current_native_memory_job();
    return job && job->cancel->load(std::memory_order_acquire);
}
}
