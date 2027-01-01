#pragma once

#include "sevenzip_sdk.hpp"
#include "native_memory.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <utility>

namespace sunpack::sevenzip
{
    // Shared by all volumes of one worker. Only directory flushes use this
    // pool; a blocked filesystem call must not occupy an archive executor.
    class DirectorySyncPool final
    {
        using Clock = std::chrono::steady_clock;
        static constexpr unsigned kHelpers = 63;

    public:
        explicit DirectorySyncPool(std::chrono::milliseconds timeout = {},
                                   std::function<void()> wake = {})
            : timeout_(timeout), wake_(std::move(wake)) {}

        ~DirectorySyncPool() { if (pool_) CloseThreadpool(pool_); }
        DirectorySyncPool(const DirectorySyncPool &) = delete;
        DirectorySyncPool &operator=(const DirectorySyncPool &) = delete;

        enum class Dispatch { busy, unavailable, complete };

#ifdef SUP7Z_DEBUG
        bool fail_next_work_for_test = false;
#endif

        template<class Work>
        Dispatch try_run(Work &work, std::size_t remaining) noexcept
        {
            const auto groups = remaining / 4;
            if (!groups) return Dispatch::unavailable;
            unsigned helpers;
            PTP_WORK task;
            TP_CALLBACK_ENVIRON env;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (retiring_) return Dispatch::unavailable;
                helpers = static_cast<unsigned>((std::min<std::size_t>)(available_, groups));
                if (!helpers) return Dispatch::busy;
                // Check only when actually admitting a group. Allow for
                // loader and stack growth beyond the initial 16 KiB commit.
                const auto outstanding = kHelpers - available_ + helpers;
                if (!native_current_job_allows_parallelism(outstanding * 64 * 1024))
                    return Dispatch::unavailable;
                if (!pool_) pool_ = create_pool();
                if (!pool_) return Dispatch::unavailable;

                InitializeThreadpoolEnvironment(&env);
                SetThreadpoolCallbackPool(&env, pool_);
#ifdef SUP7Z_DEBUG
                if (std::exchange(fail_next_work_for_test, false)) task = nullptr;
                else
#endif
                    task = CreateThreadpoolWork(Work::work, &work, &env);
                available_ -= helpers;
                if (!task) retiring_ = true;
            }
            const auto status = task ? Dispatch::complete : Dispatch::unavailable;
            if (task)
            {
                for (unsigned n = 0; n < helpers; ++n) SubmitThreadpoolWork(task);
                work.run();
                // All paths claimed or a flush failed. The callbacks must
                // stop using the caller's paths before replay or reclamation.
                WaitForThreadpoolWorkCallbacks(task, TRUE);
                CloseThreadpoolWork(task);
            }
            DestroyThreadpoolEnvironment(&env);
            release(helpers);
            return status;
        }

        std::optional<Clock::time_point> reap_idle(Clock::time_point now, bool &reclaimed) noexcept
        {
            PTP_POOL retired;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (!pool_ || available_ != kHelpers) return {};
                if (now < deadline_) return deadline_;
                retired = std::exchange(pool_, nullptr);
            }
            CloseThreadpool(retired);
            reclaimed = true;
            return {};
        }

        // Memory pressure can arrive while callbacks are running. Never
        // block the memory monitor on their I/O or admit more helpers.
        void reclaim() noexcept
        {
            PTP_POOL retired;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (available_ != kHelpers)
                {
                    retiring_ = true;
                    return;
                }
                retired = std::exchange(pool_, nullptr);
            }
            if (retired) CloseThreadpool(retired);
        }

    private:
        static PTP_POOL create_pool() noexcept
        {
            const auto pool = CreateThreadpool(nullptr);
            if (!pool) return nullptr;
            SetThreadpoolThreadMaximum(pool, kHelpers);
            // Keep the worker's full stack reserve, but commit less up front
            // for these shallow callbacks than for archive decoding.
            TP_POOL_STACK_INFORMATION stack{1U << 20, 16U << 10};
            if (SetThreadpoolStackInformation(pool, &stack)) return pool;
            CloseThreadpool(pool);
            return nullptr;
        }

        void release(unsigned helpers) noexcept
        {
            PTP_POOL retired = nullptr;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                available_ += helpers;
                if (available_ != kHelpers) return;
                if (retiring_ || timeout_ == std::chrono::milliseconds::zero())
                {
                    retired = std::exchange(pool_, nullptr);
                    retiring_ = false;
                }
                else deadline_ = Clock::now() + timeout_;
            }
            if (retired) CloseThreadpool(retired);
            else if (wake_) wake_();
        }

        const std::chrono::milliseconds timeout_;
        const std::function<void()> wake_;
        std::mutex mutex_;
        PTP_POOL pool_ = nullptr;
        unsigned available_ = kHelpers;
        bool retiring_ = false;
        Clock::time_point deadline_{};
    };
}
