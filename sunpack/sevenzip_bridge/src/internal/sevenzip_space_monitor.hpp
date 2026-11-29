#pragma once

#include "sevenzip_space_gate.hpp"
#include "sevenzip_volume_state.hpp"

#ifdef _WIN32

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <utility>
#include <vector>

namespace sunpack::sevenzip
{
    // The maintenance thread owns deadlines and publishes results. Potentially
    // blocking volume queries run on the Windows thread pool.
    class VolumeSpaceMonitor final
    {
        using Clock = std::chrono::steady_clock;

    public:
        struct Options
        {
            std::chrono::milliseconds poll_interval{1000};
            std::chrono::milliseconds status_report_interval{15000};
        };

        using BlockedProvider = std::function<std::vector<VolumeStatePtr>()>;
#ifdef SUP7Z_DEBUG
        using Query = std::function<void(VolumeSpaceSample &)>;
#endif
        VolumeSpaceMonitor(Options options, BlockedProvider provider, VolumeSpaceChangeSink status
#ifdef SUP7Z_DEBUG
                           , std::shared_ptr<const Query> query = {}
#endif
                           )
            : options_(options), provider_(std::move(provider)), status_(std::move(status))
#ifdef SUP7Z_DEBUG
              , query_(std::move(query))
#endif
        {
            if (options_.poll_interval <= std::chrono::milliseconds::zero())
                options_.poll_interval = std::chrono::milliseconds{1000};
            options_.status_report_interval = (std::max)(options_.poll_interval, options_.status_report_interval);
        }

        ~VolumeSpaceMonitor() { stop(); }

        void wake() noexcept
        {
            {
                std::lock_guard<std::mutex> lock(notifications_->mutex);
                notifications_->recheck = true;
            }
            notifications_->changed.notify_one();
        }

        void stop() noexcept
        {
            std::unique_ptr<Request> completed;
            {
                std::lock_guard<std::mutex> lock(notifications_->mutex);
                notifications_->stopping.store(true, std::memory_order_relaxed);
                completed = std::move(notifications_->completed);
            }
            notifications_->changed.notify_one();
            while (completed) pop(completed);
        }

        bool wait_for_work(std::optional<Clock::time_point> deadline) noexcept
        {
            auto &signal = *notifications_;
            std::unique_lock<std::mutex> lock(signal.mutex);
            const auto ready = [&] {
                return signal.stopping.load(std::memory_order_relaxed) || signal.recheck || signal.completed;
            };
            if (deadline) signal.changed.wait_until(lock, *deadline, ready);
            else signal.changed.wait(lock, ready);
            signal.recheck = false;
            return !signal.stopping.load(std::memory_order_relaxed);
        }

        void tick(Clock::time_point now) noexcept
        {
            std::unique_ptr<Request> completed;
            {
                std::lock_guard<std::mutex> lock(notifications_->mutex);
                if (notifications_->stopping.load(std::memory_order_relaxed)) return;
                completed = std::move(notifications_->completed);
            }
            while (completed)
            {
                const auto result = pop(completed);
                if (auto state = result->volume.lock())
                {
                    state->space_sample_pending = false;
                    publish(*state->space_gate, result->sample, now);
                }
            }

            // An empty snapshot can retire only the blocked generation it observed.
            auto generation = sampling_generation_.load(std::memory_order_relaxed);
            if ((generation & 1) == 0 || now < next_poll_at_) return;
            next_poll_at_ = now + options_.poll_interval;

            std::vector<VolumeStatePtr> states;
            try { states = provider_(); }
            catch (...) { return; }

            if (states.empty())
            {
                next_poll_at_ = {};
                sampling_generation_.compare_exchange_strong(
                    generation, generation & ~std::uint64_t{1}, std::memory_order_relaxed);
                return;
            }

            for (const auto &state : states)
            {
                if (notifications_->stopping.load(std::memory_order_relaxed)) return;
                if (!state || !state->space_gate || state->space_sample_pending) continue;
                try
                {
                    auto sample = state->space_gate->space_sample();
                    // An unresolved volume has no filesystem query to run.
                    if (sample.root.empty())
                    {
                        publish(*state->space_gate, sample, now);
                        continue;
                    }
                    auto *request = new Request{state, notifications_, std::move(sample), {}
#ifdef SUP7Z_DEBUG
                                                , query_
#endif
                                                };
                    if (TrySubmitThreadpoolCallback(read_sample, request, nullptr))
                        state->space_sample_pending = true;
                    else
                        delete request;
                }
                catch (const std::bad_alloc &) { /* Retry on the next scheduled sample. */ }
            }
        }

        std::optional<Clock::time_point> next_poll_deadline() const noexcept
        {
            if ((sampling_generation_.load(std::memory_order_relaxed) & 1) == 0) return std::nullopt;
            return next_poll_at_;
        }

        void note_blocked() noexcept
        {
            auto generation = sampling_generation_.load(std::memory_order_relaxed);
            while (!sampling_generation_.compare_exchange_weak(
                generation, (generation + 2) | std::uint64_t{1}, std::memory_order_relaxed)) {}
            wake();
        }

    private:
        struct Notifications;
        struct Request
        {
            std::weak_ptr<VolumeState> volume;
            std::weak_ptr<Notifications> notifications;
            VolumeSpaceSample sample;
            std::unique_ptr<Request> next;
#ifdef SUP7Z_DEBUG
            std::shared_ptr<const Query> query;
#endif
        };

        struct Notifications
        {
            std::mutex mutex;
            std::condition_variable changed;
            std::unique_ptr<Request> completed;
            bool recheck = false;
            std::atomic_bool stopping{false};
        };

        static std::unique_ptr<Request> pop(std::unique_ptr<Request> &list) noexcept
        {
            auto result = std::move(list);
            list = std::move(result->next);
            return result;
        }

        static void CALLBACK read_sample(PTP_CALLBACK_INSTANCE instance, void *context) noexcept
        {
            auto result = std::unique_ptr<Request>(static_cast<Request *>(context));
            {
                const auto signal = result->notifications.lock();
                if (!signal || signal->stopping.load(std::memory_order_relaxed) || result->volume.expired()) return;
            }
            // Neither the volume nor the monitor is kept alive across the Win32 call.
            CallbackMayRunLong(instance);
#ifdef SUP7Z_DEBUG
            if (result->query)
            {
                try { (*result->query)(result->sample); }
                catch (...) { result->sample.error = ERROR_GEN_FAILURE; }
                result->query.reset();
            }
            else
#endif
                result->sample.read();
            if (result->volume.expired()) return;
            if (const auto signal = result->notifications.lock())
            {
                {
                    std::lock_guard<std::mutex> lock(signal->mutex);
                    if (signal->stopping.load(std::memory_order_relaxed)) return;
                    result->next = std::move(signal->completed);
                    signal->completed = std::move(result);
                }
                signal->changed.notify_one();
            }
        }

        void publish(VolumeSpaceGate &gate, const VolumeSpaceSample &sample, Clock::time_point now) noexcept
        {
            if (!gate.apply_space_sample(sample) || !status_) return;
            try
            {
                if (const auto status = gate.take_status_report(sample.episode, now, options_.status_report_interval))
                    status_(*status);
            }
            catch (...) { /* Status delivery cannot interrupt sampling. */ }
        }

        Options options_;
        BlockedProvider provider_;
        VolumeSpaceChangeSink status_;
        const std::shared_ptr<Notifications> notifications_ = std::make_shared<Notifications>();
#ifdef SUP7Z_DEBUG
        std::shared_ptr<const Query> query_;
#endif
        std::atomic<std::uint64_t> sampling_generation_{0};
        Clock::time_point next_poll_at_{};
    };
}

#endif
