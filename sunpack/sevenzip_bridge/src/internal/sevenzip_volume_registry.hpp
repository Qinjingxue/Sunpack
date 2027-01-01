#pragma once

#include "sevenzip_async_output.hpp"
#include "sevenzip_writer_meters.hpp"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace sunpack::sevenzip
{

    class VolumeWriterRegistry final
    {
    public:
        class Lease final
        {
        public:
            Lease() = default;
            Lease(VolumeWriterRegistry *registry, std::shared_ptr<AsyncFileWriter> writer)
                : registry_(registry), writer_(std::move(writer)) {}

            Lease(const Lease &) = delete;
            Lease &operator=(const Lease &) = delete;

            Lease(Lease &&other) noexcept
                : registry_(std::exchange(other.registry_, nullptr)),
                  writer_(std::move(other.writer_)) {}

            Lease &operator=(Lease &&other) noexcept
            {
                if (this != &other)
                {
                    reset();
                    registry_ = std::exchange(other.registry_, nullptr);
                    writer_ = std::move(other.writer_);
                }
                return *this;
            }

            ~Lease() { reset(); }

#ifdef SUP7Z_DEBUG
            bool valid() const noexcept { return writer_ != nullptr; }
            AsyncFileWriter &writer() const noexcept { return *writer_; }
#endif
            const std::shared_ptr<AsyncFileWriter> &writer_pointer() const noexcept { return writer_; }

            void reset() noexcept;

        private:
            VolumeWriterRegistry *registry_ = nullptr;
            std::shared_ptr<AsyncFileWriter> writer_;
        };

        const AsyncWriterConfig config;

        explicit VolumeWriterRegistry(AsyncWriterConfig writer_config,
                                      VolumeSpaceChangeSink sink = {},
                                      std::function<void()> on_reap_change = {});

        VolumeWriterRegistry(const VolumeWriterRegistry &) = delete;
        VolumeWriterRegistry &operator=(const VolumeWriterRegistry &) = delete;

        // Hold the lease until every writer job using it has been finished.
        Lease acquire(const std::string &key);

        bool has_member_window(std::string_view key) const noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto it = entries_.find(key);
            return it == entries_.end() || !it->second.writer || it->second.writer->has_member_window();
        }

#ifdef SUP7Z_DEBUG
        std::size_t volume_count() const noexcept;
        std::size_t volume_bucket_count() const noexcept;
#endif

        std::optional<std::chrono::steady_clock::time_point> reap_idle(
            std::chrono::steady_clock::time_point now, bool *reclaimed = nullptr);

        std::vector<VolumeSpaceGatePtr> blocked_volumes() const;
        void wake_all_writers() noexcept;
        void reclaim_idle_memory();

        // Called after all workers, maintenance, and leases have finished.
        void shutdown() noexcept
        {
            entries_.clear();
            directory_pool_->reclaim();
        }

    private:
        static constexpr std::size_t kMaxRetainedVolumeStates = 64;

        struct Entry
        {
            VolumeSpaceGatePtr gate;
            std::shared_ptr<AsyncFileWriter> writer;
            // A lease without a writer belongs to the thread initializing it.
            std::size_t leases = 0;
            std::chrono::steady_clock::time_point reap_deadline{};
        };

        void release(const std::string &key) noexcept;
        bool index_needs_compaction_locked() const noexcept;

        // gate 只在新建 entry 时创建并注入 sink；已有 entry 的 gate 不得重设。
        const VolumeSpaceChangeSink sink_;
        const std::function<void()> on_reap_change_;
        const std::shared_ptr<DirectorySyncPool> directory_pool_;
        mutable std::mutex mutex_;
        std::condition_variable writer_ready_;
        // Each key views the immutable string owned by its Entry's VolumeSpaceGate.
        std::unordered_map<std::string_view, Entry> entries_;
    };

    // The writer lease and the immutable job ID outlive this registration.
    class SpaceJobRegistration final
    {
    public:
        SpaceJobRegistration(const VolumeWriterRegistry::Lease &lease,
                             std::string_view job_id)
            : job_id_(job_id)
        {
            const auto &gate = lease.writer_pointer()->space_gate();
            if (gate->register_job(job_id)) gate_ = gate.get();
        }

        ~SpaceJobRegistration()
        {
            if (gate_)
            {
                gate_->unregister_job(job_id_);
            }
        }

        SpaceJobRegistration(const SpaceJobRegistration &) = delete;
        SpaceJobRegistration &operator=(const SpaceJobRegistration &) = delete;

    private:
        VolumeSpaceGate *gate_ = nullptr;
        std::string_view job_id_;
    };

}
