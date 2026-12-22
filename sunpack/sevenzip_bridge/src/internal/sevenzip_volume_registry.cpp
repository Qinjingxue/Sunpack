#include "sevenzip_volume_registry.hpp"

#include <algorithm>
#include <chrono>
#include <optional>
#include <utility>

namespace sunpack::sevenzip
{

    void VolumeWriterRegistry::Lease::reset() noexcept
    {
        VolumeWriterRegistry *registry = registry_;
        registry_ = nullptr;
        if (registry != nullptr && writer_)
        {
            registry->release(writer_->space_gate()->key);
        }
        writer_.reset();
    }

    VolumeWriterRegistry::VolumeWriterRegistry(AsyncWriterConfig writer_config,
                                               VolumeSpaceChangeSink sink,
                                               std::function<void()> on_reap_change)
        : config(writer_config),
          sink_(std::move(sink)),
          on_reap_change_(std::move(on_reap_change)),
          directory_pool_(std::make_shared<DirectorySyncPool>(config.idle_timeout, on_reap_change_)) {}

    VolumeWriterRegistry::Lease VolumeWriterRegistry::acquire(const std::string &key)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        for (;;)
        {
            auto found = entries_.find(key);
            const bool new_volume = found == entries_.end();
            if (new_volume)
            {
                auto gate = std::make_shared<VolumeSpaceGate>(key, sink_);
                const std::string_view volume_key = gate->key;
                found = entries_.emplace(volume_key, Entry{std::move(gate)}).first;
            }
            Entry &entry = found->second;
            if (entry.writer)
            {
                ++entry.leases;
                entry.reap_deadline = {};
                return Lease(this, entry.writer);
            }
            if (entry.leases != 0)
            {
                writer_ready_.wait(lock);
                continue;
            }

            // The provisional lease keeps this entry alive and lets other
            // volumes acquire writers while we start threads and create IOCP.
            entry.leases = 1;
            lock.unlock();
            std::shared_ptr<AsyncFileWriter> writer;
            try
            {
                writer = std::make_shared<AsyncFileWriter>(entry.gate, config, directory_pool_);
            }
            catch (...)
            {
                lock.lock();
                if (new_volume) entries_.erase(key);
                else entry.leases = 0;
                lock.unlock();
                writer_ready_.notify_all();
                throw;
            }
            lock.lock();
            entry.writer = writer;
            lock.unlock();
            writer_ready_.notify_all();
            return Lease(this, std::move(writer));
        }
    }

    void VolumeWriterRegistry::release(const std::string &key) noexcept
    {
        std::shared_ptr<AsyncFileWriter> writer;
        std::chrono::steady_clock::time_point released_at;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto found = entries_.find(key);
            if (found == entries_.end()) return;
            Entry &entry = found->second;
            if (entry.leases == 0 || --entry.leases != 0) return;
            if (key.rfind("job:", 0) == 0)
            {
                // The caller still owns the writer until Lease::reset returns.
                entries_.erase(found);
                if (!index_needs_compaction_locked()) return;
            }
            else if (config.idle_timeout == std::chrono::milliseconds::zero())
            {
                // Keep the physical volume's gate history with no warm writer.
                entry.writer.reset();
            }
            else
            {
                released_at = std::chrono::steady_clock::now();
                entry.reap_deadline = released_at + config.idle_timeout;
                writer = entry.writer;
            }
        }
        if (writer) writer->trim_completed_batch(released_at, config.idle_timeout);
        if (on_reap_change_) on_reap_change_();
    }

    bool VolumeWriterRegistry::index_needs_compaction_locked() const noexcept
    {
        return entries_.bucket_count() > (std::max)(kMaxRetainedVolumeStates, entries_.size() * 4);
    }

    std::optional<std::chrono::steady_clock::time_point>
    VolumeWriterRegistry::reap_idle(std::chrono::steady_clock::time_point now, bool *reclaimed)
    {
        // One expired volume is the common case. Always make progress even
        // when the monitor cannot allocate a list of additional writers.
        std::shared_ptr<AsyncFileWriter> retired;
        std::vector<std::shared_ptr<AsyncFileWriter>> others;
        // A busy volume may keep its writer for hours without needing
        // directory helpers again. Track their last use independently.
        bool released = false;
        auto earliest = directory_pool_->reap_idle(now, released);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            std::size_t retained_states = 0;
            for (auto it = entries_.begin(); it != entries_.end();)
            {
                Entry &entry = it->second;
                if (!entry.writer)
                {
                    // An initialization in progress has a provisional lease.
                    if (entry.leases == 0) ++retained_states;
                    ++it;
                    continue;
                }
                const bool armed = entry.reap_deadline != std::chrono::steady_clock::time_point{};
                if (entry.leases != 0 || !armed)
                {
                    ++it;
                    continue;
                }
                // A job drains and unregisters from the writer before
                // releasing its lease. No writer lock is needed here.
                if (now < entry.reap_deadline)
                {
                    if (!earliest || entry.reap_deadline < *earliest) earliest = entry.reap_deadline;
                    ++it;
                    continue;
                }
                if (!retired)
                    retired = std::move(entry.writer);
                else
                {
                    try { others.push_back(std::move(entry.writer)); }
                    catch (const std::bad_alloc &)
                    {
                        // Release the detached writers outside the lock, then
                        // revisit the already expired deadline.
                        earliest = now;
                        break;
                    }
                }
                entry.reap_deadline = {};
                ++retained_states;
                ++it;
            }

            if (retained_states > kMaxRetainedVolumeStates)
            {
                std::size_t to_remove = retained_states - kMaxRetainedVolumeStates;
                for (auto it = entries_.begin(); it != entries_.end() && to_remove != 0;)
                {
                    if (!it->second.writer && it->second.leases == 0)
                    {
                        it = entries_.erase(it);
                        --to_remove;
                    }
                    else
                    {
                        ++it;
                    }
                }
            }
            // Synthetic entries disappear in release(), before this pass.
            if (index_needs_compaction_locked())
            {
                try
                {
                    // MSVC's rehash never shrinks. Transfer the nodes so a
                    // provisional writer initialization keeps its Entry reference.
                    decltype(entries_) compact;
                    compact.reserve(entries_.size());
                    compact.merge(entries_);
                    entries_.swap(compact);
                }
                catch (const std::bad_alloc &) { /* Trimming is best effort. */ }
            }
        }

        if (reclaimed) *reclaimed = released || static_cast<bool>(retired);
        return earliest;
    }

#ifdef SUP7Z_DEBUG
    std::size_t VolumeWriterRegistry::volume_count() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return entries_.size();
    }

    std::size_t VolumeWriterRegistry::volume_bucket_count() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return entries_.bucket_count();
    }
#endif

    std::vector<VolumeSpaceGatePtr> VolumeWriterRegistry::blocked_volumes() const
    {
        std::vector<VolumeSpaceGatePtr> blocked;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto &item : entries_)
            {
                if (item.second.leases == 0) continue;
                blocked.push_back(item.second.gate);
            }
        }

        // 锁外过滤，锁序 registry -> gate。
        blocked.erase(
            std::remove_if(blocked.begin(), blocked.end(),
                           [](const VolumeSpaceGatePtr &gate)
                           {
                               return !gate->needs_space_sample();
                           }),
            blocked.end());
        return blocked;
    }

    void VolumeWriterRegistry::reclaim_idle_memory()
    {
        directory_pool_->reclaim();
        std::vector<std::shared_ptr<AsyncFileWriter>> writers;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto &entry : entries_) if (entry.second.writer) writers.push_back(entry.second.writer);
        }
        std::size_t bytes = 0;
        for (const auto &writer : writers)
        {
            bytes += writer->idle_memory_bytes();
            if (bytes < (8U << 20)) continue;
            for (const auto &candidate : writers) candidate->reclaim_idle_memory();
            return;
        }
    }

    void VolumeWriterRegistry::wake_all_writers() noexcept
    {
        // Cancellation only publishes errors and signals CV/IOCP waiters.
        // Writers never enter the registry. No allocation or joining here.
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &item : entries_)
        {
            const auto &entry = item.second;
            if (entry.leases && entry.writer) entry.writer->wake_waiters();
        }
    }
}
