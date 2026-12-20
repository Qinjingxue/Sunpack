#pragma once

#include "sevenzip_paths.hpp"
#include "sevenzip_space_retry.hpp"
#include "sevenzip_volume_state.hpp"
#include "sevenzip_writer_meters.hpp"
#include "extraction_replay.hpp"
#include "native_memory.hpp"
#include "native_cpu_budget.hpp"
#ifdef SUP7Z_DEBUG
#include "worker_pipeline_timing.hpp"
#endif

#ifdef _WIN32

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <deque>
#include <forward_list>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <winternl.h>

namespace sunpack::sevenzip
{
#ifdef SUP7Z_DEBUG
    struct ArchiveMetadataErrors
    {
        DWORD time = 0;
        DWORD attributes = 0;
        DWORD first_error() const noexcept { return time ? time : attributes; }
    };
#endif

    struct ArchiveItemMetadata
    {
        enum : unsigned char { Creation = 1, Access = 2, Modification = 4, Attributes = 8 };
        FILETIME creation{};
        FILETIME access{};
        FILETIME modification{};
        unsigned char defined = 0;
        DWORD attributes = 0;

        bool has_times() const noexcept { return (defined & (Creation | Access | Modification)) != 0; }

        void restore(HANDLE handle
#ifdef SUP7Z_DEBUG
                     , ArchiveMetadataErrors *errors = nullptr
#endif
        ) const noexcept
        {
            const DWORD flags = basic_attributes();
            const bool times = has_times();
            if (flags && times)
            {
                FILE_BASIC_INFO info{};
                info.FileAttributes = flags;
                // Keep unusual FILETIME values on the original SetFileTime path.
                if (copy_time(Creation, creation, info.CreationTime) &&
                    copy_time(Access, access, info.LastAccessTime) &&
                    copy_time(Modification, modification, info.LastWriteTime))
                {
                    if (SetFileInformationByHandle(handle, FileBasicInfo, &info, sizeof(info))) return;
                }
            }
            // Some filesystems reject the combined update. Restore each part
            // independently so a rejected time does not prevent the attributes.
            if (times)
            {
                [[maybe_unused]] const BOOL ok = SetFileTime(handle,
                    (defined & Creation) ? &creation : nullptr,
                    (defined & Access) ? &access : nullptr,
                    (defined & Modification) ? &modification : nullptr);
#ifdef SUP7Z_DEBUG
                if (errors && !ok) errors->time = GetLastError();
#endif
            }
            if (flags)
            {
                FILE_BASIC_INFO info{};
                info.FileAttributes = flags;
                [[maybe_unused]] const BOOL ok = SetFileInformationByHandle(handle, FileBasicInfo, &info, sizeof(info));
#ifdef SUP7Z_DEBUG
                if (errors && !ok) errors->attributes = GetLastError();
#endif
            }
        }

    private:
        bool copy_time(unsigned char flag, FILETIME time, LARGE_INTEGER &destination) const noexcept
        {
            if (!(defined & flag)) return true;
            if (time.dwHighDateTime & 0x80000000U) return false;
            destination.HighPart = static_cast<LONG>(time.dwHighDateTime);
            destination.LowPart = time.dwLowDateTime;
            return true;
        }

        DWORD basic_attributes() const noexcept
        {
            if (!(defined & Attributes)) return 0;
            // Only basic writable attributes; never copy type,
            // reparse, compression, encryption or POSIX mode bits into Windows.
            constexpr DWORD mask = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_TEMPORARY |
                FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
            const DWORD value = attributes & mask;
            // Zero time fields leave the timestamps unchanged. NORMAL clears
            // writable flags; zero attributes would instead leave them unchanged.
            return value ? value : FILE_ATTRIBUTE_NORMAL;
        }

    };

    class AsyncFileWriter final
    {
    public:
        struct JobState
        {
            static constexpr std::size_t kUnregistered = static_cast<std::size_t>(-1);

            explicit JobState(
                std::size_t budget,
                std::shared_ptr<std::atomic<bool>> external_cancel,
                bool record_inventory
#ifdef SUP7Z_DEBUG
                , PipelineTiming *pipeline_timing = nullptr
#endif
                )
                : max_inflight_bytes(budget),
                  cancel_token(std::move(external_cancel)),
                  capture_inventory(record_inventory)
#ifdef SUP7Z_DEBUG
                  , pipeline_timing(pipeline_timing)
#endif
                  {}

            // Written under the writer mutex; the space gate reads it without that lock.
            std::atomic<HRESULT> first_error{S_OK};
            std::size_t inflight_bytes = 0;
            // A file stays pending until its writes drain and its handle closes.
            std::size_t pending_files = 0;
            std::size_t unsealed_files = 0;
            std::size_t active_index = kUnregistered;
            const std::size_t max_inflight_bytes;
            std::shared_ptr<std::atomic<bool>> cancel_token;
            const bool capture_inventory;
#ifdef SUP7Z_DEBUG
            PipelineTiming *pipeline_timing = nullptr;
#endif
        };

        using JobStatePtr = std::shared_ptr<JobState>;

        struct Buffer;
        struct FileState;
        using FileStatePtr = std::shared_ptr<FileState>;

        struct FileSnapshot
        {
            UInt64 written_bytes = 0;
            HRESULT hresult = S_OK;
            bool decoder_succeeded = false;
            bool has_mtime_ns = false;
            UInt64 mtime_ns = 0;
            std::vector<unsigned char> magic;
            bool closed = false;
#ifdef SUP7Z_DEBUG
            ArchiveMetadataErrors metadata_errors;
            UInt64 accepted_bytes = 0;
            std::size_t peak_active_data_writes = 0;
#endif
        };

#ifdef SUP7Z_DEBUG
        struct WriterMeterSnapshot
        {
            std::uint64_t accepted_bytes;
            std::uint64_t written_bytes;
            std::uint64_t discarded_bytes;
            std::uint64_t pending_bytes;
            std::uint64_t completed_files;
            std::uint64_t completed_jobs;
        };

        WriterMeterSnapshot snapshot_meters() const noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            return test_meters_;
        }

#endif

        const VolumeStatePtr &volume_state() const noexcept { return state_; }

        // writer 是否已停止接收/推进工作，供 gate 的 terminal predicate 在非 atomic 上下文使用。
        bool stopping() const noexcept { return stopping_.load(std::memory_order_acquire); }

        struct WorkItem
        {
            enum class Kind
            {
                Data,
                Close
            };

            static WorkItem data(Buffer *value)
            {
                WorkItem item;
                item.kind = Kind::Data;
                item.buffer = value;
                return item;
            }

            static WorkItem close(FileStatePtr value)
            {
                WorkItem item;
                item.kind = Kind::Close;
                item.file = std::move(value);
                return item;
            }

            Kind kind = Kind::Data;
            Buffer *buffer = nullptr;
            FileStatePtr file;
        };

        struct FileState
        {
            FileState(
                JobStatePtr state,
                std::wstring file_path,
                UInt32 archive_index,
                std::size_t trace,
                const ArchiveItemMetadata &file_metadata)
                : item_index(archive_index),
                  trace_index(trace),
                  job(std::move(state)),
                  path(std::move(file_path)),
                  metadata(file_metadata) {}

            const UInt32 item_index = 0;
            const std::size_t trace_index = 0;

            bool captures_inventory() const noexcept { return job->capture_inventory; }
            const WrittenRanges *previous_writes() const noexcept {
                return replay ? &replay->written : nullptr;
            }

            // finish_job synchronizes with the last close. Once the decoder
            // has returned, the caller owns the finalized output state.
            FileSnapshot take_drained_snapshot() noexcept
            {
                assert(closed.load(std::memory_order_relaxed));
                return take_snapshot();
            }

        private:
            friend class AsyncFileWriter;
            friend class AsyncFileOutStream;

            FileSnapshot take_snapshot() noexcept
            {
                FileSnapshot snapshot;
                snapshot.written_bytes = written_bytes;
                snapshot.hresult = hresult;
                snapshot.decoder_succeeded = decoder_succeeded.load(std::memory_order_relaxed);
                snapshot.has_mtime_ns = has_mtime_ns;
                snapshot.mtime_ns = mtime_ns;
                snapshot.magic = std::move(magic);
                snapshot.closed = closed.load(std::memory_order_relaxed);
#ifdef SUP7Z_DEBUG
                snapshot.metadata_errors = metadata_errors;
                snapshot.accepted_bytes = accepted_bytes;
                snapshot.peak_active_data_writes = peak_active_data_writes;
#endif
                return snapshot;
            }

            JobStatePtr job;
            std::wstring path;
            const ArchiveItemMetadata metadata;
            UInt64 next_write_offset = 0;
            std::size_t staging_limit = kBufferSize;
            std::mutex producer_mutex;
            Buffer *staging_buffer = nullptr;
            std::size_t inflight_bytes = 0;
            std::size_t outstanding_data = 0;
#ifdef SUP7Z_DEBUG
            UInt64 accepted_bytes = 0;
            std::size_t active_data_writes = 0;
            std::size_t peak_active_data_writes = 0;
#endif
            UInt64 written_bytes = 0;
            HRESULT hresult = S_OK;
#ifdef SUP7Z_DEBUG
            ArchiveMetadataErrors metadata_errors;
#endif
            std::atomic<bool> decoder_succeeded{false};
            bool has_mtime_ns = false;
            UInt64 mtime_ns = 0;
            std::vector<unsigned char> magic;
            std::atomic<bool> closed{false};
            bool close_requested = false;
            bool close_enqueued = false;
            std::size_t active_index = 0;
            // Only open attempts for this file serialize. Never acquire this
            // mutex while holding the writer mutex (including on close).
            std::mutex open_mutex;
            HANDLE handle = INVALID_HANDLE_VALUE;
            bool prefer_buffered = false;
            // Set at open and immutable while any data request owns the handle.
            bool direct_output = false;
            // Logical EOF of a tail that may have reached disk with padding.
            UInt64 padded_eof = 0;
            bool open_attempted = false;
            bool new_writes = false;
            bool output_created = false;
            ReplayFile *replay = nullptr;
            bool track_replay = false;
            WrittenRanges written_ranges_;
        };

        struct IoRequest
        {
            OVERLAPPED overlapped{};
            Buffer *buffer = nullptr;
        };
        static_assert(offsetof(IoRequest, overlapped) == 0);

        static constexpr std::size_t kSmallBufferSize = 16U << 10;
        static constexpr DWORD kDirectAlignment = 4U << 10;

        static DWORD aligned_transfer(DWORD size, bool direct) noexcept
        {
            return direct ? (size + kDirectAlignment - 1) & ~(kDirectAlignment - 1) : size;
        }

        struct Buffer
        {
            Buffer() { request.buffer = this; }

            void reserve_payload(std::size_t required, std::size_t limit)
            {
                const auto new_capacity = required <= kSmallBufferSize ? kSmallBufferSize : limit;
                // The volume pool can reuse or release this allocation after
                // the producer's NativeMemoryJob has been destroyed.
                NativeMemoryScope pool_memory(nullptr);
                Payload payload(static_cast<unsigned char *>(
                    ::operator new(new_capacity, std::align_val_t{kDirectAlignment})));
                if (size) std::memcpy(payload.get(), data.get(), size);
                data = std::move(payload);
                capacity = new_capacity;
            }

            struct DeletePayload
            {
                void operator()(unsigned char *ptr) const noexcept
                {
                    ::operator delete(ptr, std::align_val_t{kDirectAlignment});
                }
            };
            using Payload = std::unique_ptr<unsigned char, DeletePayload>;
            Payload data;
            std::size_t capacity = 0;
            IoRequest request;
            // Completion can be dequeued before WriteFile returns. Serialize
            // that handoff, including synchronous success, before recycling.
            std::mutex io_mutex;
            UInt64 output_offset = 0;
            UInt32 transferred = 0;
            ProbeLease probe_lease;
            FileStatePtr file;
            UInt32 size = 0;
        };

        static constexpr std::size_t kBufferSize = 1U << 20;
        static constexpr std::size_t kDefaultJobInFlightBytes = 32U << 20;
        static constexpr std::size_t kDefaultFileInFlightBytes = 8U << 20;
        static constexpr std::size_t kStreamBufferSize = kDefaultFileInFlightBytes / 2;

        AsyncFileWriter(
            VolumeStatePtr state,
            AsyncWriterConfig config = {})
            : state_(std::move(state)),
              writer_count_((std::max)(std::size_t{1}, config.threads_per_volume)),
              queue_limit_((std::max)(std::size_t{1}, config.queue_limit)),
              write_through_(config.write_through)
#ifdef SUP7Z_DEBUG
              , buffered_output_(config.buffered_output)
#endif
        {
            initialize((std::max)(std::size_t{4}, config.buffer_count));
        }

#ifdef SUP7Z_DEBUG
        explicit AsyncFileWriter(AsyncWriterConfig config = configured_async_writer_config())
            : AsyncFileWriter(
                  std::make_shared<VolumeState>(std::string{}, false),
                  config) {}
#endif

        ~AsyncFileWriter() { finish(); }

        AsyncFileWriter(const AsyncFileWriter &) = delete;
        AsyncFileWriter &operator=(const AsyncFileWriter &) = delete;

        JobStatePtr make_job(
            std::size_t max_inflight_bytes = 0,
            std::shared_ptr<std::atomic<bool>> cancel_token = nullptr,
            bool capture_inventory = true
#ifdef SUP7Z_DEBUG
            , PipelineTiming *pipeline_timing = nullptr
#endif
            )
        {
            if (max_inflight_bytes == 0)
            {
                max_inflight_bytes = kDefaultJobInFlightBytes;
            }
            auto job = std::make_shared<JobState>(
                max_inflight_bytes,
                std::move(cancel_token),
                capture_inventory
#ifdef SUP7Z_DEBUG
                , pipeline_timing
#endif
                );
            std::lock_guard<std::mutex> lock(mutex_);
            synchronize_cancellation_locked(job);
            active_jobs_.push_back(job);
            job->active_index = active_jobs_.size() - 1;
            return job;
        }

        FileStatePtr make_file(
            const JobStatePtr &job,
            std::wstring path,
            UInt32 item_index,
            std::size_t trace_index,
            const ArchiveItemMetadata &metadata = {},
            ReplayFile *replay = nullptr,
            UInt64 size_hint = 0)
        {
            assert(job);
            auto file = std::make_shared<FileState>(
                job, std::move(path), item_index, trace_index, metadata);
            file->replay = replay;
            // Partial sectors require an extra EOF update. Amortize it over
            // a longer stream. Unknown lengths can start direct on a full block.
            constexpr std::size_t long_stream = 16U << 20;
            const auto direct_threshold = size_hint % kDirectAlignment ? long_stream : kStreamBufferSize;
            file->prefer_buffered = size_hint && size_hint < direct_threshold;
            if (size_hint >= long_stream && !(replay && replay->created) &&
                job->max_inflight_bytes >= kDefaultFileInFlightBytes)
                file->staging_limit = kStreamBufferSize;
            file->track_replay = replay || current_extraction_replay;
            if (replay) {
                file->written_ranges_ = replay->written;
                file->written_bytes = replay->written.bytes();
                file->has_mtime_ns = replay->has_mtime;
                file->mtime_ns = replay->mtime;
                file->padded_eof = replay->padded_eof;
            }
            std::lock_guard<std::mutex> lock(mutex_);
            file->active_index = active_files_.size();
            active_files_.push_back(file);
            ++file->job->pending_files;
            ++file->job->unsealed_files;
            return file;
        }

        static void save_drained_receipt(FileState &file, ExtractionReplay &saved) {
            assert(file.closed.load(std::memory_order_relaxed));
            save_file_receipt(file, saved.files[file.item_index]);
        }

        std::size_t idle_memory_bytes() noexcept {
            std::lock_guard<std::mutex> lock(mutex_);
            std::size_t bytes = 0;
            for (const auto *buffer : free_buffers_) bytes += buffer->capacity;
            return bytes;
        }

        void trim_completed_batch(std::chrono::steady_clock::time_point now,
                                  std::chrono::milliseconds idle_timeout) noexcept {
            std::unique_lock<std::mutex> lock(mutex_);
            // A lease can be acquired again before the registry calls us.
            if (!active_jobs_.empty() || !active_files_.empty() || free_buffers_.size() != buffers_.size()) return;
            // Keep one file's write window hot. Deeper windows serve
            // concurrent writers. Small jobs do not renew the large window.
            if (large_payload_used_) {
                large_window_deadline_ = (std::max)(large_window_deadline_, now + idle_timeout);
                large_payload_used_ = false;
            }
            trim_free_payloads_locked(kDefaultFileInFlightBytes,
                now < large_window_deadline_ ? kStreamBufferSize : kSmallBufferSize);
            // Close requests can exceed the data queue limit. Retire that
            // burst's file slots and empty queue blocks while keeping the
            // writer warm. Releasing these blocks must not hold up a new lease.
            if (active_files_.capacity() > queue_limit_ && work_queue_.empty() &&
                pending_closes_.empty() && retry_queue_.empty()) {
                try {
                    decltype(work_queue_) work;
                    decltype(pending_closes_) closes;
                    decltype(active_files_) files;
                    work.swap(work_queue_);
                    closes.swap(pending_closes_);
                    files.swap(active_files_);
                    lock.unlock();
                } catch (const std::bad_alloc &) { /* Keep the reusable empty queues. */ }
            }
        }

        // Memory pressure can reclaim free buffers even during a batch.
        void reclaim_idle_memory() noexcept {
            std::lock_guard<std::mutex> lock(mutex_);
            trim_free_payloads_locked(0);
        }

#ifdef SUP7Z_DEBUG
        HRESULT write(const FileStatePtr &file, const void *data, UInt32 size, UInt32 *processed_size)
        {
            if (!file)
            {
                if (processed_size) *processed_size = 0;
                return E_POINTER;
            }
            std::lock_guard<std::mutex> producer_lock(file->producer_mutex);
            return write_for_producer(file, data, size, processed_size);
        }
#endif

    private:
        friend class AsyncFileOutStream;

        // The stream holds the file's producer mutex across prefix capture,
        // replay cursor updates, and staging.
        HRESULT write_for_producer(
            const FileStatePtr &file,
            const void *data,
            UInt32 size,
            UInt32 *processed_size)
        {
            if (processed_size)
            {
                *processed_size = 0;
            }
            if (size != 0 && data == nullptr)
            {
                return E_POINTER;
            }
            if (size == 0)
            {
                return S_OK;
            }

            const auto *source = static_cast<const unsigned char *>(data);
            UInt32 consumed = 0;
            const auto &job = file->job;

            while (consumed < size)
            {
                bool newly_acquired_staging = false;
                UInt32 previous_size = 0;
                UInt32 chunk = 0;
                Buffer *buffer = nullptr;
                {
                    std::unique_lock<std::mutex> lock(mutex_);

                    producer_cv_.wait(lock, [this, &job, &file]
                                      { return terminal_result(job) != S_OK || file->close_requested ||
                                               can_accept_locked(job, file); });

                    const HRESULT error = terminal_result(job);
                    if (error != S_OK || file->close_requested)
                    {
                        if (processed_size)
                        {
                            *processed_size = consumed;
                        }
                        return error == S_OK ? E_ABORT : error;
                    }

                    if (file->staging_buffer && file->staging_buffer->size == file->staging_limit &&
                        !enqueue_staging_locked(file, false))
                    {
                        const HRESULT enqueue_error = terminal_result(job);
                        if (enqueue_error != S_OK)
                        {
                            if (processed_size)
                            {
                                *processed_size = consumed;
                            }
                            return enqueue_error;
                        }
                        continue;
                    }

                    buffer = file->staging_buffer;
                    if (!buffer && free_buffers_.empty()) continue;
                    previous_size = buffer ? buffer->size : 0;
                    const std::size_t job_available = job->max_inflight_bytes -
                        (std::min)(job->inflight_bytes, job->max_inflight_bytes);
                    const std::size_t file_available = kDefaultFileInFlightBytes -
                        (std::min)(file->inflight_bytes, kDefaultFileInFlightBytes);
                    const std::size_t chunk_size = (std::min)({
                        static_cast<std::size_t>(size - consumed),
                        file->staging_limit - previous_size,
                        job_available,
                        file_available,
                    });
                    if (chunk_size == 0) continue;

                    if (!buffer)
                    {
                        buffer = free_buffers_.back();
                        free_buffers_.pop_back();
                        buffer->file = file;
                        buffer->size = 0;
                        file->staging_buffer = buffer;
                        newly_acquired_staging = true;
                    }
                    chunk = static_cast<UInt32>(chunk_size);
                    job->inflight_bytes += chunk_size;
                    file->inflight_bytes += chunk_size;
                }

                bool allocation_failed = false;
                // The producer mutex owns this staging buffer until enqueue.
                // Growing it cannot block completions or other producers.
                if (buffer->capacity < previous_size + chunk) {
                    try { buffer->reserve_payload(previous_size + chunk, file->staging_limit); }
                    catch (...) { allocation_failed = true; }
                }
                if (!allocation_failed)
                    std::memcpy(buffer->data.get() + previous_size, source + consumed, chunk);

                HRESULT enqueue_result = S_OK;
                {
                    std::unique_lock<std::mutex> lock(mutex_);
                    if (allocation_failed) {
                        fail_file_locked(file, E_OUTOFMEMORY);
                    }
                    const HRESULT error = terminal_result(job);
                    if (error != S_OK || file->close_requested)
                    {
                        job->inflight_bytes -= chunk;
                        file->inflight_bytes -= chunk;
                        if (newly_acquired_staging)
                        {
                            file->staging_buffer = nullptr;
                            buffer->file.reset();
                            buffer->size = 0;
                            free_buffers_.push_back(buffer);
                        }
                        if (processed_size)
                        {
                            *processed_size = consumed;
                        }
                        enqueue_result = error == S_OK ? E_ABORT : error;
                    }
                    else
                    {
                        buffer->size = previous_size + chunk;
                        if (previous_size == 0)
                        {
                            ++file->outstanding_data;
                        }
                        file->new_writes = true;
#ifdef SUP7Z_DEBUG
                        file->accepted_bytes += chunk;
                        test_meters_.accepted_bytes += chunk;
                        test_meters_.pending_bytes += chunk;
#endif
                        consumed += chunk;
                        if (buffer->size == file->staging_limit && !enqueue_staging_locked(file, false))
                        {
                            // Peers can fill the queue while we copy the payload.
                            // Plain backpressure keeps the accepted buffer staged.
                            enqueue_result = terminal_result(job);
                        }
                    }
                }
                if (enqueue_result != S_OK)
                {
                    producer_cv_.notify_all();
                    if (processed_size)
                    {
                        *processed_size = consumed;
                    }
                    return enqueue_result;
                }
            }

            if (processed_size)
            {
                *processed_size = consumed;
            }
            return S_OK;
        }

        // Seal staging before crossing confirmed bytes without writing them again.
        HRESULT skip_written_for_producer(const FileStatePtr &file, UInt32 size) {
            std::lock_guard<std::mutex> lock(mutex_);
            const auto error = terminal_result(file->job);
            if (error != S_OK) return error;
            if (file->staging_buffer && file->staging_buffer->size && !enqueue_staging_locked(file, true))
                return terminal_result(file->job);
            file->next_write_offset += size;
#ifdef SUP7Z_DEBUG
            file->accepted_bytes += size;
#endif
            return S_OK;
        }

    public:
        void close_file(
            const FileStatePtr &file,
            std::vector<unsigned char> *magic = nullptr) noexcept
        {
            if (!file)
            {
                return;
            }

            std::unique_lock<std::mutex> producer_lock(file->producer_mutex);
            bool direct_close = false;
            bool wake_producers = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (file->close_requested)
                {
                    return;
                }
                synchronize_cancellation_locked(file->job);
                file->close_requested = true;
                assert(file->job->unsealed_files != 0);
                --file->job->unsealed_files;
                if (magic) file->magic = std::move(*magic);
                if (terminal_result(file->job) != S_OK)
                {
                    discard_staging_locked(file);
                    wake_producers = true;
                }
                else if (file->staging_buffer)
                {
                    wake_producers = !enqueue_staging_locked(file, true);
                }
                if (file->outstanding_data == 0)
                {
                    enqueue_close_locked(file, &direct_close);
                }
            }
            if (direct_close)
            {
                process_close(file);
            }
            if (wake_producers || direct_close) producer_cv_.notify_all();
        }

        HRESULT finish_job(const JobStatePtr &job, NativeCpuJobContext *cpu = nullptr) noexcept
        {
            if (!job)
            {
                return E_FAIL;
            }
            std::unique_lock<std::mutex> lock(mutex_);
            synchronize_cancellation_locked(job);
            if (job->pending_files != 0)
            {
                // Normal stream teardown has already sealed its files. Scan
                // the shared registry only when a caller left a stream open.
                if (job->unsealed_files != 0)
                {
                    lock.unlock();
                    seal_job_files(job);
                    lock.lock();
                }
                if (job->first_error.load(std::memory_order_acquire) != S_OK && state_->space_gate)
                {
                    lock.unlock();
                    state_->space_gate->wake_waiters();
                    lock.lock();
                }
                const auto drained = [&job] { return job->pending_files == 0; };
                bool handed_off = false;
                if (!drained() && cpu && cpu->may_handoff_output_drain() &&
                    terminal_result(job) == S_OK)
                {
                    // Neither the scheduler nor credit reacquisition owns the writer mutex.
                    lock.unlock();
                    handed_off = cpu->begin_output_drain_wait();
                    lock.lock();
                }
                producer_cv_.wait(lock, drained);
                if (handed_off)
                {
                    lock.unlock();
                    cpu->end_output_drain_wait();
                    lock.lock();
                }
            }

            const HRESULT result = terminal_result(job);
            unregister_job_locked(job);
#ifdef SUP7Z_DEBUG
            if (result == S_OK)
            {
                ++test_meters_.completed_jobs;
            }
#endif
            return result;
        }

#ifdef SUP7Z_DEBUG
        void cancel_job(const JobStatePtr &job) noexcept
        {
            if (!job)
            {
                return;
            }
            {
                std::lock_guard<std::mutex> lock(mutex_);
                set_job_error_locked(job, E_ABORT);
            }
            // Release a producer's capacity wait before acquiring its file
            // mutex to seal it; the producer holds that mutex during Write().
            producer_cv_.notify_all();
            if (state_->space_gate) state_->space_gate->wake_waiters();
            seal_job_files(job);
        }
#endif

        void wake_waiters() noexcept
        {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                for (std::size_t index = 0; index < active_jobs_.size();)
                {
                    if (const auto job = active_jobs_[index].lock())
                    {
                        synchronize_cancellation_locked(job);
                        ++index;
                    }
                    else
                    {
                        erase_active_job_locked(index);
                    }
                }
            }
            // 取消必须能穿透"因满盘而暂停"：卷 gate 的等待者也要被唤醒。
            if (state_->space_gate)
            {
                state_->space_gate->wake_waiters();
            }
            producer_cv_.notify_all();
        }

        HRESULT current_error(const JobStatePtr &job) noexcept
        {
            // The usual post-item check only reads the published status.
            // Take the writer lock when cancellation needs to set first_error.
            if (job && job->cancel_token && job->cancel_token->load(std::memory_order_acquire))
            {
                std::lock_guard<std::mutex> lock(mutex_);
                synchronize_cancellation_locked(job);
            }
            return terminal_result(job);
        }

#ifdef SUP7Z_DEBUG
        bool is_quiescent() const noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            return work_queue_.empty() && active_files_.empty() && !has_active_jobs_locked();
        }

        std::size_t active_file_slots_for_test() const noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            return active_files_.capacity();
        }

        bool has_active_jobs() const noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            return has_active_jobs_locked();
        }
#endif

        bool record_operation_result(const FileStatePtr &file, Int32 operation_result) noexcept
        {
            if (!file)
            {
                return false;
            }
            const bool succeeded = operation_result == 0;
            file->decoder_succeeded.store(succeeded, std::memory_order_relaxed);
            if (succeeded) return false;
            std::lock_guard<std::mutex> lock(mutex_);
            // new_writes includes staging; the cursor also covers replayed bytes.
            return file->new_writes || file->next_write_offset != 0;
        }

        FileSnapshot try_take_completed_snapshot(FileState &file) const noexcept
        {
            // Close publishes the last output state. GetStream serializes
            // harvesting with the decoder's SetOperationResult callbacks.
            if (!file.closed.load(std::memory_order_acquire) || file.hresult != S_OK ||
                !file.decoder_succeeded.load(std::memory_order_relaxed))
                return {};
            if (file.replay)
            {
                // A replay receipt can also be read by the writer. Keep its
                // confirmed ranges even if a later item triggers another retry.
                std::unique_lock<std::mutex> lock(mutex_, std::try_to_lock);
                if (!lock) return {};
                save_file_receipt(file, *file.replay);
            }
            return file.take_snapshot();
        }

#ifdef SUP7Z_DEBUG
        FileSnapshot take_file_snapshot(const FileStatePtr &file) const noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            return file->take_snapshot();
        }
#endif

        void finish() noexcept
        {
            std::lock_guard<std::mutex> finish_lock(finish_mutex_);
            if (!completion_port_) return;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                stopping_.store(true, std::memory_order_release);
                for (const auto &weak : active_jobs_)
                    if (auto job = weak.lock()) set_job_error_locked(job, E_ABORT);
            }
            producer_cv_.notify_all();
            if (state_->space_gate) state_->space_gate->wake_waiters();
            seal_job_files(nullptr);
            {
                std::unique_lock<std::mutex> lock(mutex_);
                producer_cv_.wait(lock, [this] { return work_queue_.empty() && active_files_.empty(); });
            }
            // No packet can reference a recycled buffer or a closed file now.
            disable_space_wake();
            for (std::size_t i = 0; i < workers_.size(); ++i)
                PostQueuedCompletionStatus(completion_port_, 0, kStopPacket, nullptr);
            for (auto &worker : workers_) if (worker.joinable()) worker.join();
            CloseHandle(completion_port_);
            completion_port_ = nullptr;
        }

    private:
        static void save_file_receipt(FileState &file, ReplayFile &receipt) noexcept
        {
            if (receipt.path.empty()) receipt.path = std::move(file.path);
            receipt.created = receipt.created || file.output_created;
            receipt.written = std::move(file.written_ranges_);
            receipt.complete = receipt.complete ||
                (file.hresult == S_OK && file.decoder_succeeded.load(std::memory_order_relaxed));
            receipt.has_mtime = file.has_mtime_ns;
            receipt.mtime = file.mtime_ns;
            receipt.padded_eof = file.padded_eof;
        }

        void trim_free_payloads_locked(std::size_t remaining, std::size_t max_payload = kStreamBufferSize) noexcept
        {
            // Producers take from the back. Preserve their nearest buffers
            // first, including those already sized for a full write.
            for (auto it = free_buffers_.rbegin(); it != free_buffers_.rend(); ++it)
            {
                auto *buffer = *it;
                if (buffer->capacity <= remaining && buffer->capacity <= max_payload)
                {
                    remaining -= buffer->capacity;
                    continue;
                }
                buffer->data.reset();
                buffer->capacity = 0;
            }
        }

        void unregister_file_locked(const FileStatePtr &file) noexcept
        {
            // The registry owns each file only while I/O is in progress.
            const auto index = file->active_index;
            assert(index < active_files_.size() && active_files_[index] == file);
            if (index + 1 != active_files_.size())
            {
                active_files_[index] = std::move(active_files_.back());
                active_files_[index]->active_index = index;
            }
            active_files_.pop_back();
        }

        // A synchronous close can block until writeback; it cannot also be the
        // last consumer of write completions. Preserve the configured close
        // parallelism with one extra shared consumer on multi-thread writers.
        std::size_t io_thread_count() const noexcept
        {
            return writer_count_ + (writer_count_ > 1);
        }

        std::size_t queued_work_count_locked() const noexcept
        {
            return work_queue_.size() + pending_closes_.size();
        }

        void initialize(std::size_t buffer_count)
        {
            buffers_.reserve(buffer_count);
            free_buffers_.reserve(buffer_count);
            for (std::size_t index = 0; index < buffer_count; ++index)
            {
                auto buffer = std::make_unique<Buffer>();
                free_buffers_.push_back(buffer.get());
                buffers_.push_back(std::move(buffer));
            }
            completion_port_ = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0,
                                                       static_cast<DWORD>(io_thread_count()));
            if (!completion_port_) throw std::bad_alloc();
            try
            {
                if (state_->space_gate)
                {
                    space_wake_ = std::make_shared<CompletionWake>(completion_port_);
                    state_->space_gate->subscribe(space_wake_);
                }
                workers_.reserve(io_thread_count());
                for (std::size_t index = 0; index < io_thread_count(); ++index)
                {
                    workers_.emplace_back([this]
                                          { writer_loop(); });
                }
            }
            catch (...)
            {
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    stopping_.store(true, std::memory_order_release);
                }
                for (std::size_t i = 0; i < workers_.size(); ++i)
                    PostQueuedCompletionStatus(completion_port_, 0, kStopPacket, nullptr);
                for (auto &worker : workers_)
                {
                    if (worker.joinable())
                    {
                        worker.join();
                    }
                }
                disable_space_wake();
                CloseHandle(completion_port_);
                completion_port_ = nullptr;
                throw;
            }
        }

        void disable_space_wake() noexcept
        {
            if (!space_wake_) return;
            space_wake_->disable();
            state_->space_gate->unsubscribe(space_wake_);
        }

#ifdef SUP7Z_DEBUG
        void account_discarded_locked(std::size_t bytes) noexcept
        {
            test_meters_.discarded_bytes += bytes;
            test_meters_.pending_bytes -= bytes;
        }
#endif

        static void set_job_error_locked(const JobStatePtr &job, HRESULT hr) noexcept
        {
            if (job && job->first_error.load(std::memory_order_relaxed) == S_OK)
            {
                job->first_error.store(hr, std::memory_order_release);
            }
        }

        void synchronize_cancellation_locked(const JobStatePtr &job) noexcept
        {
            if (job && job->cancel_token && job->cancel_token->load(std::memory_order_acquire))
            {
                set_job_error_locked(job, E_ABORT);
            }
        }

        HRESULT terminal_result(const JobStatePtr &job) const noexcept
        {
            if (!job)
            {
                return E_FAIL;
            }
            const bool stopped = stopping();
            const HRESULT hr = job->first_error.load(std::memory_order_acquire);
            if (hr != S_OK) return hr;
            return stopped ? E_ABORT : S_OK;
        }

        bool can_accept_locked(const JobStatePtr &job, const FileStatePtr &file) const noexcept
        {
            if (!job || !file || file->close_requested) return false;
            if (file->staging_buffer && file->staging_buffer->size == file->staging_limit)
            {
                return queued_work_count_locked() < queue_limit_;
            }
            return job->inflight_bytes < job->max_inflight_bytes &&
                   file->inflight_bytes < kDefaultFileInFlightBytes &&
                   (file->staging_buffer || !free_buffers_.empty());
        }

#ifdef SUP7Z_DEBUG
        bool has_active_jobs_locked() const noexcept
        {
            return std::any_of(active_jobs_.begin(), active_jobs_.end(),
                [](const auto &job) { return !job.expired(); });
        }
#endif

        void unregister_job_locked(const JobStatePtr &job) noexcept
        {
            const auto index = job->active_index;
            if (index == JobState::kUnregistered) return;
            assert(index < active_jobs_.size() && active_jobs_[index].lock() == job);
            job->active_index = JobState::kUnregistered;
            erase_active_job_locked(index);
        }

        void erase_active_job_locked(std::size_t index) noexcept
        {
            if (index + 1 != active_jobs_.size())
            {
                active_jobs_[index] = std::move(active_jobs_.back());
                if (const auto moved = active_jobs_[index].lock()) moved->active_index = index;
            }
            active_jobs_.pop_back();
        }

        void seal_job_files(const JobStatePtr &job) noexcept
        {
            // Scan backwards: unregister_file_locked swaps the tail into an
            // erased slot, so removals can only move already-visited files.
            // No snapshot allocation is safe here: cleanup must work under OOM.
            // A null job seals the entire facility during shutdown.
            std::size_t remaining = (std::numeric_limits<std::size_t>::max)();
            for (;;)
            {
                FileStatePtr file;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    remaining = (std::min)(remaining, active_files_.size());
                    while (remaining != 0)
                    {
                        const auto &candidate = active_files_[--remaining];
                        if ((!job || candidate->job == job) && !candidate->close_requested)
                        {
                            file = candidate;
                            break;
                        }
                    }
                }
                if (!file) return;
                // Callers need not have reached Close(). Keep the file alive
                // until submitted I/O drains and its handle closes.
                close_file(file);
            }
        }

        void discard_staging_locked(const FileStatePtr &file) noexcept
        {
            if (!file || !file->staging_buffer)
            {
                return;
            }
            Buffer *buffer = file->staging_buffer;
            file->staging_buffer = nullptr;
            if (buffer->size != 0)
            {
#ifdef SUP7Z_DEBUG
                account_discarded_locked(buffer->size);
#endif
                if (file->inflight_bytes >= buffer->size)
                {
                    file->inflight_bytes -= buffer->size;
                }
                else
                {
                    file->inflight_bytes = 0;
                }
                if (file->outstanding_data != 0)
                {
                    --file->outstanding_data;
                }
                if (file->job)
                {
                    if (file->job->inflight_bytes >= buffer->size)
                    {
                        file->job->inflight_bytes -= buffer->size;
                    }
                    else
                    {
                        file->job->inflight_bytes = 0;
                    }
                }
            }
            buffer->file.reset();
            buffer->size = 0;
            free_buffers_.push_back(buffer);
        }

        bool enqueue_staging_locked(
            const FileStatePtr &file,
            bool force_queue) noexcept
        {
            if (!file || !file->staging_buffer || file->staging_buffer->size == 0)
            {
                return false;
            }
            if (!force_queue && queued_work_count_locked() >= queue_limit_)
            {
                return false;
            }

            Buffer *buffer = file->staging_buffer;
            const UInt64 output_offset = file->next_write_offset;
            if (output_offset > (std::numeric_limits<UInt64>::max)() - buffer->size)
            {
                discard_staging_locked(file);
                fail_file_locked(file, E_FAIL);
                return false;
            }
            try
            {
                buffer->output_offset = output_offset;
                buffer->transferred = 0;
                work_queue_.emplace_back(WorkItem::data(buffer));
                const DWORD error = post_work_locked();
                if (error != ERROR_SUCCESS)
                {
                    work_queue_.pop_back();
                    discard_staging_locked(file);
                    fail_file_locked(file, HRESULT_FROM_WIN32(error));
                    return false;
                }
            }
            catch (...)
            {
                discard_staging_locked(file);
                fail_file_locked(file, E_OUTOFMEMORY);
                return false;
            }
            file->staging_buffer = nullptr;
            file->next_write_offset += buffer->size;
            // Unknown-length streams grow only between blocks. Keep room for
            // two full writes in the existing per-file and per-job windows.
            if (file->direct_output && file->next_write_offset >= kStreamBufferSize &&
                file->job->max_inflight_bytes >= kDefaultFileInFlightBytes)
                file->staging_limit = kStreamBufferSize;
            return true;
        }

        bool enqueue_close_locked(const FileStatePtr &file, bool *direct_close) noexcept
        {
            if (!file || !file->close_requested || file->close_enqueued ||
                file->outstanding_data != 0)
            {
                return false;
            }
            file->close_enqueued = true;
            try
            {
                work_queue_.push_back(WorkItem::close(file));
                const DWORD error = post_work_locked();
                if (error != ERROR_SUCCESS)
                {
                    work_queue_.pop_back();
                    fail_file_locked(file, HRESULT_FROM_WIN32(error));
                    if (direct_close) *direct_close = true;
                    return false;
                }
                return true;
            }
            catch (...)
            {
                fail_file_locked(file, E_OUTOFMEMORY);
                if (direct_close)
                {
                    *direct_close = true;
                }
                return false;
            }
        }

        static constexpr ULONG_PTR kWorkPacket = 1;
        static constexpr ULONG_PTR kStopPacket = 2;
        static constexpr ULONG_PTR kRetryPacket = 3;

        class CompletionWake final : public SpaceWakeTarget
        {
        public:
            explicit CompletionWake(HANDLE port) : port_(port) {}
            void wake() noexcept override
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (port_ && !posted_)
                    posted_ = PostQueuedCompletionStatus(port_, 0, kRetryPacket, nullptr) != FALSE;
            }
            void acknowledge() noexcept { std::lock_guard<std::mutex> lock(mutex_); posted_ = false; }
            void disable() noexcept { std::lock_guard<std::mutex> lock(mutex_); port_ = nullptr; }
        private:
            std::mutex mutex_;
            HANDLE port_;
            bool posted_ = false;
        };

        DWORD post_work_locked() noexcept
        {
            // The live port is owned by this facility until all files drain.
            if (PostQueuedCompletionStatus(completion_port_, 0, kWorkPacket, nullptr)) return ERROR_SUCCESS;
            return GetLastError();
        }

        void writer_loop() noexcept
        {
            for (;;)
            {
                DWORD bytes = 0;
                ULONG_PTR key = 0;
                OVERLAPPED *overlapped = nullptr;
                const BOOL ok = GetQueuedCompletionStatus(completion_port_, &bytes, &key, &overlapped, INFINITE);
                const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
                if (key == kRetryPacket)
                {
                    space_wake_->acknowledge();
                    dispatch_space_retries();
                    continue;
                }
                if (overlapped)
                {
                    auto *request = reinterpret_cast<IoRequest *>(overlapped);
                    complete_data_write(request->buffer, bytes, error);
                    continue;
                }
                if (key == kStopPacket || (!ok && error == ERROR_ABANDONED_WAIT_0)) break;
                if (key != kWorkPacket) continue;
                WorkItem item;
                bool wake_producers = false;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    if (work_queue_.empty()) continue;
                    item = std::move(work_queue_.front());
                    work_queue_.pop_front();
                    wake_producers = queued_work_count_locked() == queue_limit_ - 1 ||
                        (work_queue_.empty() && active_files_.empty());
                }
                // Dequeue changes only queue capacity. Data completion wakes
                // producers when it returns buffers or releases byte budgets.
                if (wake_producers) producer_cv_.notify_all();
                if (item.kind == WorkItem::Kind::Close)
                {
                    dispatch_close(item.file);
                    continue;
                }
                dispatch_data(item.buffer);
            }
        }

        void dispatch_close(FileStatePtr file, ProbeLease lease = {}) noexcept
        {
            if (writer_count_ == 1)
            {
                process_close(file, std::move(lease));
                return;
            }
            bool owns_slot = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (active_closes_ < writer_count_)
                {
                    ++active_closes_;
                    owns_slot = true;
                }
                else
                {
                    try
                    {
                        pending_closes_.emplace_back();
                        pending_closes_.back().file = std::move(file);
                        pending_closes_.back().lease = std::move(lease);
                        return;
                    }
                    catch (...)
                    {
                        // No writer may wait for a queue node to become available.
                        // Mark the job terminal, then release the handle without flush.
                        fail_file_locked(file, E_OUTOFMEMORY);
                    }
                }
            }
            for (;;)
            {
                process_close(file, std::move(lease));
                if (!owns_slot) return;
                bool wake;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    if (pending_closes_.empty())
                    {
                        --active_closes_;
                        return;
                    }
                    file = std::move(pending_closes_.front().file);
                    lease = std::move(pending_closes_.front().lease);
                    pending_closes_.pop_front();
                    wake = queued_work_count_locked() == queue_limit_ - 1;
                }
                if (wake) producer_cv_.notify_all();
            }
        }

        void dispatch_data(Buffer *buffer) noexcept
        {
            bool submitted = false;
            const auto result = attempt_data_write(buffer->file, buffer, submitted);
            // Once submitted, ONLY the completion packet owns this buffer.
            if (!submitted)
            {
                finish_data_attempt(buffer, result);
            }
        }

        void finish_data_attempt(Buffer *buffer, AttemptResult result) noexcept
        {
            const auto file = buffer->file;
            const bool held_probe = buffer->probe_lease.valid();
            settle_space_attempt(buffer->probe_lease, result, file->path);
            if (result.kind == AttemptResult::Kind::SpaceFailure && state_->space_gate)
            {
                defer_space_work(WorkItem::data(buffer), held_probe ? 0 : result.win32_error);
                return;
            }
            if (result.kind == AttemptResult::Kind::SpaceFailure)
                record_failure(file, HRESULT_FROM_WIN32(result.win32_error));
            release_buffer(buffer, file, result.kind);
        }

        void complete_data_write(Buffer *buffer, DWORD bytes, DWORD error) noexcept
        {
            AttemptResult result;
            {
                std::lock_guard<std::mutex> io_lock(buffer->io_mutex);
                const auto file = buffer->file;
#ifdef SUP7Z_DEBUG
                if (file && file->job->pipeline_timing)
                    file->job->pipeline_timing->end(PipelineStage::Output);
                end_data_write(file);
#endif
                if (error != ERROR_SUCCESS)
                    result = classify_data_failure(file, error);
                else
                {
                    const DWORD remaining = buffer->size - buffer->transferred;
                    const DWORD request_size = aligned_transfer(remaining, file->direct_output);
                    // A direct short write can only resume from an aligned
                    // offset. Replay a partially written sector from our buffer.
                    const DWORD confirmed = file->direct_output && bytes < remaining
                        ? bytes & ~(kDirectAlignment - 1) : (std::min)(bytes, remaining);
                    if (confirmed == 0 || bytes > request_size)
                    {
                        record_failure(file, HRESULT_FROM_WIN32(ERROR_WRITE_FAULT));
                        result = {AttemptResult::Kind::PermanentFailure, ERROR_WRITE_FAULT};
                    }
                    else
                    {
                        add_written_bytes(file, confirmed, buffer->output_offset + buffer->transferred);
                        buffer->transferred += confirmed;
                    }
                }
            }
            if (result.kind == AttemptResult::Kind::Succeeded && buffer->transferred < buffer->size)
                dispatch_data(buffer); // short write continues at the confirmed prefix
            else
                finish_data_attempt(buffer, result);
        }

        // No waiter thread: the monitor/gate posts one coalesced IOCP packet.
        // Queue publication and admission share mutex_, so a transition cannot
        // be lost between testing Pending and leaving the item in this queue.
        void defer_space_work(WorkItem item, unsigned long retry_error) noexcept
        {
            const auto file = item.kind == WorkItem::Kind::Data ? item.buffer->file : item.file;
            if (retry_error)
                report_retry_space_failure(state_->space_gate.get(), retry_error, file->path);
            bool wake = false;
            try
            {
                std::lock_guard<std::mutex> lock(mutex_);
                const bool was_empty = retry_queue_.empty();
                retry_tail_ = retry_queue_.insert_after(retry_tail_, std::move(item));
                synchronize_cancellation_locked(file->job);
                // Start admission for the first item in a queue and always
                // wake for terminal cleanup.
                wake = was_empty || terminal_result(file->job) != S_OK;
            }
            catch (...)
            {
                record_failure(file, E_OUTOFMEMORY);
                if (item.kind == WorkItem::Kind::Data)
                    finish_data_attempt(item.buffer, {AttemptResult::Kind::PermanentFailure, ERROR_OUTOFMEMORY});
                else process_close(file);
                return;
            }
            // Later items need no extra packet while admission is pending.
            // Every transition that grants admission also wakes the writer.
            if (wake || state_->space_gate->can_admit_retry()) space_wake_->wake();
        }

        void dispatch_space_retries() noexcept
        {
            const auto dispatch = [this](WorkItem &item, ProbeLease lease = {}) noexcept {
                if (item.kind == WorkItem::Kind::Data)
                {
                    item.buffer->probe_lease = std::move(lease);
                    dispatch_data(item.buffer);
                }
                else dispatch_close(std::move(item.file), std::move(lease));
            };
            for (;;)
            {
                WorkItem item;
                ProbeLease lease;
                std::forward_list<WorkItem> terminal;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    if (retry_queue_.empty()) return;
                    auto &front = retry_queue_.front();
                    const auto &file = front.kind == WorkItem::Kind::Data ? front.buffer->file : front.file;
                    synchronize_cancellation_locked(file->job);
                    auto decision = state_->space_gate->try_wait(writer_terminal_predicate(file->job));
                    if (decision.kind != VolumeSpaceGate::WaitResult::Kind::Pending)
                    {
                        lease = std::move(decision.lease);
                        item = std::move(front);
                        retry_queue_.pop_front();
                        if (retry_queue_.empty()) retry_tail_ = retry_queue_.before_begin();
                    }
                    else
                    {
                        // The live prefix must retain FIFO order while the
                        // gate is blocked. Detach terminal work in one pass.
                        auto tail = terminal.before_begin();
                        auto previous = retry_queue_.begin();
                        for (auto next = std::next(previous); next != retry_queue_.end(); next = std::next(previous))
                        {
                            const auto &waiting = next->kind == WorkItem::Kind::Data ? next->buffer->file : next->file;
                            synchronize_cancellation_locked(waiting->job);
                            if (terminal_result(waiting->job) == S_OK)
                            {
                                previous = next;
                                continue;
                            }
                            if (retry_tail_ == next) retry_tail_ = previous;
                            terminal.splice_after(tail, retry_queue_, previous);
                            ++tail;
                        }
                    }
                }
                if (!item.buffer && !item.file)
                {
                    for (auto &cancelled : terminal) dispatch(cancelled);
                    return;
                }
                dispatch(item, std::move(lease));
            }
        }

        // Publish the handle under mutex_, but keep filesystem calls outside
        // that per-volume lock. Outstanding data prevents close during opening.
        // Space failures remain retryable through the existing IOCP queue.
        bool supports_direct_output(const wchar_t *path) noexcept
        {
#ifdef SUP7Z_DEBUG
            if (buffered_output_) return false;
#endif
            std::call_once(direct_output_checked_, [this, path] {
                try
                {
                    // The registry already resolves the actual output volume.
                    // A standalone writer without a GUID resolves its first output.
                    const auto root = space_query_path(std::wstring(state_->key.begin(), state_->key.end()));
                    wchar_t resolved[MAX_PATH]{};
                    if (root.empty() && !GetVolumePathNameW(path, resolved, MAX_PATH)) return;
                    const wchar_t *volume = root.empty() ? resolved : root.c_str();
                    const auto drive = GetDriveTypeW(volume);
                    if (drive != DRIVE_FIXED && drive != DRIVE_REMOVABLE && drive != DRIVE_RAMDISK) return;
                    const HANDLE handle = CreateFileW(volume, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
                    if (handle == INVALID_HANDLE_VALUE) return;
                    FILE_STORAGE_INFO storage{};
                    FILE_ALIGNMENT_INFO alignment{};
                    wchar_t filesystem[16]{};
                    const auto fits = [](DWORD bytes) { return bytes && kDirectAlignment % bytes == 0; };
                    direct_output_supported_ = GetVolumeInformationByHandleW(handle,
                        nullptr, 0, nullptr, nullptr, nullptr, filesystem, static_cast<DWORD>(std::size(filesystem))) &&
                        (std::wcscmp(filesystem, L"NTFS") == 0 || std::wcscmp(filesystem, L"ReFS") == 0) &&
                        GetFileInformationByHandleEx(handle, FileStorageInfo, &storage, sizeof(storage)) &&
                        fits(storage.LogicalBytesPerSector) && fits(storage.PhysicalBytesPerSectorForAtomicity) &&
                        fits(storage.PhysicalBytesPerSectorForPerformance) &&
                        GetFileInformationByHandleEx(handle, FileAlignmentInfo, &alignment, sizeof(alignment)) &&
                        alignment.AlignmentRequirement < kDirectAlignment;
                    CloseHandle(handle);
                }
                catch (const std::bad_alloc &) { /* Buffered output is always available. */ }
            });
            return direct_output_supported_;
        }

        static bool unsupported_file_operation(DWORD error) noexcept
        {
            return error == ERROR_INVALID_FUNCTION || error == ERROR_NOT_SUPPORTED ||
                error == ERROR_INVALID_PARAMETER || error == ERROR_CALL_NOT_IMPLEMENTED;
        }

        AttemptResult try_open_file(const FileStatePtr &file, bool has_data = true) noexcept
        {
            if (!file) return {AttemptResult::Kind::PermanentFailure, ERROR_INVALID_STATE};
            std::lock_guard<std::mutex> open_lock(file->open_mutex);
            bool direct;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (file->hresult != S_OK)
                    return {AttemptResult::Kind::PermanentFailure, ERROR_INVALID_STATE};
                if (file->handle != INVALID_HANDLE_VALUE)
                    return {AttemptResult::Kind::Succeeded, 0};
                if (file->open_attempted)
                    return {AttemptResult::Kind::PermanentFailure, ERROR_OPEN_FAILED};
                // Avoid padding and trimming short outputs. Replayed files
                // can also have unaligned holes between confirmed ranges.
                direct = has_data && !file->prefer_buffered && !(file->replay && file->replay->created) &&
                    file->next_write_offset >= kBufferSize;
            }

            DWORD creation_flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED;
            if (write_through_)
            {
                creation_flags |= FILE_FLAG_WRITE_THROUGH;
            }
#ifdef SUP7Z_DEBUG
            // 整个 FileState 生命周期内 CreateFileW 只应被调用一次。
            if (open_probe_)
            {
                open_probe_(file->path);
            }
#endif

            // Extraction already constructs an extended path under its
            // output root. Avoid copying it on the writer thread.
            std::wstring normalized_path;
            const wchar_t *path = file->path.c_str();
            if (file->path.rfind(LR"(\\?\)", 0) != 0)
            {
                try { normalized_path = win32_extended_path(file->path); }
                catch (const std::bad_alloc &)
                {
                    record_failure(file, E_OUTOFMEMORY);
                    return {AttemptResult::Kind::PermanentFailure, ERROR_OUTOFMEMORY};
                }
                path = normalized_path.c_str();
            }
            direct = direct && supports_direct_output(path);
            const DWORD disposition = file->replay && file->replay->created ? OPEN_EXISTING : CREATE_NEW;
            HANDLE handle = CreateFileW(path, GENERIC_WRITE, 0, nullptr, disposition,
                creation_flags | (direct ? FILE_FLAG_NO_BUFFERING : 0), nullptr);
            DWORD open_error = handle == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
            if (direct && unsupported_file_operation(open_error))
            {
                direct = false;
                handle = CreateFileW(path, GENERIC_WRITE, 0, nullptr, disposition, creation_flags, nullptr);
                open_error = handle == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
            }
            if (handle == INVALID_HANDLE_VALUE)
            {
                std::lock_guard<std::mutex> lock(mutex_);
                const DWORD error = open_error;
                if (is_output_space_failure(error))
                {
                    if (!state_->space_gate)
                    {
                        // gate 关闭时任何错误都置 open_attempted = true，即不再尝试。
                        file->open_attempted = true;
                    }
                    // 不置 open_attempted 与 file/job 失败，重试可达且 job 不终局。
                    return {AttemptResult::Kind::SpaceFailure,
                            static_cast<unsigned long>(error)};
                }
                file->open_attempted = true;
                fail_file_locked(file, HRESULT_FROM_WIN32(error));
                return {AttemptResult::Kind::PermanentFailure,
                        static_cast<unsigned long>(error)};
            }
            DWORD registration_error = ERROR_SUCCESS;
            if (has_data && !CreateIoCompletionPort(handle, completion_port_, 0, static_cast<DWORD>(io_thread_count())))
            {
                registration_error = GetLastError();
            }
            if (registration_error) CloseHandle(handle);
            std::lock_guard<std::mutex> lock(mutex_);
            file->output_created = true;
            if (file->replay) file->replay->created = true;
            file->open_attempted = true;
            if (registration_error)
            {
                fail_file_locked(file, HRESULT_FROM_WIN32(registration_error));
                return {AttemptResult::Kind::PermanentFailure, registration_error};
            }
            file->direct_output = direct;
            file->handle = handle;
            return {AttemptResult::Kind::Succeeded, 0};
        }

        // gate 的终态谓词：只读 atomic，并在冷路径上才被求值。
        TerminalPredicate writer_terminal_predicate(const JobStatePtr &job) const
        {
            // try_wait evaluates this synchronously while its caller owns job.
            return [this, &job]
            {
                return stopping_.load(std::memory_order_acquire) || !job ||
                       job->first_error.load(std::memory_order_acquire) != S_OK ||
                       (job->cancel_token &&
                        job->cancel_token->load(std::memory_order_acquire));
            };
        }

        HRESULT begin_data_write(const FileStatePtr &file, const Buffer &buffer, HANDLE &handle) noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            synchronize_cancellation_locked(file->job);
            const HRESULT error = terminal_result(file->job);
            if (error != S_OK)
            {
                fail_file_locked(file, error);
                return error;
            }
            if (file->hresult != S_OK) return file->hresult;
            handle = file->handle;
            if (handle != INVALID_HANDLE_VALUE && file->direct_output && buffer.size % kDirectAlignment)
            {
                // Even a request that fails or is cancelled may extend physical EOF.
                file->padded_eof = buffer.output_offset + buffer.size;
            }
#ifdef SUP7Z_DEBUG
            if (handle != INVALID_HANDLE_VALUE)
            {
                ++file->active_data_writes;
                file->peak_active_data_writes = (std::max)(file->peak_active_data_writes, file->active_data_writes);
            }
#endif
            return S_OK;
        }

#ifdef SUP7Z_DEBUG
        void end_data_write(const FileStatePtr &file) noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (file && file->active_data_writes != 0)
            {
                --file->active_data_writes;
            }
        }
#endif

        void add_written_bytes(const FileStatePtr &file, DWORD written, UInt64 offset) noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
#ifdef SUP7Z_DEBUG
            test_meters_.written_bytes += written;
            test_meters_.pending_bytes -= written;
#endif
            if (file)
            {
                file->written_bytes += written;
                if (file->track_replay) {
                    try { file->written_ranges_.add(offset, offset + written); }
                    catch (...) { set_job_error_locked(file->job, E_OUTOFMEMORY); }
                }
            }
        }

        // Submit exactly one request. A successful submit (including TRUE)
        // is NOT a completed write: IOCP owns its memory until dequeued.
        AttemptResult attempt_data_write(const FileStatePtr &file,
                                         Buffer *buffer,
                                         bool &submitted) noexcept
        {
            std::lock_guard<std::mutex> io_lock(buffer->io_mutex);
            submitted = false;
            // Most blocks target an already-open file. Read the handle and
            // validate cancellation under the same writer lock.
            HANDLE handle = INVALID_HANDLE_VALUE;
            HRESULT error = begin_data_write(file, *buffer, handle);
            if (error == S_OK && handle == INVALID_HANDLE_VALUE)
            {
                const auto opened = try_open_file(file);
                if (opened.kind != AttemptResult::Kind::Succeeded) return opened;
                // Open runs outside the writer lock. Check for cancellation
                // or a sibling write failure before submitting this block.
                error = begin_data_write(file, *buffer, handle);
            }
            if (error != S_OK)
            {
                return {AttemptResult::Kind::Terminal, 0};
            }
            // This outstanding buffer prevents a concurrent close.
            assert(handle != INVALID_HANDLE_VALUE);
#ifdef SUP7Z_DEBUG
            const auto &job = file->job;
            unsigned long injected = 0;
            if (write_fault_.consume(injected))
            {
                end_data_write(file);
                return classify_data_failure(file, injected);
            }
#endif
            const UInt64 offset = buffer->output_offset + buffer->transferred;
            buffer->request.overlapped = {};
            buffer->request.overlapped.Offset = static_cast<DWORD>(offset);
            buffer->request.overlapped.OffsetHigh = static_cast<DWORD>(offset >> 32U);
            const DWORD remaining = buffer->size - buffer->transferred;
            DWORD size = aligned_transfer(remaining, file->direct_output);
            auto *data = buffer->data.get() + buffer->transferred;
            if (size != remaining) std::memset(data + remaining, 0, size - remaining);
#ifdef SUP7Z_DEBUG
            const auto chunk = max_write_chunk_.load(std::memory_order_relaxed);
            if (chunk && size > chunk) size = aligned_transfer(chunk, file->direct_output);
            if (job->pipeline_timing) job->pipeline_timing->begin(PipelineStage::Output);
#endif
            const BOOL started = WriteFile(handle, data, size, nullptr, &buffer->request.overlapped);
            const DWORD write_error = started ? ERROR_SUCCESS : GetLastError();
            if (!started && write_error != ERROR_IO_PENDING)
            {
#ifdef SUP7Z_DEBUG
                if (job->pipeline_timing) job->pipeline_timing->end(PipelineStage::Output);
                end_data_write(file);
#endif
                return classify_data_failure(file, write_error);
            }
            submitted = true;
            return {};
        }

        bool is_output_space_failure(DWORD error) const noexcept
        {
#ifdef SUP7Z_DEBUG
            if (failure_classifier_) return failure_classifier_(error);
#endif
            return is_space_exhaustion_error(error);
        }

        // 空间类错误必须走 SpaceFailure 交给骨架重试，绝不能在这里调用 record_failure
        // （那会把 pending 记成 discarded 并把 file/job 标记成永久失败）。
        AttemptResult classify_data_failure(const FileStatePtr &file, DWORD error) noexcept
        {
            if (is_output_space_failure(error))
            {
                return {AttemptResult::Kind::SpaceFailure, static_cast<unsigned long>(error)};
            }
            record_failure(file, HRESULT_FROM_WIN32(error));
            return {AttemptResult::Kind::PermanentFailure, static_cast<unsigned long>(error)};
        }

        bool flush_file(HANDLE handle, DWORD &error) noexcept
        {
#ifdef SUP7Z_DEBUG
            if (flush_fault_.consume(error)) return false;
#endif
            if (!write_through_)
            {
                // Write back this file while its handle is available. The
                // extraction callback fences the output volume after all
                // these writes and namespace updates have completed.
                using Flush = LONG (NTAPI *)(HANDLE, ULONG, PVOID, ULONG, PIO_STATUS_BLOCK);
                using ToWin32 = ULONG (NTAPI *)(LONG);
                static const auto functions = [] {
                    const auto ntdll = GetModuleHandleW(L"ntdll.dll");
                    return std::pair{reinterpret_cast<Flush>(GetProcAddress(ntdll, "NtFlushBuffersFileEx")),
                                     reinterpret_cast<ToWin32>(GetProcAddress(ntdll, "RtlNtStatusToDosError"))};
                }();
                const auto [flush, to_win32] = functions;
                if (flush && to_win32)
                {
                    constexpr ULONG no_storage_sync = 2; // FLUSH_FLAGS_NO_SYNC
                    constexpr LONG pending = 0x103;      // STATUS_PENDING
                    IO_STATUS_BLOCK io{};
                    auto status = flush(handle, no_storage_sync, nullptr, 0, &io);
                    if (status == pending)
                    {
                        if (WaitForSingleObject(handle, INFINITE) != WAIT_OBJECT_0)
                        {
                            error = GetLastError();
                            return false;
                        }
                        status = io.Status;
                    }
                    if (status >= 0) return true;
                    error = to_win32(status);
                    if (!unsupported_file_operation(error))
                        return false;
                }
            }
            if (FlushFileBuffers(handle)) return true;
            error = GetLastError();
            return false;
        }

        static DWORD trim_output_tail(FileState &file, HANDLE handle) noexcept
        {
            // A failed/cancelled write may never have reached the proposed EOF.
            // Trim only excess bytes, and preserve later ranges on buffered replay.
            const auto logical_eof = (std::max)(file.padded_eof, file.next_write_offset);
            LARGE_INTEGER physical_eof{};
            if (!GetFileSizeEx(handle, &physical_eof)) return GetLastError();
            if (static_cast<UInt64>(physical_eof.QuadPart) > logical_eof)
            {
                FILE_END_OF_FILE_INFO eof{};
                eof.EndOfFile.QuadPart = static_cast<LONGLONG>(logical_eof);
                if (!SetFileInformationByHandle(handle, FileEndOfFileInfo, &eof, sizeof(eof))) return GetLastError();
            }
            file.padded_eof = 0;
            return ERROR_SUCCESS;
        }

        void process_close(const FileStatePtr &file, ProbeLease lease = {}) noexcept
        {
            if (!file)
            {
                return;
            }
            const auto job = file->job;
            HRESULT global_error;
            HANDLE handle;
            bool ready_to_flush;
            bool should_open;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                synchronize_cancellation_locked(job);
                global_error = terminal_result(job);
                handle = file->handle;
                ready_to_flush = global_error == S_OK && file->hresult == S_OK;
                should_open = ready_to_flush && handle == INVALID_HANDLE_VALUE &&
                    !file->open_attempted && (file->padded_eof ||
                        !(file->replay && file->replay->complete && !file->new_writes));
                if (global_error != S_OK) fail_file_locked(file, global_error);
            }

            AttemptResult result;
            // This is a close-only open. The file has no outstanding data
            // and no future write can require a completion packet.
            if (should_open)
            {
                result = try_open_file(file, false);
                if (result.kind == AttemptResult::Kind::Succeeded)
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    synchronize_cancellation_locked(job);
                    handle = file->handle;
                    ready_to_flush = file->hresult == S_OK && terminal_result(job) == S_OK;
                }
            }
#ifdef SUP7Z_DEBUG
            ArchiveMetadataErrors metadata_errors;
#endif
            if (handle != INVALID_HANDLE_VALUE && file->padded_eof)
            {
                const DWORD error = trim_output_tail(*file, handle);
                if (error != ERROR_SUCCESS)
                {
                    result = {is_space_exhaustion_error(error) ? AttemptResult::Kind::SpaceFailure
                               : AttemptResult::Kind::PermanentFailure, error};
                }
            }
            if (ready_to_flush && result.kind == AttemptResult::Kind::Succeeded &&
                handle != INVALID_HANDLE_VALUE)
            {
                // Persist the final file using the writer's existing handle. A
                // complete replay receipt can only be issued after this flush.
                file->metadata.restore(handle
#ifdef SUP7Z_DEBUG
                                       , &metadata_errors
#endif
                );
                DWORD error = ERROR_SUCCESS;
                if (!flush_file(handle, error))
                {
                    result = {is_space_exhaustion_error(error) ? AttemptResult::Kind::SpaceFailure
                               : AttemptResult::Kind::PermanentFailure, error};
                }
            }
            const bool held_probe = lease.valid();
            // A terminal job cannot prove recovery even if its cleanup flush succeeds.
            if (current_error(job) != S_OK) result = {AttemptResult::Kind::Terminal, 0};
            settle_space_attempt(lease, result, file->path);
            if (result.kind == AttemptResult::Kind::SpaceFailure && state_->space_gate)
            {
                defer_space_work(WorkItem::close(file), held_probe ? 0 : result.win32_error);
                return;
            }
            if (result.kind == AttemptResult::Kind::SpaceFailure || result.kind == AttemptResult::Kind::PermanentFailure)
                record_failure(file, HRESULT_FROM_WIN32(result.win32_error));
            {
                std::lock_guard<std::mutex> lock(mutex_);
                file->handle = INVALID_HANDLE_VALUE;
            }
            std::optional<UInt64> mtime_ns;
            if (handle != INVALID_HANDLE_VALUE)
            {
                FILETIME last_write{};
                if (job->capture_inventory && GetFileTime(handle, nullptr, nullptr, &last_write))
                {
                    ULARGE_INTEGER ticks{};
                    ticks.LowPart = last_write.dwLowDateTime;
                    ticks.HighPart = last_write.dwHighDateTime;
                    constexpr UInt64 unix_epoch_100ns = 116444736000000000ULL;
                    if (ticks.QuadPart >= unix_epoch_100ns &&
                        ticks.QuadPart - unix_epoch_100ns <= (std::numeric_limits<UInt64>::max)() / 100ULL)
                    {
                        mtime_ns = (ticks.QuadPart - unix_epoch_100ns) * 100ULL;
                    }
                }

                const BOOL closed = CloseHandle(handle);
                const DWORD close_error = closed ? ERROR_SUCCESS : GetLastError();
                if (!closed)
                {
                    const DWORD error = close_error;
                    record_failure(file, HRESULT_FROM_WIN32(error));
                }
            }
            bool job_drained = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
#ifdef SUP7Z_DEBUG
                file->metadata_errors = metadata_errors;
#endif
                if (mtime_ns)
                {
                    file->mtime_ns = *mtime_ns;
                    file->has_mtime_ns = true;
                }
#ifdef SUP7Z_DEBUG
                if (file->hresult == S_OK)
                {
                    ++test_meters_.completed_files;
                }
#endif
                assert(job->pending_files != 0);
                job_drained = --job->pending_files == 0;
                unregister_file_locked(file);
                file->closed.store(true, std::memory_order_release);
            }
            if (job_drained || result.kind != AttemptResult::Kind::Succeeded) producer_cv_.notify_all();
        }

        void release_buffer(Buffer *buffer, const FileStatePtr &file,
                            [[maybe_unused]] AttemptResult::Kind result) noexcept
        {
            bool direct_close = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
#ifdef SUP7Z_DEBUG
                if (result != AttemptResult::Kind::Succeeded && buffer->size > buffer->transferred)
                    account_discarded_locked(buffer->size - buffer->transferred);
#endif
                file->inflight_bytes -= buffer->size;
                if (file->outstanding_data != 0)
                    --file->outstanding_data;
                file->job->inflight_bytes -= buffer->size;
                large_payload_used_ |= buffer->size > kSmallBufferSize;
                buffer->file.reset();
                buffer->size = 0;
                free_buffers_.push_back(buffer);
                if (file->close_requested && file->outstanding_data == 0)
                {
                    enqueue_close_locked(file, &direct_close);
                }
            }
            if (direct_close)
            {
                process_close(file);
            }
            producer_cv_.notify_all();
        }

        void record_failure(const FileStatePtr &file, HRESULT hr) noexcept
        {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                fail_file_locked(file, hr);
            }
            if (file && state_->space_gate) state_->space_gate->wake_waiters();
            producer_cv_.notify_all();
        }

        static void fail_file_locked(const FileStatePtr &file, HRESULT hr) noexcept
        {
            if (!file) return;
            if (file->hresult == S_OK) file->hresult = hr;
            set_job_error_locked(file->job, hr);
        }

        std::vector<std::unique_ptr<Buffer>> buffers_;
        // Every entry belongs to buffers_; returning one must never allocate.
        std::vector<Buffer *> free_buffers_;
        std::chrono::steady_clock::time_point large_window_deadline_{};
        bool large_payload_used_ = false;
        std::vector<std::thread> workers_;
        std::deque<WorkItem> work_queue_;
        struct PendingClose
        {
            FileStatePtr file;
            ProbeLease lease;
        };
        std::deque<PendingClose> pending_closes_;
        std::size_t active_closes_ = 0; // under mutex_
        std::vector<std::weak_ptr<JobState>> active_jobs_;
        std::vector<FileStatePtr> active_files_;
        mutable std::mutex mutex_;
        std::condition_variable producer_cv_;
        HANDLE completion_port_ = nullptr;
        std::mutex finish_mutex_;
        std::forward_list<WorkItem> retry_queue_;
        decltype(retry_queue_)::iterator retry_tail_ = retry_queue_.before_begin();
        std::shared_ptr<CompletionWake> space_wake_;
        const VolumeStatePtr state_;
        const std::size_t writer_count_;
        const std::size_t queue_limit_;
        const bool write_through_;
        std::once_flag direct_output_checked_;
        bool direct_output_supported_ = false;
        // 必须是 atomic：gate 的 terminal predicate 会无锁读它。
        std::atomic<bool> stopping_{false};

#ifdef SUP7Z_DEBUG
        const bool buffered_output_;
        WriterMeterSnapshot test_meters_{};

    public:
        // 测试专用：
        //   A：failure_classifier 可注入，用真实的其他错误码驱动空间失败路径。
        //   B：CreateFileW 调用探针，每个 FileState 的 CreateFileW 调用次数必须恒为 1。
        //   D：WriteFile / FlushFileBuffers 故障注入。
        using FailureClassifier = std::function<bool(unsigned long win32_error)>;
        using OpenProbe = std::function<void(const std::wstring &path)>;

        void set_failure_classifier_for_test(FailureClassifier classifier) noexcept
        {
            failure_classifier_ = std::move(classifier);
        }

        void set_open_probe_for_test(OpenProbe probe) noexcept { open_probe_ = std::move(probe); }

        // WriteFile 故障注入，在调用真实 WriteFile 之前生效。
        // 放过 skip 次调用后，连续 faults 次以 win32_error 失败，之后恢复。
        void set_write_fault_for_test(unsigned long win32_error, int faults, int skip = 0) noexcept
        {
            write_fault_.set(win32_error, faults, skip);
        }

        // FlushFileBuffers 故障注入，同样在真实调用之前生效。
        void set_flush_fault_for_test(unsigned long win32_error, int faults, int skip = 0) noexcept
        {
            flush_fault_.set(win32_error, faults, skip);
        }

        // 限制单次 WriteFile 的最大字节数（0 = 不限制），强制制造 partial write，
        // 否则 transferred 跨 retry 的语义无法被测试。
        void set_max_write_chunk_for_test(UInt32 bytes) noexcept
        {
            max_write_chunk_.store(bytes, std::memory_order_relaxed);
        }

    private:
        FailureClassifier failure_classifier_;
        OpenProbe open_probe_;
        std::atomic<UInt32> max_write_chunk_{0};

        struct InjectedFault
        {
            std::atomic<unsigned long> error{0};
            std::atomic<int> remaining{0};
            std::atomic<int> skip{0};

            void set(unsigned long win32_error, int faults, int skip_count) noexcept
            {
                error.store(win32_error, std::memory_order_relaxed);
                remaining.store(faults, std::memory_order_relaxed);
                skip.store(skip_count, std::memory_order_relaxed);
            }

            // 返回 true 表示本次系统调用被注入的故障取代。
            bool consume(unsigned long &win32_error) noexcept
            {
                if (remaining.load(std::memory_order_relaxed) <= 0)
                {
                    return false;
                }
                int pending_skip = skip.load(std::memory_order_relaxed);
                while (pending_skip > 0)
                {
                    if (skip.compare_exchange_weak(pending_skip, pending_skip - 1,
                                                   std::memory_order_relaxed))
                    {
                        return false;
                    }
                }
                int pending = remaining.load(std::memory_order_relaxed);
                do
                {
                    if (pending <= 0) return false;
                } while (!remaining.compare_exchange_weak(pending, pending - 1,
                                                           std::memory_order_relaxed));
                win32_error = error.load(std::memory_order_relaxed);
                return true;
            }
        } write_fault_, flush_fault_;
#endif
    };

}

#endif
