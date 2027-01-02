#pragma once

#include "sevenzip_paths.hpp"
#include "extraction_replay.hpp"

#ifdef SUP7Z_DEBUG
#include "worker_pipeline_timing.hpp"
#include <cstdlib>
#endif

#include "sevenzip_sdk.hpp"

#include <algorithm>

#include <array>

#include <cstring>

#include <filesystem>

#include <functional>

#include <limits>

#include <memory>

#include <new>

#include <optional>

#include <string>
#include <string_view>
#include <unordered_map>

#include <utility>

#include <vector>

namespace sunpack::sevenzip
{

#ifdef SUP7Z_DEBUG
    inline thread_local UInt64 observed_logical_read_bytes = 0;
    inline thread_local std::size_t observed_range_size_queries = 0;
    inline thread_local std::size_t observed_range_handle_opens = 0;
#endif

    struct InputPrefetchConfig
    {
        bool enabled = true;
        UInt32 window_bytes = 512 * 1024;
    };

    constexpr bool uses_named_volume_streams(ArchiveOpenMode mode) noexcept
    {
        return mode == ArchiveOpenMode::NamedVolumes || mode == ArchiveOpenMode::SfxWithVolumes;
    }

    inline InputPrefetchConfig input_prefetch_config(
        std::wstring_view format_hint = {}, ArchiveOpenMode mode = ArchiveOpenMode::File) noexcept
    {
        InputPrefetchConfig config;
#ifdef SUP7Z_DEBUG
        if (const char *enabled = std::getenv("SUNPACK_SEVENZIP_PREFETCH"))
            return InputPrefetchConfig{enabled[0] != '0'};
#endif

        // Named-volume handlers retain streams for multiple disks. Let the
        // filesystem cache serve them without private read-ahead per disk.
        if (uses_named_volume_streams(mode)) return InputPrefetchConfig{false};

        // The format tags below have at most four characters.
        std::array<wchar_t, 4> folded;
        if (format_hint.empty() || format_hint.size() > folded.size()) return config;
        for (std::size_t index = 0; index < format_hint.size(); ++index)
        {
            const auto character = format_hint[index];
            folded[index] = character >= L'A' && character <= L'Z'
                ? static_cast<wchar_t>(character - L'A' + L'a') : character;
        }
        const std::wstring_view normalized(folded.data(), format_hint.size());
        // Cached-read A/B: these formats do not consistently recover the cost
        // of speculative reads/copies. Keep their direct input path by default.
        if (normalized == L"gz" || normalized == L"gzip" || normalized == L"xz" ||
            normalized == L"lz4" || normalized == L"zst" || normalized == L"zstd" || normalized == L"tar" ||
            (mode == ArchiveOpenMode::NativeVolumes &&
             (normalized == L"rar" || normalized == L"rar4" || normalized == L"rar5")))
        {
            config.enabled = false;
        }
        return config;
    }

    inline bool is_missing_input_file(HRESULT hr) noexcept
    {
        return hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) || hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
    }

    inline std::uintmax_t input_file_size(const std::wstring &path, std::error_code &error)
    {
        return std::filesystem::file_size(win32_extended_path(path), error);
    }

    // A range can switch files inside a noexcept decoder callback. Retire
    // the old handle before building the new path, even if allocation fails.
    inline HRESULT open_input_file(HANDLE &handle, const std::wstring &path, DWORD flags = 0,
                                   DWORD access = GENERIC_READ) noexcept
    {
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        handle = INVALID_HANDLE_VALUE;
        try
        {
            const auto native = win32_extended_path(path);
            handle = CreateFileW(native.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | flags, nullptr);
            return handle == INVALID_HANDLE_VALUE ? HRESULT_FROM_WIN32(GetLastError()) : S_OK;
        }
        catch (const std::bad_alloc &) { return E_OUTOFMEMORY; }
    }

    // Named streams share the first I/O error with their open callback.
    using NamedVolumeError = std::shared_ptr<std::atomic<HRESULT>>;

    inline HRESULT publish_named_volume_error(const NamedVolumeError &error, HRESULT hr) noexcept
    {
        if (error && FAILED(hr) && hr != E_ABORT)
        {
            HRESULT expected = S_OK;
            error->compare_exchange_strong(expected, hr, std::memory_order_relaxed);
        }
        return hr;
    }

    inline void record_input_error(ExtractInputTrace *trace, const std::wstring &path,
                                   HRESULT hr, [[maybe_unused]] UInt64 offset = 0,
                                   [[maybe_unused]] UInt64 source = 0,
                                   [[maybe_unused]] UInt32 requested = 0) noexcept
    {
        if (!trace || FAILED(trace->read_hresult)) return;
        trace->read_hresult = hr;
#ifdef SUP7Z_DEBUG
        trace->last_read_virtual_offset = offset;
        trace->last_read_source_offset = source;
        trace->last_read_requested = requested;
#else
        // Only a missing file needs the source name for failure classification.
        if (!is_missing_input_file(hr)) return;
#endif
        try { trace->last_source_path = path; }
        catch (const std::bad_alloc &) { trace->last_source_path.clear(); }
    }

    struct FileGeneration {
        std::array<std::uint64_t, 4> stamp;
        UInt64 size;

        HRESULT read(HANDLE file, FILE_BASIC_INFO &basic) noexcept
        {
            LARGE_INTEGER length;
            FILE_ID_INFO id;
            if (!GetFileSizeEx(file, &length) ||
                !GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id)) ||
                !GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic)))
                return HRESULT_FROM_WIN32(GetLastError());
            size = static_cast<UInt64>(length.QuadPart);
            stamp[0] = id.VolumeSerialNumber;
            std::memcpy(stamp.data() + 1, id.FileId.Identifier, sizeof(id.FileId.Identifier));
            stamp[3] = static_cast<UInt64>(basic.LastWriteTime.QuadPart);
            return S_OK;
        }
    };

    inline HRESULT validate_file_generation(HANDLE file, const ReadView *view) noexcept
    {
        if (!view || !view->file_generation) return S_OK;
        FileGeneration current;
        FILE_BASIC_INFO basic;
        const auto hr = current.read(file, basic);
        if (FAILED(hr)) return hr;
        return current.size == view->physical_size && current.stamp == *view->file_generation
            ? S_OK : HRESULT_FROM_WIN32(ERROR_FILE_INVALID);
    }

    struct PrefetchSource
    {
        const std::wstring *path = nullptr;
        UInt64 offset = 0;
        UInt64 length = 0;
        const ReadView *view = nullptr;
    };

    // Single-consumer prefetch: two stable buffers and event-based OVERLAPPED
    // reads. Submission, consumption and cancellation all run on the decoder
    // thread; only the OS owns an in-flight buffer between Read calls.
    class OverlappedPrefetcher final
    {
    public:
        // Sources borrow immutable path/range metadata from the owning stream.
        // Each slot clips its request at that source's end; no format probing
        // or copying of the stream's volume/range table is needed here.
        using Resolver = std::function<bool(UInt64, PrefetchSource &)>;

        OverlappedPrefetcher(InputPrefetchConfig config, UInt64 size, Resolver resolver,
                            [[maybe_unused]] ExtractInputTrace *trace = nullptr)
            : window_bytes_(config.window_bytes), virtual_size_(size),
              resolver_(std::move(resolver)),
#ifdef SUP7Z_DEBUG
              pipeline_timing_(trace ? trace->pipeline_timing : nullptr),
#endif
              enabled_(config.enabled && config.window_bytes && size)
        {}

        OverlappedPrefetcher(const OverlappedPrefetcher &) = delete;
        OverlappedPrefetcher &operator=(const OverlappedPrefetcher &) = delete;
        ~OverlappedPrefetcher() { close(); }

        bool consume(UInt64 offset, void *data, UInt32 size)
        {
            if (!enabled_ || !size)
            {
                return false;
            }
            // A decoder read may straddle the two windows. Verify coverage
            // before copying; an uncovered or short read uses the direct path.
            UInt64 cursor = offset;
            UInt32 remaining = size;
            while (remaining)
            {
                Slot *slot = find(cursor);
                if (!slot || slot->state == State::Failed)
                {
                    return false;
                }
                const UInt32 count = static_cast<UInt32>(std::min<UInt64>(remaining, slot->offset + slot->size - cursor));
                cursor += count;
                remaining -= count;
            }
            cursor = offset;
            remaining = size;
            auto *destination = static_cast<unsigned char *>(data);
            while (remaining)
            {
                Slot &slot = *find(cursor);
                if (slot.state == State::Pending)
                {
                    DWORD read = 0;
#ifdef SUP7Z_DEBUG
                    PipelineStageScope input_scope(pipeline_timing_, PipelineStage::Input);
#endif
                    const BOOL ok = GetOverlappedResult(slot.handle, &slot.overlapped, &read, TRUE);
                    slot.state = ok && read == slot.size ? State::Ready : State::Failed;
                }
                if (slot.state != State::Ready)
                {
                    return false;
                }
                const auto displacement = static_cast<std::size_t>(cursor - slot.offset);
                const UInt32 count = std::min<UInt32>(remaining, slot.size - static_cast<UInt32>(displacement));
                std::memcpy(destination, slot.bytes.get() + displacement, count);
                cursor += count;
                destination += count;
                remaining -= count;
            }
            return true;
        }

        void after_read(UInt64 end)
        {
            if (!enabled_) return;
            if (demand_ == Demand::None)
            {
                demand_ = Demand::SingleRead;
                return;
            }
            // Header reads before the next seek commonly discard both windows.
            // A second contiguous read and one window of demand justify lookahead.
            if (demand_ == Demand::SingleRead && end - next_offset_ < window_bytes_) return;
            demand_ = Demand::Sequential;
            advance_safely(end);
        }

        void invalidate(UInt64 next)
        {
            cancel();
            next_offset_ = next;
            demand_ = Demand::None;
        }

    private:
        enum class Demand { None, SingleRead, Sequential };
        enum class State { Empty, Pending, Ready, Failed };
        struct Slot
        {
            OVERLAPPED overlapped{};
            HANDLE handle = INVALID_HANDLE_VALUE;
            const std::wstring *path = nullptr;
            const ReadView *view = nullptr;
            std::unique_ptr<unsigned char[]> bytes;
            UInt64 offset = 0;
            UInt32 size = 0;
            State state = State::Empty;
        };

        Slot *find(UInt64 offset) noexcept
        {
            for (auto &slot : slots_)
            {
                if (slot.state != State::Empty && offset >= slot.offset && offset - slot.offset < slot.size)
                    return &slot;
            }
            return nullptr;
        }

        static void drain(Slot &slot) noexcept
        {
            if (slot.state == State::Pending)
            {
                DWORD ignored = 0;
                // CancelIoEx requests cancellation; completion still owns both
                // OVERLAPPED and bytes until GetOverlappedResult has returned.
                GetOverlappedResult(slot.handle, &slot.overlapped, &ignored, TRUE);
            }
            slot.state = State::Empty;
        }

        static void retire(Slot &slot) noexcept
        {
            if (slot.state == State::Pending) CancelIoEx(slot.handle, &slot.overlapped);
            drain(slot);
        }

        void cancel() noexcept
        {
            // Request both cancellations before waiting for either completion.
            for (auto &slot : slots_)
                if (slot.state == State::Pending) CancelIoEx(slot.handle, &slot.overlapped);
            for (auto &slot : slots_) drain(slot);
        }

        void close() noexcept
        {
            cancel();
            for (auto &slot : slots_)
            {
                if (slot.overlapped.hEvent) CloseHandle(slot.overlapped.hEvent);
                slot.overlapped.hEvent = nullptr;
                if (slot.handle != INVALID_HANDLE_VALUE) CloseHandle(slot.handle);
                slot.handle = INVALID_HANDLE_VALUE;
                slot.path = nullptr;
                slot.view = nullptr;
                slot.bytes.reset();
            }
            enabled_ = false;
        }

        void advance_safely(UInt64 end) noexcept
        {
            try
            {
                advance(end);
            }
            catch (const std::bad_alloc &)
            {
                // A speculative read must never turn memory pressure into a
                // decoder failure. Drain any pending I/O and use direct reads.
                close();
            }
        }

        void advance(UInt64 end)
        {
            if (end > virtual_size_) return;
            for (auto &slot : slots_)
                if (slot.state != State::Empty && slot.offset + slot.size <= end) retire(slot);
            if (std::all_of(slots_.begin(), slots_.end(), [](const Slot &slot) { return slot.state == State::Empty; }))
                next_offset_ = end;
            for (auto &slot : slots_)
            {
                if (slot.state != State::Empty || next_offset_ >= virtual_size_) continue;
                PrefetchSource source;
                if (!resolver_(next_offset_, source) || !source.path || !source.length) break;
                if (!slot.overlapped.hEvent)
                {
                    slot.overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                    if (!slot.overlapped.hEvent)
                    {
                        close();
                        return;
                    }
                }
                if (slot.handle == INVALID_HANDLE_VALUE || slot.path != source.path || slot.view != source.view)
                {
                    const auto hr = open_input_file(slot.handle, *source.path, FILE_FLAG_OVERLAPPED);
                    if (hr == E_OUTOFMEMORY) { close(); return; }
                    // Failed speculative opens remain recoverable: the direct
                    // path reports the error, and a later read can try again.
                    if (FAILED(hr)) break;
                    slot.path = source.path;
                    slot.view = source.view;
                    if (FAILED(validate_file_generation(slot.handle, source.view))) {
                        CloseHandle(slot.handle);
                        slot.handle = INVALID_HANDLE_VALUE;
                        break;
                    }
                }
                if (!slot.bytes) slot.bytes.reset(new unsigned char[window_bytes_]);
                const HANDLE event = slot.overlapped.hEvent;
                slot.overlapped = {};
                slot.overlapped.hEvent = event;
                slot.offset = next_offset_;
                slot.size = static_cast<UInt32>(std::min<UInt64>(window_bytes_,
                    std::min<UInt64>(source.length, virtual_size_ - next_offset_)));
                slot.overlapped.Offset = static_cast<DWORD>(source.offset);
                slot.overlapped.OffsetHigh = static_cast<DWORD>(source.offset >> 32);
                DWORD read = 0;
                BOOL ok;
                DWORD error = ERROR_SUCCESS;
                {
                    // Submission itself can block on cached Windows I/O; it
                    // belongs in consumer blocking time as well as the wait.
#ifdef SUP7Z_DEBUG
                    PipelineStageScope input_scope(pipeline_timing_, PipelineStage::Input);
#endif
                    ok = ReadFile(slot.handle, slot.bytes.get(), slot.size, &read, &slot.overlapped);
                    if (!ok) error = GetLastError();
                }
                slot.state = ok ? (read == slot.size ? State::Ready : State::Failed)
                                : (error == ERROR_IO_PENDING ? State::Pending : State::Failed);
                next_offset_ += slot.size;
            }
        }

        UInt32 window_bytes_;
        UInt64 virtual_size_;
        UInt64 next_offset_ = 0;
        Resolver resolver_;
#ifdef SUP7Z_DEBUG
        PipelineTiming *pipeline_timing_;
#endif
        bool enabled_;
        Demand demand_ = Demand::None;
        // At most two file handles, even for thousands of volumes/ranges.
        std::array<Slot, 2> slots_;
    };

    // The logical cursor is authoritative across prefetch hits, physical
    // ranges and interleaved member streams. Synchronous handles also accept
    // an explicit OVERLAPPED offset, with no seek or extra event per read.
    class ArchiveInput : public IInStream
    {
    public:
        bool is_open() const noexcept { return open_hresult_ == S_OK; }
        HRESULT open_hresult() const noexcept { return open_hresult_; }
        void stop_prefetch() noexcept { prefetch_.reset(); }

        HRESULT STDMETHODCALLTYPE Seek(Int64 offset, UInt32 origin, UInt64 *position) noexcept final
        {
            if (!is_open()) return publish_named_volume_error(volume_error_, open_hresult_);
            Int64 base = 0;
            if (origin == FILE_CURRENT) base = static_cast<Int64>(position_);
            else if (origin == FILE_END)
            {
                const auto hr = end_position(base);
                if (FAILED(hr)) return publish_named_volume_error(volume_error_, hr);
            }
            else if (origin != FILE_BEGIN) return publish_named_volume_error(volume_error_, E_INVALIDARG);
            if (offset < -base || offset > (std::numeric_limits<Int64>::max)() - base)
                return publish_named_volume_error(volume_error_, HRESULT_FROM_WIN32(ERROR_NEGATIVE_SEEK));
            const auto next = static_cast<UInt64>(base + offset);
            if (prefetch_ && next != position_) prefetch_->invalidate(next);
            position_ = next;
            if (position) *position = next;
            return S_OK;
        }

    protected:
        explicit ArchiveInput(ExtractInputTrace *trace, NamedVolumeError error = {}) noexcept
            : trace_(trace), volume_error_(std::move(error)) {}

        virtual HRESULT end_position(Int64 &end) const noexcept = 0;

        HRESULT read_at(HANDLE handle, UInt64 offset, void *data, DWORD size, DWORD &read) const noexcept
        {
            OVERLAPPED at{};
            at.Offset = static_cast<DWORD>(offset);
            at.OffsetHigh = static_cast<DWORD>(offset >> 32);
#ifdef SUP7Z_DEBUG
            PipelineStageScope input_scope(trace_ ? trace_->pipeline_timing : nullptr, PipelineStage::Input);
#endif
            if (ReadFile(handle, data, size, &read, &at)) return S_OK;
            const auto error = GetLastError();
            // A bare file permits EOF. An indexed range checks for truncation.
            read = 0;
            return error == ERROR_HANDLE_EOF ? S_OK : HRESULT_FROM_WIN32(error);
        }

        HRESULT finish_read(UInt32 count, UInt32 *processed) noexcept
        {
#ifdef SUP7Z_DEBUG
            observed_logical_read_bytes += count;
#endif
            if (prefetch_ && count) prefetch_->after_read(position_);
            if (processed) *processed = count;
            return S_OK;
        }

        UInt64 position_ = 0;
        HRESULT open_hresult_ = S_OK;
        ExtractInputTrace *trace_;
        NamedVolumeError volume_error_;
        std::unique_ptr<OverlappedPrefetcher> prefetch_;
    };

    class FileInStream final : public CMyUnknownImp, public ArchiveInput
    {
        Z7_COM_UNKNOWN_IMP_2(ISequentialInStream, IInStream)
        

    public:
        explicit FileInStream(
            const std::wstring &path,
            ExtractInputTrace *trace = nullptr,
            InputPrefetchConfig prefetch_config = input_prefetch_config(),
            NamedVolumeError volume_error = {})

            : ArchiveInput(trace, std::move(volume_error))
        {
            open_hresult_ = open_input_file(handle_, path);
            if (FAILED(open_hresult_))
            {
                record_input_error(trace_, path, open_hresult_);
                return;
            }
            // A failed constructor does not run ~FileInStream. Keep the input
            // handle owned while prefetch setup can still allocate.
            std::unique_ptr<void, decltype(&CloseHandle)> handle_owner(handle_, &CloseHandle);

            LARGE_INTEGER size{};
            // Lookahead only starts after a full window of contiguous reads.
            const bool prefetch = prefetch_config.enabled && prefetch_config.window_bytes &&
                GetFileSizeEx(handle_, &size) && size.QuadPart > prefetch_config.window_bytes;
            // Named volumes without prefetch report errors through their
            // shared HRESULT and need no private copy of the physical path.
            if (trace_ || prefetch) path_ = path;
            if (prefetch)
            {
                const auto bytes = static_cast<UInt64>(size.QuadPart);
                prefetch_ = std::make_unique<OverlappedPrefetcher>(prefetch_config, bytes,
                    [this, bytes](UInt64 offset, PrefetchSource &source)
                    {
                        source = PrefetchSource{&path_, offset, bytes - offset};
                        return true;
                    }, trace_);
            }
            handle_owner.release();
        }

        ~FileInStream()
        {
            stop_prefetch();
            if (is_open()) CloseHandle(handle_);
        }

        HRESULT STDMETHODCALLTYPE Read(void *data, UInt32 size, UInt32 *processed) noexcept override
        {
            if (processed) *processed = 0;
            if (!is_open() || (size && !data)) return publish_named_volume_error(volume_error_, E_FAIL);
            DWORD read = size;
            if (!prefetch_ || !prefetch_->consume(position_, data, size))
            {
                const auto hr = read_at(handle_, position_, data, size, read);
                if (FAILED(hr))
                {
                    record_input_error(trace_, path_, hr, position_, position_, size);
                    return publish_named_volume_error(volume_error_, hr);
                }
            }
            position_ += read;
            return finish_read(read, processed);
        }

    private:
        HRESULT end_position(Int64 &end) const noexcept override
        {
            LARGE_INTEGER size{};
            if (!GetFileSizeEx(handle_, &size)) return HRESULT_FROM_WIN32(GetLastError());
            end = size.QuadPart;
            return S_OK;
        }

        std::wstring path_;
        HANDLE handle_ = INVALID_HANDLE_VALUE;
    };

    // A decoder rejection may be reused only for ranges the stream can actually open.
    template<class Emit>
    HRESULT visit_view_range(const ExtractInputRange& input, UInt64 file_size, Emit emit)
    {
        // A stamped mapping represents the same generation as the handle
        // guard. A resize before open and a mismatch at first read must
        // reach the caller as the same specific failure.
        if (input.view->physical_size != file_size)
            return input.view->file_generation ? HRESULT_FROM_WIN32(ERROR_FILE_INVALID) : E_FAIL;
        UInt64 base = 0;
        for (const auto& span : input.view->spans) {
            if (span.start >= span.end || span.end > file_size ||
                span.end - span.start > file_size - base) return E_INVALIDARG;
            const UInt64 next = base + (span.end - span.start);
            const UInt64 left = std::max<UInt64>(base, input.start);
            const UInt64 right = input.has_end ? std::min<UInt64>(next, input.end) : next;
            if (left < right) {
                const UInt64 at = span.reverse ? span.end - (right - base) : span.start + (left - base);
                if (!emit(at, right - left, span.reverse)) return E_INVALIDARG;
            }
            base = next;
        }
        return input.start <= base && (!input.has_end || (input.start <= input.end && input.end <= base))
            ? S_OK : E_INVALIDARG;
    }

    struct NormalizedInputRange
    {

        std::size_t path_index = 0;

        UInt64 start = 0;

        UInt64 length = 0;

        UInt64 virtual_offset = 0;

        bool reversed = false;
        const ReadView *view = nullptr;
    };

    class MultiRangeInStream final : public CMyUnknownImp, public ArchiveInput
    {
        Z7_COM_UNKNOWN_IMP_2(ISequentialInStream, IInStream)
        

    public:
        explicit MultiRangeInStream(
            const std::vector<std::wstring> &paths,
            ExtractInputTrace *trace,
            InputPrefetchConfig prefetch_config)
            : ArchiveInput(trace)
        {
            ranges_.reserve(paths.size());
            paths_.reserve(paths.size());
            for (const auto &path : paths)
            {
                std::error_code error;
                const auto length = input_file_size(path, error);
                if (error)
                {
                    open_hresult_ = HRESULT_FROM_WIN32(error.value());
                    record_input_error(trace_, path, open_hresult_);
                    return;
                }
                if (!append_range(paths_.size(), 0, length))
                {
                    open_hresult_ = E_INVALIDARG;
                    record_input_error(trace_, path, open_hresult_);
                    return;
                }
                paths_.push_back(path);
            }
            initialize(prefetch_config);
        }

        explicit MultiRangeInStream(
            const std::vector<ExtractInputRange> &ranges,
            ExtractInputTrace *trace = nullptr,
            InputPrefetchConfig prefetch_config = InputPrefetchConfig{false},
            VolumeReadUncertainty *probe_reads = nullptr,
            ArchiveOpenMode mode = ArchiveOpenMode::NativeVolumes)
            : MultiRangeInStream(ranges.data(), uses_named_volume_streams(mode) && !ranges.empty()
                ? 1 : ranges.size(), trace, prefetch_config, std::nullopt, probe_reads, {}) {}

        MultiRangeInStream(const ExtractInputRange &range, InputPrefetchConfig prefetch_config,
                           NamedVolumeError volume_error, std::size_t named_slot)
            : MultiRangeInStream(&range, 1, nullptr, prefetch_config, named_slot, nullptr, std::move(volume_error)) {}

    private:
        MultiRangeInStream(const ExtractInputRange *ranges, std::size_t count,
                           ExtractInputTrace *trace, InputPrefetchConfig prefetch_config,
                           std::optional<std::size_t> named_slot, VolumeReadUncertainty *probe_reads,
                           NamedVolumeError volume_error)
            : ArchiveInput(trace, std::move(volume_error)), probe_reads_(probe_reads),
              named_slot_(named_slot),
              named_volume_unconfirmed_(named_slot && *named_slot != 0 && ranges->unconfirmed_volume)
        {
            ranges_.reserve(count);
            struct PhysicalInput
            {
                std::size_t path_index = SIZE_MAX;
                UInt64 size = 0;
            };
            // Keep the common one- and two-carrier cases allocation-free.
            // Extra keys borrow the input array only during construction.
            PhysicalInput first, second;
            std::optional<std::unordered_map<std::wstring_view, PhysicalInput>> others;

            for (std::size_t index = 0; index < count; ++index)
            {
                const auto &input = ranges[index];

                if (input.path.empty())
                {
                    open_hresult_ = E_INVALIDARG;
                    record_input_error(trace_, input.path, open_hresult_);
                    return;
                }

                const auto available = [&](const PhysicalInput &source)
                {
                    return source.path_index == SIZE_MAX || paths_[source.path_index] == input.path;
                };
                auto &current = available(first) ? first : available(second) ? second :
                    (others ? *others : others.emplace())[input.path];
                if (current.path_index == SIZE_MAX)
                {
                    std::error_code error;
#ifdef SUP7Z_DEBUG
                    ++observed_range_size_queries;
#endif
                    const auto size = input_file_size(input.path, error);
                    if (error)
                    {
                        open_hresult_ = HRESULT_FROM_WIN32(error.value());
                        record_input_error(trace_, input.path, open_hresult_);
                        return;
                    }
                    current = {paths_.size(), size};
                    paths_.push_back(input.path);
                }

                const auto [path_index, file_size] = current;
                if (input.view) {
                    // The wire can describe consecutive slices of one carrier
                    // with distinct views. Normalize each mapping separately,
                    // but share its handle guard when the generation matches.
                    const ReadView *generation = nullptr;
                    if (input.view->file_generation) {
                        if (views_.empty() || views_.back()->physical_size != input.view->physical_size ||
                            views_.back()->file_generation != input.view->file_generation)
                            views_.push_back(input.view);
                        generation = views_.back().get();
                    }
                    const HRESULT hr = visit_view_range(input, file_size, [&](UInt64 at, UInt64 length, bool reverse) {
                        return append_range(path_index, at, length, reverse, generation);
                    });
                    if (FAILED(hr)) {
                        open_hresult_ = hr;
                        record_input_error(trace_, input.path, hr);
                        return;
                    }
                    continue;
                }
                const UInt64 start = std::min<UInt64>(input.start, file_size);

                const UInt64 end = input.has_end ? std::min<UInt64>(input.end, file_size) : file_size;

                if (end < start)
                {
                    open_hresult_ = E_INVALIDARG;
                    record_input_error(trace_, input.path, open_hresult_);
                    return;
                }

                const UInt64 length = end - start;

                if (length == 0)
                {

                    continue;
                }

                if (!append_range(path_index, start, length))
                {
                    open_hresult_ = E_INVALIDARG;
                    record_input_error(trace_, input.path, open_hresult_);
                    return;
                }
            }

            initialize(prefetch_config);
        }

    public:
        ~MultiRangeInStream()
        {
            stop_prefetch();
            close_cached_handle();
        }

        HRESULT STDMETHODCALLTYPE Read(void *data, UInt32 size, UInt32 *processed) noexcept override
        {
            if (processed) *processed = 0;
            if (!is_open() || (size && !data)) return publish_named_volume_error(volume_error_, E_FAIL);

            if ((probe_reads_ || attempt_replay_) && position_ < total_size_) {
                // Named volumes are opened independently of the first stream.
                const auto covered = static_cast<UInt32>(std::min<UInt64>(size, total_size_ - position_));
                if (probe_reads_) probe_reads_->observe_logical_read(position_, covered);
                else attempt_replay_->observe_volume_read(position_, covered, named_slot_, named_volume_unconfirmed_);
            }
            auto *out = static_cast<unsigned char *>(data);

            if (prefetch_ && prefetch_->consume(position_, data, size))
            {
                position_ += size;
                return finish_read(size, processed);
            }

            UInt32 total_read = 0;

            while (total_read < size && position_ < total_size_)
            {

                const std::size_t index = find_range_index(position_);

                if (index >= ranges_.size())
                {

                    break;
                }

                const auto *range = &ranges_[index];
                const auto &path = paths_[range->path_index];

                const UInt64 offset_in_range = position_ - range->virtual_offset;

                const UInt64 remaining = range->length - offset_in_range;

                const UInt32 want = static_cast<UInt32>(std::min<UInt64>(size - total_read, remaining));
                const UInt64 source_offset = range->start + (range->reversed ? remaining - want : offset_in_range);
                const HRESULT open_result = ensure_cached_handle(index);
                if (open_result != S_OK)
                {
                    record_input_error(trace_, path, open_result, position_, source_offset, want);
                    return publish_named_volume_error(volume_error_, open_result);
                }

                DWORD read = 0;
                const auto read_result = read_at(cached_handle_, source_offset, out + total_read, want, read);
                if (FAILED(read_result))
                {
                    close_cached_handle();
                    record_input_error(trace_, path, read_result, position_, source_offset, want);
                    return publish_named_volume_error(volume_error_, read_result);
                }
                if (read == 0 || (range->reversed && read != want)) {
                    // EOF inside an indexed extent means the backing file shrank.
                    const HRESULT hr = HRESULT_FROM_WIN32(ERROR_HANDLE_EOF);
                    record_input_error(trace_, path, hr, position_, source_offset, want);
                    return publish_named_volume_error(volume_error_, hr);
                }
                if (range->reversed)
                    std::reverse(out + total_read, out + total_read + read);
                total_read += read;
                position_ += read;
            }

            return finish_read(total_read, processed);
        }

    private:
        HRESULT end_position(Int64 &end) const noexcept override
        {
            end = static_cast<Int64>(total_size_);
            return S_OK;
        }

        bool append_range(std::size_t path_index, UInt64 start, UInt64 length, bool reversed = false,
                          const ReadView *view = nullptr)
        {
            // Both IInStream::Seek and Windows file positions use signed offsets.
            if (length > static_cast<UInt64>((std::numeric_limits<Int64>::max)()) - total_size_) return false;
            // Observation uses logical offsets. Physically adjacent slices
            // can share a read only under the same handle generation guard.
            if (!ranges_.empty())
            {
                auto &last = ranges_.back();
                if (last.path_index == path_index && last.view == view && last.reversed == reversed &&
                    (reversed ? start + length == last.start : last.start + last.length == start))
                {
                    if (reversed) last.start = start;
                    last.length += length;
                    total_size_ += length;
                    return true;
                }
            }
            ranges_.push_back({path_index, start, length, total_size_, reversed, view});
            total_size_ += length;
            return true;
        }

        void initialize(InputPrefetchConfig prefetch_config)
        {
            if (ranges_.empty()) open_hresult_ = E_FAIL;

            if (is_open() && prefetch_config.enabled && prefetch_config.window_bytes &&
                total_size_ > prefetch_config.window_bytes &&
                std::any_of(ranges_.begin(), ranges_.end(), [](const auto& range) { return !range.reversed; }))
            {
                prefetch_ = std::make_unique<OverlappedPrefetcher>(prefetch_config, total_size_,
                    [this](UInt64 offset, PrefetchSource &source)
                    {
                        const std::size_t index = find_range_index(offset);
                        if (index >= ranges_.size()) return false;
                        const auto &range = ranges_[index];
                        if (range.reversed) return false;
                        const UInt64 displacement = offset - range.virtual_offset;
                        source = PrefetchSource{&paths_[range.path_index], range.start + displacement,
                            range.length - displacement, range.view};
                        return true;
                    }, trace_);
            }
        }

        ExtractionReplay* attempt_replay_ = current_extraction_replay;
        VolumeReadUncertainty* probe_reads_ = nullptr;
        std::size_t find_range_index(UInt64 position) const
        {
            if (cached_index_ < ranges_.size())
            {
                const auto &cached = ranges_[cached_index_];
                if (position >= cached.virtual_offset && position - cached.virtual_offset < cached.length)
                    return cached_index_;
                // Sequential reads cross one extent at a time. Empty parts
                // and seeks past the next extent still use the binary search.
                if (cached_index_ + 1 < ranges_.size())
                {
                    const auto &next = ranges_[cached_index_ + 1];
                    if (position >= next.virtual_offset && position - next.virtual_offset < next.length)
                        return cached_index_ + 1;
                }
            }
            const auto upper = std::upper_bound(
                ranges_.begin(), ranges_.end(), position,
                [](UInt64 value, const NormalizedInputRange &range)
                { return value < range.virtual_offset; });

            if (upper == ranges_.begin())
            {

                return ranges_.size();
            }

            const std::size_t index = static_cast<std::size_t>(std::distance(ranges_.begin(), upper) - 1);

            const auto &range = ranges_[index];

            return position - range.virtual_offset < range.length ? index : ranges_.size();
        }

        HRESULT ensure_cached_handle(std::size_t index) noexcept
        {
            const auto path_index = ranges_[index].path_index;
            const auto &path = paths_[path_index];
            if (cached_handle_ != INVALID_HANDLE_VALUE &&
                ranges_[cached_index_].view == ranges_[index].view &&
                (ranges_[cached_index_].path_index == path_index ||
                 paths_[ranges_[cached_index_].path_index] == path))
            {
                cached_index_ = index;
                return S_OK;
            }

#ifdef SUP7Z_DEBUG
            ++observed_range_handle_opens;
#endif
            const auto hr = open_input_file(cached_handle_, path);
            if (FAILED(hr)) return hr;
            const HRESULT generation = validate_file_generation(cached_handle_, ranges_[index].view);
            if (FAILED(generation)) {
                close_cached_handle();
                return generation;
            }

            cached_index_ = index;
            return S_OK;
        }

        void close_cached_handle()
        {

            if (cached_handle_ != INVALID_HANDLE_VALUE)
            {

                CloseHandle(cached_handle_);

                cached_handle_ = INVALID_HANDLE_VALUE;
            }

            cached_index_ = static_cast<std::size_t>(-1);
        }


        std::vector<NormalizedInputRange> ranges_;
        std::vector<std::shared_ptr<const ReadView>> views_;
        // Slices of the same file share path storage and the prefetcher's handle key.
        std::vector<std::wstring> paths_;

        UInt64 total_size_ = 0;

        std::optional<std::size_t> named_slot_;

        HANDLE cached_handle_ = INVALID_HANDLE_VALUE;

        std::size_t cached_index_ = static_cast<std::size_t>(-1);

        bool named_volume_unconfirmed_ = false;

    };

    // These names belong to the input descriptor, not to a particular stream
    // or handler attempt. Every fallback can borrow the same name.
    inline const std::wstring *handler_callback_path(
        const std::wstring &archive_path, const std::vector<std::wstring> &canonical_names,
        bool zip, ArchiveOpenMode mode) noexcept
    {
        // ZIP uses the callback name to infer disk roles before reading
        // the directory. Only a resolved named-volume plan supplies them.
        if (zip && !uses_named_volume_streams(mode)) return nullptr;
        return canonical_names.empty() ? &archive_path : &canonical_names.front();
    }

    CMyComPtr<IInStream> open_archive_stream(

        const std::wstring &archive_path,

        const std::vector<std::wstring> &part_paths,

        ExtractInputTrace *trace = nullptr,

        InputPrefetchConfig prefetch_config = input_prefetch_config(),
        const std::vector<ExtractInputRange> &input_ranges = {}, VolumeReadUncertainty* probe_reads = nullptr,
        ArchiveOpenMode mode = ArchiveOpenMode::File);

} // namespace sunpack::sevenzip
