#pragma once

#include "sevenzip_properties.hpp"
#include "sevenzip_paths.hpp"

#include "sevenzip_streams.hpp"

#include "sevenzip_async_output.hpp"

#include "sevenzip_space_directory.hpp"
#include "native_memory.hpp"
#include "sevenzip_status.hpp"
#include <exception>

#include "password_proof_property.hpp"
#include "independent_members.hpp"
#include "Windows/PropVariant.h"

#include <algorithm>
#include <atomic>
#include <deque>

#include <cstddef>

#include <cwctype>

#include <filesystem>

#include <map>

#include <optional>

#include <mutex>

#include <string>
#include <string_view>
#include <stdexcept>

#include <unordered_set>
#include <unordered_map>

#include <utility>

#include <vector>

namespace sunpack::sevenzip
{
    // The request owns the candidate strings through Open, Extract and the
    // per-lane handler cache. Only the SDK's BSTR needs a separate allocation.
    inline HRESULT supply_password(BSTR *out, const wchar_t *value, bool &requested, bool cancelled) noexcept
    {
        if (!out) return E_POINTER;
        requested = true;
        if (cancelled) return E_ABORT;
        if (!value) { *out = nullptr; return S_FALSE; }
        *out = SysAllocString(value);
        return *out ? S_OK : E_OUTOFMEMORY;
    }

    class OpenCallback final : public CMyUnknownImp, public IArchiveOpenCallback, public IArchiveOpenVolumeCallback, public ICryptoGetTextPassword
    {
        Z7_COM_UNKNOWN_IMP_3(IArchiveOpenCallback, IArchiveOpenVolumeCallback, ICryptoGetTextPassword)
        

    public:
        explicit OpenCallback(
            const wchar_t *password,
            const std::wstring *archive_path = nullptr,
            const std::vector<std::wstring> &part_paths = {},
            const std::vector<std::wstring> &canonical_names = {},
            InputPrefetchConfig volume_prefetch_config = input_prefetch_config(),
            std::shared_ptr<std::atomic<bool>> cancel_token = native_job_cancel_token(),
            const std::vector<ExtractInputRange> &part_ranges = {}, VolumeReadUncertainty* probe_reads = nullptr,
            bool bounded_password_probe = false)

            : password_(password),

              archive_path_(archive_path),

              part_paths_(part_paths.empty() ? nullptr : &part_paths),
              part_ranges_(part_ranges.empty() ? nullptr : &part_ranges), probe_reads_(probe_reads),

              volume_prefetch_config_(volume_prefetch_config), cancel_token_(std::move(cancel_token)),
              bounded_password_probe_(bounded_password_probe)
        {

            const auto part_count = part_paths.empty() ? part_ranges.size() : part_paths.size();
            if (!canonical_names.empty() && canonical_names.size() == part_count)
                canonical_names_ = &canonical_names;
        }


        HRESULT STDMETHODCALLTYPE SetTotal(const UInt64 *, const UInt64 *) noexcept override { return cancelled() ? E_ABORT : S_OK; }

        HRESULT STDMETHODCALLTYPE SetCompleted(const UInt64 *, const UInt64 *) noexcept override { return cancelled() ? E_ABORT : S_OK; }

        HRESULT STDMETHODCALLTYPE GetProperty(PROPID propID, PROPVARIANT *value) noexcept override
        {
            if (cancelled()) return E_ABORT;

            if (!value)
            {

                return E_POINTER;
            }

            value->vt = VT_EMPTY;

            if (propID == kpidName && archive_path_ && !archive_path_->empty())
            {

                value->vt = VT_BSTR;

                value->bstrVal = SysAllocString(archive_path_->c_str());

                return value->bstrVal ? S_OK : E_OUTOFMEMORY;
            }
            if (propID == kpidNumVolumes && canonical_names_) {
                value->vt = VT_UI4;
                value->ulVal = static_cast<UInt32>(canonical_names_->size());
            }
            if (propID == kpidSunpackBoundedPasswordProbe && bounded_password_probe_) {
                value->vt = VT_BOOL;
                value->boolVal = VARIANT_TRUE;
            }

            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE GetStream(const wchar_t *name, IInStream **inStream) noexcept override
        {
            if (!inStream)
            {

                return E_POINTER;
            }

            *inStream = nullptr;
            if (cancelled()) return E_ABORT;

            if (!name)
            {
                volume_open_failed_ = true;
                return E_FAIL;
            }

            try
            {
                auto requested_name = std::filesystem::path(name).filename().wstring();
                const auto index = volume_index(name, lower_text(requested_name));
                // Canonical requests depend only on the selected slot. A
                // handler that resolves by physical name may observe aliases.
                if (probe_reads_) {
                    if (index && canonical_names_ && part_ranges_ && *index < part_ranges_->size()) {
                        probe_reads_->observe_named_volume(*index);
                    } else {
                        probe_reads_->untracked_named_volume.store(true, std::memory_order_relaxed);
                    }
                }
                if (!index)
                {
                    missing_volume_requested_ = true;
                    missing_volume_name_ = std::move(requested_name);
                    // A missing continuation lets the handler finish indexing
                    // complete members from available volumes.
                    return S_FALSE;
                }

                const auto *range = part_ranges_ && *index < part_ranges_->size() ? &(*part_ranges_)[*index] : nullptr;
                const auto &path = range ? range->path : part_paths_ && *index < part_paths_->size()
                    ? (*part_paths_)[*index] : *archive_path_;
                if (!input_error_) input_error_ = std::make_shared<std::atomic<HRESULT>>(S_OK);
                const auto finish_open = [&](auto *stream) -> HRESULT {
                    CMyComPtr<IInStream> stream_holder(stream);
                    if (stream->is_open())
                    {
                        *inStream = stream_holder.Detach();
                        return S_OK;
                    }
                    volume_open_failed_ = true;
                    publish_named_volume_error(input_error_, stream->open_hresult());
#ifndef SUP7Z_DEBUG
                    if (is_missing_input_file(input_error()))
#endif
                        failed_volume_name_ = std::filesystem::path(path).filename().wstring();
                    return E_FAIL;
                };
                if (range) return finish_open(new MultiRangeInStream(*range, volume_prefetch_config_, input_error_, *index));
                return finish_open(new FileInStream(path, nullptr, volume_prefetch_config_, input_error_));
            }
            catch (const std::bad_alloc &) { return E_OUTOFMEMORY; }
        }

        bool missing_volume_requested() const { return missing_volume_requested_; }
        HRESULT input_error() const { return input_error_ ? input_error_->load(std::memory_order_relaxed) : S_OK; }
        void clear_input_error() {
            if (input_error_) input_error_->store(S_OK, std::memory_order_relaxed);
            volume_open_failed_ = false;
        }
        bool volume_open_failed() const { return volume_open_failed_; }
        bool password_requested() const { return password_requested_; }
        const std::wstring &missing_volume_name() const { return missing_volume_name_; }
        const std::wstring &failed_volume_name() const { return failed_volume_name_; }
        void retire_volume_lookup() noexcept { volume_paths_.reset(); }

        HRESULT STDMETHODCALLTYPE CryptoGetTextPassword(BSTR *password) noexcept override
        {
            return supply_password(password, password_, password_requested_, cancelled());
        }

    private:
        bool cancelled() const noexcept { return cancel_token_ && cancel_token_->load(std::memory_order_acquire); }
        void build_volume_paths()
        {
            // Publish only a complete index. An allocation failure during
            // GetStream must leave subsequent callbacks free to retry.
            std::unordered_map<std::wstring, std::size_t> paths;
            paths.reserve(canonical_names_->size());
            for (std::size_t index = 0; index < canonical_names_->size(); ++index)
            {
                auto name = filename_lower((*canonical_names_)[index]);
                if (!name.empty()) paths[std::move(name)] = index;
            }
            volume_paths_.emplace(std::move(paths));
        }

        std::optional<std::size_t> volume_index(const wchar_t *name, const std::wstring &base)
        {
            // Most handlers read the supplied stream and never ask for an
            // alias. Prepare the index on the first request that needs it.
            if (canonical_names_)
            {
                if (!volume_paths_) build_volume_paths();
                const auto found = volume_paths_->find(base);
                if (found != volume_paths_->end()) return found->second;
            }
            else if (archive_path_ && !archive_path_->empty())
            {
                const auto entry = lower_text(*archive_path_);
                if (base == entry || (!base.empty() && base == filename_lower(*archive_path_)) ||
                    lower_text(name) == entry) return 0;
            }
            return std::nullopt;
        }


        const wchar_t *password_;

        // Both production callers own the name and input lists until the
        // handler releases this callback, including the password batch's cache.
        const std::wstring *const archive_path_;
        const std::vector<std::wstring> *part_paths_;
        const std::vector<ExtractInputRange> *part_ranges_;
        VolumeReadUncertainty* probe_reads_;
        const std::vector<std::wstring> *canonical_names_ = nullptr;

        const InputPrefetchConfig volume_prefetch_config_;
        std::shared_ptr<std::atomic<bool>> cancel_token_;

        std::optional<std::unordered_map<std::wstring, std::size_t>> volume_paths_;
        NamedVolumeError input_error_;
        bool missing_volume_requested_ = false;
        bool volume_open_failed_ = false;
        bool password_requested_ = false;
        const bool bounded_password_probe_;
        std::wstring missing_volume_name_;
        std::wstring failed_volume_name_;
    };

    class PasswordProofOutStream final : public CMyUnknownImp, public ISequentialOutStream
    {
        Z7_COM_UNKNOWN_IMP_1(ISequentialOutStream)
    public:
        UInt32 covered() const { return covered_; }

        HRESULT STDMETHODCALLTYPE Write(const void*, UInt32 size, UInt32* processed) noexcept override {
            if (covered_ < sizeof(UInt32))
                covered_ += (std::min)(size, static_cast<UInt32>(sizeof(UInt32)) - covered_);
            if (processed) *processed = size;
            return S_OK;
        }

    private:
        UInt32 covered_ = 0;
    };

    class ExtractCallback final : public CMyUnknownImp, public IArchiveExtractCallback, public ICryptoGetTextPassword
    {
        Z7_COM_UNKNOWN_IMP_3(IArchiveExtractCallback, IProgress, ICryptoGetTextPassword)
        

    public:
        explicit ExtractCallback(const wchar_t *password, std::optional<UInt32> measure_item = std::nullopt)
            : password_(password), cancel_token_(native_job_cancel_token()), measure_item_(measure_item) {}

        Int32 operation_result() const { return operation_result_; }
        bool password_requested() const { return password_requested_; }
        UInt32 measured_size() const {
            return measurement_ ? static_cast<PasswordProofOutStream*>(measurement_.Interface())->covered() : 0;
        }


        HRESULT STDMETHODCALLTYPE SetTotal(UInt64) noexcept override { return cancelled() ? E_ABORT : S_OK; }

        HRESULT STDMETHODCALLTYPE SetCompleted(const UInt64 *) noexcept override { return cancelled() ? E_ABORT : S_OK; }

        HRESULT STDMETHODCALLTYPE GetStream(UInt32 index, ISequentialOutStream **outStream, Int32 mode) noexcept override
        {

            if (!outStream)
            {

                return E_POINTER;
            }

            *outStream = nullptr;
            if (cancelled()) return E_ABORT;
            if (mode == NArchive::NExtract::NAskMode::kTest && measure_item_ == index) {
                if (!measurement_) {
                    auto* stream = new (std::nothrow) PasswordProofOutStream;
                    if (!stream) return E_OUTOFMEMORY;
                    measurement_ = stream;
                }
                *outStream = measurement_.Interface();
                (*outStream)->AddRef();
            }
            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE PrepareOperation(Int32) noexcept override { return cancelled() ? E_ABORT : S_OK; }

        HRESULT STDMETHODCALLTYPE SetOperationResult(Int32 opRes) noexcept override
        {

            // Multi-item password probes must not let a later success erase
            // an earlier failed CRC or decoding result.
            if (operation_result_ == kOpOk) operation_result_ = opRes;
            return cancelled() ? E_ABORT : S_OK;
        }

        HRESULT STDMETHODCALLTYPE CryptoGetTextPassword(BSTR *password) noexcept override
        {
            return supply_password(password, password_, password_requested_, cancelled());
        }

    private:
        bool cancelled() const noexcept { return cancel_token_ && cancel_token_->load(std::memory_order_acquire); }
        const wchar_t *password_;
        std::shared_ptr<std::atomic<bool>> cancel_token_;
        std::optional<UInt32> measure_item_;
        CMyComPtr<ISequentialOutStream> measurement_;

        Int32 operation_result_ = kOpOk;
        bool password_requested_ = false;
    };

    class AsyncFileOutStream final : public CMyUnknownImp, public ISequentialOutStream
    {
        Z7_COM_UNKNOWN_IMP_1(ISequentialOutStream)
        

    public:
        AsyncFileOutStream(
            std::shared_ptr<AsyncFileWriter> writer,
            AsyncFileWriter::FileStatePtr file)
            : writer_(std::move(writer)),
              file_(std::move(file)),
              prefix_limit_(file_ && file_->job->capture_inventory ? 512 : 0)
        {}

        const AsyncFileWriter::FileStatePtr &file() const noexcept { return file_; }

        ~AsyncFileOutStream()
        {
            if (writer_ && file_)
            {
                writer_->close_file(file_);
            }
        }


        HRESULT STDMETHODCALLTYPE Write(const void *data, UInt32 size, UInt32 *processedSize) noexcept override
        {
            if (processedSize) *processedSize = 0;
            if (!writer_ || !file_) return E_FAIL;
            if (size == 0) return S_OK;
            if (!data) return E_POINTER;
            std::lock_guard<std::mutex> lock(file_->producer_mutex);
            if (file_->close_requested) return E_ABORT;
            auto &magic = file_->magic;
            const auto prefix_size = magic.size() + std::min<std::size_t>(prefix_limit_ - magic.size(), size);
            if (prefix_size > magic.capacity())
            {
                // Reserve before accepting output so recording the prefix
                // cannot allocate after the writer consumes bytes.
                try { magic.reserve(std::min(prefix_limit_, std::max(prefix_size, magic.capacity() * 2))); }
                catch (const std::bad_alloc &)
                {
                    return E_OUTOFMEMORY;
                }
            }
            UInt32 consumed = 0;
            HRESULT hr = S_OK;
            const auto *bytes = static_cast<const unsigned char *>(data);
            if (file_->replay) {
                const auto &previous = file_->replay->written;
                while (consumed < size) {
                    const auto [covered, length] = previous.next(position_, size - consumed);
                    const auto amount = static_cast<UInt32>(length);
                    UInt32 done = 0;
                    if (covered) {
                        hr = writer_->skip_written_for_producer(file_, amount);
                        if (hr == S_OK) done = amount;
                    } else {
                        hr = writer_->write_for_producer(file_, bytes + consumed, amount, done);
                    }
                    consumed += done;
                    position_ += done;
                    if (hr != S_OK || done != amount) break;
                }
            } else {
                hr = writer_->write_for_producer(file_, bytes, size, consumed);
            }
            if (consumed != 0 && magic.size() < prefix_limit_)
            {
                const std::size_t take = std::min<std::size_t>(prefix_limit_ - magic.size(), consumed);
                magic.insert(magic.end(), bytes, bytes + take);
            }
            if (processedSize)
            {
                *processedSize = consumed;
            }
            return hr;
        }

    private:
        std::shared_ptr<AsyncFileWriter> writer_;
        AsyncFileWriter::FileStatePtr file_;
        const std::size_t prefix_limit_;
        UInt64 position_ = 0;
    };

    inline std::wstring normalized_output_path_key(const std::filesystem::path &path)
    {
        return lower_text(path.lexically_normal().wstring());
    }

    class OutputPathAllocator
    {
    public:
        explicit OutputPathAllocator(const std::filesystem::path &root, ExtractionReplay *replay = nullptr)
            : directories_(replay && replay->resuming() ? replay->directories : local_directories_),
              root_(root), replay_(replay) {
            if (replay_) {
                for (const auto &item : replay_->files)
                    if (!item.second.path.empty())
                        names_->used.insert(normalized_output_path_key(item.second.path.lexically_relative(root_)));
                if (directories_)
                    for (const auto &directory : *directories_)
                        names_->used.insert(normalized_output_path_key(directory.second));
            }
        }
        void reserve(std::size_t count) { names_->used.reserve(count); }
        void retire_names() noexcept { names_.reset(); }
#ifdef SUP7Z_DEBUG
        std::size_t path_buckets_for_test() const noexcept { return names_->used.bucket_count(); }
        std::size_t path_key_units_for_test() const noexcept {
            std::size_t units = 0;
            for (const auto &key : names_->used) units += key.size();
            return units;
        }
#endif
        void preserve_replay() noexcept {
            if (replay_ && &directories_ == &local_directories_)
                replay_->directories = std::move(local_directories_);
        }

        // The callback supplies a sanitized relative path. Keep names relative
        // to this allocator's root until they reach the filesystem.
        std::filesystem::path allocate(std::filesystem::path requested, bool initially_empty, bool is_directory = false)
        {
            requested.make_preferred();
            if (is_directory) { return directory(std::move(requested), initially_empty); }
            const auto &path = requested.native();
            const auto separator = path.rfind(L'\\');
            // Only cache an exact, unchanged mapping. A numbered directory
            // may also occur as a distinct original name in the same archive.
            if (separator != std::wstring::npos &&
                (!unchanged_parent_ || path.compare(0, separator, unchanged_parent_->native()) != 0))
            {
                const auto &resolved = directory(requested.parent_path(), initially_empty);
                if (path.compare(0, separator, resolved.native()) == 0)
                    unchanged_parent_ = &resolved;
                else
                    requested = resolved / requested.filename();
            }
            return allocate_name(std::move(requested), initially_empty, false);
        }

    private:
        const std::filesystem::path &directory(std::filesystem::path cursor, bool initially_empty)
        {
            if (!directories_) directories_ = std::make_unique<DirectoryReservations>();
            auto &directories = *directories_;
            struct MissingDirectory
            {
                std::wstring key;
                std::filesystem::path name;
            };
            std::vector<MissingDirectory> missing;
            // References to mapped paths survive unordered_map rehashes.
            const std::filesystem::path *parent = nullptr;
            while (!cursor.empty())
            {
                auto key = lower_text(cursor.native());
                const auto found = directories.find(key);
                if (found != directories.end()) { parent = &found->second; break; }
                auto ancestor = cursor.parent_path();
                if (cursor == ancestor)
                {
                    throw std::invalid_argument("output path is outside its allocation root");
                }
                missing.push_back({std::move(key), cursor.filename()});
                cursor = std::move(ancestor);
            }
            for (auto item = missing.rbegin(); item != missing.rend(); ++item)
            {
                auto path = allocate_name(parent ? *parent / item->name : std::move(item->name), initially_empty, true);
                parent = &directories.emplace(std::move(item->key), std::move(path)).first->second;
            }
            if (!parent) throw std::invalid_argument("empty output directory name");
            return *parent;
        }

        bool reserve_name(const std::filesystem::path &path, std::wstring &key,
                          bool skip_lookup, bool reuse_directory)
        {
            auto &used = names_->used;
            // Only original names in an initially empty root use this fast
            // path. Another writer may already have taken a numbered name.
            if (skip_lookup)
            {
                const auto reservation = used.insert(std::move(key));
                if (!reservation.second) key = *reservation.first;
                return reservation.second;
            }
            if (used.find(key) != used.end()) return false;
            std::error_code error;
            const auto status = std::filesystem::status(root_ / path, error);
            if (std::filesystem::exists(status) && !(reuse_directory && std::filesystem::is_directory(status)))
                return false;
            used.insert(std::move(key));
            return true;
        }

        std::filesystem::path allocate_name(std::filesystem::path requested, bool initially_empty, bool is_directory)
        {
            auto key = lower_text(requested.native());
            if (reserve_name(requested, key, initially_empty, is_directory)) return requested;
            auto &numbers = names_->next_numbers;
            auto &next = (numbers ? *numbers : numbers.emplace())[key];
            if (next == 0) { next = 1; }
            const auto parent = requested.parent_path();
            const auto stem = (is_directory ? requested.filename() : requested.stem()).wstring();
            const auto extension = is_directory ? std::wstring{} : requested.extension().wstring();
            for (;;)
            {
                auto candidate = parent / (stem + L"(" + std::to_wstring(next++) + L")" + extension);
                auto candidate_key = lower_text(candidate.native());
                if (reserve_name(candidate, candidate_key, false, false)) return candidate;
            }
        }

        struct ReservedNames {
            std::unordered_set<std::wstring> used;
            std::optional<std::unordered_map<std::wstring, std::size_t>> next_numbers;
        };
        std::optional<ReservedNames> names_{std::in_place};
        std::unique_ptr<DirectoryReservations> local_directories_;
        decltype(local_directories_) &directories_;
        const std::filesystem::path *unchanged_parent_ = nullptr; // stable map entry, no path copy
        const std::filesystem::path &root_;
        ExtractionReplay *replay_;
    };

    inline bool is_windows_invalid_name_char(wchar_t value)
    {
        return value < 0x20 || value == L'<' || value == L'>' || value == L':' || value == L'"' ||
               value == L'|' || value == L'?' || value == L'*';
    }

    // CON/PRN/AUX/NUL/COM1-9/LPT1-9 are reserved with any extension ("con.txt")
    // and with spaces before the extension ("nul .txt").
    inline bool is_windows_reserved_device_name(std::wstring_view part)
    {
        std::size_t stem = part.find(L'.');
        if (stem == std::wstring::npos)
        {
            stem = part.size();
        }
        while (stem > 0 && part[stem - 1] == L' ')
        {
            --stem;
        }
        if (stem != 3 && stem != 4)
        {
            return false;
        }
        const auto lower = [&](std::size_t index)
        {
            const wchar_t value = part[index];
            return (value >= L'A' && value <= L'Z') ? static_cast<wchar_t>(value + (L'a' - L'A')) : value;
        };
        const wchar_t a = lower(0);
        const wchar_t b = lower(1);
        const wchar_t c = lower(2);
        if (stem == 3)
        {
            return (a == L'c' && b == L'o' && c == L'n') || (a == L'p' && b == L'r' && c == L'n') ||
                   (a == L'a' && b == L'u' && c == L'x') || (a == L'n' && b == L'u' && c == L'l');
        }
        const wchar_t digit = part[3];
        return digit >= L'1' && digit <= L'9' &&
               ((a == L'c' && b == L'o' && c == L'm') || (a == L'l' && b == L'p' && c == L't'));
    }

    // Output paths are opened through the \\?\ prefix, which disables Win32 name
    // normalization: ':' would create an alternate data stream, trailing dots or
    // spaces and device names would create entries ordinary tools cannot remove,
    // and the remaining characters fail the item.  Mirror 7-Zip's extractor:
    // replace them with '_' and prefix reserved device names.
    inline void make_windows_safe_path_part(std::wstring_view part, std::wstring &output)
    {
        if (!output.empty()) output.push_back(L'\\');
        const auto start = output.size();
        for (const auto value : part)
            output.push_back(is_windows_invalid_name_char(value) ? L'_' : value);
        for (auto i = output.size(); i > start && (output[i - 1] == L'.' || output[i - 1] == L' '); --i)
            output[i - 1] = L'_';
        if (is_windows_reserved_device_name(std::wstring_view(output).substr(start)))
            output.insert(start, 1, L'_');
    }

    inline std::optional<std::filesystem::path> safe_relative_item_path(const std::filesystem::path &candidate)
    {
        if (candidate.empty() || candidate.has_root_path()) return std::nullopt;

        // Keep the filesystem root check, but avoid a path and a string
        // allocation for each component of a nested member.
        std::wstring_view remaining = candidate.native();
        std::wstring normalized;
        normalized.reserve(remaining.size());
        while (!remaining.empty())
        {
            const auto separator = remaining.find_first_of(L"/\\");
            const auto part = remaining.substr(0, separator);
            if (part == L"..") return std::nullopt;
            if (!part.empty() && part != L".") make_windows_safe_path_part(part, normalized);
            if (separator == std::wstring_view::npos) break;
            remaining.remove_prefix(separator + 1);
        }
        if (normalized.empty()) return std::nullopt;
        return std::filesystem::path(std::move(normalized));
    }

    class ExtractToDiskCallback final : public CMyUnknownImp, public IArchiveExtractCallback, public ICryptoGetTextPassword, public ISunpackMemberResults
    {
        Z7_COM_UNKNOWN_IMP_4(IArchiveExtractCallback, IProgress, ICryptoGetTextPassword, ISunpackMemberResults)
        

    public:
        ExtractToDiskCallback(

            IInArchive *archive,

            const wchar_t *password,

            std::filesystem::path output_root,

            ExtractProgressCallback progress,

            ExtractOutputTrace &output_trace,

            UInt32 estimated_items,

            std::shared_ptr<AsyncFileWriter> shared_writer,

            std::shared_ptr<std::atomic<bool>> cancel_token = nullptr,
            bool output_inventory = true,
            const std::wstring *archive_path = nullptr
#ifdef SUP7Z_DEBUG
            , PipelineTiming *pipeline_timing = nullptr
#endif

            ) : archive_(archive),

                password_(password),

                archive_path_(archive_path),

                progress_(std::move(progress)),

                output_trace_(output_trace),

                async_writer_(std::move(shared_writer)),

                output_root_(std::move(output_root)),

                replay_(current_extraction_replay),
                output_root_initially_empty_(
                    replay_ && replay_->resuming() ? replay_->root_was_empty : directory_is_empty_or_missing(output_root_)),
                output_paths_(std::in_place, output_root_, replay_)
        {
            if (replay_ && !replay_->resuming())
                replay_->root_was_empty = output_root_initially_empty_;
            // A volume trial unwinds at the first failing member. Delay a
            // large reservation until the attempt actually reaches the batch.
            if (replay_ && replay_->volumes.started && !replay_->resuming() && estimated_items > kSnapshotBatch)
                deferred_item_reservation_ = estimated_items;
            // Query the handler's property schema once. ZIP/7z/stream hot paths
            // need neither a per-file link query nor a link index.
            UInt32 count = 0;
            if (archive_ && archive_->GetNumberOfProperties(&count) == S_OK)
                for (UInt32 i = 0; i < count; ++i)
                {
                    BSTR name = nullptr;
                    PROPID property = 0;
                    VARTYPE type = VT_EMPTY;
                    const HRESULT hr = archive_->GetPropertyInfo(i, &name, &property, &type);
                    SysFreeString(name);
                    if (hr == S_OK && property == kpidHardLink) { supports_hard_links_ = true; break; }
                }
            reserve_output_items(deferred_item_reservation_ ? kSnapshotBatch : estimated_items);
            // Register only after callback setup succeeds. A failed
            // constructor cannot unregister a writer job in its destructor.
            async_job_ = async_writer_->make_job(
#ifdef SUP7Z_DEBUG
                0,
#endif
                std::move(cancel_token), output_inventory && output_root_initially_empty_
#ifdef SUP7Z_DEBUG
                , pipeline_timing
#endif
            );
        }

        ~ExtractToDiskCallback() { finalize_output(); }

        Int32 operation_result() const { return operation_result_; }
        bool encrypted() const { return encrypted_; }

        UInt32 files_written() const { return files_written_; }



        bool failed_item_had_data() const { return failed_item_had_data_; }

        bool output_error() const { return output_error_; }

        bool output_root_initially_empty() const { return output_root_initially_empty_; }

#ifdef SUP7Z_DEBUG
        std::size_t path_buckets_for_test() const noexcept { return output_paths_->path_buckets_for_test(); }
        std::size_t directory_keys_built_for_test() const noexcept { return directory_keys_built_; }

        bool ensure_directory_for_test(const std::wstring &directory, int *out_error_code)
        {
            std::error_code error;
            const bool ready = ensure_directory(std::filesystem::path(directory), &error);
            if (out_error_code)
            {
                *out_error_code = error.value();
            }
            return ready;
        }
#endif

        void finalize_output(bool decoded = false) noexcept
        {
            if (!created_directories_)
            {
                return;
            }
            archive_ = nullptr; // metadata needed below was captured during GetStream
            // Decoder callbacks are over. Release per-file collision names
            // before waiting for output, keeping only directory replay data.
            output_paths_->retire_names();
            // Archives without hard links have no further use for member names.
            if (hard_links_.empty()) decltype(original_names_){}.swap(original_names_);
            // Only hand off a finished decode. A failed member or unresolved
            // link can still invalidate the selected input and cause a retry.
            const HRESULT writer_error = async_writer_->finish_job(async_job_,
                decoded && operation_result_ == kOpOk && hard_links_.empty()
                    ? current_native_cpu_job_context() : nullptr);
            bool has_failed_file = false;
            for (const auto &state : async_files_)
            {
                auto snapshot = state->take_drained_snapshot();
                has_failed_file |= snapshot.hresult != S_OK;
                apply_file_snapshot(state->trace_index, std::move(snapshot));
            }
            if (writer_error != S_OK)
            {
                output_error_ = true;
                // FileState 诊断在 writer 排空后才是权威，仅对无关联文件的调度失败回退。
                if (!has_failed_file)
                {
                    mark_current_item_failure(writer_error);
                }
            }
            if (!hard_links_.empty()) finalize_hard_links();
            decltype(hard_links_){}.swap(hard_links_);
            restore_directory_metadata();
            const HRESULT directory_error = async_job_->cancelled() ? E_ABORT : sync_output_directories();
            if (directory_error != S_OK)
            {
                if (is_memory_hresult(directory_error)) async_writer_->directory_pool().reclaim();
                output_error_ = true;
                mark_current_item_failure(directory_error);
            }
            // The namespace fence was the last consumer of these paths.
            // Release them before allocating any output receipts for replay.
            last_created_directory_ = nullptr;
            created_directories_.reset();
            if (output_error_ && operation_result_ == kOpOk)
            {
                operation_result_ = kOpDataError;
            }
            const auto *memory = current_native_memory_job();
            // A successful decode plus its directory fence is final. Only a
            // retryable failure needs a new inventory of the output already written.
            if (replay_ && (!decoded || operation_result_ != kOpOk) && (std::uncaught_exceptions() ||
                is_memory_hresult(writer_error) || is_memory_hresult(output_trace_.last_hresult) ||
                (memory && (memory->revoked.load() || memory->denied.load())))) {
                replay_->output = ExtractionReplay::Output::Saved;
                output_paths_->preserve_replay();
                try {
                    for (auto &state : async_files_)
                    {
                        const auto index = output_trace_.items[state->trace_index].index;
                        AsyncFileWriter::save_file_receipt(*state, replay_->files[index]);
                        state.reset();
                    }
                    for (const auto &item : output_trace_.items)
                        if (!item.is_dir && item.done && !item.output_path.empty()) {
                            auto [entry, inserted] = replay_->files.try_emplace(item.index);
                            if (!inserted) continue;
                            auto &receipt = entry->second;
                            receipt.path = output_root_ / item.output_path;
                            receipt.path.make_preferred();
                            receipt.created = receipt.complete = true;
                            receipt.written.add(0, item.bytes_written);
                            receipt.has_mtime = item.has_mtime_ns;
                            receipt.mtime = item.mtime_ns;
                        }
                } catch (const std::bad_alloc &) {
                    // Restarting with incomplete receipts could duplicate files
                    // already written. Preserve those outputs and fail the job.
                    replay_->output = ExtractionReplay::Output::ReceiptFailure;
                }
            } else if (replay_) {
                replay_->output = ExtractionReplay::Output::Retired;
            }
            // Earlier snapshot sweeps left only the trace for settled files.
            // Preserve those receipts for replay before withholding completion
            // from the caller when the directory flush failed.
            if (directory_error != S_OK)
                for (auto &item : output_trace_.items) item.done = false;
            decltype(async_files_){}.swap(async_files_);
            output_paths_.reset();
        }


        HRESULT STDMETHODCALLTYPE SetTotal(UInt64 total) noexcept override
        {
            if (!progress_) return async_job_->cancelled() ? E_ABORT : S_OK;
            std::lock_guard<std::recursive_mutex> lock(state_mutex_);

            if (async_job_->cancelled())
            {
                return E_ABORT;
            }

            total_bytes_ = total;

            return emit("total");
        }

        HRESULT STDMETHODCALLTYPE SetCompleted(const UInt64 *completeValue) noexcept override
        {
            if (!progress_ || !completeValue) return async_job_->cancelled() ? E_ABORT : S_OK;
            std::lock_guard<std::recursive_mutex> lock(state_mutex_);

            if (async_job_->cancelled())
            {
                return E_ABORT;
            }

            completed_bytes_ = *completeValue;
            return emit("progress");
        }

        HRESULT STDMETHODCALLTYPE GetStream(UInt32 index, ISequentialOutStream **outStream, Int32 askExtractMode) noexcept override
        {

            std::lock_guard<std::recursive_mutex> lock(state_mutex_);

            if (!outStream)
            {

                return E_POINTER;
            }

            *outStream = nullptr;

            if (async_job_->cancelled())
            {
                return E_ABORT;
            }

            current_index_ = index;

            current_trace_index_ = kNoTrace;

            const bool track_membership = replay_ && replay_->has_unconfirmed_volumes;
            if (track_membership) {
                replay_->member_read_unconfirmed.store(false, std::memory_order_relaxed);
                replay_->member_has_mac = false;
            }

            if (askExtractMode != kExtractMode)
            {

                return S_OK;
            }

            // No allocation failure may escape the noexcept COM callback.
            // Path conversion and growing the trace can fail before a stream exists.
            try
            {
                return open_member_stream(index, outStream, track_membership);
            }
            catch (const std::bad_alloc &)
            {
                output_error_ = true;
                mark_current_item_failure(E_OUTOFMEMORY);
                return E_OUTOFMEMORY;
            }
            catch (...)
            {
                output_error_ = true;
                mark_current_item_failure(E_FAIL);
                return E_FAIL;
            }
        }

    private:
        HRESULT open_member_stream(UInt32 index, ISequentialOutStream **outStream, bool track_membership)
        {
            if (deferred_item_reservation_ && output_trace_.items.size() >= kSnapshotBatch)
            {
                reserve_output_items(deferred_item_reservation_);
                deferred_item_reservation_ = 0;
            }

            // Harvest settled files without waiting for the writer. Keep the
            // others in archive order for final error reporting and replay.
            if (async_files_.size() >= next_snapshot_sweep_)
            {
                async_files_.erase(std::remove_if(async_files_.begin(), async_files_.end(),
                    [this](const AsyncFileWriter::FileStatePtr &file) {
                        auto snapshot = async_writer_->try_take_completed_snapshot(*file);
                        if (!snapshot.closed) return false;
                        apply_file_snapshot(file->trace_index, std::move(snapshot));
                        return true;
                    }), async_files_.end());
                // Space out scans when pending files accumulate, so an archive
                // full of failures or replay receipts still takes linear work.
                const auto pending = async_files_.size();
                next_snapshot_sweep_ = pending + (std::max)(kSnapshotBatch, pending / 2);
            }

            NWindows::NCOM::CPropVariant value;
            bool is_dir = false;

            if (get_item_property(archive_, index, kpidIsDir, value))
            {

                is_dir = prop_bool(value);
            }

            clear_prop(value);

            UInt64 expected_size = 0;
            bool has_expected_size = false;
            if (!is_dir && get_item_property(archive_, index, kpidSize, value))
            {
                expected_size = prop_u64(value);
                has_expected_size = true;
            }
            clear_prop(value);

            bool encrypted = false;
            if (!is_dir && get_item_property(archive_, index, kpidEncrypted, value))
            {
                encrypted = prop_bool(value);
            }
            clear_prop(value);

            std::wstring name;
            if (get_item_property(archive_, index, kpidPath, value))
            {
                name = prop_text(value);
            }
            clear_prop(value);
            if (name.empty() && get_item_property(archive_, index, kpidName, value))
            {
                name = prop_text(value);
            }
            clear_prop(value);

            std::wstring hard_link;
            const bool is_hard_link = !is_dir && supports_hard_links_ && get_item_property(archive_, index, kpidHardLink, value);
            if (is_hard_link)
                hard_link = prop_text(value);
            clear_prop(value);
            // A payload checksum or MAC can confirm its password.
            // RAR5 link records carry no encrypted payload.
            auto password_proof = OutputPasswordProof::None;
            if (encrypted && !is_hard_link)
            {
                if (get_item_property(archive_, index, kpidSunpackProofSize, value)) {
                    const auto proof_size = prop_u64(value);
                    if (proof_size == kSunpackUnknownProofSize) password_proof = OutputPasswordProof::MeasureSize;
                    else if (strong_member_crc(proof_size)) password_proof = OutputPasswordProof::Strong;
                }
                clear_prop(value);
                const bool has_mac = (track_membership || password_proof != OutputPasswordProof::Strong) &&
                    get_item_property(archive_, index, kpidSunpackMacPackedSize, value);
                if (track_membership) replay_->member_has_mac = has_mac;
                if (has_mac)
                    password_proof = OutputPasswordProof::Strong;
                clear_prop(value);
            }

            if (name.empty())
            {
                // Stream handlers (bzip2/xz/zstd, gzip without FNAME) carry no
                // item name.  Like 7-Zip's default-name rule, name the payload
                // after the input filename with its outer extension removed.
                // Output reservations must never rename a nested volume.
                name = default_item_name(index);
            }

            auto &item = output_trace_.items.emplace_back();
            current_trace_index_ = output_trace_.items.size() - 1;
            item.index = index;
            item.is_dir = is_dir;
            item.encrypted = encrypted;
            encrypted_ |= encrypted;
            item.expected_size = expected_size;
            item.has_expected_size = has_expected_size;
            item.password_proof = password_proof;
            // Like 7z's normal x mode, ignore entries denoting the output root.
            if (is_dir && (name == L"." || name == L"./" || name == L".\\"))
            {
                return emit("item_start");
            }

            // Even a failed entry must shadow an earlier hard-link target of
            // the same name. Reuse the stored path for validation so handlers
            // supporting hard links don't copy every member name.
            const bool track_name = supports_hard_links_ && !is_dir;
            if (track_name) original_names_.emplace_back(current_trace_index_, std::move(name));
            auto safe_path = track_name ? safe_relative_item_path(original_names_.back().second)
                                        : safe_relative_item_path(std::filesystem::path(std::move(name)));

            if (!safe_path.has_value())
            {

                output_error_ = true;

                mark_current_item_failure(E_INVALIDARG);

                return E_INVALIDARG;
            }

            const auto progress_result = emit("item_start");
            if (FAILED(progress_result)) return progress_result;

            std::filesystem::path target;
            ReplayFile *receipt = nullptr;
            if (replay_) {
                const auto found = replay_->files.find(index);
                if (found != replay_->files.end()) receipt = &found->second;
            }
            {
                // 目录创建失败按真实 std::error_code 判定并透传，空间错误码不能被吞成 E_FAIL。
                std::error_code directory_error;
                bool directory_ready = true;

                auto relative = std::filesystem::path{};
                if (receipt && !receipt->path.empty())
                {
                    target = receipt->path;
                    if (!is_dir) relative = target.lexically_relative(output_root_);
                }
                else
                {
                    relative = output_paths_->allocate(std::move(*safe_path), output_root_initially_empty_, is_dir);
                    target = output_root_ / relative;
                    if (receipt) receipt->path = target;
                }

                if (is_dir)
                {
                    const auto *verified = ensure_directory(target, &directory_error);
                    if (verified)
                    {
                        const auto metadata = read_item_metadata(index, true);
                        if (metadata.defined)
                        {
                            const auto depth = static_cast<std::size_t>(std::count_if(
                                verified->begin(), verified->end(), [](wchar_t c) { return c == L'/' || c == L'\\'; }));
                            directory_metadata_.push_back({verified, metadata, depth, index});
                        }
                        return S_OK;
                    }
                    directory_ready = false;
                }
                else
                {
                    // Avoid allocating an absolute parent path just to hit
                    // the previous directory. Let filesystem handle roots.
                    const auto &path = target.native();
                    directory_ready = (last_created_directory_ &&
                        path.compare(0, path.find_last_of(L"/\\"), *last_created_directory_) == 0) ||
                        ensure_directory(target.parent_path(), &directory_error);

                    if (directory_ready)
                    {
                        item.output_path = relative.generic_wstring();
                        if (track_name) {
                            const auto &member_name = original_names_.back().second.native();
                            if (std::equal(member_name.begin(), member_name.end(),
                                item.output_path.begin(), item.output_path.end(),
                                [](wchar_t a, wchar_t b) { return a == b || (a == L'\\' && b == L'/'); }))
                                original_names_.pop_back();
                        }
                    }
                }

                if (!directory_ready)
                {
                    output_error_ = true;

                    // 透传真实错误码：空间不足与路径不可用必须能被上层区分。
                    const auto hr = HRESULT_FROM_WIN32(static_cast<DWORD>(directory_error.value()));
                    mark_current_item_failure(hr);
                    return hr;
                }
            }

            // Link entries contain no decoder payload. In particular RAR5 must
            // receive a null stream, otherwise it tries to decode an empty body.
            if (is_hard_link) return defer_hard_link(std::move(hard_link));
            const auto metadata = read_item_metadata(index, false);
            // make_file registers a pending output. A later vector allocation
            // failure would leave it outside the replay receipt list.
            if (async_files_.size() == async_files_.capacity())
                async_files_.reserve((std::min)(next_snapshot_sweep_, 2 * (async_files_.size() + 1)));
            auto file = async_writer_->make_file(
                async_job_, std::move(target), current_trace_index_, metadata, receipt, expected_size);
            async_files_.push_back(file);
            CMyComPtr<ISequentialOutStream> stream_owner(new AsyncFileOutStream(async_writer_, std::move(file)));
            *outStream = stream_owner.Detach();

            return S_OK;
        }

    public:
        HRESULT STDMETHODCALLTYPE PrepareOperation(Int32) noexcept override { return S_OK; }

        unsigned STDMETHODCALLTYPE MemberCapacity() const noexcept override
        {
            // Unconfirmed reads belong to the current member. A composition
            // trial must stop before opening anything past its first error.
            if (replay_ && (replay_->has_unconfirmed_volumes || replay_->volumes.started))
                return 1;
            return async_writer_->member_capacity(async_job_);
        }

        bool STDMETHODCALLTYPE CanAddMember(IInStream *input, bool first) noexcept override
        {
            if (!async_writer_->has_member_window(async_job_->max_inflight_bytes) ||
                (memory_ && !memory_->owner.may_start_helper(memory_,
                    NativeMemoryManager::small_workspace_bytes_per_credit))) return false;
            if (first)
                if (auto *stream = dynamic_cast<ArchiveInput *>(input)) stream->stop_prefetch();
            return true;
        }

        HRESULT STDMETHODCALLTYPE FinishMember(ISequentialOutStream *stream, Int32 opRes) noexcept override
        {
            auto file = static_cast<AsyncFileOutStream *>(stream)->file();
            stream->Release();
            std::lock_guard<std::recursive_mutex> lock(state_mutex_);
            // Another decoder can be between GetStream and SetOperationResult
            // for a directory or a skipped solid member with no output stream.
            const auto previous_trace = current_trace_index_;
            const auto previous_index = current_index_;
            current_trace_index_ = file->trace_index;
            current_index_ = output_trace_.items[current_trace_index_].index;
            const auto result = finish_operation(file, opRes);
            current_trace_index_ = previous_trace;
            current_index_ = previous_index;
            return result;
        }

        HRESULT STDMETHODCALLTYPE SetOperationResult(Int32 opRes) noexcept override
        {
            std::lock_guard<std::recursive_mutex> lock(state_mutex_);
            if (!async_files_.empty() && async_files_.back()->trace_index == current_trace_index_)
                return finish_operation(async_files_.back(), opRes);
            return finish_operation({}, opRes);
        }

    private:
        HRESULT finish_operation(const AsyncFileWriter::FileStatePtr &file, Int32 opRes) noexcept
        {
            if (async_job_->cancelled())
            {
                return E_ABORT;
            }

            const bool had_data = async_writer_->record_operation_result(file, opRes);

            if (replay_ && replay_->has_unconfirmed_volumes && opRes != kOpOk &&
                !unsupported_method(opRes) && !replay_->failed_member_read_unconfirmed.has_value()) {
                replay_->failed_member_read_unconfirmed = replay_->member_read_unconfirmed.load(std::memory_order_relaxed);
                // WinZip AES reports WrongPassword before decoding when its
                // verifier mismatches. CRCError here can be a failed MAC.
                replay_->failed_member_passed_verifier = replay_->member_has_mac && opRes == kOpCrcError;
            }

            // Retain the last failure in archive order, even when a later
            // member finishes first. A skipped member may have no trace.
            const auto order = current_trace_index_ == kNoTrace ? output_trace_.items.size() : current_trace_index_;
            if (opRes != kOpOk && order >= failure_index_)
            {
                failure_index_ = order;
                failed_item_had_data_ = had_data;
                operation_result_ = opRes;
            }

            if (current_trace_index_ != kNoTrace)
            {
                auto &item = output_trace_.items[current_trace_index_];
                item.operation_result = opRes;
                item.done = opRes == kOpOk && !item.failed;
                item.failed = item.failed || opRes != kOpOk;
#ifdef SUP7Z_DEBUG
                if (!output_trace_.resolution_member_qpc &&
                    operation_result_ == kOpOk && item.done && item.encrypted && !item.is_dir &&
                    item.password_proof == OutputPasswordProof::Strong && pipeline_timing_enabled())
                    output_trace_.resolution_member_qpc = resolution_qpc();
#endif
            }

            const auto progress_result = emit(opRes == kOpOk ? "item_done" : "item_failed");

            const HRESULT writer_error = async_writer_->current_error(async_job_);
            if (writer_error != S_OK)
            {
                output_error_ = true;
                mark_current_item_failure(writer_error);
                return writer_error;
            }
            // A composition trial is transactional. Preserve the first receipt
            // and unwind immediately instead of decoding unrelated later items.
            if (opRes != kOpOk && replay_ && replay_->volumes.started) return E_ABORT;
            return progress_result;
        }

        HRESULT STDMETHODCALLTYPE CryptoGetTextPassword(BSTR *password) noexcept override
        {
            std::lock_guard<std::recursive_mutex> lock(state_mutex_);
            return supply_password(password, password_, encrypted_, async_job_->cancelled());
        }

    private:
        void reserve_output_items(std::size_t count)
        {
            output_trace_.items.reserve(count);
            // Each decoded entry reserves one name. Missing parent entries
            // can grow the set only when the archive actually needs them.
            output_paths_->reserve(count);
        }

        void apply_file_snapshot(std::size_t trace_index, AsyncFileWriter::FileSnapshot snapshot)
        {
            auto &item = output_trace_.items[trace_index];
            const bool decoder_ok = snapshot.decoder_succeeded;
            const bool output_ok = snapshot.closed && snapshot.hresult == S_OK;
            if (decoder_ok && output_ok)
            {
                ++files_written_;
            }

            item.bytes_written = snapshot.written_bytes;
            item.magic = std::move(snapshot.magic);
            item.has_mtime_ns = snapshot.has_mtime_ns;
            item.mtime_ns = snapshot.mtime_ns;
            item.failed = item.failed || !decoder_ok || !output_ok;
            item.done = decoder_ok && output_ok;

            if (snapshot.hresult != S_OK)
            {
                output_error_ = true;
                output_trace_.last_hresult = static_cast<int>(snapshot.hresult);
            }
        }

        struct HardLink
        {
            static constexpr auto kNoSource = static_cast<std::size_t>(-1);
            std::size_t trace;
            std::wstring target;
            std::size_t source = kNoSource;
            unsigned char state = 0;
        };

        static std::wstring archive_path_key(const std::filesystem::path &name)
        {
            // Archive identity is case sensitive; Windows output collisions
            // have already been resolved by OutputPathAllocator.
            return name.lexically_normal().generic_wstring();
        }

        HRESULT defer_hard_link(std::filesystem::path target)
        {
            if (!safe_relative_item_path(target))
            {
                output_error_ = true;
                mark_current_item_failure(E_INVALIDARG);
                return E_INVALIDARG;
            }
            hard_links_.push_back({current_trace_index_, archive_path_key(target)});
            // Some SDK handlers skip SetOperationResult for a null stream.
            // Only finalization may publish success for these entries.
            output_trace_.items[current_trace_index_].done = false;
            return S_OK;
        }

        void resolve_hard_link_sources()
        {
            // Release the archive names and occurrence index before creating
            // links, since those filesystem operations may wait for space.
            const auto names = std::move(original_names_);
            auto original = names.begin();
            const auto &items = output_trace_.items;
            struct TargetOccurrences
            {
                std::size_t first = HardLink::kNoSource;
                std::size_t last = HardLink::kNoSource;
            };
            std::unordered_map<std::wstring_view, TargetOccurrences> targets;
            for (const auto &link : hard_links_) targets.try_emplace(link.target);
            std::size_t next_link = 0;
            for (std::size_t i = 0; i < items.size(); ++i)
            {
                if (next_link < hard_links_.size() && hard_links_[next_link].trace == i)
                {
                    // Read before publishing this item as the latest occurrence.
                    auto &link = hard_links_[next_link++];
                    link.source = targets.at(link.target).last;
                }
                if (items[i].is_dir) continue;
                const auto found = original != names.end() && original->first == i
                    ? targets.find(archive_path_key((original++)->second))
                    : targets.find(items[i].output_path);
                if (found == targets.end()) continue;
                auto &target = found->second;
                if (target.first == HardLink::kNoSource) target.first = i;
                target.last = i;
            }
            for (auto &link : hard_links_)
            {
                // Without a preceding version, resolve to the first occurrence.
                if (link.source == HardLink::kNoSource) link.source = targets.at(link.target).first;
            }
        }

        void finalize_hard_links() noexcept
        {
            auto &items = output_trace_.items;
            const auto fail = [&](HardLink &link, DWORD error, bool output_failure)
            {
                auto &item = items[link.trace];
                item.done = false;
                item.failed = true;
                item.operation_result = kOpDataError;
                // A missing/cyclic/unverified target is archive damage, not a
                // failed filesystem operation. Preserve the decoder's error.
                output_error_ = output_error_ || output_failure;
                if (operation_result_ == kOpOk) operation_result_ = kOpDataError;
                if (output_failure)
                {
                    output_trace_.last_hresult = static_cast<int>(HRESULT_FROM_WIN32(error));
                }
            };
            try
            {
                resolve_hard_link_sources();
                std::unordered_map<std::size_t, std::size_t> links;
                for (std::size_t i = 0; i < hard_links_.size(); ++i)
                {
                    // Resolution consumed the archive name. Link creation can
                    // wait for disk space and only needs the source index.
                    std::wstring{}.swap(hard_links_[i].target);
                    links.emplace(hard_links_[i].trace, i);
                    items[hard_links_[i].trace].done = false;
                }
                std::vector<std::size_t> chain;
                for (std::size_t start = 0; start < hard_links_.size(); ++start)
                {
                    chain.clear();
                    auto cursor = start;
                    while (hard_links_[cursor].state == 0)
                    {
                        auto &link = hard_links_[cursor];
                        link.state = 1;
                        chain.push_back(cursor);
                        const auto next = links.find(link.source);
                        if (next == links.end()) break;
                        cursor = next->second;
                    }
                    for (auto it = chain.rbegin(); it != chain.rend(); ++it)
                    {
                        auto &link = hard_links_[*it];
                        auto &item = items[link.trace];
                        DWORD error = ERROR_INVALID_DATA;
                        bool output_failure = false;
                        if (link.source < items.size())
                        {
                            const auto &source = items[link.source];
                            if (!item.failed && source.done && !source.failed &&
                                (!item.has_expected_size || item.expected_size == 0 || item.expected_size == source.bytes_written))
                            {
                                const auto path = (output_root_ / item.output_path).make_preferred();
                                const auto target = (output_root_ / source.output_path).make_preferred();
                                const auto saved = replay_ ? replay_->files.find(item.index) : std::map<std::uint32_t, ReplayFile>::iterator{};
                                const bool already_created = replay_ && saved != replay_->files.end() && saved->second.complete;
                                const auto result = already_created ? AttemptResult{} : retry_with_space_gate(
                                    *async_writer_->space_gate(), space_terminal_predicate(), path.native(),
                                    [&]() noexcept -> AttemptResult
                                    {
                                        if (async_job_->cancelled()) return {AttemptResult::Kind::Terminal, 0};
                                        if (CreateHardLinkW(path.c_str(), target.c_str(), nullptr)) return {};
                                        const DWORD code = GetLastError();
                                        return {is_space_exhaustion_error(code) ? AttemptResult::Kind::SpaceFailure : AttemptResult::Kind::PermanentFailure, code};
                                    });
                                if (result.kind == AttemptResult::Kind::Succeeded)
                                {
                                    item.bytes_written = source.bytes_written;
                                    item.expected_size = source.bytes_written;
                                    item.has_expected_size = true;
                                    item.magic = source.magic;
                                    item.has_mtime_ns = source.has_mtime_ns;
                                    item.mtime_ns = source.mtime_ns;
                                    item.done = true;
                                    item.operation_result = kOpOk;
                                    ++files_written_;
                                    error = 0;
                                }
                                else
                                {
                                    error = result.win32_error ? result.win32_error : ERROR_CANCELLED;
                                    output_failure = true;
                                }
                            }
                        }
                        if (error) fail(link, error, output_failure);
                        link.state = 2;
                    }
                }
            }
            catch (...)
            {
                for (auto &link : hard_links_) if (link.state != 2) fail(link, ERROR_NOT_ENOUGH_MEMORY, true);
            }
        }

        ArchiveItemMetadata read_item_metadata(UInt32 index, bool is_dir)
        {
            ArchiveItemMetadata metadata;
            PROPVARIANT value{};
            const auto read_time = [&](UInt32 property, FILETIME &time, unsigned char flag)
            {
                if (get_item_property(archive_, index, property, value) && value.vt == VT_FILETIME)
                {
                    time = value.filetime;
                    metadata.defined |= flag;
                }
                clear_prop(value);
            };
            read_time(kpidCTime, metadata.creation, ArchiveItemMetadata::Creation);
            read_time(kpidATime, metadata.access, ArchiveItemMetadata::Access);
            read_time(kpidMTime, metadata.modification, ArchiveItemMetadata::Modification);
            if (!(metadata.defined & ArchiveItemMetadata::Modification) && archive_path_)
            {
                if (!archive_mtime_queried_)
                {
                    const auto path = win32_extended_path(*archive_path_);
                    WIN32_FILE_ATTRIBUTE_DATA data{};
                    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data))
                        archive_mtime_ = data.ftLastWriteTime;
                    archive_mtime_queried_ = true;
                }
                if (archive_mtime_)
                {
                    metadata.modification = *archive_mtime_;
                    metadata.defined |= ArchiveItemMetadata::Modification;
                }
            }
            if (get_item_property(archive_, index, kpidAttrib, value) && value.vt == VT_UI4)
            {
                metadata.attributes = value.ulVal;
                metadata.defined |= ArchiveItemMetadata::Attributes;
            }
            clear_prop(value);
            // Match 7z's small POSIX -> Windows attribute mapping, without
            // implementing Unix permissions or owners.
            if (!(metadata.defined & ArchiveItemMetadata::Attributes) &&
                get_item_property(archive_, index, kpidPosixAttrib, value) && value.vt == VT_UI4)
            {
                metadata.attributes = is_dir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
                if ((value.ulVal & 0222) == 0) metadata.attributes |= FILE_ATTRIBUTE_READONLY;
                metadata.defined |= ArchiveItemMetadata::Attributes;
            }
            clear_prop(value);
            return metadata;
        }

        struct DirectoryMetadata
        {
            const std::wstring *target;
            ArchiveItemMetadata metadata;
            std::size_t depth;
            UInt32 index;
        };

        // The set is immutable until every callback returns. Only claiming a
        // path is serialized; no lock is held across a filesystem request.
        struct DirectorySync
        {
            using Iterator = std::unordered_set<std::wstring>::const_iterator;
            Iterator next, end, failed{};
            std::size_t claimed = 0, first_failure = 0;
            std::mutex mutex;
            DWORD error = ERROR_SUCCESS;

            void run() noexcept
            {
                for (;;)
                {
                    Iterator path;
                    std::size_t index;
                    {
                        std::lock_guard<std::mutex> lock(mutex);
                        if (error || next == end) return;
                        path = next++;
                        index = claimed++;
                    }
                    const auto code = flush_directory(*path);
                    if (code)
                    {
                        std::lock_guard<std::mutex> lock(mutex);
                        // Error classification drives replay. Preserve the
                        // first error in the original traversal order.
                        if (!error || index < first_failure)
                        {
                            error = code;
                            failed = path;
                            first_failure = index;
                        }
                        return;
                    }
                }
            }

            static void CALLBACK work(PTP_CALLBACK_INSTANCE instance, void *context, PTP_WORK) noexcept
            {
                CallbackMayRunLong(instance);
                static_cast<DirectorySync *>(context)->run();
            }
        };

        HRESULT sync_output_directories() const noexcept
        {
            try
            {
                const auto parent = sync_output_directory(output_root_.parent_path().native());
                if (parent != S_OK) return parent;
                if (created_directories_->empty()) return sync_output_directory(output_root_.native());
                auto remaining = created_directories_->size();
                // An optional pool must never be a prerequisite for replay.
                bool parallel = !(replay_ && replay_->resuming());
                const auto end = created_directories_->cend();
                for (auto next = created_directories_->cbegin(); next != end; ++next, --remaining)
                {
                    DWORD space_error = 0;
                    if (parallel)
                    {
                        DirectorySync sync{next, end};
                        const auto status = async_writer_->directory_pool().try_run(sync, remaining);
                        if (status == DirectorySyncPool::Dispatch::complete)
                        {
                            if (!sync.error) return S_OK;
                            if (!is_directory_space_failure({static_cast<int>(sync.error), std::system_category()}))
                                return HRESULT_FROM_WIN32(sync.error);
                            // All helpers have returned. Probe the actual failed
                            // path, then cover the entire unconfirmed suffix.
                            next = sync.failed;
                            remaining -= sync.first_failure;
                            space_error = sync.error;
                        }
                        // Retry a busy pool after doing useful work. Setup
                        // failure leaves every path for the calling thread.
                        parallel = status != DirectorySyncPool::Dispatch::unavailable;
                    }
                    const auto result = sync_output_directory(*next, space_error);
                    if (result != S_OK) return result;
                }
                return S_OK;
            }
            catch (const std::bad_alloc &) { return E_OUTOFMEMORY; }
            catch (...) { return E_FAIL; }
        }

        HRESULT sync_output_directory(const std::wstring &path, DWORD space_error = 0) const
        {
            if (path.empty()) return S_OK;
            const auto result = retry_with_space_gate(*async_writer_->space_gate(),
                space_terminal_predicate(), path, [&]() noexcept -> AttemptResult
                {
                    if (async_job_->cancelled() || async_writer_->stopping())
                        return {AttemptResult::Kind::Terminal, 0};
                    const auto code = flush_directory(path);
                    if (!code) return {};
                    return {is_directory_space_failure({static_cast<int>(code), std::system_category()})
                        ? AttemptResult::Kind::SpaceFailure : AttemptResult::Kind::PermanentFailure, code};
                }, space_error);
            return result.kind == AttemptResult::Kind::Terminal ? E_ABORT : HRESULT_FROM_WIN32(result.win32_error);
        }

        static DWORD flush_directory(const std::wstring &path) noexcept
        {
            const HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            if (handle == INVALID_HANDLE_VALUE) return GetLastError();
            const DWORD result = FlushFileBuffers(handle) ? ERROR_SUCCESS : GetLastError();
            CloseHandle(handle);
            return result;
        }

        void restore_directory_metadata() noexcept
        {
            // Like 7z: children before parents, original order at equal depth.
            std::sort(directory_metadata_.begin(), directory_metadata_.end(),
                [](const DirectoryMetadata &a, const DirectoryMetadata &b)
                {
                    return a.depth != b.depth ? a.depth > b.depth : a.index < b.index;
                });
            for (const auto &directory : directory_metadata_)
            {
                try
                {
                    ensure_no_reparse_ancestors(std::filesystem::path(*directory.target));
                    const HANDLE handle = CreateFileW(directory.target->c_str(),
                        FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
                    if (handle != INVALID_HANDLE_VALUE)
                    {
                        directory.metadata.restore(handle);
                        CloseHandle(handle);
                    }
                }
                catch (...)
                {
                    // Metadata restoration is best effort.
                }
            }
            std::vector<DirectoryMetadata>{}.swap(directory_metadata_);
        }

        std::wstring default_item_name(UInt32 index)
        {
            if (default_input_name_.empty() && archive_path_)
                default_input_name_ = std::filesystem::path(*archive_path_).stem().wstring();
            const std::wstring &leaf = default_input_name_;
            if (leaf.empty() || leaf == L"." || leaf == L"..")
            {
                return L"#" + std::to_wstring(index);
            }
            return index == 0 ? leaf : leaf + L"_" + std::to_wstring(index);
        }

        // gate 的终态谓词：显式取消或 writer 整体停止，只读 atomic。
        TerminalPredicate space_terminal_predicate() const
        {
            return [this]
            {
                return async_job_->cancelled() || async_writer_->stopping();
            };
        }

        // 可暂停的目录创建，与根输出目录创建共用同一个原语。
        // Cache only successful directory creation.
        const std::wstring *ensure_directory(const std::filesystem::path &directory, std::error_code *out_error)
        {
            if (out_error)
            {
                out_error->clear();
            }

            if (last_created_directory_ && directory.native() == *last_created_directory_)
            {
                return last_created_directory_;
            }
#ifdef SUP7Z_DEBUG
            ++directory_keys_built_;
#endif
            auto checked = directory.lexically_normal();
            const auto found = created_directories_->find(checked.native());
            if (found != created_directories_->end())
            {
                // Successful checks/creation belong to this extraction callback.
                // Repeated files in the same directory reuse that result.
                return last_created_directory_ = &*found;
            }

            try
            {
                ensure_no_reparse_ancestors(directory);
            }
            catch (const std::filesystem::filesystem_error &error)
            {
                if (out_error)
                {
                    *out_error = error.code();
                }
                return nullptr;
            }
            catch (const std::bad_alloc &)
            {
                throw; // GetStream translates it to E_OUTOFMEMORY, not a path failure.
            }
            catch (...)
            {
                if (out_error)
                {
                    out_error->assign(ERROR_ACCESS_DENIED, std::system_category());
                }
                return nullptr;
            }

            std::error_code create_error;
            if (!create_directories_with_space_gate(
                    directory, *async_writer_->space_gate(), space_terminal_predicate(), &create_error))
            {
                if (out_error)
                {
                    *out_error = create_error;
                }
                return nullptr;
            }

            // Keep the verified paths, including parents created by the same
            // mkdir call, so finalization can persist their directory entries.
            const auto inserted = created_directories_->insert(checked.native());
            last_created_directory_ = &*inserted.first;
            while (checked != output_root_)
            {
                auto parent = checked.parent_path();
                if (parent.empty() || parent == checked || !relative_to_output(parent)) break;
                if (!created_directories_->insert(parent.native()).second) break;
                checked = std::move(parent);
            }
            return last_created_directory_;
        }

        bool relative_to_output(const std::filesystem::path &directory) const
        {
            const auto relative = directory.lexically_relative(output_root_);
            return !relative.empty() && *relative.begin() != L"..";
        }

        void ensure_no_reparse_ancestors(const std::filesystem::path &directory) const
        {
            const auto relative = directory.lexically_relative(output_root_);
            if (relative.empty())
            {
                return;
            }
            for (const auto &part : relative)
            {
                if (part == L"..")
                {
                    throw std::filesystem::filesystem_error(
                        "output path escapes extraction root",
                        directory,
                        std::error_code(ERROR_ACCESS_DENIED, std::system_category()));
                }
            }
            auto current = output_root_;
            for (const auto &part : relative)
            {
                current /= part;
                const DWORD attributes = GetFileAttributesW(current.c_str());
                if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                {
                    throw std::filesystem::filesystem_error(
                        "output path traverses a reparse point",
                        current,
                        std::error_code(ERROR_ACCESS_DENIED, std::system_category()));
                }
            }
        }

        void mark_current_item_failure(HRESULT hr)
        {
            output_trace_.last_hresult = static_cast<int>(hr);
            if (current_trace_index_ != kNoTrace) output_trace_.items[current_trace_index_].failed = true;
        }

        // The callback methods hold state_mutex_. Building or queuing an IPC
        // frame may allocate, but exceptions cannot cross the COM boundary.
        HRESULT emit(std::string_view event) noexcept
        {
            if (!progress_) return S_OK;
            try { progress_({event, completed_bytes_, total_bytes_, current_index_}); }
            catch (const std::bad_alloc &) { return E_OUTOFMEMORY; }
            catch (...) { return E_FAIL; }
            return S_OK;
        }


        IInArchive *archive_ = nullptr;

        const wchar_t *password_;

        // The input path belongs to extract_archive and outlives the callback.
        const std::wstring *archive_path_;
        std::wstring default_input_name_;
        std::optional<FILETIME> archive_mtime_;
        bool archive_mtime_queried_ = false;
        std::vector<DirectoryMetadata> directory_metadata_;

        ExtractProgressCallback progress_;

        ExtractOutputTrace &output_trace_;
        std::vector<HardLink> hard_links_;
        std::vector<std::pair<std::size_t, std::filesystem::path>> original_names_;
        bool supports_hard_links_ = false;

        std::shared_ptr<AsyncFileWriter> async_writer_;

        AsyncFileWriter::JobStatePtr async_job_;

        mutable std::recursive_mutex state_mutex_;

        std::vector<AsyncFileWriter::FileStatePtr> async_files_;
        static constexpr std::size_t kSnapshotBatch = 64;
        std::size_t next_snapshot_sweep_ = kSnapshotBatch;
        std::size_t deferred_item_reservation_ = 0;

        std::filesystem::path output_root_;
        ExtractionReplay *replay_ = nullptr;
        NativeMemoryJob *const memory_ = current_native_memory_job();

        bool output_root_initially_empty_ = false;

        std::optional<OutputPathAllocator> output_paths_;

        // Set entries are stable during insertion and outlive metadata restoration.
        std::optional<std::unordered_set<std::wstring>> created_directories_{std::in_place};
        const std::wstring *last_created_directory_ = nullptr;
#ifdef SUP7Z_DEBUG
        std::size_t directory_keys_built_ = 0;
#endif

        UInt64 completed_bytes_ = 0;

        UInt64 total_bytes_ = 0;

        UInt32 current_index_ = 0;

        UInt32 files_written_ = 0;


        static constexpr auto kNoTrace = (std::numeric_limits<std::size_t>::max)();
        std::size_t current_trace_index_ = kNoTrace;
        std::size_t failure_index_ = 0;

        bool failed_item_had_data_ = false;

        Int32 operation_result_ = kOpOk;

        bool output_error_ = false;

        bool encrypted_ = false;
    };

} // namespace sunpack::sevenzip
