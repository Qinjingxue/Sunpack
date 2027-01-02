// QueryInterface contract for the bridge's callback and stream objects.
//
// These objects are handed to 7-Zip, which resolves interfaces by IID. The
// upstream Z7_COM_UNKNOWN_IMP_N macro only generates an entry for the IIDs it is
// given -- it does NOT walk the C++ base classes. So a parent interface such as
// IProgress must be listed explicitly, and this test is what keeps a future
// macro edit from silently dropping it again.

#include "internal/sevenzip_callbacks.hpp"
#include "internal/sevenzip_streams.hpp"
#include "internal/sevenzip_volume_registry.hpp"
#include "../7z2604-src/C/7zCrc.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <new>
#include <string>
#include <vector>

using namespace sunpack::sevenzip;

namespace {
thread_local std::size_t reject_allocations = 0;
}

void* operator new(std::size_t size)
{
    if (reject_allocations) {
        --reject_allocations;
        throw std::bad_alloc();
    }
    if (auto* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

namespace {

int g_failures = 0;

void check(bool condition, const char *what)
{
    if (condition)
    {
        std::printf("  ok   %s\n", what);
        return;
    }
    std::printf("  FAIL %s\n", what);
    ++g_failures;
}

// The generated QueryInterface/AddRef/Release are private (the macro opens with
// `private:`), so the contract is exercised through IUnknown -- which is exactly
// how a 7-Zip handler reaches it anyway.
bool queries_as(IUnknown *object, REFIID iid)
{
    void *out = nullptr;
    const HRESULT hr = object->QueryInterface(iid, &out);
    const bool ok = (hr == S_OK && out != nullptr);
    if (ok)
    {
        // QueryInterface must have handed back an owned reference.
        static_cast<IUnknown *>(out)->Release();
    }
    return ok;
}

// A callback must not answer for an unrelated interface.
bool rejects(IUnknown *object, REFIID iid)
{
    void *out = nullptr;
    const HRESULT hr = object->QueryInterface(iid, &out);
    return hr == E_NOINTERFACE && out == nullptr;
}

IUnknown *as_unknown(IArchiveExtractCallback *callback) { return static_cast<IUnknown *>(callback); }
IUnknown *as_unknown(IArchiveOpenCallback *callback) { return static_cast<IUnknown *>(callback); }
IUnknown *as_unknown(IInStream *stream) { return static_cast<IUnknown *>(stream); }

void check_extract_callback()
{
    std::printf("ExtractCallback\n");
    auto *raw = new ExtractCallback(L"");
    CMyComPtr<IArchiveExtractCallback> callback(raw);
    auto *probe = raw;

    check(queries_as(as_unknown(probe), IID_IUnknown), "QI(IUnknown) == S_OK");
    check(queries_as(as_unknown(probe), IID_IProgress), "QI(IProgress) == S_OK");
    check(queries_as(as_unknown(probe), IID_IArchiveExtractCallback), "QI(IArchiveExtractCallback) == S_OK");
    check(queries_as(as_unknown(probe), IID_ICryptoGetTextPassword), "QI(ICryptoGetTextPassword) == S_OK");
    check(rejects(as_unknown(probe), IID_IInStream), "QI(foreign IID) == E_NOINTERFACE");

    // The IProgress pointer must be usable as the base of the callback.
    IProgress *progress = nullptr;
    if (as_unknown(probe)->QueryInterface(IID_IProgress, reinterpret_cast<void **>(&progress)) == S_OK && progress)
    {
        check(progress->SetTotal(0) == S_OK, "IProgress::SetTotal callable through the QI result");
        progress->Release();
    }
    else
    {
        check(false, "IProgress usable through the QI result");
    }
}

void check_extract_to_disk_callback()
{
    std::printf("ExtractToDiskCallback\n");
    ExtractOutputTrace trace;
    auto *raw = new ExtractToDiskCallback(
        nullptr, L"", win32_extended_path(std::filesystem::temp_directory_path().wstring()),
        [](const ExtractProgressEvent &) { throw std::bad_alloc(); }, trace, 0, std::make_shared<AsyncFileWriter>());
    CMyComPtr<IArchiveExtractCallback> callback(raw);
    auto *probe = raw;

    check(queries_as(as_unknown(probe), IID_IUnknown), "QI(IUnknown) == S_OK");
    check(queries_as(as_unknown(probe), IID_IProgress), "QI(IProgress) == S_OK");
    check(queries_as(as_unknown(probe), IID_IArchiveExtractCallback), "QI(IArchiveExtractCallback) == S_OK");
    check(queries_as(as_unknown(probe), IID_ICryptoGetTextPassword), "QI(ICryptoGetTextPassword) == S_OK");
    check(rejects(as_unknown(probe), IID_IInStream), "QI(foreign IID) == E_NOINTERFACE");
    const UInt64 completed = 1;
    check(callback->SetTotal(2) == E_OUTOFMEMORY &&
          callback->SetCompleted(&completed) == E_OUTOFMEMORY &&
          callback->SetOperationResult(kOpOk) == E_OUTOFMEMORY,
          "a progress allocation failure returns through COM without terminating the worker");
}

// Supply raw item properties so handler name rewriting cannot mask callback
// path validation, particularly Windows backslash and drive-root cases.
class EntryArchive final : public CMyUnknownImp, public IInArchive
{
    Z7_COM_UNKNOWN_IMP_1(IInArchive)
public:
    EntryArchive(const wchar_t *name, bool is_dir) : name_(name), is_dir_(is_dir) {}
    HRESULT STDMETHODCALLTYPE GetProperty(UInt32, PROPID prop, PROPVARIANT *value) noexcept override
    {
        PropVariantInit(value);
        if (prop == kpidPath)
        {
            value->bstrVal = SysAllocString(name_.c_str());
            if (!value->bstrVal) { return E_OUTOFMEMORY; }
            value->vt = VT_BSTR;
        }
        else if (prop == kpidIsDir)
        {
            value->vt = VT_BOOL;
            value->boolVal = is_dir_ ? VARIANT_TRUE : VARIANT_FALSE;
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Open(IInStream *, const UInt64 *, IArchiveOpenCallback *) noexcept override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Close() noexcept override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetNumberOfItems(UInt32 *) noexcept override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Extract(const UInt32 *, UInt32, Int32, IArchiveExtractCallback *) noexcept override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetArchiveProperty(PROPID, PROPVARIANT *) noexcept override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetNumberOfProperties(UInt32 *) noexcept override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetPropertyInfo(UInt32, BSTR *, PROPID *, VARTYPE *) noexcept override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetNumberOfArchiveProperties(UInt32 *) noexcept override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetArchivePropertyInfo(UInt32, BSTR *, PROPID *, VARTYPE *) noexcept override { return E_NOTIMPL; }
private:
    const std::wstring name_;
    const bool is_dir_;
};

void check_archive_root_directory_entries()
{
    std::printf("Archive root directory entries\n");
    const auto root = std::filesystem::temp_directory_path() /
        (L"sunpack-root-entry-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    std::filesystem::create_directories(root);
    struct EntryCase {
        const wchar_t *name;
        bool is_dir;
        bool accepted;
    };
    const EntryCase cases[] = {
        {L".", true, true}, {L"./", true, true}, {L".\\", true, true},
        {L".", false, false}, {L"./", false, false}, {L".\\", false, false},
        {L"../", true, false}, {L"../x", false, false},
        {L"../../foo", true, false}, {L"C:\\", true, false},
        {L"\\foo", true, false}, {L"/foo", true, false},
    };
    unsigned index = 0;
    for (const auto &entry : cases)
    {
        std::printf("  %s %ls\n", entry.is_dir ? "directory" : "file", entry.name);
        CMyComPtr<IInArchive> archive(new EntryArchive(entry.name, entry.is_dir));
        const auto output = root / std::to_wstring(++index);
        std::vector<std::string> events;
        ExtractOutputTrace trace;
        auto *raw = new ExtractToDiskCallback(
            archive.Interface(), L"", win32_extended_path(output.wstring()),
            [&events](const ExtractProgressEvent &event) { events.emplace_back(event.event); },
            trace, 1, std::make_shared<AsyncFileWriter>());
        CMyComPtr<IArchiveExtractCallback> callback(raw);
        CMyComPtr<ISequentialOutStream> stream;
        const HRESULT hr = callback->GetStream(0, &stream, kExtractMode);
        check(!stream && trace.items.size() == 1, "callback records the member without an output stream");
        if (entry.accepted)
        {
            check(hr == S_OK && callback->SetOperationResult(kOpOk) == S_OK,
                  "root directory entry succeeds as a no-op");
            check(raw->files_written() == 0 && !raw->output_error(),
                  "root directory entry writes no files");
            check(!std::filesystem::exists(output) || std::filesystem::is_empty(output),
                  "root directory entry creates no child output");
            check(events == std::vector<std::string>{"item_start", "item_done"},
                  "root directory entry reports start and completion");
            if (trace.items.size() == 1)
            {
                const auto &item = trace.items.front();
                check(item.is_dir && item.done && !item.failed && item.output_path.empty(),
                      "root directory trace completes without an output path");
            }
        }
        else
        {
            check(hr == E_INVALIDARG && raw->output_error() && raw->files_written() == 0,
                  "unsafe output path is rejected");
            check(trace.items.size() == 1 && trace.items.front().failed &&
                  trace.last_hresult == E_INVALIDARG,
                  "unsafe output path retains its failure trace");
        }
    }
    std::filesystem::remove_all(root);
}

void check_completed_outputs_release_past_decoder_failure()
{
    const auto root = std::filesystem::temp_directory_path() /
        (L"sunpack-output-snapshots-" + std::to_wstring(GetCurrentProcessId()));
    std::filesystem::create_directories(root);
    {
        AsyncWriterConfig config;
        config.threads_per_volume = 1;
        ExtractionReplay replay;
        ExtractionReplayScope scope(&replay);
        auto writer = std::make_shared<AsyncFileWriter>(config);
        CMyComPtr<IInArchive> archive(new EntryArchive(L"entry", false));
        ExtractOutputTrace trace;
        auto *raw = new ExtractToDiskCallback(
            archive.Interface(), L"", win32_extended_path(root.wstring()), {}, trace, 65, writer);
        CMyComPtr<IArchiveExtractCallback> callback(raw);
        // A solid folder can start a skipped entry while earlier files
        // finish in reverse order. Each result must retain its own index.
        CMyComPtr<ISunpackMemberResults> members;
        CMyComPtr<ISequentialOutStream> first, second, skipped;
        check(callback->QueryInterface(IID_ISunpackMemberResults, (void **)&members) == S_OK && members &&
              callback->GetStream(0, &first, kExtractMode) == S_OK && first &&
              callback->GetStream(1, &second, kExtractMode) == S_OK && second &&
              members->FinishMember(second.Detach(), kOpOk) == S_OK &&
              callback->GetStream(2, &skipped, NArchive::NExtract::NAskMode::kSkip) == S_OK && !skipped &&
              members->FinishMember(first.Detach(), kOpDataError) == S_OK &&
              callback->SetOperationResult(kOpOk) == S_OK && trace.items.front().operation_result == kOpDataError &&
              trace.items[0].output_path != trace.items[1].output_path && trace.items[1].done,
              "out-of-order decoder results stay with their reserved output");
        for (UInt32 index = 2; index < 64; ++index)
        {
            CMyComPtr<ISequentialOutStream> stream;
            check(callback->GetStream(index, &stream, kExtractMode) == S_OK && stream &&
                  callback->SetOperationResult(kOpOk) == S_OK,
                  "decoder receipt reached the writer");
        }
        // Close-only jobs share the same FIFO with one writer. Draining this
        // sentinel proves all earlier closes have completed before the sweep.
        const auto sentinel_job = writer->make_job();
        const auto sentinel = writer->make_file(sentinel_job, (root / L"sentinel").wstring(), 0);
        writer->close_file(sentinel);
        check(writer->finish_job(sentinel_job) == S_OK, "all earlier output closes drained");
        {
            CMyComPtr<ISequentialOutStream> stream;
            check(callback->GetStream(64, &stream, kExtractMode) == S_OK && stream &&
                  callback->SetOperationResult(kOpOk) == S_OK, "receipt sweep reached");
            check(raw->files_written() == 63, "settled outputs behind a failed decoder receipt are released");
        }
        check(raw->directory_keys_built_for_test() == 1,
            "consecutive output files in the same directory share the directory check and key");
        // Fail the parent-path allocation during directory sync, after the
        // sweep has released 63 files. Receipt allocation can then succeed.
        reject_allocations = 1;
        raw->finalize_output();
        check(raw->files_written() == 64 && trace.items.front().failed &&
              trace.items.front().operation_result == kOpDataError, "finalization retains the failed receipt");
        check(trace.last_hresult == E_OUTOFMEMORY && !trace.items[1].done &&
              replay.resuming() && replay.files.size() == 65 && replay.files.at(1).complete &&
              !replay.files.at(0).complete, "directory sync retry preserves swept and pending file receipts");
    }
    std::filesystem::remove_all(root);
}

void check_child_directory_sync()
{
    const auto root = std::filesystem::temp_directory_path() /
        (L"sunpack-child-sync-" + std::to_wstring(GetCurrentProcessId()));
    std::filesystem::create_directories(root);
    HANDLE blocker = INVALID_HANDLE_VALUE;
    VolumeSpaceGate *gate = nullptr;
    DirectorySyncPool *pool = nullptr;
    bool resumed = false;
    VolumeWriterRegistry registry({}, [&](const VolumeSpaceTransition &event) {
        if (event.kind == VolumeSpaceTransition::Kind::Blocked)
        {
            // Simulate recovery at the first space notification. The volume
            // lease is still live, but no directory helpers may be pinned.
            bool reclaimed = false;
            check(pool->reap_idle({}, reclaimed).has_value(), "space wait returned all directory helpers");
            pool->reclaim();
            check(!pool->reap_idle({}, reclaimed), "pressure freed the idle directory pool");
            CloseHandle(blocker);
            blocker = INVALID_HANDLE_VALUE;
            gate->poll(1);
        }
        if (event.kind == VolumeSpaceTransition::Kind::Resumed) resumed = true;
    });
    auto lease = registry.acquire("volume:directory");
    gate = lease.writer().space_gate().get();
    pool = &lease.writer().directory_pool();
    std::filesystem::path nested;
    for (int depth = 0; depth < 20; ++depth) nested /= L"d";
    CMyComPtr<IInArchive> archive(new EntryArchive((nested / L"entry").c_str(), false));
    enum class Case { Permanent, NoWork, Space };
    for (const auto mode : {Case::Permanent, Case::NoWork, Case::Space})
    {
        // One nested member creates enough parents to use parallel sync.
        // Deny write access to an intermediate directory only.
        ExtractOutputTrace trace;
        auto *raw = new ExtractToDiskCallback(
            archive.Interface(), L"", win32_extended_path(root.wstring()), {}, trace, 1,
            lease.writer_pointer());
        CMyComPtr<IArchiveExtractCallback> callback(raw);
        {
            CMyComPtr<ISequentialOutStream> stream;
            check(callback->GetStream(0, &stream, kExtractMode) == S_OK && stream &&
                  callback->SetOperationResult(kOpOk) == S_OK, "nested member decoded");
        }
        blocker = CreateFileW((root / L"d" / L"d").c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        check(blocker != INVALID_HANDLE_VALUE, "intermediate directory locked");
        if (mode == Case::NoWork) pool->fail_next_work_for_test = true;
        if (mode == Case::Space)
            set_directory_failure_classifier_for_test([](const std::error_code &error) {
                return error.value() == ERROR_SHARING_VIOLATION;
            });
        raw->finalize_output();
        set_directory_failure_classifier_for_test(nullptr);
        if (blocker != INVALID_HANDLE_VALUE) CloseHandle(blocker);
        if (mode == Case::Space)
        {
            check(resumed && !raw->output_error() && trace.items.size() == 1 && trace.items[0].done,
                  "retry the failed directory before confirming the member");
            continue;
        }
        if (mode == Case::NoWork)
            check(!pool->fail_next_work_for_test && !registry.reap_idle({}),
                  "work creation failure dropped the pool and retried on the caller");
        check(raw->output_error() && trace.last_hresult == HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION) &&
              trace.items.size() == 1 && !trace.items[0].done,
              "failed child sync withholds completion after successful decoding");
    }

    // Lose the directory fence after the file has reached disk. A replay
    // must complete without rebuilding the pool or writing the payload twice.
    ExtractionReplay replay;
    ExtractionReplayScope scope(&replay);
    NativeMemoryManager manager(0, {}, [] { return 1LL << 30; });
    NativeMemoryJob job(manager);
    for (const bool retry : {false, true})
    {
        ExtractOutputTrace trace;
        auto *raw = new ExtractToDiskCallback(archive, L"", win32_extended_path(root.wstring()),
            {}, trace, 1, lease.writer_pointer());
        CMyComPtr<IArchiveExtractCallback> callback(raw);
        CMyComPtr<ISequentialOutStream> stream;
        UInt32 written = 0;
        check(callback->GetStream(0, &stream, kExtractMode) == S_OK && stream &&
              stream->Write("x", 1, &written) == S_OK && written == 1, "nested replay payload accepted");
        stream.Release();
        check(callback->SetOperationResult(kOpOk) == S_OK, "nested replay decode completed");
        // A late denial cannot reopen a successful output transaction.
        NativeMemoryScope memory(&job);
        job.denied.store(retry);
        if (!retry) reject_allocations = 1;
        raw->finalize_output(true);
        reject_allocations = 0;
        if (!retry)
            check(trace.last_hresult == E_OUTOFMEMORY && replay.resuming() &&
                  replay.files.size() == 1 && replay.files.at(0).complete && !registry.reap_idle({}),
                  "directory allocation failure released helpers and preserved the file");
        else
            check(!raw->output_error() && trace.items.size() == 1 && trace.items[0].done &&
                  !replay.can_replay() && !registry.reap_idle({}) && lease.writer().snapshot_meters().written_bytes == 1,
                  "directory replay reused the receipt without allocating helpers");
    }
    std::filesystem::remove_all(root);
}

void check_open_callback()
{
    std::printf("OpenCallback\n");
    auto *raw = new OpenCallback(L"");
    CMyComPtr<IArchiveOpenCallback> callback(raw);
    auto *probe = raw;

    check(queries_as(as_unknown(probe), IID_IUnknown), "QI(IUnknown) == S_OK");
    check(queries_as(as_unknown(probe), IID_IArchiveOpenCallback), "QI(IArchiveOpenCallback) == S_OK");
    check(queries_as(as_unknown(probe), IID_IArchiveOpenVolumeCallback), "QI(IArchiveOpenVolumeCallback) == S_OK");
    check(queries_as(as_unknown(probe), IID_ICryptoGetTextPassword), "QI(ICryptoGetTextPassword) == S_OK");
    check(rejects(as_unknown(probe), IID_IProgress), "QI(foreign IID) == E_NOINTERFACE");
}

void check_open_callback_canonical_range()
{
    std::printf("OpenCallback canonical range\n");

    wchar_t executable[MAX_PATH]{};
    const DWORD length = GetModuleFileNameW(nullptr, executable, MAX_PATH);
    check(length != 0 && length < MAX_PATH, "test executable path is available");
    if (length == 0 || length >= MAX_PATH)
    {
        return;
    }

    const std::wstring path(executable, length);
    const std::wstring name = L"archive.part2.rar";
    const std::wstring variable_name = L"archive.part3.rar";
    auto view = std::make_shared<ReadView>();
    view->physical_size = std::filesystem::file_size(path);
    view->spans = {{0, 2, true}};
    const std::vector<ExtractInputRange> ranges{{path, 0, 1, true, view}, {path, 1, 2, true, view}};
    const std::vector<std::wstring> canonical_names{name, variable_name};

    // A one-file descriptor still permits the configured entry as a volume.
    auto *single = new OpenCallback(L"", &path, {}, {}, InputPrefetchConfig{false});
    CMyComPtr<IArchiveOpenCallback> single_callback(single);
    CMyComPtr<IInStream> source;
    const auto basename = std::filesystem::path(path).filename().wstring();
    check(single->GetStream(basename.c_str(), &source) == S_OK && source,
          "single-file callback resolves the entry basename without a parts list");
    CMyComPtr<IInStream> missing;
    check(single->GetStream(name.c_str(), &missing) == S_FALSE && !missing &&
          single->missing_volume_name() == name && single->input_error() == S_OK,
          "single-file callback reports an unlisted volume through missing-volume evidence");
    if (source)
    {
        const auto seek_error = source->Seek(-1, FILE_BEGIN, nullptr);
        check(FAILED(seek_error) && single->input_error() == seek_error,
              "whole-file volume stream reports its I/O error to the callback");
    }

    ExtractionReplay replay;
    replay.volumes.started = true;
    const std::vector<VolumeSlotVariation> variation{{}, {0, true}};
    replay.named_variation = &variation;
    ExtractionReplayScope replay_scope(&replay);
    const std::wstring head_name = L"archive.part1.rar";
    auto *raw = new OpenCallback(
        L"", &head_name, {}, canonical_names, InputPrefetchConfig{false}, {},
        ranges);
    CMyComPtr<IArchiveOpenCallback> callback(raw);

    CMyComPtr<IInStream> stream;
    const HRESULT hr = raw->GetStream(name.c_str(), &stream);
    check(hr == S_OK && stream, "volume callback resolves a canonical name to its mapped range");
    if (hr == S_OK && stream)
    {
        char bytes[2]{};
        UInt32 read = 0;
        check(stream->Read(bytes, sizeof(bytes), &read) == S_OK && read == 1 && bytes[0] == 'Z',
              "volume callback restores mapped bytes within the configured logical range");
        check(!replay.uncertain_read.load(), "fixed named slice does not inherit uncertainty from its carrier");
        const auto seek_error = stream->Seek((std::numeric_limits<Int64>::max)(), FILE_END, nullptr);
        UInt64 position = 0;
        check(FAILED(seek_error) && raw->input_error() == seek_error &&
              FAILED(stream->Seek(0, 3, nullptr)) &&
              stream->Seek(0, FILE_CURRENT, &position) == S_OK && position == 1,
              "invalid seeks leave the mapped position intact and report an input error");
    }
    CMyComPtr<IInStream> variable_stream;
    const auto variable_hr = raw->GetStream(variable_name.c_str(), &variable_stream);
    check(variable_hr == S_OK && variable_stream && !replay.uncertain_read.load(),
          "opening the variable named slot does not count as reading it");
    if (variable_hr == S_OK && variable_stream)
    {
        char byte = 0;
        UInt32 read = 0;
        check(variable_stream->Read(&byte, 1, &read) == S_OK && read == 1 && byte == 'M' &&
              replay.uncertain_read.load(), "reading the variable named slice records its slot");
    }
}

void check_open_archive_stream_ownership()
{
    std::printf("open_archive_stream ownership\n");

    const auto root = std::filesystem::temp_directory_path() /
        (L"sunpack-sfx-stream-" + std::to_wstring(GetCurrentProcessId()));
    std::filesystem::create_directories(root);
    const auto head = (root / L"payload.part1.exe").wstring();
    const auto tail = (root / L"payload.part2.exe").wstring();
    const std::vector<std::wstring> parts{head, tail};
    const std::vector<std::wstring> no_parts;
    const std::vector<ExtractInputRange> no_ranges;
    const std::vector<std::wstring> names{L"logical.part1.exe", L"logical.part2.rar"};
    std::ofstream(std::filesystem::path(head)).put('a');
    std::ofstream(std::filesystem::path(tail)).put('b');
    // A failed handler releases its callback before the next attempt borrows
    // the same canonical name. ZIP must still suppress unbound disk names.
    for (int attempt = 0; attempt != 2; ++attempt)
    {
        const auto *name = handler_callback_path(head, names, false, ArchiveOpenMode::SfxWithVolumes);
        auto *raw = new OpenCallback(L"", name);
        CMyComPtr<IArchiveOpenCallback> callback(raw);
        PROPVARIANT property{};
        check(name == &names.front() && raw->GetProperty(kpidName, &property) == S_OK &&
              property.vt == VT_BSTR && names.front() == property.bstrVal,
              "every handler attempt sees the same canonical head name");
        PropVariantClear(&property);
    }
    check(handler_callback_path(head, {}, false, ArchiveOpenMode::File) == &head &&
          handler_callback_path(head, names, true, ArchiveOpenMode::NativeVolumes) == nullptr &&
          handler_callback_path(head, names, true, ArchiveOpenMode::NamedVolumes) == &names.front(),
          "handler naming distinguishes named ZIP volumes from unnamed byte splits");
    {
        auto input = open_archive_stream(head, parts, nullptr, InputPrefetchConfig{false},
                                         no_ranges, nullptr, ArchiveOpenMode::SfxWithVolumes);
        IUnknown *unknown = as_unknown(input.Interface());
        const ULONG after_add_ref = unknown->AddRef();
        const ULONG after_release = unknown->Release();
        check(after_add_ref == 2 && after_release == 1,
              "open_archive_stream returns exactly one owned COM reference");

        char bytes[2]{};
        UInt32 read = 0;
        check(input && input->Read(bytes, sizeof(bytes), &read) == S_OK && read == 1 && bytes[0] == 'a',
              "SFX mode opens the head as a separate volume");
        auto view = std::make_shared<ReadView>();
        view->physical_size = 1;
        view->spans.push_back({0, 1, true});
        std::vector<ExtractInputRange> ranges{{head, 0, 1, true}, {tail, 0, 1, true}};
        ranges.front().view = view;
        for (const auto mode : {ArchiveOpenMode::NamedVolumes, ArchiveOpenMode::SfxWithVolumes}) {
            VolumeReadUncertainty observed;
            observed.uncertain_ranges = {{0, 1, 0}, {1, 2, 1}};
            observed.observed = std::make_unique<std::atomic<bool>[]>(2);
            auto mapped = open_archive_stream(head, no_parts, nullptr, InputPrefetchConfig{false},
                                              ranges, &observed, mode);
            check(mapped && mapped->Read(bytes, sizeof(bytes), &read) == S_OK &&
                  read == 1 && bytes[0] == 'a' && mapped->Read(bytes, sizeof(bytes), &read) == S_OK &&
                  read == 0 && observed.observed[0] && !observed.observed[1],
                  "reads through the mapped first volume do not observe its named continuation");
        }

        auto stale = std::make_shared<ReadView>(*view);
        stale->physical_size = 2;
        ranges.front().view = stale;
        ExtractInputTrace trace;
        auto rejected = open_archive_stream(head, no_parts, &trace, InputPrefetchConfig{false},
                                            ranges, nullptr, ArchiveOpenMode::SfxWithVolumes);
        check(!rejected && FAILED(static_cast<HRESULT>(trace.read_hresult)),
              "an invalidated view records an input-open error");
        observed_range_size_queries = 0;
        trace = {};
        ranges.front() = {(root / L"missing.part1").wstring()};
        rejected = open_archive_stream(head, no_parts, &trace, InputPrefetchConfig{false},
                                       ranges, nullptr, ArchiveOpenMode::NativeVolumes);
        check(!rejected && is_missing_input_file(trace.read_hresult) &&
              trace.last_source_path == ranges.front().path && observed_range_size_queries == 1,
              "an unavailable required volume stops stream setup before later slots");
    }
    {
        auto input = open_archive_stream(head, parts, nullptr, InputPrefetchConfig{false},
                                         no_ranges, nullptr, ArchiveOpenMode::NativeVolumes);
        char bytes[2]{};
        UInt32 read = 0;
        check(input && input->Read(bytes, sizeof(bytes), &read) == S_OK &&
              read == 2 && bytes[0] == 'a' && bytes[1] == 'b',
              "a native volume set disguised as executables still reads its full logical stream");
        // Switching physical files goes through the noexcept Read callback.
        // A path allocation failure must leave no stale handle on the next seek.
        input->Seek(0, FILE_BEGIN, nullptr);
        reject_allocations = 1;
        const auto hr = input->Read(bytes, sizeof(bytes), &read);
        reject_allocations = 0;
        check(hr == E_OUTOFMEMORY && read == 0 && input->Seek(0, FILE_BEGIN, nullptr) == S_OK &&
              input->Read(bytes, sizeof(bytes), &read) == S_OK && read == 2 && bytes[0] == 'a' && bytes[1] == 'b',
              "allocation failure during a volume switch leaves a reusable stream");
    }
    std::filesystem::remove_all(root);
}

void check_streams()
{
    std::printf("Streams\n");
    const std::wstring empty_path;
    auto *file_raw = new FileInStream(empty_path);
    CMyComPtr<IInStream> file(file_raw);
    check(queries_as(as_unknown(file_raw), IID_IUnknown), "FileInStream QI(IUnknown) == S_OK");
    check(queries_as(as_unknown(file_raw), IID_ISequentialInStream), "FileInStream QI(ISequentialInStream) == S_OK");
    check(queries_as(as_unknown(file_raw), IID_IInStream), "FileInStream QI(IInStream) == S_OK");
    check(rejects(as_unknown(file_raw), IID_IProgress), "FileInStream QI(foreign IID) == E_NOINTERFACE");

    const std::vector<ExtractInputRange> empty_ranges;
    auto *multi_raw = new MultiRangeInStream(empty_ranges);
    CMyComPtr<IInStream> multi(multi_raw);
    check(queries_as(as_unknown(multi_raw), IID_ISequentialInStream), "MultiRangeInStream QI(ISequentialInStream) == S_OK");
    check(queries_as(as_unknown(multi_raw), IID_IInStream), "MultiRangeInStream QI(IInStream) == S_OK");
}

void check_crc32_incremental_contract()
{
    check(CrcCalc("123456789", 9) == 0xCBF43926u, "CRC32 IEEE known vector");
    check(CrcUpdate(0x13579BDFu, nullptr, 0) == 0x13579BDFu, "empty CRC preserves arbitrary incremental state");
    std::vector<unsigned char> data(131072 + 64);
    UInt32 random = 0x9E3779B9u;
    for (auto &byte : data)
    {
        random ^= random << 13; random ^= random >> 17; random ^= random << 5;
        byte = static_cast<unsigned char>(random);
    }
    bool correct = true;
    for (unsigned alignment : {0u, 1u, 3u, 15u, 31u})
    for (unsigned length : {0u, 1u, 7u, 15u, 16u, 31u, 32u, 63u, 64u, 511u, 4096u, 65536u, 131072u})
    for (UInt32 initial : {0u, 0xFFFFFFFFu, 0x13579BDFu})
    {
        UInt32 expected = initial;
        for (unsigned i = 0; i < length; ++i)
        {
            expected ^= data[alignment + i];
            for (unsigned bit = 0; bit < 8; ++bit)
                expected = (expected >> 1) ^ (0xEDB88320u & (0u - (expected & 1)));
        }
        correct &= CrcUpdate(initial, data.data() + alignment, length) == expected;
        UInt32 incremental = initial;
        for (unsigned offset = 0; offset < length; offset += 43)
            incremental = CrcUpdate(incremental, data.data() + alignment + offset, (std::min)(43u, length - offset));
        correct &= incremental == expected;
        const auto update = z7_GetFunc_CrcUpdate(0);
        correct &= update && update(initial, data.data() + alignment, length) == expected;
    }
    check(correct, "CRC32 matches independent bitwise oracle for alignment, arbitrary seeds and chunk boundaries");
}

void check_archive_open_start_and_carrier_fallback()
{
    // A valid empty RAR4 with a large carrier tail: the RAR5 candidate must
    // fail at the logical start instead of scanning that tail first.
    const auto root = std::filesystem::temp_directory_path() /
        (L"sunpack-open-contract-" + std::to_wstring(GetCurrentProcessId()));
    std::filesystem::create_directories(root);
    std::vector<unsigned char> rar = {0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00};
    for (unsigned type : {0x73u, 0x7bu}) {
        std::vector<unsigned char> header(type == 0x73 ? 13 : 7, 0);
        header[2] = static_cast<unsigned char>(type);
        header[5] = static_cast<unsigned char>(header.size());
        const UInt32 crc = CrcCalc(header.data() + 2, header.size() - 2);
        header[0] = static_cast<unsigned char>(crc);
        header[1] = static_cast<unsigned char>(crc >> 8);
        rar.insert(rar.end(), header.begin(), header.end());
    }
    const std::vector<char> tail(4u << 20, 'x');
    const char *prefetch_env = std::getenv("SUNPACK_SEVENZIP_PREFETCH");
    const std::string previous_prefetch = prefetch_env ? prefetch_env : "";
    _putenv_s("SUNPACK_SEVENZIP_PREFETCH", "0");
    for (unsigned prefix : {0u, 103u}) {
        const auto path = root / (prefix ? L"carrier.payload" : L"disguised.payload");
        {
            std::ofstream output(path, std::ios::binary);
            const std::string padding(prefix, 'p');
            output.write(padding.data(), padding.size());
            output.write(reinterpret_cast<const char *>(rar.data()), rar.size());
            output.write(tail.data(), tail.size());
        }
        observed_logical_read_bytes = 0;
        const auto writer = std::make_shared<AsyncFileWriter>();
        const auto result = extract_archive(path.wstring(), {path.wstring()}, {}, L"rar", L"",
            (root / L"output").wstring(), L"", writer);
        check(result.status == PasswordTestStatus::Ok && result.archive_type == L"rar4",
              "RAR4 opens with a generic family hint, including carrier prefix fallback");
        if (!prefix) {
            check(observed_logical_read_bytes > 0 && observed_logical_read_bytes < (512u << 10),
                  "wrong RAR handler does not consume the large carrier tail");
        }
        if (prefix) {
            const std::vector<ExtractInputRange> ranges = {{path.wstring(), prefix, prefix + rar.size(), true}};
            observed_logical_read_bytes = 0;
            const auto carved = extract_archive(path.wstring(), {}, ranges, L"rar", L"",
                (root / L"carved").wstring(), L"", writer);
            check(carved.status == PasswordTestStatus::Ok && carved.archive_type == L"rar4",
                  "canonical carrier range opens as RAR4");
            check(observed_logical_read_bytes > 0 && observed_logical_read_bytes < (512u << 10),
                  "canonical carrier range reads stay within the bounded input");
        }
    }
    _putenv_s("SUNPACK_SEVENZIP_PREFETCH", previous_prefetch.c_str());
    std::filesystem::remove_all(root);
}

void check_prefetch_lifetime_and_seek()
{
    std::printf("Prefetch seek\n");
    unsigned char bytes[64]{};
    // Cached files frequently complete inline, so they cannot reliably catch
    // freeing an outstanding OVERLAPPED or forgetting to cancel it on Seek.
    // Two pipe instances hold real pending reads without sleeps or a thread.
    const std::wstring pipe_name = LR"(\\.\pipe\sunpack-prefetch-)" + std::to_wstring(GetCurrentProcessId());
    HANDLE pipes[2];
    for (auto &pipe : pipes)
        pipe = CreateNamedPipeW(pipe_name.c_str(), PIPE_ACCESS_OUTBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 2, 4096, 4096, 0, nullptr);
    check(pipes[0] != INVALID_HANDLE_VALUE && pipes[1] != INVALID_HANDLE_VALUE,
          "pending-read fixture creates both pipe instances");
    DWORD handles_before = 0, handles_after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handles_before);
    {
        unsigned requested_windows = 0;
        OverlappedPrefetcher prefetch({true, 64}, 1024,
            [&](UInt64 offset, PrefetchSource &source) {
                ++requested_windows;
                source = PrefetchSource{&pipe_name, offset, 1024 - offset};
                return true;
            });
        prefetch.after_read(32);
        check(requested_windows == 0, "one read does not issue speculative reads");
        prefetch.after_read(64);
        check(requested_windows == 2, "contiguous demand fills both prefetch slots");
        prefetch.invalidate(400);
        prefetch.after_read(432);
        check(requested_windows == 2, "seek resets contiguous demand");
        prefetch.after_read(464);
        unsigned char expected[64];
        std::memset(expected, 464 % 251, sizeof(expected));
        bool written = true;
        for (auto pipe : pipes)
        {
            DWORD count = 0;
            written &= WriteFile(pipe, expected, sizeof(expected), &count, nullptr) && count == sizeof(expected);
        }
        check(written && prefetch.consume(464, bytes, 64) && !std::memcmp(bytes, expected, sizeof(bytes)),
              "seek cancels pending reads before reusing their buffers and OVERLAPPED structures");
        prefetch.after_read(528); // Leave a real pending read for destruction.
    }
    GetProcessHandleCount(GetCurrentProcess(), &handles_after);
    check(handles_before == handles_after, "prefetch destruction drains requests and releases file/event handles");
    for (auto pipe : pipes) if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);

    wchar_t executable[MAX_PATH]{};
    GetModuleFileNameW(nullptr, executable, MAX_PATH);
    PipelineTiming timing;
    ExtractInputTrace trace;
    trace.pipeline_timing = &timing;
    const std::wstring executable_path(executable);
    auto *raw = new FileInStream(executable_path, &trace, {true, 64});
    CMyComPtr<IInStream> stream(raw);
    UInt32 read = 0;
    check(stream->Read(bytes, 64, &read) == S_OK && read == 64, "file stream starts with direct read");
    check(!timing.snapshot().pipeline_wall_ns, "opening reads must not charge time before the pipeline starts");
    timing.start_pipeline();
    check(stream->Read(bytes, 64, &read) == S_OK && read == 64, "second read establishes contiguous demand");
    const auto sampled = timing.snapshot();
    check(sampled.pipeline_wall_ns == sampled.idle_ns + sampled.input_active_ns,
          "the final input transition must end both the stage and its wall clock");
    check(stream->Read(bytes, 64, &read) == S_OK && read == 64, "file stream reads the prefetched next window");
    UInt64 position = 0;
    check(stream->Seek(0, FILE_CURRENT, &position) == S_OK && position == 192,
          "relative Seek uses logical cursor after cached reads");
    check(stream->Seek((std::numeric_limits<Int64>::max)(), FILE_CURRENT, nullptr) ==
              HRESULT_FROM_WIN32(ERROR_NEGATIVE_SEEK),
          "relative Seek after prefetch rejects a logical offset that overflows");
    check(stream->Seek(-129, FILE_CURRENT, &position) == S_OK && position == 63,
          "backward relative Seek uses the logical offset");
    unsigned char expected[65]{};
    InputPrefetchConfig disabled{false, 64};
    auto *direct_raw = new FileInStream(executable_path, nullptr, disabled);
    CMyComPtr<IInStream> direct(direct_raw);
    direct->Read(expected, 65, &read);
    check(stream->Read(bytes, 1, &read) == S_OK && read == 1 && bytes[0] == expected[63],
          "fallback after seek reads from the logical file offset");
}

void check_prefetch_virtual_inputs()
{
    const auto root = std::filesystem::temp_directory_path() /
        (L"sunpack-prefetch-" + std::to_wstring(GetCurrentProcessId()));
    std::filesystem::create_directories(root);
    const auto first = root / L"disguised-a.bin";
    const auto second = root / L"disguised-b.bin";
    const auto empty = root / L"empty.bin";
    unsigned char payload[513];
    for (unsigned i = 0; i < sizeof(payload); ++i) payload[i] = static_cast<unsigned char>(i % 251);
    {
        std::ofstream a(first, std::ios::binary), b(second, std::ios::binary);
        a.write(reinterpret_cast<const char *>(payload), 257);
        b.write(reinterpret_cast<const char *>(payload + 257), 256);
    }
    {
        // The virtual-input checks below cannot exercise OVERLAPPED buffer
        // reuse or a physical short read. Reuse this tiny fixture to cover
        // cross-window reads, direct fallback, EOF and seek/close ownership.
        auto *raw = new FileInStream(first.native(), nullptr, {true, 64});
        CMyComPtr<IInStream> stream(raw);
        unsigned char bytes[300]{};
        UInt32 read = 0;
        bool correct = stream->Read(bytes, 0, &read) == S_OK && read == 0;
        for (unsigned offset = 0; offset < 257; offset += 17)
        {
            const UInt32 size = (std::min)(17u, 257u - offset);
            correct &= stream->Read(bytes + offset, size, &read) == S_OK && read == size;
        }
        correct &= !std::memcmp(bytes, payload, 257);
        correct &= stream->Read(bytes, sizeof(bytes), &read) == S_OK && read == 0;
        stream->Seek(1, FILE_BEGIN, nullptr);
        correct &= stream->Read(bytes, 1, nullptr) == S_OK && bytes[0] == payload[1];
        correct &= stream->Read(bytes, 200, &read) == S_OK && read == 200 && !std::memcmp(bytes, payload + 2, 200);
        stream->Seek(-33, FILE_END, nullptr);
        correct &= stream->Read(bytes, 100, &read) == S_OK && read == 33 && !std::memcmp(bytes, payload + 224, 33);
        stream->Seek(0, FILE_BEGIN, nullptr);
        correct &= stream->Read(bytes, 1, &read) == S_OK && read == 1;
        check(correct, "single-file double buffers preserve bytes across windows, fallback, EOF and seek");
        // After two direct reads and a cache hit, exceed both windows
        // without an intervening Seek. The read must resume at byte 82.
        stream->Seek(0, FILE_BEGIN, nullptr);
        bool resumed = stream->Read(bytes, 1, &read) == S_OK && read == 1;
        resumed &= stream->Read(bytes + 1, 64, &read) == S_OK && read == 64;
        resumed &= stream->Read(bytes + 65, 17, &read) == S_OK && read == 17;
        resumed &= stream->Read(bytes + 82, 175, &read) == S_OK && read == 175;
        check(resumed && !std::memcmp(bytes, payload, 257),
              "prefetch hit followed by direct fallback keeps the logical file offset");
        // Both the seek above and destruction below can retire live requests.
        const std::wstring path = first.wstring();
        OverlappedPrefetcher short_read({true, 64}, 321,
            [&](UInt64 offset, PrefetchSource &source) {
                source = PrefetchSource{&path, offset, 321 - offset};
                return true;
            });
        short_read.after_read(64);
        short_read.after_read(240);
        check(!short_read.consume(240, bytes, 64),
              "short OVERLAPPED completion falls back without publishing a partial window");
    }
    {
        std::ofstream(empty, std::ios::binary).close();
        const std::vector<std::wstring> paths{first.wstring(), empty.wstring(), second.wstring()};
        auto *raw = new MultiRangeInStream(paths, nullptr, {true, 64});
        CMyComPtr<IInStream> stream(raw);
        unsigned char bytes[513]{};
        bool correct = true;
        UInt32 read = 0;
        for (unsigned offset = 0; offset < sizeof(bytes); offset += 17)
        {
            const UInt32 size = (std::min)(17u, static_cast<unsigned>(sizeof(bytes) - offset));
            correct &= stream->Read(bytes + offset, size, &read) == S_OK && read == size;
        }
        check(correct && !std::memcmp(bytes, payload, sizeof(bytes)),
              "prefetch and direct fallback preserve bytes across unaligned volume/window boundaries");
        UInt64 position = 0;
        stream->Seek(-33, FILE_END, &position);
        correct = position == 480 && stream->Read(bytes, 33, &read) == S_OK && read == 33;
        check(correct && !std::memcmp(bytes, payload + 480, 33),
              "volume seek discards prefetched windows across an empty part");
    }
    {
        // Same physical inputs represent an embedded payload whose prefix and
        // tail must not leak into the decoder's virtual stream.
        ExtractInputRange a, b;
        a.path = first.wstring(); a.start = 3; a.has_end = true; a.end = 251;
        b.path = second.wstring(); b.start = 7; b.has_end = true; b.end = 250;
        auto c = a;
        c.start = 251;
        c.end = 257;
        observed_range_size_queries = 0;
        const std::vector<ExtractInputRange> slices{a, b, c};
        auto *raw = new MultiRangeInStream(slices, nullptr, {true, 64});
        CMyComPtr<IInStream> stream(raw);
        check(observed_range_size_queries == 2, "interleaved slices stat each physical file once");
        unsigned char bytes[497]{};
        bool correct = true;
        UInt32 read = 0;
        for (unsigned offset = 0; offset < sizeof(bytes); offset += 17)
        {
            const UInt32 size = (std::min)(17u, static_cast<unsigned>(sizeof(bytes) - offset));
            correct &= stream->Read(bytes + offset, size, &read) == S_OK && read == size;
        }
        check(correct && !std::memcmp(bytes, payload + 3, 248) && !std::memcmp(bytes + 248, payload + 264, 243) &&
              !std::memcmp(bytes + 491, payload + 251, 6),
              "range prefetch respects embedded payload offsets and clipped range ends");
        auto view = std::make_shared<ReadView>();
        view->physical_size = 257;
        // Split contiguous runs in each direction. Clipping the first
        // reversed span must still preserve the logical stream after merging.
        view->spans = {{215, 257, true}, {182, 215, true},
                       {107, 148, false}, {148, 182, false}, {0, 107, false}};
        a.view = view;
        // A third carrier recurs after both other files. Empty ranges must
        // not disturb the mapped bytes or cause a second size query.
        const ExtractInputRange gap{empty.wstring()};
        auto split = b;
        split.end = b.start = 128;
        auto boundary = c;
        boundary.end = boundary.start;
        observed_range_size_queries = 0;
        const std::vector<ExtractInputRange> ranges{a, gap, split, boundary, gap, b, c};
        CMyComPtr<IInStream> mapped(new MultiRangeInStream(ranges, nullptr, {true, 64}));
        check(observed_range_size_queries == 3, "interleaved three-carrier view reuses physical sizes");
        for (unsigned offset = 0; offset < sizeof(bytes); offset += 17) {
            const UInt32 size = (std::min)(17u, static_cast<unsigned>(sizeof(bytes) - offset));
            correct &= mapped->Read(bytes + offset, size, &read) == S_OK && read == size;
        }
        check(correct && std::equal(bytes, bytes + 72, std::make_reverse_iterator(payload + 254))
              && !std::memcmp(bytes + 72, payload + 107, 75)
              && !std::memcmp(bytes + 147, payload, 101)
              && !std::memcmp(bytes + 248, payload + 264, 243)
              && !std::memcmp(bytes + 491, payload + 251, 6),
              "reordered spans preserve logical order across partial reads and the next volume");
    }
    {
        ExtractInputTrace trace;
        const std::vector<std::wstring> paths{first.wstring(), second.wstring()};
        auto *raw = new MultiRangeInStream(paths, &trace, {false});
        CMyComPtr<IInStream> stream(raw);
        std::filesystem::remove(second);
        char byte = 0;
        UInt32 read = 0;
        const auto boundary = std::filesystem::file_size(first);
        const auto missing = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
        check(stream->Seek(boundary, FILE_BEGIN, nullptr) == S_OK &&
              stream->Read(&byte, 1, &read) == missing && read == 0 &&
              stream->Seek(0, FILE_BEGIN, nullptr) == S_OK &&
              stream->Read(&byte, 1, &read) == S_OK && read == 1 &&
              trace.read_hresult == missing && trace.last_source_path == second.wstring() &&
              trace.last_read_virtual_offset == boundary && trace.last_read_source_offset == 0,
              "a later valid read does not overwrite evidence of a disappeared volume");
    }
    {
        ExtractInputTrace trace;
        ExtractInputRange range;
        range.path = first.wstring();
        auto view = std::make_shared<ReadView>();
        view->physical_size = 257;
        view->spans = {{128, 257, false}, {0, 128, false}};
        range.view = view;
        const auto resized = [&] {
            return visit_view_range(range, 258, [](auto, auto, bool) { return true; });
        };
        check(resized() == E_FAIL, "an unstamped view has no generation evidence");
        view->file_generation.emplace();
        const auto changed = HRESULT_FROM_WIN32(ERROR_FILE_INVALID);
        check(resized() == changed, "a resize before open invalidates the stamped view");
        HANDLE handle = INVALID_HANDLE_VALUE;
        FileGeneration generation{};
        FILE_BASIC_INFO basic{};
        check(open_input_file(handle, range.path) == S_OK && generation.read(handle, basic) == S_OK,
              "read the carrier generation");
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        auto forward = std::make_shared<ReadView>(*view);
        forward->file_generation = generation.stamp;
        auto reverse = std::make_shared<ReadView>(*forward);
        reverse->spans = {{0, 4, true}};
        const std::vector<ExtractInputRange> ranges{
            {range.path, 0, 4, true, forward}, {range.path, 0, 4, true, reverse}, range
        };
        auto *raw = new MultiRangeInStream(ranges, &trace, {true, 64});
        CMyComPtr<IInStream> stream(raw);
        unsigned char bytes[8]{};
        UInt32 read = 0;
        observed_range_handle_opens = 0;
        check(raw->is_open() && stream->Read(bytes, sizeof(bytes), &read) == S_OK && read == sizeof(bytes) &&
              !std::memcmp(bytes, payload + 128, 4) && std::equal(bytes + 4, bytes + 8, std::make_reverse_iterator(payload + 4)) &&
              observed_range_handle_opens == 1, "distinct mappings of one generation reuse their read handle");
        check(stream->Read(bytes, sizeof(bytes), &read) == changed &&
              trace.read_hresult == changed && read == 0,
              "the real mapped read handle rejects a different generation of the same size");

        OverlappedPrefetcher prefetch({true, 64}, 257, [&](UInt64 offset, PrefetchSource &source) {
            source = PrefetchSource{&range.path, offset, 257 - offset, view.get()};
            return true;
        });
        prefetch.after_read(0);
        prefetch.after_read(64);
        check(!prefetch.consume(64, bytes, sizeof(bytes)),
              "prefetch does not publish bytes from a different mapped generation");
    }
    {
        ExtractInputTrace trace;
        ExtractInputRange range;
        range.path = first.wstring();
        auto view = std::make_shared<ReadView>();
        view->physical_size = 257;
        view->spans = {{128, 257, false}, {0, 128, false}};
        range.view = view;
        const std::vector<ExtractInputRange> ranges{range};
        auto *raw = new MultiRangeInStream(ranges, &trace, {false});
        CMyComPtr<IInStream> stream(raw);
        std::filesystem::resize_file(first, 131);
        unsigned char bytes[8]{};
        UInt32 read = 0;
        const auto truncated = HRESULT_FROM_WIN32(ERROR_HANDLE_EOF);
        check(raw->is_open() && stream->Read(bytes, sizeof(bytes), &read) == truncated &&
              trace.read_hresult == truncated && read == 0,
              "a truncated forward mapping reports an input error inside its logical extent");
    }
    std::filesystem::remove_all(root);
}

void check_output_path_reservations()
{
    std::printf("Async output path reservations\n");
    const auto root = std::filesystem::temp_directory_path() /
        (L"sunpack-reserved-paths-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    const auto mapped = safe_relative_item_path(L"./long-directory-name//NUL .txt\\a:b?./");
    check(mapped && mapped->native() == L"long-directory-name\\_NUL .txt\\a_b__" &&
          !safe_relative_item_path(L"a/..\\b") && !safe_relative_item_path(L"C:foo") &&
          !safe_relative_item_path(L"\\root") && !safe_relative_item_path(L"./."),
          "mixed separators preserve component mapping and reject non-relative or empty names");
    OutputPathAllocator paths(root);
    const std::filesystem::path original = L"entry.txt";
    check(paths.allocate(original, true) == original, "first output keeps original name");
    check(paths.allocate(L"ENTRY.txt", true) == L"ENTRY(1).txt", "pending case-insensitive collision advances without a disk file");
    check(paths.allocate(L"entry(1).txt", true) == L"entry(1)(1).txt", "explicit names cannot take a pending numbered output");
    check(paths.allocate(original, true) == L"entry(2).txt", "numbered reservations advance monotonically");

    OutputPathAllocator failed_paths(root);
    const auto invalid = std::filesystem::path(std::wstring(260, L'a') + L".txt");
    check(failed_paths.allocate(invalid, true) == invalid, "reserve a name whose async create will fail");
    check(failed_paths.allocate(invalid, true) == std::wstring(260, L'a') + L"(1).txt", "failed create cannot spin on the same name");

    OutputPathAllocator many(root);
    many.reserve(10001);
    many.allocate(original, true);
    std::filesystem::path last;
    for (int index = 0; index < 10000; ++index) { last = many.allocate(original, true); }
    check(last == L"entry(10000).txt", "large duplicate group advances without rescanning prior reservations");
    check(many.path_key_units_for_test() < 150'000, "reservations omit the shared absolute output root");

    ExtractionReplay interrupted;
    interrupted.output = ExtractionReplay::Output::Saved;
    interrupted.directories = std::make_unique<DirectoryReservations>();
    interrupted.directories->emplace(L"logs", L"logs(1)");
    interrupted.files[0].path = (root / L"logs(1)" / L"A.txt").native();
    OutputPathAllocator resumed(root, &interrupted);
    check(resumed.allocate(L"LOGS/a.txt", true) == std::filesystem::path(L"logs(1)\\a(1).txt"),
        "resumed allocation keeps the directory and protects an existing file receipt");
    check(resumed.allocate(L"logs(1)/b.txt", true) == L"logs(1)(1)\\b.txt",
        "a replay rename cannot become the parent of an unrelated original directory");
    check(resumed.allocate(L"logs/New/child/b.txt", true) == L"logs(1)\\New\\child\\b.txt" &&
          resumed.allocate(L"LOGS/new/CHILD/c.txt", true) == L"logs(1)\\New\\child\\c.txt" &&
          interrupted.directories->count(L"logs\\new\\child") == 1,
        "new descendants inherit a replayed rename and reuse the reserved directory spelling");

    OutputPathAllocator concurrent(root);
    concurrent.allocate(L"logs/a.txt", true);
    std::filesystem::create_directories(root / L"logs");
    { std::ofstream existing(root / L"logs" / L"a.txt"); existing << "existing"; }
    { std::ofstream existing(root / L"logs" / L"a(1).txt"); existing << "numbered"; }
    check(concurrent.allocate(L"logs/a.txt", true) == std::filesystem::path(L"logs\\a(2).txt"),
        "duplicate output skips a numbered file created after the initial empty check");
    OutputPathAllocator populated(root);
    check(populated.allocate(L"logs/a.txt", false) == std::filesystem::path(L"logs\\a(2).txt"),
        "a populated output reuses its existing directory and skips existing numbered files");
    std::filesystem::remove_all(root);
}

void check_output_allocation_failures()
{
    const auto root = std::filesystem::temp_directory_path() /
        (L"sunpack-replay-receipt-" + std::to_wstring(GetCurrentProcessId()));
    NativeMemoryManager manager(0);
    NativeMemoryJob job(manager);
    NativeMemoryScope memory(&job);
    // Converting a name longer than the inline string capacity can fail
    // before the first output trace exists. It must not terminate the worker.
    {
        CMyComPtr<IInArchive> archive(new EntryArchive(L"long-member-name.txt", false));
        ExtractOutputTrace trace;
        CMyComPtr<IArchiveExtractCallback> callback(new ExtractToDiskCallback(
            archive, L"", win32_extended_path(root.wstring()), {}, trace, 1, std::make_shared<AsyncFileWriter>()));
        CMyComPtr<ISequentialOutStream> stream;
        reject_allocations = 1;
        const auto hr = callback->GetStream(0, &stream, kExtractMode);
        reject_allocations = 0;
        check(hr == E_OUTOFMEMORY && !stream && trace.last_hresult == E_OUTOFMEMORY,
              "member name allocation failure reaches memory recovery through COM");
    }
    ExtractionReplay replay;
    ExtractionReplayScope replay_scope(&replay);
    CMyComPtr<IInArchive> archive(new EntryArchive(L"entry", false));
    ExtractOutputTrace trace;
    auto *raw = new ExtractToDiskCallback(archive, L"", win32_extended_path(root.wstring()),
        {}, trace, 1, std::make_shared<AsyncFileWriter>());
    CMyComPtr<IArchiveExtractCallback> callback(raw);
    CMyComPtr<ISequentialOutStream> stream;
    UInt32 written = 0;
    const bool accepted = callback->GetStream(0, &stream, kExtractMode) == S_OK && stream &&
        stream->Write("x", 1, &written) == S_OK && written == 1;
    stream.Release();
    check(accepted && callback->SetOperationResult(kOpOk) == S_OK, "receipt fixture wrote a file");
    job.revoked.store(true);
    reject_allocations = SIZE_MAX;
    raw->finalize_output();
    reject_allocations = 0;
    {
        std::ifstream file(root / L"entry", std::ios::binary);
        check(file.get() == 'x' && replay.output == ExtractionReplay::Output::ReceiptFailure && !replay.can_replay(),
              "receipt allocation failure leaves written output and prohibits automatic replay");
    }
    std::filesystem::remove_all(root);
}

void check_tentative_output_reservations()
{
    constexpr UInt32 items = 65'536;
    const auto root = std::filesystem::temp_directory_path() / L"sunpack-tentative-volume";
    ExtractionReplay replay;
    replay.volumes.started = true;
    ExtractionReplayScope scope(&replay);
    // Root directory markers generate trace rows without writing files.
    CMyComPtr<IInArchive> archive(new EntryArchive(L".", true));
    ExtractOutputTrace trace;
    auto *callback = new ExtractToDiskCallback(archive, L"", win32_extended_path(root.wstring()),
        {}, trace, items, std::make_shared<AsyncFileWriter>());
    CMyComPtr<IArchiveExtractCallback> owner(callback);
    check(trace.items.capacity() < items && callback->path_buckets_for_test() < items,
        "tentative volume reserved the whole archive before any item was decoded");
    bool accepted = true;
    for (UInt32 index = 0; index <= 64; ++index) {
        CMyComPtr<ISequentialOutStream> stream;
        accepted &= callback->GetStream(index, &stream, kExtractMode) == S_OK && !stream &&
            callback->SetOperationResult(kOpOk) == S_OK;
    }
    check(accepted && trace.items.size() == 65 && trace.items.capacity() >= items &&
        callback->path_buckets_for_test() >= items,
        "continuing volume did not reserve archive capacity after its successful prefix");
}

} // namespace

int main()
{
    check_extract_callback();
    check_extract_to_disk_callback();
    check_archive_root_directory_entries();
    check_completed_outputs_release_past_decoder_failure();
    check_child_directory_sync();
    check_open_callback();
    check_open_callback_canonical_range();
    check_streams();
    check_crc32_incremental_contract();
    check_archive_open_start_and_carrier_fallback();
    check_prefetch_lifetime_and_seek();
    check_prefetch_virtual_inputs();
    check_open_archive_stream_ownership();
    check_output_path_reservations();
    check_output_allocation_failures();
    check_tentative_output_reservations();

    if (g_failures != 0)
    {
        std::printf("\n%d QueryInterface contract check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("\nall QueryInterface contract checks passed\n");
    return 0;
}
