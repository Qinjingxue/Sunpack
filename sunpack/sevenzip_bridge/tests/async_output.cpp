#include "internal/sevenzip_async_output.hpp"
#include "internal/sevenzip_callbacks.hpp"
#include "internal/sevenzip_volume_registry.hpp"

#include <chrono>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// Fail allocations only on the cleanup caller, leaving IOCP threads available
// to drain real operations. Normal tests never exercise allocation failure in
// sealing/shutdown; this detects stranded staging buffers without an OOM load.
thread_local bool reject_cleanup_allocations = false;
thread_local std::function<void()> before_allocation;

void* operator new(std::size_t size) {
    if (before_allocation) std::exchange(before_allocation, {})();
    if (reject_cleanup_allocations) throw std::bad_alloc();
    if (void* result = std::malloc(size ? size : 1)) return result;
    throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* address) noexcept { std::free(address); }
void operator delete[](void* address) noexcept { std::free(address); }
void operator delete(void* address, std::size_t) noexcept { std::free(address); }
void operator delete[](void* address, std::size_t) noexcept { std::free(address); }

namespace {

using sunpack::sevenzip::AsyncFileWriter;
using sunpack::sevenzip::AsyncFileOutStream;
using sunpack::sevenzip::ArchiveItemMetadata;
using sunpack::sevenzip::AsyncWriterConfig;
using sunpack::sevenzip::VolumeWriterRegistry;

std::filesystem::path make_test_directory() {
    const auto directory = std::filesystem::temp_directory_path() /
        (L"sunpack-async-output-" + std::to_wstring(GetCurrentProcessId()) +
         L"-" + std::to_wstring(GetTickCount64()));
    std::filesystem::create_directories(directory);
    return directory;
}

ArchiveItemMetadata historical_times() {
    const auto time = [](std::uint64_t ticks) {
        return FILETIME{static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)};
    };
    return {time(132223104001234567ULL), time(132224104007654321ULL),
        time(132225104009876543ULL),
        ArchiveItemMetadata::Creation | ArchiveItemMetadata::Access | ArchiveItemMetadata::Modification};
}

bool file_times_match(const std::filesystem::path& path, const ArchiveItemMetadata& times) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    return GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data) &&
        CompareFileTime(&data.ftCreationTime, &times.creation) == 0 &&
        CompareFileTime(&data.ftLastAccessTime, &times.access) == 0 &&
        CompareFileTime(&data.ftLastWriteTime, &times.modification) == 0;
}

bool write_same_file_concurrently(const std::filesystem::path& directory) {
    constexpr std::size_t payload_size = 8U << 20;
    std::vector<unsigned char> expected(payload_size);
    for (std::size_t index = 0; index < expected.size(); ++index) {
        expected[index] = static_cast<unsigned char>((index * 37U + index / 257U) & 0xFFU);
    }

    // Require real overlap between writes to the same file.
    AsyncWriterConfig config;
    config.threads_per_volume = 4;
    config.buffer_count = 8;
    std::atomic<int> open_calls{0};
    auto writer = std::make_shared<AsyncFileWriter>(config);
    writer->set_open_probe_for_test([&open_calls](const std::wstring &) { open_calls.fetch_add(1); });
    const auto job = writer->make_job();
    auto times = historical_times();
    times.defined |= ArchiveItemMetadata::Attributes;
    times.attributes = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE;
    const auto file = writer->make_file(
        job, (directory / L"parallel.bin").wstring(), 0, times);
    CMyComPtr<ISequentialOutStream> stream(new AsyncFileOutStream(writer, file));
    // Start with a partial buffer and then grow it before submission. The
    // content check below also verifies the staged prefix survives growth.
    constexpr std::uint32_t prefix = 113;
    std::uint32_t processed = 0;
    if (stream->Write(expected.data(), prefix, &processed) != S_OK || processed != prefix ||
        stream->Write(expected.data() + prefix, static_cast<std::uint32_t>(expected.size() - prefix), &processed) != S_OK ||
        processed != expected.size() - prefix) {
        return false;
    }
    writer->record_operation_result(file, 0);
    stream.Release();
    if (writer->finish_job(job) != S_OK) {
        return false;
    }

    const auto snapshot = writer->take_file_snapshot(file);
    const auto metrics = writer->snapshot_meters();
    const DWORD attributes = GetFileAttributesW((directory / L"parallel.bin").c_str());
    SetFileAttributesW((directory / L"parallel.bin").c_str(), FILE_ATTRIBUTE_NORMAL);
    if (snapshot.hresult != S_OK || !snapshot.closed || snapshot.accepted_bytes != expected.size() ||
        snapshot.written_bytes != expected.size() || snapshot.peak_active_data_writes < 2 ||
        snapshot.magic.size() != 512 || !std::equal(snapshot.magic.begin(), snapshot.magic.end(), expected.begin()) ||
        metrics.accepted_bytes != expected.size() || metrics.written_bytes != expected.size() ||
        metrics.pending_bytes != 0 || metrics.discarded_bytes != 0 ||
        metrics.completed_files != 1 || metrics.completed_jobs != 1 || open_calls.load() != 1) {
        std::cerr << "parallel output state: accepted=" << snapshot.accepted_bytes
                  << " written=" << snapshot.written_bytes
                  << " peak=" << snapshot.peak_active_data_writes
                  << " opens=" << open_calls.load() << "\n";
        return false;
    }

    if ((attributes & times.attributes) != times.attributes ||
        !file_times_match(directory / L"parallel.bin", times) ||
        snapshot.metadata_errors.first_error() || !snapshot.has_mtime_ns ||
        snapshot.mtime_ns != 1578036800987654300ULL) {
        std::cerr << "parallel output timestamps were not restored\n";
        return false;
    }
    std::ifstream input(directory / L"parallel.bin", std::ios::binary);
    std::vector<unsigned char> actual(
        (std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    return actual == expected;
}

bool write_zero_length_file(const std::filesystem::path& directory) {
    AsyncFileWriter writer;
    const auto job = writer.make_job();
    auto times = historical_times();
    // 1965 is representable on disk but not by the unsigned Unix-ns inventory.
    times.modification = FILETIME{0x4EF30000, 0x019816FE};
    const auto file = writer.make_file(
        job, (directory / L"empty.bin").wstring(), 1, times);
    // Force close to finish before the decoder result, without a timing race
    // or sleep. Other tests record the result before close and miss this case.
    writer.close_file(file);
    if (writer.finish_job(job) != S_OK) {
        return false;
    }
    writer.record_operation_result(file, 0);
    const auto snapshot = writer.take_file_snapshot(file);
    std::error_code error;
    return snapshot.hresult == S_OK && snapshot.closed && snapshot.written_bytes == 0 &&
        !snapshot.metadata_errors.first_error() && !snapshot.has_mtime_ns &&
        file_times_match(directory / L"empty.bin", times) &&
        std::filesystem::file_size(directory / L"empty.bin", error) == 0 && !error;
}

bool file_opened_by_its_tail_has_exact_contents(const std::filesystem::path& directory) {
    // There is no full staged buffer to select the output mode before close.
    // An inflated size hint must not commit a full block for the short tail.
    std::array<unsigned char, (64U << 10) + 3> expected{};
    for (std::size_t index = 0; index < expected.size(); ++index) {
        expected[index] = static_cast<unsigned char>(1 + index % 251);
    }
    AsyncFileWriter writer;
    const auto job = writer.make_job();
    const auto path = directory / L"tail-only.bin";
    const auto file = writer.make_file(job, path.wstring(), 0, {}, nullptr, AsyncFileWriter::kStreamBufferSize);
    const auto size = static_cast<UInt32>(expected.size());
    UInt32 processed = 0;
    if (writer.write(file, expected.data(), size, &processed) != S_OK || processed != size) return false;
    writer.record_operation_result(file, 0);
    writer.close_file(file);
    if (writer.finish_job(job) != S_OK || writer.idle_memory_bytes() >= AsyncFileWriter::kBufferSize) return false;

    const auto snapshot = writer.take_file_snapshot(file);
    std::ifstream input(path, std::ios::binary);
    decltype(expected) actual{};
    input.read(reinterpret_cast<char *>(actual.data()), size);
    return snapshot.closed && snapshot.written_bytes == size && input && actual == expected &&
        input.peek() == std::char_traits<char>::eof();
}

bool blocked_open_does_not_block_other_jobs(const std::filesystem::path& directory) {
    // Same-file parallel write tests cannot detect a volume-wide lock held
    // across open. A latch gives this test a deterministic overlap, and also
    // verifies cancellation can settle while an unrelated open is stalled.
    AsyncWriterConfig config;
    config.threads_per_volume = 4;
    AsyncFileWriter writer(config);
    std::promise<void> entered, release;
    auto entered_future = entered.get_future();
    auto released = release.get_future().share();
    const auto blocked_path = directory / L"blocked-open.bin";
    writer.set_open_probe_for_test([&](const std::wstring& path) {
        if (path == blocked_path.wstring()) {
            entered.set_value();
            released.wait();
        }
    });
    const auto blocked_job = writer.make_job();
    const auto blocked = writer.make_file(blocked_job, blocked_path.wstring(), 0);
    writer.close_file(blocked);
    const bool began = entered_future.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    auto sibling = std::async(std::launch::async, [&] {
        writer.cancel_job(blocked_job);
        const auto job = writer.make_job();
        const auto file = writer.make_file(job, (directory / L"independent-open.bin").wstring(), 0);
        const unsigned char payload = 0x73;
        UInt32 processed = 0;
        writer.write(file, &payload, 1, &processed);
        writer.close_file(file);
        return writer.finish_job(job) == S_OK && processed == 1 && writer.take_file_snapshot(file).closed;
    });
    const bool independent = began && sibling.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    release.set_value();
    const bool sibling_ok = sibling.get();
    const auto result = writer.finish_job(blocked_job);
    const auto snapshot = writer.take_file_snapshot(blocked);
    return independent && sibling_ok && result == E_ABORT && snapshot.closed && snapshot.hresult == E_ABORT;
}

bool failed_writebacks_never_confirm_replay(const std::filesystem::path& directory) {
    // Hold both close slots. A one-byte job window forces each preceding
    // write to return its buffer and post its close before the next write.
    std::promise<void> occupied, release;
    auto released = release.get_future().share();
    std::atomic<unsigned> entered{0};
    std::atomic<bool> stalled{false};
    AsyncWriterConfig config;
    config.threads_per_volume = 2;
    AsyncFileWriter writer(config);
    writer.set_open_probe_for_test([&](const std::wstring& path) {
        if (path.find(L"hold-close-") == std::wstring::npos) return;
        if (++entered == 2) occupied.set_value();
        // A lost data consumer must fail this test instead of hanging the suite.
        if (released.wait_for(std::chrono::seconds(5)) != std::future_status::ready) stalled = true;
    });
    const auto blockers = writer.make_job();
    for (unsigned i = 0; i < 2; ++i) {
        writer.close_file(writer.make_file(blockers, directory / (L"hold-close-" + std::to_wstring(i)), i));
    }
    if (occupied.get_future().wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
        release.set_value();
        return false;
    }
    const auto job = writer.make_job(1);
    std::array<AsyncFileWriter::FileStatePtr, 8> files;
    bool accepted = true;
    for (unsigned i = 0; i < files.size(); ++i) {
        auto& file = files[i];
        file = writer.make_file(job, directory / (L"failed-flush-" + std::to_wstring(i)), i);
        UInt32 processed = 0;
        const unsigned char data = 1;
        accepted &= writer.write(file, &data, 1, &processed) == S_OK && processed == 1;
        writer.record_operation_result(file, 0);
        writer.close_file(file);
    }
    writer.set_flush_fault_for_test(ERROR_WRITE_FAULT, static_cast<int>(files.size()) + 2);
    release.set_value();
    writer.finish_job(blockers);
    if (writer.finish_job(job) != HRESULT_FROM_WIN32(ERROR_WRITE_FAULT) || !accepted || stalled) return false;
    for (const auto& file : files) {
        sunpack::sevenzip::ReplayFile receipt;
        AsyncFileWriter::save_file_receipt(*file, receipt);
        if (receipt.complete) return false;
    }
    return writer.is_quiescent();
}

bool keeps_a_data_consumer_when_close_slots_are_full(const std::filesystem::path& directory) {
    std::mutex gate_mutex;
    std::condition_variable gate;
    unsigned entered = 0;
    bool release = false;
    AsyncWriterConfig config;
    config.threads_per_volume = 2;
    config.buffer_count = 4;
    AsyncFileWriter writer(config);
    writer.set_open_probe_for_test([&](const std::wstring& path) {
        if (path.find(L"close-latch-") == std::wstring::npos) return;
        std::unique_lock<std::mutex> lock(gate_mutex);
        ++entered;
        gate.notify_all();
        gate.wait(lock, [&] { return release; });
    });
    const auto closes = writer.make_job();
    for (unsigned i = 0; i < 3; ++i) {
        auto file = writer.make_file(closes, (directory / (L"close-latch-" + std::to_wstring(i))).wstring(), i);
        writer.close_file(file);
    }
    bool full = false;
    {
        std::unique_lock<std::mutex> lock(gate_mutex);
        full = gate.wait_for(lock, std::chrono::seconds(5), [&] { return entered >= 2; });
    }
    const auto job = writer.make_job();
    // A full block enters IOCP without requesting close.
    const std::vector<unsigned char> payload(AsyncFileWriter::kBufferSize, 0x73);
    const auto file = writer.make_file(job, (directory / L"write-during-close.bin").wstring(), 0, {}, nullptr, payload.size());
    UInt32 processed = 0;
    const auto hr = writer.write(file, payload.data(), static_cast<UInt32>(payload.size()), &processed);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    bool drained = false;
    do {
        drained = writer.take_file_snapshot(file).written_bytes == payload.size();
        if (!drained) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (!drained && std::chrono::steady_clock::now() < deadline);
    bool capped;
    {
        const std::lock_guard<std::mutex> lock(gate_mutex);
        capped = entered == 2;
        release = true;
    }
    gate.notify_all();
    writer.close_file(file);
    const bool data_ok = writer.finish_job(job) == S_OK;
    const bool closes_ok = writer.finish_job(closes) == S_OK;
    return full && capped && drained && hr == S_OK && processed == payload.size() && data_ok && closes_ok;
}

bool output_drain_handoff_runs_only_for_pending_output(const std::filesystem::path& directory, std::size_t capacity) {
    using sunpack::sevenzip::NativeCpuBudget;
    using sunpack::sevenzip::NativeCpuJobContext;
    AsyncWriterConfig config;
    config.threads_per_volume = 1;
    AsyncFileWriter writer(config);
    struct Latch {
        std::promise<void> proceed;
        unsigned transfers = 0;
        NativeCpuBudget budget;
        explicit Latch(std::size_t capacity) : budget(capacity) {}
    } latch(capacity);
    auto proceed = latch.proceed.get_future();
    const auto path = (directory / (L"handoff-" + std::to_wstring(capacity) + L".bin")).wstring();
    writer.set_open_probe_for_test([&](const std::wstring& opened) {
        if (opened == path) proceed.wait_for(std::chrono::seconds(5));
    });
    if (!latch.budget.try_acquire_base()) return false;
    NativeCpuJobContext cpu(latch.budget, {
        &latch,
        [](void* context, std::string_view) noexcept {
            auto& state = *static_cast<Latch*>(context);
            if (++state.transfers != 1) return;
            state.budget.release(1);
            state.proceed.set_value();
        }});
    if (writer.finish_job(writer.make_job(), &cpu) != S_OK || latch.transfers || latch.budget.reserved_credits() != 1)
        return false;
    const auto job = writer.make_job();
    const auto file = writer.make_file(job, path, 0);
    writer.close_file(file);
    // A later sibling may need this credit even if there was spare CPU at the fence.
    return writer.finish_job(job, &cpu) == S_OK && latch.transfers == 1 &&
        latch.budget.reserved_credits() == 0 && latch.budget.try_acquire_base() &&
        writer.take_file_snapshot(file).closed;
}

bool full_queue_preserves_staged_output(const std::filesystem::path& directory) {
    AsyncWriterConfig config;
    config.threads_per_volume = 1;
    config.queue_limit = 1;
    const auto first_path = (directory / L"queue-first.bin").wstring();
    const auto output_path = directory / L"queue-output.bin";
    const std::vector<unsigned char> payload(AsyncFileWriter::kBufferSize, 0x71);
    std::promise<void> entered, release;
    auto entering = entered.get_future();
    auto released = release.get_future();
    AsyncFileWriter writer(config);
    const auto job = writer.make_job();
    const auto first = writer.make_file(job, first_path, 0);
    auto queued = writer.make_file(job, (directory / L"queue-close.bin").wstring(), 1);
    const auto output = writer.make_file(job, output_path.wstring(), 2);
    writer.set_open_probe_for_test([&](const std::wstring& path) {
        if (path == first_path) {
            entered.set_value();
            released.wait();
        }
    });

    writer.close_file(first);
    const bool began = entering.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    // While the sole IOCP thread is occupied, only the active-file index
    // keeps this close alive. Posting it should not need a second queue node.
    reject_cleanup_allocations = true;
    writer.close_file(queued);
    queued.reset();
    reject_cleanup_allocations = false;
    // The queued close must not veto another decoder when the writer has
    // space. Three active files still exhaust a three-block job window.
    const bool admitted = writer.has_member_window(job->max_inflight_bytes) &&
        !writer.has_member_window(3 * AsyncFileWriter::kBufferSize);
    UInt32 processed = 0;
    const auto staged = writer.write(output, payload.data(), static_cast<UInt32>(payload.size()), &processed);
    release.set_value();
    bool resumed = false;
    if (staged == S_OK) {
        auto tail = std::async(std::launch::async, [&] {
            const unsigned char last = 0x5a;
            UInt32 written = 0;
            return writer.write(output, &last, 1, &written) == S_OK && written == 1;
        });
        const bool ready = tail.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
        if (!ready) writer.cancel_job(job);
        resumed = tail.get() && ready;
    }
    writer.close_file(output);
    const auto result = writer.finish_job(job);
    if (!began || !admitted || staged != S_OK || processed != payload.size() || !resumed || result != S_OK ||
        !std::filesystem::is_regular_file(directory / L"queue-close.bin")) {
        std::cerr << "queue saturation lost a fully staged buffer or prevented its publication\n";
        return false;
    }
    std::ifstream input(output_path, std::ios::binary);
    std::vector<unsigned char> actual(payload.size());
    input.read(reinterpret_cast<char *>(actual.data()), actual.size());
    return input && actual == payload && input.get() == 0x5a && input.peek() == std::char_traits<char>::eof();
}

// Only this test reuses the same writer after an actual SetFileTime failure;
// one-shot archive tests cannot cover that lifetime. Two tiny files suffice.
bool timestamp_failure_does_not_fail_content(const std::filesystem::path& directory) {
    AsyncFileWriter writer;
    auto times = historical_times();
    times.modification = FILETIME{0, 0x80000000}; // outside Windows' valid time range
    const auto job = writer.make_job();
    const auto path = directory / L"invalid-time.bin";
    const auto file = writer.make_file(job, path.wstring(), 0, times);
    const unsigned char payload[] = {1, 2, 3};
    std::uint32_t processed = 0;
    if (writer.write(file, payload, sizeof(payload), &processed) != S_OK || processed != sizeof(payload))
        return false;
    writer.record_operation_result(file, 0);
    writer.close_file(file);
    if (writer.finish_job(job) != S_OK) return false;
    const auto snapshot = writer.take_file_snapshot(file);
    if (snapshot.hresult != S_OK || !snapshot.closed || !snapshot.metadata_errors.first_error() ||
        snapshot.written_bytes != sizeof(payload) || std::filesystem::file_size(path) != sizeof(payload))
        return false;

    const auto next_job = writer.make_job(0, nullptr, false);
    const auto next_path = directory / L"valid-time.bin";
    const auto next = writer.make_file(next_job, next_path.wstring(), 1, historical_times());
    writer.record_operation_result(next, 0);
    writer.close_file(next);
    if (writer.finish_job(next_job) != S_OK) return false;
    const auto next_snapshot = writer.take_file_snapshot(next);
    return !next_snapshot.metadata_errors.first_error() && !next_snapshot.has_mtime_ns &&
        file_times_match(next_path, historical_times());
}

bool closes_after_delayed_open_failure(const std::filesystem::path& directory) {
    const auto path = directory / L"existing.bin";
    {
        std::ofstream output(path, std::ios::binary);
        output << "existing";
    }

    AsyncFileWriter writer;
    const auto job = writer.make_job();
    const auto file = writer.make_file(job, path.wstring(), 2);
    const unsigned char byte = 0xA5;
    std::uint32_t processed = 0;
    if (writer.write(file, &byte, 1, &processed) != S_OK || processed != 1) {
        return false;
    }
    writer.record_operation_result(file, 0);
    writer.close_file(file);
    if (writer.finish_job(job) == S_OK) {
        return false;
    }
    const auto snapshot = writer.take_file_snapshot(file);
    const auto metrics = writer.snapshot_meters();
    // A permanently failed buffer is accounted as discarded, not left as a
    // permanent accepted/written gap.
    if (metrics.pending_bytes != 0 || metrics.discarded_bytes != 1 ||
        metrics.accepted_bytes != metrics.written_bytes + metrics.discarded_bytes) {
        std::cerr << "failed-open accounting: accepted=" << metrics.accepted_bytes
                  << " written=" << metrics.written_bytes
                  << " discarded=" << metrics.discarded_bytes
                  << " pending=" << metrics.pending_bytes << "\n";
        return false;
    }
    std::ifstream input(path, std::ios::binary);
    std::string existing((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    return snapshot.hresult != S_OK && snapshot.closed && snapshot.written_bytes == 0 &&
        existing == "existing";
}

bool cancelled_job_returns_pending_to_zero(const std::filesystem::path& directory) {
    AsyncFileWriter writer;
    // A job budget below the payload gives real pipeline depth, so the exact accepted
    // count varies and the assertions pin only the accounting identity.
    constexpr std::size_t job_budget = 4U << 20;
    constexpr std::size_t payload_size = 16U << 20;
    std::vector<unsigned char> payload(payload_size, 0x5A);
    const auto job = writer.make_job(job_budget);
    const auto file = writer.make_file(
        job, (directory / L"cancelled.bin").wstring(), 3);

    std::uint32_t processed = 0;
    std::promise<void> accepted;
    auto started = accepted.get_future();
    std::thread producer([&] {
        constexpr std::uint32_t first_chunk = 1U << 20;
        writer.write(file, payload.data(), first_chunk, &processed);
        accepted.set_value();
        writer.write(file, payload.data() + first_chunk,
            static_cast<std::uint32_t>(payload.size() - first_chunk), &processed);
    });
    // Synchronize on real accepted output, not an assumed scheduling delay.
    // Under concurrent builds the producer may not run within 50 ms at all.
    const bool began = started.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    writer.cancel_job(job);
    producer.join();
    if (!began) return false;

    const auto mid = writer.snapshot_meters();
    if (mid.accepted_bytes == 0 || mid.accepted_bytes > payload_size ||
        mid.accepted_bytes != mid.written_bytes + mid.discarded_bytes + mid.pending_bytes) {
        std::cerr << "cancelled mid accounting: accepted=" << mid.accepted_bytes
                  << " written=" << mid.written_bytes
                  << " discarded=" << mid.discarded_bytes
                  << " pending=" << mid.pending_bytes << "\n";
        return false;
    }
    if (!writer.has_active_jobs()) {
        std::cerr << "cancelled job was unregistered before finish_job\n";
        return false;
    }
    const HRESULT result = writer.finish_job(job);
    const auto metrics = writer.snapshot_meters();
    if (result == S_OK) {
        return false;
    }
    // Whatever the writer flushed is written; the rest is discarded.  Nothing may
    // stay pending once the job has drained, and no job may stay registered.
    if (metrics.pending_bytes != 0 ||
        metrics.accepted_bytes != metrics.written_bytes + metrics.discarded_bytes ||
        writer.has_active_jobs()) {
        std::cerr << "cancelled job accounting: accepted=" << metrics.accepted_bytes
                  << " written=" << metrics.written_bytes
                  << " discarded=" << metrics.discarded_bytes
                  << " pending=" << metrics.pending_bytes
                  << " active_jobs=" << writer.has_active_jobs() << "\n";
        return false;
    }
    return true;
}

bool cleanup_survives_allocation_failure(const std::filesystem::path& directory) {
    AsyncWriterConfig config;
    config.buffer_count = 8;
    AsyncFileWriter writer(config);
    const auto first = writer.make_job();
    const auto sibling = writer.make_job();
    std::array<AsyncFileWriter::FileStatePtr, 8> files;
    for (std::size_t index = 0; index < files.size(); ++index) {
        const auto name = L"oom-" + std::to_wstring(index);
        files[index] = writer.make_file(index % 2 ? sibling : first,
            (directory / name).wstring(), index);
        const unsigned char byte = 1;
        UInt32 processed = 0;
        if (writer.write(files[index], &byte, 1, &processed) != S_OK || processed != 1) return false;
    }
    // All bytes are still staged. Cancelling one job must seal its interleaved
    // files and preserve the sibling, even if no snapshot can be allocated.
    reject_cleanup_allocations = true;
    writer.cancel_job(first);
    const auto cancelled = writer.snapshot_meters();
    reject_cleanup_allocations = false;
    if (writer.finish_job(first) != E_ABORT || cancelled.pending_bytes != files.size() / 2) {
        std::cerr << "allocation failure left cancelled output staged\n";
        return false;
    }
    for (std::size_t index = 0; index < files.size(); ++index) {
        if (writer.take_file_snapshot(files[index]).closed != (index % 2 == 0)) return false;
    }
    reject_cleanup_allocations = true;
    writer.finish();
    reject_cleanup_allocations = false;
    const auto finished = writer.snapshot_meters();
    for (const auto& file : files) if (!writer.take_file_snapshot(file).closed) return false;
    const std::weak_ptr released = files.front();
    for (auto& file : files) file.reset();
    return finished.pending_bytes == 0 && finished.discarded_bytes == files.size() && released.expired();
}

bool quiescence_tracks_jobs_and_files(const std::filesystem::path& directory) {
    constexpr std::size_t payload_size = 2U << 20;
    const std::vector<unsigned char> payload(payload_size, 0x44);
    AsyncFileWriter writer;
    if (!writer.is_quiescent()) {
        std::cerr << "fresh writer is not quiescent\n";
        return false;
    }
    const auto job = writer.make_job();
    if (writer.is_quiescent()) {
        std::cerr << "writer with a registered job reported quiescent\n";
        return false;
    }
    const auto file = writer.make_file(
        job, (directory / L"quiescent.bin").wstring(), 6);
    if (writer.is_quiescent()) {
        std::cerr << "writer with a live file reported quiescent\n";
        return false;
    }
    const auto sibling = writer.make_job();
    std::uint32_t processed = 0;
    if (writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()), &processed) != S_OK) {
        return false;
    }
    writer.record_operation_result(file, 0);
    // finish_job must seal a file even when its stream did not close it.
    if (writer.finish_job(job) != S_OK || !file->take_drained_snapshot().closed ||
        writer.is_quiescent() || writer.finish_job(sibling) != S_OK) {
        return false;
    }
    // Once the job drained and no file is live, the facility is reclaimable.
    if (!writer.is_quiescent()) {
        std::cerr << "drained writer is not quiescent\n";
        return false;
    }
    return true;
}

bool registry_routes_by_volume_and_releases_leases() {
    AsyncWriterConfig config;
    config.threads_per_volume = 2;
    config.buffer_count = 8;
    VolumeWriterRegistry registry(config);
    if (registry.volume_count() != 0) {
        std::cerr << "fresh registry is not empty\n";
        return false;
    }
    // Same key -> same facility; different key -> different facility.
    AsyncFileWriter* first = nullptr;
    {
        auto original = registry.acquire("volume-a");
        auto moved = std::move(original);
        VolumeWriterRegistry::Lease lease;
        lease = std::move(moved);
        if (!lease.valid() || original.valid() || moved.valid() ||
            lease.writer().space_gate()->key != "volume-a") {
            std::cerr << "registry did not route volume-a\n";
            return false;
        }
        first = &lease.writer();
    }
    {
        auto lease = registry.acquire("volume-a");
        if (&lease.writer() != first) {
            std::cerr << "same key produced a different facility\n";
            return false;
        }
    }
    {
        auto other = registry.acquire("volume-b");
        if (&other.writer() == first || other.writer().space_gate()->key != "volume-b") {
            std::cerr << "distinct keys shared a facility\n";
            return false;
        }
    }
    if (registry.volume_count() != 2) {
        std::cerr << "registry tracked " << registry.volume_count() << " volumes\n";
        return false;
    }

    // Shutdown must also succeed while the global allocator rejects requests.
    reject_cleanup_allocations = true;
    registry.shutdown();
    reject_cleanup_allocations = false;
    if (registry.volume_count() != 0) {
        std::cerr << "registry still holds entries after shutdown\n";
        return false;
    }
    return true;
}

// The writer reserves its buffer table after the registry inserts the entry.
// An impossible capacity makes reserve throw before attempting any allocation.
bool registry_creation_failure_does_not_retain_entries() {
    AsyncWriterConfig config;
    config.buffer_count = (std::numeric_limits<std::size_t>::max)();

    VolumeWriterRegistry registry(config);
    try {
        registry.acquire("job:failed");
    } catch (const std::length_error&) {
        if (registry.volume_count() != 0 || registry.reap_idle({})) {
            std::cerr << "failed facility creation retained a volume\n";
            return false;
        }
        return true;
    }
    std::cerr << "writer accepted an impossible buffer capacity\n";
    return false;
}

bool registry_creation_allows_other_volumes() {
    AsyncWriterConfig config;
    config.threads_per_volume = 1;
    config.buffer_count = 4;
    config.idle_timeout = std::chrono::milliseconds::zero();
    VolumeWriterRegistry registry(config);
    const std::string cold = "cold-volume";
    const std::string warm = "warm-volume";
    auto warm_lease = registry.acquire(warm);
    registry.acquire(cold).reset();

    // Recreating a retained volume allocates first in writer construction.
    // Stall there while a different volume requests its existing writer.
    std::promise<void> starting;
    std::promise<void> continue_creation;
    const auto resume = continue_creation.get_future();
    auto creator = std::async(std::launch::async, [&] {
        before_allocation = [&] {
            starting.set_value();
            resume.wait();
        };
        return registry.acquire(cold);
    });
    starting.get_future().wait();
    auto other = std::async(std::launch::async, [&] { return registry.acquire(warm); });
    auto same = std::async(std::launch::async, [&] { return registry.acquire(cold); });
    const bool independent = other.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    continue_creation.set_value();
    const auto first = creator.get();
    const auto reused = same.get();
    const auto unrelated = other.get();
    if (!independent || &first.writer() != &reused.writer() || &warm_lease.writer() != &unrelated.writer()) {
        std::cerr << "writer construction blocked another volume or duplicated a facility\n";
        return false;
    }
    return true;
}

// Ordinary extraction and facility expiry do not test pressure reclamation
// across small pools. Eight 1 MiB outputs expose that gap, then reuse every
// writer to verify that trimming does not invalidate its buffer descriptors.
bool registry_reclaims_aggregate_small_pools(const std::filesystem::path& directory) {
    AsyncWriterConfig config;
    config.threads_per_volume = 1;
    config.buffer_count = 4;
    VolumeWriterRegistry registry(config);
    std::vector<VolumeWriterRegistry::Lease> leases;
    for (int i = 0; i < 8; ++i) leases.push_back(registry.acquire("pool-" + std::to_string(i)));
    const std::vector<unsigned char> payload(1U << 20, 0x5A);
    for (int phase = 0; phase < 2; ++phase) {
        for (std::size_t i = 0; i < leases.size(); ++i) {
            auto &writer = leases[i].writer();
            const auto name = L"pool-" + std::to_wstring(i) + L"-" + std::to_wstring(phase) + L".bin";
            const auto path = directory / name;
            auto job = writer.make_job();
            auto file = writer.make_file(job, path.wstring(), 0);
            UInt32 processed = 0;
            if (writer.write(file, payload.data(), static_cast<UInt32>(payload.size()), &processed) != S_OK ||
                processed != payload.size()) return false;
            writer.record_operation_result(file, 0);
            writer.close_file(file);
            if (writer.finish_job(job) != S_OK || writer.idle_memory_bytes() < payload.size() ||
                writer.idle_memory_bytes() >= (8U << 20)) return false;
            std::vector<unsigned char> actual(payload.size());
            std::ifstream output(path, std::ios::binary);
            output.read(reinterpret_cast<char *>(actual.data()), actual.size());
            if (!output || actual != payload) return false;
        }
        registry.reclaim_idle_memory();
        for (auto &lease : leases) if (lease.writer().idle_memory_bytes() != 0) return false;
    }
    return true;
}

bool directory_pool_lifetime() {
    using namespace sunpack::sevenzip;
    using Dispatch = DirectorySyncPool::Dispatch;
    unsigned wakes = 0;
    VolumeWriterRegistry registry({}, {}, [&] { ++wakes; });
    auto a = registry.acquire("volume:a");
    auto b = registry.acquire("volume:b");
    auto &pool = a.writer().directory_pool();
    if (&pool != &b.writer().directory_pool()) return false;

    // Reclaim from inside a group so a premature close or a blocking
    // retirement is detectable without timing the thread scheduler.
    struct Work {
        VolumeWriterRegistry &registry;
        bool pressure = false;
        static void CALLBACK work(PTP_CALLBACK_INSTANCE, void *, PTP_WORK) noexcept {}
        void run() noexcept {
            if (pressure) registry.reclaim_idle_memory();
        }
    } work{registry};
    if (pool.try_run(work, 16) != Dispatch::complete || !wakes) return false;
    const auto deadline = registry.reap_idle({});
    if (!deadline) return false;
    bool reclaimed = false;
    if (registry.reap_idle(*deadline, &reclaimed) || !reclaimed) return false;
    work.pressure = true;
    if (pool.try_run(work, 16) != Dispatch::complete || registry.reap_idle({})) return false;

    // Optional threads cannot consume the last memory or turn a completed
    // decode into another replay. A later batch can still rebuild the pool.
    {
        NativeMemoryManager manager(0, {}, [] { return 1; });
        NativeMemoryJob job(manager);
        NativeMemoryScope scope(&job);
        if (pool.try_run(work, 16) != Dispatch::unavailable || job.denied || job.revoked) return false;
    }
    work.pressure = false;
    return pool.try_run(work, 16) == Dispatch::complete && registry.reap_idle({}).has_value();
}

bool registry_reclaims_idle_facilities() {
    AsyncWriterConfig config;
    config.threads_per_volume = 2;
    config.buffer_count = 8;
    // The idle timeout only applies to persistent physical volumes; a synthetic
    // per-job key is reclaimable as soon as its lease is gone.
    config.idle_timeout = std::chrono::milliseconds(50);
    VolumeWriterRegistry registry(config);

    // A synthetic key is reclaimed immediately after its lease drops.
    std::weak_ptr<AsyncFileWriter> synthetic_writer;
    {
        auto lease = registry.acquire("job:probe-1");
        synthetic_writer = lease.writer_pointer();
    }
    if (registry.volume_count() != 0 || registry.reap_idle({}) || !synthetic_writer.expired()) {
        std::cerr << "synthetic writer survived its last lease\n";
        return false;
    }

    // A persistent volume keeps its state across reclamation and is only reclaimed
    // once its idle timeout has elapsed.
    std::weak_ptr<AsyncFileWriter> persistent_writer;
    {
        auto lease = registry.acquire("volume-p");
        persistent_writer = lease.writer_pointer();
    }
    const auto deadline = registry.reap_idle({});
    if (!deadline) {
        std::cerr << "persistent facility did not arm its idle deadline\n";
        return false;
    }
    if (persistent_writer.expired()) {
        std::cerr << "persistent facility was reclaimed before its idle timeout\n";
        return false;
    }
    if (registry.volume_count() == 0) {
        std::cerr << "persistent entry disappeared before reclamation\n";
        return false;
    }
    reject_cleanup_allocations = true;
    const auto next = registry.reap_idle(*deadline);
    reject_cleanup_allocations = false;
    if (next) {
        std::cerr << "reclaimed facility still schedules idle maintenance\n";
        return false;
    }
    // The volume state survives facility reclamation.
    if (registry.volume_count() != 1) {
        std::cerr << "persistent volume state did not survive reclamation\n";
        return false;
    }
    if (!persistent_writer.expired()) {
        std::cerr << "reclaimed facility is still alive\n";
        return false;
    }
    // Historical persistent states are bounded independently of active and warm facilities.
    for (std::size_t index = 0; index < 65; ++index) {
        auto lease = registry.acquire("volume-cap-" + std::to_string(index));
        if (!lease.valid()) {
            std::cerr << "persistent volume could not be acquired for retention cap\n";
            return false;
        }
    }
    const auto expired = std::chrono::steady_clock::now() + config.idle_timeout;
    reject_cleanup_allocations = true;
    bool reclaimed = false;
    const auto pending = registry.reap_idle(expired, &reclaimed);
    reject_cleanup_allocations = false;
    if (!reclaimed || !pending || *pending > expired) {
        std::cerr << "low-memory reaping failed to release a writer and preserve due work\n";
        return false;
    }
    registry.reap_idle(expired);
    if (registry.volume_count() > 64) {
        std::cerr << "persistent volume retention cap was exceeded\n";
        return false;
    }
    if (registry.volume_bucket_count() > 256) {
        std::cerr << "idle registry still holds peak volume buckets\n";
        return false;
    }
    // The facility can be rebuilt for the same volume while its persistent state is retained.
    {
        auto lease = registry.acquire("volume-p");
        if (!lease.valid() || !lease.writer().is_quiescent()) {
            std::cerr << "persistent volume could not be rebuilt\n";
            return false;
        }
    }
    registry.shutdown();

    // Zero idle timeout must reclaim the facility immediately even for
    // persistent physical volumes. The history can still keep its state.
    config.idle_timeout = std::chrono::milliseconds::zero();
    VolumeWriterRegistry immediate(config);
    {
        auto lease = immediate.acquire("volume-immediate");
        persistent_writer = lease.writer_pointer();
    }
    if (immediate.reap_idle({}) || immediate.volume_count() != 1 || !persistent_writer.expired()) {
        std::cerr << "zero idle timeout retained a physical writer facility\n";
        return false;
    }
    return true;
}

// Keep multiple partial buffers outstanding so a fast disk cannot avoid the
// high-water allocation. The final lease trims surplus without expiring the writer.
bool registry_trims_payloads_at_completion(const std::filesystem::path& directory) {
    AsyncWriterConfig config;
    config.buffer_count = 16;
    config.queue_limit = 8;
    std::size_t reap_changes = 0;
    VolumeWriterRegistry registry(config, {}, [&] { ++reap_changes; });
    auto lease = registry.acquire("batch-volume");
    auto overlapping = registry.acquire("batch-volume");
    auto writer = lease.writer_pointer();
    const auto job = writer->make_job();
    // Cross the half-block boundary so each partial write commits a full block.
    const std::vector<unsigned char> payload(AsyncFileWriter::kBufferSize / 2 + 1, 0x51);
    std::vector<AsyncFileWriter::FileStatePtr> files;
    for (unsigned i = 0; i < 12; ++i) {
        auto file = writer->make_file(job, (directory / (L"batch-" + std::to_wstring(i))).wstring(), i);
        UInt32 processed = 0;
        if (writer->write(file, payload.data(), static_cast<UInt32>(payload.size()), &processed) != S_OK ||
            processed != payload.size()) return false;
        files.push_back(std::move(file));
    }
    for (const auto& file : files) {
        writer->record_operation_result(file, 0);
        writer->close_file(file);
    }
    if (writer->finish_job(job) != S_OK || writer->idle_memory_bytes() != (12U << 20)) return false;
    lease.reset();
    if (writer->idle_memory_bytes() != (12U << 20) || reap_changes != 0 ||
        writer->active_file_slots_for_test() < files.size()) return false;
    overlapping.reset();
    auto reused = registry.acquire("batch-volume");
    if (&reused.writer() != writer.get() || writer->idle_memory_bytes() != AsyncFileWriter::kDefaultFileInFlightBytes ||
        reap_changes != 1 || writer->active_file_slots_for_test() > config.queue_limit) return false;

    // A smaller batch keeps the same writer busy but no longer needs the
    // large payloads. Advance only their retention clock.
    const auto tiny_job = writer->make_job();
    const auto tiny_file = writer->make_file(tiny_job, (directory / L"batch-tiny").wstring(), 0);
    UInt32 processed = 0;
    if (writer->write(tiny_file, payload.data(), 64, &processed) != S_OK || processed != 64) return false;
    writer->record_operation_result(tiny_file, 0);
    writer->close_file(tiny_file);
    if (writer->finish_job(tiny_job) != S_OK) return false;
    writer->trim_completed_batch(std::chrono::steady_clock::now() + config.idle_timeout, config.idle_timeout);
    if (writer->idle_memory_bytes() >= (1U << 20)) {
        std::cerr << "tiny batch renewed the large payload window\n";
        return false;
    }
    return true;
}

}  // namespace

int main() {
    const auto directory = make_test_directory();
    const bool passed = write_same_file_concurrently(directory) &&
        write_zero_length_file(directory) &&
        file_opened_by_its_tail_has_exact_contents(directory) &&
        blocked_open_does_not_block_other_jobs(directory) &&
        failed_writebacks_never_confirm_replay(directory) &&
        keeps_a_data_consumer_when_close_slots_are_full(directory) &&
        output_drain_handoff_runs_only_for_pending_output(directory, 1) &&
        output_drain_handoff_runs_only_for_pending_output(directory, 2) &&
        full_queue_preserves_staged_output(directory) &&
        timestamp_failure_does_not_fail_content(directory) &&
        closes_after_delayed_open_failure(directory) &&
        cancelled_job_returns_pending_to_zero(directory) &&
        cleanup_survives_allocation_failure(directory) &&
        quiescence_tracks_jobs_and_files(directory) &&
        registry_creation_failure_does_not_retain_entries() &&
        registry_creation_allows_other_volumes() &&
        registry_routes_by_volume_and_releases_leases() &&
        registry_reclaims_aggregate_small_pools(directory) &&
        registry_trims_payloads_at_completion(directory) &&
        directory_pool_lifetime() &&
        registry_reclaims_idle_facilities();
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    if (!passed) {
        std::cerr << "async output check failed\n";
        return 1;
    }
    return 0;
}
