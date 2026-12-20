// Independent coverage: real large-allocation admission/revocation, sparse
// replay without repeated writes, and cancellation across a disk-space wait.
// Existing codec/space tests do not exercise these resource combinations.
#include "internal/native_memory.hpp"
#include "internal/native_cpu_budget.hpp"
#include "internal/sevenzip_callbacks.hpp"
#include "../7z2604-src/C/Alloc.h"
#include "../7z2604-src/C/Ppmd7.h"
#include "7zip/Common/StreamObjects.h"
#include "7zip/Compress/BZip2Decoder.h"
#include "7zip/Compress/BZip2Encoder.h"
#include <atomic>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <vector>

using namespace sunpack::sevenzip;
using namespace std::chrono_literals;
constexpr std::uint64_t MiB = 1 << 20;
void require(bool value, const char *message) {
    if (!value) { std::cerr << message << '\n'; ExitProcess(2); }
}
template<class T> T ready(std::future<T> &future) {
    require(future.wait_for(5s) == std::future_status::ready, "resource wait did not finish");
    return future.get();
}

void admission_and_recovery() {
    std::atomic<std::int64_t> capacity{64 * MiB};
    std::vector<NativeMemoryJob *> jobs;
    NativeMemoryManager manager(0, {}, [&] {
        auto room = capacity.load();
        for (auto *job : jobs) room -= job->committed;
        return room;
    });
    NativeMemoryJob large(manager), light(manager);
    jobs = {&large, &light};
    std::promise<bool> revoked;
    auto revoke = revoked.get_future();
    std::mutex producer_mutex;
    std::unique_lock<std::mutex> producer(producer_mutex);
    manager.begin(large);
    manager.set_wake(large, [&] {
        revoked.set_value(true);
        std::lock_guard<std::mutex> lock(producer_mutex);
    });
    manager.begin(light);
    void *metadata = manager.allocate(large, 8 * MiB);
    void *a = manager.allocate(large, 32 * MiB), *b = manager.allocate(light, 16 * MiB);
    require(metadata && a && b, "normal capacity must admit simultaneous dictionaries");
    capacity = 48 * MiB;
    manager.changed();
    require(ready(revoke) && large.revoked && !light.revoked, "reclaim one large victim first");
    // A writer-side allocation/free must still reach the arbitrator while
    // the wake callback waits for that writer. This detects lock inversion.
    auto released = std::async(std::launch::async, [&] {
        sunpack_memory_free(a);
        manager.end(large);
        return true;
    });
    require(ready(released), "writer wake held the memory arbitration mutex");
    producer.unlock();
    capacity = 32 * MiB;
    std::atomic<bool> cancel{false};
    std::promise<bool> blocked;
    auto notice = blocked.get_future();
    std::promise<bool> resumed;
    auto waiting = resumed.get_future();
    manager.park(large, cancel, [&](bool value) { resumed.set_value(value); },
        [&](bool pause, const auto &, auto) { if (pause) blocked.set_value(true); });
    sunpack_memory_free(b);
    manager.end(light);
    require(ready(notice), "a single unfit task must announce a memory wait");
    capacity = 48 * MiB;
    manager.changed();
    require(ready(waiting), "increased capacity must automatically resume the task");
    manager.begin(large);
    a = manager.allocate(large, 32 * MiB);
    require(a, "resumed admission must fund the actual dictionary");
    manager.begin(light);
    b = manager.allocate(light, 8 * MiB);
    require(b, "retained replay state was charged twice and suppressed useful concurrency");
    sunpack_memory_free(b);
    manager.end(light);
    sunpack_memory_free(metadata);
    sunpack_memory_free(a);
    manager.end(large);
    require(!large.committed && !light.committed, "large allocations leaked");
    manager.stop();
    // A revoked decoder may finish its output drain after shutdown. That late
    // park must be canceled too; otherwise worker shutdown joins forever.
    std::promise<bool> stopped;
    auto late = stopped.get_future();
    manager.park(large, cancel, [&](bool value) { stopped.set_value(value); });
    require(!ready(late), "shutdown stranded a late memory waiter");
}

void rar_ppmd_growth_under_pressure() {
    constexpr std::int64_t chunk = 64 * 1024;
    NativeMemoryJob *active = nullptr;
    NativeMemoryManager manager(0, {}, [&] {
        return 2 * chunk - static_cast<std::int64_t>(active->committed);
    });
    NativeMemoryJob job(manager);
    active = &job;
    manager.begin(job);
    NativeMemoryScope scope(&job);
    CPpmd7 model;
    Ppmd7_Construct(&model);
    require(Ppmd7_AllocReserved(&model, 128 * MiB, &g_BigAlloc, &sunpack_memory_reservation_ops) && !job.committed,
            "PPMd charged its full virtual workspace");
    Ppmd7_Init(&model, 8);
    require(!model.CommitFailed && job.committed == 2 * chunk,
            "PPMd did not commit the two root state ranges");

    // A valid first symbol updates the model and needs a new text chunk.
    const IByteIn input{[](IByteInPtr) -> Byte { return 0; }};
    model.rc.dec.Stream = &input;
    require(Ppmd7a_RangeDec_Init(&model.rc.dec), "PPMd test range did not initialize");
    require(Ppmd7a_DecodeSymbol(&model) == PPMD7_SYM_ERROR && model.CommitFailed && job.denied,
            "PPMd did not propagate a denied growth allocation");
    Ppmd7_Free(&model, &g_BigAlloc);
    require(!job.committed, "PPMd did not refund its partial commitment");
    manager.end(job);
    manager.stop();
}

void simultaneous_scaled_machine_budgets() {
    // 1:256 scale models 8/16/32 GiB with 2/16/128 CPU credits. This
    // exercises simultaneous commitments against one budget while committing
    // at most 112 MiB on the development machine, without touching its RAM.
    for (const auto gib : {8, 16, 32}) {
        const auto total = static_cast<std::uint64_t>(gib) * 4 * MiB;
        const auto reserve = NativeMemoryManager::default_reserve_bytes(gib == 8 ? 2 : gib == 16 ? 16 : 128) / 256;
        const auto budget = total - reserve;
        std::vector<std::unique_ptr<NativeMemoryJob>> jobs;
        NativeMemoryManager manager(reserve, {}, [&] {
            std::int64_t room = budget;
            for (const auto &job : jobs) room -= job->committed;
            return room;
        });
        for (int i = 0; i < 8; ++i) jobs.push_back(std::make_unique<NativeMemoryJob>(manager));
        for (const auto &job : jobs) manager.begin(*job);
        std::vector<std::future<void *>> allocations;
        for (const auto &job : jobs) allocations.push_back(std::async(std::launch::async,
            [&, job = job.get()] { return manager.allocate(*job, 16 * MiB); }));
        std::size_t granted = 0;
        std::vector<void *> pointers;
        for (auto &allocation : allocations) { auto *p = ready(allocation); pointers.push_back(p); if (p) ++granted; }
        require(granted == budget / (16 * MiB), "concurrent allocation exceeded or underused the reserved budget");
        for (auto *p : pointers) sunpack_memory_free(p);
        for (const auto &job : jobs) manager.end(*job);
        manager.stop();
    }
}

void batched_waiter_admission() {
    std::atomic<std::int64_t> capacity{0};
    NativeMemoryManager manager(0, {}, [&] { return capacity.load(); });
    NativeMemoryJob first(manager), second(manager);
    first.required = second.required = 24 * MiB;
    std::atomic<bool> cancel{false};
    std::promise<bool> first_paused, second_paused, first_admitted, second_admitted;
    auto first_wait = first_paused.get_future(), second_wait = second_paused.get_future();
    auto first_result = first_admitted.get_future(), second_result = second_admitted.get_future();
    manager.park(first, cancel, [&](bool value) { first_admitted.set_value(value); },
        [&](bool pause, const auto &, auto) { if (pause) first_paused.set_value(true); });
    manager.park(second, cancel, [&](bool value) { second_admitted.set_value(value); },
        [&](bool pause, const auto &, auto) { if (pause) second_paused.set_value(true); });
    require(ready(first_wait) && ready(second_wait), "both replay requests must be waiting");

    // Restore just enough room for a later small decoder and its workspace.
    // The two older dictionaries must neither block it nor consume its grant.
    NativeMemoryJob light(manager);
    light.required = 4 * MiB;
    std::promise<bool> small_admitted;
    auto small_result = small_admitted.get_future();
    capacity = 20 * MiB;
    manager.park(light, cancel, [&](bool value) { small_admitted.set_value(value); });
    require(ready(small_result) && first_result.wait_for(0s) == std::future_status::timeout &&
            second_result.wait_for(0s) == std::future_status::timeout,
            "a small request must progress while both larger dictionaries remain parked");
    manager.end(light);

    capacity = 40 * MiB;
    manager.changed();
    require(ready(first_result), "available capacity must admit the first waiter");
    manager.stop();
    require(!ready(second_result), "the first reservation must leave the second waiter parked until shutdown");
    manager.end(first);
}

void recovery_margin() {
    std::atomic<std::int64_t> capacity{32 * MiB};
    NativeMemoryJob *active = nullptr;
    NativeMemoryManager manager(16 * MiB, {}, [&] {
        return capacity.load() - static_cast<std::int64_t>(active ? active->committed : 0);
    });
    NativeMemoryJob replay(manager), peer(manager);
    active = &replay;
    replay.required = 32 * MiB;
    std::atomic<bool> cancel{false};
    std::promise<bool> admitted, withdrawn;
    auto admission = admitted.get_future(), withdrawal = withdrawn.get_future();
    manager.park(replay, cancel, [&](bool value) { admitted.set_value(value); });
    require(ready(admission), "tight budget should fund one replay");

    capacity = 28 * MiB;
    manager.changed();
    manager.begin(peer);
    require(!manager.allocate(peer, 4 * MiB, true), "new work spent the replay margin");
    manager.end(peer);
    manager.begin(replay);
    manager.set_wake(replay, [&] { withdrawn.set_value(true); });
    require(!manager.allocate(replay, 4 * MiB, true), "optional workspace spent the replay margin");
    auto *dictionary = manager.allocate(replay, 32 * MiB);
    require(dictionary, "small workspace growth invalidated a funded replay");
    require(withdrawal.wait_for(300ms) == std::future_status::timeout,
        "a temporary deficit inside the recovery margin withdrew a live dictionary");

    capacity = 12 * MiB;
    manager.changed();
    require(ready(withdrawal) && replay.revoked, "pressure beyond the margin must still revoke");
    sunpack_memory_free(dictionary);
    manager.end(replay);
    manager.stop();
}

// Codec tests cannot distinguish a required dictionary from an earlier,
// optional parallel buffer. This single scenario covers both restart gates
// and the no-growth/no-spin invariant, without loading a large real archive.
void restart_working_set() {
    std::atomic<std::int64_t> capacity{128 * MiB};
    NativeMemoryJob *active = nullptr;
    NativeMemoryManager manager(0, {}, [&] {
        return capacity.load() - static_cast<std::int64_t>(active ? active->committed : 0);
    });
    NativeMemoryJob job(manager);
    active = &job;
    manager.begin(job);
    auto *unaligned = manager.allocate(job, 4 * MiB + 1);
    require(unaligned && job.committed == 4 * MiB + 4096, "sub-page tail escaped commitment accounting");
    require(!manager.allocate(job, SIZE_MAX), "oversized request wrapped the admission budget");
    sunpack_memory_free(unaligned);
    manager.end(job);
    manager.begin(job);
    auto *dictionary = manager.allocate(job, 24 * MiB);
    auto *parallel = manager.allocate(job, 64 * MiB, true);
    require(dictionary && parallel, "initial parallel workspace unavailable");
    sunpack_memory_free(parallel);
    capacity = 25 * MiB;
    manager.changed();
    require(!manager.allocate(job, 32 * MiB), "required allocation should be denied");
    manager.retry(job);
    sunpack_memory_free(dictionary);
    manager.end(job);
    std::atomic<bool> cancel{false};
    std::promise<bool> paused, resume;
    auto waiting = paused.get_future();
    auto resumed = resume.get_future();
    manager.park(job, cancel, [&](bool value) { resume.set_value(value); },
        [&](bool pause, const auto &, auto) { if (pause) paused.set_value(true); });
    require(ready(waiting), "denied dictionary did not enter memory wait");
    capacity = 30 * MiB; manager.changed();
    require(resumed.wait_for(300ms) == std::future_status::timeout,
        "real growth below the denied 32 MiB allocation must not cause a retry");
    capacity = 64 * MiB; manager.changed();
    require(resumed.wait_for(5s) == std::future_status::ready,
        "optional historical peak blocked the required 56 MiB workspace");
    require(resumed.get(), "restart canceled unexpectedly");
    manager.begin(job);
    dictionary = manager.allocate(job, 24 * MiB);
    auto *required = manager.allocate(job, 32 * MiB);
    require(dictionary && required, "replay lost the earlier dictionary's required commitment");
    sunpack_memory_free(required);
    // A governor withdrawal has no failed allocation to classify. Growth
    // below its observed peak must permit one budgeted lower-memory attempt.
    std::promise<bool> withdrawn;
    auto withdrawal = withdrawn.get_future();
    manager.set_wake(job, [&] { withdrawn.set_value(true); });
    capacity = 16 * MiB;
    manager.changed();
    require(ready(withdrawal) && job.revoked, "external contraction did not withdraw the task");
    require(job.required == 56 * MiB, "early replay withdrawal forgot the observed required workspace");
    sunpack_memory_free(dictionary);
    manager.end(job);
    std::promise<bool> probe;
    auto probed = probe.get_future();
    manager.park(job, cancel, [&](bool value) { probe.set_value(value); });
    require(probed.wait_for(300ms) == std::future_status::timeout, "withdrawal restarted without external growth");
    capacity = 20 * MiB; manager.changed();
    require(probed.wait_for(5s) == std::future_status::ready,
        "external growth below the old peak did not permit a bounded retry");
    require(probed.get(), "growth probe canceled unexpectedly");
    manager.begin(job);
    dictionary = manager.allocate(job, 16 * MiB);
    require(dictionary, "lower-memory execution could not consume its admission");
    sunpack_memory_free(dictionary);
    manager.end(job);
    manager.stop();
}

void sparse_replay(const std::filesystem::path &directory) {
    ReplayFile receipt;
    receipt.path = (directory / L"holes.bin").native();
    receipt.created = true;
    receipt.written.add(128 * 1024, 192 * 1024); // out-of-order success
    receipt.written.add(0, 64 * 1024);
    std::vector<unsigned char> expected(256 * 1024), initial(expected.size(), 0xCC);
    for (std::size_t i = 0; i < expected.size(); ++i) expected[i] = static_cast<unsigned char>(i * 17 + i / 997);
    for (std::size_t i = 0; i < initial.size(); ++i) if (receipt.written.next(i, 1).first) initial[i] = expected[i];
    { std::ofstream out(receipt.path, std::ios::binary); out.write(reinterpret_cast<const char *>(initial.data()), initial.size()); }
    auto writer = std::make_shared<AsyncFileWriter>();
    writer->set_max_write_chunk_for_test(4093);
    auto job = writer->make_job();
    auto file = writer->make_file(job, receipt.path, 0, {}, &receipt);
    {
        CMyComPtr<ISequentialOutStream> stream(new AsyncFileOutStream(writer, file));
        for (std::size_t offset = 0; offset < expected.size();) {
            const auto count = static_cast<UInt32>((std::min)(std::size_t{31991}, expected.size() - offset));
            UInt32 done = 0;
            require(stream->Write(expected.data() + offset, count, &done) == S_OK && done == count, "replay write failed");
            offset += done;
        }
        writer->record_operation_result(file, 0);
    }
    require(writer->finish_job(job) == S_OK, "replay completion failed");
    const auto settled = writer->try_take_completed_snapshot(*file);
    require(settled.closed && settled.written_bytes == expected.size(),
        "settled replay file could not be released before the rest of extraction finishes");
    std::ifstream input(receipt.path, std::ios::binary);
    const std::vector<unsigned char> actual((std::istreambuf_iterator<char>(input)), {});
    require(actual == expected, "replayed holes have incorrect data or offsets");
    require(writer->snapshot_meters().written_bytes == 128 * 1024, "confirmed ranges were written twice");
    require(receipt.complete && receipt.written.bytes() == expected.size(), "replay receipt lost a completed interval");
}

void replay_trims_already_written_tail(const std::filesystem::path &directory) {
    // Model a withdrawn attempt after its padded data write and before its EOF
    // update. Every decoded byte is confirmed, so replay only needs to close.
    std::vector<unsigned char> expected(4099);
    for (std::size_t index = 0; index < expected.size(); ++index) {
        expected[index] = static_cast<unsigned char>(1 + index % 251);
    }
    auto padded = expected;
    padded.resize(8192, 0xCC);
    ExtractionReplay replay;
    auto &receipt = replay.files[0];
    receipt.path = (directory / L"padded-replay.bin").native();
    receipt.created = true;
    receipt.written.add(0, expected.size());
    receipt.padded_eof = expected.size();
    {
        std::ofstream output(receipt.path, std::ios::binary);
        output.write(reinterpret_cast<const char *>(padded.data()), padded.size());
        require(static_cast<bool>(output), "creating the padded replay fixture failed");
    }

    auto writer = std::make_shared<AsyncFileWriter>();
    const auto job = writer->make_job();
    const auto file = writer->make_file(job, receipt.path, 0, {}, &receipt);
    {
        CMyComPtr<ISequentialOutStream> stream(new AsyncFileOutStream(writer, file));
        const auto size = static_cast<UInt32>(expected.size());
        UInt32 done = 1;
        require(stream->Write(nullptr, size, &done) == E_POINTER && done == 0,
            "replay accepted an invalid buffer for confirmed bytes");
        require(stream->Write(expected.data(), size, &done) == S_OK && done == size, "tail replay rejected confirmed bytes");
        writer->record_operation_result(file, 0);
    }
    require(writer->finish_job(job) == S_OK, "tail replay could not finalize EOF");
    AsyncFileWriter::save_file_receipt(*file, receipt);
    require(writer->snapshot_meters().written_bytes == 0, "tail replay rewrote confirmed bytes");
    require(receipt.complete && receipt.written.bytes() == expected.size() && receipt.padded_eof == 0,
        "tail replay published an incomplete receipt");

    std::ifstream input(receipt.path, std::ios::binary);
    const std::vector<unsigned char> actual((std::istreambuf_iterator<char>(input)), {});
    require(actual == expected, "tail replay changed payload or kept padding at EOF");
}

void disk_and_memory(const std::filesystem::path &directory, bool memory_first) {
    std::atomic<std::int64_t> capacity{64 * MiB};
    NativeMemoryJob *active = nullptr;
    NativeMemoryManager manager(0, {}, [&] { return capacity.load() - static_cast<std::int64_t>(active ? active->committed : 0); });
    NativeMemoryJob memory(manager);
    active = &memory;
    std::promise<bool> full;
    auto blocked = full.get_future();
    std::atomic<bool> reported{false};
    auto gate = std::make_shared<VolumeSpaceGate>("memory-disk", [&](const auto &event) {
        if (event.kind == VolumeSpaceTransition::Kind::Blocked && !reported.exchange(true)) full.set_value(true);
    });
    auto writer = std::make_shared<AsyncFileWriter>(gate);
    gate->register_job("combined");
    writer->set_write_fault_for_test(ERROR_DISK_FULL, 1000, 1);
    manager.begin(memory);
    manager.set_wake(memory, [writer] { writer->wake_waiters(); });
    void *dictionary = manager.allocate(memory, 16 * MiB);
    require(dictionary, "test dictionary was not admitted");
    ExtractionReplay replay;
    auto &receipt = replay.files[0];
    receipt.path = (directory / (memory_first ? L"memory-first.bin" : L"disk-first.bin")).native();
    // Exceed the two-buffer producer window and leave an unaligned tail.
    // Both attempts must decode the same data, including the confirmed range.
    std::vector<unsigned char> payload(4 * MiB + 137);
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<unsigned char>(i * 13 + i / 509);
    const auto size = static_cast<UInt32>(payload.size());
    NativeCpuBudget cpu(2);
    require(cpu.try_acquire_base(), "base credit unavailable");
    auto decode = std::async(std::launch::async, [&] {
        NativeCpuJobContext credits(cpu, {});
        require(credits.acquire_extra(1) == 1, "decoder credit unavailable");
        const auto job = writer->make_job(2 * MiB, memory.cancel);
        auto file = writer->make_file(job, receipt.path, 0, {}, &receipt);
        UInt32 done = 0;
        require(writer->write(file, payload.data(), size, &done) == E_ABORT && done < size,
                "memory withdrawal must interrupt the backpressured producer");
        writer->close_file(file);
        const auto result = writer->finish_job(job);
        AsyncFileWriter::save_file_receipt(*file, receipt);
        return result;
    });
    require(ready(blocked), "disk wait was not established");
    capacity = 8 * MiB; manager.changed();
    require(ready(decode) == E_ABORT, "memory revoke did not break the disk wait");
    sunpack_memory_free(dictionary);
    cpu.release(1);
    manager.end(memory);
    require(cpu.reserved_credits() == 0, "a memory waiter retained CPU credits");
    const auto interrupted = writer->snapshot_meters();
    require(!interrupted.pending_bytes && interrupted.written_bytes == MiB &&
            receipt.written.bytes() == MiB && !receipt.complete,
            "withdrawal must release pending buffers and retain only the confirmed block");
    // One outstanding space failure enters the existing probe path. Normal
    // successful IO deliberately bypasses gate bookkeeping altogether.
    writer->set_write_fault_for_test(ERROR_DISK_FULL, 1);
    if (memory_first) { capacity = 64 * MiB; manager.changed(); }
    std::atomic<bool> cancel{false};
    std::promise<bool> paused, resume;
    auto waiting = paused.get_future(), available = resume.get_future();
    manager.park(memory, cancel, [&](bool value) { resume.set_value(value); },
        [&](bool pause, const auto &, auto) { if (pause) paused.set_value(true); });
    if (!memory_first) {
        require(ready(waiting), "disk-first case never entered memory wait");
        require(gate->poll(64 * MiB), "disk recovery did not issue the probe");
        require(available.wait_for(0s) == std::future_status::timeout && !cpu.reserved_credits(),
                "disk recovery revived a memory waiter prematurely");
        capacity = 64 * MiB; manager.changed();
    }
    require(ready(available), "memory did not recover");
    manager.begin(memory);
    manager.set_wake(memory, [writer] { writer->wake_waiters(); });
    // A probe issued while memory was scarce must survive until replay.
    if (memory_first) require(gate->poll(64 * MiB), "memory recovery lost the disk wait");
    {
        auto job = writer->make_job(0, memory.cancel);
        auto file = writer->make_file(job, receipt.path, 0, {}, &receipt);
        CMyComPtr<ISequentialOutStream> stream(new AsyncFileOutStream(writer, file));
        UInt32 done = 0;
        require(stream->Write(payload.data(), size, &done) == S_OK && done == size, "combined replay failed");
        writer->record_operation_result(file, 0);
        stream.Release();
        require(writer->finish_job(job) == S_OK, "recovered resources did not finish output");
        AsyncFileWriter::save_file_receipt(*file, receipt);
    }
    require(!gate->blocked() && receipt.complete && receipt.written.bytes() == size &&
            writer->snapshot_meters().written_bytes == size, "combined replay rewrote or lost a confirmed range");
    std::ifstream input(receipt.path, std::ios::binary);
    std::vector<unsigned char> actual(size);
    require(input.read(reinterpret_cast<char *>(actual.data()), size) && input.peek() == EOF && actual == payload,
            "combined replay delivered different bytes or a padded tail");
    gate->unregister_job("combined");
    manager.end(memory);
    manager.stop();
}

void bzip2_optional_workspace() {
    std::vector<Byte> payload(2 * MiB);
    UInt32 state = 1;
    for (auto &byte : payload) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        byte = static_cast<Byte>(state);
    }
    CBufInStream input;
    input.Init(payload.data(), payload.size());
    CDynBufSeqOutStream packed;
    NCompress::NBZip2::CEncoder encoder;
    require(static_cast<ICompressCoder &>(encoder).Code(&input, &packed, nullptr, nullptr, nullptr) == S_OK,
            "BZip2 fixture compression failed");

    std::atomic<NativeMemoryJob *> active{nullptr};
    NativeMemoryManager manager(0, {}, [&] {
        const auto *job = active.load();
        return static_cast<std::int64_t>(6 * MiB) -
               static_cast<std::int64_t>(job ? job->committed : 0);
    });
    NativeMemoryJob memory(manager);
    active = &memory;
    NativeCpuBudget budget(4);
    require(budget.try_acquire_base(), "BZip2 base CPU credit unavailable");
    NativeCpuJobContext cpu(budget, {});
    manager.begin(memory);
    {
        NativeMemoryScope memory_scope(&memory);
        NativeCpuContextScope cpu_scope(&cpu);
        NCompress::NBZip2::CDecoder decoder;
        decoder.Base.DecodeAllStreams = true;
        std::vector<Byte> output(payload.size());
        CBufPtrSeqOutStream sink;
        sink.Init(output.data(), output.size());
        input.Init(packed.GetBuffer(), packed.GetSize());
        require(static_cast<ICompressCoder &>(decoder).Code(&input, &sink, nullptr, nullptr, nullptr) == S_OK &&
                sink.GetPos() == payload.size() && output == payload,
                "BZip2 must finish with correct output when only its base workspace fits");
        require(cpu.snapshot().peak_extra_credits != 0 && !memory.denied && !memory.revoked &&
                    budget.reserved_credits() == 1,
                "BZip2 did not return optional credits after a workspace denial");
    }
    budget.release(1);
    manager.end(memory);
    require(!memory.committed, "BZip2 leaked its workspace after pressure");
    manager.stop();
}

int main() {
    auto directory = std::filesystem::temp_directory_path() / (L"sunpack-memory-" + std::to_wstring(GetCurrentProcessId()));
    std::filesystem::create_directories(directory);
    admission_and_recovery();
    rar_ppmd_growth_under_pressure();
    simultaneous_scaled_machine_budgets();
    batched_waiter_admission();
    recovery_margin();
    restart_working_set();
    bzip2_optional_workspace();
    sparse_replay(directory);
    replay_trims_already_written_tail(directory);
    disk_and_memory(directory, true);
    disk_and_memory(directory, false);
    std::filesystem::remove_all(directory);
    std::cout << "memory admission, sparse replay and combined pressure passed\n";
}
