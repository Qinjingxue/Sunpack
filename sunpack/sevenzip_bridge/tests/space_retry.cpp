// writer 重试 + 记账不变量单测（注入式失败）。
//
// C++ 单测无法制造真实的 ERROR_DISK_FULL，因此用注入式失败替换掉真实系统调用，
// 其余代码路径（重试骨架、gate 状态机、probe 结算、记账收尾）全部是真实的。

#include "internal/sevenzip_async_output.hpp"
#include "internal/sevenzip_callbacks.hpp"
#include "internal/sevenzip_space_directory.hpp"
#include "internal/sevenzip_volume_registry.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using sunpack::sevenzip::AsyncFileWriter;
using sunpack::sevenzip::AsyncWriterConfig;
using sunpack::sevenzip::ExtractOutputTrace;
using sunpack::sevenzip::ExtractProgressCallback;
using sunpack::sevenzip::ExtractToDiskCallback;
using sunpack::sevenzip::ProbeLease;
using sunpack::sevenzip::SpaceJobRegistration;
using sunpack::sevenzip::TerminalPredicate;
using sunpack::sevenzip::VolumeSpaceGate;
using sunpack::sevenzip::VolumeSpacePhase;
using sunpack::sevenzip::VolumeSpaceTransition;
using sunpack::sevenzip::VolumeSpaceGatePtr;
using sunpack::sevenzip::VolumeWriterRegistry;

using namespace std::chrono_literals;

std::atomic<int> g_failures{0};

bool check(bool condition, const std::string &what) {
    if (!condition) {
        std::cerr << "FAIL: " << what << "\n";
        g_failures.fetch_add(1);
    }
    return condition;
}

constexpr std::size_t kMib = 1U << 20;

std::filesystem::path make_test_directory() {
    const auto directory = std::filesystem::temp_directory_path() /
        (L"sunpack-space-retry-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
         std::to_wstring(GetTickCount64()));
    std::filesystem::create_directories(directory);
    return directory;
}

bool wait_until(const std::function<bool()> &predicate, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(2ms);
    }
    return predicate();
}

struct SinkLog {
    void record(const VolumeSpaceTransition &transition) {
        std::lock_guard<std::mutex> lock(mutex);
        transitions.push_back(transition);
    }
    std::size_t count(VolumeSpaceTransition::Kind kind) const {
        std::lock_guard<std::mutex> lock(mutex);
        return static_cast<std::size_t>(std::count_if(
            transitions.begin(), transitions.end(),
            [kind](const VolumeSpaceTransition &item) { return item.kind == kind; }));
    }
    std::size_t total() const {
        std::lock_guard<std::mutex> lock(mutex);
        return transitions.size();
    }

    mutable std::mutex mutex;
    std::vector<VolumeSpaceTransition> transitions;

    std::vector<VolumeSpaceTransition> snapshot() const {
        std::lock_guard<std::mutex> lock(mutex);
        return transitions;
    }
};

// 测试使用人工正数空间样本，不依赖宿主机磁盘容量。
// 生产环境由 monitor 成功查询真实可用空间后调用 gate.poll()。
bool release_permit(const std::shared_ptr<VolumeSpaceGate> &gate) {
    return gate->poll(1);
}
std::vector<unsigned char> make_payload(std::size_t size) {
    std::vector<unsigned char> payload(size);
    for (std::size_t index = 0; index < size; ++index) {
        payload[index] = static_cast<unsigned char>((index * 131U + index / 509U) & 0xFFU);
    }
    return payload;
}

struct Harness {
    explicit Harness(const std::filesystem::path &query_root,
                     std::size_t threads = 1,
                     std::size_t buffers = 8,
                     bool write_through = false) {
        config.threads_per_volume = threads;
        config.buffer_count = buffers;
        config.write_through = write_through;
        // 先取一份本地 sink：C++17 的 lambda 捕获列表不能直接命名非静态数据成员。
        const auto sink = log;
        gate = std::make_shared<VolumeSpaceGate>(
            "volume:retry", query_root.wstring(),
            [sink](const VolumeSpaceTransition &transition) { sink->record(transition); });
        writer = std::make_unique<AsyncFileWriter>(gate, config);
    }

    bool release_probe_and_wait_ready(std::chrono::milliseconds timeout = 5s) {
        // 模拟一次成功的正数空间采样，授权唯一 probe。
        const bool issued = release_permit(gate);
        const bool ready =
            wait_until([this] { return gate->phase() == VolumeSpacePhase::Ready; }, timeout);
        if (!issued || !ready) {
            const auto metrics = writer->snapshot_meters();
            auto sample = gate->space_sample();
            sample.read();
            std::cerr << "  [diag] queried=" << (sample.error == 0) << " poll_issued=" << issued
                      << " phase=" << static_cast<int>(gate->phase())
                      << " free_now=" << sample.available
                      << " episode=" << gate->episode_id()
                      << " waiters=" << gate->waiter_count()
                      << " query_root_resolved=" << gate->query_root_resolved()
                      << " | accepted=" << metrics.accepted_bytes
                      << " written=" << metrics.written_bytes
                      << " discarded=" << metrics.discarded_bytes
                      << " pending=" << metrics.pending_bytes << "\n";
        }
        return issued && ready;
    }

    // 恢复失败时先取消，否则 finish_job 会一直等卷恢复和文件关闭。
    // （暂停期间 buffer 一直由 writer 线程持有 —— 这是设计要求的语义）。
    void cancel_and_finish(const AsyncFileWriter::JobStatePtr &job) {
        writer->cancel_job(job);
        writer->finish_job(job);
    }

    AsyncWriterConfig config;
    std::shared_ptr<SinkLog> log = std::make_shared<SinkLog>();
    std::shared_ptr<VolumeSpaceGate> gate;
    std::unique_ptr<AsyncFileWriter> writer;
};

std::vector<unsigned char> read_file(const std::filesystem::path &path) {
    std::ifstream input(path, std::ios::binary);
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(input)),
                                      std::istreambuf_iterator<char>());
}

// R-1/R-2/R-3/R-5/R-6/R-20：一次完整的"满盘 → 暂停 → 恢复 → 数据完整"循环
void r1_to_r6_and_r20_pause_and_resume(const std::filesystem::path &directory) {
    Harness harness(directory, 2, 8);
    auto &writer = *harness.writer;

    // 统计 CreateFileW 调用次数（"同 handle 续写"的回归防线）。
    std::atomic<int> open_calls{0};
    writer.set_open_probe_for_test([&open_calls](const std::wstring &) { open_calls.fetch_add(1); });

    constexpr std::size_t kPayload = 4 * kMib;
    const auto payload = make_payload(kPayload);
    const auto path = directory / L"r1-resume.bin";

    // 在第 3 次 WriteFile 上注入一次空间失败（前两次成功 → 覆盖多 buffer 场景）。
    writer.set_write_fault_for_test(ERROR_DISK_FULL, 1, 2);

    // A four-block window keeps the third I/O reachable even before close.
    const auto job = writer.make_job(kPayload);
    const auto file = writer.make_file(job, path.wstring(), 0);

    std::uint32_t processed = 0;
    check(writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                       &processed) == S_OK &&
              processed == payload.size(),
          "R-1: 生产者写入必须全部被接受");

    check(wait_until([&] { return harness.gate->blocked(); }, 5s),
          "R-1: 空间错误必须让卷进入暂停（而不是 job 永久失败）");
    // 事件是在 gate 锁释放之后才回调 sink 的（锁序要求）：断言事件计数前必须再等一下。
    check(wait_until([&] { return harness.log->count(VolumeSpaceTransition::Kind::Blocked) >= 1; },
                     5s),
          "R-1: space_blocked 必须在暂停后送达");

    // R-1 空间错误不置位 failed
    const auto paused_file = writer.take_file_snapshot(file);
    check(paused_file.hresult == S_OK, "R-1: 暂停期间 file->hresult 必须仍是 S_OK");
    // R-2 空间错误不置位 job error
    check(writer.current_error(job) == S_OK, "R-2: 暂停期间 job 必须没有错误");
    // R-3 记账不变量（暂停期间）
    const auto paused = writer.snapshot_meters();
    check(paused.discarded_bytes == 0, "R-3: 暂停期间 discarded 必须为 0");
    check(paused.accepted_bytes == paused.written_bytes + paused.discarded_bytes +
                                        paused.pending_bytes,
          "R-3: 暂停期间必须保持 accepted == written + discarded + pending");
    check(harness.log->count(VolumeSpaceTransition::Kind::Blocked) == 1,
          "R-3: 必须只开启一个 episode");
    check(harness.log->count(VolumeSpaceTransition::Kind::Resumed) == 0,
          "R-3: 暂停期间不得出现 space_resumed");

    // 释放空间 → 发放 probe 许可 → 真实重试成功
    const bool resumed = harness.release_probe_and_wait_ready();
    check(resumed, "R-5: probe 成功后卷必须回到 Ready");
    if (!resumed) {
        harness.cancel_and_finish(job);
        return;
    }
    // 关闭文件（真实调用方在解压结束时一定会做这一步）。
    writer.record_operation_result(file, 0);
    writer.close_file(file);
    check(writer.finish_job(job) == S_OK, "R-5: 恢复后 job 必须成功完成");

    // R-5 恢复后数据完整
    const auto metrics = writer.snapshot_meters();
    check(metrics.written_bytes == kPayload, "R-5: written 必须等于 payload 大小");
    check(metrics.accepted_bytes == kPayload, "R-5: accepted 必须等于 payload 大小");
    check(metrics.discarded_bytes == 0, "R-5: 成功路径不得产生 discarded");
    check(metrics.pending_bytes == 0, "R-5: drain 后 pending 必须归零");
    check(metrics.completed_files == 1 && metrics.completed_jobs == 1,
          "R-5: 完成计数必须各为 1");

    // R-6 offset 不重复不丢失 —— 用逐字节内容比对（同时覆盖重叠写与丢数据）
    const auto actual = read_file(path);
    if (actual.size() != payload.size()) {
        std::cerr << "  [diag] actual=" << actual.size() << " expected=" << payload.size() << "\n";
    }
    check(actual.size() == payload.size(), "R-6: 输出文件大小必须与 payload 一致");
    check(actual == payload, "R-6: 输出必须逐字节等于 payload（无重叠、无丢失）");

    // R-20 same-handle recovery
    check(open_calls.load() == 1,
          "R-20: 整个 FileState 生命周期内 CreateFileW 必须恰好调用一次（同 handle 续写）");
    check(harness.log->count(VolumeSpaceTransition::Kind::Resumed) == 1,
          "R-20: 恢复必须只产生一条 space_resumed");
}

// R-4 producer 反压成立
void r4_producer_backpressure(const std::filesystem::path &directory) {
    Harness harness(directory, 1, 8);
    auto &writer = *harness.writer;

    constexpr std::size_t kBudget = 2 * kMib;
    constexpr std::size_t kPayload = 16 * kMib;
    const auto payload = make_payload(kPayload);
    const auto path = directory / L"r4-backpressure.bin";

    // IOCP can submit other buffers while the first failed buffer is paused.
    // Model an actually full volume, not a one-shot fault on a writable disk.
    writer.set_write_fault_for_test(ERROR_DISK_FULL, 64);

    const auto job = writer.make_job(kBudget);
    const auto file = writer.make_file(job, path.wstring(), 0);

    std::atomic<bool> producer_returned{false};
    std::atomic<std::uint32_t> produced{0};
    std::thread producer([&] {
        std::uint32_t processed = 0;
        const HRESULT result =
            writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                         &processed);
        produced.store(processed);
        // 暂停期间要么阻塞在 write() 里，要么在恢复后完成；两条路径都不允许在
        // 暂停窗口内返回。
        (void)result;
        producer_returned.store(true);
    });

    check(wait_until([&] { return harness.gate->blocked(); }, 5s), "R-4: 必须进入暂停");
    std::this_thread::sleep_for(300ms);
    check(!producer_returned.load(),
          "R-4: 暂停期间预算用尽后 write() 必须阻塞（producer 反压成立）");
    const auto paused = writer.snapshot_meters();
    check(paused.pending_bytes > 0, "R-4: 暂停期间 pending 必须保持非零");

    writer.set_write_fault_for_test(ERROR_DISK_FULL, 0);
    check(harness.release_probe_and_wait_ready(), "R-4: 恢复后必须回到 Ready");
    producer.join();
    check(producer_returned.load(), "R-4: 恢复后 producer 必须被唤醒并返回");
    check(produced.load() == kPayload, "R-4: producer 必须写完全部 payload");
    writer.record_operation_result(file, 0);
    writer.close_file(file);
    check(writer.finish_job(job) == S_OK, "R-4: 恢复后 job 必须成功");
    const auto metrics = writer.snapshot_meters();
    check(metrics.written_bytes == kPayload && metrics.pending_bytes == 0,
          "R-4: 恢复后必须全部落盘且 pending 归零");
    check(read_file(path) == payload, "R-4: 数据必须逐字节完整");
}

// R-13 关停不被暂停卡住（含 wake_all_writers）
void r13_abort_then_finish(const std::filesystem::path &directory) {
    AsyncWriterConfig config;
    config.threads_per_volume = 1;
    config.buffer_count = 8;

    auto log = std::make_shared<SinkLog>();
    auto registry = std::make_shared<VolumeWriterRegistry>(
        config,
        [log](const VolumeSpaceTransition &transition) { log->record(transition); });

    const auto key = std::string("volume:r13");
    auto lease = registry->acquire(key);
    check(lease.valid(), "R-13: lease 必须有效");
    auto gate = lease.writer().space_gate();
    auto &writer = lease.writer();

    constexpr std::size_t kPayload = 2 * kMib;
    const auto payload = make_payload(kPayload);
    const auto path = directory / L"r13-abort.bin";
    writer.set_write_fault_for_test(ERROR_DISK_FULL, 1);

    auto cancel = std::make_shared<std::atomic<bool>>(false);
    const auto job = writer.make_job(4 * kMib, cancel);
    const auto file = writer.make_file(job, path.wstring(), 0);
    std::uint32_t processed = 0;
    writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()), &processed);
    check(wait_until([&] { return gate->blocked(); }, 5s), "R-13: 必须进入暂停");
    check(registry->blocked_volumes().empty(), "R-13: 无 affected job 的卷不应驱动空间采样");

    // abort 只是 wake_waiters() 的广播：不改变任何 gate 状态。
    const auto before = gate->episode_id();
    cancel->store(true);
    registry->wake_all_writers();
    check(job->first_error.load() == E_ABORT, "R-13: shutdown must publish a waiting job's cancellation");
    check(gate->blocked(), "R-13: abort 不得把 gate 伪造成 Ready");
    check(gate->episode_id() == before, "R-13: abort 不得改变 episode");

    const auto started = std::chrono::steady_clock::now();
    writer.finish();
    const auto elapsed = std::chrono::steady_clock::now() - started;
    check(elapsed < 1s, "R-13: abort + finish 组合必须在 1s 内完成关停");

    lease.reset();
    registry->shutdown();
}

// R-14 终态补记 discarded
void r14_terminal_records_discarded(const std::filesystem::path &directory) {
    Harness harness(directory, 1, 8);
    auto &writer = *harness.writer;

    // 两个 buffer：第 1 个完整落盘，第 2 个在暂停中被取消 → 恰好记 1 MiB。
    constexpr std::size_t kPayload = 2 * kMib;
    const auto payload = make_payload(kPayload);
    const auto path = directory / L"r14-terminal.bin";
    writer.set_write_fault_for_test(ERROR_DISK_FULL, 1, 1);

    const auto job = writer.make_job(4 * kMib);
    const auto file = writer.make_file(job, path.wstring(), 0);
    std::uint32_t processed = 0;
    check(writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                       &processed) == S_OK,
          "R-14: 写入必须被接受");
    check(wait_until([&] { return harness.gate->blocked(); }, 5s), "R-14: 必须进入暂停");

    const auto paused = writer.snapshot_meters();
    check(paused.written_bytes == kMib, "R-14: 第 1 个 buffer 必须已完整落盘");
    check(paused.discarded_bytes == 0, "R-14: 暂停期间 discarded 必须仍为 0");

    writer.cancel_job(job);
    check(writer.finish_job(job) != S_OK, "R-14: 取消后 job 必须失败");
    const auto metrics = writer.snapshot_meters();
    check(metrics.discarded_bytes == kMib,
          "R-14: 已 dequeue 的 buffer 剩余字节必须**恰好补记一次**（1 MiB）");
    check(metrics.pending_bytes == 0, "R-14: pending 必须归零");
    check(metrics.accepted_bytes == metrics.written_bytes + metrics.discarded_bytes,
          "R-14: 必须保持 accepted == written + discarded");
}

// R-15 事件注册/注销
void r15_space_job_registration(const std::filesystem::path &directory) {
    (void)directory;
    AsyncWriterConfig config;
    config.threads_per_volume = 1;
    config.buffer_count = 4;

    VolumeWriterRegistry registry(config, VolumeSpaceGate::ChangeSink{});

    auto lease = registry.acquire("volume:r15");
    auto gate = lease.writer().space_gate();
    check(static_cast<bool>(gate), "R-15: 必须有 gate");

    {
        // 声明在 lease 之后 ⇒ 先于 lease 析构。
        SpaceJobRegistration registration(lease, "J");
        {
            SpaceJobRegistration duplicate(lease, "J");
        }
        const auto ids = gate->affected_job_ids();
        check(ids.size() == 1 && ids.front() == "J",
              "R-15: duplicate guard must leave the original registration active");
        check(registry.blocked_volumes().empty(), "R-15: Ready volumes do not need space sampling");
    }
    check(gate->affected_job_ids().empty(), "R-15: guard 析构后必须注销");

    // 空 job_id 不注册。
    {
        SpaceJobRegistration registration(lease, "");
        check(gate->affected_job_ids().empty(), "R-15: 空 job_id 不得注册");
    }
    lease.reset();
    registry.shutdown();
}

// R-16 writer 回收不毒死 gate
void r16_reaped_writer_does_not_poison_gate(const std::filesystem::path &directory) {
    AsyncWriterConfig config;
    config.threads_per_volume = 1;
    config.buffer_count = 4;

    config.idle_timeout = 50ms;
    auto registry = std::make_shared<VolumeWriterRegistry>(
        config, VolumeSpaceGate::ChangeSink{});

    const auto key = std::string("volume:r16");
    VolumeSpaceGatePtr first_gate;
    std::weak_ptr<AsyncFileWriter> first_writer;
    {
        auto lease = registry->acquire(key);
        first_gate = lease.writer().space_gate();
        first_writer = lease.writer_pointer();
        auto &writer = lease.writer();
        auto gate = first_gate;
        check(static_cast<bool>(gate), "R-16: 必须有 gate");

        constexpr std::size_t kPayload = 1 * kMib;
        const auto payload = make_payload(kPayload);
        const auto path = directory / L"r16-first.bin";
        writer.set_write_fault_for_test(ERROR_DISK_FULL, 1);
        const auto job = writer.make_job(2 * kMib);
        const auto file = writer.make_file(job, path.wstring(), 0);
        std::uint32_t processed = 0;
        writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                     &processed);
        check(wait_until([&] { return gate->blocked(); }, 5s), "R-16: 第一次必须进入暂停");
        check(release_permit(gate), "R-16: 必须能发放许可");
        check(wait_until([&] { return gate->phase() == VolumeSpacePhase::Ready; }, 5s),
              "R-16: 第一次必须能恢复");
        writer.record_operation_result(file, 0);
        writer.close_file(file);
        check(writer.finish_job(job) == S_OK, "R-16: 第一次 job 必须成功");
    }

    // 让 facility 进入 idle 并被回收（卷的 gate 必须存活）。
    const auto deadline = registry->reap_idle({});
    check(deadline.has_value(), "R-16: 空闲 facility 必须安排回收");
    if (!deadline) return;
    registry->reap_idle(*deadline);
    check(first_writer.expired(), "R-16: 空闲 facility 必须被回收");
    check(registry->volume_count() == 1, "R-16: persistent 卷状态必须存活");

    // 重建 writer 后必须仍能正常等待与恢复。
    {
        auto lease = registry->acquire(key);
        check(lease.writer().space_gate() == first_gate,
              "R-16: 必须是同一个 gate");
        auto gate = lease.writer().space_gate();
        check(static_cast<bool>(gate), "R-16: gate 必须仍在");
        check(gate->phase() == VolumeSpacePhase::Ready,
              "R-16: 回收不得改变 gate 状态（没有 aborted_ 永久闩锁）");

        auto &writer = lease.writer();
        constexpr std::size_t kPayload = 1 * kMib;
        const auto payload = make_payload(kPayload);
        const auto path = directory / L"r16-second.bin";
        writer.set_write_fault_for_test(ERROR_DISK_FULL, 1);
        const auto job = writer.make_job(2 * kMib);
        const auto file = writer.make_file(job, path.wstring(), 0);
        std::uint32_t processed = 0;
        writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                     &processed);
        check(wait_until([&] { return gate->blocked(); }, 5s),
              "R-16: 回收后新 job 必须仍能进入暂停");
        const bool issued = release_permit(gate);
        const bool ready =
            wait_until([&] { return gate->phase() == VolumeSpacePhase::Ready; }, 5s);
        check(issued, "R-16: 回收后必须仍能发放许可");
        check(ready, "R-16: 回收后必须仍能恢复（gate 未被毒死）");
        if (!issued || !ready) {
            // 恢复失败时先取消，否则 finish_job 会一直等卷恢复和文件关闭。
            writer.cancel_job(job);
            writer.finish_job(job);
            return;
        }
        writer.record_operation_result(file, 0);
        writer.close_file(file);
        check(writer.finish_job(job) == S_OK, "R-16: 回收后 job 必须成功");
        check(read_file(path) == payload, "R-16: 回收后数据必须完整");
    }
    registry->shutdown();
}

// R-18 PermanentFailure 也补记 discarded
void r18_permanent_failure_records_discarded(const std::filesystem::path &directory) {
    Harness harness(directory, 1, 8);
    auto &writer = *harness.writer;

    constexpr std::size_t kPayload = 2 * kMib;
    const auto payload = make_payload(kPayload);
    const auto path = directory / L"r18-permanent.bin";
    // 非空间错误：第 2 次 WriteFile 以 ERROR_WRITE_FAULT 失败。
    writer.set_write_fault_for_test(ERROR_WRITE_FAULT, 1, 1);

    const auto job = writer.make_job(4 * kMib);
    const auto file = writer.make_file(job, path.wstring(), 0);
    std::uint32_t processed = 0;
    check(writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                       &processed) == S_OK,
          "R-18: 写入必须被接受");
    check(writer.finish_job(job) != S_OK, "R-18: 永久错误必须让 job 失败");

    const auto metrics = writer.snapshot_meters();
    check(metrics.written_bytes == kMib, "R-18: 第 1 个 buffer 必须落盘");
    check(metrics.discarded_bytes == kMib,
          "R-18: PermanentFailure 路径必须补记剩余字节（早期版本这里没人记账）");
    check(metrics.pending_bytes == 0, "R-18: pending 必须归零");
    check(metrics.accepted_bytes == metrics.written_bytes + metrics.discarded_bytes,
          "R-18: 必须保持记账不变量");
    const auto snapshot = writer.take_file_snapshot(file);
    check(snapshot.hresult == HRESULT_FROM_WIN32(ERROR_WRITE_FAULT),
          "R-18: file 必须记录永久错误");
    // 永久错误走 probe inconclusive：绝不产生 space_resumed。
    check(harness.log->count(VolumeSpaceTransition::Kind::Resumed) == 0,
          "R-18: 非空间错误绝不能伪造成 space_resumed");
}

// R-9 close 阶段空间错误（write_through 的 flush 走同一骨架）
void r9_flush_space_error(const std::filesystem::path &directory) {
    Harness harness(directory, 1, 8, /*write_through=*/true);
    auto &writer = *harness.writer;
    std::atomic<int> open_calls{0};
    writer.set_open_probe_for_test([&open_calls](const std::wstring &) { open_calls.fetch_add(1); });

    constexpr std::size_t kPayload = 1 * kMib;
    const auto payload = make_payload(kPayload);
    const auto path = directory / L"r9-flush.bin";

    // 数据写完后，FlushFileBuffers 以空间错误失败一次。
    writer.set_flush_fault_for_test(ERROR_DISK_FULL, 1);

    const auto job = writer.make_job(4 * kMib);
    const auto file = writer.make_file(job, path.wstring(), 0);
    std::uint32_t processed = 0;
    check(writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                       &processed) == S_OK,
          "R-9: 写入必须被接受");
    writer.record_operation_result(file, 0);
    writer.close_file(file);

    check(wait_until([&] { return harness.gate->blocked(); }, 5s),
          "R-9: flush 的空间错误必须让卷进入暂停");
    // 暂停期间 handle 必须仍然有效（同 handle 续写语义的一部分）。
    check(!writer.take_file_snapshot(file).closed, "R-9: 暂停期间文件不得被关闭");

    check(harness.release_probe_and_wait_ready(), "R-9: 恢复后必须回到 Ready");
    check(writer.finish_job(job) == S_OK, "R-9: 恢复后 job 必须完成");
    const auto snapshot = writer.take_file_snapshot(file);
    check(snapshot.closed, "R-9: 恢复后文件必须已关闭");
    check(snapshot.hresult == S_OK, "R-9: 恢复后文件不得是失败状态");
    check(open_calls.load() == 1, "R-9: flush 重试不得重新打开文件（同 handle）");
    check(writer.snapshot_meters().completed_files == 1, "R-9: 必须计入 completed_files");
    check(read_file(path) == payload, "R-9: 数据必须完整");
    check(harness.log->count(VolumeSpaceTransition::Kind::Resumed) == 1,
          "R-9: 恢复必须产生一条 space_resumed");
}

// R-10 目录创建重试 + memo 不投毒
void r10_directory_retry_and_memo(const std::filesystem::path &directory) {
    using sunpack::sevenzip::create_directories_with_space_gate;
    using sunpack::sevenzip::set_directory_failure_classifier_for_test;

    // ① 非空间类失败：必须原样透传真实错误码（不是 E_FAIL，也不是 PATH_NOT_FOUND）。
    const auto blocked_path = directory / L"r10-blocked-dir";
    {
        std::ofstream blocker(blocked_path, std::ios::binary);
        blocker << "blocker";
    }
    std::error_code reference;
    std::filesystem::create_directories(blocked_path, reference);
    check(static_cast<bool>(reference),
          "R-10: 前提 —— 目标位置上有一个普通文件时 create_directories 必须失败");

    auto log = std::make_shared<SinkLog>();
    auto gate = std::make_shared<VolumeSpaceGate>(
        "volume:r10", directory.wstring(),
        [log](const VolumeSpaceTransition &transition) { log->record(transition); });

    std::error_code helper_error;
    check(!create_directories_with_space_gate(
              blocked_path, *gate, TerminalPredicate{}, &helper_error),
          "R-10: 目录创建失败必须返回 false");
    check(helper_error == reference,
          "R-10: 必须透传原始的 std::error_code（旧代码 catch(...) 把它丢掉了）");
    check(helper_error.value() != ERROR_PATH_NOT_FOUND,
          "R-10: 透传的绝不能是被替换过的 PATH_NOT_FOUND");

    // ② 空间类失败 → 重试成功（注入判定器，用真实错误码驱动同一代码路径）。
    set_directory_failure_classifier_for_test(
        [](const std::error_code &error)
        {
            return error.value() == ERROR_ALREADY_EXISTS ||
                   sunpack::sevenzip::is_space_exhaustion_error(error);
        });

    std::error_code retry_error;
    std::atomic<bool> helper_ready{false};
    std::thread helper([&] {
        helper_ready.store(create_directories_with_space_gate(
            blocked_path, *gate, TerminalPredicate{}, &retry_error));
    });
    check(wait_until([&] { return gate->blocked(); }, 5s),
          "R-10: 空间类目录失败必须让卷进入暂停（而不是永久失败）");
    // 清掉障碍，模拟"空间被释放"。
    std::error_code remove_error;
    std::filesystem::remove(blocked_path, remove_error);
    check(release_permit(gate), "R-10: 必须能发放许可");
    helper.join();
    check(helper_ready.load(), "R-10: 重试必须成功");
    check(!retry_error, "R-10: 成功后不得留下错误码");
    check(std::filesystem::is_directory(blocked_path), "R-10: 目录必须真的被创建");
    set_directory_failure_classifier_for_test(nullptr);

    {
        ExtractOutputTrace trace;

        auto *callback_raw = new ExtractToDiskCallback(
            nullptr, L"", sunpack::sevenzip::win32_extended_path(directory.wstring()),
            ExtractProgressCallback{}, trace, 4, std::make_shared<AsyncFileWriter>());
        CMyComPtr<IArchiveExtractCallback> callback_owner(callback_raw);
        auto *callback = callback_raw;
        check(callback != nullptr, "R-10: callback 必须构造成功");

        const auto parent = directory / L"r10-memo-dir";
        const auto memo_path = (parent / L"nested" / L"leaf").wstring();
        {
            std::ofstream blocker(parent, std::ios::binary);
            blocker << "blocker";
        }
        int first_code = 0;
        check(!callback->ensure_directory_for_test(memo_path, &first_code),
              "R-10: 第一次创建必须失败（父目录位置被文件占用）");
        check(first_code == reference.value(), "R-10: 不能用叶路径缺失掩盖父级的建目录错误");

        std::error_code remove_error;
        std::filesystem::remove(parent, remove_error);

        int second_code = 0;
        const bool second = callback->ensure_directory_for_test(memo_path, &second_code);
        check(second, "R-10: 同一目录第二次调用必须**真正重试**并成功（memo 未被投毒）");
        check(second_code == 0, "R-10: 第二次成功不得留下错误码");
        check(std::filesystem::is_directory(memo_path),
              "R-10: 目录必须真的存在（旧代码会因 memo 投毒而永远不创建）");

        int third_code = 0;
        check(callback->ensure_directory_for_test(memo_path, &third_code),
              "R-10: 成功之后必须被 memo（幂等快路径）");
    }
}

void permanent_open_failure(const std::filesystem::path &directory) {
    AsyncWriterConfig config;
    config.threads_per_volume = 1;
    config.buffer_count = 4;

    AsyncFileWriter writer(config);

    std::atomic<int> open_calls{0};
    writer.set_open_probe_for_test(
        [&open_calls](const std::wstring &) { open_calls.fetch_add(1); });

    // 目标位置已存在一个文件 → CreateFileW(CREATE_NEW) 失败（真实的永久错误）。
    const auto path = directory / L"r11b-open.bin";
    {
        std::ofstream existing(path, std::ios::binary);
        existing << "existing";
    }
    const auto job = writer.make_job(2 * kMib);
    const auto file = writer.make_file(job, path.wstring(), 0);
    const unsigned char byte = 0xA5;
    std::uint32_t processed = 0;
    writer.write(file, &byte, 1, &processed);
    writer.record_operation_result(file, 0);
    writer.close_file(file);
    check(writer.finish_job(job) != S_OK, "R-11b: open 失败必须让 job 失败");

    const auto snapshot = writer.take_file_snapshot(file);
    check(snapshot.hresult != S_OK, "R-11b: 文件必须报告 open 失败");
    check(writer.current_error(job) != S_OK, "R-11b: open 失败必须置 job->first_error");
    check(open_calls.load() == 1,
          "R-11b: open 失败必须只尝试一次");
    const auto metrics = writer.snapshot_meters();
    check(metrics.accepted_bytes == metrics.written_bytes + metrics.discarded_bytes,
          "R-11b: 记账不变量必须保持");
    check(metrics.discarded_bytes == 1,
          "R-11b: 未写入的字节必须记入 discarded");
}

void output_root_errors(const std::filesystem::path &directory) {
    using sunpack::sevenzip::create_directories_with_space_gate;

    const auto blocked_path = directory / L"r11c-blocked-dir";
    {
        std::ofstream blocker(blocked_path, std::ios::binary);
        blocker << "blocker";
    }
    std::error_code reference;
    std::filesystem::create_directories(blocked_path, reference);

    const auto extraction = sunpack::sevenzip::extract_archive(
        {}, {}, {}, {}, {}, blocked_path.wstring(), {}, std::make_shared<AsyncFileWriter>());
    check(extraction.failure_stage == "output_prepare" &&
          extraction.hresult == HRESULT_FROM_WIN32(static_cast<DWORD>(reference.value())),
          "R-11c: root creation reports the original error in the extraction result");
    check(!std::filesystem::is_directory(blocked_path),
          "R-11c: 失败时不得创建出目录");

    // Terminal：有 gate 且谓词为真时必须放弃，且不能把 0 当成"成功"的错误码。
    auto terminal_gate = std::make_shared<VolumeSpaceGate>(
        "volume:r11c", directory.wstring(), VolumeSpaceGate::ChangeSink{});
    terminal_gate->report_space_failure(ERROR_DISK_FULL, {});
    const auto terminal_dir = directory / L"r11c-terminal-dir";
    std::error_code terminal_error;
    const bool terminal_ready = create_directories_with_space_gate(
        terminal_dir, *terminal_gate, [] { return true; }, &terminal_error);
    check(!terminal_ready, "R-11c: 谓词为真时必须放弃");
    check(terminal_error == std::error_code(ERROR_OPERATION_ABORTED, std::system_category()),
          "R-11c: Terminal 必须返回可直接转换为 HRESULT 的 Win32 取消码");
    check(!std::filesystem::exists(terminal_dir),
          "R-11c: Terminal 时绝不能真的去创建目录");
}

// R-21 open 空间错误可重试
void r21_open_space_error_is_retryable(const std::filesystem::path &directory) {
    Harness harness(directory, 1, 8);
    auto &writer = *harness.writer;

    // 注入分类器 + 真实错误码：把 ERROR_FILE_EXISTS(80) 谎报成空间类。
    // 目标位置上先放一个普通文件 → CreateFileW(CREATE_NEW) 必然失败。
    writer.set_failure_classifier_for_test(
        [](unsigned long error)
        {
            return error == ERROR_FILE_EXISTS ||
                   sunpack::sevenzip::is_space_exhaustion_error(error);
        });

    constexpr std::size_t kPayload = 1 * kMib;
    const auto payload = make_payload(kPayload);
    const auto path = directory / L"r21-open.bin";
    {
        std::ofstream blocker(path, std::ios::binary);
        blocker << "blocker";
    }

    const auto job = writer.make_job(2 * kMib);
    const auto file = writer.make_file(job, path.wstring(), 0);
    std::uint32_t processed = 0;
    check(writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                       &processed) == S_OK,
          "R-21: 写入必须被接受");

    check(wait_until([&] { return harness.gate->blocked(); }, 5s),
          "R-21: open 的空间类失败必须让卷进入暂停（而不是永久失败）");
    const auto paused = writer.take_file_snapshot(file);
    check(paused.hresult == S_OK, "R-21: 暂停期间 file 不得被标记失败");
    check(writer.current_error(job) == S_OK, "R-21: 暂停期间 job 不得被标记失败");
    check(harness.log->count(VolumeSpaceTransition::Kind::Blocked) >= 1,
          "R-21: 必须开启一个 episode");
    // gate 记录的必须是原始码（80），不是被替换过的 112。
    const auto transitions = harness.log->snapshot();
    check(!transitions.empty() && transitions.front().win32_error == ERROR_FILE_EXISTS,
          "R-21: 事件必须携带分类器看到的原始码（80，而不是 112）");

    // "空间被释放"：清掉障碍 → 许可 → 重试必须真正再调一次 CreateFileW 并成功。
    std::error_code remove_error;
    std::filesystem::remove(path, remove_error);
    check(harness.release_probe_and_wait_ready(), "R-21: 恢复后必须回到 Ready");
    writer.record_operation_result(file, 0);
    writer.close_file(file);
    check(writer.finish_job(job) == S_OK, "R-21: 恢复后 job 必须成功");
    check(read_file(path) == payload, "R-21: 数据必须完整");
}

// R-22: two jobs on one volume. A short write confirms one prefix before
// each full-disk episode. Neither job is closed or submitted again in between.
void r22_partial_write_then_space_failure(const std::filesystem::path &directory) {
    std::atomic<unsigned> failed_writes{0};
    Harness harness(directory, 1, 8);
    auto &writer = *harness.writer;
    constexpr std::size_t chunk = 256 * 1024;
    writer.set_max_write_chunk_for_test(chunk);
    writer.set_failure_classifier_for_test([&](DWORD error) {
        if (!sunpack::sevenzip::is_space_exhaustion_error(error)) return false;
        ++failed_writes;
        return true;
    });

    const std::vector<std::string> ids{"A", "B"};
    for (const auto &id : ids) harness.gate->register_job(id);
    const auto a = writer.make_job(2 * kMib), b = writer.make_job(2 * kMib);
    const auto path_a = directory / L"r22-a.bin", path_b = directory / L"r22-b.bin";
    const auto fa = writer.make_file(a, path_a.wstring(), 0);
    const auto fb = writer.make_file(b, path_b.wstring(), 0);
    const auto first = make_payload(2 * kMib);
    const std::vector<unsigned char> second(first.rbegin(), first.rend());

    for (unsigned round = 0; round != 2; ++round) {
        // Let one real WriteFile succeed, then fail each job once. Which
        // request actually receives the probe depends on IOCP completion order.
        writer.set_write_fault_for_test(ERROR_DISK_FULL, 2, 1);
        const auto submit = [&](const auto &file, const auto &payload) {
            std::uint32_t done = 0;
            return writer.write(file, payload.data() + round * kMib, kMib, &done) == S_OK && done == kMib;
        };
        if (!check(submit(fa, first) && submit(fb, second) && wait_until([&] {
                return failed_writes == 2 * (round + 1) && harness.gate->blocked();
            }, 5s), "R-22: both original jobs must stall on each partial release")) {
            harness.cancel_and_finish(a);
            harness.cancel_and_finish(b);
            return;
        }
        const auto paused = writer.snapshot_meters();
        check(paused.written_bytes == 2 * round * kMib + chunk &&
              paused.accepted_bytes == 2 * (round + 1) * kMib &&
              paused.pending_bytes == 2 * kMib - chunk && !paused.discarded_bytes,
              "R-22: an interrupted write must account for exactly its confirmed prefix");
        if (!check(harness.release_probe_and_wait_ready() && wait_until([&] {
                return writer.snapshot_meters().pending_bytes == 0;
            }, 5s), "R-22: one successful probe must unblock both original jobs")) {
            harness.cancel_and_finish(a);
            harness.cancel_and_finish(b);
            return;
        }
    }
    for (const auto &file : {fa, fb}) {
        writer.record_operation_result(file, 0);
        writer.close_file(file);
    }
    for (const auto &job : {a, b}) check(writer.finish_job(job) == S_OK, "R-22: original job failed");
    for (const auto &id : ids) harness.gate->unregister_job(id);

    using Kind = VolumeSpaceTransition::Kind;
    const auto events = harness.log->snapshot();
    check(events.size() == 4, "R-22: expected two blocked/resumed pairs");
    for (std::size_t i = 0; i < events.size(); ++i) {
        const auto &event = events[i];
        check(event.kind == (i % 2 ? Kind::Resumed : Kind::Blocked) && event.episode_id == i / 2 + 1 &&
              std::is_permutation(ids.begin(), ids.end(), event.job_ids.begin(), event.job_ids.end()),
              "R-22: volume recovery must match the original jobs and episode");
    }
    const auto metrics = writer.snapshot_meters();
    check(metrics.written_bytes == 4 * kMib && metrics.accepted_bytes == metrics.written_bytes &&
          !metrics.discarded_bytes && !metrics.pending_bytes && metrics.completed_jobs == 2,
          "R-22: resumed writes must settle each byte exactly once");
    check(read_file(path_a) == first && read_file(path_b) == second, "R-22: wrong data, offset or job");
}

// Cancelling one job must drain its deferred requests while the same volume's
// IOCP retry queue remains paused on a different job.
void r24_cancel_queued_retry(const std::filesystem::path &directory) {
    Harness harness(directory, 4, 8);
    auto &writer = *harness.writer;
    const auto payload = make_payload(kMib);
    writer.set_write_fault_for_test(ERROR_DISK_FULL, 64);
    const auto a = writer.make_job(2 * kMib);
    const auto b = writer.make_job(2 * kMib);
    const auto fa = writer.make_file(a, (directory / L"r24-a.bin").wstring(), 0);
    const auto fb = writer.make_file(b, (directory / L"r24-b.bin").wstring(), 1);
    std::uint32_t processed = 0;
    writer.write(fa, payload.data(), static_cast<std::uint32_t>(payload.size()), &processed);
    check(wait_until([&] { return harness.gate->wait_call_count() > 0; }, 5s),
          "R-24: first job must enter IOCP deferred admission");
    writer.write(fb, payload.data(), static_cast<std::uint32_t>(payload.size()), &processed);
    writer.close_file(fa);
    writer.close_file(fb);
    const auto start = std::chrono::steady_clock::now();
    writer.cancel_job(b);
    check(writer.finish_job(b) != S_OK, "R-24: queued job cancellation must fail that job");
    check(std::chrono::steady_clock::now() - start < 1s,
          "R-24: queued cancellation must not wait for another job's space recovery");
    check(harness.gate->blocked(), "R-24: cancellation must not resume the other job");
    writer.set_write_fault_for_test(ERROR_DISK_FULL, 0);
    check(harness.release_probe_and_wait_ready(), "R-24: other job must still recover");
    check(writer.finish_job(a) == S_OK, "R-24: uncancelled job must succeed");
    check(read_file(directory / L"r24-a.bin") == payload, "R-24: recovered bytes must match");
    const auto metrics = writer.snapshot_meters();
    check(metrics.pending_bytes == 0 && metrics.accepted_bytes == metrics.written_bytes + metrics.discarded_bytes,
          "R-24: all accepted bytes must be settled exactly once");
}

void r25_cancel_blocked_producer(const std::filesystem::path &directory) {
    for (const bool shutdown : {false, true}) {
        Harness harness(directory, 4, 8);
        auto &writer = *harness.writer;
        writer.set_write_fault_for_test(ERROR_DISK_FULL, 64);
        const auto payload = make_payload(16 * kMib);
        const auto job = writer.make_job(2 * kMib);
        const auto name = shutdown ? L"r25-shutdown.bin" : L"r25-cancel.bin";
        const auto file = writer.make_file(job, (directory / name).wstring(), 0);
        std::thread producer([&] {
            std::uint32_t processed = 0;
            writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()), &processed);
        });
        check(wait_until([&] { return harness.gate->blocked(); }, 5s), "R-25: writes must pause");
        const auto start = std::chrono::steady_clock::now();
        if (shutdown) writer.finish(); else writer.cancel_job(job);
        producer.join();
        check(writer.finish_job(job) != S_OK, "R-25: cancelled producer job must fail");
        check(std::chrono::steady_clock::now() - start < 1s,
              "R-25: cancel/shutdown must release a producer holding the file mutex");
        const auto metrics = writer.snapshot_meters();
        check(metrics.pending_bytes == 0 && metrics.accepted_bytes == metrics.written_bytes + metrics.discarded_bytes,
              "R-25: blocked producer cancellation must settle all bytes");
        if (shutdown) {
            check(harness.gate->phase() != VolumeSpacePhase::Ready &&
                  harness.log->count(VolumeSpaceTransition::Kind::Resumed) == 0,
                  "R-25: writer shutdown must preserve the pause without reporting a resume");
        }
    }
}

// R-23 正常路径从不进入 gate
void r23_hot_path_never_enters_the_gate(const std::filesystem::path &directory) {
    // ① 干净卷：多 buffer 的正常写入一次都不能调用 wait() —— 骨架先做真实 WriteFile，
    //    只有真的 SpaceFailure 才会走到 gate。
    {
        constexpr std::size_t kPayload = 4 * kMib; // 4 个 buffer → 多次真实 WriteFile
        const auto payload = make_payload(kPayload);
        Harness harness(directory, 1, 8);
        auto &writer = *harness.writer;

        const auto path = directory / L"r23-hot-path.bin";
        const auto job = writer.make_job(kPayload);
        const auto file = writer.make_file(job, path.wstring(), 0);
        std::uint32_t processed = 0;
        check(writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                           &processed) == S_OK &&
                  processed == payload.size(),
              "R-23: ① 写入必须全部被接受");
        writer.record_operation_result(file, 0);
        writer.close_file(file);
        check(writer.finish_job(job) == S_OK, "R-23: ① 干净写入必须成功");

        check(harness.gate->wait_call_count() == 0,
              "R-23: ★ 正常写入路径绝不能进入 gate（wait() 调用次数必须为 0）");
        check(harness.gate->phase() == VolumeSpacePhase::Ready,
              "R-23: ① 干净路径不得改变卷状态");
        check(harness.log->total() == 0, "R-23: ① 干净路径不得产生任何空间事件");
        check(read_file(path) == payload, "R-23: ① 数据必须完整");
    }

    // A real space failure reaches admission. Once recovery completes, a
    // subsequent ordinary write must bypass the gate again.
    {
        constexpr std::size_t kPayload = 1 * kMib;
        const auto payload = make_payload(kPayload);
        Harness harness(directory, 1, 8);
        auto &writer = *harness.writer;
        const auto path = directory / L"r23-cold-path.bin";
        writer.set_write_fault_for_test(ERROR_DISK_FULL, 1);

        const auto job = writer.make_job(2 * kMib);
        const auto file = writer.make_file(job, path.wstring(), 0);
        std::uint32_t processed = 0;
        check(writer.write(file, payload.data(), static_cast<std::uint32_t>(payload.size()),
                           &processed) == S_OK,
              "R-23: ② 写入必须被接受");

        check(wait_until([&] { return harness.gate->blocked(); }, 5s),
              "R-23: ② 真实空间失败必须让卷进入暂停");
        check(wait_until([&] { return harness.gate->wait_call_count() >= 1; }, 5s),
              "R-23: ★ 只有真实空间失败之后才允许调用 wait()");

        check(harness.release_probe_and_wait_ready(), "R-23: ② 恢复后必须回到 Ready");
        writer.record_operation_result(file, 0);
        writer.close_file(file);
        check(writer.finish_job(job) == S_OK, "R-23: ② 恢复后 job 必须成功");
        check(read_file(path) == payload, "R-23: ② 数据必须完整");
        const std::uint64_t calls_after_recovery = harness.gate->wait_call_count();
        const auto second_path = directory / L"r23-after-recovery.bin";
        const auto second_job = writer.make_job(2 * kMib);
        const auto second_file =
            writer.make_file(second_job, second_path.wstring(), 0);
        std::uint32_t second_processed = 0;
        check(writer.write(second_file, payload.data(),
                           static_cast<std::uint32_t>(payload.size()),
                           &second_processed) == S_OK &&
                  second_processed == payload.size(),
              "R-23: ③ 恢复后的写入必须全部被接受");
        writer.record_operation_result(second_file, 0);
        writer.close_file(second_file);
        check(writer.finish_job(second_job) == S_OK, "R-23: ③ 恢复后的 job 必须成功");
        check(harness.gate->wait_call_count() == calls_after_recovery,
              "R-23: ★ 恢复之后的正常写入同样不得再进入 gate（回到零开销）");
        check(read_file(second_path) == payload, "R-23: ③ 数据必须完整");
    }
}

// [附加] 错误码契约回归防线
void error_code_contract() {
    using sunpack::sevenzip::is_space_exhaustion_error;
    check(is_space_exhaustion_error(112UL), "契约: ERROR_DISK_FULL(112) 必须是空间错误");
    check(is_space_exhaustion_error(39UL), "契约: ERROR_HANDLE_DISK_FULL(39) 必须是空间错误");
    check(is_space_exhaustion_error(314UL), "契约: ERROR_DISK_RESOURCES_EXHAUSTED(314) 必须是空间错误");
    check(is_space_exhaustion_error(1295UL), "契约: ERROR_DISK_QUOTA_EXCEEDED(1295) 必须是空间错误");
    check(!is_space_exhaustion_error(223UL), "契约: ERROR_FILE_TOO_LARGE(223) 必须**不是**空间错误");
    check(!is_space_exhaustion_error(1451UL),
          "契约: ERROR_NONPAGED_SYSTEM_RESOURCES(1451) 必须**不是**空间错误（经典写错点）");
    check(!is_space_exhaustion_error(5UL), "契约: ERROR_ACCESS_DENIED(5) 不是空间错误");
    check(!is_space_exhaustion_error(ERROR_SUCCESS), "契约: 成功码不是空间错误");
    std::error_code space_code(112, std::system_category());
    check(is_space_exhaustion_error(space_code),
          "契约: std::error_code(system_category, 112) 必须被识别（目录创建路径依赖它）");
    check(!is_space_exhaustion_error(std::error_code{}), "契约: 空的 error_code 不是空间错误");
}

}  // namespace

int main(int argc, char **argv) {
    struct Case {
        const char *name;
        std::function<void()> test;
    };

    const auto directory = make_test_directory();
    const std::vector<Case> cases = {
        {"R-1/2/3/5/6/20 pause and resume",
         [&] { r1_to_r6_and_r20_pause_and_resume(directory); }},
        {"R-4  producer backpressure", [&] { r4_producer_backpressure(directory); }},
        {"R-9  flush space error", [&] { r9_flush_space_error(directory); }},
        {"R-10 directory retry and memo", [&] { r10_directory_retry_and_memo(directory); }},
        {"R-11b permanent open failure", [&] { permanent_open_failure(directory); }},
        {"R-11c output root errors", [&] { output_root_errors(directory); }},
        {"R-13 abort then finish", [&] { r13_abort_then_finish(directory); }},
        {"R-14 terminal records discarded", [&] { r14_terminal_records_discarded(directory); }},
        {"R-15 space job registration", [&] { r15_space_job_registration(directory); }},
        {"R-16 reaped writer does not poison gate",
         [&] { r16_reaped_writer_does_not_poison_gate(directory); }},
        {"R-18 permanent failure records discarded",
         [&] { r18_permanent_failure_records_discarded(directory); }},
        {"R-21 open space error is retryable", [&] { r21_open_space_error_is_retryable(directory); }},
        {"R-22 partial write then space failure",
         [&] { r22_partial_write_then_space_failure(directory); }},
        {"R-23 hot path never enters the gate",
         [&] { r23_hot_path_never_enters_the_gate(directory); }},
        {"R-24 queued retry cancellation", [&] { r24_cancel_queued_retry(directory); }},
        {"R-25 blocked producer cancellation", [&] { r25_cancel_blocked_producer(directory); }},
        {"error code contract", error_code_contract},
    };

    int first = 1;
    int last = static_cast<int>(cases.size());
    if (argc > 1) {
        const std::string range = argv[1];
        const auto dash = range.find('-');
        try {
            first = std::stoi(range.substr(0, dash));
            last = dash == std::string::npos ? first : std::stoi(range.substr(dash + 1));
        } catch (...) {
            first = 1;
            last = static_cast<int>(cases.size());
        }
        first = (std::max)(1, first);
        last = (std::min)(static_cast<int>(cases.size()), last);
    }

    for (int index = first; index <= last; ++index) {
        std::cerr << "[run] " << cases[index - 1].name << std::endl;
        cases[index - 1].test();
    }

    std::error_code error;
    std::filesystem::remove_all(directory, error);

    if (g_failures.load() != 0) {
        std::cerr << "space retry check failed: " << g_failures.load() << " assertion(s)\n";
        return 1;
    }
    std::cerr << "space retry check passed\n";
    return 0;
}
