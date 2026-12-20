#include "sevenzip_bridge/bridge.hpp"

#include <windows.h>

// Exported by OleAut32 but omitted from current Windows SDK headers.
extern "C" __declspec(dllimport) void __cdecl SetOaNoCache();

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <new>
#include <mutex>
#include <deque>
#include <limits>
#include <list>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

#include "internal/sevenzip_status.hpp"
#include "internal/worker_wire.hpp"
#include <fcntl.h>
#include <io.h>
#include "internal/archive_operations.hpp"
#include "internal/sevenzip_formats.hpp"
#include "internal/sevenzip_sdk.hpp"
#include "internal/sevenzip_paths.hpp"
#include "internal/native_memory.hpp"
#include "internal/extraction_replay.hpp"
#include "internal/native_cpu_budget.hpp"
#include "internal/password_parallel.hpp"
#include "internal/password_proof_property.hpp"
#include "internal/sevenzip_streams.hpp"
#include "7zip/Crypto/7zAes.h"
#include "7zip/Crypto/Rar5Aes.h"
#ifdef SUP7Z_DEBUG
#include "internal/worker_pipeline_timing.hpp"
#endif
#include "internal/sevenzip_async_output.hpp"
#include "internal/sevenzip_space_monitor.hpp"
#include "internal/sevenzip_volume_registry.hpp"

namespace {

std::wstring utf8_to_wide(std::string_view value) {
    if (value.empty()) {
        return L"";
    }
    if (value.size() > INT_MAX) throw std::length_error("UTF-8 string exceeds Windows conversion length");
    const int chars = MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (chars <= 0) {
        return std::wstring(value.begin(), value.end());
    }
    std::wstring wide(static_cast<std::size_t>(chars), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), wide.data(), chars);
    return wide;
}

std::size_t append_utf8(std::string& out, std::wstring_view value) {
    if (value.empty()) return 0;
    const auto offset = out.size();
    if (value.size() > INT_MAX) throw std::length_error("UTF-16 string exceeds Windows conversion length");
    const int chars = static_cast<int>(value.size());
    // Each UTF-16 code unit needs at most three UTF-8 bytes, including lone
    // surrogates converted to replacement characters. Convert directly once.
    const int capacity = chars <= INT_MAX / 3 ? chars * 3 :
        WideCharToMultiByte(CP_UTF8, 0, value.data(), chars, nullptr, 0, nullptr, nullptr);
    out.resize(offset + capacity);
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, value.data(), chars,
        out.data() + offset, capacity, nullptr, nullptr);
    out.resize(offset + bytes);
    return out.size() - offset;
}

std::string wide_to_utf8(std::wstring_view value) {
    std::string out;
    append_utf8(out, value);
    return out;
}

using sunpack::sevenzip::ArchiveOpenMode;

struct WorkerArchiveInput {
    sunpack::sevenzip::VolumeAttemptPlan volume_attempts;
    std::wstring archive_path;
    std::wstring format_hint;
    ArchiveOpenMode mode = ArchiveOpenMode::File;
    std::vector<std::wstring> part_paths;
    std::vector<std::wstring> canonical_names;
    std::string analyzed_missing_volume_evidence;
    // First absent number of a structured volume sequence (0 = contiguous).
    int missing_volume_number = 0;
    std::string validation_error;
    std::vector<sunpack::sevenzip::ExtractInputRange> ranges;
};

sunpack::sevenzip::ExtractArchiveResult password_candidate_failure(
    const sunpack::sevenzip::PasswordTestResult& probe
) {
    using namespace sunpack::sevenzip;
    ExtractArchiveResult result;
    // An apparently successful probe with no usable match is still a failure.
    result.status = probe.status == PasswordTestStatus::Ok ? PasswordTestStatus::Error : probe.status;
    result.archive_type = probe.archive_type;
    result.matched_index = probe.matched_index;
    result.password_candidates_all_rejected = probe.status == PasswordTestStatus::WrongPassword;
    result.encrypted = probe.status == PasswordTestStatus::WrongPassword;
    result.wrong_password = probe.status == PasswordTestStatus::WrongPassword;
    result.password_rejected = result.wrong_password;
    result.damaged = probe.status == PasswordTestStatus::Damaged;
    result.missing_volume = probe.status == PasswordTestStatus::NeedsVolumeOrTailDamaged;
    result.unsupported_method = probe.status == PasswordTestStatus::Unsupported;
    result.failure_stage = "password_probe";
    switch (probe.status) {
    case PasswordTestStatus::WrongPassword:
        result.failure_kind = "wrong_password";
        result.operation_result = kOpWrongPassword;
        break;
    case PasswordTestStatus::Damaged:
        result.failure_kind = "data_error";
        result.operation_result = kOpDataError;
        break;
    case PasswordTestStatus::NeedsVolumeOrTailDamaged:
        result.failure_kind = "missing_volume_or_tail";
        break;
    case PasswordTestStatus::Unsupported:
        result.failure_kind = "unsupported_method";
        if (probe.operation_result == kSunpackEncryptedDecoderUnsupported) {
            result.operation_result = probe.operation_result;
            result.encrypted = true;
        }
        break;
    default:
        result.failure_kind = "password_probe";
        break;
    }
    result.message = probe.message;
    return result;
}

template<class Field>
void read_object(wire::RequestReader& reader, Field field) {
    reader.object();
    while (reader.next()) {
        const auto key = reader.text();
        field(key);
    }
}

template<class Item>
void read_array(wire::RequestReader& reader, Item item) {
    reader.array();
    while (reader.next()) item();
}

bool read_extent_field(wire::RequestReader& reader, std::string_view key,
                       sunpack::sevenzip::ExtractInputRange& range) {
    if (key == "path") range.path = utf8_to_wide(reader.text());
    else if (key == "start") range.start = reader.number();
    else if (key == "unconfirmed_volume") range.unconfirmed_volume = reader.boolean();
    else if (key == "end") {
        range.end = reader.number();
        range.has_end = true;
    } else if (key == "view") {
        auto view = std::make_shared<sunpack::sevenzip::ReadView>();
        read_object(reader, [&](auto field) {
            if (field == "physical_size") view->physical_size = reader.number();
            else if (field == "file_generation") {
                auto& stamp = view->file_generation.emplace();
                std::size_t index = 0;
                read_array(reader, [&] {
                    if (index == stamp.size()) throw std::runtime_error("invalid read view generation");
                    stamp[index++] = reader.number();
                });
                if (index != stamp.size()) throw std::runtime_error("incomplete read view generation");
            }
            else if (field == "spans") read_array(reader, [&] {
                auto& span = view->spans.emplace_back();
                read_object(reader, [&](auto attr) {
                    if (attr == "start") span.start = reader.number();
                    else if (attr == "end") span.end = reader.number();
                    else if (attr == "reverse") span.reverse = reader.boolean();
                    else reader.skip();
                });
            }); else reader.skip();
        });
        range.view = std::move(view);
    } else return false;
    return true;
}

sunpack::sevenzip::ExtractInputRange read_range(wire::RequestReader& reader) {
    sunpack::sevenzip::ExtractInputRange range;
    read_object(reader, [&](auto key) {
        if (!read_extent_field(reader, key, range)) reader.skip();
    });
    return range;
}

void read_volume_plan(wire::RequestReader& reader, WorkerArchiveInput& input) {
    auto& plan = input.volume_attempts;
    read_object(reader, [&](auto key) {
        if (key == "head_size_from_total") plan.head_size_from_total = reader.number();
        else if (key == "minimum_size") plan.minimum_size = reader.number();
        else if (key == "sources") {
            read_array(reader, [&] { plan.sources.push_back(read_range(reader)); });
        } else if (key == "domains") {
            read_array(reader, [&] {
                auto& choices = plan.domains.emplace_back();
                read_object(reader, [&](auto field) {
                    if (field != "choices") { reader.skip(); return; }
                    read_array(reader, [&] { choices.push_back(static_cast<std::size_t>(reader.number())); });
                });
            });
        } else if (key == "tail_totals") {
            read_array(reader, [&] {
                std::uint64_t source = UINT64_MAX, total = 0;
                read_object(reader, [&](auto field) {
                    if (field == "source") source = reader.number();
                    else if (field == "total") total = reader.number();
                    else reader.skip();
                });
                if (source >= plan.sources.size() || !total) {
                    input.validation_error = "invalid volume tail total";
                    return;
                }
                if (plan.tail_totals.empty()) plan.tail_totals.resize(plan.sources.size());
                plan.tail_totals[static_cast<std::size_t>(source)] = total;
            });
        } else if (key == "layouts") {
            read_array(reader, [&] {
                auto& slots = plan.layouts.emplace_back();
                std::uint64_t minimum = 0, previous = 0;
                read_object(reader, [&](auto field) {
                    if (field == "minimum_slots") minimum = reader.number();
                    else if (field == "slots") {
                        read_array(reader, [&] {
                            sunpack::sevenzip::VolumeAttemptSlot slot;
                            std::uint64_t number = 0, domain = UINT64_MAX;
                            read_object(reader, [&](auto member) {
                                if (member == "number") number = reader.number();
                                else if (member == "domain") domain = reader.number();
                                else if (member == "canonical_name") slot.name = utf8_to_wide(reader.text());
                                else reader.skip();
                            });
                            if (number <= previous || number > INT_MAX || (slots.empty() && number != 1) ||
                                slot.name.empty() || domain == UINT64_MAX) {
                                input.validation_error = "invalid volume attempt slot";
                                return;
                            }
                            slot.number = static_cast<unsigned int>(number);
                            slot.domain = static_cast<std::size_t>(domain);
                            previous = number;
                            slots.push_back(std::move(slot));
                        });
                    } else reader.skip();
                });
                if (slots.empty() || (minimum && (minimum < 2 || minimum > slots.size() ||
                    slots.back().number != slots.size()))) {
                    input.validation_error = "invalid volume attempt layout";
                } else if (input.validation_error.empty()) {
                    // Slot strings are stable after parsing the layout.
                    std::unordered_set<std::wstring_view> names;
                    names.reserve(slots.size());
                    if (std::any_of(slots.begin(), slots.end(), [&](const auto& slot) {
                        return !names.insert(slot.name).second;
                    })) input.validation_error = "invalid volume attempt slot";
                }
                plan.slot_bounds.push_back({static_cast<unsigned int>(minimum)});
            });
        } else reader.skip();
    });
    if (!input.validation_error.empty()) return;
    if (plan.sources.empty() || plan.layouts.empty() ||
        std::any_of(plan.sources.begin(), plan.sources.end(), [](const auto& source) {
            return source.path.empty() || (source.has_end && source.end < source.start);
        })) input.validation_error = "invalid volume attempt sources";
    else if (std::any_of(plan.domains.begin(), plan.domains.end(), [&](const auto& choices) {
        return choices.empty() || std::any_of(choices.begin(), choices.end(),
            [&](auto source) { return source >= plan.sources.size(); });
    })) input.validation_error = "invalid volume attempt domain";
    else if (std::any_of(plan.layouts.begin(), plan.layouts.end(), [&](const auto& slots) {
        return std::any_of(slots.begin(), slots.end(), [&](const auto& slot) { return slot.domain >= plan.domains.size(); });
    })) input.validation_error = "invalid volume attempt slot";
}

ArchiveOpenMode read_input_mode(std::string_view mode) {
    if (mode == "file_range") return ArchiveOpenMode::FileRange;
    if (mode == "native_volumes") return ArchiveOpenMode::NativeVolumes;
    if (mode == "named_volumes") return ArchiveOpenMode::NamedVolumes;
    if (mode == "sfx_with_volumes") return ArchiveOpenMode::SfxWithVolumes;
    return ArchiveOpenMode::File;
}

void read_input_parts(wire::RequestReader& reader, WorkerArchiveInput& input) {
    if (input.mode == ArchiveOpenMode::File) { reader.skip(); return; }
    const bool structured = input.mode != ArchiveOpenMode::FileRange;
    std::uint64_t previous = 0;
    read_array(reader, [&] {
        sunpack::sevenzip::ExtractInputRange range;
        std::uint64_t number = 0;
        std::wstring name;
        read_object(reader, [&](auto key) {
            if (structured && key == "volume_number") number = reader.number();
            else if (structured && key == "canonical_name") name = utf8_to_wide(reader.text());
            else if (!read_extent_field(reader, key, range)) reader.skip();
        });
        if (!structured) {
            if (range.path.empty()) range.path = input.archive_path;
            if (!range.path.empty()) input.ranges.push_back(std::move(range));
        } else if (range.path.empty()) return;
        else {
            if (!number || number > INT_MAX || name.empty()) {
                input.validation_error = "structured volume part requires volume_number and canonical_name";
                return;
            }
            if (number <= previous) {
                input.validation_error = "structured volume sequence must be ordered and unique";
                return;
            }
            if (range.has_end && range.end < range.start)
                input.validation_error = "structured volume extent is reversed";
            if (!input.missing_volume_number && number != previous + 1)
                input.missing_volume_number = static_cast<int>(previous + 1);
            previous = number;
            if (input.ranges.empty() && range.start == 0 && !range.has_end && !range.view && !range.unconfirmed_volume) {
                input.part_paths.push_back(std::move(range.path));
            } else {
                // Keep whole-file volumes in the compact path representation.
                // Upgrade the already parsed prefix only if an extent needs it.
                if (!input.part_paths.empty()) {
                    input.ranges.reserve(input.part_paths.size() + 1);
                    for (auto& path : input.part_paths) input.ranges.push_back({std::move(path)});
                    decltype(input.part_paths){}.swap(input.part_paths);
                }
                input.ranges.push_back(std::move(range));
            }
            input.canonical_names.push_back(std::move(name));
        }
    });
}

WorkerArchiveInput read_archive_input(wire::RequestReader& reader) {
    WorkerArchiveInput input;
    bool attempts = false;
    read_object(reader, [&](auto key) {
        if (key == "entry_path") input.archive_path = utf8_to_wide(reader.text());
        else if (key == "open_mode") input.mode = read_input_mode(reader.text());
        else if (key == "format_hint") input.format_hint = utf8_to_wide(reader.text());
        else if (key == "parts") read_input_parts(reader, input);
        else if (key == "volume_attempts") {
            attempts = true;
            read_volume_plan(reader, input);
        } else if (key == "analysis") {
            read_object(reader, [&](auto field) {
                if (field != "execution") { reader.skip(); return; }
                read_object(reader, [&](auto finding) {
                    if (finding == "missing_volume_evidence") input.analyzed_missing_volume_evidence = reader.text();
                    else reader.skip();
                });
            });
        } else reader.skip();
    });
    if (!attempts && input.validation_error.empty()) {
        if (input.mode == ArchiveOpenMode::FileRange && input.ranges.empty())
            input.validation_error = "file_range descriptor requires canonical parts with extents";
        else if ((input.mode == ArchiveOpenMode::NativeVolumes || sunpack::sevenzip::uses_named_volume_streams(input.mode))
            && input.canonical_names.empty())
            input.validation_error = "structured volume descriptor has no parts";
    }
    return input;
}

struct WorkerRequest {
    std::string job_id;
    bool from_watch = false;
    std::string output_volume_key;
    std::wstring output_dir;
    std::optional<std::wstring> verified_password;
    std::wstring codepage;
    bool report_progress = false;
    bool output_inventory = true;
    bool scan_only = false;
    int encrypted = -1;
    std::vector<std::wstring> password_candidates;
    std::vector<std::vector<std::size_t>> password_domains;
    WorkerArchiveInput archive_input;

    const std::vector<std::size_t>* passwords_for_layout(std::size_t layout) const {
        const auto& indices = archive_input.volume_attempts.layout_password_domains;
        return indices.empty() ? nullptr : &password_domains[indices[layout]];
    }
    std::size_t password_count(const std::vector<std::size_t>* domain) const {
        return domain ? domain->size() : password_candidates.size();
    }
};

// Control fields belong to the command loop, never to queued or parked jobs.
struct WorkerMessage {
    WorkerRequest request;
    std::string command;
    std::string_view mode = "normal";
};

constexpr std::string_view process_mode(std::string_view mode) noexcept {
    return mode == "background" ? "background" : mode == "high" ? "high" : "normal";
}

WorkerMessage read_message(wire::RequestReader& reader) {
    WorkerMessage message;
    auto& request = message.request;
    bool has_archive_input = false;
    std::vector<std::size_t> layout_password_domains;
    auto read_indices = [&](std::vector<std::size_t>& indices) {
        read_array(reader, [&] { indices.push_back(static_cast<std::size_t>(reader.number())); });
    };
    read_object(reader, [&](auto key) {
        if (key == "worker_command") message.command = reader.text();
        else if (key == "job_id") request.job_id = reader.text();
        else if (key == "origin") request.from_watch = reader.text() == "watch";
        else if (key == "output_volume_key") request.output_volume_key = reader.text();
        else if (key == "mode") message.mode = process_mode(reader.text());
        else if (key == "output_dir") request.output_dir = utf8_to_wide(reader.text());
        else if (key == "password") request.verified_password = utf8_to_wide(reader.text());
        else if (key == "codepage") request.codepage = utf8_to_wide(reader.text());
        else if (key == "report_progress") request.report_progress = reader.boolean();
        else if (key == "output_inventory") request.output_inventory = reader.boolean();
        else if (key == "operation") request.scan_only = reader.text() == "scan";
        else if (key == "encrypted") request.encrypted = reader.boolean() ? 1 : 0;
        else if (key == "password_candidates") {
            read_array(reader, [&] { request.password_candidates.push_back(utf8_to_wide(reader.text())); });
        } else if (key == "password_domains") {
            read_array(reader, [&] { read_indices(request.password_domains.emplace_back()); });
        } else if (key == "layout_password_domains") {
            read_indices(layout_password_domains);
        } else if (key == "archive_input") {
            request.archive_input = read_archive_input(reader);
            has_archive_input = true;
        }
        else reader.skip();
    });
    reader.finish();
    if (!layout_password_domains.empty() || !request.password_domains.empty()) {
        auto& plan = request.archive_input.volume_attempts;
        const bool valid = layout_password_domains.size() == plan.layouts.size() &&
            std::all_of(layout_password_domains.begin(), layout_password_domains.end(),
                [&](auto index) { return index < request.password_domains.size(); }) &&
            std::all_of(request.password_domains.begin(), request.password_domains.end(), [&](const auto& domain) {
                return !domain.empty() && domain.back() < request.password_candidates.size() &&
                    std::adjacent_find(domain.begin(), domain.end(), std::greater_equal<>()) == domain.end();
            });
        if (!valid) request.archive_input.validation_error = "invalid layout password domain";
        plan.layout_password_domains = std::move(layout_password_domains);
    }
    if (!has_archive_input && message.command.empty())
        request.archive_input.validation_error = "archive_input descriptor is required";
    return message;
}

constexpr std::size_t kManifestChunkBytes = 512 * 1024;

// Small events normally take the direct path. A manifest that can fill the
// pipe hands stdout to one thread-pool callback. While it drains, every sender
// uses the same ordered queue, including the result following the last chunk.
class FrameOutput {
public:
    // Installed once by the protocol owner before the first send.
    void on_failure(std::function<void()> notify) { on_failure_ = std::move(notify); }
    bool failed() const noexcept { return failed_.load(std::memory_order_acquire); }
    void check() const {
        if (failed()) throw std::runtime_error("worker stdout write or flush failed");
    }

    void fail() noexcept {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (failed_.exchange(true, std::memory_order_acq_rel)) return;
            decltype(pending_){}.swap(pending_);
            queued_bytes_ = 0;
            changed_.notify_all();
        }
        if (on_failure_) on_failure_();
    }

    void send(std::string payload, bool manifest = false) {
        const auto bytes = payload.size() + 8;
        std::unique_lock<std::mutex> lock(mutex_);
        changed_.wait(lock, [&] {
            return failed() || queued_bytes_ == 0 ||
                (bytes <= kManifestChunkBytes && queued_bytes_ <= kManifestChunkBytes - bytes);
        });
        if (failed()) return;
        if (!running_ && (!manifest || bytes <= pipe_capacity())) {
            running_ = true;
            lock.unlock();
            drain(&payload);
            return;
        }
        // Queued storage must outlive the caller's memory job, including for
        // diagnostic/progress frames emitted inside a decoder callback.
        const bool job_owned = payload.capacity() >= SUNPACK_LARGE_ALLOCATION - 1 &&
            sunpack::sevenzip::current_native_memory_job() != nullptr;
        sunpack::sevenzip::NativeMemoryScope uncharged(nullptr);
        if (job_owned) pending_.push_back(payload);
        else pending_.push_back(std::move(payload));
        queued_bytes_ += bytes;
        if (running_) return;
        running_ = true;
        if (!start_callback()) {
            lock.unlock();
            drain();
        }
    }

    void finish() {
        std::unique_lock<std::mutex> lock(mutex_);
        changed_.wait(lock, [&] { return !running_; });
    }

private:
    static std::size_t pipe_capacity() {
        static const std::size_t bytes = [] {
            DWORD out = 0;
            return GetNamedPipeInfo(GetStdHandle(STD_OUTPUT_HANDLE), nullptr, &out, nullptr, nullptr) && out
                ? static_cast<std::size_t>(out) : kManifestChunkBytes;
        }();
        return bytes;
    }

    bool start_callback() noexcept {
        return TrySubmitThreadpoolCallback([](PTP_CALLBACK_INSTANCE, void* context) {
            static_cast<FrameOutput*>(context)->drain();
        }, this, nullptr) != FALSE;
    }

    static void flush() {
        if (!std::cout.flush()) throw std::runtime_error("worker frame flush failed");
    }

    void drain(const std::string* direct = nullptr) noexcept {
        try {
            if (direct) {
                wire::write(std::cout, *direct);
                flush();
            }
            for (;;) {
                std::vector<std::string> batch;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    if (pending_.empty()) {
                        running_ = false;
                        changed_.notify_all();
                        return;
                    }
                    // Other senders queued behind a direct write. Hand the
                    // backlog off without tying this producer to their writes.
                    if (direct && start_callback()) return;
                    direct = nullptr;
                    batch.swap(pending_);
                    queued_bytes_ = 0;
                    changed_.notify_all();
                }
                for (const auto& payload : batch) wire::write(std::cout, payload);
                flush();
            }
        } catch (...) {
            // The stream is terminal. Never throw through a worker, monitor
            // or Win32 callback. Stop retaining frames and wake their producers.
            fail();
            std::lock_guard<std::mutex> lock(mutex_);
            running_ = false;
            changed_.notify_all();
        }
    }

    std::mutex mutex_;
    std::condition_variable changed_;
    std::vector<std::string> pending_;
    std::size_t queued_bytes_ = 0;
    bool running_ = false;
    std::atomic<bool> failed_{false};
    std::function<void()> on_failure_;
};

FrameOutput g_output;

void print_frame(std::string payload) {
    g_output.send(std::move(payload));
}

void print_job_event(const std::string& job_id, const char* event) {
    if (job_id.empty()) return;
    print_frame(wire::object() + wire::key("type") + wire::text("native_event") +
        wire::key("job_id") + wire::text(job_id) + wire::key("event") + wire::text(event) + wire::end());
}

#ifdef SUP7Z_DEBUG
std::string input_trace_wire(const sunpack::sevenzip::ExtractInputTrace& trace) {
    const auto win32_error = HRESULT_FACILITY(trace.read_hresult) == FACILITY_WIN32 ? HRESULT_CODE(trace.read_hresult) : 0;
    return wire::object() +
        wire::key("read_error") + wire::boolean(true) +
        wire::key("last_win32_error") + wire::number(win32_error) +
        (wire::key("last_read") + wire::object() + wire::key("virtual_offset")) + wire::number(trace.last_read_virtual_offset) +
        wire::key("source_path") + wire::text(wide_to_utf8(trace.last_source_path)) +
        wire::key("source_offset") + wire::number(trace.last_read_source_offset) +
        wire::key("requested") + wire::number(trace.last_read_requested) +
        wire::end() + wire::end();
}
#endif

// Write each row straight into its frame. A single unusually large row is
// permitted as before, and no result-sized intermediate string is built.
class WorkerChunks {
public:
    WorkerChunks(const std::string& job_id, const char* type, const char* field)
        : prefix_((wire::object() + wire::key("type")) + wire::text(type) + wire::key("job_id") + wire::text(job_id) + wire::key("seq")),
          field_(field) {}

    std::string& begin_row(std::size_t max_bytes) {
        if (!buffer_.empty() && buffer_.size() + max_bytes + 2 > kManifestChunkBytes) flush();
        if (buffer_.empty()) {
            buffer_ += prefix_;
            buffer_ += wire::number(seq_);
            buffer_ += wire::key(field_);
            buffer_ += wire::array();
        }
        buffer_.push_back(wire::kArray);
        return buffer_;
    }

    std::size_t finish() {
        flush();
        return seq_;
    }

private:
    void flush() {
        if (buffer_.empty()) return;
        buffer_ += (wire::end() + wire::end());
        g_output.send(std::move(buffer_), true);
        ++seq_;
        buffer_.clear();
    }

    std::string prefix_;
    std::string_view field_;
    std::string buffer_;
    std::size_t seq_ = 0;
};

#ifdef SUP7Z_DEBUG
std::string pipeline_timing_wire(const sunpack::sevenzip::ExtractPipelineTiming& timing) {
    return wire::object() +
        wire::key("pipeline_wall_ns") + wire::number(timing.pipeline_wall_ns) +
        wire::key("input_active_ns") + wire::number(timing.input_active_ns) +
        wire::key("compute_active_ns") + wire::number(timing.compute_active_ns) +
        wire::key("compute_cpu_ns") + wire::number(timing.compute_cpu_ns) +
        wire::key("output_active_ns") + wire::number(timing.output_active_ns) +
        wire::key("input_compute_overlap_ns") + wire::number(timing.input_compute_overlap_ns) +
        wire::key("input_output_overlap_ns") + wire::number(timing.input_output_overlap_ns) +
        wire::key("compute_output_overlap_ns") + wire::number(timing.compute_output_overlap_ns) +
        wire::key("all_overlap_ns") + wire::number(timing.all_overlap_ns) +
        wire::key("any_overlap_ns") + wire::number(timing.any_overlap_ns) +
        wire::key("idle_ns") + wire::number(timing.idle_ns) +
        wire::key("prepare_output_directory_ns") + wire::number(timing.prepare_output_directory_ns) +
        wire::key("prepare_format_candidates_ns") + wire::number(timing.prepare_format_candidates_ns) +
         wire::key("prepare_handler_create_ns") + wire::number(timing.prepare_handler_create_ns) +
        wire::key("prepare_stream_open_ns") + wire::number(timing.prepare_stream_open_ns) +
        wire::key("prepare_archive_open_ns") + wire::number(timing.prepare_archive_open_ns) +
        wire::key("prepare_item_probe_ns") + wire::number(timing.prepare_item_probe_ns) +
        wire::key("prepare_callback_setup_ns") + wire::number(timing.prepare_callback_setup_ns) +
        wire::key("prepare_output_finalize_ns") + wire::number(timing.prepare_output_finalize_ns) +
        wire::key("prepare_archive_close_ns") + wire::number(timing.prepare_archive_close_ns) +
        wire::end();
}
#endif

bool verified_file(const sunpack::sevenzip::ExtractOutputItemTrace& item) {
    return !item.is_dir && item.done && !item.failed && item.operation_result == 0;
}

std::string verified_manifest_wire(const std::string& job_id, sunpack::sevenzip::ExtractArchiveResult& result,
    bool include_rows, bool partial, std::size_t& complete_files) {
    std::optional<WorkerChunks> chunks;
    if (include_rows) {
        chunks.emplace(job_id, "manifest_chunk", "rows");
    }
    unsigned int file_count = 0;
    unsigned long long total_size = 0;
    bool complete = true;
    auto& items = result.output_trace.items;
    for (auto& item : items) {
        if (item.is_dir) continue;
        ++file_count;
        total_size += item.bytes_written;
        complete = complete && item.done;
        if (!chunks) continue;
        // Two string headers, two row delimiters, three variable-width numbers.
        auto& row = chunks->begin_row(item.output_path.size() * 3 + item.magic.size() + 2 * 5 + 2 + 3 * 9);
        row.push_back(wire::kText);
        const auto length_offset = row.size();
        row.resize(length_offset + sizeof(std::uint32_t));
        const auto bytes = static_cast<std::uint32_t>(append_utf8(row, item.output_path));
        std::memcpy(row.data() + length_offset, &bytes, sizeof(bytes)); // Windows is little-endian.
        wire::append_number(row, item.has_expected_size ? item.expected_size : item.bytes_written);
        if (partial) {
            const bool verified = verified_file(item);
            complete_files += verified;
            wire::append_number(row, verified ? 1 : 2);
        } else {
            wire::append_number(row, item.done ? 1 : item.failed ? 2 : 0);
        }
        if (item.has_mtime_ns) wire::append_number(row, item.mtime_ns);
        else row.push_back(wire::kNull);
        wire::append_text(row, std::string_view(reinterpret_cast<const char*>(item.magic.data()), item.magic.size()), wire::kBytes);
        row.push_back(wire::kEnd);
        // The serialized row now owns its data, even if sending the chunk blocks.
        decltype(item.output_path){}.swap(item.output_path);
        decltype(item.magic){}.swap(item.magic);
    }
    decltype(result.output_trace.items){}.swap(items);
    const std::string chunk_count = chunks
        ? wire::key("chunk_count") + wire::number(chunks->finish()) : "";
    return wire::object() +
        wire::key("complete") + wire::boolean(!partial && complete && file_count == result.files_written) +
        wire::key("file_count") + wire::number(file_count) +
        wire::key("total_size") + wire::number(total_size) +
        chunk_count + wire::end();
}

}  // namespace

constexpr int kMemoryRetry = -102;

struct RequestOutcome {
    int code;
    // IPC storage has no job charge and survives destruction of JobExecution.
    std::string response;
};

bool extraction_rejects_password(const sunpack::sevenzip::ExtractArchiveResult& result) {
    // Only a complete callback inventory can establish that every eligible
    // encrypted member rejected the candidate.
    if (!result.item_count || result.output_trace.items.size() != result.item_count) return false;
    bool tested = false;
    for (const auto& item : result.output_trace.items) {
        if (!item.encrypted || item.is_dir || (item.has_expected_size && item.expected_size == 0)) continue;
        tested = true;
        if (!sunpack::sevenzip::looks_wrong_password(S_OK, item.operation_result, true)) return false;
    }
    return tested;
}

RequestOutcome interrupted_result(const std::string& job_id) {
    // The attempt token also stops work for memory reclamation. Only the
    // executor's persistent user token decides whether a parked job is canceled.
    const auto* memory = sunpack::sevenzip::current_native_memory_job();
    if (memory && memory->revoked.load(std::memory_order_acquire)) return {kMemoryRetry, {}};
    sunpack::sevenzip::NativeMemoryScope response_memory(nullptr);
    return {-101,
        (wire::object() + wire::key("type") + wire::text("result") + wire::key("job_id")) + wire::text(job_id) +
        (wire::key("status") + wire::text("failed") + wire::key("native_status") + wire::text("cancelled") + wire::key("failure_stage") + wire::text("native_cancel") + wire::key("failure_kind") + wire::text("cancelled") + wire::key("message") + wire::text("native job was cancelled") + wire::end())};
}

// Called only for a candidate transaction whose output was initially empty.
// Extraction has drained and closed every writer. Keep the root object: Watch
// may already have journaled its file ID before handing the path to this job.
std::error_code discard_candidate_output(const std::wstring& output_dir) {
    const std::filesystem::path root(sunpack::sevenzip::win32_extended_path(output_dir));
    // Open the root itself (not a junction target) and deny rename/delete
    // while rolling back its children. The successful extraction path does
    // not take this handle.
    const auto handle = CreateFileW(root.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        const std::error_code error(static_cast<int>(GetLastError()), std::system_category());
        return error == std::errc::no_such_file_or_directory ? std::error_code{} : error;
    }
    const std::unique_ptr<void, decltype(&CloseHandle)> keep_root(handle, &CloseHandle);
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof(info)))
        return {static_cast<int>(GetLastError()), std::system_category()};
    if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        return std::make_error_code(std::errc::operation_not_permitted);
    if (!(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return std::make_error_code(std::errc::not_a_directory);

    const auto remove_children = [&] {
        std::error_code error;
        std::filesystem::directory_iterator it(root, error), end;
        while (!error && it != end) {
            std::filesystem::remove_all(it->path(), error);
            if (!error) it.increment(error);
        }
        return error;
    };
    auto error = remove_children();
    if (error != std::errc::permission_denied) return error;
    // Archive metadata can make a successfully written plain sibling readonly.
    // Clear attributes on children only and do not follow reparse directories.
    std::filesystem::recursive_directory_iterator it(root, error), end;
    while (!error && it != end) {
        const auto child = GetFileAttributesW(it->path().c_str());
        if (child != INVALID_FILE_ATTRIBUTES && (child & FILE_ATTRIBUTE_REPARSE_POINT))
            it.disable_recursion_pending();
        else if (child != INVALID_FILE_ATTRIBUTES && (child & FILE_ATTRIBUTE_READONLY))
            SetFileAttributesW(it->path().c_str(), child & ~FILE_ATTRIBUTE_READONLY);
        it.increment(error);
    }
    return error ? error : remove_children();
}

struct SelectedVolumeGeometry {
    int missing = 0;
    std::optional<unsigned long long> head_end;
};

SelectedVolumeGeometry selected_volume_geometry(const sunpack::sevenzip::VolumeAttemptPlan& plan,
    std::size_t layout, const std::vector<std::size_t>& choices) {
    const auto& slots = plan.layouts[layout];
    const auto count = choices.size();
    if (slots[count - 1].number != count) {
        for (std::size_t i = 0; i < count; ++i)
            if (slots[i].number != i + 1) return {static_cast<int>(i + 1), {}};
    }
    const auto tail_total = plan.tail_totals.empty() ? 0 : plan.tail_totals[choices.back()];
    auto length = tail_total ? tail_total : plan.head_size_from_total;
    if (!length) return {};
    for (std::size_t i = 1; i < count; ++i) {
        const auto& range = plan.sources[choices[i]];
        if (!range.has_end || range.end - range.start >= length) return {1, {}};
        length -= range.end - range.start;
    }
    const auto& head = plan.sources[choices.front()];
    if (!head.has_end || length > head.end - head.start) return {1, {}};
    return {0, head.start + length};
}

void select_volume_attempt(const WorkerArchiveInput& source,
                           std::size_t layout, const std::vector<std::size_t>& choices,
                           WorkerArchiveInput& input, bool scan_only = false) {
    const auto& plan = source.volume_attempts;
    const auto geometry = selected_volume_geometry(plan, layout, choices);
    input.missing_volume_number = geometry.missing;
    if (geometry.missing && (!scan_only || geometry.missing == 1)) return;
    const auto count = geometry.missing ? static_cast<std::size_t>(geometry.missing - 1) : choices.size();
    const auto& slots = plan.layouts[layout];
    input.ranges.resize(count);
    input.canonical_names.resize(count);
    for (std::size_t i = 0; i < count; ++i) {
        input.ranges[i] = plan.sources[choices[i]];
        input.canonical_names[i] = slots[i].name;
    }
    input.archive_path = input.ranges.front().path;
    if (geometry.head_end) input.ranges.front().end = *geometry.head_end;
}

struct PreparedAttempt {
    std::size_t layout = 0;
    std::vector<std::size_t> sources;
    std::optional<sunpack::sevenzip::PasswordTestResult> probe;
    bool missing_without_probe = false;
};

bool reusable_volume_probe(const sunpack::sevenzip::VolumeAttemptPlan& plan, const PreparedAttempt& attempt) {
    const auto& observed = attempt.probe->observed_volume_slots;
    const auto& slots = plan.layouts[attempt.layout];
    if (!observed || plan.minimum_slots_for(attempt.layout) != slots.size()) return false;
    // If the read dependencies fix every choice, no other composition in
    // this layout can use the proof. Avoid cache work and filesystem queries.
    auto used = observed->begin();
    for (std::size_t slot = 0; slot < slots.size(); ++slot) {
        if (used != observed->end() && *used == slot) { ++used; continue; }
        if (plan.domains[slots[slot].domain].size() > 1) return true;
    }
    return false;
}

// A logical stream clamps every slice to physical EOF. Confirm its geometry
// before extending a decoder rejection to untouched slots of the same layout.
class CompleteVolumeGeometry {
    enum class State : unsigned char { Unknown, Complete, Incomplete };
    std::vector<State> layouts_, domains_, sources_;

    bool inspect(const sunpack::sevenzip::VolumeAttemptPlan& plan, std::size_t layout) {
        std::unordered_map<std::wstring_view, std::uintmax_t> file_sizes;
        for (const auto& slot : plan.layouts[layout]) {
            auto& domain = domains_[slot.domain];
            if (domain == State::Complete) continue;
            if (domain == State::Incomplete) return false;
            const bool complete = std::all_of(plan.domains[slot.domain].begin(), plan.domains[slot.domain].end(),
                [&](auto id) {
#ifdef SUP7Z_DEBUG
                    ++inspected_choices;
#endif
                    auto& state = sources_[id];
                    if (state != State::Unknown) return state == State::Complete;
                    const auto& source = plan.sources[id];
                    if (sunpack::sevenzip::native_job_cancelled()) return false;
                    if (!source.has_end) { state = State::Incomplete; return false; }
                    auto [size, inserted] = file_sizes.try_emplace(source.path);
                    if (inserted) {
                        std::error_code error;
#ifdef SUP7Z_DEBUG
                        ++file_size_queries;
#endif
                        size->second = sunpack::sevenzip::input_file_size(source.path, error);
                        if (error) { state = State::Incomplete; return false; }
                    }
                    const bool covered = source.view
                        ? SUCCEEDED(sunpack::sevenzip::visit_view_range(source, size->second,
                            [](auto, auto, bool) { return true; }))
                        : size->second >= source.end;
                    state = covered ? State::Complete : State::Incomplete;
                    return covered;
                });
            domain = complete ? State::Complete : State::Incomplete;
            if (!complete) return false;
        }
        return true;
    }
public:
#ifdef SUP7Z_DEBUG
    std::size_t inspected_choices = 0;
    std::size_t file_size_queries = 0;
#endif
    bool known(const sunpack::sevenzip::VolumeAttemptPlan& plan, std::size_t layout) {
        if (plan.minimum_slots_for(layout) != plan.layouts[layout].size()) return false;
        if (layouts_.empty()) {
            // A parallel wave may publish different layouts out of order.
            // Keep the geometry of this immutable plan once per request.
            domains_.resize(plan.domains.size());
            sources_.resize(plan.sources.size());
            layouts_.resize(plan.layouts.size());
        }
        auto& state = layouts_[layout];
        if (state == State::Unknown) state = inspect(plan, layout) ? State::Complete : State::Incomplete;
        return state == State::Complete;
    }
};

bool fixed_volume_geometry(const sunpack::sevenzip::VolumeAttemptPlan& plan) {
    return std::none_of(plan.variation.begin(), plan.variation.end(),
        [](const auto& slot) { return slot.variable_length; });
}

// Keep one wave's worth of decoder results. Equal declared geometry and
// the same sources at every observed slot imply identical decoder input.
class VolumeProbeCache {
    struct Entry {
        std::size_t layout;
        std::vector<std::size_t> observed_sources;
        sunpack::sevenzip::PasswordTestResult result;
        std::vector<unsigned long long> sizes;
        unsigned long long trim_total = 0;
    };
    std::deque<Entry> entries_;
    bool fixed_;
    std::mutex geometry_mutex_;

    static unsigned long long trim_total(const sunpack::sevenzip::VolumeAttemptPlan& plan, const PreparedAttempt& attempt) {
        const auto tail_total = plan.tail_totals.empty() ? 0 : plan.tail_totals[attempt.sources.back()];
        return tail_total ? tail_total : plan.head_size_from_total;
    }
    static unsigned long long size_of(const sunpack::sevenzip::VolumeAttemptPlan& plan, std::size_t source) {
        const auto& range = plan.sources[source];
        return range.end - range.start;
    }
public:
    explicit VolumeProbeCache(const sunpack::sevenzip::VolumeAttemptPlan& plan) : fixed_(fixed_volume_geometry(plan)) {}
    CompleteVolumeGeometry geometry;
#ifdef SUP7Z_DEBUG
    std::size_t scheduled_probes = 0;
#endif

    bool can_skip_suffix(const sunpack::sevenzip::VolumeAttemptPlan& plan, std::size_t layout) {
        return fixed_ && geometry.known(plan, layout);
    }

    const sunpack::sevenzip::PasswordTestResult* find(
        const sunpack::sevenzip::VolumeAttemptPlan& plan, const PreparedAttempt& attempt) const {
        for (auto it = entries_.rbegin(); it != entries_.rend(); ++it)
            if (it->layout == attempt.layout &&
                std::equal(it->observed_sources.begin(), it->observed_sources.end(),
                    it->result.observed_volume_slots->begin(),
                    [&](auto source, auto slot) { return attempt.sources[slot] == source; }) &&
                (fixed_ || (it->trim_total == trim_total(plan, attempt) &&
                    std::equal(it->sizes.begin(), it->sizes.end(), attempt.sources.begin(), attempt.sources.end(),
                        [&](auto size, auto source) { return size == size_of(plan, source); })))) return &it->result;
        return nullptr;
    }

    bool remember(const sunpack::sevenzip::VolumeAttemptPlan& plan, const PreparedAttempt& attempt,
        std::size_t capacity, std::mutex* publication_mutex = nullptr) {
        if (!attempt.probe) return false;
        const auto& observed = attempt.probe->observed_volume_slots;
        if (!observed) return false;
        {
            // Filesystem queries must not block lookups of published proofs.
            std::unique_lock lock(geometry_mutex_, std::defer_lock);
            if (publication_mutex) lock.lock();
            if (!geometry.known(plan, attempt.layout)) return false;
        }
        std::unique_lock<std::mutex> publication;
        if (publication_mutex) publication = std::unique_lock(*publication_mutex);
        if (find(plan, attempt)) return false;
        while (entries_.size() >= capacity) entries_.pop_front();
        Entry entry{attempt.layout, {}, *attempt.probe, {}, 0};
        entry.observed_sources.reserve(observed->size());
        for (const auto slot : *observed) entry.observed_sources.push_back(attempt.sources[slot]);
        if (!fixed_) {
            entry.trim_total = trim_total(plan, attempt);
            entry.sizes.reserve(attempt.sources.size());
            for (const auto source : attempt.sources) entry.sizes.push_back(size_of(plan, source));
        }
        entries_.push_back(std::move(entry));
        return true;
    }
};

sunpack::sevenzip::PasswordTestResult probe_input(const WorkerRequest& request, WorkerArchiveInput& input,
    const std::vector<std::size_t>* domain = nullptr, bool final_volume_choice = false) {
    using namespace sunpack::sevenzip;
    const auto gap = input.missing_volume_number;
    if (gap) {
        // A later disk cannot be concatenated across a hole. Complete members
        // in the contiguous prefix still carry their original checksums.
        if (gap == 1 || !request.scan_only) {
            PasswordTestResult missing;
            missing.status = PasswordTestStatus::NeedsVolumeOrTailDamaged;
            missing.missing_volume = true;
            return missing;
        }
        const auto prefix = static_cast<std::size_t>(gap - 1);
        auto truncate = [prefix](auto& parts) { if (parts.size() > prefix) parts.resize(prefix); };
        truncate(input.ranges);
        truncate(input.part_paths);
        truncate(input.canonical_names);
    }
    const auto& candidates = request.password_candidates;
    const std::wstring empty_password;
    const auto& password = request.verified_password ? *request.verified_password : empty_password;
    const auto count = (std::max)(request.password_count(domain), std::size_t{1});
    const auto& plan = request.archive_input.volume_attempts;
    auto proof = test_password_batch(input.archive_path, input.part_paths, input.ranges, request.archive_input.format_hint,
        candidates.empty() ? &password : candidates.data(), count, input.canonical_names, request.scan_only, false,
        domain ? domain->data() : nullptr, plan.layouts.empty() ? nullptr : &plan, final_volume_choice,
        request.verified_password.has_value() && count == 1, request.archive_input.mode);
    if (gap) {
        proof.missing_volume = true;
        proof.rejects_fixed_geometry = false;
        proof.observed_volume_slots.reset();
        if (proof.status != PasswordTestStatus::Ok) proof.status = PasswordTestStatus::NeedsVolumeOrTailDamaged;
    }
    return proof;
}

bool rejects_volume_attempt(const sunpack::sevenzip::PasswordTestResult& probe) {
    using sunpack::sevenzip::PasswordTestStatus;
    return probe.status == PasswordTestStatus::WrongPassword ||
        (probe.status == PasswordTestStatus::Damaged && probe.operation_result == kSunpackZipLocalHeaderConflict &&
            probe.observed_volume_slots && !probe.observed_volume_slots->empty());
}

bool unavailable_volume_probe(const sunpack::sevenzip::PasswordTestResult& probe) {
    return probe.status == sunpack::sevenzip::PasswordTestStatus::Unsupported &&
        probe.password_independent_failure && probe.possible_candidates.empty() && probe.observed_volume_slots.has_value();
}

std::size_t observed_prefix_size(const sunpack::sevenzip::PasswordTestResult& probe, std::size_t slots) {
    const auto& observed = probe.observed_volume_slots;
    if (!observed || observed->empty()) return 0;
    const auto count = observed->back() + 1;
    return count < slots ? count : 0;
}

std::vector<PreparedAttempt> probe_volume_wave(const WorkerRequest& request,
    sunpack::sevenzip::VolumeAttemptCursor& next, const std::atomic<bool>* cancel, VolumeProbeCache& cache,
    bool preceding_rejected = true) {
    using namespace sunpack::sevenzip;
    const auto& plan = request.archive_input.volume_attempts;
    std::vector<PreparedAttempt> prepared_attempts;
    PasswordParallelism parallel((std::max)(std::thread::hardware_concurrency(), 1u));
    std::vector<std::size_t> pending;
    bool exhausted = false;

    for (std::size_t i = 0; i < parallel.size(); ++i) {
        if (!next.next(plan, cancel)) { exhausted = true; break; }
        if (cancel && cancel->load()) break;
        if (i && i == prepared_attempts.capacity())
            prepared_attempts.reserve((std::min)(i * 2, parallel.size()));
        prepared_attempts.push_back({next.layout, next.selected, {}});
        auto& prepared = prepared_attempts.back();
        if (!request.scan_only && plan.layouts[prepared.layout][prepared.sources.size() - 1].number != prepared.sources.size()) {
            // Other choices cannot fill a hole in this layout. Keep one
            // witness for extraction's missing-volume classification.
            next.skip_layout();
            continue;
        }
        if (const auto* cached = cache.find(plan, prepared)) {
            prepared.probe = *cached;
            // An earlier uncached composition can still win. Nothing after
            // this confirmed one is needed, including cursor advancement.
            if (cached->status == PasswordTestStatus::Ok) break;
            const bool unavailable = request.scan_only && unavailable_volume_probe(*cached);
            if (unavailable || rejects_volume_attempt(*cached)) {
                const auto prefix = observed_prefix_size(*cached, prepared.sources.size());
                const bool whole_layout = cached->rejects_fixed_geometry ||
                    (unavailable && cached->observed_volume_slots->empty());
                if ((whole_layout || prefix) && cache.can_skip_suffix(plan, prepared.layout)) {
                    // Keep the witness in the wave for the scan report and
                    // skip the remaining choices with the same proof.
                    if (whole_layout) next.skip_layout();
                    else next.skip_suffix(plan, prefix - 1);
                }
            }
        } else pending.push_back(i);
    }
    std::optional<std::size_t> scan_last;
    if (request.scan_only && request.verified_password && preceding_rejected && !pending.empty() &&
        pending.back() + 1 == prepared_attempts.size()) {
        // Reserve the last possible scan composition until the preceding
        // probes finish. They still run as a normal parallel wave.
        if (!exhausted) {
            auto lookahead = next;
            exhausted = !lookahead.next(plan, cancel);
        }
        if (exhausted && (!cancel || !cancel->load(std::memory_order_relaxed))) {
            scan_last = pending.back();
            pending.pop_back();
        }
    }
    std::optional<std::size_t> final_choice;
    if (!request.scan_only && !pending.empty() && pending.back() + 1 == prepared_attempts.size() &&
        (!cancel || !cancel->load(std::memory_order_relaxed)) && (exhausted || !next.next(plan, cancel))) {
        // Nothing after this composition can benefit from a rejection. Its
        // last viable password belongs to the extraction, including when
        // injectivity or size constraints left only one actual composition.
        const auto* domain = request.passwords_for_layout(prepared_attempts.back().layout);
        final_choice = pending.back();
        if (request.password_count(domain) <= 1) pending.pop_back();
    }
    const auto capacity = parallel.size();
    parallel.limit(pending.size());
    const bool concurrent = pending.size() > 1;
    std::mutex cache_mutex;
    std::atomic<bool> published{false};
#ifdef SUP7Z_DEBUG
    std::atomic<std::size_t> scheduled{0};
#endif
    std::atomic<std::size_t> earliest{prepared_attempts.size()};
    const auto probe_lane = [&](std::size_t lane) {
        if (lane > earliest.load(std::memory_order_relaxed)) return;
        auto& prepared = prepared_attempts[lane];
        // Thread admission and scheduling can leave a lane pending while a
        // preceding one has already proved the same observed input.
        if (published.load(std::memory_order_relaxed)) {
            std::lock_guard lock(cache_mutex);
            if (const auto* prior = cache.find(plan, prepared)) prepared.probe = *prior;
        }
        const bool decoded = !prepared.probe;
        if (decoded) {
#ifdef SUP7Z_DEBUG
            scheduled.fetch_add(1, std::memory_order_relaxed);
#endif
            WorkerArchiveInput input;
            select_volume_attempt(request.archive_input, prepared.layout, prepared.sources, input, request.scan_only);
            prepared.probe = probe_input(request, input, request.passwords_for_layout(prepared.layout), final_choice == lane);
        }
        if (prepared.probe->status == PasswordTestStatus::Ok) {
            auto old = earliest.load(std::memory_order_relaxed);
            while (lane < old && !earliest.compare_exchange_weak(old, lane, std::memory_order_relaxed)) {}
        }
        if (decoded && !native_job_cancelled() && lane <= earliest.load(std::memory_order_relaxed) &&
            reusable_volume_probe(plan, prepared)) {
            if (cache.remember(plan, prepared, capacity, concurrent ? &cache_mutex : nullptr))
                published.store(true, std::memory_order_relaxed);
        }
    };
    parallel.run(pending.size(), [&](std::size_t task, std::size_t) { probe_lane(pending[task]); });
    parallel.limit(1);
    if (scan_last && earliest.load(std::memory_order_relaxed) > *scan_last &&
        !native_job_cancelled() && (!cancel || !cancel->load(std::memory_order_relaxed))) {
        if (std::all_of(prepared_attempts.begin(), std::prev(prepared_attempts.end()), [](const auto& attempt) {
                return attempt.probe && rejects_volume_attempt(*attempt.probe);
            })) {
            auto& last = prepared_attempts.back();
            if (const auto* cached = cache.find(plan, last)) {
                last.probe = *cached;
            } else {
                last.missing_without_probe = selected_volume_geometry(plan, last.layout, last.sources).missing != 0;
            }
        } else {
            parallel.run(1, [&](std::size_t, std::size_t) { probe_lane(*scan_last); });
        }
    }
#ifdef SUP7Z_DEBUG
    cache.scheduled_probes += scheduled.load(std::memory_order_relaxed);
#endif
    const auto winner = earliest.load(std::memory_order_relaxed);
    if (winner < prepared_attempts.size()) prepared_attempts.resize(winner + 1);
    return prepared_attempts;
}

// Scan returns transient observations in request coordinates. Rust reduces
// the ordinary plan before exposing it to scan callers.
void append_volume_selection(std::string& fields, std::size_t layout,
    const std::vector<std::size_t>& sources, std::size_t count = SIZE_MAX) {
    fields.push_back(wire::kObject);
    wire::append_text(fields, "layout");
    wire::append_number(fields, layout);
    wire::append_text(fields, "sources");
    fields.push_back(wire::kArray);
    for (std::size_t i = 0; i < (std::min)(count, sources.size()); ++i) wire::append_number(fields, sources[i]);
    fields.append(2, wire::kEnd);
}

bool same_volume_prefix(const std::vector<std::size_t>& left, const std::vector<std::size_t>& right, std::size_t size) {
    return right.size() >= size && std::equal(left.begin(), left.begin() + size, right.begin());
}

RequestOutcome scan_request(WorkerRequest& request, const std::atomic<bool>* cancel) {
    using namespace sunpack::sevenzip;
    const auto cancelled = [&] {
        return cancel ? cancel->load(std::memory_order_acquire) : native_job_cancelled();
    };
    const auto& input = request.archive_input;
    const bool ambiguous = !input.volume_attempts.layouts.empty();
    PasswordTestResult probe;
    bool tested = false;
    bool verified = request.verified_password.has_value();
    bool ok = true;
    std::string fields;
    std::string discarded_paths, discarded_prefixes, discarded_layouts;
    if (input.missing_volume_number) {
        ok = false;
        fields += wire::key("missing_volume") + wire::boolean(true) +
            wire::key("missing_volume_evidence") + wire::text("structured_volume_gap") +
            wire::key("failure_kind") + wire::text("missing_volume");
    }
    if ((!verified || ambiguous) && request.encrypted != 0) {
        const auto& candidates = request.password_candidates;
        if (ambiguous) {
            auto& plan = request.archive_input.volume_attempts;
            { NativeMemoryScope owned(nullptr); plan.prepare(); }
            VolumeAttemptCursor cursor;
            cursor.reserve(plan);
            bool rejected_prefix = false;
            bool password_rejected = false;
            bool frontier_found = false;
            VolumeProbeCache proof_cache(plan);
            std::optional<std::size_t> skipped_layout;
            while (!tested) {
                auto wave = probe_volume_wave(request, cursor, cancel, proof_cache, !frontier_found);
                if (cancelled()) break;
                if (wave.empty()) break;
                const PreparedAttempt* skipped_prefix = nullptr;
                std::size_t skipped_slots = 0;
                for (auto& candidate : wave) {
                    if (skipped_layout == candidate.layout) continue;
                    if (skipped_prefix && skipped_prefix->layout == candidate.layout &&
                        same_volume_prefix(skipped_prefix->sources, candidate.sources, skipped_slots)) continue;
                    if (!candidate.probe && verified) {
                        if (rejected_prefix) {
                            fields += wire::key("first_remaining_volume");
                            append_volume_selection(fields, candidate.layout, candidate.sources);
                        }
                        if (candidate.missing_without_probe) {
                            ok = false;
                            if (!input.missing_volume_number)
                                fields += wire::key("missing_volume") + wire::boolean(true) +
                                    wire::key("missing_volume_evidence") + wire::text("structured_volume_gap") +
                                    wire::key("failure_kind") + wire::text("missing_volume");
                        } else {
                            fields += wire::key("volume_selection");
                            append_volume_selection(fields, candidate.layout, candidate.sources);
                        }
                        tested = true;
                        break;
                    }
                    probe = std::move(*candidate.probe);
                    const bool rejected = rejects_volume_attempt(probe);
                    const bool unavailable = unavailable_volume_probe(probe);
                    const bool wrong_password = probe.status == PasswordTestStatus::WrongPassword;
                    password_rejected |= wrong_password;
                    // A structural contradiction remains excluded even if
                    // later password rejections leave this scan inconclusive.
                    const bool record_rejection = frontier_found || (rejected && !wrong_password);
                    const auto prefix = rejected || unavailable ? observed_prefix_size(probe, candidate.sources.size()) : 0;
                    const bool whole_layout = probe.rejects_fixed_geometry ||
                        (unavailable && probe.observed_volume_slots->empty());
                    if (whole_layout && proof_cache.can_skip_suffix(plan, candidate.layout)) {
                        skipped_layout = candidate.layout;
                        if (rejected && record_rejection) wire::append_number(discarded_layouts, candidate.layout);
                        if (cursor.layout == candidate.layout && !cursor.searching) cursor.skip_layout();
                    } else if (prefix && proof_cache.can_skip_suffix(plan, candidate.layout)) {
                        skipped_prefix = &candidate;
                        skipped_slots = prefix;
                        if (rejected && record_rejection) append_volume_selection(discarded_prefixes, candidate.layout, candidate.sources, prefix);
                        if (cursor.layout == candidate.layout && !cursor.searching &&
                            same_volume_prefix(candidate.sources, cursor.selected, prefix))
                            cursor.skip_suffix(plan, prefix - 1);
                    } else if (rejected && record_rejection) {
                        append_volume_selection(discarded_paths, candidate.layout, candidate.sources);
                    }
                    if (!frontier_found && rejected) rejected_prefix = true;
                    if (!frontier_found && !rejected) {
                        frontier_found = true;
                        if (rejected_prefix) {
                            fields += wire::key("first_remaining_volume");
                            append_volume_selection(fields, candidate.layout, candidate.sources);
                        }
                    }
                    if (probe.status == PasswordTestStatus::Ok) { tested = true; break; }
                }
                if (cancelled()) break;
            }
            // Unavailable evidence leaves the corresponding scan input pending.
            if (!tested && !frontier_found && rejected_prefix) {
                ok = false;
                fields += wire::key("failure_kind") + wire::text(verified || !password_rejected
                    ? "missing_volume" : "password_or_volume_inconclusive") +
                    wire::key("volume_candidates_exhausted") + wire::boolean(true);
            }
        } else {
            probe = probe_input(request, request.archive_input);
            tested = true;
        }
        {
            if (auto* memory = current_native_memory_job()) {
                if (memory->denied.load(std::memory_order_acquire) && !memory->revoked.load(std::memory_order_acquire))
                    memory->owner.retry(*memory);
                if (memory->revoked.load(std::memory_order_acquire)) return {kMemoryRetry, {}};
            }
            if (cancelled()) return interrupted_result(request.job_id);
            verified |= probe.status == PasswordTestStatus::Ok && probe.encrypted;
            ok = ok && (probe.status == PasswordTestStatus::Ok || probe.weak_match || ambiguous);
            if (!ambiguous && !input.missing_volume_number && probe.status == PasswordTestStatus::Ok && probe.missing_volume) {
                ok = false;
                fields += wire::key("missing_volume") + wire::boolean(true) + wire::key("failure_kind") + wire::text("missing_volume") +
                    wire::key("missing_volume_evidence") + wire::text("open_volume_callback_not_found");
            } else if (!ok && !ambiguous && !input.missing_volume_number) {
                fields += wire::key("native_status") + wire::text(status_name(probe.status)) +
                    wire::key("message") + wire::text(probe.message) +
                    wire::key("password_candidates_all_rejected") + wire::boolean(probe.status == PasswordTestStatus::WrongPassword);
                if (probe.missing_volume)
                    fields += wire::key("missing_volume_suspected") + wire::boolean(true);
                if (probe.status == PasswordTestStatus::Error && probe.encrypted)
                    fields += wire::key("failure_kind") + wire::text("password_or_volume_inconclusive");
            }
            if (probe.status == PasswordTestStatus::Ok && !candidates.empty())
                fields += wire::key("matched_index") + wire::number(probe.matched_index);
        }
    }
    if (request.encrypted >= 0 || verified || (tested && (probe.encrypted || probe.status == PasswordTestStatus::Ok)))
        fields += wire::key("encrypted") + wire::boolean(request.encrypted == 1 || verified || probe.encrypted);
#ifdef SUP7Z_DEBUG
    if (pipeline_timing_enabled())
        fields += wire::key("resolution_scan_qpc") + wire::number(resolution_qpc());
#endif
    NativeMemoryScope response_memory(nullptr);
    auto response = wire::object() + wire::key("type") + wire::text("result") +
        wire::key("job_id") + wire::text(request.job_id) + wire::key("status") + wire::text(ok ? "ok" : "failed") +
        wire::key("password_verified") + wire::boolean(verified) +
        wire::key("archive_type") + wire::text(wide_to_utf8(probe.archive_type.empty() ? input.format_hint : probe.archive_type));
    // A scan can exclude many compositions. Copy each array directly to
    // the IPC frame, after the cursor and proof cache have retired.
    const std::pair<std::string_view, std::string_view> discarded[] = {
        {"discarded_volume_paths", discarded_paths},
        {"discarded_volume_prefixes", discarded_prefixes},
        {"discarded_volume_layouts", discarded_layouts},
    };
    auto bytes = response.size() + fields.size() + 1;
    for (const auto& [key, rows] : discarded)
        if (!rows.empty()) bytes += 5 + key.size() + 2 + rows.size(); // text header and array delimiters
    response.reserve(bytes);
    response += fields;
    for (const auto& [key, rows] : discarded) {
        if (rows.empty()) continue;
        wire::append_text(response, key);
        response.push_back(wire::kArray);
        response += rows;
        response.push_back(wire::kEnd);
    }
    response.push_back(wire::kEnd);
    return {ok ? 0 : 1, std::move(response)};
}

bool uncertain_volume_password(const sunpack::sevenzip::ExtractArchiveResult& result,
                               const sunpack::sevenzip::ExtractionReplay& replay) {
    using namespace sunpack::sevenzip;
    return result.encrypted && result.password_crc_proven_items == 0 &&
        !FAILED(result.input_trace.read_hresult) && result.status != PasswordTestStatus::Error &&
        (result.failure_stage == "item_extract" || result.failure_stage == "archive_open") &&
        // Header decryption can fail during Open without an item callback,
        // so no operation_result/password_rejected receipt exists yet. A
        // password diagnosis from bytes actually read in a variable member
        // belongs to this composition, not to every remaining composition.
        (result.wrong_password || result.password_rejected || result.operation_result == kOpWrongPassword ||
         result.operation_result == kOpCrcError || result.operation_result == kOpDataError ||
         result.operation_result == kOpUnexpectedEnd || result.operation_result == kOpHeadersError) &&
        replay.uncertain_read.load(std::memory_order_relaxed);
}

bool volume_composition_failure(const sunpack::sevenzip::ExtractArchiveResult& result,
                                const sunpack::sevenzip::ExtractionReplay& replay,
                                bool password_verified, bool membership_failure) {
    using namespace sunpack::sevenzip;
    if (result.status == PasswordTestStatus::Ok ||
        result.unsupported_method || result.status == PasswordTestStatus::Error ||
        (FAILED(result.input_trace.read_hresult) && result.missing_volume_evidence != "open_volume_file_missing")) return false;
    const bool can_attribute_to_volume = membership_failure || password_verified || result.password_crc_proven_items != 0 ||
        uncertain_volume_password(result, replay);
    if (!can_attribute_to_volume && (result.encrypted || result.wrong_password || result.password_rejected)) return false;
    if (result.missing_volume) return true;
    if (result.failure_stage != "archive_open" && result.failure_stage != "item_extract") return false;
    if (result.failure_kind != "structure_recognition" && result.failure_kind != "checksum_error" &&
        result.failure_kind != "data_error" && result.failure_kind != "corrupted_data" && result.failure_kind != "headers_error" &&
        !(can_attribute_to_volume && result.failure_kind == "encrypted_or_wrong_password") &&
        result.failure_kind != "unexpected_end" && result.failure_kind != "missing_volume_or_tail") return false;
    // Binary readers record whether a variable source/range participated.
    // Seeks, fixed tails and failures confined to the fixed head are not proof.
    return membership_failure || replay.uncertain_read.load(std::memory_order_relaxed);
}

bool unconfirmed_volume_failure(const sunpack::sevenzip::ExtractArchiveResult& result,
                                const sunpack::sevenzip::ExtractionReplay& replay, bool password_verified) {
    using namespace sunpack::sevenzip;
    if (!replay.has_unconfirmed_volumes || result.status != PasswordTestStatus::Damaged ||
        result.missing_volume || FAILED(result.input_trace.read_hresult) ||
        (result.encrypted && !password_verified && !result.password_crc_proven_items &&
            !replay.failed_member_passed_verifier)) return false;
    if (result.failure_stage == "item_extract")
        return replay.failed_member_read_unconfirmed.value_or(false);
    return result.failure_stage == "archive_open" && replay.member_read_unconfirmed.load(std::memory_order_relaxed);
}

using RequestExecution = std::variant<RequestOutcome, sunpack::sevenzip::ExtractArchiveResult>;

RequestExecution execute_request(
    WorkerRequest& request,
    // The registry lease in worker_loop covers the output-volume writer.
    const std::shared_ptr<sunpack::sevenzip::AsyncFileWriter>& shared_writer,
    const std::shared_ptr<std::atomic<bool>>& cancel_token
) {
    using namespace sunpack::sevenzip;

    const std::string& job_id = request.job_id;
    if (auto *memory = current_native_memory_job(); memory && memory->revoked.load(std::memory_order_acquire))
        return RequestOutcome{kMemoryRetry, {}};
    if (cancel_token && cancel_token->load(std::memory_order_acquire)) {
        return interrupted_result(job_id);
    }

    const std::wstring& archive_path = request.archive_input.archive_path;
    const std::wstring& output_dir = request.output_dir;
    const std::wstring empty_password;
    const std::wstring& password = request.verified_password ? *request.verified_password : empty_password;
    const std::wstring& format_hint = request.archive_input.format_hint;
    const std::wstring& codepage = request.codepage;
    const std::vector<std::wstring>& password_candidates = request.password_candidates;
    if (archive_path.empty() || (!request.scan_only && output_dir.empty())) {
        NativeMemoryScope response_memory(nullptr);
        return RequestOutcome{2,
            (wire::object() + wire::key("type") + wire::text("result") + wire::key("job_id")) + wire::text(job_id) +
            (wire::key("status") + wire::text("error") + wire::key("category") + wire::text("invalid_request") + wire::key("message") + wire::text("archive_path is required; extraction also requires output_dir") + wire::end())};
    }

    const bool volume_trials = !request.archive_input.volume_attempts.layouts.empty();
    const bool named_volumes = uses_named_volume_streams(request.archive_input.mode);
    auto progress = [&job_id, last_progress_emit = std::chrono::steady_clock::time_point{},
                     reported_bytes = false, volume_trials](const ExtractProgressEvent& event) mutable {
            if (volume_trials && event.event == "item_failed") return;
            const auto now = std::chrono::steady_clock::now();
            const bool first_bytes = !reported_bytes && event.completed_bytes > 0;
            const bool boundary = event.event == "total" || event.event == "item_failed" ||
                (event.event == "item_start" && event.item_index == 0) ||
                (event.event == "item_done" && event.item_index % 128 == 0);
            if (!first_bytes && !boundary && now - last_progress_emit < std::chrono::milliseconds(100)) return;
            print_frame(
                (wire::object() + wire::key("type") + wire::text("progress") + wire::key("job_id")) + wire::text(job_id) +
                wire::key("completed_bytes") + wire::number(event.completed_bytes) +
                wire::key("total_bytes") + wire::number(event.total_bytes) + wire::end());
            reported_bytes |= first_bytes;
            last_progress_emit = now;
    };

    if (!request.archive_input.validation_error.empty()) {
        NativeMemoryScope response_memory(nullptr);
        return RequestOutcome{2,
            (wire::object() + wire::key("type") + wire::text("result") + wire::key("job_id")) + wire::text(job_id) +
            (wire::key("status") + wire::text("error") + wire::key("category") + wire::text("invalid_request") + wire::key("message")) +
            wire::text(request.archive_input.validation_error) + wire::end()};
    }
    if (request.scan_only) return scan_request(request, cancel_token.get());
    auto* volume_replay = current_extraction_replay;
    WorkerArchiveInput selected_input;
    if (volume_trials) {
        auto& cursor = volume_replay->volumes;
        if (!cursor.started) {
            const auto root = std::filesystem::path(win32_extended_path(output_dir));
            const bool output_owned = directory_is_empty_or_missing(root);
            if (!output_owned) {
                NativeMemoryScope response_memory(nullptr);
                return RequestOutcome{2, (wire::object() + wire::key("type") + wire::text("result") + wire::key("job_id")) + wire::text(job_id) +
                    (wire::key("status") + wire::text("failed") + wire::key("failure_stage") + wire::text("output_prepare") + wire::key("failure_kind") + wire::text("output_filesystem") + wire::key("message") + wire::text("volume composition trials require an empty output directory") + wire::end())};
            }
            auto& plan = request.archive_input.volume_attempts;
            {
                // The derived tables have the same lifetime as the queued request.
                // Keep them on the request allocator even though only extraction needs them.
                NativeMemoryScope request_memory(nullptr);
                plan.prepare();
            }
            cursor.reserve(plan);
            cursor.started = true;
        }
        if (named_volumes) volume_replay->named_variation = &request.archive_input.volume_attempts.variation;
    }
    const auto& archive_input = volume_trials ? selected_input : request.archive_input;
    std::vector<PreparedAttempt> prepared_attempts;
    VolumeAttemptCursor lookahead;
    const bool unique_volume_choice = volume_trials && request.archive_input.volume_attempts.layouts.size() == 1 &&
        request.archive_input.volume_attempts.minimum_slots_for(0) == request.archive_input.volume_attempts.layouts[0].size() &&
        std::all_of(request.archive_input.volume_attempts.layouts[0].begin(), request.archive_input.volume_attempts.layouts[0].end(),
            [&](const auto& slot) { return request.archive_input.volume_attempts.domains[slot.domain].size() == 1; });
    std::optional<PasswordTestResult> selected_probe;
    std::optional<VolumeProbeCache> proof_cache;
    if (volume_trials) proof_cache.emplace(request.archive_input.volume_attempts);
#ifdef SUP7Z_DEBUG
    const bool measure_resolution = pipeline_timing_enabled();
    unsigned int extract_calls = 0;
#endif
    auto extract_with_password = [&](const std::wstring& selected_password) {
#ifdef SUP7Z_DEBUG
        if (measure_resolution) ++extract_calls;
#endif
        if (volume_trials) volume_replay->volume_output_started = true;
        if (volume_replay) {
            volume_replay->failed_member_read_unconfirmed.reset();
            volume_replay->failed_member_passed_verifier = false;
            volume_replay->member_read_unconfirmed.store(false, std::memory_order_relaxed);
        }
        // The callback is synchronous and its emit() serializes calls. Each
        // password/composition keeps its own progress counters on this stack.
        auto attempt_progress = progress;
        return extract_archive(archive_input.archive_path, archive_input.part_paths, archive_input.ranges,
            format_hint, selected_password, output_dir, codepage, shared_writer,
            request.report_progress ? ExtractProgressCallback{std::ref(attempt_progress)} : ExtractProgressCallback{},
            archive_input.canonical_names, request.archive_input.mode, cancel_token,
            request.output_inventory);
    };

    ExtractArchiveResult result;
    bool membership_failure = false;
    for (;;) {
        if (volume_trials) {
            auto& cursor = volume_replay->volumes;
            if (cursor.needs_next) {
                if (prepared_attempts.empty() && !(unique_volume_choice &&
                    request.password_count(request.passwords_for_layout(0)) <= 1)) {
                    if (request.report_progress) progress({"total", 0, 0, 0});
                    lookahead = cursor;
                    prepared_attempts = probe_volume_wave(request, lookahead, cancel_token.get(), *proof_cache);
                    // Consume in relation order while releasing each result.
                    std::reverse(prepared_attempts.begin(), prepared_attempts.end());
#ifdef SUP7Z_DEBUG
                    volume_replay->scheduled_volume_probes += proof_cache->scheduled_probes;
                    proof_cache->scheduled_probes = 0;
#endif
                }
                const bool found = cursor.next(request.archive_input.volume_attempts, cancel_token.get());
                if (!found) {
                    if (cancel_token && cancel_token->load(std::memory_order_acquire)) return interrupted_result(job_id);
                    result.status = PasswordTestStatus::Damaged;
                    const bool ambiguous = volume_replay->volume_password_ambiguous;
                    result.missing_volume = !ambiguous;
                    result.damaged = true;
                    result.wrong_password = result.password_rejected = result.password_candidates_all_rejected = false;
                    result.missing_volume_evidence = ambiguous ? "" : "volume_attempts_exhausted";
                    if (result.failure_stage.empty()) result.failure_stage = "archive_open";
                    if (ambiguous || !membership_failure)
                        result.failure_kind = ambiguous ? "password_or_volume_inconclusive" : "missing_volume";
                    result.message = ambiguous ? "password or volume composition remains unconfirmed" :
                        "no supplied volume composition completed the archive";
                    break;
                }
                cursor.discard_pending = cursor.attempts > 1;
                result = ExtractArchiveResult{};
                selected_probe.reset();
                if (!prepared_attempts.empty() && prepared_attempts.back().layout == cursor.layout &&
                    prepared_attempts.back().sources == cursor.selected) {
                    selected_probe = std::move(prepared_attempts.back().probe);
                    prepared_attempts.pop_back();
                } else prepared_attempts.clear();
            }
            if (cursor.discard_pending) {
                const auto error = volume_replay->volume_output_started ? discard_candidate_output(output_dir) : std::error_code{};
                if (error) {
                    result.status = PasswordTestStatus::Error;
                    result.failure_stage = "candidate_cleanup";
                    result.failure_kind = "output_filesystem";
                    result.message = error.message();
                    break;
                }
                volume_replay->clear_output();
                volume_replay->volume_output_started = false;
                volume_replay->uncertain_read.store(false, std::memory_order_relaxed);
                volume_replay->candidate_index = 0;
                volume_replay->confirmed_candidate_index = -1;
                volume_replay->screened_candidates.clear();
                volume_replay->password_probe_done = false;
                volume_replay->volume_password_uncertain = false;
                volume_replay->candidates_started = volume_replay->candidate_output_owned = volume_replay->candidate_discard_pending = false;
                volume_replay->candidate_decoder_uncertain = false;
                cursor.discard_pending = false;
            }
        }
        if (!volume_trials && !archive_input.missing_volume_number && password_candidates.size() > 1 &&
            (!volume_replay || !volume_replay->password_probe_done)) {
            if (request.report_progress) progress({"total", 0, 0, 0});
            selected_probe = test_password_batch(archive_input.archive_path, archive_input.part_paths,
                archive_input.ranges, format_hint, password_candidates.data(), password_candidates.size(), archive_input.canonical_names,
                false, false, nullptr, nullptr, true, false, request.archive_input.mode);
        }
        // Probe lanes share the job budget. An interrupted decoder cannot
        // establish a password/volume rejection; replay the same cursor.
        if (auto* memory = current_native_memory_job()) {
            if (memory->denied.load(std::memory_order_acquire) && !memory->revoked.load(std::memory_order_acquire))
                memory->owner.retry(*memory);
            if (memory->revoked.load(std::memory_order_acquire)) return RequestOutcome{kMemoryRetry, {}};
        }
        if (cancel_token && cancel_token->load(std::memory_order_acquire)) return interrupted_result(job_id);
        if (selected_probe && rejects_volume_attempt(*selected_probe)) {
            if (volume_trials) {
#ifdef SUP7Z_DEBUG
                ++volume_replay->rejected_compositions;
#endif
                volume_replay->volume_password_ambiguous |=
                    !request.verified_password && selected_probe->status == PasswordTestStatus::WrongPassword;
                auto& cursor = volume_replay->volumes;
                const auto& plan = request.archive_input.volume_attempts;
                const auto prefix = observed_prefix_size(*selected_probe, cursor.selected.size());
                if ((selected_probe->rejects_fixed_geometry || prefix) && proof_cache->can_skip_suffix(plan, cursor.layout)) {
                    if (selected_probe->rejects_fixed_geometry) {
                        while (!prepared_attempts.empty() && prepared_attempts.back().layout == cursor.layout)
                            prepared_attempts.pop_back();
                        cursor.skip_layout();
                    } else {
                        while (!prepared_attempts.empty() && prepared_attempts.back().layout == cursor.layout &&
                            same_volume_prefix(cursor.selected, prepared_attempts.back().sources, prefix))
                            prepared_attempts.pop_back();
                        cursor.skip_suffix(plan, prefix - 1);
                    }
                }
                volume_replay->volumes.needs_next = true;
                continue;
            }
            result = password_candidate_failure(*selected_probe);
            break;
        }
        // Only rejection and suffix skipping need this copy of the read set.
        if (selected_probe) selected_probe->observed_volume_slots.reset();
#ifdef SUP7Z_DEBUG
        unsigned long long probe_qpc = 0;
        int probe_index = -1;
        if (measure_resolution && selected_probe && selected_probe->status == PasswordTestStatus::Ok &&
            selected_probe->encrypted && !selected_probe->weak_match && selected_probe->matched_index >= 0) {
            probe_qpc = resolution_qpc();
            probe_index = selected_probe->matched_index;
        }
#endif
        // Publish completed screening before the extraction-side allocations
        // so a retry keeps the same confirmed or narrowed candidate domain.
        if (volume_replay && volume_replay->confirmed_candidate_index < 0 && selected_probe &&
            selected_probe->status == PasswordTestStatus::Ok && selected_probe->encrypted && !selected_probe->weak_match) {
            volume_replay->confirmed_candidate_index = selected_probe->matched_index;
        }
        if (volume_replay && selected_probe && !volume_replay->password_probe_done) {
            volume_replay->screened_candidates = std::move(selected_probe->possible_candidates);
            volume_replay->password_probe_done = true;
        }
        if (volume_trials) {
            const auto& cursor = volume_replay->volumes;
            const auto& plan = request.archive_input.volume_attempts;
            // Keep the scratch cursor while rejecting a wave. The extraction
            // itself has no use for a second copy of the search state.
            lookahead = VolumeAttemptCursor{};
#ifdef SUP7Z_DEBUG
            ++volume_replay->prepared_compositions;
#endif
            select_volume_attempt(request.archive_input, cursor.layout, cursor.selected, selected_input);
            auto& uncertainty = volume_replay->uncertain_ranges;
            uncertainty.clear();
            const auto logical_count = named_volumes
                ? (std::min)(std::size_t{1}, selected_input.ranges.size()) : selected_input.ranges.size();
            unsigned long long offset = 0;
            bool variable_offset = false;
            for (std::size_t i = 0; !selected_input.missing_volume_number && i < logical_count; ++i) {
                const auto& range = selected_input.ranges[i];
                const auto length = range.has_end ? (std::min)(range.end - range.start, UINT64_MAX - offset) : UINT64_MAX - offset;
                const auto& variation = plan.variation[i];
                if (variation.variable || variable_offset) {
                    if (!uncertainty.empty() && uncertainty.back().end == offset)
                        uncertainty.back().end += length;
                    else uncertainty.push_back({offset, offset + length, i});
                }
                variable_offset |= variation.variable_length || variation.length != length;
                offset += length;
            }
        }
        if (volume_replay) {
            // PKZIP disk membership belongs to this selection, and is the
            // same for every password tried against it.
            const auto& parts = archive_input.ranges;
            volume_replay->has_unconfirmed_volumes = !archive_input.missing_volume_number &&
                format_hint == L"zip" && named_volumes && parts.size() > 1 &&
                std::any_of(parts.begin() + 1, parts.end(), [](const auto& part) { return part.unconfirmed_volume; });
        }
        const auto* domain = volume_trials ? request.passwords_for_layout(volume_replay->volumes.layout) : nullptr;
        if (archive_input.missing_volume_number > 0) {
            result.status = PasswordTestStatus::Damaged;
            result.damaged = true;
            result.missing_volume = true;
            result.missing_volume_evidence = "structured_volume_gap";
            result.failure_stage = "archive_open";
            result.failure_kind = "missing_volume";
            result.message = "structured volume " + std::to_string(archive_input.missing_volume_number) + " is missing";
        } else if (password_candidates.empty()) {
            result = extract_with_password(password);
        } else if (volume_replay && volume_replay->confirmed_candidate_index >= 0) {
            const auto index = volume_replay->confirmed_candidate_index;
            result = extract_with_password(password_candidates[index]);
            result.matched_index = index;
        } else {
            auto *replay = current_extraction_replay;
            // Existing outputs belong to a continuation/user. Keep the read-only
            // diagnostic fallback there; fresh outputs can confirm by extracting.
            const auto* remaining = replay && !replay->screened_candidates.empty() ? &replay->screened_candidates :
                selected_probe && !selected_probe->possible_candidates.empty() ? &selected_probe->possible_candidates : domain;
            const auto count = request.password_count(remaining);
            if (count > 1 && replay && !replay->candidates_started) {
                const auto root = std::filesystem::path(win32_extended_path(output_dir));
                replay->candidate_output_owned = directory_is_empty_or_missing(root);
                replay->candidates_started = true;
            }
            const bool direct_candidates = count == 1 ||
                (replay && replay->candidate_output_owned);
            if (!direct_candidates) {
                const auto probe = selected_probe && (selected_probe->status == PasswordTestStatus::Ok ||
                    (selected_probe->password_independent_failure && selected_probe->status == PasswordTestStatus::Error)) ?
                    std::move(*selected_probe) :
                    test_password_batch(archive_input.archive_path, archive_input.part_paths, archive_input.ranges,
                        format_hint, password_candidates.data(), count, archive_input.canonical_names, false, true,
                        remaining ? remaining->data() : nullptr, nullptr, false, false, request.archive_input.mode);
                if (probe.status != PasswordTestStatus::Ok || probe.matched_index < 0 ||
                    static_cast<std::size_t>(probe.matched_index) >= password_candidates.size()) {
                    result = password_candidate_failure(probe);
                } else {
#ifdef SUP7Z_DEBUG
                    if (measure_resolution && probe.encrypted && !probe.weak_match && !probe_qpc) {
                        probe_qpc = resolution_qpc();
                        probe_index = probe.matched_index;
                    }
#endif
                    if (replay && probe.encrypted && !(current_native_memory_job() &&
                        current_native_memory_job()->revoked.load(std::memory_order_acquire)))
                        replay->confirmed_candidate_index = probe.matched_index;
                    result = extract_with_password(password_candidates[probe.matched_index]);
                    result.matched_index = probe.matched_index;
                }
            } else {
                auto candidate = remaining ? remaining->begin() : std::vector<std::size_t>::const_iterator{};
                const auto next_candidate = [&](std::size_t first) {
                    if (!remaining) return first;
                    const auto end = remaining->end();
                    if (candidate != end && *candidate < first) {
                        ++candidate;
                        if (candidate != end && *candidate < first) candidate = std::lower_bound(candidate, end, first);
                    }
                    return candidate == end ? password_candidates.size() : *candidate;
                };
                std::size_t index = replay ? replay->candidate_index : 0;
                if (!replay || !replay->candidate_discard_pending) index = next_candidate(index);
                while (index < password_candidates.size() || (replay && replay->candidate_discard_pending)) {
                    if (replay && replay->candidate_discard_pending) {
                        const auto error = discard_candidate_output(output_dir);
                        if (error) {
                            result = ExtractArchiveResult{};
                            result.status = PasswordTestStatus::Error;
                            result.failure_stage = "candidate_cleanup";
                            result.failure_kind = "output_filesystem";
                            result.message = error.message();
                            break;
                        }
                        replay->clear_output();
                        replay->candidate_discard_pending = false;
                        replay->candidate_index = index = next_candidate(index + 1);
                        continue;
                    }
                    if (cancel_token && cancel_token->load(std::memory_order_acquire)) break;
                    // A complete member proof makes further candidate trials unnecessary.
                    if (selected_probe && selected_probe->status == PasswordTestStatus::Ok &&
                        selected_probe->matched_index > static_cast<int>(index)) {
                        index = static_cast<std::size_t>(selected_probe->matched_index);
                    }
                    // Confirmation uses the real extraction and its CRC receipts.
                    if (replay) replay->candidate_index = index;
                    result = extract_with_password(password_candidates[index]);
                    const bool direct_ok = result.status == PasswordTestStatus::Ok;
                    const bool uncertain_password = volume_trials && uncertain_volume_password(result, *volume_replay);
                    if (uncertain_password) volume_replay->volume_password_uncertain = true;
                    // ENC authenticates the password during Open; later MAC/CRC failures are data damage.
                    if (!direct_ok && !uncertain_password && result.encrypted && result.archive_type != L"enc" &&
                        result.password_crc_proven_items == 0 &&
                        !(cancel_token && cancel_token->load(std::memory_order_acquire)) &&
                        result.status != PasswordTestStatus::Error && result.failure_kind != "resource_unavailable" &&
                        !(current_native_memory_job() && current_native_memory_job()->revoked.load(std::memory_order_acquire)) &&
                        !(current_native_memory_job() && current_native_memory_job()->denied.load(std::memory_order_acquire)) &&
                        !(result.status == PasswordTestStatus::WrongPassword && result.operation_result == kOpWrongPassword)) {
                        if (extraction_rejects_password(result)) {
                            result.status = PasswordTestStatus::WrongPassword;
                            result.encrypted = true;
                            result.wrong_password = true;
                            result.password_rejected = true;
                            result.password_candidates_all_rejected = true;
                            result.failure_stage = "password_probe";
                            result.failure_kind = "wrong_password";
                            result.operation_result = kOpWrongPassword;
                            result.message = "wrong password";
                        }
                    }
                    result.matched_index = direct_ok || result.password_crc_proven_items != 0 ? static_cast<int>(index) : -1;
                    if (result.password_crc_proven_items && replay && replay->confirmed_candidate_index < 0) {
                        replay->confirmed_candidate_index = static_cast<int>(index);
                    }
                    result.password_candidates_all_rejected =
                        result.password_candidates_all_rejected || result.wrong_password || result.password_rejected;
                    const bool decoder_uncertain = count > 1 && !request.verified_password && !result.missing_volume &&
                        result.status == PasswordTestStatus::Unsupported &&
                        result.operation_result == kSunpackEncryptedDecoderUnsupported;
                    if (direct_ok || (replay && replay->confirmed_candidate_index >= 0) ||
                        (!result.password_candidates_all_rejected && !uncertain_password && !decoder_uncertain) || count == 1 ||
                        (cancel_token && cancel_token->load(std::memory_order_acquire))) break;
                    // A candidate-dependent decoder result leaves the batch
                    // inconclusive if every other key is rejected.
                    replay->candidate_decoder_uncertain |= decoder_uncertain;
                    // The current attempt has no consumers after this point.
                    // Drop its item inventory before cleanup and the next decoder.
                    result = ExtractArchiveResult{};
                    replay->candidate_discard_pending = true;
                }
                if (index == password_candidates.size()) {
                    PasswordTestResult rejected;
                    if (replay && replay->candidate_decoder_uncertain) {
                        rejected.status = PasswordTestStatus::Unsupported;
                        rejected.archive_type = L"zip";
                        rejected.operation_result = kSunpackEncryptedDecoderUnsupported;
                        rejected.message = "no supported decoder could confirm the password";
                    } else {
                        rejected.status = PasswordTestStatus::WrongPassword;
                        rejected.message = "wrong password";
                    }
                    result = password_candidate_failure(rejected);
                }
            }
        }

        if (volume_replay && volume_replay->receipt_allocation_failed)
            return RequestExecution{std::move(result)};
        if (auto *memory = current_native_memory_job()) {
            if ((result.failure_kind == "resource_unavailable" ||
                 (memory->denied.load(std::memory_order_acquire) && result.status != PasswordTestStatus::Ok)) &&
                !memory->revoked.load(std::memory_order_acquire))
                memory->owner.retry(*memory);
            // An interrupted attempt is internal. Never publish its provisional
            // damage/password/output errors or a final result to the caller.
            if (memory->revoked.load(std::memory_order_acquire) && result.status != PasswordTestStatus::Ok) return RequestOutcome{kMemoryRetry, {}};
        }

        if (cancel_token && cancel_token->load(std::memory_order_acquire)) return interrupted_result(job_id);

        const bool password_verified = request.verified_password || (volume_replay && volume_replay->confirmed_candidate_index >= 0);
        membership_failure = volume_replay && unconfirmed_volume_failure(result, *volume_replay, password_verified);
        if (volume_trials && (uncertain_volume_password(result, *volume_replay) ||
            (volume_replay->volume_password_uncertain && result.password_candidates_all_rejected))) {
            if (!password_verified) volume_replay->volume_password_ambiguous = true;
            result.status = PasswordTestStatus::Damaged;
            result.wrong_password = result.password_rejected = result.password_candidates_all_rejected = false;
            result.failure_stage = "item_extract";
            result.failure_kind = "encrypted_or_wrong_password";
            result.operation_result = kOpDataError;
        }
#ifdef SUP7Z_DEBUG
        if (result.status == PasswordTestStatus::Ok && result.matched_index == probe_index)
            result.resolution_probe_qpc = probe_qpc;
#endif
        if (!volume_trials || !volume_composition_failure(result, *volume_replay, password_verified, membership_failure)) break;
        if (archive_input.missing_volume_number > 0 &&
            std::none_of(request.archive_input.volume_attempts.layouts.begin(), request.archive_input.volume_attempts.layouts.end(),
                [&](const auto& layout) {
                    const auto number = static_cast<unsigned int>(archive_input.missing_volume_number);
                    const auto slot = std::lower_bound(layout.begin(), layout.end(), number,
                        [](const VolumeAttemptSlot& slot, unsigned int number) { return slot.number < number; });
                    return slot != layout.end() && slot->number == number;
                })) break;
        auto& cursor = volume_replay->volumes;
        // Every composition of a sparse layout is missing the same slot.
        // The wave holds just one witness for that layout. Slot 1 instead
        // denotes a candidate-dependent carrier trim failure.
        if (archive_input.missing_volume_number > 1) cursor.skip_layout();
        cursor.needs_next = true;
    }

#ifdef SUP7Z_DEBUG
    result.resolution_extract_calls = extract_calls;
    if (volume_trials) {
        result.resolution_volume_compositions = volume_replay->prepared_compositions;
        result.resolution_volume_probes = volume_replay->scheduled_volume_probes;
    }
#endif
    if (!archive_input.analyzed_missing_volume_evidence.empty()) {
        if (result.missing_volume && result.missing_volume_evidence.empty()) {
            result.missing_volume_evidence = archive_input.analyzed_missing_volume_evidence;
        }

        const bool execution_input_failure =
            (result.failure_stage == "archive_open" || result.failure_stage == "item_extract") &&
            !result.wrong_password &&
            !result.password_rejected &&
            !result.unsupported_method &&
            result.status != PasswordTestStatus::Error &&
            result.status != PasswordTestStatus::Ok;
        if (execution_input_failure) {
            // Rust already proved this split tail from the same structural
            // analysis that produced ArchiveInputDescriptor. Do not perform a
            // second native scan: execute first, then use the analysis fact only
            // to classify a real backend failure. A later-completed archive can
            // therefore still succeed.
            result.status = PasswordTestStatus::Damaged;
            result.damaged = true;
            result.missing_volume = true;
            result.missing_volume_evidence = archive_input.analyzed_missing_volume_evidence;
            result.failure_kind = "missing_volume";
            result.message = "archive split volume appears incomplete";
        }
    }

    if (membership_failure && !result.missing_volume && result.status == PasswordTestStatus::Damaged) {
        result.missing_volume = true;
        result.missing_volume_evidence = "volume_attempts_exhausted";
        result.message = "no supplied volume composition completed the archive";
    }

    return RequestExecution{std::move(result)};
}

RequestOutcome run_request(
    WorkerRequest& request,
    const std::shared_ptr<sunpack::sevenzip::AsyncFileWriter>& shared_writer,
    const std::shared_ptr<std::atomic<bool>>& cancel_token,
    const std::function<void()>& retire_extraction = {}
) {
    using namespace sunpack::sevenzip;
    auto execution = execute_request(request, shared_writer, cancel_token);
    if (auto* finished = std::get_if<RequestOutcome>(&execution)) return std::move(*finished);
    auto& result = std::get<ExtractArchiveResult>(execution);
    const auto& job_id = request.job_id;
    const bool ok = result.status == PasswordTestStatus::Ok;
    const bool include_inventory = request.output_inventory;
    // The request is retired before serializing the manifest. Capture every
    // routing decision while it still belongs to this extraction.
    const bool partial_inventory = !ok && !result.output_trace.items.empty() &&
        (include_inventory || request.from_watch);
    std::string volume_selection;
    if (ok && !request.archive_input.volume_attempts.layouts.empty()) {
        const auto& cursor = current_extraction_replay->volumes;
        volume_selection = wire::key("volume_selection");
        append_volume_selection(volume_selection, cursor.layout, cursor.selected);
    }
    // Only the result inventory and routing ID can be needed while the
    // terminal reply waits for pipe capacity.
    if (retire_extraction) retire_extraction();
    NativeMemoryScope response_memory(nullptr);
    // A preexisting output root needs a directory scan to include its old files.
    std::size_t complete_files = 0;
    const std::string manifest_field = (ok && result.output_inventory_complete) || partial_inventory
        ? wire::key("verified_manifest") + verified_manifest_wire(
            job_id, result, include_inventory || partial_inventory, !ok, complete_files) : "";
    if (!ok && !partial_inventory) {
        complete_files = std::count_if(result.output_trace.items.begin(), result.output_trace.items.end(), verified_file);
    }
    const std::string failure_fields = ok ? "" :
        wire::key("failure_stage") + wire::text(result.failure_stage) +
        wire::key("failure_kind") + wire::text(result.failure_kind) +
        wire::key("hresult") + wire::number(result.hresult) +
        wire::key("operation_result_name") + wire::text(operation_result_name(result.operation_result));
#ifdef SUP7Z_DEBUG
    const std::string input_trace_field = FAILED(result.input_trace.read_hresult) ?
        wire::key("input_trace") + input_trace_wire(result.input_trace) : "";
    const std::string pipeline_timing_field = pipeline_timing_enabled() ?
        wire::key("pipeline_timing") + pipeline_timing_wire(result.pipeline_timing) : "";
    const std::string resolution_field = pipeline_timing_enabled() ?
        wire::key("resolution_probe_qpc") + wire::number(result.resolution_probe_qpc) +
        wire::key("resolution_member_qpc") + wire::number(result.output_trace.resolution_member_qpc) +
        wire::key("resolution_decode_qpc") + wire::number(result.resolution_decode_qpc) +
        wire::key("resolution_extract_calls") + wire::number(result.resolution_extract_calls) +
        wire::key("resolution_volume_compositions") + wire::number(result.resolution_volume_compositions) +
        wire::key("resolution_volume_probes") + wire::number(result.resolution_volume_probes) : "";
#endif
    return {ok ? 0 : 1,
        (wire::object() + wire::key("type") + wire::text("result") + wire::key("job_id")) + wire::text(job_id) +
        wire::key("status") + wire::text(ok ? "ok" : "failed") +
        wire::key("native_status") + wire::text(status_name(result.status)) +
        wire::key("encrypted") + wire::boolean(result.encrypted) +
        wire::key("damaged") + wire::boolean(result.damaged) +
        wire::key("checksum_error") + wire::boolean(result.checksum_error) +
        wire::key("missing_volume") + wire::boolean(result.missing_volume) +
        wire::key("missing_volume_evidence") + wire::text(result.missing_volume_evidence) +
        wire::key("missing_volume_name") + wire::text(wide_to_utf8(result.missing_volume_name)) +
        wire::key("wrong_password") + wire::boolean(result.wrong_password) +
        wire::key("password_rejected") + wire::boolean(result.password_rejected) +
        wire::key("password_crc_proven_items") + wire::number(result.password_crc_proven_items) +
        wire::key("password_candidates_all_rejected") + wire::boolean(result.password_candidates_all_rejected) +
        wire::key("matched_index") + wire::number(result.matched_index) +
        wire::key("unsupported_method") + wire::boolean(result.unsupported_method) +
        wire::key("recovered_complete_files") + wire::number(complete_files) +
        volume_selection +
        wire::key("archive_type") + wire::text(wide_to_utf8(result.archive_type)) +
        manifest_field +
        wire::key("message") + wire::text(result.message) +
        failure_fields
#ifdef SUP7Z_DEBUG
        + input_trace_field + pipeline_timing_field + resolution_field
#endif
        + wire::end()};
}

std::size_t native_logical_processor_count() noexcept {
    const DWORD active_processors = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (active_processors != 0) {
        return static_cast<std::size_t>(active_processors);
    }
    const unsigned hardware = std::thread::hardware_concurrency();
    return hardware == 0 ? std::size_t{2} : hardware;
}

std::size_t native_worker_capacity() {
    // The runtime accounts for hard affinity, default CPU sets and SMT once
    // at launch. Standalone worker tools retain their topology fallback.
    const auto capacity = [](const char* key) -> std::size_t {
        const char* value = std::getenv(key);
        if (!value) return 0;
        const auto end = value + std::char_traits<char>::length(value);
        std::size_t n = 0;
        const auto parsed = std::from_chars(value, end, n);
        return parsed.ec == std::errc{} && parsed.ptr == end && n <= native_logical_processor_count() ? n : 0;
    };
#ifdef SUP7Z_DEBUG
    if (const auto n = capacity("SUNPACK_TEST_WORKER_CAPACITY")) return n;
#endif
    if (const auto n = capacity("SUNPACK_NATIVE_CPU_CAPACITY")) return n;
    DWORD bytes = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &bytes);
    if (bytes != 0) {
        // The topology records have variable lengths (one or more processor groups).
        std::vector<std::byte> topology(bytes);
        if (GetLogicalProcessorInformationEx(RelationProcessorCore,
                reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(topology.data()), &bytes)) {
            std::size_t cores = 0;
            for (std::size_t offset = 0; offset < bytes;) {
                if (bytes - offset < 2 * sizeof(DWORD)) return native_logical_processor_count();
                const auto &entry = *reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX *>(
                    topology.data() + offset);
                if (entry.Size < 2 * sizeof(DWORD) || entry.Size > bytes - offset)
                    return native_logical_processor_count();
                cores += entry.Relationship == RelationProcessorCore;
                offset += entry.Size;
            }
            if (cores != 0) return cores;
        }
    }
    return native_logical_processor_count();
}

bool apply_native_process_mode(std::string_view mode) noexcept {
    HANDLE process = GetCurrentProcess();
    if (mode == "background") {
        SetPriorityClass(process, NORMAL_PRIORITY_CLASS);
        if (SetPriorityClass(process, PROCESS_MODE_BACKGROUND_BEGIN) != 0) {
            return true;
        }
        return SetPriorityClass(process, BELOW_NORMAL_PRIORITY_CLASS) != 0;
    }
    SetPriorityClass(process, PROCESS_MODE_BACKGROUND_END);
    const DWORD requested = mode == "high"
        ? HIGH_PRIORITY_CLASS
        : NORMAL_PRIORITY_CLASS;
    return SetPriorityClass(process, requested) != 0;
}

class NativeJobExecutor final {
public:
    NativeJobExecutor(
        std::size_t worker_count,
        std::uint64_t memory_reserve_bytes
    )
        : writer_registry_(
              sunpack::sevenzip::configured_async_writer_config(),
              [this](const sunpack::sevenzip::VolumeSpaceTransition &transition) {
                  on_space_event(transition);
              },
              [this] { space_monitor_.wake(); }),
          memory_(memory_reserve_bytes, [this] { writer_registry_.reclaim_idle_memory(); }),
          space_monitor_(
              sunpack::sevenzip::VolumeSpaceMonitor::configured_options(),
              [this] { return writer_registry_.blocked_volumes(); },
              [this](const sunpack::sevenzip::VolumeSpaceTransition &transition) {
                  on_space_event(transition);
              }),
          worker_count_(worker_count),
          cpu_budget_(
              worker_count_,
              &NativeJobExecutor::on_cpu_capacity_available,
              this) {
        workers_.reserve(worker_count_);
        try {
            for (std::size_t index = 0; index < worker_count_; ++index) {
                workers_.emplace_back([this] { worker_loop(); });
            }
            monitor_thread_ = std::thread([this] { monitor_loop(); });
        } catch (...) {
            // A failed constructor does not run ~NativeJobExecutor. Drain
            // threads already started before their joinable handles unwind.
            stop();
            throw;
        }
    }

    ~NativeJobExecutor() { stop(); }

    NativeJobExecutor(const NativeJobExecutor&) = delete;
    NativeJobExecutor& operator=(const NativeJobExecutor&) = delete;

    void submit(WorkerRequest&& request) {
        const std::string job_id = request.job_id;
        bool rejected_for_capacity = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stopping_) {
                return;
            }
            if (queued_job_count_locked() >= kQueueCapacity) {
                any_job_failed_ = true;
                rejected_for_capacity = true;
            } else {
                auto control = std::make_shared<JobControl>();
                enqueue_locked({std::move(request), control}, false);
                if (!job_id.empty()) {
                    try {
                        std::lock_guard<std::mutex> cancel_lock(cancel_mutex_);
                        cancel_tokens_.insert_or_assign(job_id, control);
                    } catch (...) {
                        withdraw_locked(*control);
                        throw;
                    }
                }
                refresh_output_drain_backlog_locked();
                if (drain_loans_ != 0) spare_condition_.notify_one();
            }
        }

        if (rejected_for_capacity) {
            request = {};
            print_frame(
                (wire::object() + wire::key("type") + wire::text("result") + wire::key("job_id")) + wire::text(job_id) +
                (wire::key("status") + wire::text("failed") + wire::key("native_status") + wire::text("backpressure") + wire::key("retryable") + wire::boolean(true) + wire::key("failure_stage") + wire::text("native_admission") + wire::key("failure_kind") + wire::text("queue_capacity") + wire::key("message") + wire::text("native job queue is full") + wire::end()));
            print_job_event(job_id, "job_finished");
            return;
        }

        condition_.notify_one();
        // Native now owns the request. Send outside the scheduler lock, even
        // if a worker has already begun or completed this accepted job.
        print_job_event(job_id, "job_accepted");
    }

    void cancel(const std::string& job_id) noexcept {
        std::shared_ptr<JobControl> control;
        std::shared_ptr<sunpack::sevenzip::AsyncFileWriter> writer_to_wake;
        {
            std::lock_guard<std::mutex> lock(cancel_mutex_);
            const auto found = cancel_tokens_.find(job_id);
            if (found == cancel_tokens_.end()) {
                return;
            }
            control = found->second;
            control->request_cancel();
            writer_to_wake = control->writer.lock();
        }
        // Withdraw a queued job immediately, even while all CPU credits are in use.
        std::optional<Job> withdrawn;
        bool drained = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (control->queued) {
                withdrawn.emplace(withdraw_locked(*control));
                refresh_output_drain_backlog_locked();
                drained = queues_empty_locked() && active_jobs_ == 0 && parked_jobs_ == 0;
                if (drain_loans_ != 0) spare_condition_.notify_one();
            }
        }
        if (withdrawn) {
            if (withdrawn->execution) memory_.end(withdrawn->execution->memory);
            erase_cancel_token(job_id, *control);
            withdrawn.reset();
            writer_to_wake.reset();
            print_frame((wire::object() + wire::key("type") + wire::text("result") + wire::key("job_id")) + wire::text(job_id) +
                (wire::key("status") + wire::text("cancelled") + wire::key("native_status") + wire::text("cancelled") + wire::key("hresult") + wire::number(-2147467260) + wire::end()));
            print_job_event(job_id, "job_finished");
            if (drained) drain_condition_.notify_all();
            return;
        }
        memory_.changed();
        // Wake only the facility this job writes to, whose producer may be parked in that backpressure wait; a reclaimed facility leaves an expired weak_ptr.
        if (writer_to_wake) {
            writer_to_wake->wake_waiters();
        }
    }

    bool had_job_failure() const noexcept { return any_job_failed_; }

    void notify_output_failure() noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        drain_condition_.notify_all();
    }

    // Normal shutdown and stdin EOF drain first; destructor fallback cancels.
    // Terminal conditions must be set before waking, otherwise a worker parked on a volume space gate never sees the stop and join blocks forever.
    void stop(bool cancel_pending_jobs = true) noexcept {
        if (!cancel_pending_jobs) {
            // Keep the monitor sampling so jobs blocked on a full disk can finish draining.
            std::unique_lock<std::mutex> lock(mutex_);
            drain_condition_.wait(lock, [this] {
                return g_output.failed() || (queues_empty_locked() && active_jobs_ == 0 && parked_jobs_ == 0);
            });
            cancel_pending_jobs = g_output.failed();
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stopping_) {
                return;
            }
            stopping_ = true;
        }
        if (cancel_pending_jobs) {
            {
                std::lock_guard<std::mutex> cancel_lock(cancel_mutex_);
                for (auto& entry : cancel_tokens_) entry.second->request_cancel();
            }
            // Publish every token first, then scan each volume's jobs once.
            // The writer also signals its directory and IOCP space waiters.
            writer_registry_.wake_all_writers();
        }
        space_monitor_.stop();
        condition_.notify_all();
        spare_condition_.notify_all();
        memory_.stop();
        if (monitor_thread_.joinable()) {
            monitor_thread_.join();
        }
        for (auto& worker : workers_) {
            if (worker.joinable()) {
                worker.join();
            }
        }
        workers_.clear();
        for (auto &worker : spare_workers_) if (worker.joinable()) worker.join();
        spare_workers_.clear();
        g_output.finish();
        // All leases are released by now (worker threads joined, a lease never outlives its job); the registry mutex is not held here.
        writer_registry_.shutdown();
    }

private:
    struct JobExecution {
        struct InputStamp {
            // Vector elements keep their addresses when the request moves
            // between the executor and its queues. The inline entry path
            // moves with the request object and is read from it on replay.
            const std::wstring* part_path = nullptr;
            // Ordinary attempts only need the inexpensive attributes. At
            // withdrawal replace them with the same generation used by read views.
            std::variant<std::monostate, WIN32_FILE_ATTRIBUTE_DATA, sunpack::sevenzip::FileGeneration> version;
        };
        static bool read_stamp(const std::wstring& path, WIN32_FILE_ATTRIBUTE_DATA& data) {
            const auto native_path = sunpack::sevenzip::win32_extended_path(path);
            return GetFileAttributesExW(native_path.c_str(), GetFileExInfoStandard, &data) != FALSE;
        }
        JobExecution(sunpack::sevenzip::NativeMemoryManager &manager, const WorkerRequest &request) : memory(manager) {
            if (!request.scan_only) replay.emplace();
            std::wstring_view first_path;
            std::optional<std::unordered_set<std::wstring_view>> additional_paths;
            const auto& input = request.archive_input;
            const auto remember = [&](const std::wstring& path, const sunpack::sevenzip::ReadView* view) {
                if (path.empty() || path == first_path) return;
                if (first_path.empty()) {
                    first_path = path;
                } else {
                    if (!additional_paths) additional_paths.emplace();
                    if (!additional_paths->insert(path).second) return;
                }
                auto& stamp = inputs.emplace_back();
                if (path != input.archive_path) stamp.part_path = &path;
                if (view && view->file_generation) {
                    stamp.version = sunpack::sevenzip::FileGeneration{*view->file_generation, view->physical_size};
                } else {
                    WIN32_FILE_ATTRIBUTE_DATA data;
                    if (read_stamp(path, data)) stamp.version = data;
                }
            };
            // Prefer the generation already bound by Rust, including the head
            // that may also be listed as the request's inline entry path.
            for (const auto& range : input.volume_attempts.sources) remember(range.path, range.view.get());
            for (const auto& range : input.ranges) remember(range.path, range.view.get());
            for (const auto& path : input.part_paths) remember(path, nullptr);
            remember(input.archive_path, nullptr);
        }
        bool verify_inputs(const WorkerArchiveInput& input, bool resuming) {
            using namespace sunpack::sevenzip;
            for (auto& stamp : inputs) {
                if (!resuming && !std::holds_alternative<WIN32_FILE_ATTRIBUTE_DATA>(stamp.version)) continue;
                const auto& path = stamp.part_path ? *stamp.part_path : input.archive_path;
                if (std::holds_alternative<std::monostate>(stamp.version)) {
                    WIN32_FILE_ATTRIBUTE_DATA data;
                    if (read_stamp(path, data)) return false;
                    continue;
                }
                HANDLE file = INVALID_HANDLE_VALUE;
                if (FAILED(open_input_file(file, path, 0, FILE_READ_ATTRIBUTES))) return false;
                FileGeneration current;
                FILE_BASIC_INFO basic;
                const auto hr = current.read(file, basic);
                CloseHandle(file);
                if (FAILED(hr)) return false;
                if (const auto* initial = std::get_if<WIN32_FILE_ATTRIBUTE_DATA>(&stamp.version)) {
                    const auto same_time = [](FILETIME time, LARGE_INTEGER actual) {
                        return time.dwLowDateTime == actual.LowPart && time.dwHighDateTime == DWORD(actual.HighPart);
                    };
                    if (current.size != ((std::uint64_t(initial->nFileSizeHigh) << 32) | initial->nFileSizeLow) ||
                        !same_time(initial->ftLastWriteTime, basic.LastWriteTime) ||
                        !same_time(initial->ftCreationTime, basic.CreationTime)) return false;
                    stamp.version = current;
                } else {
                    const auto& saved = std::get<FileGeneration>(stamp.version);
                    if (current.size != saved.size || current.stamp != saved.stamp) return false;
                }
            }
            return true;
        }
        sunpack::sevenzip::NativeMemoryJob memory;
        std::optional<sunpack::sevenzip::ExtractionReplay> replay;
        std::vector<InputStamp> inputs;
        std::uint64_t memory_episode = 0;
    };

    struct JobControl;

    struct Job {
        WorkerRequest request;
        std::shared_ptr<JobControl> control;
        std::unique_ptr<JobExecution> execution;
    };

    using JobQueue = std::list<Job>;

    struct JobControl {
        // The queue mutex protects the iterator. The cancel mutex protects
        // the weak references used only to signal the current attempt.
        std::optional<JobQueue::iterator> queued;
        std::atomic<bool> cancelled{false};
        std::weak_ptr<std::atomic<bool>> attempt_cancel;
        std::weak_ptr<sunpack::sevenzip::AsyncFileWriter> writer;

        void request_cancel() noexcept {
            cancelled.store(true, std::memory_order_release);
            if (auto attempt = attempt_cancel.lock()) attempt->store(true, std::memory_order_release);
        }
    };

    JobQueue& queue_for(const Job& job) noexcept {
        return job.request.from_watch ? background_queue_ : foreground_queue_;
    }

    void enqueue_locked(Job&& job, bool replay) {
        auto& queue = queue_for(job);
        const auto entry = queue.insert(replay ? queue.begin() : queue.end(), std::move(job));
        entry->control->queued = entry;
    }

    Job withdraw_locked(JobControl& control) noexcept {
        const auto entry = *control.queued;
        auto& queue = queue_for(*entry);
        control.queued.reset();
        Job job = std::move(*entry);
        queue.erase(entry);
        return job;
    }

    void erase_cancel_token(const std::string& job_id, const JobControl& control) noexcept {
        std::optional<decltype(cancel_tokens_)> retired;
        {
            std::lock_guard<std::mutex> lock(cancel_mutex_);
            const auto found = cancel_tokens_.find(job_id);
            if (found == cancel_tokens_.end() || found->second.get() != &control) return;
            cancel_tokens_.erase(found);
            if (cancel_tokens_.empty() && cancel_tokens_.bucket_count() > (std::max)(std::size_t{16}, worker_count_ * 4)) {
                try {
                    // A default map owns a small bucket array on MSVC.
                    retired.emplace();
                    cancel_tokens_.swap(*retired);
                } catch (const std::bad_alloc&) {
                    // Keep the reusable empty map if the allocator is under pressure.
                }
            }
        }
    }

    bool queues_empty_locked() const noexcept {
        return foreground_queue_.empty() && background_queue_.empty();
    }

    std::size_t queued_job_count_locked() const noexcept {
        return foreground_queue_.size() + background_queue_.size() + parked_jobs_;
    }

    void refresh_output_drain_backlog_locked() noexcept {
        const bool backlog = foreground_queue_.size() + background_queue_.size() >= 2;
        if (output_drain_backlog_.load(std::memory_order_relaxed) != backlog)
            output_drain_backlog_.store(backlog, std::memory_order_relaxed);
    }

    const Job& next_job_locked() const noexcept {
        return (foreground_queue_.empty() ? background_queue_ : foreground_queue_).front();
    }

    // The adaptive lane never reorders the queue or overlaps the same writer.
    bool can_overlap_output_locked(std::string_view draining_volume) const noexcept {
        if (draining_volume.empty() || draining_volume.compare(0, 4, "job:") == 0 ||
            queues_empty_locked()) return false;
        const auto& next = next_job_locked();
        return !next.request.scan_only && !next.request.output_volume_key.empty() &&
            next.request.output_volume_key.compare(0, 4, "job:") != 0 && next.request.output_volume_key != draining_volume &&
            !next.control->cancelled.load(std::memory_order_relaxed);
    }

    void notify_cpu_waiter_locked() noexcept {
        if (drain_resumers_ != 0) {
            resume_condition_.notify_one();
        } else if (!queues_empty_locked()) {
            condition_.notify_one();
            if (drain_loans_ != 0) spare_condition_.notify_one();
        }
    }

    bool begin_output_drain_wait(const sunpack::sevenzip::VolumeSpaceGatePtr& volume) noexcept {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stopping_ || !output_drain_backlog_.load(std::memory_order_relaxed) ||
                drain_resumers_ != 0 || active_jobs_ < worker_count_ ||
                drain_loans_ == worker_count_ ||
                (drain_loans_ != 0 && draining_volume_ != volume) ||
                !can_overlap_output_locked(volume->key))
                return false;
            try {
                // Up to one standby per lender, created only when an actual
                // drain would otherwise tie up a host. Creation failure falls
                // back to the original blocking path.
                if (spare_workers_.size() == drain_loans_)
                    spare_workers_.emplace_back([this, generation = spare_generation_] { worker_loop(generation); });
            } catch (const std::exception&) {
                return false;
            }
            if (drain_loans_ == 0) draining_volume_ = volume;
            ++drain_loans_;
        }
        cpu_budget_.release(1);
        return true;
    }

    void end_output_drain_wait() noexcept {
        std::unique_lock<std::mutex> lock(mutex_);
        if (--drain_loans_ == 0) draining_volume_.reset();
        ++drain_resumers_;
        resume_condition_.wait(lock, [this] { return cpu_budget_.try_acquire_base(); });
        --drain_resumers_;
        if (cpu_budget_.can_acquire_base()) notify_cpu_waiter_locked();
    }

    Job pop_next_job_locked() {
        Job job = withdraw_locked(*next_job_locked().control);
        refresh_output_drain_backlog_locked();
        return job;
    }

    static void on_cpu_capacity_available(void *context) noexcept {
        auto *self = static_cast<NativeJobExecutor *>(context);
        if (self) {
            // NativeCpuBudget calls this only on a saturated->available edge,
            // and its atomic update is outside the queue mutex. Synchronize
            // with the waiter's predicate check before delivering that edge.
            std::lock_guard<std::mutex> lock(self->mutex_);
            self->notify_cpu_waiter_locked();
        }
    }

    static std::string space_event_payload(
        const char* event,
        const std::string& job_id,
        std::uint64_t episode_id,
        unsigned long query_error
#ifdef SUP7Z_DEBUG
        , const std::string& volume_key,
        unsigned long win32_error,
        std::uint64_t free_bytes
#endif
    ) {
        return
            (wire::object() + wire::key("type") + wire::text("progress") + wire::key("job_id")) + wire::text(job_id) +
            wire::key("event") + wire::text(event) +
            wire::key("episode_id") + wire::number(episode_id) +
            wire::key("volume_query_error") + wire::number(query_error)
#ifdef SUP7Z_DEBUG
            + wire::key("volume_key") + wire::text(volume_key) +
            wire::key("win32_error") + wire::number(win32_error) +
            wire::key("free_bytes") + wire::number(free_bytes)
#endif
            + wire::end();
    }

    void on_space_event(const sunpack::sevenzip::VolumeSpaceTransition& transition) {
        using Kind = sunpack::sevenzip::VolumeSpaceTransition::Kind;
        const char* event = "space_status";
        if (transition.kind == Kind::Blocked) {
            event = "space_blocked";
            space_monitor_.note_blocked();
        } else if (transition.kind == Kind::Resumed) {
            event = "space_resumed";
        }
        for (const auto& job_id : transition.job_ids) {
            print_frame(space_event_payload(
                event,
                job_id,
                transition.episode_id,
                transition.query_error
#ifdef SUP7Z_DEBUG
                , transition.volume_key, transition.win32_error, transition.free_bytes
#endif
            ));
        }
    }

    void monitor_loop() noexcept {
        // Disk-space monitoring retains its existing active-only schedule.
        // Memory notifications and commitment checks belong to memory_.
        for (;;) {
            bool reclaimed;
            auto deadline = writer_registry_.reap_idle(std::chrono::steady_clock::now(), &reclaimed);
            space_monitor_.tick(std::chrono::steady_clock::now());
            std::vector<std::thread> retired;
            const auto now = std::chrono::steady_clock::now();
            bool compact_heap;
            {
                std::lock_guard<std::mutex> jobs_lock(mutex_);
                if (idle_cleanup_deadline_ && now >= *idle_cleanup_deadline_) {
                    reclaimed = true;
                    NCrypto::N7z::ClearGlobalKeyCache();
                    NCrypto::NRar5::ClearGlobalKeyCache();
                    if (!spare_workers_.empty() && spare_waiters_ == spare_workers_.size()) {
                        ++spare_generation_;
                        spare_waiters_ = 0;
                        retired.swap(spare_workers_);
                        spare_condition_.notify_all();
                    }
                    idle_cleanup_deadline_.reset();
                }
                if (idle_cleanup_deadline_ && (!deadline || *idle_cleanup_deadline_ < *deadline)) {
                    deadline = idle_cleanup_deadline_;
                }
                compact_heap = reclaimed && !deadline && !stopping_ && active_jobs_ == 0 &&
                    parked_jobs_ == 0 && queues_empty_locked();
            }
            if (!retired.empty()) {
                // Retire only scheduler waiters. Joining must leave both
                // scheduler and monitor notifications free to advance.
                for (auto& worker : retired) worker.join();
            }
            if (compact_heap) {
                // Writers and spare threads have retired. Return free heap
                // pages at this existing idle boundary without holding either lock.
                HEAP_OPTIMIZE_RESOURCES_INFORMATION info{HEAP_OPTIMIZE_RESOURCES_CURRENT_VERSION, 0};
                HeapSetInformation(GetProcessHeap(), HeapOptimizeResources, &info, sizeof(info));
            }
            if (!retired.empty()) continue;
            if (const auto space = space_monitor_.next_poll_deadline();
                space && (!deadline || *space < *deadline)) deadline = space;
            if (!space_monitor_.wait_for_work(deadline)) return;
        }
    }

    bool arm_idle_cleanup_locked() noexcept {
        if (active_jobs_ != 0 || idle_cleanup_deadline_) return false;
        const bool idle_spares = !spare_workers_.empty() && spare_waiters_ == spare_workers_.size();
        if (!idle_spares && !NCrypto::N7z::HasGlobalKeyCache() && !NCrypto::NRar5::HasGlobalKeyCache())
            return false;
        idle_cleanup_deadline_ = std::chrono::steady_clock::now() + writer_registry_.config.idle_timeout;
        return true;
    }

    bool finish_attempt_locked() noexcept {
        --active_jobs_;
        if (drain_loans_ != 0) spare_condition_.notify_one();
        return arm_idle_cleanup_locked();
    }

    // Fallback routing key: an unknown volume gets its own isolated facility rather than sharing another volume's writer.
    static std::string synthetic_volume_key(const std::string& job_id) {
        return job_id.empty() ? std::string("job:unidentified") : "job:" + job_id;
    }

    void finish_job(Job& job, RequestOutcome outcome) noexcept {
        bool drained;
        bool idle_cleanup_armed;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            idle_cleanup_armed = finish_attempt_locked();
            drained = queues_empty_locked() && active_jobs_ == 0 && parked_jobs_ == 0;
            any_job_failed_ = any_job_failed_ || outcome.code != 0;
        }
        const auto finished_job_id = std::move(job.request.job_id);
        if (!finished_job_id.empty()) erase_cancel_token(finished_job_id, *job.control);
        job = {};
        if (idle_cleanup_armed) space_monitor_.wake();
        if (drained) drain_condition_.notify_all();

        try {
            if (outcome.code == -100) {
                print_frame((wire::object() + wire::key("type") + wire::text("result") + wire::key("job_id")) + wire::text(finished_job_id) +
                    (wire::key("status") + wire::text("failed") + wire::key("native_status") + wire::text("error") + wire::key("failure_kind") + wire::text("native_exception") + wire::key("failure_stage") + wire::text("native_execution") + wire::key("message") + wire::text("unexpected native execution exception") + wire::end()));
            } else {
                print_frame(std::move(outcome.response));
            }
            print_job_event(finished_job_id, "job_finished");
        } catch (...) {
            // Even the terminal frame can exhaust memory. Let the command
            // loop retire the failed connection and notify pending clients.
            g_output.fail();
        }
    }

    void worker_loop(std::optional<std::size_t> spare_generation = std::nullopt) noexcept {
        const bool spare = spare_generation.has_value();
        for (;;) {
            Job job;
            bool wake_next_job = false;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                auto& admission = spare ? spare_condition_ : condition_;
                if (spare) {
                    if (stopping_ || *spare_generation != spare_generation_) break;
                    ++spare_waiters_;
                    if (arm_idle_cleanup_locked()) {
                        lock.unlock();
                        space_monitor_.wake();
                        lock.lock();
                    }
                }
                admission.wait(lock, [this, spare_generation, spare] {
                    if (spare && (stopping_ || *spare_generation != spare_generation_)) return true;
                    const bool empty = queues_empty_locked();
                    return (!empty && drain_resumers_ == 0 && cpu_budget_.can_acquire_base() &&
                            (!spare || (drain_loans_ != 0 && active_jobs_ < worker_count_ + drain_loans_ &&
                                can_overlap_output_locked(draining_volume_->key)))) ||
                        (stopping_ && empty && parked_jobs_ == 0);
                });
                if (spare) {
                    if (*spare_generation != spare_generation_) break;
                    --spare_waiters_;
                }
                if (stopping_ && (spare || (queues_empty_locked() && parked_jobs_ == 0))) {
                    break;
                }
                if (!cpu_budget_.try_acquire_base()) {
                    continue;
                }

                job = pop_next_job_locked();
                if (active_jobs_++ == 0) idle_cleanup_deadline_.reset();
                if (queues_empty_locked()) {
                    // On canceling shutdown the first broadcast can reach
                    // idle workers before a parked job is requeued. Removing
                    // that last job makes the exit predicate true for all.
                    if (stopping_ && parked_jobs_ == 0) condition_.notify_all();
                } else {
                    wake_next_job = cpu_budget_.can_acquire_base();
                    if (wake_next_job && drain_loans_ != 0) spare_condition_.notify_one();
                }
            }
            // Hand admission forward one worker at a time when multiple
            // credits are available, avoiding a notify-all thundering herd.
            if (wake_next_job) {
                condition_.notify_one();
            }
            const bool replaying = job.execution != nullptr;
            RequestOutcome outcome{-100, {}};
            try {
                if (!job.execution) {
                    if (job.request.report_progress) print_job_event(job.request.job_id, "job_started");
                    job.execution = std::make_unique<JobExecution>(memory_, job.request);
                }
                memory_.begin(job.execution->memory);
            } catch (...) {
                // Initial metadata or registration allocation can fail before
                // a replay is possible. Release this job's admission normally.
                if (job.execution) memory_.end(job.execution->memory);
                cpu_budget_.release(1);
                finish_job(job, std::move(outcome));
                continue;
            }
            const std::string& job_id = job.request.job_id;
            auto& control = *job.control;
            const auto input_changed = [&]() -> RequestOutcome {
                sunpack::sevenzip::NativeMemoryScope response_memory(nullptr);
                // Use the ordinary changed-stream signal so Watch can resolve
                // and resubmit the affected members with its existing guard.
                return {1, wire::object() + wire::key("type") + wire::text("result") +
                    wire::key("job_id") + wire::text(job_id) + wire::key("status") + wire::text("failed") +
                    wire::key("native_status") + wire::text("error") +
                    wire::key("failure_kind") + wire::text("input_stream") +
                    wire::key("hresult") + wire::number(HRESULT_FROM_WIN32(ERROR_FILE_INVALID)) +
                    wire::key("failure_stage") + wire::text("native_replay") +
                    wire::key("message") + wire::text("archive input changed while waiting for memory, rescan required") +
                    wire::end()};
            };
            auto &memory_job = job.execution->memory;
            bool executing = true;
            const auto retire_execution = [&] {
                if (executing) {
                    executing = false;
                    cpu_budget_.release(1);
                    memory_.end(memory_job);
                }
            };
            {
                std::lock_guard<std::mutex> lock(cancel_mutex_);
                control.attempt_cancel = memory_job.cancel;
                if (control.cancelled.load(std::memory_order_acquire)) memory_job.cancel->store(true, std::memory_order_release);
            }
            {
                struct OutputDrain {
                    NativeJobExecutor& executor;
                    const sunpack::sevenzip::AsyncFileWriter* writer = nullptr;
                } output_drain{*this};
                sunpack::sevenzip::NativeCpuJobContext::OutputDrainHandoff handoff;
                if (!spare && !job.request.output_volume_key.empty()) {
                    handoff = {
                        &output_drain,
                        [](void* context) noexcept {
                            const auto& drain = *static_cast<const OutputDrain*>(context);
                            return drain.writer && drain.executor.begin_output_drain_wait(drain.writer->space_gate());
                        },
                        [](void* context) noexcept {
                            static_cast<const OutputDrain*>(context)->executor.end_output_drain_wait();
                        }, &output_drain_backlog_};
                }
#ifdef SUP7Z_DEBUG
                static const bool cpu_diagnostics = std::getenv("SUNPACK_NATIVE_CPU_DIAGNOSTICS") != nullptr;
#endif
                sunpack::sevenzip::NativeCpuJobContext cpu_job_context(cpu_budget_, handoff);
                sunpack::sevenzip::NativeCpuContextScope cpu_scope(&cpu_job_context);
                sunpack::sevenzip::NativeMemoryScope memory_scope(&memory_job);
                auto& replay = job.execution->replay;
                sunpack::sevenzip::ExtractionReplayScope replay_scope(replay ? &*replay : nullptr);
                try {
                    const bool interrupted = memory_job.cancel->load(std::memory_order_acquire);
                    if (replaying && !interrupted && !job.execution->verify_inputs(job.request.archive_input, true)) {
                        outcome = input_changed();
                    } else if (!job.request.scan_only && !interrupted) {
                        auto lease = job.request.output_volume_key.empty()
                            ? writer_registry_.acquire(synthetic_volume_key(job_id))
                            : writer_registry_.acquire(job.request.output_volume_key);
                        // A writer can hand off only while this attempt has its lease.
                        output_drain.writer = lease.writer_pointer().get();
                        const auto weak = std::weak_ptr<sunpack::sevenzip::AsyncFileWriter>(lease.writer_pointer());
                        {
                            std::lock_guard<std::mutex> lock(cancel_mutex_);
                            control.writer = weak;
                        }
                        memory_.set_wake(memory_job, [weak] { if (auto writer = weak.lock()) writer->wake_waiters(); });
                        std::optional<sunpack::sevenzip::SpaceJobRegistration> registration(std::in_place, lease, job_id);
                        outcome = run_request(job.request, lease.writer_pointer(), memory_job.cancel, [&] {
                            registration.reset();
                            output_drain.writer = nullptr;
                            lease.reset();
                            replay_scope.restore();
                            replay.reset();
                            decltype(job.execution->inputs){}.swap(job.execution->inputs);
                            WorkerRequest terminal;
                            terminal.job_id = std::move(job.request.job_id);
                            job.request = std::move(terminal);
                            retire_execution();
                        });
                    } else outcome = run_request(job.request, nullptr, memory_job.cancel);
                    if (outcome.response.size() > UINT32_MAX) {
                        outcome = {-100, {}};
                    }
                } catch (const std::bad_alloc&) {
                    // A terminal manifest may already have reached the client.
                    if (job.request.scan_only || (replay && !replay->receipt_allocation_failed)) {
                        memory_.retry(memory_job);
                        outcome.code = kMemoryRetry;
                    }
                } catch (const std::system_error &error) {
                    // MSVC std::thread reports _beginthreadex exhaustion as
                    // EAGAIN, including a failed small stack/CRT allocation.
                    // Writer-facility threads do not use the SDK allocator.
                    if ((job.request.scan_only || (replay && !replay->receipt_allocation_failed)) &&
                        error.code() == std::errc::resource_unavailable_try_again) {
                        memory_.retry(memory_job);
                        outcome.code = kMemoryRetry;
#ifdef SUP7Z_DEBUG
                        print_frame((wire::object() + wire::key("type") + wire::text("native_memory") + wire::key("job_id")) + wire::text(job_id) +
                            (wire::key("event") + wire::text("memory_thread_resource_retry") + wire::key("error_code")) +
                            wire::number(error.code().value()) + wire::end());
#endif
                    }
                } catch (...) { outcome.code = -100; }
#ifdef SUP7Z_DEBUG
                if (cpu_diagnostics) {
                    const auto usage = cpu_job_context.snapshot();
                    print_frame((wire::object() + wire::key("type") + wire::text("cpu_activation") +
                        wire::key("job_id") + wire::text(job_id) +
                        wire::key("peak_extra") + wire::number(usage.peak_extra_credits) +
                        wire::key("remaining_extra") + wire::number(usage.current_extra_credits) + wire::end()));
                }
#endif
            }
            // Pending output and decoder threads have drained. Parked tasks
            // retain neither dictionaries, writer leases nor execution threads.
            retire_execution();
            if (outcome.code == kMemoryRetry && !replaying && !control.cancelled.load(std::memory_order_acquire)) {
                try {
                    if (!job.execution->verify_inputs(job.request.archive_input, false)) outcome = input_changed();
                } catch (...) { outcome = {-100, {}}; }
            }
            if (outcome.code == kMemoryRetry) {
                if (auto& replay = job.execution->replay) {
                    // The next composition setup rebuilds these read ranges.
                    // Park only the cursor and the receipts used by replay.
                    decltype(replay->uncertain_ranges){}.swap(replay->uncertain_ranges);
                    replay->named_variation = nullptr;
                }
                {
                    std::lock_guard<std::mutex> lock(cancel_mutex_);
                    control.attempt_cancel.reset();
                    control.writer.reset();
                }
                bool idle_cleanup_armed;
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    idle_cleanup_armed = finish_attempt_locked();
                    ++parked_jobs_;
                }
                if (idle_cleanup_armed) space_monitor_.wake();
#ifdef SUP7Z_DEBUG
                print_frame((wire::object() + wire::key("type") + wire::text("native_memory") + wire::key("job_id")) + wire::text(job_id) +
                    (wire::key("event") + wire::text("memory_reclaimed") + wire::key("required_bytes")) + wire::number(memory_job.required) + wire::end());
#endif
                auto parked = std::make_shared<Job>(std::move(job));
                const auto notice = [parked](bool blocked
#ifdef SUP7Z_DEBUG
                                             , std::int64_t headroom, std::uint64_t needed
#endif
                ) {
                    auto &episode = parked->execution->memory_episode;
                    if (blocked) ++episode;
                    print_frame((wire::object() + wire::key("type") + wire::text("native_memory") + wire::key("job_id")) + wire::text(parked->request.job_id) +
                        wire::key("event") + wire::text((blocked ? "memory_blocked" : "memory_resumed")) +
                        wire::key("episode_id") + wire::number(episode)
#ifdef SUP7Z_DEBUG
                        + wire::key("required_bytes") + wire::number(needed) +
                        wire::key("available_bytes") + wire::number((std::max)(headroom, std::int64_t{0}))
#endif
                        + wire::end());
                };
                memory_.park(memory_job, control.cancelled, [this, parked](bool ready) {
                    if (!ready) parked->control->cancelled.store(true, std::memory_order_release);
                    {
                        std::lock_guard<std::mutex> lock(mutex_);
                        --parked_jobs_;
                        enqueue_locked(std::move(*parked), true);
                        refresh_output_drain_backlog_locked();
                        if (drain_loans_ != 0) spare_condition_.notify_one();
                    }
                    condition_.notify_one();
                }, notice);
                continue;
            }

            finish_job(job, std::move(outcome));
        }
    }

    std::vector<std::thread> workers_;
    std::vector<std::thread> spare_workers_;
    std::thread monitor_thread_;
    sunpack::sevenzip::VolumeWriterRegistry writer_registry_;
    // The memory manager can reclaim idle writer buffers from the registry.
    sunpack::sevenzip::NativeMemoryManager memory_;
    sunpack::sevenzip::VolumeSpaceMonitor space_monitor_;

    // Scheduler hot state: foreground/background queues preserve the existing
    // foreground-first policy without an O(n) scan or middle erase.
    JobQueue foreground_queue_;
    JobQueue background_queue_;
    std::mutex mutex_;
    std::condition_variable condition_;
    std::condition_variable drain_condition_;
    std::condition_variable spare_condition_;
    std::condition_variable resume_condition_;
    // All simultaneous lenders share the writer registry's existing volume.
    // The last returning loan releases this reference.
    sunpack::sevenzip::VolumeSpaceGatePtr draining_volume_;
    std::atomic<bool> output_drain_backlog_{false}; // Hint; rechecked under mutex_ before lending.
    std::size_t drain_loans_ = 0;
    std::size_t drain_resumers_ = 0;
    std::size_t spare_waiters_ = 0;
    std::size_t spare_generation_ = 0;

    // Cancellation bookkeeping is not scheduler state and must not contend
    // with admission or queue selection.
    std::unordered_map<std::string, std::shared_ptr<JobControl>> cancel_tokens_;
    std::mutex cancel_mutex_;

    const std::size_t worker_count_;
    static constexpr std::size_t kQueueCapacity = 4096;
    sunpack::sevenzip::NativeCpuBudget cpu_budget_;
    std::size_t active_jobs_ = 0;
    // Shared idle deadline for decoder caches and borrowed execution threads.
    std::optional<std::chrono::steady_clock::time_point> idle_cleanup_deadline_;
    std::size_t parked_jobs_ = 0;
    bool any_job_failed_ = false;
    bool stopping_ = false;
};

int main() {
    // Return the SDK's temporary BSTR allocations to the heap on SysFreeString.
    SetOaNoCache();
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);
    std::cerr.tie(nullptr);
    const char* configured = std::getenv("SUNPACK_NATIVE_PROCESS_MODE");
    const auto requested_process_mode = process_mode(configured ? configured : "normal");
    const bool process_mode_applied = apply_native_process_mode(requested_process_mode);
    const auto worker_count = native_worker_capacity();
    const auto memory_reserve_bytes = sunpack::sevenzip::NativeMemoryManager::default_reserve_bytes(worker_count);
    NativeJobExecutor executor(worker_count, memory_reserve_bytes);
    const auto command_thread = GetCurrentThreadId();
    g_output.on_failure([&executor, command_thread] {
        executor.notify_output_failure();
        // A failed write can arrive while the command loop is already
        // blocked in stdin. Normal parent disconnect also closes stdin.
        if (GetCurrentThreadId() != command_thread) {
            if (const auto thread = OpenThread(THREAD_TERMINATE, FALSE, command_thread)) {
                CancelSynchronousIo(thread);
                CloseHandle(thread);
            }
        }
    });
    try {
        print_frame(
            (wire::object() + wire::key("type") + wire::text("worker_ready")) +
            wire::key("thread_capacity") + wire::number(worker_count) +
#ifdef SUP7Z_DEBUG
            (wire::key("memory_management") + wire::text("commitment_replay")) +
            wire::key("memory_reserve_bytes") + wire::number(memory_reserve_bytes) +
#endif
            wire::key("process_mode") + wire::text(requested_process_mode) +
            wire::key("process_mode_applied") + wire::boolean(process_mode_applied) + wire::end());
        wire::RequestReader reader(std::cin);
        bool shutdown = false;
        for (;;) {
            g_output.check();
            if (!reader.start()) break;
            try {
                auto message = read_message(reader);
                g_output.check();
                if (message.command == "shutdown") {
                    shutdown = true;
                    break;
                }
                if (message.command == "cancel") {
                    executor.cancel(message.request.job_id);
                } else if (message.command == "set_process_mode") {
                    const bool applied = apply_native_process_mode(message.mode);
                    print_frame(wire::object() + wire::key("type") + wire::text("process_mode_ack") +
                        wire::key("mode") + wire::text(message.mode) + wire::key("applied") + wire::boolean(applied) + wire::end());
                } else {
                    executor.submit(std::move(message.request));
                }
            } catch (const wire::AbandonedRequest&) {
                reader.retire_request();
            }
        }
        executor.stop(/*cancel_pending_jobs=*/false);
        g_output.check();
        return !shutdown && executor.had_job_failure() ? 1 : 0;
    } catch (const std::exception& error) {
        try {
            g_output.check();
            print_frame(wire::object() + wire::key("type") + wire::text("worker_fatal") +
                wire::key("message") + wire::text(error.what()) + wire::end());
            g_output.check();
        } catch (...) {
            // The stdout transport itself can fail.
            std::cerr << "worker protocol: " << error.what() << "\n";
        }
        executor.stop(/*cancel_pending_jobs=*/true);
        return 2;
    }
}
