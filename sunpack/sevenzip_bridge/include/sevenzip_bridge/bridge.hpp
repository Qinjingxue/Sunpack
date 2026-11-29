#pragma once

#include <string>
#include <string_view>
#include <vector>
#include <functional>
#include <memory>
#include <atomic>
#include <optional>
#include <array>
#include <cstdint>

namespace sunpack::sevenzip {

class AsyncFileWriter;
#ifdef SUP7Z_DEBUG
class PipelineTiming;

struct ExtractPipelineTiming {
    unsigned long long pipeline_wall_ns = 0;
    unsigned long long input_active_ns = 0;
    unsigned long long compute_active_ns = 0;
    unsigned long long compute_cpu_ns = 0;
    unsigned long long output_active_ns = 0;
    unsigned long long input_compute_overlap_ns = 0;
    unsigned long long input_output_overlap_ns = 0;
    unsigned long long compute_output_overlap_ns = 0;
    unsigned long long all_overlap_ns = 0;
    unsigned long long any_overlap_ns = 0;
    unsigned long long idle_ns = 0;
    unsigned long long prepare_output_directory_ns = 0;
    unsigned long long prepare_format_candidates_ns = 0;
    unsigned long long prepare_handler_create_ns = 0;
    unsigned long long prepare_stream_open_ns = 0;
    unsigned long long prepare_archive_open_ns = 0;
    unsigned long long prepare_item_probe_ns = 0;
    unsigned long long prepare_callback_setup_ns = 0;
    unsigned long long prepare_output_finalize_ns = 0;
    unsigned long long prepare_archive_close_ns = 0;
};
#endif

enum class PasswordTestStatus {
    Ok,
    WrongPassword,
    Damaged,
    Unsupported,
    BackendUnavailable,
    Error,
    NeedsVolumeOrTailDamaged,
};

// For shorter plaintext a CRC match carries at most eight bits per byte.
inline constexpr bool strong_member_crc(unsigned long long bytes) { return bytes >= 4; }

struct PasswordTestResult {
    PasswordTestStatus status = PasswordTestStatus::BackendUnavailable;
    bool encrypted = false;
    bool missing_volume = false;
    bool weak_match = false;
    bool password_independent_failure = false;
    bool rejects_fixed_geometry = false;
    std::optional<std::vector<std::size_t>> observed_volume_slots;
    std::vector<std::size_t> possible_candidates;
    int matched_index = -1;
    int operation_result = 0;
    std::wstring archive_type;
    std::string message;
};

struct ExtractProgressEvent {
    std::string_view event;
    unsigned long long completed_bytes = 0;
    unsigned long long total_bytes = 0;
    unsigned int item_index = 0;
};

struct ExtractInputTrace {
#ifdef SUP7Z_DEBUG
    PipelineTiming *pipeline_timing = nullptr;
    unsigned long long last_read_virtual_offset = 0;
    unsigned long long last_read_source_offset = 0;
    unsigned int last_read_requested = 0;
#endif
    int read_hresult = 0;
    std::wstring last_source_path;
};

enum class OutputPasswordProof : unsigned char { None, Strong, MeasureSize };

struct ExtractOutputItemTrace {
    unsigned long long bytes_written = 0;
    unsigned long long expected_size = 0;
    unsigned long long mtime_ns = 0;
    unsigned int index = 0;
    int operation_result = 0;
    bool is_dir = false;
    bool encrypted = false;
    bool has_expected_size = false;
    OutputPasswordProof password_proof = OutputPasswordProof::None;
    bool done = false;
    bool failed = false;
    bool has_mtime_ns = false;
    std::vector<unsigned char> magic;
    std::wstring output_path;
};

struct ExtractOutputTrace {
#ifdef SUP7Z_DEBUG
    unsigned long long resolution_member_qpc = 0;
#endif
    int last_hresult = 0;
    std::vector<ExtractOutputItemTrace> items;
};

struct ExtractArchiveResult {
#ifdef SUP7Z_DEBUG
    ExtractPipelineTiming pipeline_timing;
    unsigned long long resolution_probe_qpc = 0;
    unsigned long long resolution_decode_qpc = 0;
    unsigned int resolution_extract_calls = 0;
    unsigned long long resolution_volume_compositions = 0;
    unsigned long long resolution_volume_probes = 0;
#endif
    PasswordTestStatus status = PasswordTestStatus::BackendUnavailable;
    bool encrypted = false;
    bool damaged = false;
    bool checksum_error = false;
    bool missing_volume = false;
    bool wrong_password = false;
    bool password_rejected = false;
    bool password_candidates_all_rejected = false;
    bool unsupported_method = false;
    bool output_inventory_complete = false;
    int operation_result = 0;
    unsigned int item_count = 0;
    unsigned int files_written = 0;
    unsigned int password_crc_proven_items = 0;
    int hresult = 0;
    int matched_index = -1;
    std::wstring archive_type;
    std::wstring missing_volume_name;
    std::string failure_stage;
    std::string failure_kind;
    std::string missing_volume_evidence;
    std::string message;
    ExtractInputTrace input_trace;
    ExtractOutputTrace output_trace;
};

using ExtractProgressCallback = std::function<void(const ExtractProgressEvent&)>;

struct ReadSpan {
    unsigned long long start = 0, end = 0;
    bool reverse = false;
};
struct ReadView {
    unsigned long long physical_size = 0;
    std::vector<ReadSpan> spans;
    std::optional<std::array<std::uint64_t, 4>> file_generation;
};
struct ExtractInputRange {
    std::wstring path;
    unsigned long long start = 0;
    unsigned long long end = 0;
    bool has_end = false;
    std::shared_ptr<const ReadView> view;
    bool unconfirmed_volume = false;
};

struct VolumeAttemptPlan;
enum class ArchiveOpenMode { File, FileRange, NativeVolumes, SfxWithVolumes, NamedVolumes };

PasswordTestResult test_password_batch(
    const std::wstring& archive_path,
    const std::vector<std::wstring>& part_paths,
    const std::vector<ExtractInputRange>& input_ranges,
    const std::wstring& format_hint,
    const std::wstring* candidates,
    std::size_t candidate_count,
    const std::vector<std::wstring>& canonical_names,
    bool scan_only = false, bool final_read_only = false,
    const std::size_t* candidate_indices = nullptr,
    const VolumeAttemptPlan* volume_plan = nullptr,
    bool leave_last_candidate = false, bool password_verified = false,
    ArchiveOpenMode mode = ArchiveOpenMode::File
);

ExtractArchiveResult extract_archive(
    const std::wstring& archive_path,
    const std::vector<std::wstring>& part_paths,
    const std::vector<ExtractInputRange>& input_ranges,
    const std::wstring& format_hint,
    const std::wstring& password,
    const std::wstring& output_dir,
    const std::wstring& codepage,
    ExtractProgressCallback progress = {},
    const std::vector<std::wstring>& canonical_names = {},
    ArchiveOpenMode mode = ArchiveOpenMode::File,
    std::shared_ptr<AsyncFileWriter> shared_writer = nullptr,
    std::shared_ptr<std::atomic<bool>> cancel_token = nullptr,
    bool output_inventory = true
);

const char* status_name(PasswordTestStatus status);

}  // namespace sunpack::sevenzip
