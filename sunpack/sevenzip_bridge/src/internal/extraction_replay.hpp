#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <filesystem>
#include <memory>
#include <optional>
#include <unordered_map>
#include <string>
#include <utility>
#include <vector>
#include "volume_attempts.hpp"

namespace sunpack::sevenzip {
// Successful IOCP completions can have holes. Coalescing intervals normally
// stays at one element; storage grows with outstanding holes, not output size.
class WrittenRanges {
public:
    using Range = std::pair<std::uint64_t, std::uint64_t>;
    void add(std::uint64_t begin, std::uint64_t end) {
        if (begin == end) return;
        if (begin <= prefix_) {
            prefix_ = (std::max)(prefix_, end);
            auto last = ranges_.begin();
            while (last != ranges_.end() && last->first <= prefix_) { prefix_ = (std::max)(prefix_, last->second); ++last; }
            ranges_.erase(ranges_.begin(), last);
            return;
        }
        auto first = std::lower_bound(ranges_.begin(), ranges_.end(), begin,
            [](const Range &range, auto offset) { return range.second < offset; });
        auto last = first;
        while (last != ranges_.end() && last->first <= end) {
            begin = (std::min)(begin, last->first); end = (std::max)(end, last->second); ++last;
        }
        if (first == last) ranges_.insert(first, {begin, end});
        else { first->first = begin; first->second = end; ranges_.erase(first + 1, last); }
    }
    // Next homogeneous run: covered bytes or a hole.
    std::pair<bool, std::uint64_t> next(std::uint64_t offset, std::uint64_t size) const {
        if (offset < prefix_) return {true, (std::min)(size, prefix_ - offset)};
        auto it = std::upper_bound(ranges_.begin(), ranges_.end(), offset,
            [](auto value, const Range &range) { return value < range.second; });
        if (it == ranges_.end()) return {false, size};
        if (offset < it->first) return {false, (std::min)(size, it->first - offset)};
        return {true, (std::min)(size, it->second - offset)};
    }
    std::uint64_t bytes() const noexcept {
        std::uint64_t result = prefix_; for (auto range : ranges_) result += range.second - range.first; return result;
    }
private:
    std::vector<Range> ranges_;
    std::uint64_t prefix_ = 0;
};

struct ReplayFile {
    std::filesystem::path path;
    WrittenRanges written;
    bool created = false, complete = false, has_mtime = false;
    std::uint64_t mtime = 0;
    std::uint64_t padded_eof = 0;
};
using DirectoryReservations = std::unordered_map<std::wstring, std::filesystem::path>;

struct VolumeReadUncertainty {
    struct Range {
        std::uint64_t begin, end;
        std::size_t slot;
    };
    // Both logical offsets and named slots are ordered by the selected layout.
    std::vector<Range> uncertain_ranges;
    std::atomic<bool> uncertain_read{false};
    std::unique_ptr<std::atomic<bool>[]> observed;
    std::atomic<bool> untracked_named_volume{false};
    auto first_overlapping_range(std::uint64_t offset, std::uint64_t size) const {
        const auto range = std::upper_bound(uncertain_ranges.begin(), uncertain_ranges.end(), offset,
            [](auto value, const Range& range) { return value < range.end; });
        if (range == uncertain_ranges.end() || (range->begin > offset && range->begin - offset >= size))
            return uncertain_ranges.end();
        return range;
    }
    void observe_named_volume(std::size_t slot) {
        if (!observed && uncertain_read.load(std::memory_order_relaxed)) return;
        const auto it = std::lower_bound(uncertain_ranges.begin(), uncertain_ranges.end(), slot,
            [](const Range& range, auto index) { return range.slot < index; });
        if (it == uncertain_ranges.end() || it->slot != slot) return;
        uncertain_read.store(true, std::memory_order_relaxed);
        if (observed) observed[it - uncertain_ranges.begin()].store(true, std::memory_order_relaxed);
    }
    void observe_logical_read(std::uint64_t offset, std::uint32_t size) {
        if (!size || (!observed && uncertain_read.load(std::memory_order_relaxed))) return;
        const auto range = first_overlapping_range(offset, size);
        if (range == uncertain_ranges.end()) return;
        uncertain_read.store(true, std::memory_order_relaxed);
        if (!observed) return;
        for (auto it = range; it != uncertain_ranges.end() && (it->begin <= offset || it->begin - offset < size); ++it) {
            auto& touched = observed[it - uncertain_ranges.begin()];
            if (!touched.load(std::memory_order_relaxed)) touched.store(true, std::memory_order_relaxed);
        }
    }
};
struct ExtractionReplay : VolumeReadUncertainty {
    VolumeAttemptCursor volumes;
    // The active request owns this immutable table. Independently opened
    // streams can use their slot directly without copying it into a range list.
    const std::vector<VolumeSlotVariation> *named_variation = nullptr;
    std::atomic<bool> member_read_unconfirmed{false};
    std::optional<bool> failed_member_read_unconfirmed;
    bool has_unconfirmed_volumes = false;
    bool member_has_mac = false;
    bool failed_member_passed_verifier = false;
    bool volume_password_uncertain = false;
    bool volume_password_ambiguous = false;
#ifdef SUP7Z_DEBUG
    std::size_t rejected_compositions = 0;
    std::size_t prepared_compositions = 0;
    std::size_t scheduled_volume_probes = 0;
#endif
    void observe_volume_read(std::uint64_t offset, std::uint32_t size,
                             std::optional<std::size_t> named_slot, bool named_volume_unconfirmed) {
        if (!size) return;
        if (named_volume_unconfirmed && has_unconfirmed_volumes &&
            !member_read_unconfirmed.load(std::memory_order_relaxed)) {
            member_read_unconfirmed.store(true, std::memory_order_relaxed);
        }
        if (!volumes.started) return;
        if (named_slot) {
            if (named_variation && *named_slot < named_variation->size() &&
                (*named_variation)[*named_slot].variable && !uncertain_read.load(std::memory_order_relaxed))
                uncertain_read.store(true, std::memory_order_relaxed);
        } else observe_logical_read(offset, size);
    }
    // Only output identity and confirmed byte intervals survive an attempt.
    // No archive handler, dictionary, output buffer or CPU credit is retained.
    std::map<std::uint32_t, ReplayFile> files;
    std::unique_ptr<DirectoryReservations> directories;
    std::array<std::uint8_t, 16> handler{};
    // Only fresh output or a complete set of receipts can be replayed.
    // An attempt without receipts is final even if pressure arrives later.
    enum class Output { Fresh, Saved, Retired, ReceiptFailure };
    Output output = Output::Fresh;
    bool root_was_empty = false;
    bool resuming() const noexcept { return output == Output::Saved; }
    bool can_replay() const noexcept {
        // Candidate switches roll back their output before writing again.
        return output != Output::ReceiptFailure && (output != Output::Retired ||
            candidate_discard_pending || (volumes.started && (volumes.needs_next || volumes.discard_pending)));
    }
    // Candidate confirmation is an extraction transaction, including across
    // memory withdrawals. Never replay one password's bytes under another.
    std::size_t candidate_index = 0;
    int confirmed_candidate_index = -1;
    std::vector<std::size_t> screened_candidates;
    bool password_probe_done = false;
    bool volume_output_started = false;
    std::optional<bool> candidate_output_owned;
    bool candidate_discard_pending = false;
    bool candidate_decoder_uncertain = false;
    void clear_output() noexcept {
        files.clear(); directories.reset(); handler.fill(0);
        volume_output_started = false;
        root_was_empty = false;
        output = Output::Fresh;
    }
};
inline thread_local ExtractionReplay *current_extraction_replay = nullptr;
class ExtractionReplayScope {
public:
    explicit ExtractionReplayScope(ExtractionReplay *value) : previous_(current_extraction_replay) { current_extraction_replay = value; }
    ~ExtractionReplayScope() { restore(); }
    void restore() noexcept { current_extraction_replay = previous_; }
private:
    ExtractionReplay *previous_;
};
}
