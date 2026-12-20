#include "internal/worker_pipeline_timing.hpp"

#ifdef SUP7Z_DEBUG

#include <numeric>

namespace sunpack::sevenzip
{

namespace
{

unsigned long long elapsed_ns(PipelineTiming::Clock::time_point start,
                              PipelineTiming::Clock::time_point end) noexcept
{
    const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
    return elapsed > 0 ? static_cast<unsigned long long>(elapsed) : 0ULL;
}

unsigned long long filetime_100ns(const FILETIME &value) noexcept
{
    ULARGE_INTEGER ticks{};
    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    return ticks.QuadPart;
}

} // namespace

bool pipeline_timing_enabled() noexcept
{
    static const bool enabled = []
    {
        const char *value = std::getenv("SUNPACK_SEVENZIP_PROFILE_PIPELINE");
        return value && value[0] == '1';
    }();
    return enabled;
}

unsigned long long resolution_qpc() noexcept
{
    LARGE_INTEGER counter{};
    if (QueryPerformanceCounter(&counter)) return static_cast<unsigned long long>(counter.QuadPart);
    return 0;
}

void PipelineTiming::start_pipeline() noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!started_)
    {
        started_ = true;
        last_update_ = Clock::now();
    }
}

void PipelineTiming::advance_locked() noexcept
{
    if (!started_)
    {
        return;
    }
    const auto now = Clock::now();
    const unsigned long long elapsed = elapsed_ns(last_update_, now);
    unsigned int mask = 0;
    for (std::size_t index = 0; index < active_counts_.size(); ++index)
    {
        if (active_counts_[index] != 0)
        {
            mask |= 1U << static_cast<unsigned int>(index);
        }
    }
    mask_ns_[mask] += elapsed;
    last_update_ = now;
}

void PipelineTiming::begin(PipelineStage stage) noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    advance_locked();
    ++active_counts_[stage_index(stage)];
}

void PipelineTiming::end(PipelineStage stage) noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    const std::size_t index = stage_index(stage);
    if (active_counts_[index] == 0)
    {
        return;
    }
    advance_locked();
    --active_counts_[index];
}

void PipelineTiming::add_compute_cpu_ns(unsigned long long elapsed) noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    compute_cpu_ns_ += elapsed;
}

void PipelineTiming::add_prepare_ns(PipelinePreparePhase phase, unsigned long long elapsed) noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    prepare_ns_[static_cast<std::size_t>(phase)] += elapsed;
}

ExtractPipelineTiming PipelineTiming::snapshot() const noexcept
{
    ExtractPipelineTiming result;
    std::lock_guard<std::mutex> lock(mutex_);
    // A snapshot is taken after the last stage has drained. Stop at that
    // transition; archive cleanup is already accounted for by prepare_ns_.
    const auto &masks = mask_ns_;
    result.pipeline_wall_ns = std::accumulate(masks.begin(), masks.end(), 0ULL);
    result.input_active_ns = masks[1] + masks[3] + masks[5] + masks[7];
    result.compute_active_ns = masks[2] + masks[3] + masks[6] + masks[7];
    result.output_active_ns = masks[4] + masks[5] + masks[6] + masks[7];
    result.input_compute_overlap_ns = masks[3] + masks[7];
    result.input_output_overlap_ns = masks[5] + masks[7];
    result.compute_output_overlap_ns = masks[6] + masks[7];
    result.all_overlap_ns = masks[7];
    result.any_overlap_ns = masks[3] + masks[5] + masks[6] + masks[7];
    result.idle_ns = masks[0];
    result.compute_cpu_ns = compute_cpu_ns_;
    result.prepare_output_directory_ns = prepare_ns_[0];
    result.prepare_format_candidates_ns = prepare_ns_[1];
    result.prepare_handler_create_ns = prepare_ns_[2];
    result.prepare_stream_open_ns = prepare_ns_[3];
    result.prepare_archive_open_ns = prepare_ns_[4];
    result.prepare_item_probe_ns = prepare_ns_[5];
    result.prepare_callback_setup_ns = prepare_ns_[6];
    result.prepare_output_finalize_ns = prepare_ns_[7];
    result.prepare_archive_close_ns = prepare_ns_[8];
    return result;
}

PipelineThreadCpuScope::PipelineThreadCpuScope(PipelineTiming *timing) noexcept
    : timing_(timing)
{
    if (timing_)
    {
        FILETIME creation{}, exit{}, kernel{}, user{};
        if (GetThreadTimes(GetCurrentThread(), &creation, &exit, &kernel, &user))
        {
            started_100ns_ = filetime_100ns(kernel) + filetime_100ns(user);
        }
        else
        {
            timing_ = nullptr;
        }
    }
}

PipelineThreadCpuScope::~PipelineThreadCpuScope() noexcept
{
    if (!timing_)
    {
        return;
    }
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetThreadTimes(GetCurrentThread(), &creation, &exit, &kernel, &user))
    {
        return;
    }
    const unsigned long long finished = filetime_100ns(kernel) + filetime_100ns(user);
    if (finished >= started_100ns_)
    {
        timing_->add_compute_cpu_ns((finished - started_100ns_) * 100ULL);
    }
}

} // namespace sunpack::sevenzip

#endif
