#pragma once

#include "sevenzip_bridge/bridge.hpp"

#ifdef SUP7Z_DEBUG

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <mutex>

#include <windows.h>

namespace sunpack::sevenzip
{

enum class PipelineStage : unsigned char
{
    Input = 0,
    Compute = 1,
    Output = 2,
};

enum class PipelinePreparePhase : unsigned char
{
    OutputDirectory = 0,
    FormatCandidates = 1,
    HandlerCreate = 2,
    StreamOpen = 3,
    ArchiveOpen = 4,
    ItemProbe = 5,
    CallbackSetup = 6,
    OutputFinalize = 7,
    ArchiveClose = 8,
};

bool pipeline_timing_enabled() noexcept;
unsigned long long resolution_qpc() noexcept;

class PipelineTiming final
{
public:
    using Clock = std::chrono::steady_clock;

    void start_pipeline() noexcept;
    void begin(PipelineStage stage) noexcept;
    void end(PipelineStage stage) noexcept;
    void add_compute_cpu_ns(unsigned long long elapsed_ns) noexcept;
    void add_prepare_ns(PipelinePreparePhase phase, unsigned long long elapsed_ns) noexcept;
    ExtractPipelineTiming snapshot() const noexcept;

private:
    static std::size_t stage_index(PipelineStage stage) noexcept
    {
        return static_cast<std::size_t>(stage);
    }

    void advance_locked() noexcept;

    mutable std::mutex mutex_;
    bool started_ = false;
    Clock::time_point last_update_{};
    std::array<unsigned int, 3> active_counts_{};
    std::array<unsigned long long, 8> mask_ns_{};
    std::array<unsigned long long, 9> prepare_ns_{};
    unsigned long long compute_cpu_ns_ = 0;
};

class PipelineStageScope final
{
public:
    PipelineStageScope(PipelineTiming *timing, PipelineStage stage) noexcept
        : timing_(timing), stage_(stage)
    {
        if (timing_)
        {
            timing_->begin(stage_);
        }
    }

    ~PipelineStageScope() noexcept
    {
        finish();
    }

    PipelineStageScope(const PipelineStageScope &) = delete;
    PipelineStageScope &operator=(const PipelineStageScope &) = delete;

    void finish() noexcept
    {
        if (timing_)
        {
            timing_->end(stage_);
            timing_ = nullptr;
        }
    }

private:
    PipelineTiming *timing_ = nullptr;
    PipelineStage stage_ = PipelineStage::Input;
};

class PipelineThreadCpuScope final
{
public:
    explicit PipelineThreadCpuScope(PipelineTiming *timing) noexcept;
    ~PipelineThreadCpuScope() noexcept;

    PipelineThreadCpuScope(const PipelineThreadCpuScope &) = delete;
    PipelineThreadCpuScope &operator=(const PipelineThreadCpuScope &) = delete;

private:
    PipelineTiming *timing_ = nullptr;
    unsigned long long started_100ns_ = 0;
};

class PipelinePrepareScope final
{
public:
    PipelinePrepareScope(PipelineTiming *timing, PipelinePreparePhase phase) noexcept
        : timing_(timing), phase_(phase)
    {
        if (timing_)
        {
            started_at_ = PipelineTiming::Clock::now();
        }
    }

    ~PipelinePrepareScope() noexcept
    {
        if (timing_)
        {
            const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                PipelineTiming::Clock::now() - started_at_).count();
            timing_->add_prepare_ns(
                phase_, elapsed > 0 ? static_cast<unsigned long long>(elapsed) : 0ULL);
        }
    }

    PipelinePrepareScope(const PipelinePrepareScope &) = delete;
    PipelinePrepareScope &operator=(const PipelinePrepareScope &) = delete;

private:
    PipelineTiming *timing_ = nullptr;
    PipelinePreparePhase phase_ = PipelinePreparePhase::OutputDirectory;
    PipelineTiming::Clock::time_point started_at_{};
};

} // namespace sunpack::sevenzip

#endif
