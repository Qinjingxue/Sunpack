#include "../src/internal/decoder_memory.h"
#include "../src/internal/native_memory.hpp"
#include <cstdint>
#include <cstdio>
#include <cstdlib>

namespace {
// Existing resource tests miss global-new/delete calls outside the registry's
// lifetime. Check both process edges in the worker they already launch, with
// no additional archive, process or timing-dependent repetition.
struct AllocationLifetimeProbe {
    static void check() {
        // An aligned address need not belong to our VirtualAlloc registry.
        auto *unmanaged = reinterpret_cast<void *>(std::uintptr_t{65536});
        if (sunpack_memory_size(unmanaged) != 0 || sunpack_memory_free(unmanaged) != 0)
            std::abort();
    }
    AllocationLifetimeProbe() { check(); }
    ~AllocationLifetimeProbe() { check(); }
} allocation_lifetime_probe;

[[noreturn]] void job_configuration_error(const char *message) noexcept {
    std::fprintf(stderr, "Test Job: %s\n", message);
    std::abort();
}

struct ExperimentJob {
    const wchar_t *name = _wgetenv(L"SUNPACK_TEST_OUTER_JOB");
    const wchar_t *trace_path = nullptr;
    std::uint64_t last_limit = 0;

    ExperimentJob() noexcept {
        trace_path = _wgetenv(L"SUNPACK_TEST_JOB_MEMORY_TRACE");
        if (trace_path && !name) {
            job_configuration_error("outer Job samples require an explicit Job");
        }
    }

    HANDLE open_for_sample() const noexcept {
        if (!name) return nullptr;
        // Release the query handle after each sample so the Worker cannot keep
        // its supervisor's kill-on-close Job alive.
        HANDLE handle = OpenJobObjectW(JOB_OBJECT_QUERY, FALSE, name);
        BOOL member = FALSE;
        if (!handle || !IsProcessInJob(GetCurrentProcess(), handle, &member) || !member) {
            job_configuration_error("cannot query the configured outer Job for this Worker");
        }
        return handle;
    }

    void record(std::uint64_t limit, std::uint64_t committed) noexcept {
        if (!trace_path || limit == last_limit) return;
        std::FILE *trace = nullptr;
        if (_wfopen_s(&trace, trace_path, L"a") != 0) {
            job_configuration_error("cannot record outer Job samples");
        }
        LARGE_INTEGER timestamp{};
        QueryPerformanceCounter(&timestamp);
        const int written = std::fprintf(trace, "%lu,%lld,%llu,%llu\n",
            GetCurrentProcessId(), timestamp.QuadPart, limit, committed);
        const int closed = std::fclose(trace);
        if (written < 0 || closed != 0) {
            job_configuration_error("cannot flush outer Job samples");
        }
        last_limit = limit;
    }
};
}

namespace sunpack::sevenzip {

std::int64_t NativeMemoryManager::debug_process_commit_headroom(std::int64_t windows_headroom) noexcept {
    static ExperimentJob experiment;
    const HANDLE job = experiment.open_for_sample();
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    constexpr auto memory_usage = static_cast<JOBOBJECTINFOCLASS>(28);
    struct JobMemoryUsage { ULONG64 committed, peak; } usage{};
    const bool sampled = QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr) &&
        (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_JOB_MEMORY) &&
        QueryInformationJobObject(job, memory_usage, &usage, sizeof(usage), nullptr);
    if (job) CloseHandle(job);
    if (sampled) {
        experiment.record(limits.JobMemoryLimit, usage.committed);
        // A cap lowered below existing commitments is a signed deficit.
        return static_cast<std::int64_t>(limits.JobMemoryLimit) - static_cast<std::int64_t>(usage.committed);
    }
    if (experiment.name) job_configuration_error("cannot read the configured Job's memory limit and usage");
    return windows_headroom;
}

}
