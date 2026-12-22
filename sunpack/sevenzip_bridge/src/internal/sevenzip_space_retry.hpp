#pragma once

#include "sevenzip_space_gate.hpp"

#include <string>

namespace sunpack::sevenzip
{
    // 一次真实文件系统操作的结果（四态）。
    struct AttemptResult
    {
        enum class Kind
        {
            Succeeded,        // 一次真实操作成功
            SpaceFailure,     // 空间不足，等待同卷恢复
            PermanentFailure, // 确凿的非空间错误（不可重试）
            Terminal,         // 调用方要求终止（取消 / draining）；本次 attempt 未产生任何副作用
        };

        Kind kind = Kind::Succeeded;
        unsigned long win32_error = 0; // 仅 SpaceFailure / PermanentFailure 有意义
    };

    inline void settle_space_attempt(ProbeLease &lease, const AttemptResult &result,
                                     const std::wstring &path) noexcept
    {
        if (!lease.valid()) return;
        if (result.kind == AttemptResult::Kind::Succeeded) lease.report_success();
        else if (result.kind == AttemptResult::Kind::SpaceFailure)
            lease.report_space_failure(result.win32_error, path);
        else lease.report_inconclusive();
    }

    // A parallel caller can hand back its first failed attempt after
    // releasing its helpers. Never repeat that operation before the probe.
    template <typename AttemptFn>
    AttemptResult retry_with_space_gate(VolumeSpaceGate &gate,
                                        const TerminalPredicate &terminal,
                                        const std::wstring &failed_path,
                                        AttemptFn &&attempt,
                                        unsigned long initial_space_error = 0)
    {
        AttemptResult result = initial_space_error
            ? AttemptResult{AttemptResult::Kind::SpaceFailure, initial_space_error} : attempt();
        if (result.kind != AttemptResult::Kind::SpaceFailure) return result;

        gate.report_space_failure(result.win32_error, failed_path);
        for (;;)
        {
            auto decision = gate.wait(terminal);
            if (decision.kind == VolumeSpaceGate::WaitResult::Kind::Terminal)
                return {AttemptResult::Kind::Terminal, 0};

            result = attempt();
            if (decision.lease.valid())
                settle_space_attempt(decision.lease, result, failed_path);
            else if (result.kind == AttemptResult::Kind::SpaceFailure)
                gate.report_space_failure(result.win32_error, failed_path);
            if (result.kind != AttemptResult::Kind::SpaceFailure) return result;
        }
    }

}
