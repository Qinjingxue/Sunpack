#pragma once

#include "sevenzip_space_retry.hpp"

#include <filesystem>
#include <functional>
#include <system_error>
#include <utility>

namespace sunpack::sevenzip
{
#ifdef SUP7Z_DEBUG
    // 测试用真实错误码（把普通文件挡在目标目录位置上 →
    // ERROR_ALREADY_EXISTS）驱动同一代码路径，只把"是否算空间类"这一步换成可注入判定。
    using DirectoryFailureClassifier = std::function<bool(const std::error_code &)>;

    inline DirectoryFailureClassifier &directory_failure_classifier_for_test() noexcept
    {
        static DirectoryFailureClassifier classifier;
        return classifier;
    }

    inline void set_directory_failure_classifier_for_test(
        DirectoryFailureClassifier classifier) noexcept
    {
        directory_failure_classifier_for_test() = std::move(classifier);
    }
#endif

    inline bool is_directory_space_failure(const std::error_code &error) noexcept
    {
#ifdef SUP7Z_DEBUG
        const DirectoryFailureClassifier &injected = directory_failure_classifier_for_test();
        if (injected)
        {
            try
            {
                return injected(error);
            }
            catch (...)
            {
                return false;
            }
        }
#endif
        return is_space_exhaustion_error(error);
    }

    // 可暂停的目录创建，全项目唯一的目录创建入口（archive_extract.cpp 的根输出目录创建、
    // sevenzip_callbacks.hpp 的 ensure_directory 都必须调用它，不允许各自写一份重试逻辑）。
    //
    // 返回 false 时保留 Win32 错误码，供调用方直接转成 HRESULT。
    // ensure_no_reparse_ancestors() 仍会抛 filesystem_error，必须由调用方在本 helper 之外
    // 用 try/catch 包住。
    inline bool create_directories_with_space_gate(
        const std::filesystem::path &directory,
        VolumeSpaceGate &gate,
        const TerminalPredicate &terminal,
        std::error_code *out_error)
    {
        if (out_error)
        {
            out_error->clear();
        }
        if (directory.empty())
        {
            if (out_error)
            {
                out_error->assign(ERROR_INVALID_PARAMETER, std::system_category());
            }
            return false;
        }

        if (terminal && terminal())
        {
            if (out_error)
            {
                out_error->assign(ERROR_OPERATION_ABORTED, std::system_category());
            }
            return false;
        }

        const AttemptResult result = retry_with_space_gate(
            gate,
            terminal,
            directory.native(),
            [&directory]() -> AttemptResult
            {
                std::error_code ec;
                // MSVC create_directories tries every path component, even
                // when the parent already exists. Only a missing parent needs
                // that walk. Keep all other Win32 failures on the gate path.
                std::filesystem::create_directory(directory, ec);
                if (ec.value() == ERROR_PATH_NOT_FOUND || ec.value() == ERROR_FILE_NOT_FOUND)
                    std::filesystem::create_directories(directory, ec);
                if (!ec)
                {
                    return {AttemptResult::Kind::Succeeded, 0};
                }
                // system_category() 的 value() 就是 Win32 码。
                return {is_directory_space_failure(ec) ? AttemptResult::Kind::SpaceFailure
                                                       : AttemptResult::Kind::PermanentFailure,
                        static_cast<unsigned long>(ec.value())};
            });

        if (result.kind == AttemptResult::Kind::Succeeded)
        {
            return true;
        }
        if (out_error)
        {
            out_error->assign(result.kind == AttemptResult::Kind::Terminal
                ? ERROR_OPERATION_ABORTED : static_cast<int>(result.win32_error), std::system_category());
        }
        return false;
    }

}
