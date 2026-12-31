#include "sevenzip_paths.hpp"

#include <algorithm>

#include <filesystem>

extern "C" __declspec(dllimport) WCHAR NTAPI RtlDowncaseUnicodeChar(WCHAR source);

namespace sunpack::sevenzip
{

    bool directory_is_empty_or_missing(const std::filesystem::path &path)
    {
        std::error_code error;
        const auto status = std::filesystem::status(path, error);
        if (error) return error == std::errc::no_such_file_or_directory;
        if (!std::filesystem::is_directory(status)) return false;
        const std::filesystem::directory_iterator it(path, error);
        return !error && it == std::filesystem::directory_iterator{};
    }

    std::wstring lower_text(std::wstring value)
    {

        std::transform(value.begin(), value.end(), value.begin(), [](wchar_t ch)
                       { return ch < 128 ? ((ch >= L'A' && ch <= L'Z') ? ch + (L'a' - L'A') : ch)
                                         : RtlDowncaseUnicodeChar(ch); });

        return value;
    }

    std::wstring filename_lower(const std::wstring &path)
    {

        return lower_text(std::filesystem::path(path).filename().wstring());
    }

} // namespace sunpack::sevenzip
