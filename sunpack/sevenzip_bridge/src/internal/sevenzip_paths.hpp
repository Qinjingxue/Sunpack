#pragma once

#include "sevenzip_sdk.hpp"

#include <filesystem>

#include <string>

namespace sunpack::sevenzip
{

    std::wstring lower_text(std::wstring value);

    std::wstring filename_lower(const std::wstring &path);

    bool directory_is_empty_or_missing(const std::filesystem::path &path);

}
