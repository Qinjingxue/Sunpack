#pragma once

#include <string>

namespace sunpack::sevenzip {

inline std::wstring win32_extended_path(const std::wstring& path) {
    if (path.rfind(LR"(\\?\)", 0) == 0 || path.rfind(LR"(\\.\)", 0) == 0) return path;
    if (path.rfind(LR"(\\)", 0) == 0) return LR"(\\?\UNC\)" + path.substr(2);
    if (path.size() >= 3 && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/'))
        return LR"(\\?\)" + path;
    return path;
}

} // namespace sunpack::sevenzip
