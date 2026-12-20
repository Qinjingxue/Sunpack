#pragma once

#include "sevenzip_sdk.hpp"

#include <string_view>

namespace sunpack::sevenzip
{

    struct ExtractionFormats
    {
        const unsigned char *ids;
        std::size_t count;

        GUID operator[](std::size_t index) const noexcept { return format_guid(ids[index]); }
    };

    // Map the analyzed Rust hint to a handler order.
    ExtractionFormats extraction_formats_for_hint(
        std::wstring_view format_hint) noexcept;

    // Return the canonical archive type represented by a successfully opened
    // handler GUID, or an empty string when the GUID is not recognized.
    std::wstring canonical_archive_type_for_guid(const GUID &format);

}
