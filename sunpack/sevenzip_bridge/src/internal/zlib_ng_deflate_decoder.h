#pragma once

// The SunPack bridge targets intentionally use WIN32_LEAN_AND_MEAN, while
// upstream 7-Zip's COM interface headers normally get these declarations
// transitively from the full Windows.h include set. Pull in the required COM,
// stream, property, and BSTR declarations explicitly before ICoder.h.
#include <Unknwn.h>
#include <wtypes.h>
#include <objidl.h>
#include <OleAuto.h>

#include "7zip/ICoder.h"

// Method 0x40108 uses zlib-ng for complete streams. Resumable and pull
// requests keep the SDK's Deflate state machine.
ICompressCoder *SunpackCreateDeflateDecoder();

enum class SunpackGzipDecodeStatus
{
    kOk,
    kUnexpectedEnd,
    kDataError,
    kCrcError,
    kDataAfterEnd
};

struct SunpackGzipDecodeResult
{
    SunpackGzipDecodeStatus status = SunpackGzipDecodeStatus::kDataError;
    UInt64 numStreams = 0;
};

// Decode a complete seekable gzip stream, including concatenated members.
// zlib-ng validates each member's gzip header, CRC32, and ISIZE. The caller
// keeps sequential/non-seekable inputs on the upstream 7-Zip GZip state machine.
HRESULT SunpackDecodeGzipWithZlibNg(
    ISequentialInStream *inStream,
    ISequentialOutStream *outStream,
    ICompressProgressInfo *progress,
    SunpackGzipDecodeResult &result);
