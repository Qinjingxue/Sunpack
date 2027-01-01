#include "zlib_ng_deflate_decoder.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>

#include <zlib-ng.h>

#include "Common/MyCom.h"
#include "Common/MyBuffer.h"
#include "7zip/Common/StreamUtils.h"
#include "7zip/Compress/DeflateDecoder.h"

namespace {

constexpr std::size_t kBufferSize = 256u * 1024u;

HRESULT MapZlibNgError(int code)
{
    if (code == Z_MEM_ERROR)
        return E_OUTOFMEMORY;
    if (code == Z_DATA_ERROR || code == Z_NEED_DICT || code == Z_BUF_ERROR)
        return S_FALSE;
    return E_FAIL;
}

class CDeflateDecoder final:
    public ICompressCoder,
    public ICompressSetFinishMode,
    public ICompressGetInStreamProcessedSize,
    public ICompressReadUnusedFromInBuf,
    public ICompressSetInStream,
    public ICompressSetOutStreamSize,
#ifndef Z7_NO_READ_FROM_CODER
    public ISequentialInStream,
#endif
    public CMyUnknownImp
{
    Z7_COM_QI_BEGIN2(ICompressCoder)
    Z7_COM_QI_ENTRY(ICompressSetFinishMode)
    Z7_COM_QI_ENTRY(ICompressGetInStreamProcessedSize)
    Z7_COM_QI_ENTRY(ICompressReadUnusedFromInBuf)
    Z7_COM_QI_ENTRY(ICompressSetInStream)
    Z7_COM_QI_ENTRY(ICompressSetOutStreamSize)
#ifndef Z7_NO_READ_FROM_CODER
    Z7_COM_QI_ENTRY(ISequentialInStream)
#endif
    Z7_COM_QI_END
    Z7_COM_ADDREF_RELEASE

    Z7_IFACE_COM7_IMP(ICompressCoder)
    Z7_IFACE_COM7_IMP(ICompressSetFinishMode)
    Z7_IFACE_COM7_IMP(ICompressGetInStreamProcessedSize)
    Z7_IFACE_COM7_IMP(ICompressReadUnusedFromInBuf)
    Z7_IFACE_COM7_IMP(ICompressSetInStream)
    Z7_IFACE_COM7_IMP(ICompressSetOutStreamSize)
#ifndef Z7_NO_READ_FROM_CODER
    Z7_IFACE_COM7_IMP(ISequentialInStream)
#endif

    // Pull reads and prefix requests need the SDK's resumable state.
    // Keep only the active backend, even when the caller reuses the coder.
    CMyComPtr2<ICompressCoder, NCompress::NDeflate::NDecoder::CCOMCoder> _resume;
    zng_stream _stream{};
    // Only Read's count and inflate's produced span are valid. The SDK
    // buffers leave the unused suffix untouched on short streams.
    CByteBuffer _input;
    CByteBuffer _output;
    UInt64 _processed = (UInt64)(Int64)-1;
    std::size_t _unusedOffset = 0;
    std::size_t _unusedSize = 0;
    bool _initialized = false;
    bool _finishMode = false;

public:
    ~CDeflateDecoder()
    {
        if (_initialized)
            zng_inflateEnd(&_stream);
    }

private:
    HRESULT Resume()
    {
        if (!_resume.IsDefined())
        {
            if (_initialized)
            {
                zng_inflateEnd(&_stream);
                _initialized = false;
            }
            _unusedSize = 0;
            _input.Free();
            _output.Free();
            try
            {
                _resume.Create_if_Empty();
            }
            catch (const std::bad_alloc &)
            {
                return E_OUTOFMEMORY;
            }
        }
        _resume->Set_NeedFinishInput(_finishMode);
        return S_OK;
    }

    HRESULT Reset()
    {
        _resume.SetFromCls(nullptr);
        _input.Alloc(kBufferSize);
        _output.Alloc(kBufferSize);
        _processed = 0;
        _unusedOffset = 0;
        _unusedSize = 0;

        int code;
        if (_initialized)
            code = zng_inflateReset2(&_stream, -15);
        else
        {
            std::memset(&_stream, 0, sizeof(_stream));
            code = zng_inflateInit2(&_stream, -15);
            if (code == Z_OK)
                _initialized = true;
        }
        if (code != Z_OK)
            return MapZlibNgError(code);

        // inflateReset2() resets decoder state and counters, but it does not
        // promise to clear the caller-owned input/output pointers.  This coder
        // is cached and reused across ZIP entries, so trailing bytes retained
        // for Strong Encryption padding validation must never become the next
        // entry's initial Deflate input.
        _stream.next_in = nullptr;
        _stream.avail_in = 0;
        _stream.next_out = nullptr;
        _stream.avail_out = 0;
        return S_OK;
    }

    void SaveUnused()
    {
        _processed = static_cast<UInt64>(_stream.total_in);
        _unusedSize = static_cast<std::size_t>(_stream.avail_in);
        _unusedOffset = 0;
        if (_unusedSize != 0 && _stream.next_in)
        {
            const auto *begin = reinterpret_cast<const Byte *>(_stream.next_in);
            const auto *base = _input.ConstData();
            if (begin >= base && begin <= base + _input.Size())
                _unusedOffset = static_cast<std::size_t>(begin - base);
            else
                _unusedSize = 0;
        }
    }
};

Z7_COM7F_IMF(CDeflateDecoder::SetFinishMode(UInt32 finishMode))
{
    _finishMode = finishMode != 0;
    return S_OK;
}

Z7_COM7F_IMF(CDeflateDecoder::GetInStreamProcessedSize(UInt64 *value))
{
    if (!value)
        return E_INVALIDARG;
    if (_resume.IsDefined())
        return static_cast<ICompressGetInStreamProcessedSize *>(_resume.ClsPtr())
            ->GetInStreamProcessedSize(value);
    *value = _processed;
    return S_OK;
}

Z7_COM7F_IMF(CDeflateDecoder::ReadUnusedFromInBuf(
    void *data, UInt32 size, UInt32 *processedSize))
{
    if (_resume.IsDefined())
        return _resume->ReadUnusedFromInBuf(data, size, processedSize);
    if (processedSize)
        *processedSize = 0;
    if (size == 0 || _unusedSize == 0)
        return S_OK;
    if (!data)
        return E_INVALIDARG;

    const std::size_t amount = std::min<std::size_t>(size, _unusedSize);
    std::memcpy(data, _input.ConstData() + _unusedOffset, amount);
    _unusedOffset += amount;
    _unusedSize -= amount;
    if (processedSize)
        *processedSize = static_cast<UInt32>(amount);
    return S_OK;
}

Z7_COM7F_IMF(CDeflateDecoder::Code(
    ISequentialInStream *inStream,
    ISequentialOutStream *outStream,
    const UInt64 *inSize,
    const UInt64 *outSize,
    ICompressProgressInfo *progress))
{
    if (!_finishMode)
    {
        RINOK(Resume())
        return _resume.Interface()->Code(inStream, outStream, inSize, outSize, progress);
    }
    if (!inStream || !outStream)
        return E_INVALIDARG;

    HRESULT hres;
    try
    {
        hres = Reset();
    }
    catch (const std::bad_alloc &)
    {
        return E_OUTOFMEMORY;
    }
    if (hres != S_OK)
        return hres;

    bool inputFinished = false;
    UInt64 outputProcessed = 0;
    UInt64 lastProgressInput = 0;
    UInt64 lastProgressOutput = 0;

    for (;;)
    {
        if (_stream.avail_in == 0 && !inputFinished)
        {
            UInt32 readSize = 0;
            hres = inStream->Read(
                _input.NonConstData(),
                static_cast<UInt32>(_input.Size()),
                &readSize);
            if (hres != S_OK)
            {
                SaveUnused();
                return hres;
            }

            _stream.next_in = _input.ConstData();
            _stream.avail_in = readSize;
            inputFinished = readSize == 0;
        }

        bool verifyingExactEnd = false;
        std::size_t outputCapacity = _output.Size();
        if (outSize)
        {
            if (outputProcessed > *outSize)
            {
                SaveUnused();
                return S_FALSE;
            }
            const UInt64 remaining = *outSize - outputProcessed;
            if (remaining == 0)
            {
                // Keep one byte of space so inflate can consume the final
                // end-of-block marker. Producing that byte means the archive's
                // declared output size was too small.
                outputCapacity = 1;
                verifyingExactEnd = true;
            }
            else if (remaining < outputCapacity)
                outputCapacity = static_cast<std::size_t>(remaining);
        }

        _stream.next_out = _output.NonConstData();
        _stream.avail_out = static_cast<uint32_t>(outputCapacity);

        const uint32_t beforeIn = _stream.avail_in;
        const uint32_t beforeOut = _stream.avail_out;
        const int code = zng_inflate(&_stream, Z_NO_FLUSH);
        const std::size_t consumed =
            static_cast<std::size_t>(beforeIn - _stream.avail_in);
        const std::size_t produced =
            static_cast<std::size_t>(beforeOut - _stream.avail_out);

        if (verifyingExactEnd && produced != 0)
        {
            SaveUnused();
            return S_FALSE;
        }

        if (produced != 0)
        {
            hres = WriteStream(outStream, _output.ConstData(), produced);
            if (hres != S_OK)
            {
                SaveUnused();
                return hres;
            }
            outputProcessed += static_cast<UInt64>(produced);
        }

        _processed = static_cast<UInt64>(_stream.total_in);

        if (progress &&
            ((_processed - lastProgressInput) >= (1u << 21) ||
             (outputProcessed - lastProgressOutput) >= (1u << 21)))
        {
            hres = progress->SetRatioInfo(&_processed, &outputProcessed);
            if (hres != S_OK)
            {
                SaveUnused();
                return hres;
            }
            lastProgressInput = _processed;
            lastProgressOutput = outputProcessed;
        }

        if (code == Z_STREAM_END)
        {
            SaveUnused();
            if (outSize && outputProcessed != *outSize)
                return S_FALSE;
            return S_OK;
        }

        if (code != Z_OK && code != Z_BUF_ERROR)
        {
            SaveUnused();
            return MapZlibNgError(code);
        }

        const bool madeProgress = consumed != 0 || produced != 0;
        if (!madeProgress)
        {
            if (inputFinished && _stream.avail_in == 0)
            {
                SaveUnused();
                return S_FALSE;
            }
            if (code == Z_BUF_ERROR)
            {
                SaveUnused();
                return S_FALSE;
            }
        }
    }
}

Z7_COM7F_IMF(CDeflateDecoder::SetInStream(ISequentialInStream *inStream))
{
    RINOK(Resume())
    return _resume->SetInStream(inStream);
}

Z7_COM7F_IMF(CDeflateDecoder::ReleaseInStream())
{
    return _resume.IsDefined() ? _resume->ReleaseInStream() : S_OK;
}

Z7_COM7F_IMF(CDeflateDecoder::SetOutStreamSize(const UInt64 *outSize))
{
    RINOK(Resume())
    return static_cast<ICompressSetOutStreamSize *>(_resume.ClsPtr())->SetOutStreamSize(outSize);
}

#ifndef Z7_NO_READ_FROM_CODER
Z7_COM7F_IMF(CDeflateDecoder::Read(void *data, UInt32 size, UInt32 *processedSize))
{
    RINOK(Resume())
    return static_cast<ISequentialInStream *>(_resume.ClsPtr())->Read(data, size, processedSize);
}
#endif

}  // namespace

ICompressCoder *SunpackCreateDeflateDecoder()
{
    return new CDeflateDecoder();
}

HRESULT SunpackDecodeGzipWithZlibNg(
    ISequentialInStream *inStream,
    ISequentialOutStream *outStream,
    ICompressProgressInfo *progress,
    SunpackGzipDecodeResult &result)
{
    result = SunpackGzipDecodeResult{};
    if (!inStream || !outStream)
        return E_INVALIDARG;

    CByteBuffer input;
    CByteBuffer output;
    try
    {
        input.Alloc(kBufferSize);
        output.Alloc(kBufferSize);
    }
    catch (const std::bad_alloc &)
    {
        return E_OUTOFMEMORY;
    }

    zng_stream stream{};
    int code = zng_inflateInit2(&stream, 31);
    if (code != Z_OK)
        return MapZlibNgError(code);

    const auto finish = [&](HRESULT hres) -> HRESULT {
        zng_inflateEnd(&stream);
        return hres;
    };

    UInt64 completedInput = 0;
    UInt64 totalOutput = 0;
    UInt64 lastProgressInput = 0;
    UInt64 lastProgressOutput = 0;

    const auto reportProgress = [&]() -> HRESULT {
        if (!progress)
            return S_OK;
        const UInt64 currentInput =
            completedInput + static_cast<UInt64>(stream.total_in);
        if ((currentInput - lastProgressInput) < (1u << 21) &&
            (totalOutput - lastProgressOutput) < (1u << 21))
            return S_OK;
        const HRESULT hres = progress->SetRatioInfo(&currentInput, &totalOutput);
        if (hres == S_OK)
        {
            lastProgressInput = currentInput;
            lastProgressOutput = totalOutput;
        }
        return hres;
    };

    for (;;)
    {
        // Preserve read-ahead between members. Only a split gzip signature
        // can require moving a byte to make room for more input.
        const bool betweenMembers = code == Z_STREAM_END;
        while (stream.avail_in < (betweenMembers ? 2u : 1u))
        {
            const auto pending = stream.avail_in;
            if (pending)
                input[0] = *stream.next_in;
            UInt32 readSize = 0;
            const HRESULT hres = inStream->Read(
                input.NonConstData() + pending,
                static_cast<UInt32>(input.Size() - pending),
                &readSize);
            if (hres != S_OK)
                return finish(hres);
            if (!readSize)
            {
                if (!betweenMembers)
                    result.status = SunpackGzipDecodeStatus::kUnexpectedEnd;
                else
                    result.status = pending ? SunpackGzipDecodeStatus::kDataAfterEnd
                                            : SunpackGzipDecodeStatus::kOk;
                return finish(S_OK);
            }
            stream.next_in = input.ConstData();
            stream.avail_in = pending + readSize;
        }

        if (betweenMembers)
        {
            const auto *next = stream.next_in;
            const auto pending = stream.avail_in;
            if (next[0] != 0x1f || next[1] != 0x8b)
            {
                result.status = SunpackGzipDecodeStatus::kDataAfterEnd;
                return finish(S_OK);
            }
            code = zng_inflateReset2(&stream, 31);
            if (code != Z_OK)
                return finish(MapZlibNgError(code));
            stream.next_in = next;
            stream.avail_in = pending;
        }
        if (betweenMembers || !result.numStreams)
            ++result.numStreams;

        stream.next_out = output.NonConstData();
        stream.avail_out = static_cast<uint32_t>(output.Size());

        const uint32_t beforeIn = stream.avail_in;
        const uint32_t beforeOut = stream.avail_out;
        code = zng_inflate(&stream, Z_NO_FLUSH);
        const std::size_t consumed =
            static_cast<std::size_t>(beforeIn - stream.avail_in);
        const std::size_t produced =
            static_cast<std::size_t>(beforeOut - stream.avail_out);

        if (produced != 0)
        {
            const HRESULT hres = WriteStream(outStream, output.ConstData(), produced);
            if (hres != S_OK)
                return finish(hres);
            totalOutput += static_cast<UInt64>(produced);
        }

        {
            const HRESULT hres = reportProgress();
            if (hres != S_OK)
                return finish(hres);
        }

        if (code == Z_STREAM_END)
        {
            completedInput += static_cast<UInt64>(stream.total_in);
            continue;
        }

        if (code == Z_DATA_ERROR || code == Z_NEED_DICT)
        {
            const char *msg = stream.msg;
            if (msg &&
                (std::strcmp(msg, "header crc mismatch") == 0 ||
                 std::strcmp(msg, "incorrect data check") == 0 ||
                 std::strcmp(msg, "incorrect length check") == 0))
                result.status = SunpackGzipDecodeStatus::kCrcError;
            else
                result.status = SunpackGzipDecodeStatus::kDataError;
            return finish(S_OK);
        }

        if (code != Z_OK && code != Z_BUF_ERROR)
            return finish(MapZlibNgError(code));

        if (consumed == 0 && produced == 0 && stream.avail_in != 0)
        {
            result.status = SunpackGzipDecodeStatus::kDataError;
            return finish(S_OK);
        }
    }
}
