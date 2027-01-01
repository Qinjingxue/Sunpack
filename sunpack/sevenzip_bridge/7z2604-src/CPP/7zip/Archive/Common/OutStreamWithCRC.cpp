// OutStreamWithCRC.cpp
// SunPack modifications recorded on 2027-01-01.

#include <Windows.h>
#include "StdAfx.h"

#include "OutStreamWithCRC.h"
#include "internal/member_batch.hpp"

Z7_COM7F_IMF(COutStreamWithCRC::Write(const void *data, UInt32 size, UInt32 *processedSize))
{
  HRESULT result = S_OK;
  if (_stream)
    result = _stream->Write(data, size, &size);
  if (_calculate)
    _crc = CrcUpdate(_crc, data, size);
  _size += size;
  if (_progress && result == S_OK && size && _size == size && _size < _progress->Size)
    _progress->NotifyStreaming();
  if (processedSize)
    *processedSize = size;
  return result;
}
