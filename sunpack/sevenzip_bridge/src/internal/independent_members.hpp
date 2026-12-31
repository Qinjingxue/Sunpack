#pragma once

#include "7zip/IStream.h"

// Each stream represents an already reserved output name. FinishMember
// consumes the caller's reference and records the result for that stream,
// independent of which member most recently called GetStream.
struct __declspec(uuid("4a780943-d86b-46e2-bc59-c67a07b424ac")) ISunpackMemberResults : IUnknown
{
    virtual unsigned STDMETHODCALLTYPE MemberCapacity() const noexcept = 0;
    virtual bool STDMETHODCALLTYPE CanAddMember(IInStream *input, bool first) noexcept = 0;
    virtual HRESULT STDMETHODCALLTYPE FinishMember(ISequentialOutStream *stream, Int32 result) noexcept = 0;
};

inline const GUID &IID_ISunpackMemberResults = __uuidof(ISunpackMemberResults);
