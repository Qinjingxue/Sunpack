#pragma once

#include <Windows.h>
#include <algorithm>
#include <condition_variable>
#include <functional>
#include <mutex>

#include "7zip/Archive/IArchive.h"
#include "7zip/Common/ProgressUtils.h"
#include "decoder_cpu_budget.h"
#include "decoder_memory.h"
#include "independent_members.hpp"

struct CSunpackMemberBatch;

// Keep the archive progress monotonic when independent coders report their
// own relative positions. A first partial write can signal more work without
// creating an extra externally visible progress event.
Z7_CLASS_IMP_COM_1(CSunpackMemberProgress, ICompressProgressInfo)
  UInt64 In = 0, Out = 0;
  bool Streaming = false;
  void Update(UInt64 inSize, UInt64 outSize);
  void StartStreaming();
public:
  CSunpackMemberBatch *Batch;
  UInt64 Size = 0;
  bool Helper = false;
  bool Retire = false;
  bool NotifyStreaming();
  HRESULT Finish(UInt64 packedSize);
};

// One lane executes on the caller. All lanes claim work and reserve names
// in archive order under Mutex, releasing the lock for independent decoding.
struct CSunpackMemberBatch
{
  std::mutex Mutex;
  CMyComPtr<ISunpackMemberResults> Results;
  CLocalProgress Progress;
  IArchiveExtractCallback *Callback;
  IInStream *Input;
  void *Cpu = sunpack_cpu_current_job_context();
  void *Memory = sunpack_memory_current_context();
  PTP_WORK Task = nullptr;
  HRESULT Result = S_OK;
  unsigned Lanes = 1;
  unsigned Capacity = 1;
  unsigned Streaming = 0;
  UInt32 Next = 0;
  const UInt32 Count;
  std::condition_variable NamesReady;

  CSunpackMemberBatch(IArchiveExtractCallback *callback, IInStream *input,
      UInt32 count, bool testMode): Callback(callback), Input(input), Count(count)
  {
    Progress.Init(callback, false);
    if (!testMode && Count > 1 && Cpu)
      callback->QueryInterface(IID_ISunpackMemberResults, (void **)&Results);
    if (Results) Capacity = Results->MemberCapacity();
  }

  bool More() const { return Next < Count && Result == S_OK; }

  HRESULT FinishMember(CMyComPtr<ISequentialOutStream> &stream, Int32 result)
  {
    if (Capacity > 1 && stream)
      return Results->FinishMember(stream.Detach(), result);
    stream.Release();
    return Callback->SetOperationResult(result);
  }

  template<class F>
  HRESULT Execute(F &&run)
  {
    Run = std::ref(run);
    Process(false);
    if (Task)
    {
      WaitForThreadpoolWorkCallbacks(Task, FALSE);
      CloseThreadpoolWork(Task);
    }
    return Result;
  }

private:
  friend class CSunpackMemberProgress;
  std::function<HRESULT(CSunpackMemberProgress &, std::unique_lock<std::mutex> &)> Run;

  void Process(bool helper)
  {
    std::unique_lock<std::mutex> lock(Mutex);
    HRESULT res;
    try
    {
      CMyComPtr2_Create<ICompressProgressInfo, CSunpackMemberProgress> progress;
      progress->Batch = this;
      progress->Helper = helper;
      res = Run(*progress.ClsPtr(), lock);
    }
    catch (...) { res = E_OUTOFMEMORY; }
    if (!lock.owns_lock()) lock.lock();
    if (res != S_OK && Result == S_OK)
    {
      Result = res;
      NamesReady.notify_all();
    }
    --Lanes;
  }

  static void CALLBACK Work(PTP_CALLBACK_INSTANCE, void *context, PTP_WORK)
  {
    auto &batch = *static_cast<CSunpackMemberBatch *>(context);
    void *cpu = sunpack_cpu_exchange_current_job_context(batch.Cpu);
    void *memory = sunpack_memory_exchange_context(batch.Memory);
    batch.Process(true);
    sunpack_memory_exchange_context(memory);
    sunpack_cpu_exchange_current_job_context(cpu);
    sunpack_cpu_release_extra_for_context(batch.Cpu, 1);
  }

  bool AddLane()
  {
    if (!sunpack_cpu_acquire_extra_for_context(Cpu, 1, 1)) return false;
    if (Results->CanAddMember(Input, !Task) &&
        (Task || (Task = CreateThreadpoolWork(Work, this, nullptr)) != nullptr))
    {
      ++Lanes;
      SubmitThreadpoolWork(Task);
      return true;
    }
    sunpack_cpu_release_extra_for_context(Cpu, 1);
    return false;
  }
};

inline void CSunpackMemberProgress::Update(UInt64 inSize, UInt64 outSize)
{
  Batch->Progress.InSize += inSize - In;
  Batch->Progress.OutSize += outSize - Out;
  In = inSize;
  Out = outSize;
}

inline HRESULT CSunpackMemberProgress::Finish(UInt64 packedSize)
{
  Update(packedSize, Size);
  In = Out = 0;
  // An additional lane is useful only while real streaming work
  // can overlap. Let the caller continue through the small-file tail.
  Retire = Helper && !Streaming && Batch->Lanes > Batch->Streaming + 1;
  if (Streaming) --Batch->Streaming;
  Streaming = false;
  return Batch->Progress.SetCur();
}

inline void CSunpackMemberProgress::StartStreaming()
{
  if (Streaming || !Batch->More()) return;
  // Expand when all lanes are busy. A refused loan can be retried on the
  // next real progress event, without spinning or waiting for resources.
  if (Batch->Streaming + 1 == Batch->Lanes && Batch->Lanes < Batch->Capacity &&
      !Batch->AddLane()) return;
  Streaming = true;
  ++Batch->Streaming;
}

inline bool CSunpackMemberProgress::NotifyStreaming()
{
  if (Batch->Capacity <= 1) return false;
  std::lock_guard<std::mutex> lock(Batch->Mutex);
  StartStreaming();
  return Batch->Lanes > 1;
}

inline Z7_COM7F_IMF(CSunpackMemberProgress::SetRatioInfo(const UInt64 *inSize, const UInt64 *outSize))
{
  std::lock_guard<std::mutex> lock(Batch->Mutex);
  // Only declared output contributes to SetTotal. In particular, RAR can
  // report decoded bytes for a member whose unpacked size is unknown.
  Update(inSize ? *inSize : In, outSize ? (std::clamp)(*outSize, Out, Size) : Out);
  RINOK(Batch->Progress.SetCur())
  if (Out < Size && (In || Out)) StartStreaming();
  return Batch->Result;
}
