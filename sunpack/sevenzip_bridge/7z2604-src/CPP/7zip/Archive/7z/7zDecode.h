// 7zDecode.h
// SunPack modifications recorded on 2027-01-01.

#ifndef ZIP7_INC_7Z_DECODE_H
#define ZIP7_INC_7Z_DECODE_H

#include <memory>
#include <mutex>
#include <optional>

#include "../Common/CoderMixer2.h"

#include "7zIn.h"

namespace NArchive {
namespace N7z {

struct CBindInfoEx: public NCoderMixer2::CBindInfo
{
  CRecordVector<CMethodId> CoderMethodIDs;

  void Clear()
  {
    CBindInfo::Clear();
    CoderMethodIDs.Clear();
  }
};

// All pack streams of a bonded graph, or of several active folders, share
// one physical cursor. Folder batches also serialize prefetch shutdown here.
struct CPackSource
{
  CMyComPtr<IInStream> Stream;
  std::optional<UInt64> Pos;
  std::mutex LocalMutex;
  std::mutex &Mutex;

  explicit CPackSource(IInStream *stream, std::mutex *batchMutex = nullptr):
      Stream(stream), Mutex(batchMutex ? *batchMutex : LocalMutex) {}
};

class CDecoder
{
  bool _bindInfoPrev_Defined;
  #ifdef USE_MIXER_ST
  #ifdef USE_MIXER_MT
    bool _useMixerMT;
    bool _previousMixerMT = false;
  #endif
  #endif
  CBindInfoEx _bindInfoPrev;
  
  #ifdef USE_MIXER_ST
    NCoderMixer2::CMixerST *_mixerST;
  #endif
  
  #ifdef USE_MIXER_MT
    NCoderMixer2::CMixerMT *_mixerMT;
  #endif
  
  NCoderMixer2::CMixer *_mixer;
  CMyComPtr<IUnknown> _mixerRef;

public:

  CDecoder(bool useMixerMT);
  
  HRESULT Decode(
      DECL_EXTERNAL_CODECS_LOC_VARS
      IInStream *inStream,
      UInt64 startPos,
      const CFolders &folders, unsigned folderIndex,
      const UInt64 *unpackSize // if (!unpackSize), then full folder is required
                               // if (unpackSize), then only *unpackSize bytes from folder are required

      , ISequentialOutStream *outStream
      , ICompressProgressInfo *compressProgress

      , ISequentialInStream **inStreamMainRes
      , bool &dataAfterEnd_Error
      
      Z7_7Z_DECODER_CRYPRO_VARS_DECL
      
      #if !defined(Z7_ST)
      , bool mtMode, UInt32 numThreads, UInt64 memUsage
      #endif
      , std::shared_ptr<CPackSource> source = {}
      );
};

}}

#endif
