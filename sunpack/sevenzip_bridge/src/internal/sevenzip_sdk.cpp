#include "sevenzip_sdk.hpp"

// Upstream's archive factory, provided by the bundled sources
// (CPP/7zip/Archive/ArchiveExports.cpp) linked into the same image.
//
// The DLL export layer (DllExports2.cpp) and its codec factory
// (Compress/CodecExports.cpp) have been trimmed: SunPack only ever creates
// IInArchive, and CreateObject() additionally dispatched coder/hasher requests
// that were never made here. GUID ownership moved to sevenzip_guid_defs.cpp.
STDAPI CreateArchiver(const GUID *clsid, const GUID *iid, void **outObject);

namespace sunpack::sevenzip
{

    // The IID definitions that used to live here — a hand-copied mirror of
    // 7-Zip's interface identities — are gone. They now come from upstream
    // (CPP/7zip/Guid.txt via the interface headers), so they cannot drift from
    // the handler implementation they are matched against.

    HRESULT create_in_archive(const GUID &format, IInArchive **archive)
    {

        if (!archive)
        {

            return E_POINTER;
        }

        *archive = nullptr;

        // CreateArchiver is upstream's real entry point; the old CreateObject()
        // wrapper additionally dispatched coder and hasher requests that SunPack
        // never made.
        return ::CreateArchiver(&format, &IID_IInArchive, reinterpret_cast<void **>(archive));
    }

} // namespace sunpack::sevenzip
