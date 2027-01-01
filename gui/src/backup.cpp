#include "model.hpp"
#include <msopc.h>
#include <wrl/client.h>

namespace spg {
using Microsoft::WRL::ComPtr;

// Windows Packaging writes a ZIP with a content-types manifest. Only these
// two fixed parts ever map to disk, regardless of other names in the package.
RestoreSnapshot run_backup(const fs::path& dir,const BackupJob& job) {
    constexpr auto config=L"sunpack_config.json", passwords=L"builtin_passwords.json";
    auto check=[&](HRESULT hr) {
        if(SUCCEEDED(hr)) return;
        if(job.restore && (IS_OPC_CONFORMANCE_ERROR(hr) || IS_ZIP_CONFORMANCE_ERROR(hr)))
            throw std::runtime_error("invalidBackup");
        throw WinError(HRESULT_FACILITY(hr)==FACILITY_WIN32?HRESULT_CODE(hr):hr,job.restore?"restore":"backup");
    };
    ComPtr<IOpcFactory> factory;
    check(CoCreateInstance(__uuidof(OpcFactory),nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&factory)));
    ComPtr<IStream> archive;
    ComPtr<IOpcPackage> package;
    if(job.restore) {
        check(factory->CreateStreamOnFile(job.archive.c_str(),OPC_STREAM_IO_READ,nullptr,0,&archive));
        check(factory->ReadPackageFromStream(archive.Get(),OPC_READ_DEFAULT,&package));
    } else check(factory->CreatePackage(&package));
    ComPtr<IOpcPartSet> parts;
    check(package->GetPartSet(&parts));
    auto part_stream=[&](const wchar_t* name) {
        ComPtr<IOpcPartUri> uri;
        check(factory->CreatePartUri((std::wstring(L"/")+name).c_str(),&uri));
        ComPtr<IOpcPart> part;
        ComPtr<IStream> stream;
        if(job.restore) {
            BOOL present=FALSE;
            check(parts->PartExists(uri.Get(),&present));
            if(!present) return stream;
            check(parts->GetPart(uri.Get(),&part));
        } else check(parts->CreatePart(uri.Get(),L"application/json",OPC_COMPRESSION_FAST,&part));
        check(part->GetContentStream(&stream));
        return stream;
    };
    if(!job.restore) {
        auto add=[&](const wchar_t* name) {
            auto stream=part_stream(name);
            const auto path=dir/name;
            FileMutex lock(path);
            ComPtr<IStream> input;
            check(factory->CreateStreamOnFile(path.c_str(),OPC_STREAM_IO_READ,nullptr,FILE_FLAG_SEQUENTIAL_SCAN,&input));
            STATSTG stat{};
            check(input->Stat(&stat,STATFLAG_NONAME));
            ULARGE_INTEGER written{};
            check(input->CopyTo(stream.Get(),stat.cbSize,nullptr,&written));
            if(written.QuadPart!=stat.cbSize.QuadPart) throw std::runtime_error("backupFailed");
        };
        if(!job.config && !job.passwords) throw std::runtime_error("backupFailed");
        if(job.config) add(config);
        if(job.passwords) add(passwords);
        check(factory->CreateStreamOnFile(job.archive.c_str(),OPC_STREAM_IO_WRITE,nullptr,0,&archive));
        check(factory->WritePackageToStream(package.Get(),OPC_WRITE_DEFAULT,archive.Get()));
        return {};
    }

    RestoreSnapshot result;
    auto read=[&](const wchar_t* name,std::string& text,size_t limit) {
        auto stream=part_stream(name);
        if(!stream) return false;
        char buffer[65536];
        ULONG count;
        do {
            check(stream->Read(buffer,sizeof(buffer),&count));
            if(count>limit-text.size()) throw std::runtime_error("fileTooLarge");
            text.append(buffer,count);
        } while(count);
        return true;
    };
    // Validate both documents before replacing either. Preserve the original
    // bytes, including number spelling, whitespace and password histories.
    if(read(config,result.config_text,editable_file_limit)) result.config=config_snapshot(result.config_text);
    auto& saved=result.passwords;
    if(read(passwords,saved.file_text,saved.file_text.max_size())) saved.document=password_document(saved.file_text);
    if(result.config.fields.is_null() && saved.document.is_null()) throw std::runtime_error("invalidBackup");
    auto replace=[&](const fs::path& path,const std::string& text) {
        FileMutex lock(path);
        atomic_write(path,text);
    };
    if(!result.config.fields.is_null()) replace(dir/config,result.config_text);
    if(!saved.document.is_null()) replace(dir/passwords,saved.file_text);
    return result;
}
}
