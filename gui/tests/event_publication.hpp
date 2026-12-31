#pragma once
#include "model.hpp"
#include "display_history.hpp"
#include "lz4.h"
#include <fstream>
#include <array>
#include <cstring>

// Fixture producer shared by GUI tests and benchmarks. Use the reader's
// actual index, including every searchable spelling of a multipart task.
inline void write_event(std::ofstream& data,std::ofstream& index,const spg::Json& row,int64_t time,uint32_t ordinal) {
    using namespace spg;
    auto raw=Json::to_msgpack(row);
    std::vector<char> compressed(size_t(LZ4_compressBound(int(raw.size()))));
    auto size=LZ4_compress_default(reinterpret_cast<const char*>(raw.data()),compressed.data(),int(raw.size()),int(compressed.size()));
    const auto& event=row.at("event").get_ref<const std::string&>();
    uint32_t kind=1;
    if(event=="done" || event=="watch_deduplicated") kind=4;
    else if(event=="failed_terminal") kind=5;
    else if(event=="failed_password") kind=2;
    else if(event=="suspended_missing_volume") kind=3;
    display::Entry entry{time,uint64_t(data.tellp()),uint32_t(size),uint32_t(raw.size()),kind,ordinal,{}};
    auto add=[&](const Json& text){entry.paths.add(fold_path(wide(text.get_ref<const std::string&>())));};
    auto paths=[&](const Json& object) {
        if(object.contains("path")) add(object.at("path"));
        if(object.contains("members")) for(const auto& member:object.at("members")) add(member);
    };
    paths(row);
    if(row.contains("group")) paths(row.at("group"));
    data.write(compressed.data(),size);
    index.write(reinterpret_cast<const char*>(&entry),sizeof(entry));
}

inline void publish_events(const spg::fs::path& path,std::vector<spg::Json> rows,const spg::Json& retained_runs=spg::Json::array(),bool live=false) {
    using namespace spg;
    for(auto& row:rows) if(!row.contains("task_id"))
        row["task_id"]=utf8(path_key(wide(row.at("path").get_ref<const std::string&>())));
    static uint64_t generation=0;
    auto name="fixture-"+std::to_string(++generation);
    auto folder=path.parent_path()/(path.filename().wstring()+L".store"); fs::create_directories(folder);
    auto timestamp=[](const Json& row) {
        const auto at=row.find("ts");
        return at!=row.end() && at->is_number()?at->get<double>():0.0;
    };
    std::sort(rows.begin(),rows.end(),[&](const auto& a,const auto& b){return timestamp(a)<timestamp(b);});
    std::ofstream data(folder/(name+".data"),std::ios::binary), index(folder/(name+".index"),std::ios::binary);
    if(live) { std::array<char,sizeof(display::Entry)> header{}; memcpy(header.data(),&generation,8); index.write(header.data(),header.size()); }
    for(const auto& row:rows) {
        write_event(data,index,row,int64_t(timestamp(row)*1000000),uint32_t(uint64_t(index.tellp())/sizeof(display::Entry)));
    }
    data.close(); index.close();
    auto run=Json{{"name",name},{"head",live?1:0},{"count",rows.size()+(live?1:0)},{"unordered",live},
        {"first",rows.empty()?0:int64_t(timestamp(rows.front())*1000000)},
        {"last",rows.empty()?0:int64_t(timestamp(rows.back())*1000000)}};
    auto runs=retained_runs; if(!live) runs.push_back(run);
    atomic_write(path,Json{{"format",display::Format},{"task_revision",generation},{"runs",std::move(runs)},{"live",live?run:Json()}}.dump());
}
