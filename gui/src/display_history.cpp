#include "model.hpp"
#include "display_history.hpp"
#include "presentation.hpp"
#include "lz4.h"
#include <array>
#include <algorithm>
#include <charconv>
#include <cstring>
#include <cmath>
#include <limits>
#include <optional>
#include <memory>
#include <string_view>
#include <tuple>
#include <streambuf>
#include <istream>

namespace spg {
namespace {
// Longest directory-prefix match by walking up the task path, not by scanning
// every watch root for every task. Normalized keys retain the existing NT
// case-folding/UNC rules; trimming the final separator also handles C:\\ roots.
using RootIndex=std::unordered_map<std::wstring,std::string>;
RootIndex index_roots(const WatchRoots& roots) {
    RootIndex index; index.reserve(roots.size());
    for(const auto& root:roots) {
        auto key=path_key(root.input);
        while(!key.empty() && (key.back()==L'\\' || key.back()==L'/')) key.pop_back();
        index.emplace(std::move(key),utf8(root.input.wstring()));
    }
    return index;
}
std::string_view indexed_root(const fs::path& path,const RootIndex& index) {
    if(index.empty()) return "@other";
    auto current=path_key(path);
    while(!current.empty() && (current.back()==L'\\' || current.back()==L'/')) current.pop_back();
    while(!current.empty()) {
        auto found=index.find(current);
        if(found!=index.end()) return found->second;
        auto separator=current.find_last_of(L"\\/");
        if(separator==std::wstring::npos) break;
        current.resize(separator);
    }
    return "@other";
}
using display::Entry;
constexpr size_t EntryBytes=sizeof(Entry), PageRows=100, PageBytes=8*1024*1024;
// The manifest and the caller's cursor own the run names for the whole query.
using Cursor=std::tuple<int64_t,std::string_view,uint64_t>;
std::optional<Cursor> parse_cursor(std::string_view text) {
    const auto first=text.find(':'),last=text.rfind(':');
    if(first==std::string_view::npos || last<=first+1) return {};
    const auto* start=text.data();
    const auto* end=start+text.size();
    int64_t time;
    uint64_t position;
    const auto a=std::from_chars(start,start+first,time), b=std::from_chars(start+last+1,end,position);
    if(a.ec!=std::errc{} || a.ptr!=start+first || b.ec!=std::errc{} || b.ptr!=end) return {};
    return Cursor{time,text.substr(first+1,last-first-1),position};
}
std::string encode_cursor(const Cursor& key) {
    const auto& [time,name,position]=key;
    auto text=std::to_string(time);
    text+=':'; text+=name; text+=':'; text+=std::to_string(position);
    return text;
}
void read_at(HANDLE file,uint64_t offset,void* output,size_t bytes) {
    auto p=static_cast<char*>(output);
    while(bytes) {
        OVERLAPPED at{};
        at.Offset=DWORD(offset); at.OffsetHigh=DWORD(offset>>32);
        DWORD got=0;
        // Synchronous handles accept an explicit offset without a separate seek.
        if(!ReadFile(file,p,DWORD(std::min<size_t>(bytes,1024*1024)),&got,&at)) win_error("opReadEventLog");
        if(!got) throw std::runtime_error("logRecordTooLarge");
        p+=got; offset+=got; bytes-=got;
    }
}
Handle open_reader(const fs::path& path) {
    auto file=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0,nullptr);
    if(file==INVALID_HANDLE_VALUE) win_error("opReadEventLog"); return Handle(file);
}
struct DecodeBuffers {
    std::vector<char> packed,raw;
    void read(HANDLE file,uint64_t offset,uint32_t packed_size,uint32_t raw_size) {
        if(packed.size()<packed_size) packed.resize(packed_size);
        if(raw.size()<raw_size) raw.resize(raw_size);
        read_at(file,offset,packed.data(),packed_size);
        if(LZ4_decompress_safe(packed.data(),raw.data(),int(packed_size),int(raw_size))!=int(raw_size))
            throw std::runtime_error("logRecordTooLarge");
    }
};
// Large records stream through the same MessagePack reader, one LZ4 block at
// a time. The fixed-width index retains its original size and ordering fields.
struct RecordBuffer : std::streambuf {
    HANDLE file; uint64_t cursor, packed_remaining, raw_remaining;
    DecodeBuffers& buffers;
    RecordBuffer(HANDLE f,uint64_t at,uint64_t packed_size,uint64_t raw_size,DecodeBuffers& buffers)
        :file(f),cursor(at),packed_remaining(packed_size),raw_remaining(raw_size),buffers(buffers) {}
    int_type underflow() override {
        if(gptr() && gptr()<egptr()) return traits_type::to_int_type(*gptr());
        if(!raw_remaining) {
            if(packed_remaining) throw std::runtime_error("logRecordTooLarge");
            return traits_type::eof();
        }
        if(packed_remaining<8) throw std::runtime_error("logRecordTooLarge");
        std::array<uint32_t,2> sizes{}; read_at(file,cursor,sizes.data(),8); cursor+=8;packed_remaining-=8;
        if(!sizes[1] || sizes[1]>1024*1024 || sizes[1]>raw_remaining || !sizes[0] || sizes[0]>uint32_t(LZ4_compressBound(int(sizes[1]))) || sizes[0]>packed_remaining)
            throw std::runtime_error("logRecordTooLarge");
        buffers.read(file,cursor,sizes[0],sizes[1]);
        cursor+=sizes[0];packed_remaining-=sizes[0];raw_remaining-=sizes[1];
        auto* raw=buffers.raw.data();
        setg(raw,raw,raw+sizes[1]);return traits_type::to_int_type(*gptr());
    }
};
struct TaskEvent {
    std::string event,id,path,head,error,error_kind;
    std::vector<std::string> members,outputs;
    double timestamp=std::numeric_limits<double>::quiet_NaN();
    bool multipart=false;
    std::string& display_path() { return head.empty()?path:head; }
};
// Segment layouts are inline, archive layouts are in group. Ignore nested
// diagnostics even if they contain fields with the same names as a task.
struct TaskDecoder : nlohmann::detail::json_sax_acceptor<Json> {
    TaskEvent task;
    enum Scope { Ignore,Root,Group,Members,Outputs };
    std::array<Scope,3> stack{};
    size_t depth=0;
    std::string field;
    Scope scope() const { return depth && depth<=stack.size()?stack[depth-1]:Ignore; }
    bool enter(Scope next) {
        if(depth<stack.size()) stack[depth]=next;
        ++depth; return true;
    }
    bool start_object(size_t) {
        return enter(!depth?Root:scope()==Root && field=="group"?Group:Ignore);
    }
    bool start_array(size_t) {
        if((scope()==Group || scope()==Root) && field=="members") return enter(Members);
        return enter(scope()==Root && field=="output_dirs"?Outputs:Ignore);
    }
    bool end_array() { --depth; return true; }
    bool end_object() { --depth; return true; }
    bool key(string_t& name) {
        if(scope()==Root || scope()==Group) field=std::move(name);
        return true;
    }
    bool string(string_t& text) {
        switch(scope()) {
        case Root:
            if(field=="path") task.path=std::move(text);
            else if(field=="event") task.event=std::move(text);
            else if(field=="task_id") task.id=std::move(text);
            else if(field=="error") task.error=std::move(text);
            else if(field=="error_kind") task.error_kind=std::move(text);
            break;
        case Group: if(field=="path") task.head=std::move(text); break;
        case Members: if(!text.empty()) task.members.push_back(std::move(text)); break;
        case Outputs: if(!text.empty()) task.outputs.push_back(std::move(text)); break;
        default: break;
        }
        return true;
    }
    bool boolean(bool value) {
        if((scope()==Group || scope()==Root) && field=="multipart") task.multipart=value;
        return true;
    }
    bool number_integer(number_integer_t value) { return timestamp(double(value)); }
    bool number_unsigned(number_unsigned_t value) { return timestamp(double(value)); }
    bool number_float(number_float_t value,const string_t&) { return timestamp(value); }
    bool timestamp(double value) {
        if(scope()==Root && field=="ts") task.timestamp=value;
        return true;
    }
};
struct RunReader {
    const EventLog::Run& run;
    const fs::path& folder;
    Handle index;
    std::optional<Handle> data;
    uint64_t revision;
    int64_t position=-1;
    Entry current{};
    std::vector<Entry> cache;
    uint64_t cache_start=0;
    const size_t block_rows;
    RunReader(const fs::path& folder,const EventLog::Run& run,const std::optional<Cursor>& before,uint64_t revision,bool sequential):
        run(run),folder(folder),index(open_reader(folder/(run.name+".index"))),revision(revision),
        block_rows((sequential?64:16)*1024/EntryBytes) {
        validate();
        // The timestamp is an inclusive lower bound, including for unordered
        // live slots. Keep the revision check even on pages older than the run.
        if(before && run.first>std::get<0>(*before)) return;
        LARGE_INTEGER size{}; if(!GetFileSizeEx(index,&size)) win_error("opReadEventLog");
        const auto count=std::min(run.count,uint64_t(size.QuadPart)/EntryBytes);
        if(run.head>=count) return;
        auto end=count;
        if(before && !run.unordered && run.last>=std::get<0>(*before)) {
            uint64_t lo=run.head,hi=count;
            while(lo<hi) {
                auto middle=lo+(hi-lo)/2;
                int64_t time;
                read_at(index,middle*EntryBytes,&time,sizeof(time));
                if(Cursor{time,run.name,middle}<*before) lo=middle+1; else hi=middle;
            }
            end=lo;
        }
        if(end>run.head) {
            position=int64_t(end-1);
            if(sequential) load(PageRows+1);
            else read_at(index,uint64_t(position)*EntryBytes,&current,EntryBytes);
        }
    }
    void validate() const {
        if(run.unordered) {
            if(run.head!=1) throw std::runtime_error("logRecordTooLarge");
            uint64_t committed=0; read_at(index,0,&committed,sizeof(committed));
            if(!committed || committed!=revision) throw WinError(ERROR_SHARING_VIOLATION,"opReadEventLog");
        }
    }
    void load(size_t entries) {
        auto pos=uint64_t(position);
        auto length=std::min<uint64_t>(pos-run.head+1,entries);
        cache_start=pos+1-length;
        cache.resize(size_t(length));
        read_at(index,cache_start*EntryBytes,cache.data(),cache.size()*EntryBytes);
        current=cache.back();
    }
    Cursor key() const { return {current.time,run.name,run.unordered?current.offset:uint64_t(position)}; }
    template<class Match>
    void previous(const Match& match) {
        if(position<=int64_t(run.head)) { position=-1; return; }
        --position;
        if(cache.empty() || uint64_t(position)<cache_start)
            load(cache.empty()?PageRows:block_rows);
        // Skip rejects in-place. Only merge the next candidate or block
        // boundary, so a colder block stays unopened until its turn.
        auto i=size_t(uint64_t(position)-cache_start);
        while(i && !match(cache[i])) --i;
        position=int64_t(cache_start+i);
        current=cache[i];
    }
    TaskEvent value(DecodeBuffers& buffers) {
        try { return decode_value(buffers); }
        catch(...) {
            validate();
            Entry after{};
            auto ordinal=run.unordered?uint64_t(current.reserved):uint64_t(position);
            read_at(index,ordinal*EntryBytes,&after,EntryBytes);
            if(std::memcmp(&after,&current,EntryBytes)!=0)
                throw WinError(ERROR_SHARING_VIOLATION,"opReadEventLog");
            throw;
        }
    }
    TaskEvent decode_value(DecodeBuffers& buffers) {
        TaskDecoder decoder;
        if(!data) data.emplace(open_reader(folder/(run.name+".data")));
        if(!current.raw && !current.compressed) {
            std::array<char,24> header{};read_at(*data,current.offset,header.data(),header.size());
            uint64_t size=0,raw_size=0;std::memcpy(&size,header.data()+8,8);std::memcpy(&raw_size,header.data()+16,8);
            LARGE_INTEGER file_size{};if(!GetFileSizeEx(*data,&file_size)) win_error("opReadEventLog");
            if(std::memcmp(header.data(),"SPDC",4) || size<24 || !raw_size || current.offset>uint64_t(file_size.QuadPart) || size>uint64_t(file_size.QuadPart)-current.offset)
                throw std::runtime_error("logRecordTooLarge");
            RecordBuffer buffer(*data,current.offset+24,size-24,raw_size,buffers);std::istream stream(&buffer);
            stream.exceptions(std::ios::badbit);
            if(!Json::sax_parse(stream,&decoder,Json::input_format_t::msgpack))
                throw std::runtime_error("logRecordTooLarge");
            return std::move(decoder.task);
        }
        if(!current.raw || !current.compressed || current.raw>uint32_t(INT_MAX) || current.compressed>uint32_t(LZ4_compressBound(int(current.raw))))
            throw std::runtime_error("logRecordTooLarge");
        buffers.read(*data,current.offset,current.compressed,current.raw);
        if(!Json::sax_parse(buffers.raw.data(),buffers.raw.data()+current.raw,&decoder,Json::input_format_t::msgpack))
            throw std::runtime_error("logRecordTooLarge");
        return std::move(decoder.task);
    }
};
bool matches(const TaskEvent& task,const std::wstring& query,const std::string& time_query) {
    if(query.empty()) return true;
    // Match the path spelling used by display_store.rs without resolving
    // historical paths against today's working directory.
    auto contains=[&](std::string_view text) {
        return !text.empty() && fold_path(wide(text)).find(query)!=std::wstring::npos;
    };
    if(contains(task.path)) return true;
    if(!time_query.empty() && task_time(task.timestamp).find(time_query)!=std::string::npos) return true;
    if(task.head!=task.path && contains(task.head)) return true;
    for(const auto& text:task.members)
        if(text!=task.path && text!=task.head && contains(text)) return true;
    return false;
}
struct TaskRow { Json value; double timestamp=0; };
TaskRow project_task(TaskEvent& task,const RootIndex& roots,std::string_view filtered_root,const std::string& language,
    std::unordered_map<std::string,std::string>& labels,std::unordered_set<std::string>& ids) {
    const auto& path=task.path;
    if(path.empty()) return {};
    const auto& event=task.event;
    const char* tone;
    const char* label;
    bool failed=false;
    if(event=="processing_started") {
        label="taskProcessing"; tone="info";
    } else if(event=="failed_password" || event=="suspended_missing_volume") {
        tone="waiting";
        label=event=="failed_password"?"taskWaitingPassword":"taskWaitingVolumes";
    } else if(event=="watch_deduplicated") {
        label="taskDeduplicated"; tone="success";
    } else if(event=="done") {
        label="taskSucceeded"; tone="success";
    } else if(event=="failed_terminal") {
        label="taskFailed"; tone="failure"; failed=true;
    } else return {};
    auto& id=task.id;
    if(id.empty()) id=utf8(path_key(wide(path)));
    if(!ids.insert(id).second) return {};
    auto translate=[&](const std::string& key) -> const std::string& {
        auto [at,inserted]=labels.try_emplace(key);
        if(inserted) at->second=tr(key,language);
        return at->second;
    };

    auto& display_path=task.display_path();
    const fs::path source=wide(display_path);
    const auto root=!filtered_root.empty()?filtered_root:indexed_root(source,roots);
    auto parts=Json::array();
    const bool require_parts=event=="suspended_missing_volume" || task.multipart;
    if(require_parts || task.members.size()>1) {
        std::unordered_set<std::wstring> seen;
        for(const auto& member:task.members) {
            const fs::path part=wide(member);
            if(seen.insert(path_key(part)).second) parts.push_back(utf8(part.filename().wstring()));
        }
    }
    if(require_parts && parts.empty()) parts.push_back(utf8(fs::path(wide(path)).filename().wstring()));
    else if(!require_parts && parts.size()==1) parts.clear();

    std::string error_type;
    if(failed && (!task.error.empty() || !task.error_kind.empty())) {
        const auto key="taskError_"+(task.error_kind.empty()?std::string("unknown"):task.error_kind);
        const auto& translated=translate(key);
        error_type=translated==key?translate("taskError_unknown"):translated;
    }
    Json::array_t outputs;
    outputs.reserve(task.outputs.size());
    for(auto& output:task.outputs) outputs.emplace_back(std::move(output));
    const auto timestamp=task.timestamp;
    return {{{"id",std::move(id)},{"name",utf8(source.filename().wstring())},{"directory",utf8(source.parent_path().wstring())},
        {"path",std::move(display_path)},{"root",root},
        {"statusText",translate(label)},{"time",task_time(timestamp)},{"statusTone",tone},{"parts",std::move(parts)},
        {"error",failed?std::move(task.error):std::string()},{"errorType",std::move(error_type)},{"outputs",std::move(outputs)}},
        std::isfinite(timestamp)?timestamp:0.0};
}

}
bool EventLog::has_cursor(std::string_view text) const {
    if(text.empty() || !manifest) return true;
    const auto cursor=parse_cursor(text);
    if(!cursor) return false;
    const auto name=std::get<1>(*cursor);
    if(manifest->live && manifest->live->name==name) return true;
    for(const auto& run:manifest->runs) if(run.name==name) return std::get<2>(*cursor)>=run.head;
    return false;
}
Json EventLog::query(const WatchRoots& roots,const TaskFilter& view,const std::string& language,
                     std::string_view cursor_text) const {
    if(!manifest) return {{"rows",Json::array()},{"hasMore",false},{"next",""}};
    const auto root_index=index_roots(roots);
    auto folder=path().parent_path()/(path().filename().wstring()+L".store");
    const auto before=parse_cursor(cursor_text);
    const auto revision=manifest->revision;
    const auto& historical=manifest->runs;
    struct HistoryHead {
        Cursor key;
        const Run* run;
        std::unique_ptr<RunReader> reader;
    };
    const auto earlier=[](const HistoryHead& a,const HistoryHead& b) { return a.key<b.key; };
    std::vector<HistoryHead> history;
    history.reserve(historical.size());
    for(const auto& run:historical) {
        if(before && !run.unordered && run.first>std::get<0>(*before)) continue;
        // Use the manifest's upper bound until this run can contribute a row.
        // The name view remains valid after an exhausted reader is destroyed.
        auto key=Cursor{run.last,run.name,UINT64_MAX};
        history.push_back({before?std::min(key,*before):key,&run,{}});
    }
    std::make_heap(history.begin(),history.end(),earlier);
    const auto query=fold_path(wide(view.query));
    display::PathFilter bits,root_bits;
    bits.add(query);
    const auto time_query=task_time_query(query);
    int64_t time_second=-1;
    std::string minute;
    bool time_match=false;
    auto matches_time=[&](const Entry& row) {
        if(time_query.empty() || row.time<0) return false;
        auto second=row.time/1000000;
        if(second==time_second) return time_match;
        // Windows time zones use minute offsets. Recompute the local prefix at
        // each UTC minute boundary, including across daylight saving changes.
        const auto start=second-second%60;
        if(time_second<start || time_second>=start+60) {
            time_second=-1;
            minute=task_time(double(start));
            if(minute.size()!=19 || minute.compare(17,2,"00")!=0)
                return task_time(double(second)).find(time_query)!=std::string::npos;
        }
        time_second=second;
        minute[17]=char('0'+second%60/10);
        minute[18]=char('0'+second%10);
        time_match=minute.find(time_query)!=std::string::npos;
        return time_match;
    };
    const bool by_root=!view.root.empty() && view.root!="@other";
    if(by_root) root_bits.add(fold_path(wide(view.root)));
    std::vector<TaskRow> projected;
    projected.reserve(PageRows);
    std::unordered_set<std::string> ids;
    std::unordered_map<std::string,std::string> labels;
    double previous_timestamp=std::numeric_limits<double>::infinity();
    bool needs_sort=false;
    std::optional<Cursor> last;
    DecodeBuffers buffers;
    size_t bytes=0;
    bool more=false;
    const uint32_t desired=view.status=="taskSucceeded"?4:view.status=="taskFailed"?5:view.status=="taskProcessing"?1:0;
    const bool waiting=view.status=="taskWaiting";
    auto matches_entry=[&](const Entry& row) {
        return row.kind && (!desired || row.kind==desired) && (!waiting || row.kind==2 || row.kind==3) &&
            (!by_root || row.paths.includes(root_bits)) && (query.empty() || row.paths.includes(bits) || matches_time(row));
    };
    auto matches_value=[&](TaskEvent& task) {
        return matches(task,query,time_query) &&
            (view.root.empty() || indexed_root(wide(task.display_path()),root_index)==view.root);
    };
    const bool filter_values=!query.empty() || !view.root.empty();
    struct Candidate {
        Entry row;
        std::unique_ptr<TaskEvent> task;
        size_t retained() const {
            return task?row.raw+sizeof(std::string)*(task->members.capacity()+task->outputs.capacity()):0;
        }
        auto key() const { return std::tie(row.time,row.offset); }
    };
    std::vector<Candidate> candidates;
    std::optional<RunReader> live_reader;
    std::optional<Cursor> live_upper;
    if(manifest->live) {
        const auto& run=*manifest->live;
        auto& live=live_reader.emplace(folder,run,before,revision,true);
        if(run.unordered && live.position>=0) {
            auto upper=Cursor{run.last,run.name,UINT64_MAX};
            live_upper=before?std::min(upper,*before):upper;
        }
    }
    while(!history.empty() || (live_reader && live_reader->position>=0)) {
        if(cancelled && cancelled()) return Json();
        // An unordered run needs a full index scan to select its newest rows.
        // Defer that scan until the run can contribute ahead of history.
        if(live_upper && (history.empty() || history.front().key<=*live_upper)) {
            auto& live=*live_reader;
            // Keep one page plus a lookahead. Reuse matching decoded tasks
            // within a page's byte budget. Larger records still stream on demand.
            auto newer=[](const Candidate& a,const Candidate& b) { return a.key()>b.key(); };
            size_t retained=0;
            candidates.reserve(PageRows+1);
            for(;live.position>=0;live.previous(matches_entry)) {
                if(cancelled && cancelled()) return Json();
                if((before && live.key()>=*before) || !matches_entry(live.current)) continue;
                Candidate next{live.current,{}};
                const bool full=candidates.size()==PageRows+1;
                if(full && !newer(next,candidates.front())) continue;
                if(filter_values) {
                    auto task=live.value(buffers);
                    if(!matches_value(task)) continue;
                    if(next.row.raw) next.task=std::make_unique<TaskEvent>(std::move(task));
                }
                if(full) {
                    std::pop_heap(candidates.begin(),candidates.end(),newer);
                    retained-=candidates.back().retained();
                    candidates.pop_back();
                }
                if(next.retained()>PageBytes-retained) next.task.reset();
                retained+=next.retained();
                candidates.push_back(std::move(next));
                std::push_heap(candidates.begin(),candidates.end(),newer);
            }
            std::sort(candidates.begin(),candidates.end(),[](const Candidate& a,const Candidate& b){return a.key()<b.key();});
            live.position=int64_t(candidates.size())-1;
            if(!candidates.empty()) live.current=candidates.back().row;
            live_upper.reset();
            if(history.empty() && live.position<0) break;
        }
        const bool take_live=!live_upper && live_reader && live_reader->position>=0 &&
            (history.empty() || history.front().key<live_reader->key());
        RunReader* selected;
        if(take_live) selected=&*live_reader;
        else {
            std::pop_heap(history.begin(),history.end(),earlier);
            auto& head=history.back();
            if(!head.reader) {
                // Overlapping runs may all retain a block. Only grow reads
                // beyond 16 KiB if no other history can interrupt this run.
                const bool sequential=history.size()==1 || head.run->first>std::get<0>(history.front().key);
                head.reader=std::make_unique<RunReader>(folder,*head.run,before,revision,sequential);
                if(head.reader->position<0) history.pop_back();
                else { head.key=head.reader->key(); std::push_heap(history.begin(),history.end(),earlier); }
                continue;
            }
            selected=head.reader.get();
        }
        const bool prefiltered=take_live && selected->run.unordered;
        const auto advance=[&] {
            if(prefiltered) {
                candidates.pop_back(); --selected->position;
                if(!candidates.empty()) selected->current=candidates.back().row;
                return;
            }
            selected->previous(matches_entry);
            if(take_live) return;
            if(selected->position<0) history.pop_back();
            else { history.back().key=selected->key(); std::push_heap(history.begin(),history.end(),earlier); }
        };
        auto cursor=selected->key(); auto record=selected->current;
        if(!prefiltered && !matches_entry(record)) { advance(); continue; }
        std::optional<TaskEvent> decoded;
        TaskEvent* value=prefiltered?candidates.back().task.get():nullptr;
        if(filter_values && !prefiltered) {
            value=&decoded.emplace(selected->value(buffers));
            if(!matches_value(*value)) { advance(); continue; }
        }
        if(projected.size()>=PageRows || (bytes+(record.raw?record.raw:PageBytes)>PageBytes && !projected.empty())) { more=true; break; }
        // These are independent snapshots. Keep the first card for each ID.
        if(!value) value=&decoded.emplace(selected->value(buffers));
        auto row=project_task(*value,root_index,view.root,language,labels,ids);
        if(!row.value.is_null()) {
            needs_sort|=row.timestamp>previous_timestamp;
            previous_timestamp=row.timestamp;
            projected.push_back(std::move(row));
        }
        bytes+=record.raw?record.raw:PageBytes; last=cursor; advance();
    }
    if(cancelled && cancelled()) return Json();
    // Even an empty/filtered page can have crossed a live-slot mutation.
    // Reuse the GUI's existing observed-conflict retry, retaining its last page.
    if(live_reader) live_reader->validate();
    // The disk index already orders by microseconds. Distinct display
    // timestamps in the same index tick can still require a page-local sort.
    if(needs_sort) std::stable_sort(projected.begin(),projected.end(),[](const TaskRow& a,const TaskRow& b) {
        return a.timestamp>b.timestamp;
    });
    Json::array_t rows;
    rows.reserve(projected.size());
    for(auto& row:projected) rows.push_back(std::move(row.value));
    return {{"rows",std::move(rows)},{"hasMore",more},
        {"next",more && last?encode_cursor(*last):std::string()}};
}
}
