#include "model.hpp"
#include "display_history.hpp"
#include "range_editor.hpp"
#include "presentation.hpp"
#include <algorithm>
#include <array>
#include <set>
#include <map>
#include <stdexcept>
#include <ctime>
#include <cmath>
#include <utility>

namespace spg {
// Shared by filtering and paint-only find ranges. Non-expanding Windows case
// mapping preserves UTF-16 offsets for filenames and editable values.
std::wstring fold_search(const std::string& text) {
    auto w=wide(text);
    if(!w.empty()) CharLowerBuffW(w.data(),DWORD(w.size()));
    return w;
}
std::string task_time(double timestamp) {
    if(!std::isfinite(timestamp) || timestamp<0 || timestamp>32535215999.0) return {};
    auto seconds=static_cast<__time64_t>(timestamp);
    std::tm local{};
    if(_localtime64_s(&local,&seconds)) return {};
    char text[32]{};
    std::strftime(text,sizeof(text),"%Y-%m-%d %H:%M:%S",&local);
    return text;
}
std::string task_time_query(const std::wstring& query) {
    // A numeric filename fragment can only match time if all its digits
    // and separators align somewhere in the displayed timestamp.
    constexpr std::wstring_view layout=L"0000-00-00 00:00:00";
    auto fits=[](wchar_t slot,wchar_t c) {return slot==L'0' ? c>=L'0' && c<=L'9' : c==slot;};
    return std::search(layout.begin(),layout.end(),query.begin(),query.end(),fits)==layout.end()
        ? std::string{} : utf8(query);
}
namespace {
std::string_view trim(std::string_view s) {
    auto start = s.find_first_not_of(" \t\r\n");
    if (start == std::string_view::npos) return {};
    return s.substr(start, s.find_last_not_of(" \t\r\n") - start + 1);
}
bool absolute_windows(const std::wstring& path) {
    const auto separator=[](wchar_t ch) { return ch==L'\\' || ch==L'/'; };
    if (path.size() >= 3 && iswalpha(path[0]) && path[1] == L':' && separator(path[2])) return true;
    if (path.size() < 2 || !separator(path[0]) || !separator(path[1])) return false;
    auto slash = path.find_first_of(L"\\/", 2);
    return slash != std::wstring::npos && slash > 2 && slash+1 < path.size() && !separator(path[slash+1]);
}
std::wstring scope_identity(std::wstring key) {
    while(!key.empty() && (key.back()==L'\\' || key.back()==L'/')) key.pop_back();
    return key;
}
std::wstring scope_key(const fs::path& path) { return scope_identity(path_key(path)); }
template<typename MatchPath>
bool matches_password_scope(const Json& record,bool global,const MatchPath& matches) {
    if(record.is_null()) return false;
    const auto scopes=record.find("scopes");
    if(scopes==record.end()) return global;
    return !global && std::any_of(scopes->begin(),scopes->end(),[&](const Json& path) {
        return matches(path.get_ref<const std::string&>());
    });
}
const std::string& password_text(const Json& value) {
    if (!value.is_string() || value.get_ref<const std::string&>().find('\0') != std::string::npos)
        throw std::runtime_error("passwordUnicodeRequired");
    return value.get_ref<const std::string&>();
}
void validate_password_text(const Json& value) {
    const auto& text=password_text(value);
    if (!text.empty() && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), int(text.size()), nullptr, 0))
        win_error("opDecodeUtf8");
}
void validate_password_record(const Json& record) {
    if (!record.is_object() || !record.contains("value")) throw std::runtime_error("passwordValueRequired");
    if (!record.contains("enabled") || !record["enabled"].is_boolean()) throw std::runtime_error("recordEnabledRequired");
    validate_password_text(record["value"]);
    for (auto it=record.begin(); it!=record.end(); ++it)
        if (it.key() != "value" && it.key() != "enabled" && it.key() != "scopes") throw std::runtime_error("passwordRecordUnknownField");
    if (record.contains("scopes")) {
        if (!record["scopes"].is_array() || record["scopes"].empty()) throw std::runtime_error("passwordScopesEmpty");
        for (const auto& scope : record["scopes"]) {
            if (!absolute_windows(wide(password_text(scope)))) throw std::runtime_error("passwordScopeAbsolute");
        }
    }
}
std::string pointer_escape(std::string_view key) {
    std::string out;
    for (char c : key) {
        if(c=='~') out+="~0";
        else if(c=='/') out+="~1";
        else out.push_back(c);
    }
    return out;
}
// Locate original JSON tokens after syntax validation. Splicing just the edited
// token preserves unknown fields, formatting, and numbers beyond uint64 exactly.
struct JsonTokens {
    struct Range { size_t start=0,length=0; bool descend=false; };
    const std::string& source;
    size_t at=0;
    std::unordered_map<std::string,Range> ranges;
    explicit JsonTokens(const std::string& text):source(text) {}
    void select(std::string path) {
        if(!path.empty() && path.front()!='/') return;
        ranges.try_emplace(path);
        while(!path.empty()) {
            path.resize(path.rfind('/'));
            auto& ancestor=ranges[path];
            if(ancestor.descend) break;
            ancestor.descend=true;
        }
    }
    void scan() {
        if(ranges.empty()) return;
        at=source.rfind("\xef\xbb\xbf",0)==0?3:0;
        value(ranges.find(""));
    }
    void space() { while(at<source.size() && (source[at]==' ' || source[at]=='\t' || source[at]=='\r' || source[at]=='\n')) ++at; }
    void string() {
        ++at;
        while(at<source.size()) { auto c=source[at++]; if(c=='\\') ++at; else if(c=='"') return; }
    }
    void skip_value() {
        // Unselected subtrees need no decoded keys or paths. The source has
        // already passed JSON validation, so only strings affect nesting here.
        size_t depth=0;
        do {
            const auto c=source.at(at);
            if(c=='"') { string(); continue; }
            if(c=='{' || c=='[') ++depth;
            else if(c=='}' || c==']') --depth;
            else if(!depth) {
                while(at<source.size() && std::string_view(",]} \t\r\n").find(source[at])==std::string_view::npos) ++at;
                return;
            }
            ++at;
        } while(depth);
    }
    void value(decltype(ranges)::iterator selected) {
        space(); auto start=at; auto c=source.at(at);
        if(selected==ranges.end()) { skip_value(); return; }
        const auto& path=selected->first;
        if(selected->second.descend && c=='{') {
            ++at; space();
            while(source.at(at)!='}') {
                auto begin=at; string();
                const auto token=std::string_view(source).substr(begin,at-begin);
                auto key=token.substr(1,token.size()-2);
                std::string decoded;
                if(key.find('\\')!=std::string_view::npos) {
                    decoded=parse_json(token).get<std::string>();
                    key=decoded;
                }
                auto child=path+"/"+pointer_escape(key);
                space(); ++at; value(ranges.find(child));
                space();
                if(source.at(at)!=',') break; ++at; space();
            }
            ++at;
        } else if(selected->second.descend && c=='[') {
            ++at; space(); size_t index=0;
            while(source.at(at)!=']') {
                value(ranges.find(path+"/"+std::to_string(index++))); space();
                if(source.at(at)!=',') break; ++at; space();
            }
            ++at;
        } else skip_value();
        selected->second.start=start;
        selected->second.length=at-start;
    }
    std::string_view text(const Range& range) const { return std::string_view(source).substr(range.start,range.length); }
};
}
bool password_matches_scope(const Json& record,const std::string& scope) {
    const auto selected=scope.empty() || scope=="@all"?std::wstring():scope_key(wide(scope));
    return matches_password_scope(record,selected.empty(),[&](const std::string& path) {
        return scope_key(wide(path))==selected;
    });
}
Json parse_json(std::string_view text) {
    using Input=decltype(nlohmann::detail::input_adapter(text));
    using DomParser=nlohmann::detail::json_sax_dom_parser<Json,Input>;
    // The callback DOM parser scans the accumulated array for discarded
    // entries at every object end. Duplicate detection only needs key events.
    struct UniqueKeys : DomParser {
        using DomParser::DomParser;
        std::vector<std::set<std::string>> fields;
        bool start_object(size_t size) {
            fields.emplace_back();
            return DomParser::start_object(size);
        }
        bool key(std::string& value) {
            if(!fields.back().insert(value).second) throw std::runtime_error("jsonDuplicateKey");
            return DomParser::key(value);
        }
        bool end_object() {
            fields.pop_back();
            return DomParser::end_object();
        }
    };
    Json result;
    UniqueKeys parser(result);
    try { Json::sax_parse(text,&parser); }
    catch(const Json::parse_error& error) {
        throw InvalidJson(error.byte);
    }
    return result;
}
Json read_json(const fs::path& path) { return parse_json(read_file(path)); }
static constexpr char clipboard_history[] = "clipboard_history";
static constexpr char recent_success_history[] = "recent_success_history";
static constexpr std::array history_keys{clipboard_history,recent_success_history};

const char* password_history_key(std::string_view scope) {
    if (scope=="@history") return clipboard_history;
    if (scope=="@recent") return recent_success_history;
    return nullptr;
}

std::string read_password_file(const fs::path& path) {
    return read_file(path,std::string().max_size());
}

static Json parse_file_json(std::string_view text) {
    const auto nul=text.find('\0');
    if(nul!=std::string::npos) throw InvalidJson(nul+1);
    return parse_json(text);
}

ConfigSnapshot config_snapshot(const std::string& text) {
    auto document=parse_file_json(text);
    if(!document.is_object()) throw std::runtime_error("configObjectRequired");
    auto language=gui_language(document);
    return {config_fields(document,text,language),std::move(language)};
}

static void validate_password_history(const Json& history) {
    if (!history.is_array()) throw std::runtime_error("passwordHistoryArrayRequired");
    for (const auto& item : history) validate_password_text(item);
}

static bool accepts_password_history(std::string_view text) {
    // The JSON lexer validates UTF-8. A hidden history needs only the shape
    // and decoded NUL checks, so keep at most the lexer's current string.
    struct History : nlohmann::detail::json_sax_acceptor<Json> {
        bool started = false;
        bool start_array(size_t) { return !std::exchange(started,true); }
        bool start_object(size_t) { return false; }
        bool null() { return false; }
        bool boolean(bool) { return false; }
        bool number_integer(number_integer_t) { return false; }
        bool number_unsigned(number_unsigned_t) { return false; }
        bool number_float(number_float_t,const string_t&) { return false; }
        bool string(string_t& value) { return value.find('\0')==std::string::npos; }
    } history;
    return text.find('\0')==std::string_view::npos && Json::sax_parse(text,&history);
}

void validate_passwords(const Json& j) {
    if (!j.is_object() || !j.contains("passwords") || !j["passwords"].is_array())
        throw std::runtime_error("passwordArrayRequired");
    if (!j.contains(recent_success_history)) throw std::runtime_error("passwordHistoryArrayRequired");
    for (auto it=j.begin(); it!=j.end(); ++it) {
        if (it.key()=="passwords") continue;
        if (it.key()!=clipboard_history && it.key()!=recent_success_history)
            throw std::runtime_error("passwordFileUnknownField");
        validate_password_history(*it);
    }
    for (const auto& record : j["passwords"]) validate_password_record(record);
}

void PasswordHistorySpans::index(const std::string& text) {
    JsonTokens tokens(text);
    for(const auto* key:history_keys) tokens.select(std::string("/")+key);
    tokens.scan();
    auto& fields=fields_.emplace();
    for(size_t i=0;i<fields.size();++i) {
        const auto& range=tokens.ranges.at(std::string("/")+history_keys[i]);
        fields[i]={range.start,range.length};
    }
}

void PasswordHistorySpans::select(const std::string& text, const std::string& scope, Json& document) {
    const auto* history=password_history_key(scope);
    for(size_t i=0;i<history_keys.size();++i) {
        const auto* key=history_keys[i];
        if(key!=history) document.erase(key);
        else if(!text.empty() && !document.contains(key)) {
            if(!fields_) index(text);
            const auto range=(*fields_)[i];
            if(range.length) document[key]=parse_file_json(std::string_view(text).substr(range.start,range.length));
        }
    }
}

bool PasswordHistorySpans::refresh(const std::string& previous, const std::string& text,
    const std::string& scope, Json& document) {
    const auto* history=password_history_key(scope);
    const auto* visible=history?history:"passwords";
    const std::string_view before=previous, after=text;
    // Rust history writes splice one JSON value. Reuse the parsed document
    // only when every byte outside that value is still identical.
    if(fields_) for(size_t i=0;i<fields_->size();++i) {
        auto& range=(*fields_)[i];
        if(!range.length) continue;
        const auto old_end=range.start+range.length;
        const auto tail=before.size()-old_end;
        if(after.size()<range.start+tail) continue;
        const auto new_end=after.size()-tail;
        if(before.substr(old_end)!=after.substr(new_end) ||
           before.substr(0,range.start)!=after.substr(0,range.start)) continue;
        const auto replacement=after.substr(range.start,new_end-range.start);
        if(replacement.empty() || replacement.front()!='[' || replacement.back()!=']') break;
        bool changed=false;
        if(history==history_keys[i]) {
            Json value;
            try {
                value=parse_file_json(replacement);
                validate_password_history(value);
            } catch(const std::runtime_error&) {
                // The matched surroundings can also enclose structural edits.
                break;
            }
            auto& current=document[history];
            changed=current!=value;
            current=std::move(value);
        } else if(!accepts_password_history(replacement)) break;
        for(auto& field:*fields_)
            if(field.length && field.start>range.start) field.start=new_end+(field.start-old_end);
        range.length=new_end-range.start;
        return changed;
    }
    auto value=password_document(text);
    const auto old=document.find(visible), next=value.find(visible);
    const bool changed=old==document.end()?next!=value.end():next==value.end() || *old!=*next;
    index(text);
    select(text,scope,value);
    document=std::move(value);
    return changed;
}

static std::string format_password_document(const Json& document) {
    std::string text="{\n";
    nlohmann::detail::serializer<Json> serializer(nlohmann::detail::output_adapter<char>{text},' ');
    for(auto it=document.begin();it!=document.end();++it) {
        if(it!=document.begin()) text+=",\n";
        text.append("  \"").append(it.key()).append("\": ");
        serializer.dump(*it,false,false,0);
    }
    text+="\n}\n";
    return text;
}

std::string save_setting(const fs::path& dir,const ConfigEdit& edit) {
    const auto path=dir/"sunpack_config.json";
    FileMutex lock(path);
    auto source=read_file(path);
    Json j=parse_json(source); JsonTokens tokens(source);
    const auto& pointer=edit.pointer;
    tokens.select(pointer);
    tokens.scan();
    const auto& original=edit.original;
    const auto& type=edit.type;
    const auto& value=edit.value;
    Json::json_pointer target(pointer);
    if(!j.contains(target)) throw std::runtime_error("settingChanged");
    const auto& range=tokens.ranges.at(pointer);
    if(tokens.text(range)!=original) throw std::runtime_error("settingChanged");
    const bool raw=type=="number" && value.is_string();
    const auto parsed=raw?parse_json(value.get_ref<const std::string&>()):Json();
    const auto& replacement=raw?parsed:value;
    if((type=="boolean" && !replacement.is_boolean()) || (type=="number" && !replacement.is_number()) ||
       (type=="array" && !replacement.is_array()) || (type=="string" && !replacement.is_string()) ||
       (type=="object" && !replacement.is_object())) throw std::runtime_error("settingTypeMismatch");
    std::string module;
    const auto parent=Json::json_pointer(pointer.substr(0,pointer.find_last_of('/')));
    if(j.contains(parent)) {
        const auto& owner=j.at(parent);
        if(owner.is_object() && owner.contains("name") && owner["name"].is_string()) module=owner["name"].get<std::string>();
    }
    if(module=="size_range" || module=="mtime_range") throw std::runtime_error("rangeAtomic");
    const auto& current=j.at(target);
    if(current.is_object() && current.contains("name") && (current["name"]=="size_range" || current["name"]=="mtime_range"))
        validate_range_module(replacement,current["name"]=="mtime_range");
    else validate_setting(pointer,replacement,module);
    auto token=raw?value.get_ref<const std::string&>():replacement.dump();
    source.replace(range.start,range.length,token);
    atomic_write(path,source);
    return token;
}
static size_t password_partition(bool scoped,bool enabled) {
    return size_t(scoped)*2+size_t(enabled);
}
static size_t password_partition(const Json& record) {
    return password_partition(record.contains("scopes"),record.at("enabled").get<bool>());
}

static bool remove_password_scope(Json& record,const std::wstring& selected) {
    if(!record.contains("scopes") || selected.empty()) throw std::runtime_error("scopeNotDirect");
    auto& scopes=record["scopes"];
    auto end=std::remove_if(scopes.begin(),scopes.end(),[&](const Json& scope) {
        return scope_key(wide(scope.get_ref<const std::string&>()))==selected;
    });
    if(end==scopes.end()) throw std::runtime_error("scopeInherited");
    scopes.erase(end,scopes.end());
    return scopes.empty();
}

Json password_document(std::string_view source) {
    auto document=parse_file_json(source);
    validate_passwords(document);
    return document;
}
static void write_passwords(const fs::path& path,PasswordSaveSnapshot& saved) {
    saved.file_text=format_password_document(saved.document);
    atomic_write(path,saved.file_text);
}
PasswordSaveSnapshot delete_passwords(const fs::path& dir,const PasswordSelection& selection) {
    const auto path=dir/"builtin_passwords.json";
    FileMutex lock(path);
    PasswordSaveSnapshot saved;
    saved.document=password_document(read_password_file(path));
    const auto* history=password_history_key(selection.scope);
    auto& rows=saved.document.at(history?history:"passwords");
    const auto scope=history || selection.scope.empty()?std::wstring():scope_key(wide(selection.scope));
    std::unordered_multiset<const Json*,RecordHash,RecordEqual> selected;
    selected.reserve(selection.originals.size());
    for(const auto& original:selection.originals) selected.insert(&original);
    size_t kept=0;
    for(size_t i=0;i<rows.size();++i) {
        auto& row=rows[i];
        if(!selected.empty()) {
            auto found=selected.find(&row);
            if(found!=selected.end()) {
                selected.erase(found);
                if(history || scope.empty() || remove_password_scope(row,scope)) continue;
            }
        }
        if(kept!=i) rows[kept]=std::move(row);
        ++kept;
    }
    if(!selected.empty()) throw std::runtime_error("passwordChanged");
    rows.erase(rows.begin()+kept,rows.end());
    write_passwords(path,saved);
    return saved;
}

// A scope owns its setting independently, including when it inherits the
// same value from another directory or from the global list at runtime.
PasswordSaveSnapshot save_password(const fs::path& dir,const PasswordEdit& edit,std::string_view baseline) {
    const auto path=dir/"builtin_passwords.json";
    FileMutex lock(path);
    PasswordSaveSnapshot saved;
    {
        const auto source=read_password_file(path);
        saved.document=password_document(source);
        saved.delta_base_matches=source==baseline;
    }
    auto& records=saved.document.at("passwords");
    const auto count=records.size();
    constexpr size_t none=size_t(-1);
    // Keys borrow the immutable edit. The first pasted line replaces the
    // edited row and all following lines append to this same transaction.
    std::unordered_map<std::string_view,std::vector<size_t>> groups;
    size_t edited=none;
    Json remaining;
    if(!edit.original.is_null()) {
        auto it=std::find(records.begin(),records.end(),edit.original);
        if(it==records.end()) throw std::runtime_error("passwordChanged");
        edited=size_t(it-records.begin());
        groups.try_emplace(edit.original.at("value").get_ref<const std::string&>());
        if(!edit.scope.empty()) {
            remaining=std::move(*it);
            if(remove_password_scope(remaining,scope_key(wide(edit.scope)))) remaining=nullptr;
        }
    }
    size_t target=none;
    if(edit.remove) {
        if(edited==none) throw std::runtime_error("passwordChanged");
        records[edited]=std::move(remaining);
    } else if(!remaining.is_null()) records.push_back(std::move(remaining));
    const auto existing_count=records.size();
    const auto append=[&](std::string_view value) {
        Json row={{"value",value},{"enabled",edit.enabled}};
        if(!edit.scope.empty()) row["scopes"]=Json::array({edit.scope});
        validate_password_record(row);
        groups.try_emplace(value);
        if(target==none) {
            target=edited==none?records.size():edited;
            if(edited!=none) { records[edited]=std::move(row); return; }
        }
        records.push_back(std::move(row));
    };
    if(!edit.remove) {
        std::string_view text=edit.value;
        if(!edit.batch) append(text);
        else {
            while(!text.empty()) {
                auto end=text.find_first_of("\r\n");
                if(end!=0) append(text.substr(0,end));
                if(end==text.npos) break;
                text.remove_prefix(end+1);
            }
            if(target==none) throw std::runtime_error("batchEmpty");
        }
    }
    // Each pre-existing owner takes priority over pasted rows. Capture the
    // rebase receipts while merging so neither file nor rows are rescanned.
    const auto priority=[&](size_t row) { return std::pair{row==target || row>=existing_count,row}; };
    std::vector<bool> removed;
    auto discard=[&](size_t row) {
        if(removed.empty()) removed.resize(records.size());
        removed[row]=true;
    };
    for(size_t i=0;i<records.size();++i) {
        if(records[i].is_null()) { discard(i); continue; }
        auto found=groups.find(records[i]["value"].get_ref<const std::string&>());
        if(found!=groups.end()) found->second.push_back(i);
    }
    for(auto& [value,rows]:groups) {
        const bool original=edited!=none && value==edit.original.at("value").get_ref<const std::string&>();
        // A new, unique pasted line already has its final record. A previous
        // value may still need a rebase receipt even if it was pasted again.
        if(!original && rows.size()==1 && rows.front()>=existing_count) {
            if(rows.front()==target) saved.record=records[target];
            continue;
        }
        // Only this value's owners compete. Release their normalized paths
        // before processing the next value in a large paste.
        struct Scope { const Json* path; size_t row; };
        std::map<std::wstring,Scope> scopes;
        for(auto i:rows) {
            const auto claim=[&](std::wstring key,const Json* path) {
                auto entry=scopes.try_emplace(std::move(key),Scope{path,i}).first;
                if(priority(i)<priority(entry->second.row)) entry->second={path,i};
            };
            if(!records[i].contains("scopes")) claim({},nullptr);
            else for(const auto& path:records[i]["scopes"]) claim(scope_key(wide(path.get_ref<const std::string&>())),&path);
        }
        std::array<Json,4> merged,previous;
        std::array<size_t,4> canonical;
        canonical.fill(none);
        size_t saved_part=none;
        for(const auto& [key,scope]:scopes) {
            const auto partition=password_partition(records[scope.row]);
            auto& row=canonical[partition];
            auto& record=merged[partition];
            if(row==none) {
                record={{"value",value},{"enabled",records[scope.row].at("enabled")}};
                if(scope.path) record["scopes"]=Json::array();
            }
            if(priority(scope.row)<priority(row)) row=scope.row;
            if(scope.path) record["scopes"].push_back(*scope.path);
            if(scope.row==target) saved_part=partition;
        }
        if(original) {
            const auto partition=password_partition(edit.original);
            if(edit.original!=merged[partition]) previous[partition].push_back(edit.original);
        }
        for(auto row:rows) {
            const auto partition=password_partition(records[row]);
            if(row<count && row!=edited && records[row]!=merged[partition])
                previous[partition].push_back(std::move(records[row]));
            if(row!=canonical[partition]) discard(row);
        }
        for(size_t part=0;part<merged.size();++part) {
            if(part==saved_part) saved.record=merged[part];
            if(!previous[part].empty()) {
                auto& rebase=saved.rebases.emplace_back();
                rebase["originals"]=std::move(previous[part]);
                rebase["record"]=merged[part];
            }
            if(canonical[part]!=none) records[canonical[part]]=std::move(merged[part]);
        }
    }
    decltype(groups)().swap(groups);
    if(!removed.empty()) {
        size_t out=0;
        for(size_t i=0;i<records.size();++i) if(!removed[i]) {
            if(out!=i) records[out]=std::move(records[i]);
            ++out;
        }
        records.erase(records.begin()+out,records.end());
    }
    saved.delta_base_matches&=count==records.size();
    write_passwords(path,saved);
    return saved;
}
WatchRoots parse_roots(std::string_view text, const fs::path& base, std::string* comments) {
    WatchRoots result; std::unordered_map<std::wstring,size_t> positions;
    if (text.rfind("\xef\xbb\xbf",0) == 0) text.remove_prefix(3);
    auto flag=[](std::string_view value,const char* error) {
        if(value.empty()) return false;
        std::string lower(value);
        std::transform(lower.begin(),lower.end(),lower.begin(),[](unsigned char c){return char(tolower(c));});
        if(lower!="true" && lower!="false") throw std::runtime_error(error);
        return lower=="true";
    };
    while (!text.empty()) {
        const auto end=text.find_first_of("\r\n");
        auto line=text.substr(0,end);
        text.remove_prefix(end==std::string_view::npos?text.size():end+1);
        auto value = trim(line);
        if (value.empty()) continue;
        if (value[0]=='#') {
            if (comments) {
                comments->append(line);
                comments->push_back('\n');
            }
            continue;
        }
        std::array<std::string_view,6> parts{};
        for (size_t i=0;;++i) {
            if(i==parts.size()) throw std::runtime_error("rootsLineInvalid");
            const auto sep=value.find('|');
            parts[i]=trim(value.substr(0,sep));
            if(sep==std::string_view::npos) break;
            value.remove_prefix(sep+1);
        }
        if (parts[0].empty()) continue;
        const auto deep=flag(parts[2],"deepDetectInvalid");
        const auto scanned=flag(parts[3],"rootsLineInvalid");
        const auto recursive=flag(parts[4],"rootsLineInvalid");
        if(parts[5].empty()) throw std::runtime_error("rootsLineInvalid");
        WatchRoot entry{resolve_path(wide(parts[0]),base),{std::string(parts[1]),deep,recursive,flag(parts[5],"rootsLineInvalid")},scanned};
        const auto [it,inserted]=positions.try_emplace(fold_path(entry.input.native()),result.size());
        if (inserted) result.push_back(std::move(entry));
        else { entry.input=std::move(result[it->second].input); result[it->second]=std::move(entry); }
    }
    return result;
}
WatchRoots read_roots(const fs::path& p, std::string* comments,const fs::path& base) {
    std::string text;
    try { text=read_file(p); }
    catch(const WinError& error) {
        if(error.code==ERROR_FILE_NOT_FOUND || error.code==ERROR_PATH_NOT_FOUND) return {};
        throw;
    }
    return parse_roots(text,base.empty()?p.parent_path():base,comments);
}
static std::unordered_map<std::wstring,size_t> apply_root_changes(
    RootSaveSnapshot& saved,const fs::path& base,const RootEdits& edits) {
    auto& roots=saved.roots;
    // Parsed inputs and acknowledged baselines are already absolute.
    std::unordered_map<std::wstring,size_t> indices,removed;
    indices.reserve(roots.size()+edits.size());
    for(size_t i=0;i<roots.size();++i) indices.emplace(fold_path(roots[i].input.native()),i);
    bool compact=false;
    saved.receipts.reserve(edits.size());
    for(const auto& edit:edits) {
        auto& receipt=saved.receipts.emplace_back();
        auto previous=edit.expected?indices.find(fold_path(wide(edit.expected->input))):indices.end();
        if(edit.expected && previous==indices.end()) throw std::runtime_error("rootRemoved");
        const auto index=previous==indices.end()?roots.size():previous->second;
        if(edit.expected && !(roots[index].settings==edit.expected->settings))
            throw std::runtime_error("rootConflict");
        auto erase=[&] {
            if(previous==indices.end()) return;
            roots[index].input.clear();
            indices.erase(previous);
            compact=true;
        };
        if(edit.remove) {
            if(edit.expected) removed[scope_identity(previous->first)]=saved.receipts.size()-1;
            erase();
            continue;
        }
        const auto& input=edit.value.input;
        const auto& settings=edit.value.settings;
        if(input.empty() || input.find_first_of("|\r\n")!=std::string::npos ||
            settings.output.find_first_of("|\r\n")!=std::string::npos) throw std::runtime_error("rootInvalid");
        auto path=resolve_path(wide(input),base);
        auto key=fold_path(path.native());
        auto duplicate=indices.find(key);
        receipt.identity=utf8(key);
        if(duplicate!=indices.end() && duplicate->second!=index) {
            const auto& record=roots[duplicate->second];
            if(!(record.settings==settings)) throw std::runtime_error("rootDuplicate");
            receipt.input=utf8(record.input.native());
            erase();
            continue;
        }
        receipt.input=utf8(path.native());
        if(index==roots.size()) {
            indices.emplace(std::move(key),roots.size());
            roots.push_back({std::move(path),settings});
        } else {
            auto& current=roots[index];
            if(previous->first!=key) {
                indices.erase(previous);
                indices.emplace(std::move(key),index);
                current.initial_scanned=false;
            } else if(settings.recursive && !current.settings.recursive) current.initial_scanned=false;
            current.input=std::move(path);
            current.settings=settings;
        }
    }
    // A paste can re-add a deleted path. Do not drop its password links or drafts.
    for(const auto& [key,index]:indices) {
        if(removed.empty()) break;
        removed.erase(scope_identity(key));
    }
    for(const auto& [key,row]:removed) saved.receipts[row].cleared_scope=true;
    if(compact) roots.erase(std::remove_if(roots.begin(),roots.end(),
        [](const WatchRoot& root){return root.input.empty();}),roots.end());
    return removed;
}
static void append_roots(std::string& content,const WatchRoots& roots) {
    for(const auto& r:roots) {
        const auto& settings=r.settings;
        content.append(utf8(r.input.native())).append(" | ").append(settings.output)
            .append(settings.deep?" | true":" | false").append(r.initial_scanned?" | true":" | false")
            .append(settings.recursive?" | true":" | false").append(settings.enabled?" | true\n":" | false\n");
    }
}
RootSaveSnapshot save_roots(const fs::path& dir,const RootEdits& edits,const fs::path& root_base) {
    const auto path=dir/"sunpack_watch_roots.txt", passwords=dir/"builtin_passwords.json";
    const auto& base=root_base.empty()?dir:root_base;
    // A root deletion can change both files. Always acquire passwords first.
    std::optional<FileMutex> password_lock;
    if(std::any_of(edits.begin(),edits.end(),[](const RootEdit& edit){return edit.remove && edit.expected;}))
        password_lock.emplace(passwords);
    FileMutex lock(path,L"SunPackWatchRoots");
    RootSaveSnapshot result;
    result.roots=read_roots(path,&result.file_text,base);
    auto removed=apply_root_changes(result,base,edits);
    append_roots(result.file_text,result.roots);
    auto& saved=result.passwords;
    std::string previous_text;
    if(!removed.empty() && fs::exists(passwords)) {
        previous_text=read_password_file(passwords);
        auto document=password_document(previous_text);
        auto& rows=document["passwords"];
        size_t kept=0;
        for(size_t i=0;i<rows.size();++i) {
            auto& record=rows[i];
            if(record.contains("scopes")) {
                auto& scopes=record["scopes"];
                const auto matches=[&](const Json& scope){return removed.count(scope_key(wide(scope.get_ref<const std::string&>())));};
                auto first=std::find_if(scopes.begin(),scopes.end(),matches);
                if(first!=scopes.end()) {
                    auto& rebase=saved.rebases.emplace_back();
                    rebase["originals"].push_back(record);
                    scopes.erase(std::remove_if(first,scopes.end(),matches),scopes.end());
                    rebase["record"]=scopes.empty()?Json():record;
                }
                if(scopes.empty()) continue;
            }
            if(kept!=i) rows[kept]=std::move(record);
            ++kept;
        }
        if(!saved.rebases.empty()) {
            rows.erase(rows.begin()+kept,rows.end());
            saved.document=std::move(document);
            write_passwords(passwords,saved);
        }
    }
    try { atomic_write(path,result.file_text); }
    catch(...) {
        if(!saved.document.is_null()) atomic_write(passwords,previous_text);
        throw;
    }
    return result;
}
void EventLog::set_path(const fs::path& p) {
    if (path_==p) return;
    manifest.reset();
    path_=p;
}
bool EventLog::refresh() {
    auto input=read_json(path_);
    if(!input.is_object() || input.value("format",0)!=display::Format || !input.at("runs").is_array())
        throw std::runtime_error("logRecordTooLarge");
    auto take_run=[](Json& run) {
        auto& name=run.at("name").get_ref<std::string&>();
        if(name.empty() || name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-")!=std::string::npos)
            throw std::runtime_error("logRecordTooLarge");
        return Run{std::move(name),run.at("first").get<int64_t>(),run.at("last").get<int64_t>(),
            run.at("head").get<uint64_t>(),run.at("count").get<uint64_t>(),run.value("unordered",false)};
    };
    Manifest next{input.value("task_revision",uint64_t(0))};
    auto& runs=input.at("runs");
    next.runs.reserve(runs.size());
    for(auto& run:runs) next.runs.push_back(take_run(run));
    auto& live=input.at("live");
    if(!live.is_null()) next.live=take_run(live);
    // Compare file identity even if a rebuild reused the revision. Keep the
    // new bounds for diagnostic-only appends without redrawing task cards.
    const bool changed=!manifest || next.revision!=manifest->revision ||
        next.live.has_value()!=manifest->live.has_value() ||
        (next.live && next.live->name!=manifest->live->name) ||
        !std::equal(next.runs.begin(),next.runs.end(),manifest->runs.begin(),manifest->runs.end(),
            [](const Run& a,const Run& b){return a.name==b.name;});
    manifest=std::move(next);
    return changed;
}

fs::path task_directory(const Json& row) {
    auto root=row.value("root",std::string());
    auto input=fs::path(wide(row.value("path",std::string())));
    auto monitored=root.empty() || root=="@other"?input.parent_path():fs::path(wide(root));
    auto exists=[](const fs::path& path) { std::error_code error; return !path.empty() && fs::is_directory(path,error); };
    if(row.contains("outputs") && row["outputs"].is_array()) for(auto& output:row["outputs"]) {
        if(!output.is_string() || output.get_ref<const std::string&>().empty()) continue;
        auto directory=resolve_path(wide(output.get<std::string>()),monitored);
        if(exists(directory)) return directory;
    }
    if(exists(monitored)) return monitored;
    if(exists(input.parent_path())) return input.parent_path();
    throw std::runtime_error("pathMissing");
}
Json password_rows(const Json& passwords,const PasswordFilter& v) {
    Json rows=Json::array();
    const auto* history=password_history_key(v.scope);
    const auto source=passwords.find(history?history:"passwords");
    if(source!=passwords.end()) {
        const auto query=fold_search(v.query);
        const auto selected=history || v.scope=="@all"?std::wstring():scope_key(wide(v.scope));
        // Many passwords share one directory spelling. Normalize it once for
        // this projection, with keys borrowed from the unchanged document.
        std::unordered_map<std::string_view,bool> scope_matches;
        const auto matches=[&](const std::string& path) {
            if(path==v.scope) return true;
            auto [at,inserted]=scope_matches.try_emplace(path);
            if(inserted) at->second=scope_key(wide(path))==selected;
            return at->second;
        };
        for(const auto& record:*source) {
            if(!history && !matches_password_scope(record,selected.empty(),matches)) continue;
            const auto& value=history?record:record.at("value");
            if(!query.empty() && fold_search(value.get_ref<const std::string&>()).find(query)==std::wstring::npos) continue;
            if(history) rows.push_back({{"value",value}});
            else rows.push_back(record);
        }
    }
    return {{"rows",std::move(rows)},{"scope",v.scope}};
}
Json config_fields(const Json& config,const std::string& source,const std::string& language) {
    Json rows=Json::array();
    if(config.empty()) return rows;
    JsonTokens tokens(source);
    std::function<void(const Json&,std::string,std::string)> walk;
    walk=[&](const Json& item,std::string pointer,std::string module) {
        if(item.is_object() && !item.empty()) {
            if(item.contains("name") && item["name"].is_string()) module=item["name"].get<std::string>();
            if(pointer.rfind("/filesystem/scan_filters/",0)==0 && pointer.find('/',25)==std::string::npos && (module=="size_range" || module=="mtime_range")) {
                tokens.select(pointer);
                auto field=describe_setting(pointer,module,language);
                field.update(Json{{"id",pointer},{"key",pointer+"@"+language+"@"+module},{"type","object"},
                    {"boolean",false},{"choice",-1},{"items",Json::array()},
                    {"block",pointer},{"primary",true},{"editor",module=="mtime_range"?"datetime_range":"size_range"},{"range",range_editor(item)}});
                rows.push_back(std::move(field)); return;
            }
            for(auto it=item.begin();it!=item.end();++it) if(it.key()!="name" || module.empty()) walk(it.value(),pointer+"/"+pointer_escape(it.key()),module);
            return;
        }
        auto field=describe_setting(pointer,module,language);
        if(item.is_array() && !item.empty() && field["editor"]!="rule_list" && std::all_of(item.begin(),item.end(),[](const Json& i){return i.is_object();})) {
            for(size_t i=0;i<item.size();++i) walk(item[i],pointer+"/"+std::to_string(i),module); return;
        }
        std::string type=item.is_boolean()?"boolean":item.is_string()?"string":item.is_number()?"number":item.is_array()?"array":item.is_object()?"object":"null";
        tokens.select(pointer);
        std::string editor=field["editor"], text=item.is_string()?item.get<std::string>():std::string();
        if(editor.empty()) editor=!field["known"].get<bool>()?"readonly":!field["options"].empty()?"choice":type=="boolean"?"toggle":type=="string"||type=="number"?"text":"readonly";
        int choice=-1;
        const auto& options=field["options"];
        const auto selected_language=pointer=="/cli/language" && type=="string"?gui_language(config):std::string();
        for(size_t i=0;i<options.size();++i) {
            const auto& value=options[i]["value"];
            if(selected_language.empty()?value==item:value==selected_language) { choice=int(i); break; }
        }
        if(editor=="recursive" && choice<0) choice=2;
        field.update(Json{{"id",pointer},{"key",pointer+"@"+language},{"type",type},{"text",std::move(text)},{"boolean",item.is_boolean()?item.get<bool>():false},
            {"editor",editor},{"choice",choice},{"items",(editor=="rule_list" || editor=="view_list")?item:Json::array()}});
        rows.push_back(std::move(field));
    };
    walk(config,"","");
    tokens.scan();
    for(auto& field:rows) {
        const auto& id=field["id"].get_ref<const std::string&>();
        const auto& range=tokens.ranges.at(id);
        if(!range.length) throw std::out_of_range("settingChanged");
        const auto raw=tokens.text(range);
        field["original"]=std::string(raw);
        if(field["editor"]=="rule_list" || field["editor"]=="view_list") field.erase("text");
        else if(field["type"]!="string" && !field.contains("range")) field["text"]=std::string(raw);
    }
    return rows;
}
Json directory_rows(const WatchRoots& roots) {
    Json rows=Json::array();
    for(auto& r:roots) {
        const auto& settings=r.settings;
        rows.push_back({{"id",utf8(fold_path(r.input.native()))},{"path",utf8(r.input.native())},{"name",utf8(r.input.filename().native())},
            {"output",settings.output},{"deep",settings.deep},{"recursive",settings.recursive},{"enabled",settings.enabled}});
    }
    return rows;
}
}
