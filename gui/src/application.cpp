#include "application.hpp"
#include "motion.hpp"
#include "page_value.hpp"
#include "presentation.hpp"
#include "range_editor.hpp"
#include "tag_collection.hpp"
#include "find_controller.hpp"
#include "main_uix.h"
#include <commctrl.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <ui/ui_context.h>
#include <ui/ui_window.h>
#include <ui/controls.h>
#include <ui/measure_context.h>
#include <ui/overlay_service.h>
#include <chrono>
#include <cmath>
#include <map>

namespace spg {
namespace {
const wchar_t* system_ui_font(IDWriteFactory* factory) {
    ComPtr<IDWriteFactory6> modern;
    ComPtr<IDWriteFontCollection2> fonts;
    UINT32 index = 0;
    BOOL found = FALSE;
    if (factory && SUCCEEDED(factory->QueryInterface(IID_PPV_ARGS(&modern))) &&
        SUCCEEDED(modern->GetSystemFontCollection(FALSE, DWRITE_FONT_FAMILY_MODEL_TYPOGRAPHIC, &fonts)) &&
        SUCCEEDED(fonts->FindFamilyName(theme::kVariableFontFamily, &index, &found)) && found) {
        return theme::kVariableFontFamily;
    }
    return theme::kFontFamily;
}

bool copy_text(HWND owner,const std::wstring& text) {
    const auto bytes=(text.size()+1)*sizeof(wchar_t);
    auto memory=GlobalAlloc(GMEM_MOVEABLE,bytes);
    if(!memory) return false;
    auto* data=GlobalLock(memory);
    if(!data) { GlobalFree(memory); return false; }
    memcpy(data,text.c_str(),bytes); GlobalUnlock(memory);
    bool copied=false;
    if(OpenClipboard(owner)) {
        copied=EmptyClipboard() && SetClipboardData(CF_UNICODETEXT,memory);
        CloseClipboard();
    }
    // SetClipboardData transfers ownership only on success.
    if(!copied) GlobalFree(memory);
    return copied;
}
bool rule_editor(std::string_view editor) { return editor=="rule_list" || editor=="view_list"; }
void update_tags(TagCollection& tags,const std::string& id,const std::string& original,const Json& drafts) {
    auto draft=drafts.find(id);
    tags.SetItems(draft==drafts.end()?original:(*draft)["text"].get_ref<const std::string&>());
}
// Keep host messages outside Core UI's startup/render message range.
constexpr UINT Dispatch = WM_APP + 0x401, Update = WM_APP + 0x402, DateResult = WM_APP + 0x403, TaskRange = WM_APP + 0x404;
constexpr unsigned Config = 1, Passwords = 2, Roots = 4, Log = 8, Startup = 16, ContextMenu = 32;
constexpr unsigned Runtime = 64;
using Clock=std::chrono::steady_clock;
using motion::VisualBatch;
struct ReadRetry {
    unsigned attempts=0;
    Clock::time_point due=Clock::time_point::max();
};
UiThemeMode system_theme() {
    DWORD light=1, size=sizeof(light);
    RegGetValueW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme",RRF_RT_REG_DWORD,nullptr,&light,&size);
    return light?UI_THEME_LIGHT:UI_THEME_DARK;
}
UiThemeMode selected_theme(ThemeChoice choice) {
    return choice==ThemeChoice::Light?UI_THEME_LIGHT:choice==ThemeChoice::Dark?UI_THEME_DARK:system_theme();
}
const char* theme_name(ThemeChoice choice) {
    return choice==ThemeChoice::Light?"light":choice==ThemeChoice::Dark?"dark":"system";
}
// The window already owns the tree. Register only the child used by the C API.
ui::Widget* find_widget(ui::UiWindowImpl* owner,const std::string& id) {
    return owner && owner->Root()?owner->Root()->FindById(id):nullptr;
}
class ScopedWidget {
    UiWidget handle_;
public:
    explicit ScopedWidget(UiWidget handle):handle_(handle) {}
    ~ScopedWidget() { if(handle_) ui_widget_destroy(handle_); }
    ScopedWidget(const ScopedWidget&)=delete;
    ScopedWidget& operator=(const ScopedWidget&)=delete;
    operator UiWidget() const { return handle_; }
};
ScopedWidget widget_handle(UiWindow window,const std::string& id) {
    auto& context=ui::GetContext();
    auto* widget=find_widget(context.GetWindow(window),id);
    return ScopedWidget(widget?context.handles.Insert(widget->shared_from_this()):0);
}
void scroll_top(UiWindow window,const std::string& id) {
    auto* owner=ui::GetContext().GetWindow(window);
    if(auto* scroll=dynamic_cast<ui::ScrollViewWidget*>(find_widget(owner,id)))
        owner->ScrollWithMeasureContext(scroll,0);
}
void set_text(UiPage page,const char* name,const std::string& value) {
    auto encoded=Json(value).dump(); ui_page_set_json(page,name,encoded.c_str());
}
void style_frame(HWND hwnd,UiThemeMode mode) {
    BOOL dark=mode==UI_THEME_DARK;
    BOOL disable_transitions=FALSE;
    DwmSetWindowAttribute(hwnd,DWMWA_TRANSITIONS_FORCEDISABLED,&disable_transitions,sizeof(disable_transitions));
    const auto& colors=theme::Current();
    auto native_color=[](D2D1_COLOR_F c) { return RGB(int(c.r*255+0.5f),int(c.g*255+0.5f),int(c.b*255+0.5f)); };
    COLORREF background=dark?RGB(32,32,32):native_color(colors.titleBarBg);
    COLORREF foreground=dark?RGB(255,255,255):native_color(colors.titleBarText);
    auto corners=DWMWCP_ROUND;
    // These optional Win11 attributes fail harmlessly on older Windows builds.
    DwmSetWindowAttribute(hwnd,DWMWA_USE_IMMERSIVE_DARK_MODE,&dark,sizeof(dark));
    DwmSetWindowAttribute(hwnd,DWMWA_CAPTION_COLOR,&background,sizeof(background));
    DwmSetWindowAttribute(hwnd,DWMWA_TEXT_COLOR,&foreground,sizeof(foreground));
    DwmSetWindowAttribute(hwnd,DWMWA_WINDOW_CORNER_PREFERENCE,&corners,sizeof(corners));
}
void apply_theme(UiPage page,UiThemeMode mode,HWND hwnd=nullptr) {
    auto appearance=mode==UI_THEME_DARK?"dark":"light";
    if(page_value(page,"appearance")==appearance) return;
    ui_theme_set_mode(mode);
    set_text(page,"appearance",appearance);
    if(hwnd) { ui::OverlayService::Instance().DismissOwner(hwnd); style_frame(hwnd,mode); }
}
}
Options parse_options(const std::vector<std::wstring>& args) {
    Options result; auto exe=executable_path().parent_path();
    bool custom=false;
    for(size_t i=0;i<args.size();++i) {
        if(args[i]==L"--data-dir" && i+1<args.size()) { result.data_dir=resolve_path(args[++i]); custom=true; }
        else if(args[i]==L"--cli" && i+1<args.size()) result.cli.executable=resolve_path(args[++i]);
        else if(args[i]==L"--cli-prefix" && i+1<args.size()) result.cli.prefix.push_back(args[++i]);
        else if(args[i]==L"--app-root" && i+1<args.size()) result.cli.app_root=resolve_path(args[++i]);
        else if(args[i]==L"--shell-watch" && i+2<args.size() && result.shell_watch.empty()) {
            auto action=args[++i];
            if(action!=L"add" && action!=L"remove") throw std::runtime_error("guiArguments");
            result.shell_watch={L"watch",action,args[++i]};
        }
        else if(args[i]==L"--context-menu" && i+1<args.size() && !result.context_menu) {
            const auto& action=args[++i];
            if(action==L"enable") result.context_menu=ContextMenuAction::Enable;
            else if(action==L"disable") result.context_menu=ContextMenuAction::Disable;
            else throw std::runtime_error("guiArguments");
        }
        else if(args[i]==L"-R" && result.shell_watch.size()==3 && result.shell_watch[1]==L"add")
            result.shell_watch.push_back(L"-R");
        else throw std::runtime_error("guiArguments");
    }
    if(result.context_menu && !result.shell_watch.empty()) throw std::runtime_error("guiArguments");
    if(result.data_dir.empty()) {
        PWSTR dir=nullptr;
        if(FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData,0,nullptr,&dir))) throw std::runtime_error("programDataUnavailable");
        result.data_dir=fs::path(dir)/"SunPack"; CoTaskMemFree(dir);
    }
    // A fixture data directory cannot control the installed runtime accidentally.
    result.allow_cli=!custom || !result.cli.executable.empty();
    if(result.cli.app_root.empty()) result.cli.app_root=exe;
    if(result.cli.executable.empty()) {
        const auto& app=result.cli.app_root;
        result.cli.executable=app/"bin"/"sunpack.exe";
        std::error_code ec;
        if(!fs::is_regular_file(result.cli.executable,ec) && fs::is_regular_file(app/"sunpack.exe",ec))
            result.cli.executable=app/"sunpack.exe";
    }
    result.cli.cwd=result.data_dir;
    return result;
}
Application::Application(Options options):options_(std::move(options)) {}
void Application::changed(unsigned flags) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if(!tasks_visible_.load(std::memory_order_relaxed)) flags&=~Log;
        if(stopping_ || !(flags&~dirty_)) return;
        dirty_|=flags;
    }
    cv_.notify_one();
}
void Application::request_stop() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if(stopping_) return;
        stopping_=true;
        ++task_query_generation_;
    }
    SetEvent(stop_);
    cv_.notify_all();
}
void Application::publish(Json patch) {
    Json retired_password_delta;
    std::lock_guard<std::mutex> lock(mutex_);
    if(stopping_) return;
    // A later full snapshot supersedes previous incremental updates.
    if(patch.contains("passwords")) if(auto delta=pending_.find("passwordDelta");delta!=pending_.end()) {
        retired_password_delta.swap(*delta);
        pending_.erase(delta);
    }
    if(patch.contains("tasks") && pending_.contains("tasks") &&
        patch["tasks"]["generation"]==pending_["tasks"]["generation"] && pending_["tasks"].value("reset",false))
        patch["tasks"]["reset"]=true;
    // The incoming patch destroys replaced snapshots after the lock is released.
    for(auto it=patch.begin();it!=patch.end();++it) pending_[it.key()].swap(it.value());
    if(!notified_) { notified_=true; PostMessageW(hwnd_,Update,0,0); }
}
Json Application::localized_error(const std::string& message) const {
    if(message.empty()) return "";
    return {{"source",message},{"text",translated_error(message,page_value(page_,"language").get<std::string>())}};
}
void Application::set_error(const char* field,const std::string& message) {
    auto encoded=localized_error(message).dump(); ui_page_set_json(page_,field,encoded.c_str());
}
void Application::save_error(const std::string& key,const std::string& message) {
    auto errors=page_value(page_,"saveErrors");
    if(message.empty()) { if(!errors.erase(key)) return; }
    else errors[key]=localized_error(message);
    auto encoded=errors.dump(); ui_page_set_json(page_,"saveErrors",encoded.c_str());
}
void Application::refresh_error_texts() {
    auto language=page_value(page_,"language").get<std::string>();
    auto refresh=[&](Json& error) {
        if(error.is_object() && error.contains("source")) error["text"]=translated_error(error["source"].get<std::string>(),language);
    };
    auto errors=page_value(page_,"saveErrors");
    for(auto& error:errors) refresh(error);
    auto encoded=errors.dump(); ui_page_set_json(page_,"saveErrors",encoded.c_str());
    for(auto field:{"actionError"}) {
        auto error=page_value(page_,field); refresh(error);
        encoded=error.dump(); ui_page_set_json(page_,field,encoded.c_str());
    }
}
bool Application::field_pending(const std::string& id) const {
    auto match=[&](const Json& job){return job.is_object() && job.value("kind",std::string())=="config" && job.value("key",std::string())==id;};
    return (active_save_ && match(*active_save_)) || std::any_of(saves_.begin(),saves_.end(),match);
}
void Application::save_field(const std::string& id,Json draft,const std::string& type,bool datetime_range) {
    try {
        Json edit={{"pointer",id},{"original",std::move(draft.at("original"))},
            {"type",type},{"text",std::move(draft.at("text"))},{"boolean",std::move(draft.at("boolean"))}};
        if(draft.contains("range")) {
            auto draft_text=std::move(edit["text"]);
            edit["text"]=range_configuration(draft["range"],datetime_range).dump();
            edit["draftText"]=std::move(draft_text);
        }
        queue_save(Json{{"kind","config"},{"key",id},{"field",std::move(edit)}});
    } catch(const std::exception& e) { save_error(id,e.what()); }
}
void Application::queue_save(Json job) {
    const auto kind=job.at("kind").get<std::string>();
    if(kind!="config" && kind!="passwords" && kind!="roots" && kind!="collection") return;
    const auto& key=job.at("key");
    if(kind=="config") save_error(key.get_ref<const std::string&>(),"");
    auto previous=std::find_if(saves_.begin(),saves_.end(),[&](const Json& queued){return queued["kind"]==kind && queued["key"]==key;});
    if(previous!=saves_.end() && kind=="roots") {
        // A later edit to the first row must not drop the other rows of an
        // already queued atomic paste. Replace only overlapping row values.
        for(auto [field,id]:{std::pair<const char*,const char*>{"edits","row"},{"snapshot","id"}}) {
            auto& items=(*previous)[field];
            auto& updates=job[field];
            // A single edited row only needs one scan of the queued paste.
            if(updates.size()==1) {
                auto& update=updates.front();
                const auto& row_key=update.at(id);
                auto found=std::find_if(items.begin(),items.end(),[&](const Json& item){return item.at(id)==row_key;});
                if(found==items.end()) items.push_back(std::move(update)); else *found=std::move(update);
                continue;
            }
            std::unordered_map<std::string,size_t> positions;
            positions.reserve(items.size()+updates.size());
            for(size_t i=0;i<items.size();++i) positions.try_emplace(items[i].at(id).get_ref<const std::string&>(),i);
            for(auto& update:updates) {
                auto [position,inserted]=positions.try_emplace(update.at(id).get_ref<const std::string&>(),items.size());
                if(inserted) items.push_back(std::move(update)); else items[position->second]=std::move(update);
            }
        }
    } else if(previous!=saves_.end()) *previous=std::move(job); else saves_.push_back(std::move(job));
    start_save();
}
void Application::start_save() {
    if(!active_save_ && !saves_.empty()) {
        active_save_=std::make_shared<const Json>(std::move(saves_.front())); saves_.pop_front();
        { std::lock_guard<std::mutex> lock(mutex_); commands_.emplace_back(active_save_); }
        cv_.notify_one();
    }
    Json pending=Json::array();
    auto include=[&](const Json& job) {
        if(job.at("kind")=="config") pending.push_back(job["key"]);
    };
    if(active_save_) include(*active_save_);
    for(const auto& job:saves_) include(job);
    auto text=pending.dump(); ui_page_set_json(page_,"pendingFields",text.c_str());
}
void Application::acknowledge_save(const Json& ack) {
    const auto& job=*active_save_; auto kind=job.at("kind").get<std::string>();
    bool ok=ack.at("ok").get<bool>();
    if(kind=="collection") {
        ui_page_set_bool(page_,"collectionPending",false);
        if(!ok) set_error("actionError",ack.at("error").get<std::string>());
        active_save_.reset();
        return;
    }
    if(kind=="roots") {
        Json records=Json::array(),pending=Json::array();
        Json removed_scopes=Json::array();
        if(ok) {
            std::unordered_set<std::wstring> removed;
            for(auto& edit:job.at("edits")) if(edit.at("operation")=="delete") {
                auto path=edit.at("original").get<std::string>();
                removed_scopes.push_back(path); removed.insert(path_key(wide(path)));
            }
            std::unordered_map<std::string_view,size_t> rebased;
            std::vector<std::string> rebased_records;
            if(!saves_.empty() && ack.contains("passwordRebases")) {
                for(const auto& group:ack.at("passwordRebases")) if(!group.at("record").is_null()) {
                    for(const auto& previous:group.at("originals"))
                        rebased.emplace(previous.get_ref<const std::string&>(),rebased_records.size());
                    rebased_records.push_back(group.at("record").dump());
                }
            }
            for(auto it=saves_.begin();it!=saves_.end();) {
                if((*it)["kind"]!="passwords") { ++it; continue; }
                auto& edit=(*it)["edit"];
                auto scope=edit.value("scope",std::string());
                if(!scope.empty() && removed.count(path_key(wide(scope)))) {
                    it=saves_.erase(it); continue;
                }
                auto found=rebased.find(edit.at("original").get_ref<const std::string&>());
                if(found!=rebased.end()) edit["original"]=rebased_records[found->second];
                ++it;
            }
        }
        std::unordered_multimap<std::string_view,Json*> queued_rows;
        for(auto& queued:saves_) if(queued["kind"]==kind) for(auto& edit:queued["edits"]) {
            const auto& id=edit.at("row");
            pending.push_back(id);
            if(ok) queued_rows.emplace(id.get_ref<const std::string&>(),&edit);
        }
        if(ok) for(auto& edit:job.at("edits")) {
            const auto& id=edit.at("row").get_ref<const std::string&>();
            bool remove=edit.at("operation")=="delete";
            auto input=remove?std::string():utf8(resolve_path(wide(edit.at("input").get<std::string>()),options_.root_base()).wstring());
            auto output=edit.at("output").get<std::string>(); auto first=output.find_first_not_of(" \t\r\n");
            output=first==std::string::npos?"":output.substr(first,output.find_last_not_of(" \t\r\n")-first+1);
            records.push_back({{"id",id},{"input",input},{"identity",remove?std::string():utf8(path_key(wide(input)))},{"output",output},{"deep",edit.at("deep")},{"recursive",edit.value("recursive",false)},{"enabled",edit.value("enabled",true)},{"remove",remove}});
            auto [first_match,end]=queued_rows.equal_range(id);
            for(auto match=first_match;match!=end;++match) {
                auto& next=*match->second;
                next["original"]=input;
                next["expected"]=remove?Json():Json{{"output",output},{"deep",edit["deep"]},{"recursive",edit.value("recursive",false)},{"enabled",edit.value("enabled",true)}};
                if(next["operation"]=="delete") next["input"]=input;
                else next["operation"]=remove?"addMany":"save";
            }
        }
        if(!ok) set_error("actionError",ack.at("error").get<std::string>());
        auto reply=Json{{"snapshot",job.at("snapshot")},{"ok",ok},
            {"records",std::move(records)},{"pending",std::move(pending)}};
        reply["removedPasswordScopes"]=std::move(removed_scopes);
        reply["passwordRebases"]=ack.value("passwordRebases",Json::array());
        auto encoded=reply.dump();
        if(ui_page_call_json(page_,"rootSaved",encoded.c_str())!=0) throw std::runtime_error("uiBindingFailed");
        active_save_.reset(); return;
    }
    if(kind=="passwords") {
        const auto& edit=job.at("edit");
        const bool removed=ok && ack.at("passwordOriginal").get<std::string>().empty();
        std::string original;
        Json rebases=Json::array(),row_rebases=Json::array();
        if(ok) {
            struct Rebase { const Json* record; std::string original; };
            std::vector<Rebase> records;
            std::unordered_map<std::string_view,size_t> changed;
            for(auto& group:ack.at("passwordRebases")) {
                const auto& record=group.at("record");
                const auto index=records.size();
                records.push_back({&record,record.is_null()?std::string():record.dump()});
                for(auto& previous:group.at("originals")) changed.emplace(previous.get_ref<const std::string&>(),index);
            }
            // Merging another directory into a shared password also changes
            // the baseline of already queued edits in its other directories.
            if(!changed.empty()) {
                for(auto it=saves_.begin();it!=saves_.end();) {
                    auto& queued=*it;
                    if(queued["kind"]!=kind || queued["key"]==job["key"]) { ++it; continue; }
                    auto& pending_edit=queued["edit"];
                    auto found=changed.find(pending_edit["original"].get_ref<const std::string&>());
                    if(found==changed.end()) { ++it; continue; }
                    auto& rebase=records[found->second];
                    bool missing=!password_matches_scope(*rebase.record,pending_edit.value("scope",std::string()));
                    auto& operation=pending_edit["operation"];
                    if(missing && (operation=="delete" || operation=="removeScope")) { it=saves_.erase(it); continue; }
                    pending_edit["original"]=missing?std::string():rebase.original;
                    if(missing) operation="addMany";
                    ++it;
                }
                std::unordered_set<std::string_view> pending_keys;
                for(const auto& queued:saves_) if(queued["kind"]==kind)
                    pending_keys.insert(queued["key"].get_ref<const std::string&>());
                auto drafts=page_value(page_,"passwordDrafts");
                const auto& active_key=job.at("key").get_ref<const std::string&>();
                for(auto it=drafts.begin();it!=drafts.end();++it) {
                    if(it.key()==active_key) continue;
                    const auto& previous=it.value().at("original").get_ref<const std::string&>();
                    auto found=changed.find(previous); if(found==changed.end()) continue;
                    auto& rebase=records[found->second];
                    bool missing=!password_matches_scope(*rebase.record,it.value().value("scope",std::string()));
                    rebases.push_back({{"key",it.key()},{"previous",previous},{"original",missing?std::string():rebase.original},
                        {"removed",missing},{"pending",pending_keys.count(it.key())!=0}});
                }
                auto scope=page_value(page_,"passwordScope").get<std::string>();
                if(!password_history_key(scope)) for(size_t i=0;i<records.size();++i) if(password_matches_scope(*records[i].record,scope))
                    row_rebases.push_back({{"originals",ack["passwordRebases"][i]["originals"]},{"original",records[i].original}});
            }
            original=ack.at("passwordOriginal").get<std::string>();
            if(removed) saves_.erase(std::remove_if(saves_.begin(),saves_.end(),[&](const Json& queued) {
                return queued["kind"]==kind && queued["key"]==job["key"] && (queued["edit"]["operation"]=="delete" || queued["edit"]["operation"]=="removeScope");
            }),saves_.end());
            for(auto& queued:saves_) if(queued["kind"]==kind && queued["key"]==job["key"] && queued["edit"]["original"]==edit["original"]) {
                queued["edit"]["original"]=original;
                if(removed) queued["edit"]["operation"]="addMany";
                else if(queued["edit"]["operation"]=="addMany") queued["edit"]["operation"]="replace";
                if(queued["edit"]["values"]==edit["values"] && edit["values"].size()>1)
                    queued["edit"]["values"]=Json::array({edit["value"]});
            }
        }
        bool pending=std::any_of(saves_.begin(),saves_.end(),[&](const Json& queued){return queued["kind"]==kind && queued["key"]==job["key"];});
        auto reply=Json{{"key",job["key"]},{"snapshot",job["snapshot"]},{"ok",ok},{"error",localized_error(ack.at("error").get_ref<const std::string&>())},
            {"original",original},{"pending",pending},{"removed",removed},{"rebases",std::move(rebases)},{"rowRebases",std::move(row_rebases)}};
        auto encoded=reply.dump();
        if(ui_page_call_json(page_,"passwordSaved",encoded.c_str())!=0) throw std::runtime_error("passwordBindingFailed");
        active_save_.reset();
        return;
    }
    save_error(job["key"].get_ref<const std::string&>(),ack.at("error"));
    if(ok) {
        const auto& edit=job["field"]; auto id=edit["pointer"].get<std::string>();
        const auto& draft_text=edit.contains("draftText")?edit["draftText"]:edit["text"];
        auto original=edit["type"]=="string"?Json(edit["text"]).dump():edit["type"]=="boolean"?Json(edit["boolean"]).dump():edit["text"].get<std::string>();
        for(auto name:{"drafts","toggleDrafts"}) {
            auto drafts=page_value(page_,name);
            auto current=drafts.find(id);
            if(current==drafts.end() || (*current)["original"]!=edit["original"]) continue;
            bool same=edit["type"]=="boolean"?(*current)["boolean"]==edit["boolean"]:(*current)["text"]==draft_text;
            if(same) drafts.erase(current);
            else { (*current)["original"]=original; (*current)["baselineText"]=draft_text; (*current)["baselineBoolean"]=edit["boolean"]; }
            auto text=drafts.dump(); ui_page_set_json(page_,name,text.c_str());
        }
        for(auto& queued:saves_) if(queued["kind"]==kind && queued["key"]==job["key"] && queued["field"]["original"]==edit["original"]) {
            queued["field"]["original"]=original;
        }
    }
    active_save_.reset();
}
void Application::schedule_task_range() {
    // Defer data edits until the virtual list has finished realization/layout.
    if(!task_range_pending_) { task_range_pending_=true; PostMessageW(hwnd_,TaskRange,0,0); }
}
void Application::apply_pending() {
    Json patch;
    { std::lock_guard<std::mutex> lock(mutex_); patch=std::move(pending_); pending_=Json::object(); notified_=false; }
    auto take=[&](const char* key) {
        auto at=patch.find(key);
        if(at==patch.end()) return Json();
        auto value=std::move(at.value());
        patch.erase(at);
        return value;
    };
    auto reset_scroll=take("resetScroll");
    auto password_delta_patch=take("passwordDelta");
    auto task_snapshot=take("tasks");
    VisualBatch visual(window_);
    const auto language_change=patch.find("language");
    if(language_change!=patch.end()) {
        auto* window=ui::GetContext().GetWindow(window_);
        if(window->GetRenderer().SetTextLocale(gui_text_locale(language_change->get_ref<const std::string&>())))
            window->Invalidate();
    }
    auto ack=take("saveAck");
    const bool cell_ack=!ack.is_null() && active_save_ && (*active_save_)["kind"]!="config";
    const bool config_ack=!ack.is_null() && active_save_ && !cell_ack;
    if(cell_ack) acknowledge_save(ack);
    auto password_snapshot=take("passwords");
    auto directory_snapshot=take("directories");
    if(patch.contains("fields")) bind_controls(patch["fields"]);
    auto action=take("actionError");
    for(auto it=patch.begin();it!=patch.end();++it) {
        auto text=it.value().dump();
        if(ui_page_set_json(page_,it.key().c_str(),text.c_str())!=0) throw std::runtime_error("uiBindingFailed");
    }
    const bool apply_tasks=!task_snapshot.is_null() && task_snapshot.value("generation",uint64_t(0))==task_query_generation_.load();
    if(apply_tasks) {
        auto* window=ui::GetContext().GetWindow(window_);
        auto* list=window?dynamic_cast<ui::VirtualListWidget*>(window->Root()->FindById("taskItems")):nullptr;
        if(list && !list->Indices().empty()) task_snapshot["range"]={{"first",list->Indices().front()},{"last",list->Indices().back()+1}};
        auto encoded=task_snapshot.dump();
        if(ui_page_call_json(page_,"applyTasks",encoded.c_str())!=0) throw std::runtime_error("uiBindingFailed");
        if(task_snapshot.value("reset",false)) scroll_top(window_,"taskListScroll");
        schedule_task_range();
    }
    if(!directory_snapshot.is_null()) {
        auto encoded=directory_snapshot.dump();
        if(ui_page_call_json(page_,"applyDirectories",encoded.c_str())!=0) throw std::runtime_error("uiBindingFailed");
    }
    if(!password_snapshot.is_null()) {
        auto encoded=password_snapshot.dump();
        if(ui_page_call_json(page_,"applyPasswords",encoded.c_str())!=0) throw std::runtime_error("passwordBindingFailed");
    }
    if(!password_delta_patch.is_null()) {
        auto encoded=password_delta_patch.dump();
        if(ui_page_call_json(page_,"applyPasswordDelta",encoded.c_str())!=0)
            throw std::runtime_error("passwordBindingFailed");
    }
    if(patch.contains("fields")) {
        auto drafts=page_value(page_,"drafts");
        for(auto it=controls_.begin();it!=controls_.end();) {
            if(it->second->pending_removal) {
                const auto& editor=it->second->editor;
                auto host=(editor=="toggle"?"toggle-host-":rule_editor(editor)?"tags-host-":"choice-")+it->first;
                ui_page_on_widget_mount(page_,host.c_str(),nullptr,nullptr);
                ui_page_on_widget_unmount(page_,host.c_str(),nullptr,nullptr);
                if(editor=="view_list") ui_page_on_widget_mount(page_,("view-editor-"+it->first).c_str(),nullptr,nullptr);
                it=controls_.erase(it); continue;
            }
            if(it->second->editor=="toggle") { ++it; continue; }
            auto widget=widget_handle(window_,"select-"+it->first);
            if(widget && !drafts.contains(it->first)) ui_combobox_set_selected(widget,it->second->choice);
            ++it;
        }
    }
    if(!action.is_null()) set_error("actionError",action.get<std::string>());
    if(config_ack) acknowledge_save(ack);
    if(cell_ack) ui_page_call_json(page_,"prunePasswordDrafts","{}");
    if(cell_ack || !directory_snapshot.is_null()) ui_page_call_json(page_,"pruneRootDrafts","{}");
    if(patch.contains("fields") || config_ack) { sync_toggles(); sync_tags(); }
    for(auto& id:reset_scroll) scroll_top(window_,id.get_ref<const std::string&>());
    // Only an acknowledgement advances the save queue. Data/log publishes
    // must not rewrite pendingFields and rebind hidden editors.
    if(!ack.is_null()) start_save();
    if(patch.contains("language")) {
        date_popup_.reset();
        auto language=patch["language"].get<std::string>();
        refresh_error_texts();
        ui_window_set_title(window_,wide(tr("title",language)).c_str());
        rebuild_theme(language);
    }
    if(find_) {
        if(patch.contains("fields") || patch.contains("language") || patch.contains("texts") ||
            !directory_snapshot.is_null() || !ack.is_null()) find_->Refresh();
        else {
            // Frequent task publications must not rematch the retained directory
            // pane or a configuration/password page with unchanged sources.
            if(apply_tasks) find_->Refresh("task");
            if(!password_snapshot.is_null() || !password_delta_patch.is_null()) find_->Refresh("password");
            if(patch.contains("startupEnabled") || patch.contains("themeChoice") || patch.contains("contextMenuEnabled")) find_->Refresh("config");
        }
    }
}
void Application::reveal() {
    if(shown_) return;
    shown_=true;
    ui_window_show_immediate(window_);
    style_frame(hwnd_,ui_theme_get_mode());
}
void Application::navigate(const std::string& tab) {
    date_popup_.reset();
    if(tab!="tasks" && tab!="config" && tab!="roots" && tab!="passwords") return;
    if(page_value(page_,"tab")==tab) return;
    // Focus loss may publish its own input/blur repaint. Begin the visual
    // transaction first, so that repaint coalesces with the page switch.
    VisualBatch visual(window_);
    ui_window_focus_widget(window_,0);
    ui_page_set_json(page_,"tagInputs","{}");
    ui_page_set_json(page_,"tagModes","{}");
    ui_page_set_json(page_,"tagEdits","{}");
    tasks_visible_.store(tab=="tasks",std::memory_order_relaxed);
    set_text(page_,"tab",tab);
    if(ui_page_call_json(page_,"syncDirectoryView","{}")!=0) throw std::runtime_error("uiBindingFailed");
    set_text(page_,"actionError","");
    // Tab targets retain fixed sidebar geometry; reactive tab visibility already
    // schedules layout. Avoid forcing an extra full-tree layout on every switch.
    motion::select(window_,"navIndicator",tab=="tasks"?"tabTasks":tab=="config"?"tabConfig":tab=="roots"?"tabRoots":"tabPasswords");
    if(tab=="tasks") { changed(Log); schedule_task_range(); }
    if(tab=="config") changed(ContextMenu);
}
void Application::sync_toggles() {
    auto drafts=page_value(page_,"toggleDrafts");
    for(auto& pair:controls_) if(pair.second->editor=="toggle") {
        auto widget=widget_handle(window_,"toggle-"+pair.first);
        if(!widget) continue;
        bool on=drafts.contains(pair.first)?drafts[pair.first]["boolean"].get<bool>():pair.second->boolean;
        ui_toggle_set_on(widget,on);
    }
}
void Application::sync_tags(const std::string& id) {
    auto drafts=page_value(page_,"drafts");
    auto* root=ui::GetContext().GetWindow(window_)->Root().get();
    auto sync=[&](const auto& binding) {
        if(rule_editor(binding.second->editor)) {
            if(auto* tags=dynamic_cast<TagCollection*>(root->FindById("tags-"+binding.first)))
                update_tags(*tags,binding.first,binding.second->original,drafts);
        }
    };
    if(id.empty()) {
        for(const auto& binding:controls_) sync(binding);
    } else if(auto found=controls_.find(id); found!=controls_.end()) {
        sync(*found);
    }
}
void Application::bind_controls(const Json& fields) {
    for(auto& binding:controls_) binding.second->pending_removal=true;
    for(auto& field:fields) {
        auto editor=field.value("editor",std::string());
        const bool tags=rule_editor(editor);
        if(editor!="choice" && editor!="recursive" && editor!="toggle" && !tags) continue;
        auto it=controls_.try_emplace(field["id"].get_ref<const std::string&>()).first;
        const auto& id=it->first;
        auto& binding=it->second;
        const bool same_editor=binding && binding->editor==editor;
        if(!binding) binding=std::make_unique<ControlBinding>(ControlBinding{this,id});
        binding->pending_removal=false;
        binding->editor=editor;
        binding->type=editor=="recursive"?"string":field["type"].get<std::string>();
        binding->text=tags?std::string():field["text"].get<std::string>();
        const auto& original=field["original"].get_ref<const std::string&>();
        if(binding->original!=original) binding->original=std::string(original);
        binding->options=editor=="choice" || editor=="recursive" || editor=="view_list"?field["options"]:Json();
        binding->boolean=field["boolean"].get<bool>();
        binding->choice=field["choice"].get<int>();
        // Existing hooks already reference this binding, including after a
        // virtual row unmounts and later comes back into view.
        if(same_editor) continue;
        if(editor=="view_list") {
            ui_page_on_widget_mount(page_,("view-editor-"+id).c_str(),[](UiPage page,UiWidget parent,void* context){
                auto* binding=static_cast<ControlBinding*>(context);
                auto host=ui::GetContext().handles.Lookup(parent);
                ui_widget_destroy(parent);
                if(!host) return;
                auto* method=dynamic_cast<ui::ComboBoxWidget*>(host->FindById("view-method-"+binding->id));
                auto* depth=dynamic_cast<ui::TextInputWidget*>(host->FindById("view-depth-"+binding->id));
                if(!method || !depth || !method->Items().empty()) return;
                std::vector<std::wstring> labels;
                for(const auto& option:binding->options) labels.push_back(wide(option["label"].get_ref<const std::string&>()));
                method->SetItems(std::move(labels));
                method->SetSelectedIndex(page_value(page,"tagModes").value(binding->id,0));
                depth->inputFilter=[](wchar_t ch){return ch>=L'0' && ch<=L'9';};
            },binding.get());
        }
        auto host=(editor=="toggle"?"toggle-host-":tags?"tags-host-":"choice-")+id;
        ui_page_on_widget_mount(page_,host.c_str(),[](UiPage,UiWidget parent,void* context){
            auto* binding=static_cast<ControlBinding*>(context); auto* self=binding->owner;
            const auto& id=binding->id;
            bool toggle=binding->editor=="toggle";
            if(rule_editor(binding->editor)) {
                auto* host=ui::GetContext().handles.LookupRaw(parent);
                if(!host || host->FindById("tags-"+id)) return;
                auto tags=std::make_shared<TagCollection>(); tags->id="tags-"+id;
                tags->onRemove=[self,id](size_t index,const std::wstring& value,bool regex) {
                    auto payload=Json{{"id",id},{"index",index},{"value",utf8(value)},{"regex",regex}}.dump();
                    if(ui_page_call_json(self->page_,"removeTag",payload.c_str())!=0) self->set_error("actionError","uiBindingFailed");
                };
                tags->onEdit=[self,id](size_t index,const std::wstring& value,bool regex) {
                    auto payload=Json{{"id",id},{"index",index},{"value",utf8(value)},{"regex",regex}}.dump();
                    if(ui_page_call_json(self->page_,"editTag",payload.c_str())!=0) self->set_error("actionError","uiBindingFailed");
                };
                update_tags(*tags,id,binding->original,page_value(self->page_,"drafts"));
                host->AddChild(tags); return;
            }
            // Nested scope mounting visits descendants again when its parent
            // mounts. One native selector belongs to each host for its lifetime.
            auto existing=ui_widget_find_by_id(parent,((toggle?"toggle-":"select-")+id).c_str());
            if(existing) { ui_widget_destroy(existing); return; }
            if(toggle) {
                auto widget=ui_toggle(L""); ui_widget_set_id(widget,("toggle-"+id).c_str());
                ui_widget_set_width(widget,44); ui_widget_set_height(widget,26);
                auto drafts=page_value(self->page_,"toggleDrafts");
                ui_toggle_set_on_immediate(widget,drafts.contains(id)?drafts[id]["boolean"].get<bool>():binding->boolean);
                ui_toggle_on_changed(widget,[](UiWidget,int value,void* context){
                    auto* binding=static_cast<ControlBinding*>(context); auto* self=binding->owner;
                    try {
                    const auto& id=binding->id;
                    // A switch owns its finite animation. Keep its draft channel
                    // separate so a click doesn't rebind every text/list control.
                    auto drafts=page_value(self->page_,"toggleDrafts");
                    if(page_value(self->page_,"saveErrors").contains(id) && !self->field_pending(id)) drafts.erase(id);
                    Json draft=drafts.contains(id)?drafts[id]:Json{{"original",binding->original},{"text",binding->text},{"boolean",binding->boolean},{"baselineText",binding->text},{"baselineBoolean",binding->boolean}};
                    draft["boolean"]=value!=0;
                    if(draft["boolean"]==draft["baselineBoolean"] && !self->field_pending(id)) drafts.erase(id); else drafts[id]=std::move(draft);
                    auto encoded=drafts.dump(); ui_page_set_json(self->page_,"toggleDrafts",encoded.c_str());
                    self->save_error(id,"");
                    if(auto selected=drafts.find(id); selected!=drafts.end()) self->save_field(id,std::move(*selected),binding->type);
                    } catch(const std::exception& e) { self->save_error(binding->id,e.what()); }
                },binding);
                ui_widget_add_child(parent,widget); ui_widget_destroy(widget); return;
            }
            std::vector<std::wstring> labels; std::vector<const wchar_t*> texts;
            for(auto& option:binding->options) labels.push_back(wide(option["label"].get_ref<const std::string&>()));
            for(auto& label:labels) texts.push_back(label.c_str());
            auto combo=ui_combobox(texts.data(),int(texts.size()));
            ui_widget_set_id(combo,("select-"+id).c_str()); ui_widget_set_expand(combo,true); ui_widget_set_height(combo,32);
            auto drafts=page_value(self->page_,"drafts");
            int selected=drafts.contains(id)?drafts[id].value("choice",binding->choice):binding->choice;
            ui_combobox_set_selected(combo,selected);
            ui_combobox_on_changed(combo,[](UiWidget,int index,void* context){
                auto* binding=static_cast<ControlBinding*>(context); auto* self=binding->owner;
                try {
                    const auto& id=binding->id;
                    auto drafts=page_value(self->page_,"drafts");
                    if(page_value(self->page_,"saveErrors").contains(id) && !self->field_pending(id)) drafts.erase(id);
                    if(index<0 || size_t(index)>=binding->options.size()) return;
                    Json draft=drafts.contains(id)?drafts[id]:Json{{"original",binding->original},{"text",binding->text},{"boolean",binding->boolean},{"choice",binding->choice},{"baselineText",binding->text},{"baselineBoolean",binding->boolean}};
                    const auto& value=binding->options[index]["value"].get_ref<const std::string&>();
                    draft["choice"]=index; draft["text"]=value=="#"?"1":value;
                    if(draft["text"]==draft["baselineText"] && !self->field_pending(id)) drafts.erase(id); else drafts[id]=std::move(draft);
                    auto encoded=drafts.dump(); ui_page_set_json(self->page_,"drafts",encoded.c_str());
                    self->save_error(id,"");
                    if(auto selected=drafts.find(id); selected!=drafts.end()) self->save_field(id,std::move(*selected),binding->type);
                } catch(const std::exception& e) { self->set_error("actionError",e.what()); }
            },binding);
            ui_widget_add_child(parent,combo); ui_widget_destroy(combo);
        },binding.get());
        ui_page_on_widget_unmount(page_,host.c_str(),[](UiPage,UiWidget widget,void*){
            auto* host=ui::GetContext().handles.LookupRaw(widget);
            if(host) for(auto& child:host->Children()) if(auto* tags=dynamic_cast<TagCollection*>(child.get())) { tags->onRemove={}; tags->onEdit={}; }
            ui_widget_destroy(widget);
        },nullptr);
    }
}
void Application::rebuild_theme(const std::string& language) {
    auto host=widget_handle(window_,"themeHost");
    if(!host) return;
    if(theme_widget_) { ui_widget_remove_child(host,theme_widget_); ui_widget_destroy(theme_widget_); theme_widget_=0; }
    std::wstring labels[]={wide(tr("system",language)),wide(tr("light",language)),wide(tr("dark",language))};
    const wchar_t* texts[]={labels[0].c_str(),labels[1].c_str(),labels[2].c_str()};
    theme_widget_=ui_combobox(texts,3); ui_widget_set_id(theme_widget_,"themeSelector"); ui_widget_set_height(theme_widget_,32);
    ui_combobox_set_selected(theme_widget_,page_value(page_,"themeChoice").get<int>());
    ui_combobox_on_changed(theme_widget_,[](UiWidget,int index,void* context){
        if(index<0 || index>2) return;
        auto* self=static_cast<Application*>(context);
        const auto choice=static_cast<ThemeChoice>(index);
        ui_page_set_int(self->page_,"themeChoice",index);
        set_text(self->page_,"theme",theme_name(choice));
        apply_theme(self->page_,selected_theme(choice),self->hwnd_);
        // Persist the selection, not its resolved appearance. One atomic value
        // write also survives an immediate close without a shutdown save queue.
        try { save_theme_choice(choice); self->save_error("@theme",""); }
        catch(const std::exception& e) { self->save_error("@theme",e.what()); }
    },this);
    ui_widget_add_child(host,theme_widget_);
    auto status_host=widget_handle(window_,"taskStatusHost");
    if(!status_host) return;
    if(status_widget_) { ui_widget_remove_child(status_host,status_widget_); ui_widget_destroy(status_widget_); }
    std::vector<std::wstring> statuses={wide(tr("allStatus",language))};
    for(auto& status:page_value(page_,"statusNames")) if(status!="") statuses.push_back(wide(tr(status.get<std::string>(),language)));
    std::vector<const wchar_t*> status_texts; for(auto& status:statuses) status_texts.push_back(status.c_str());
    status_widget_=ui_combobox(status_texts.data(),int(status_texts.size()));
    ui_widget_set_id(status_widget_,"taskStatus"); ui_widget_set_height(status_widget_,32);
    ui_combobox_set_selected(status_widget_,page_value(page_,"taskStatus").get<int>());
    ui_combobox_on_changed(status_widget_,[](UiWidget,int index,void* context){
        auto* self=static_cast<Application*>(context);
        ui_page_set_int(self->page_,"taskStatus",index);
        ui_page_call_json(self->page_,"filterTasks","{}");
    },this);
    ui_widget_add_child(status_host,status_widget_);
}
void Application::dispatch() {
    VisualBatch visual(window_);
    auto commands=page_value(page_,"requests");
    ui_page_set_json(page_,"requests","[]");
    ui_page_set_bool(page_,"dispatch",false);
    bool refresh=false;
    if(commands.is_array()) for(auto& command:commands) {
        const auto op=command.value("op",std::string());
        refresh=refresh || (op!="taskWindow" && op!="taskPage" && op!="copyTaskText" && op!="openPath" && op!="openTask");
        try { handle_command(std::move(command)); }
        catch(const std::exception& e) { set_error("actionError",e.what()); }
    }
    if(find_ && refresh) find_->Refresh();
}
void Application::handle_command(Json command) {
    if(!command.is_object()) return;
    auto op=command.value("op",std::string());
    auto& p=command.at("payload");
    if(op=="refreshSearch") return;
    if(op=="navigate") { navigate(p.value("tab",std::string())); return; }
    if(op=="copyTaskText") {
        const bool copied=copy_text(hwnd_,wide(p.at("text").get_ref<const std::string&>()));
        auto* window=ui::GetContext().GetWindow(window_);
        window->ShowToast(wide(tr(copied?"copySucceeded":"copyFailed",page_value(page_,"language"))),
                          3000,0,copied?1:2,0,true);
        return;
    }
    if(op=="focusTag") {
        auto widget=widget_handle(window_,p.at("widget").get<std::string>());
        if(widget) ui_window_focus_widget(window_,widget);
        return;
    }
    if(op=="syncTags") { sync_tags(p.at("id").get<std::string>()); return; }
    if(op=="scrollTop") {
        if(p.contains("category") && page_value(page_,"configCategory")==p["category"]) return;
        if(p.value("id",std::string())=="configBlocks") date_popup_.reset();
        const auto id=p.value("id",std::string());
        if(id=="configBlocks" && p.contains("category")) {
            // Commit category and viewport together. Filtering updates the
            // contents directly, including while a main-page move is active.
            ui_page_set_json(page_,"tagInputs","{}");
            ui_page_set_json(page_,"tagModes","{}");
            ui_page_set_json(page_,"tagEdits","{}");
            set_text(page_,"configCategory",p.at("category").get<std::string>());
        }
        const char* scroll=id=="configBlocks"?"configListScroll":id=="directoryItems"?"directoryListScroll":id=="rootItems"?"rootListScroll":nullptr;
        if(scroll) scroll_top(window_,scroll);
        return;
    }
    if(op=="blurRoot") {
        if(choosing_directory_ || page_value(page_,"rootCell")!=p.at("id") || page_value(page_,"rootPart")!=p.at("part")) return;
        auto* focused=ui::GetContext().GetWindow(window_)->FocusedWidget();
        auto id=p.at("id").get<std::string>(),part=p.at("part").get<std::string>();
        if(focused && (focused->id=="browse-editor-"+part+"-"+id || focused->id=="root-"+part+"-input-"+id)) return;
        ui_page_call_json(page_,"finishRootCell","{}"); return;
    }
    if(op=="discardPassword") {
        auto encoded=p.at("id").dump();
        if(ui_page_call_json(page_,"discardPassword",encoded.c_str())!=0) throw std::runtime_error("passwordBindingFailed");
        return;
    }
    if(op=="focusPassword" || op=="focusRoot") {
        auto id=p.at("id").get<std::string>(), part=p.at("part").get<std::string>();
        auto* window=ui::GetContext().GetWindow(window_);
        bool root=op=="focusRoot";
        if(part=="none") {
            auto* focused=window->FocusedWidget();
            if(focused && (root?(focused->id=="root-input-input-"+id || focused->id=="root-output-input-"+id):focused->id=="password-input-"+id)) window->FocusWidget(nullptr,false);
            return;
        }
        if(root) { if((part!="input" && part!="output") || page_value(page_,"rootCell")!=id || page_value(page_,"rootPart")!=part) return; }
        else if(part!="value" || page_value(page_,"passwordCell")!=id) return;
        if(p.value("top",false)) scroll_top(window_,root?"rootListScroll":"passwordListScroll");
        ui_window_relayout(window_);
        auto* target=window->Root()->FindById(root?"root-"+part+"-input-"+id:"password-input-"+id);
        if(target) {
            window->FocusWidget(target,false);
            if(p.contains("pointerX") && p["pointerX"].is_number()) {
                auto* area=dynamic_cast<ui::TextAreaWidget*>(target);
                auto* label=window->Root()->FindById(root?"root-"+part+"-value-"+id:"password-value-"+id);
                if(area && label && !area->Text().empty()) {
                    auto& renderer=window->GetRenderer();
                    float font=label->css.fontSize>0?label->css.fontSize:theme::kFontSizeNormal;
                    auto shown=root?renderer.EllipsizeStart(area->Text(),label->ContentWidth(),font):area->Text();
                    auto layout=renderer.CreateTextLayout(shown,std::max(1.0f,label->ContentWidth()),32,font,false);
                    BOOL trailing,inside;
                    DWRITE_HIT_TEST_METRICS hit{};
                    if(layout && SUCCEEDED(layout->HitTestPoint(p["pointerX"].get<float>()-label->padL,0,&trailing,&inside,&hit))) {
                        int pos=static_cast<int>(hit.textPosition+(trailing?hit.length:0)+area->Text().size()-shown.size());
                        area->SetSelectionRange(pos,pos);
                    }
                }
            }
        }
        return;
    }
    if(op=="browseRoot") {
        auto part=p.at("part").get<std::string>(); if(part!="input" && part!="output" && part!="add") return;
        auto value=p.value("value",std::string());
        auto base=options_.root_base();
        if(part=="output" && !p.at("input").get<std::string>().empty()) base=resolve_path(wide(p.at("input").get<std::string>()),base);
        choosing_directory_=true;
        fs::path selected;
        try { selected=choose_directory(hwnd_,value.empty()?fs::path():resolve_path(wide(value),base)); }
        catch(...) { choosing_directory_=false; throw; }
        choosing_directory_=false;
        auto picked=Json{{"id",p.value("id",std::string())},{"part",part},{"value",utf8(selected.wstring())}}.dump();
        if(ui_page_call_json(page_,"rootPicked",picked.c_str())!=0) throw std::runtime_error("uiBindingFailed");
        return;
    }
    if(op=="pickRangeDate") {
        auto side=p.at("side").get<std::string>();
        if(side!="lower" && side!="upper") return;
        date_popup_.reset();
        auto id=p.at("id").get<std::string>();
        if(page_value(page_,"tab")!="config") return;
        ui_window_relayout(window_);
        auto anchor=widget_handle(window_,"range-"+side+"-"+id);
        if(!anchor) return; // The virtual row may have been filtered/unmounted.
        auto rect=ui_widget_get_rect(anchor);
        auto dpi=ui_window_dpi(window_);
        POINT start{LONG(std::lround(rect.left*dpi/96)),LONG(std::lround(rect.top*dpi/96))};
        POINT end{LONG(std::lround(rect.right*dpi/96)),LONG(std::lround(rect.bottom*dpi/96))};
        ClientToScreen(hwnd_,&start); ClientToScreen(hwnd_,&end);
        RECT screen{start.x,start.y,end.x,end.y};
        date_popup_=std::make_unique<DatePopup>(window_,DateResult,++date_generation_,screen,id,side,
            p.at("value"),page_value(page_,"language"),page_value(page_,"appearance"));
        date_popup_->show();
        return;
    }
    if(op=="saveField") { save_field(p.at("id"),std::move(p.at("draft")),p.at("type"),p.at("datetimeRange")); return; }
    if(op=="saveRecord") { queue_save(std::move(p)); return; }
    if(op=="openRecord") {
        bool roots=p.at("roots");
        auto path=options_.data_dir/(roots?"sunpack_watch_roots.txt":"builtin_passwords.json");
        if(!fs::exists(path)) {
            FileMutex lock(path,roots?L"SunPackWatchRoots":L"SunPack.EditableFile");
            if(!fs::exists(path)) atomic_write(path,roots?"":"{\n  \"passwords\": [],\n  \"clipboard_history\": [],\n  \"recent_success_history\": []\n}\n");
        }
        HKEY text_class=nullptr;
        if(FAILED(AssocQueryKeyW(ASSOCF_NONE,ASSOCKEY_SHELLEXECCLASS,L".txt",nullptr,&text_class)))
            throw std::runtime_error("recordOpenFailed");
        SHELLEXECUTEINFOW launch{sizeof(launch)};
        launch.fMask=SEE_MASK_CLASSKEY|SEE_MASK_FLAG_NO_UI;
        launch.hwnd=hwnd_; launch.lpFile=path.c_str();
        launch.hkeyClass=text_class; launch.nShow=SW_SHOWNORMAL;
        const bool opened=ShellExecuteExW(&launch);
        RegCloseKey(text_class);
        if(!opened) throw std::runtime_error("recordOpenFailed");
        return;
    }
    if(op=="openPath" || op=="openTask") {
        auto path=op=="openTask"?task_directory(p):fs::path(wide(p.value("path",std::string())));
        if(!path.empty() && fs::exists(path)) {
            if(fs::is_directory(path)) {
                auto result=ShellExecuteW(hwnd_,L"explore",path.c_str(),nullptr,nullptr,SW_SHOWNORMAL);
                if(reinterpret_cast<INT_PTR>(result)<=32) throw std::runtime_error("explorerFailed");
                return;
            }
            auto folder=path.parent_path();
            PIDLIST_ABSOLUTE parent=ILCreateFromPathW(folder.c_str()), item=ILCreateFromPathW(path.c_str());
            HRESULT result=E_FAIL;
            if(parent && item) {
                PCUITEMID_CHILD child=ILFindLastID(item);
                result=SHOpenFolderAndSelectItems(parent,1,&child,0);
            }
            CoTaskMemFree(item); CoTaskMemFree(parent);
            if(FAILED(result)) throw std::runtime_error("explorerFailed");
        } else throw std::runtime_error("pathMissing");
        return;
    }
    { std::lock_guard<std::mutex> lock(mutex_);
      if(op=="filterTasks" || op=="taskPage") {
          ++task_query_generation_;
          commands_.erase(std::remove_if(commands_.begin(),commands_.end(),[](const Command& pending){
              const auto* message=std::get_if<Json>(&pending);
              if(!message) return false;
              const auto op=message->find("op");
              return op!=message->end() && (*op=="filterTasks" || *op=="taskPage");
          }),commands_.end());
      }
      commands_.emplace_back(std::move(command)); }
    cv_.notify_one();
}
void Application::finish_date_popup(UINT_PTR generation) {
    if(!date_popup_ || generation!=date_generation_) return;
    if(date_popup_->closed()) { date_popup_.reset(); return; }
    if(date_popup_->cancelled()) return;
    if(!date_popup_->confirming()) return;
    try {
        auto id=date_popup_->field, side=date_popup_->side, value=date_popup_->value();
        auto fields=page_value(page_,"fields"),drafts=page_value(page_,"drafts");
        auto field=std::find_if(fields.begin(),fields.end(),[&](const Json& f){return f["id"]==id;});
        if(field==fields.end()) { date_popup_.reset(); return; }
        auto form=drafts.contains(id) && drafts[id].contains("range")?drafts[id]["range"]:field->at("range");
        form[side]=value;
        auto module=range_configuration(form,true,date_popup_->zone());
        auto utc=module.at(side=="lower"?"start_utc":"end_utc");
        auto reply=Json{{"id",id},{"side",side},{"value",value},{"utc",utc}}.dump();
        if(ui_page_call_json(page_,"pickedRange",reply.c_str())!=0) throw std::runtime_error("uiBindingFailed");
        date_popup_->close();
    } catch(const std::exception& e) {
        if(date_popup_) date_popup_->error(e.what());
        else throw;
    }
}
void Application::update_icons(UINT dpi) {
    dpi=dpi?dpi:96;
    auto load=[&](int x,int y) {
        return static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(1),IMAGE_ICON,
            GetSystemMetricsForDpi(x,dpi),GetSystemMetricsForDpi(y,dpi),0));
    };
    auto large=load(SM_CXICON,SM_CYICON), small=load(SM_CXSMICON,SM_CYSMICON);
    if(!large || !small) {
        if(large) DestroyIcon(large);
        if(small) DestroyIcon(small);
        return;
    }
    SendMessageW(hwnd_,WM_SETICON,ICON_BIG,reinterpret_cast<LPARAM>(large));
    SendMessageW(hwnd_,WM_SETICON,ICON_SMALL,reinterpret_cast<LPARAM>(small));
    if(large_icon_) DestroyIcon(large_icon_);
    if(small_icon_) DestroyIcon(small_icon_);
    large_icon_=large; small_icon_=small;
}
LRESULT CALLBACK Application::subclass(HWND hwnd,UINT message,WPARAM wparam,LPARAM lparam,UINT_PTR,DWORD_PTR data) {
    auto* self=reinterpret_cast<Application*>(data);
    try {
        if(message==WM_KEYDOWN && self->find_ && self->find_->Key(int(wparam))) return 0;
        if(message==WM_DPICHANGED) self->update_icons(LOWORD(wparam));
        if(message==WM_WINDOWPOSCHANGED || message==WM_DPICHANGED)
            ui::OverlayService::Instance().RefreshOwner(hwnd);
        if(message==WM_CLOSE || message==WM_SETTINGCHANGE || (message==WM_KEYDOWN && wparam==VK_ESCAPE))
            ui::OverlayService::Instance().DismissOwner(hwnd);
        if(message==TaskRange) {
            self->task_range_pending_=false;
            auto* window=ui::GetContext().GetWindow(self->window_);
            auto* list=window?dynamic_cast<ui::VirtualListWidget*>(window->Root()->FindById("taskItems")):nullptr;
            if(list && !list->Indices().empty() && page_value(self->page_,"tab")=="tasks") {
                auto range=Json{{"first",list->Indices().front()},{"last",list->Indices().back()+1}}.dump();
                if(ui_page_call_json(self->page_,"taskRange",range.c_str())!=0) throw std::runtime_error("uiBindingFailed");
            }
            return 0;
        }
        if(message==DateResult) { self->finish_date_popup(wparam); return 0; }
        if(message==WM_CLOSE || message==WM_LBUTTONDOWN || message==WM_RBUTTONDOWN || message==WM_NCLBUTTONDOWN ||
           message==WM_MOUSEWHEEL || message==WM_MOUSEHWHEEL || message==WM_MOVE || message==WM_SIZE ||
           message==WM_DPICHANGED || message==WM_DISPLAYCHANGE || message==WM_TIMECHANGE || message==WM_SETTINGCHANGE) {
            if(message==WM_CLOSE) self->date_popup_.reset();
            else if(self->date_popup_) self->date_popup_->close();
        }
        if((message==WM_ENTERSIZEMOVE || message==WM_KILLFOCUS) && !self->choosing_directory_ &&
           (page_value(self->page_,"passwordCell")!="" || page_value(self->page_,"rootCell")!="")) {
            ui_window_focus_widget(self->window_,0);
            ui_page_call_json(self->page_,"finishRootCell","{}");
            self->dispatch();
        }
        if(message==Dispatch) { self->dispatch(); return 0; }
        if(message==Update) {
            self->apply_pending();
            // Reveal after committing the first data/layout transaction.
            // Service notifications may precede the data snapshot.
            if(page_value(self->page_,"ready")==true) self->reveal();
            return 0;
        }
        if(message==WM_ACTIVATE && LOWORD(wparam)!=WA_INACTIVE) { self->changed(Startup|ContextMenu); SetEvent(self->service_refresh_); }
        if(message==WM_SETTINGCHANGE && page_value(self->page_,"theme")=="system") apply_theme(self->page_,system_theme(),self->hwnd_);
    } catch(const std::exception& e) {
        self->set_error("actionError",e.what());
        self->reveal(); // A binding failure must remain visible and closable.
    }
    return DefSubclassProc(hwnd,message,wparam,lparam);
}
void Application::open() {
    const auto theme_choice=load_theme_choice();
    const auto initial_theme=selected_theme(theme_choice);
    const char* stage="stageRenderer";
    try {
    ui_init_with_theme(initial_theme);
    stage="stageLogo";
    auto module=GetModuleHandleW(nullptr);
    auto resource=FindResourceW(module,MAKEINTRESOURCEW(2),RT_RCDATA);
    if(!resource) win_error("opFindLogo");
    auto logo=LoadResource(module,resource);
    auto bytes=LockResource(logo); auto size=SizeofResource(module,resource);
    if(!bytes || !size) throw std::runtime_error("logoLoadFailed");
    ui_asset_register_blob("sunpack.png",bytes,size);
    stage="stageFonts";
    ui_theme_set_default_font(system_ui_font(ui::GetContext().DWFactory()));
    ui_theme_set_text_render_mode(UI_TEXT_RENDER_SYSTEM);
    stage="stageLayout";
    page_=ui_page_load_string(kMainUix);
    if(!page_) throw std::runtime_error("layoutLoadFailed");
    ui_page_set_int(page_,"themeChoice",int(theme_choice));
    set_text(page_,"theme",theme_name(theme_choice));
    apply_theme(page_,initial_theme);
    stage="stageWindow";
    UiWindowConfig window_config{}; window_config.skip_animation=1;
    window_config.composition_surface=1;
    window_=ui_page_prepare_window(page_,&window_config);
    if(!window_) throw std::runtime_error(ui_page_last_error(page_));
    stage="stageEvents";
    hwnd_=static_cast<HWND>(ui_window_hwnd(window_));
    style_frame(hwnd_,initial_theme);
    update_icons(GetDpiForWindow(hwnd_));
    SetPropW(hwnd_,mutex_name(options_.data_dir,L"SunPack.GUI").c_str(),reinterpret_cast<HANDLE>(1));
    if(!SetWindowSubclass(hwnd_,subclass,1,reinterpret_cast<DWORD_PTR>(this))) win_error("opWindowEvents");
    // The render failure arrives inside WndProc. Let normal close/cleanup run,
    // then report through main.cpp's existing localized startup notification.
    ui::GetContext().GetWindow(window_)->onRenderFailure=[this]{ render_failed_=true; };
    if(auto* list=dynamic_cast<ui::VirtualListWidget*>(ui::GetContext().GetWindow(window_)->Root()->FindById("taskItems"))) {
        auto realize=std::move(list->onRangeChanged);
        list->onRangeChanged=[this,realize=std::move(realize)] {
            if(realize) realize();
            schedule_task_range();
        };
    }
    find_=std::make_unique<FindController>(page_,window_);
    if(!service_refresh_.value) win_error("opServiceRefresh");
    ui_page_on_widget_mount(page_,"dispatch",[](UiPage,UiWidget,void* context){
        auto* self=static_cast<Application*>(context); PostMessageW(self->hwnd_,Dispatch,0,0);
    },this);
    ui_page_on_widget_unmount(page_,"dispatch",[](UiPage,UiWidget widget,void*){
        // The lifecycle API registers an owning handle; release it on every dispatch.
        if(widget) ui_widget_destroy(widget);
    },nullptr);
    ui_window_on_close(window_,[](UiWindow,void* context){
        auto* self=static_cast<Application*>(context);
        self->request_stop(); ui_quit(0);
    },this);
    ui_page_set_bool(page_,"cliAllowed",options_.allow_cli);
    stage="stageWatchers";
    // The worker supplies the locale and builds the translated UI before reveal.
    worker_=std::thread([this]{ work(); });
    registry_=std::thread([this]{
        HKEY key{};
        // Observe the existing Run key; do not create startup entries merely by opening the UI.
        RegOpenKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,KEY_NOTIFY,&key);
        Handle event(CreateEventW(nullptr,TRUE,FALSE,nullptr));
        bool watching=key && RegNotifyChangeKeyValue(key,FALSE,REG_NOTIFY_CHANGE_LAST_SET,event,TRUE)==ERROR_SUCCESS;
        HANDLE waits[]={stop_,event};
        while(watching && WaitForMultipleObjects(2,waits,FALSE,INFINITE)==WAIT_OBJECT_0+1) {
            ResetEvent(event); changed(Startup);
            watching=RegNotifyChangeKeyValue(key,FALSE,REG_NOTIFY_CHANGE_LAST_SET,event,TRUE)==ERROR_SUCCESS;
        }
        if(key) RegCloseKey(key);
    });
    if(options_.allow_cli) runtime_=std::thread([this]{
        Json latest={{"known",false},{"running",false},{"enabled",false},{"syncError",false}};
        do {
            bool received=false;
            DWORD exit_code=1;
            try {
                exit_code=follow_watch_status(options_.cli,stop_,[this,&latest,&received](const std::string& line){
                    auto status=parse_json(line);
                    if(!status.is_object() || !status.contains("enabled") || !status.contains("running"))
                        throw std::runtime_error("runtimeSyncError");
                    status["known"]=true; status["syncError"]=false;
                    received=true; latest=std::move(status);
                    publish({{"runtime",latest}});
                });
            } catch(...) {}
            if(WaitForSingleObject(stop_,0)==WAIT_OBJECT_0) break;
            latest["known"]=exit_code==0 && received && !latest.value("running",false);
            latest["syncError"]=!latest["known"].get<bool>();
            publish({{"runtime",latest}});
            HANDLE waits[]={stop_,service_refresh_};
            if(WaitForMultipleObjects(2,waits,FALSE,INFINITE)!=WAIT_OBJECT_0+1) break;
        } while(true);
    });
    } catch(const std::exception& e) { throw std::runtime_error(error_text("startupFailure",{{"stage",{{"source",stage}}},{"detail",{{"source",e.what()}}}})); }
}
int Application::run() {
    open();
    auto result=ui_run();
    if(render_failed_) throw std::runtime_error(error_text("startupFailure",{
        {"stage",{{"source","stageRenderer"}}},{"detail",{{"source","firstFrameFailed"}}}}));
    return result;
}
Application::~Application() {
    request_stop();
    find_.reset();
    date_popup_.reset();
    if(worker_.joinable()) worker_.join();
    if(registry_.joinable()) registry_.join();
    if(runtime_.joinable()) runtime_.join();
    if(hwnd_ && IsWindow(hwnd_)) { RemoveWindowSubclass(hwnd_,subclass,1); ui_window_destroy(window_); }
    if(large_icon_) DestroyIcon(large_icon_);
    if(small_icon_) DestroyIcon(small_icon_);
    if(page_) ui_page_destroy(page_);
    if(theme_widget_) ui_widget_destroy(theme_widget_);
    if(status_widget_) ui_widget_destroy(status_widget_);
    ui_shutdown();
}
void Application::work() {
    CoInitializeEx(nullptr,COINIT_MULTITHREADED);
    std::string language="en";
    try {
        Json config=Json::object(), passwords={{"passwords",Json::array()}};
        WatchRoots roots; EventLog log; View view;
        Json errors=Json::object();
        auto dir=options_.data_dir;
        const auto log_dir=dir/".sunpack_watch";
        const auto dir_key=path_key(dir);
        const auto log_key=path_key(log_dir);
        auto classify_data=[dir_key,config_key=path_key(dir/"sunpack_config.json"),
            passwords_key=path_key(dir/"builtin_passwords.json"),roots_key=path_key(dir/"sunpack_watch_roots.txt")](const fs::path& path){
            if(path.empty()) return Config|Passwords|Roots|Runtime;
            const auto key=path_key(path);
            // An ancestor notification can make the whole data directory appear.
            if(is_under(dir_key,key)) return Config|Passwords|Roots|Runtime;
            if(key==config_key) return Config;
            if(key==passwords_key) return Passwords;
            if(key==roots_key) return Roots;
            const auto name=path.filename().wstring();
            return name.rfind(L"runtime-",0)==0 && path.extension()==L".state"?Runtime:0u;
        };
        auto notify_changes=[this](unsigned flags) {
            if(flags&Runtime) SetEvent(service_refresh_);
            if(flags&~Runtime) changed(flags&~Runtime);
        };
        std::unique_ptr<DirectoryWatcher> data_watcher;
        std::unique_ptr<DirectoryWatcher> log_watcher;
        std::string last_config,last_passwords,last_roots;
        PasswordHistorySpans password_spans;
        bool config_read=false,passwords_read=false,roots_read=false;
        Json previous_patch=Json::object();
        // Retry only after an observed publication race; no history cache.
        bool task_query_pending=true;
        std::vector<std::string> task_window{""};
        bool task_window_reset=false;
        bool task_window_dirty=true;
        uint64_t task_revision=0;
        std::map<unsigned,ReadRetry> retries;
        bool initial_load_complete=false;
        auto retry_io=[&](unsigned bit,const WinError& error) {
            if(error.code!=ERROR_SHARING_VIOLATION && error.code!=ERROR_LOCK_VIOLATION && error.code!=ERROR_FILE_NOT_FOUND && error.code!=ERROR_PATH_NOT_FOUND) return false;
            auto& retry=retries[bit];
            // A rename notification can precede the writer releasing its sharing lock.
            // Bounded one-shot deadlines exist only after an observed I/O failure.
            constexpr unsigned delays[]={5,20,80};
            if(retry.attempts>=std::size(delays)) return false;
            retry.due=Clock::now()+std::chrono::milliseconds(delays[retry.attempts++]);
            return true;
        };
        for(;;) {
            unsigned flags; std::deque<Command> commands; uint64_t query_generation; bool tasks_visible;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                auto deadline=Clock::time_point::max();
                for(auto& retry:retries) deadline=std::min(deadline,retry.second.due);
                auto awake=[&]{return stopping_ || dirty_ || !commands_.empty();};
                if(deadline==Clock::time_point::max()) cv_.wait(lock,awake);
                else cv_.wait_until(lock,deadline,awake);
                if(stopping_) break;
                flags=dirty_; dirty_=0; commands.swap(commands_); query_generation=task_query_generation_.load();
                tasks_visible=tasks_visible_.load(std::memory_order_relaxed);
            }
            for(auto& retry:retries) {
                if(flags&retry.first) { retry.second=ReadRetry{}; }
                else if(retry.second.due<=Clock::now()) { flags|=retry.first; retry.second.due=Clock::time_point::max(); }
            }
            bool tasks_changed=false,passwords_changed=false,roots_changed=false,config_changed=false;
            bool task_page_requested=false;
            bool refresh_context_menu=false;
            Json password_delta;
            Json edit_feedback=Json::object();
            if(!data_watcher || !data_watcher->alive() || (!data_watcher->direct() && fs::is_directory(dir))) {
                try {
                    data_watcher=std::make_unique<DirectoryWatcher>(dir,classify_data,notify_changes);
                    errors.erase("fileObserver");
                    SetEvent(service_refresh_); // Close the initial subscribe/connect race.
                }
                catch(const std::exception& e) { errors["fileObserver"]=e.what(); }
            }
            for(const auto& command:commands) {
                const auto* message=std::get_if<Json>(&command);
                const auto op=message?message->value("op",std::string()):"commit";
                const auto& p=message?message->at("payload"):*std::get<Save>(command);
                try {
                    if(op=="taskWindow") {
                        task_window=p.at("window").get<std::vector<std::string>>();
                        if(p.value("revision",uint64_t(0))==task_revision) task_window_dirty=false;
                    } else if(op=="taskPage") {
                        view.task_cursor=p.value("cursor",std::string()); tasks_changed=true;
                        task_window=p.at("window").get<std::vector<std::string>>(); task_page_requested=true;
                    } else if(op=="filterTasks") {
                        auto query=p.value("query",std::string()), root=p.value("root",std::string());
                        auto status=p.value("status",std::string());
                        view.task_cursor.clear();
                        view.task_query=std::move(query); view.task_root=std::move(root);
                        view.task_status=std::move(status); tasks_changed=true;
                        task_window={""};
                        task_window_reset=true;
                    } else if(op=="filterPasswords") {
                        password_delta=Json(); // Filter changes require the whole result set.
                        if(!edit_feedback.contains("resetScroll")) edit_feedback["resetScroll"]=Json::array();
                        edit_feedback["resetScroll"].push_back("passwordListScroll");
                        view.password_query=p.value("query",std::string());
                        auto scope=p.value("scope",std::string("@all"));
                        if(scope!=view.password_scope) {
                            password_spans.select(last_passwords,scope,passwords);
                            view.password_scope=std::move(scope);
                        }
                        passwords_changed=true;
                    } else if(op=="commit") {
                        auto kind=p.at("kind").get<std::string>();
                        const Json empty;
                        const auto& config_edit=kind=="config"?p.at("field"):empty;
                        if(!config_edit.is_null()) {
                            const auto& pointer=config_edit.at("pointer").get_ref<const std::string&>();
                            auto field=std::string_view(pointer).substr(pointer.find_last_of('/')+1);
                            if(pointer.rfind("/filesystem/scan_filters/",0)==0 &&
                               (field=="paths" || field=="files" || field=="extensions" || field=="full_names")) {
                                if(!options_.allow_cli) throw std::runtime_error("cliUnbound");
                                auto input=Json{{std::string(field),parse_json(config_edit.at("text").get_ref<const std::string&>())}}.dump(-1,' ',true)+"\n";
                                auto check=run_cli(options_.cli,{L"config",L"validate",L"-srs",L"-j"},stop_,&input);
                                if(check.code!=0) {
                                    auto report=Json::parse(check.output,nullptr,false);
                                    auto errors=report.is_object()?report.value("errors",Json::array()):Json::array();
                                    std::string message;
                                    for(const auto& error:errors) { if(!message.empty()) message+='\n'; message+=error.get<std::string>(); }
                                    throw std::runtime_error(message.empty()?"validation":message);
                                }
                            }
                        }
                        PasswordSaveSnapshot saved_passwords;
                        Json password_edits=Json::array();
                        if(kind=="collection") password_edits.push_back(p.at("edit"));
                        if(kind=="passwords") {
                            password_edits.push_back(p.at("edit"));
                            const auto& edit=p.at("edit");
                            if(edit["operation"]=="replace" && edit["values"].size()>1) {
                                auto tail=edit["values"]; tail.erase(tail.begin());
                                password_edits.push_back({{"operation","addMany"},{"values",std::move(tail)},{"scopes",edit["scopes"]},{"enabled",edit.at("enabled")}});
                            }
                        }
                        const Json no_edits=Json::array();
                        auto result=save_changes(dir,config_edit,
                            password_edits,
                            kind=="roots"?p.at("edits"):no_edits,
                            &saved_passwords,last_passwords,options_.root_base());
                        std::string password_original;
                        for(auto& section:result["saved"]) {
                            if(section=="config") {
                                flags|=Config;
                                refresh_context_menu|=options_.allow_cli && config_edit.at("pointer")=="/cli/language";
                            }
                            if(section=="passwords") {
                                // The atomic write already validated and built this snapshot.
                                // Our own rename notification can reuse it. Concurrent changes
                                // are detected against the bytes read under the write lock.
                                passwords=std::move(saved_passwords.document);
                                last_passwords=std::move(saved_passwords.file_text);
                                password_spans={};
                                password_spans.select(last_passwords,view.password_scope,passwords);
                                passwords_read=true;
                                flags&=~Passwords;
                                retries.erase(Passwords);
                                // A single replacement preserves ordering and filtered count
                                // in the unfiltered saved-password view.
                                const auto edit=p.find("edit");
                                if(!saved_passwords.record.is_null()) password_original=saved_passwords.record.dump();
                                if(kind=="passwords" && edit!=p.end() && edit->value("operation",std::string())=="replace" &&
                                   saved_passwords.delta_base_matches && !password_original.empty() && !saved_passwords.record.contains("scopes") &&
                                   edit->at("values").size()<=1 && view.password_query.empty() && view.password_scope=="@all" &&
                                   !passwords_changed && previous_patch.contains("passwords")) {
                                    password_delta={{"scope",view.password_scope},{"original",edit->at("original")},
                                        {"row",{{"value",saved_passwords.record.at("value")},{"enabled",saved_passwords.record.at("enabled")},{"original",password_original}}}};
                                } else password_delta=Json();
                                passwords_changed=true;
                            }
                            if(section=="roots") flags|=Roots;
                        }
                        auto message=result["error"].get<std::string>();
                        // The sole in-flight save already belongs to the UI.
                        edit_feedback["saveAck"]={{"ok",message.empty()},{"error",message}};
                        if(kind=="passwords") {
                            edit_feedback["saveAck"]["passwordOriginal"]=password_original;
                            edit_feedback["saveAck"]["passwordRebases"]=std::move(saved_passwords.rebases);
                        }
                        if(kind=="roots") edit_feedback["saveAck"]["passwordRebases"]=std::move(saved_passwords.rebases);
                    } else if(op=="contextMenu") {
                        flags|=ContextMenu;
                        edit_feedback["contextMenuBusy"]=false;
                        if(!options_.allow_cli) throw std::runtime_error("cliUnbound");
                        const auto action=p.at("enabled").get<bool>()?ContextMenuAction::Enable:ContextMenuAction::Disable;
                        change_context_menu(options_.cli,action,action==ContextMenuAction::Enable
                            ?startup_language(dir):std::string{});
                    } else if(op=="cli") {
                        edit_feedback["cliBusy"]=false;
                        if(!options_.allow_cli) throw std::runtime_error("cliUnbound");
                        auto action=p.value("action",std::string());
                        std::vector<std::wstring> args={L"watch"};
                        if(action=="enable" || action=="disable") args.push_back(wide(action));
                        else if(action=="startupEnable" || action=="startupDisable") { args={L"daemon",L"startup"}; args.push_back(action=="startupEnable"?L"enable":L"disable"); }
                        else throw std::runtime_error("cliOperationUnknown");
                        auto result=run_cli(options_.cli,args,stop_);
                        SetEvent(service_refresh_);
                        if(result.code!=0) {
                            Json output;
                            try { wide(result.output); output=std::move(result.output); }
                            catch(...) { output={{"source","cliEncoding"}}; }
                            edit_feedback["actionError"]=error_text("cliFailureOutput",{
                                {"failure",{{"source",error_text("cliFailed",{{"code",result.code}})}}},{"output",output}});
                        }
                        flags|=Startup;
                    } else throw std::runtime_error("uiOperationUnknown");
                } catch(const std::exception& e) {
                    auto message=std::string(e.what());
                    if(op=="commit") edit_feedback["saveAck"]={{"ok",false},{"error",message}};
                    else edit_feedback["actionError"]=std::move(message);
                }
            }
            auto read=[&](unsigned bit,const char* file,std::string& previous,bool& loaded,auto apply) {
                if(!(flags&bit)) return;
                try {
                    auto text=bit==Passwords?read_password_file(dir/file):read_file(dir/file);
                    if(!loaded || text!=previous) { apply(text); previous=std::move(text); loaded=true; }
                    errors.erase(file);
                    retries.erase(bit);
                } catch(const WinError& e) {
                    // Retain the displayed snapshot while a replacement can still settle.
                    if(retry_io(bit,e)) return;
                    retries.erase(bit);
                    if(bit==Roots && (e.code==ERROR_FILE_NOT_FOUND || e.code==ERROR_PATH_NOT_FOUND)) {
                        apply(std::string()); previous.clear(); loaded=true; errors.erase(file);
                    } else errors[file]=e.what();
                }
                catch(const std::exception& e) { retries.erase(bit); errors[file]=e.what(); }
            };
            read(Config,"sunpack_config.json",last_config,config_read,[&](const std::string& text){
                auto value=parse_json(text); if(!value.is_object()) throw std::runtime_error("configObjectRequired");
                config=std::move(value); config_changed=true;
            });
            read(Passwords,"builtin_passwords.json",last_passwords,passwords_read,[&](const std::string& text){
                if(password_spans.refresh(last_passwords,text,view.password_scope,passwords)) {
                    passwords_changed=true;
                    password_delta=Json();
                }
            });
            read(Roots,"sunpack_watch_roots.txt",last_roots,roots_read,[&](const std::string& text){
                roots=parse_roots(text,options_.root_base()); tasks_changed=roots_changed=true;
            });
            if(!log_watcher || !log_watcher->alive() || (!log_watcher->direct() && fs::is_directory(log_dir))) {
                log_watcher.reset();
                try {
                    log_watcher=std::make_unique<DirectoryWatcher>(log_dir,[log_key,manifest_key=path_key(log_dir/"events.json")](const fs::path& path){
                        if(path.empty()) return Log;
                        const auto key=path_key(path);
                        return key==manifest_key || is_under(log_key,key)?Log:0u;
                    },notify_changes);
                    errors.erase("logObserver");
                } catch(const std::exception& e) { errors["logObserver"]=e.what(); }
                log.set_path(log_dir/"events.json"); flags|=Log; tasks_changed=true;
                task_window={""}; view.task_cursor.clear(); task_window_reset=true;
            }
            bool rebuild_log=false, log_unavailable=false;
            auto log_error=[&](const std::exception& error) {
                log_unavailable=true;
                const auto* io=dynamic_cast<const WinError*>(&error);
                if(io && (io->code==ERROR_SHARING_VIOLATION || io->code==ERROR_LOCK_VIOLATION ||
                    io->code==ERROR_FILE_NOT_FOUND || io->code==ERROR_PATH_NOT_FOUND)) {
                    // Rename notifications may precede release of the writer's
                    // sharing lock. No further notification is guaranteed then.
                    // Retry that observed conflict, without a failure limit;
                    // unpublished/missing files still wait for file events.
                    if(io->code==ERROR_SHARING_VIOLATION || io->code==ERROR_LOCK_VIOLATION)
                        retries[Log].due=Clock::now()+std::chrono::milliseconds(20);
                    task_query_pending=true;
                    errors.erase("events.json");
                    return;
                }
                errors["events.json"]=error.what(); rebuild_log=true;
            };
            // Page and filter changes can reuse the manifest already read by
            // the directory observer. A publication conflict still forces refresh.
            // The watcher keeps the subscription while tasks are hidden.
            // Returning to the tab refreshes the latest manifest once.
            if(tasks_visible && ((flags&Log) || task_query_pending)) {
                try {
                    bool refreshed=log.refresh();
                    retries.erase(Log);
                    if(refreshed) ++task_revision;
                    task_window_dirty|=refreshed;
                    tasks_changed|=refreshed || task_query_pending;
                    errors.erase("events.json");
                }
                catch(const std::exception& e){ log_error(e); }
            }
            Json patch=Json::object();
            auto next_language=gui_language(config);
            bool language_changed=language!=next_language || !previous_patch.contains("language");
            language=std::move(next_language);
            if(language_changed) { patch["language"]=language; patch["texts"]=interface_texts(language); }
            if(!tasks_visible) task_query_pending|=tasks_changed || language_changed;
            if(tasks_visible && !log_unavailable && (tasks_changed || language_changed || !previous_patch.contains("tasks"))) {
                log.cancelled=[this,query_generation]{
                    return !tasks_visible_.load(std::memory_order_relaxed) || task_query_generation_.load()!=query_generation;
                };
                try {
                    // Replaced/expired runs cannot keep old disk cursors alive.
                    if(!log.manifest.is_null()) for(const auto& cursor:task_window) if(!cursor.empty()) {
                        auto key=Json::parse(cursor); auto name=key.at(1);
                        bool exists=log.manifest["live"].is_object() && log.manifest["live"]["name"]==name;
                        for(const auto& run:log.manifest["runs"]) if(run["name"]==name)
                            exists=key.at(2).get<uint64_t>()>=run.at("head").get<uint64_t>();
                        if(!exists) { task_window_reset=true; break; }
                    }
                    if(task_window_reset) { task_window={""}; view.task_cursor.clear(); }
                    Json pages=Json::array();
                    const bool full=!task_page_requested || task_query_pending || task_window_reset || task_window_dirty || language_changed || view.task_cursor==task_window.front();
                    auto cursors=full?task_window:std::vector<std::string>{view.task_cursor};
                    std::vector<std::string> refreshed_window;
                    std::string next_cursor=cursors.front();
                    for(const auto& requested_cursor:cursors) {
                        const auto cursor=full?next_cursor:requested_cursor;
                        auto selected=view; selected.task_cursor=cursor;
                        auto projected=log.query(roots,selected,language);
                        if(projected.is_null()) { pages=Json(); break; }
                        projected["cursor"]=cursor;
                        refreshed_window.push_back(cursor);
                        next_cursor=projected["next"].get<std::string>();
                        const bool more=projected["hasMore"].get<bool>();
                        pages.push_back(std::move(projected));
                        if(full && !more) break;
                    }
                    if(!pages.is_null()) {
                        patch["tasks"]={{"generation",query_generation},{"pages",std::move(pages)},{"reset",task_window_reset},
                            {"full",full},{"window",std::move(cursors)},{"revision",task_revision},
                            {"query",view.task_query},{"root",view.task_root},{"status",view.task_status}};
                        if(full) task_window=std::move(refreshed_window);
                        task_query_pending=false; task_window_reset=false;
                    } else task_query_pending=true;
                    errors.erase("events.json");
                } catch(const std::exception& e) { log_error(e); }
                log.cancelled={};
            }
            if(rebuild_log) {
                task_query_pending=true;
                view.task_cursor.clear();
                task_window={""}; task_window_reset=true;
                log.manifest=Json();
                try {
                    if(options_.allow_cli) run_cli(options_.cli,{L"watch",L"relog"},stop_);
                } catch(...) {} // A later log operation can request recovery again.
            }
            if(passwords_changed || !previous_patch.contains("passwords")) {
                bool send_delta=!password_delta.is_null() && previous_patch.contains("passwords");
                if(send_delta) {
                    // This worker is the sole password publisher. An earlier full
                    // snapshot can only be drained between here and publication.
                    std::lock_guard<std::mutex> lock(mutex_);
                    send_delta=!pending_.contains("passwords");
                }
                if(send_delta)
                    patch["passwordDelta"]=std::move(password_delta);
                else patch["passwords"]=password_rows(passwords,view);
            }
            if(config_changed || language_changed || !previous_patch.contains("fields")) patch["fields"]=config_fields(config,last_config,language);
            if(roots_changed || !previous_patch.contains("directories")) patch["directories"]=directory_rows(roots);
            if(flags&Startup || !previous_patch.contains("startupEnabled")) {
                try { patch["startupEnabled"]=startup_enabled(); errors.erase("startup"); }
                catch(const std::exception& e){errors["startup"]=e.what();}
            }
            if(refresh_context_menu || flags&ContextMenu || !previous_patch.contains("contextMenuEnabled")) {
                if(refresh_context_menu) {
                    try { change_context_menu(options_.cli,ContextMenuAction::Refresh,language); }
                    catch(const std::exception& e) { edit_feedback["actionError"]=e.what(); }
                }
                try { patch["contextMenuEnabled"]=context_menu_enabled(); errors.erase("contextMenu"); }
                catch(const std::exception& e) { patch["contextMenuEnabled"]=false; errors["contextMenu"]=e.what(); }
            }
            auto displayed_errors=Json::object();
            for(auto it=errors.begin();it!=errors.end();++it) displayed_errors[tr(it.key(),language)]=translated_error(it.value().get<std::string>(),language);
            // Reuse observed I/O retries before revealing the initial snapshot.
            // Permanent failures still reveal their error after retries finish.
            initial_load_complete|=std::none_of(retries.begin(),retries.end(),[](const auto& retry){return retry.second.due!=Clock::time_point::max();});
            patch["errors"]=std::move(displayed_errors); patch["ready"]=initial_load_complete;
            Json changed_patch=Json::object();
            for(auto it=patch.begin();it!=patch.end();++it) {
                // These projections are regenerated when their inputs change.
                // Keep only their initialization markers in the worker.
                const bool projection=it.key()=="tasks" || it.key()=="passwords" || it.key()=="passwordDelta" ||
                    it.key()=="fields" || it.key()=="texts" || it.key()=="directories";
                if(projection || !previous_patch.contains(it.key()) || previous_patch[it.key()]!=it.value()) {
                    previous_patch[it.key()]=projection?Json():it.value();
                    changed_patch[it.key()]=std::move(it.value());
                }
            }
            for(auto it=edit_feedback.begin();it!=edit_feedback.end();++it)
                changed_patch[it.key()]=std::move(it.value());
            if(!changed_patch.empty()) publish(std::move(changed_patch));
        }
    } catch(const std::exception& e) {
        publish({{"language",language},{"texts",interface_texts(language)},{"actionError",e.what()},{"ready",true}});
    }
    CoUninitialize();
}
}
