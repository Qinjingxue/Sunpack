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
    tags.SetItems(original,draft==drafts.end()?nullptr:&draft->at("items"));
}
// Keep host messages outside Core UI's startup/render message range.
constexpr UINT Dispatch = WM_APP + 0x401, Update = WM_APP + 0x402, DateResult = WM_APP + 0x403, TaskRange = WM_APP + 0x404;
constexpr unsigned Config = 1, Passwords = 2, Roots = 4, Log = 8, Startup = 16, ContextMenu = 32;
constexpr unsigned Runtime = 64, UserPath = 128;
using Clock=std::chrono::steady_clock;
using motion::VisualBatch;
struct ReadRetry {
    unsigned delay_ms=0;
    Clock::time_point due;

    static bool conflict(DWORD code) {
        return code==ERROR_SHARING_VIOLATION || code==ERROR_LOCK_VIOLATION;
    }
    // Unlocking a file need not generate another change notification.
    // Only an observed conflict arms a timer. Keep longer conflicts visible
    // and recoverable without holding back the first frame indefinitely.
    void schedule() {
        delay_ms=delay_ms?std::min(delay_ms*4,1000u):5;
        due=Clock::now()+std::chrono::milliseconds(delay_ms);
    }
    bool settling() const { return delay_ms<=80; }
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
            else if(action==L"install") result.context_menu=ContextMenuAction::Install;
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
void Application::publish(Json patch,std::optional<SaveAck> ack) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(stopping_) return;
    // A full snapshot supersedes any pending single-row replacement.
    if(ack) pending_ack_=std::move(ack);
    if(patch.contains("passwords") && pending_ack_) pending_ack_->delta=false;
    if(patch.contains("tasks") && pending_.contains("tasks") &&
        patch["tasks"]["generation"]==pending_["tasks"]["generation"] && pending_["tasks"].value("reset",false))
        patch["tasks"]["reset"]=true;
    // The incoming patch destroys replaced snapshots after the lock is released.
    for(auto it=patch.begin();it!=patch.end();++it) pending_[it.key()].swap(it.value());
    if(!notified_) { notified_=true; PostMessageW(hwnd_,Update,0,0); }
}
Json Application::localized_error(const std::exception& error) const {
    return Diagnostic::from(error).display(page_value(page_,"language").get<std::string>());
}
void Application::action_error(const Json& message) {
    auto encoded=message.dump(); ui_page_set_json(page_,"actionError",encoded.c_str());
}
void Application::save_error(const std::string& key,const Json& message) {
    auto errors=page_value(page_,"saveErrors");
    if(message.is_null() || message=="") { if(!errors.erase(key)) return; }
    else errors[key]=message;
    auto encoded=errors.dump(); ui_page_set_json(page_,"saveErrors",encoded.c_str());
}
void Application::refresh_error_texts() {
    auto language=page_value(page_,"language").get<std::string>();
    auto refresh=[&](Json& error) {
        if(!error.is_object() || !error.contains("source")) return false;
        Diagnostic message{error.value("kind",Diagnostic::Key),error["source"].get<std::string>(),error.value("code",uint64_t{})};
        error["text"]=message.translate(language);
        return true;
    };
    auto errors=page_value(page_,"saveErrors");
    if(!errors.empty()) {
        for(auto& error:errors) refresh(error);
        auto encoded=errors.dump(); ui_page_set_json(page_,"saveErrors",encoded.c_str());
    }
    auto action=page_value(page_,"actionError");
    if(refresh(action)) action_error(action);
}
bool Application::field_pending(const std::string& id) const {
    auto match=[&](const SaveJob& job){
        auto field=std::get_if<ConfigEdit>(&job);
        return field && field->pointer==id;
    };
    return (active_save_ && match(*active_save_)) || std::any_of(saves_.begin(),saves_.end(),match);
}
void Application::save_field(const std::string& id,Json draft,const std::string& type,bool datetime_range) {
    try {
        ConfigEdit edit{id,std::move(draft.at("original").get_ref<std::string&>()),type};
        if(draft.contains("range")) {
            edit.range=std::move(draft.at("range"));
            edit.value=range_configuration(edit.range,datetime_range);
        } else edit.value=std::move(draft.at(type=="boolean"?"boolean":type=="array"?"items":"text"));
        queue_save(std::move(edit));
    } catch(const std::exception& e) { save_error(id,localized_error(e)); }
}
void Application::queue_save(SaveJob job) {
    const auto* field=std::get_if<ConfigEdit>(&job);
    const auto* password=std::get_if<PasswordEdit>(&job);
    auto* roots=std::get_if<RootEdits>(&job);
    if(field) save_error(field->pointer,"");
    auto previous=std::find_if(saves_.begin(),saves_.end(),[&](const SaveJob& queued){
        if(queued.index()!=job.index()) return false;
        if(field) return std::get<ConfigEdit>(queued).pointer==field->pointer;
        if(password) return std::get<PasswordEdit>(queued).id==password->id;
        return roots && std::get<RootEdits>(queued).front().id==roots->front().id;
    });
    if(previous!=saves_.end() && roots) {
        // Replacing the first edit of a pending paste must retain its other rows.
        auto& items=std::get<RootEdits>(*previous);
        if(roots->size()==1) items.front()=std::move(roots->front());
        else {
            std::unordered_map<std::string,size_t> positions;
            positions.reserve(items.size()+roots->size());
            for(size_t i=0;i<items.size();++i) positions.try_emplace(items[i].id,i);
            for(auto& update:*roots) {
                auto [position,inserted]=positions.try_emplace(update.id,items.size());
                if(inserted) items.push_back(std::move(update)); else items[position->second]=std::move(update);
            }
        }
    } else if(previous!=saves_.end()) *previous=std::move(job); else saves_.push_back(std::move(job));
    start_save(field!=nullptr);
}
void Application::start_save(bool refresh_fields) {
    if(!active_save_ && !saves_.empty()) {
        active_save_=std::make_shared<const SaveJob>(std::move(saves_.front())); saves_.pop_front();
        { std::lock_guard<std::mutex> lock(mutex_); commands_.emplace_back(active_save_); }
        cv_.notify_one();
    }
    if(!refresh_fields) return;
    Json pending=Json::array();
    auto include=[&](const SaveJob& job) {
        if(auto field=std::get_if<ConfigEdit>(&job)) pending.push_back(field->pointer);
    };
    if(active_save_) include(*active_save_);
    for(const auto& job:saves_) include(job);
    auto text=pending.dump(); ui_page_set_json(page_,"pendingFields",text.c_str());
}
void Application::acknowledge_save(SaveAck& ack) {
    const auto& job=*active_save_;
    const bool ok=ack.error.is_null();
    if(std::holds_alternative<PasswordSelection>(job)) {
        ui_page_set_bool(page_,"collectionPending",false);
        if(!ok) action_error(ack.error);
        return;
    }
    // The acknowledgement owns the old and new rows throughout this dispatch.
    std::unordered_map<const Json*,const Json*,RecordHash,RecordEqual> changed;
    if(ok && !ack.rebases.empty() && (std::holds_alternative<PasswordEdit>(job) || !saves_.empty()))
        for(const auto& group:ack.rebases)
            for(const auto& previous:group.at("originals")) changed.emplace(&previous,&group.at("record"));
    if(const auto* roots=std::get_if<RootEdits>(&job)) {
        Json records=Json::array(),pending=Json::array();
        Json removed_scopes=Json::array();
        if(ok) {
            std::unordered_set<std::wstring> removed;
            for(size_t i=0;i<roots->size();++i) if(ack.roots[i].cleared_scope) {
                const auto& path=(*roots)[i].expected->input;
                removed_scopes.push_back(path);
                if(!saves_.empty()) removed.insert(fold_path(wide(path)));
            }
            for(auto it=saves_.begin();it!=saves_.end();) {
                auto* edit=std::get_if<PasswordEdit>(&*it);
                if(!edit) { ++it; continue; }
                if(!removed.empty() && !edit->scope.empty() && removed.count(fold_path(wide(edit->scope)))) {
                    it=saves_.erase(it); continue;
                }
                auto found=changed.find(&edit->original);
                if(found!=changed.end() && !found->second->is_null()) edit->original=*found->second;
                ++it;
            }
        }
        std::unordered_multimap<std::string_view,RootEdit*> queued_rows;
        for(auto& queued:saves_) if(auto batch=std::get_if<RootEdits>(&queued)) for(auto& edit:*batch) {
            pending.push_back(edit.id);
            if(ok) queued_rows.emplace(edit.id,&edit);
        }
        for(size_t i=0;i<roots->size();++i) {
            const auto& edit=(*roots)[i];
            auto& row=records.emplace_back();
            row["id"]=edit.id;
            if(!ok) continue;
            auto& result=ack.roots[i];
            const auto& settings=edit.value.settings;
            auto [first_match,end]=queued_rows.equal_range(edit.id);
            for(auto match=first_match;match!=end;++match) {
                auto& next=*match->second;
                if(edit.remove) next.expected.reset();
                else next.expected=RootDraft{result.input,settings};
            }
            if(result.input!=edit.value.input) row["submittedInput"]=edit.value.input;
            row["input"]=std::move(result.input);
            row["identity"]=std::move(result.identity);
            row["output"]=settings.output;
            row["deep"]=settings.deep;
            row["recursive"]=settings.recursive;
            row["enabled"]=settings.enabled;
            row["remove"]=edit.remove;
        }
        if(!ok) action_error(ack.error);
        auto reply=Json{{"ok",ok},{"records",std::move(records)},{"pending",std::move(pending)}};
        reply["removedPasswordScopes"]=std::move(removed_scopes);
        reply["passwordRebases"]=std::move(ack.rebases);
        auto encoded=reply.dump();
        if(ui_page_call_json(page_,"rootSaved",encoded.c_str())!=0) throw std::runtime_error("uiBindingFailed");
        return;
    }
    if(const auto* edit=std::get_if<PasswordEdit>(&job)) {
        const auto& original=ack.result;
        const bool removed=ok && original.is_null();
        bool pending=false;
        Json rebases=Json::array(),row_rebases=Json::array();
        std::unordered_set<std::string_view> pending_keys;
        for(auto it=saves_.begin();it!=saves_.end();) {
            auto* queued=std::get_if<PasswordEdit>(&*it);
            if(!queued) { ++it; continue; }
            if(queued->id==edit->id) {
                if(removed && queued->remove) { it=saves_.erase(it); continue; }
                if(ok && queued->original==edit->original) {
                    queued->original=original;
                    if(!removed && queued->value==edit->value && edit->batch && edit->value.find_first_of("\r\n")!=std::string::npos) {
                        queued->value=original.at("value").get_ref<const std::string&>();
                        queued->batch=false;
                    }
                }
                pending=true;
            } else if(!changed.empty()) {
                // A shared password can also have queued edits in other scopes.
                auto found=changed.find(&queued->original);
                if(found!=changed.end()) {
                    const auto& record=*found->second;
                    bool missing=!password_matches_scope(record,queued->scope);
                    if(missing && queued->remove) { it=saves_.erase(it); continue; }
                    if(missing) queued->original=nullptr; else queued->original=record;
                }
            }
            ++it;
        }
        if(!changed.empty()) {
            // Erasing from the deque can invalidate earlier string views.
            for(const auto& item:saves_) if(auto queued=std::get_if<PasswordEdit>(&item))
                pending_keys.insert(queued->id);
            auto drafts=page_value(page_,"passwordDrafts");
            for(auto it=drafts.begin();it!=drafts.end();++it) {
                if(it.key()==edit->id) continue;
                const auto& previous=it.value().at("original");
                auto found=changed.find(&previous); if(found==changed.end()) continue;
                const auto& record=*found->second;
                bool missing=!password_matches_scope(record,it.value().value("scope",std::string()));
                rebases.push_back({{"key",it.key()},{"previous",previous},{"original",missing?Json():record},
                    {"removed",missing},{"pending",pending_keys.count(it.key())!=0}});
            }
            auto scope=page_value(page_,"passwordScope").get<std::string>();
            if(!password_history_key(scope)) for(auto& group:ack.rebases)
                if(password_matches_scope(group.at("record"),scope)) row_rebases.push_back(std::move(group));
        }
        auto reply=Json{{"key",edit->id},{"sent",edit->value},{"ok",ok},{"error",std::move(ack.error)},{"delta",ack.delta},
            {"original",std::move(ack.result)},{"pending",pending},{"removed",removed},{"rebases",std::move(rebases)},{"rowRebases",std::move(row_rebases)}};
        auto encoded=reply.dump();
        if(ui_page_call_json(page_,"passwordSaved",encoded.c_str())!=0) throw std::runtime_error("passwordBindingFailed");
        return;
    }
    const auto& edit=std::get<ConfigEdit>(job);
    const auto& id=edit.pointer;
    save_error(id,ack.error);
    if(ok) {
        const char* part=!edit.range.is_null()?"range":edit.type=="boolean"?"boolean":edit.type=="array"?"items":"text";
        const auto& submitted=edit.range.is_null()?edit.value:edit.range;
        const auto& original=ack.result;
        for(auto name:{"drafts","toggleDrafts"}) {
            auto drafts=page_value(page_,name);
            auto current=drafts.find(id);
            if(current==drafts.end() || (*current)["original"]!=edit.original) continue;
            if(current->at(part)==submitted) drafts.erase(current);
            else {
                (*current)["original"]=original;
                if(current->contains("baselineText")) (*current)["baselineText"]=submitted;
                if(current->contains("baselineBoolean")) (*current)["baselineBoolean"]=submitted;
            }
            auto text=drafts.dump(); ui_page_set_json(page_,name,text.c_str());
        }
        for(auto& item:saves_) if(auto queued=std::get_if<ConfigEdit>(&item);
            queued && queued->pointer==id && queued->original==edit.original)
            queued->original=original.get_ref<const std::string&>();
    }
}
void Application::schedule_task_range() {
    // Defer data edits until the virtual list has finished realization/layout.
    if(!task_range_pending_) { task_range_pending_=true; PostMessageW(hwnd_,TaskRange,0,0); }
}
void Application::apply_pending() {
    Json patch;
    std::optional<SaveAck> ack;
    { std::lock_guard<std::mutex> lock(mutex_); patch=std::move(pending_); pending_=Json::object(); ack.swap(pending_ack_); notified_=false; }
    auto take=[&](const char* key) {
        auto at=patch.find(key);
        if(at==patch.end()) return Json();
        auto value=std::move(at.value());
        patch.erase(at);
        return value;
    };
    const bool reset_password_scroll=!take("resetPasswordScroll").is_null();
    auto task_snapshot=take("tasks");
    VisualBatch visual(window_);
    const auto language_change=patch.find("language");
    if(language_change!=patch.end()) {
        auto* window=ui::GetContext().GetWindow(window_);
        if(window->GetRenderer().SetTextLocale(gui_text_locale(language_change->get_ref<const std::string&>())))
            window->Invalidate();
    }
    const bool config_ack=ack && std::holds_alternative<ConfigEdit>(*active_save_);
    const auto* backup=ack?std::get_if<BackupJob>(active_save_.get()):nullptr;
    const bool cell_ack=ack && !config_ack && !backup;
    if(cell_ack) acknowledge_save(*ack);
    if(backup && backup->restore && ack->error.is_null()) {
        if(ui_page_call_json(page_,"restored",ack->result.dump().c_str())!=0) throw std::runtime_error("uiBindingFailed");
    }
    auto password_snapshot=take("passwords");
    auto directory_snapshot=take("directories");
    if(patch.contains("fields")) bind_controls(patch["fields"]);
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
    if(patch.contains("fields")) {
        auto drafts=page_value(page_,"drafts");
        for(auto it=controls_.begin();it!=controls_.end();) {
            if(it->second->pending_removal) {
                it->second->unbind(page_);
                it=controls_.erase(it); continue;
            }
            if((it->second->editor=="choice" || it->second->editor=="recursive") && !drafts.contains(it->first)) {
                auto widget=widget_handle(window_,"select-"+it->first);
                if(widget) ui_combobox_set_selected(widget,it->second->choice);
            }
            ++it;
        }
    }
    if(config_ack) acknowledge_save(*ack);
    if(backup) {
        ui_page_set_bool(page_,"backupBusy",false);
        if(!ack->error.is_null()) action_error(ack->error);
        else ui::GetContext().GetWindow(window_)->ShowToast(
            wide(tr(backup->restore?"restoreSucceeded":"backupSucceeded",page_value(page_,"language"))),3000,0,1,0,true);
    }
    if(cell_ack) ui_page_call_json(page_,"prunePasswordDrafts","{}");
    if(cell_ack || !directory_snapshot.is_null()) ui_page_call_json(page_,"pruneRootDrafts","{}");
    if(patch.contains("fields") || config_ack) { sync_toggles(); sync_tags(); }
    if(reset_password_scroll) scroll_top(window_,"passwordListScroll");
    // Only an acknowledgement advances the save queue. Data/log publishes
    // must not rewrite pendingFields and rebind hidden editors.
    if(ack) { active_save_.reset(); start_save(config_ack); }
    if(patch.contains("language")) {
        date_popup_.reset();
        auto language=patch["language"].get<std::string>();
        refresh_error_texts();
        ui_window_set_title(window_,wide(tr("title",language)).c_str());
        rebuild_theme(language);
    }
    if(find_) {
        if(patch.contains("fields") || patch.contains("language") || patch.contains("texts") ||
            !directory_snapshot.is_null() || ack) find_->Refresh();
        else {
            // Frequent task publications must not rematch the retained directory
            // pane or a configuration/password page with unchanged sources.
            if(apply_tasks) find_->Refresh("task");
            if(!password_snapshot.is_null()) find_->Refresh("password");
            if(patch.contains("startupEnabled") || patch.contains("themeChoice") ||
               patch.contains("userPathEnabled")) find_->Refresh("config");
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
    const char* target=tab=="tasks"?"tabTasks":tab=="config"?"tabConfig":tab=="roots"?"tabRoots":
        tab=="passwords"?"tabPasswords":tab=="contextMenu"?"tabContextMenu":nullptr;
    if(!target) return;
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
    motion::select(window_,"navIndicator",target);
    if(tab=="tasks") { changed(Log); schedule_task_range(); }
    if(tab=="config") changed(UserPath);
    if(tab=="contextMenu") changed(ContextMenu);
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
std::string Application::ControlBinding::mount_id() const {
    return (editor=="toggle"?"toggle-host-":rule_editor(editor)?"tags-host-":"choice-")+id;
}
void Application::ControlBinding::unbind(UiPage page) const {
    ui_page_on_widget_mount(page,mount_id().c_str(),nullptr,nullptr);
    if(editor=="view_list") ui_page_on_widget_mount(page,("view-editor-"+id).c_str(),nullptr,nullptr);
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
        else if(!same_editor) binding->unbind(page_);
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
        auto host=binding->mount_id();
        ui_page_on_widget_mount(page_,host.c_str(),[](UiPage,UiWidget parent,void* context){
            ScopedWidget mount(parent);
            auto* binding=static_cast<ControlBinding*>(context); auto* self=binding->owner;
            const auto& id=binding->id;
            auto* host=ui::GetContext().handles.LookupRaw(parent);
            if(!host) return;
            if(rule_editor(binding->editor)) {
                if(host->FindById("tags-"+id)) return;
                auto tags=std::make_shared<TagCollection>(); tags->id="tags-"+id;
                tags->onAction=[self,id,collection=tags.get()](bool remove,size_t index,const std::wstring& value,bool regex) {
                    // Input dispatch can outlive a virtual row. Only its current widget may edit the field.
                    if(find_widget(ui::GetContext().GetWindow(self->window_),collection->id)!=collection) return;
                    auto payload=Json{{"id",id},{"index",index},{"value",utf8(value)},{"regex",regex}}.dump();
                    if(ui_page_call_json(self->page_,remove?"removeTag":"editTag",payload.c_str())!=0)
                        self->action_error(self->localized_error(std::runtime_error("uiBindingFailed")));
                };
                update_tags(*tags,id,binding->original,page_value(self->page_,"drafts"));
                host->AddChild(tags); return;
            }
            // Nested scope mounting visits descendants again when its parent
            // mounts. One native selector belongs to each host for its lifetime.
            const bool toggle=binding->editor=="toggle";
            if(host->FindById((toggle?"toggle-":"select-")+id)) return;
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
                    Json draft=drafts.contains(id)?drafts[id]:Json{{"original",binding->original},{"boolean",binding->boolean},{"baselineBoolean",binding->boolean}};
                    draft["boolean"]=value!=0;
                    if(draft["boolean"]==draft["baselineBoolean"] && !self->field_pending(id)) drafts.erase(id); else drafts[id]=std::move(draft);
                    auto encoded=drafts.dump(); ui_page_set_json(self->page_,"toggleDrafts",encoded.c_str());
                    self->save_error(id,"");
                    if(auto selected=drafts.find(id); selected!=drafts.end()) self->save_field(id,std::move(*selected),binding->type);
                    } catch(const std::exception& e) { self->save_error(binding->id,self->localized_error(e)); }
                },binding);
                ui_widget_add_child(parent,widget); ui_widget_destroy(widget); return;
            }
            std::vector<std::wstring> labels;
            labels.reserve(binding->options.size());
            for(auto& option:binding->options) labels.push_back(wide(option["label"].get_ref<const std::string&>()));
            ScopedWidget combo(ui::GetContext().handles.Insert(std::make_shared<ui::ComboBoxWidget>(std::move(labels))));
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
                    Json draft=drafts.contains(id)?drafts[id]:Json{{"original",binding->original},{"text",binding->text},{"choice",binding->choice},{"baselineText",binding->text}};
                    const auto& value=binding->options[index]["value"].get_ref<const std::string&>();
                    draft["choice"]=index; draft["text"]=value=="#"?"1":value;
                    if(draft["text"]==draft["baselineText"] && !self->field_pending(id)) drafts.erase(id); else drafts[id]=std::move(draft);
                    auto encoded=drafts.dump(); ui_page_set_json(self->page_,"drafts",encoded.c_str());
                    self->save_error(id,"");
                    if(auto selected=drafts.find(id); selected!=drafts.end()) self->save_field(id,std::move(*selected),binding->type);
                } catch(const std::exception& e) { self->action_error(self->localized_error(e)); }
            },binding);
            ui_widget_add_child(parent,combo);
        },binding.get());
    }
}
void Application::rebuild_theme(const std::string& language) {
    auto* owner=ui::GetContext().GetWindow(window_);
    if(!owner) return;
    auto update=[&](const char* host_id,const char* id,const char* value,
        std::vector<std::wstring> labels,std::function<void(int)> changed) {
        auto* host=find_widget(owner,host_id);
        if(!host) return;
        const auto selected=page_value(page_,value).get<int>();
        if(auto* selector=dynamic_cast<ui::ComboBoxWidget*>(host->FindById(id))) {
            selector->Close();
            selector->SetItems(std::move(labels));
            selector->SetSelectedIndex(selected);
            return;
        }
        auto selector=std::make_shared<ui::ComboBoxWidget>(std::move(labels));
        selector->id=id;
        selector->fixedH=32;
        selector->SetSelectedIndex(selected);
        selector->onSelectionChanged=std::move(changed);
        host->AddChild(std::move(selector));
    };
    update("themeHost","themeSelector","themeChoice",{wide(tr("system",language)),wide(tr("light",language)),wide(tr("dark",language))},[this](int index){
        if(index<0 || index>2) return;
        const auto choice=static_cast<ThemeChoice>(index);
        ui_page_set_int(page_,"themeChoice",index);
        set_text(page_,"theme",theme_name(choice));
        apply_theme(page_,selected_theme(choice),hwnd_);
        // Persist the selection, not its resolved appearance. One atomic value
        // write also survives an immediate close without a shutdown save queue.
        try { save_theme_choice(choice); save_error("@theme",""); }
        catch(const std::exception& e) { save_error("@theme",localized_error(e)); }
    });
    std::vector<std::wstring> statuses={wide(tr("allStatus",language))};
    for(auto& status:page_value(page_,"statusNames")) if(status!="") statuses.push_back(wide(tr(status.get<std::string>(),language)));
    update("taskStatusHost","taskStatus","taskStatus",std::move(statuses),[this](int index){
        ui_page_set_int(page_,"taskStatus",index);
        ui_page_call_json(page_,"filterTasks","{}");
    });
    ui::RequestLayout();
    owner->Invalidate();
}
void Application::dispatch() {
    VisualBatch visual(window_);
    auto commands=page_value(page_,"requests");
    ui_page_set_json(page_,"requests","[]");
    ui_page_set_bool(page_,"dispatch",false);
    bool refresh=false;
    if(commands.is_array()) for(auto& command:commands) {
        if(!command.is_object()) continue;
        try {
            const auto& op=command.at("op").get_ref<const std::string&>();
            refresh=refresh || (op!="taskWindow" && op!="taskPage" && op!="copyTaskText" && op!="openPath" && op!="openTask");
            handle_command(op,command.at("payload"));
        } catch(const std::exception& e) { action_error(localized_error(e)); }
    }
    if(find_ && refresh) find_->Refresh();
}
void Application::handle_command(const std::string& op, Json& p) {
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
        const char* scroll=id=="configBlocks"?"configListScroll":id=="directoryItems"?"directoryListScroll":
            id=="rootItems"?"rootListScroll":id=="contextMenuItems"?"contextMenuScroll":nullptr;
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
    if(op=="backup" || op=="restore") {
        if(page_value(page_,"backupBusy")==true) return;
        const bool restore=op=="restore";
        auto path=choose_path(hwnd_,restore?PathDialog::OpenBackup:PathDialog::SaveBackup);
        if(!path.empty()) {
            action_error("");
            queue_save(BackupJob{std::move(path),restore,p.value("config",false),p.value("passwords",false)});
            ui_page_set_bool(page_,"backupBusy",true);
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
        try { selected=choose_path(hwnd_,PathDialog::Directory,value.empty()?fs::path():resolve_path(wide(value),base)); }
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
    if(op=="saveRoots") {
        auto draft=[](Json& row) -> RootDraft {
            return {std::move(row.at("input").get_ref<std::string&>()),
                {std::move(row.at("output").get_ref<std::string&>()),row.at("deep"),row.at("recursive"),row.at("enabled")}};
        };
        RootEdits edits;
        edits.reserve(p.size());
        for(auto& row:p) {
            auto& edit=edits.emplace_back();
            edit.value=draft(row);
            edit.id=std::move(row.at("id").get_ref<std::string&>());
            edit.remove=row.at("remove");
            if(auto it=row.find("expected");it!=row.end() && !it->is_null()) edit.expected=draft(*it);
        }
        if(!edits.empty()) queue_save(std::move(edits));
        return;
    }
    if(op=="deletePasswords") {
        queue_save(PasswordSelection{std::move(p.at("scope").get_ref<std::string&>()),
            std::move(p.at("originals").get_ref<Json::array_t&>())});
        return;
    }
    if(op=="savePassword") {
        queue_save(PasswordEdit{std::move(p.at("value").get_ref<std::string&>()),
            std::move(p.at("scope").get_ref<std::string&>()),std::move(p.at("original")),
            p.at("enabled"),p.at("batch"),p.at("remove"),std::move(p.at("id").get_ref<std::string&>())});
        return;
    }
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
    Command command;
    if(op=="filterTasks") {
        command=TaskFilter{p.value("query",std::string()),p.value("root",std::string()),p.value("status",std::string())};
    } else if(op=="filterPasswords") {
        command=PasswordFilter{p.value("query",std::string()),p.value("scope",std::string("@all"))};
    } else if(op=="taskWindow") {
        command=TaskWindow{p.at("window").get<std::vector<std::string>>(),p.value("revision",uint64_t(0))};
    } else if(op=="taskPage") {
        command=TaskPage{p.at("window").get<std::vector<std::string>>(),p.value("cursor",std::string())};
    } else if(op=="contextMenu") {
        command=ContextMenuEdit{p.at("enabled").get<bool>()?ContextMenuAction::Enable:ContextMenuAction::Disable,
            p.value("bit",ContextMenuMaster)};
    } else if(op=="userPath") {
        command=p.at("enabled").get<bool>()?UserPathAction::Add:UserPathAction::Remove;
    } else if(op=="cli") {
        auto action=p.value("action",std::string());
        if(action=="enable" || action=="disable") command=CliArgs{L"watch",wide(action)};
        else if(action=="startupEnable" || action=="startupDisable")
            command=CliArgs{L"daemon",L"startup",action=="startupEnable"?L"enable":L"disable"};
        else {
            ui_page_set_bool(page_,"cliBusy",false);
            throw std::runtime_error("cliOperationUnknown");
        }
    } else throw std::runtime_error("uiOperationUnknown");
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const bool filter=std::holds_alternative<TaskFilter>(command);
        const bool page=std::holds_alternative<TaskPage>(command);
        if(filter || page) ++task_query_generation_;
        // A new filter invalidates its old pages. A page still needs its
        // preceding filter, even when both arrive during the same disk read.
        if(filter || page || std::holds_alternative<TaskWindow>(command) || std::holds_alternative<PasswordFilter>(command)) {
            commands_.erase(std::remove_if(commands_.begin(),commands_.end(),[&](const Command& pending){
                return pending.index()==command.index() || (filter &&
                    (std::holds_alternative<TaskPage>(pending) || std::holds_alternative<TaskWindow>(pending)));
            }),commands_.end());
        }
        commands_.push_back(std::move(command));
    }
    cv_.notify_one();
}
void Application::finish_date_popup(UINT_PTR generation) {
    if(!date_popup_ || generation!=date_generation_) return;
    if(date_popup_->closed()) { date_popup_.reset(); return; }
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
        if(date_popup_) date_popup_->error(e);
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
        if(message==WM_ACTIVATE && LOWORD(wparam)!=WA_INACTIVE) { self->changed(Startup|ContextMenu|UserPath); SetEvent(self->service_refresh_); }
        if(message==WM_SETTINGCHANGE && lparam && !_wcsicmp(reinterpret_cast<const wchar_t*>(lparam),L"Environment"))
            self->changed(UserPath);
        if(message==WM_SETTINGCHANGE && page_value(self->page_,"theme")=="system") apply_theme(self->page_,system_theme(),self->hwnd_);
    } catch(const std::exception& e) {
        self->action_error(self->localized_error(e));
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
    ui_page_on_widget_mount(page_,"dispatch",[](UiPage,UiWidget widget,void* context){
        ui_widget_destroy(widget);
        auto* self=static_cast<Application*>(context); PostMessageW(self->hwnd_,Dispatch,0,0);
    },this);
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
                exit_code=follow_watch_status(options_.cli,stop_,[this,&latest,&received](std::string_view line){
                    auto status=parse_json(line);
                    if(!status["phase"].is_string() || !status["running"].is_boolean() || !status["enabled"].is_boolean())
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
    } catch(const std::exception& e) { throw StartupFailure(stage,Diagnostic::from(e)); }
}
int Application::run() {
    open();
    auto result=ui_run();
    if(render_failed_) throw StartupFailure("stageRenderer",{Diagnostic::Key,"firstFrameFailed"});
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
    ui_shutdown();
}
void Application::work() {
    CoInitializeEx(nullptr,COINIT_MULTITHREADED);
    std::string language="en";
    try {
        Json passwords={{"passwords",Json::array()}};
        WatchRoots roots; EventLog log; TaskFilter view; PasswordFilter password_filter;
        std::string task_cursor;
        std::map<std::string,Diagnostic> errors,reported_errors;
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
        bool first_update=true;
        std::optional<bool> startup,path_enabled;
        std::optional<DWORD> context_menu;
        // Retry only after an observed publication race; no history cache.
        bool task_query_pending=true;
        std::vector<std::string> task_window{""};
        bool task_window_reset=false;
        bool task_window_dirty=true;
        uint64_t task_revision=0;
        std::map<unsigned,ReadRetry> retries;
        bool initial_load_complete=false;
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
            for(const auto& [bit,retry]:retries) if(retry.due<=Clock::now()) flags|=bit;
            bool tasks_changed=false,passwords_changed=false,roots_changed=false;
            bool language_changed=first_update;
            bool task_page_requested=false;
            std::optional<ContextMenuEdit> menu_edit;
            auto path_action=UserPathAction::Query;
            std::optional<SaveAck> ack;
            Json patch;
            ConfigSnapshot settings;
            if(!data_watcher || !data_watcher->alive() || (!data_watcher->direct() && fs::is_directory(dir))) {
                try {
                    data_watcher=std::make_unique<DirectoryWatcher>(dir,classify_data,notify_changes);
                    errors.erase("fileObserver");
                    SetEvent(service_refresh_); // Close the initial subscribe/connect race.
                }
                catch(const std::exception& e) { errors["fileObserver"]=Diagnostic::from(e); }
            }
            for(auto& command:commands) {
                const auto* save=std::get_if<Save>(&command);
                try {
                    if(save) {
                        const auto& job=**save;
                        auto& receipt=ack.emplace();
                        if(const auto* config=std::get_if<ConfigEdit>(&job)) {
                            const auto& pointer=config->pointer;
                            auto field=std::string_view(pointer).substr(pointer.find_last_of('/')+1);
                            if(pointer.rfind("/filesystem/scan_filters/",0)==0 &&
                               (field=="paths" || field=="files" || field=="extensions" || field=="full_names")) {
                                if(!options_.allow_cli) throw std::runtime_error("cliUnbound");
                                auto input=Json{{std::string(field),config->value}}.dump(-1,' ',true)+"\n";
                                auto check=run_cli(options_.cli,{L"config",L"validate",L"-srs",L"-j"},stop_,&input);
                                if(check.code!=0) {
                                    auto report=Json::parse(check.output,nullptr,false);
                                    std::string message;
                                    if(report.is_object() && report.contains("errors")) for(const auto& error:report["errors"]) {
                                        if(!message.empty()) message+='\n';
                                        message+=error.get_ref<const std::string&>();
                                    }
                                    throw std::runtime_error(message.empty()?"validation":message);
                                }
                            }
                            receipt.result=save_setting(dir,*config);
                            flags|=Config;
                            continue;
                        }
                        PasswordSaveSnapshot saved;
                        const auto* edit=std::get_if<PasswordEdit>(&job);
                        if(edit) saved=save_password(dir,*edit,last_passwords);
                        else if(auto selection=std::get_if<PasswordSelection>(&job)) saved=delete_passwords(dir,*selection);
                        else if(auto backup=std::get_if<BackupJob>(&job)) {
                            auto restored=run_backup(dir,*backup);
                            if(!backup->restore) continue;
                            settings=std::move(restored.config);
                            saved=std::move(restored.passwords);
                            receipt.result={{"config",!settings.fields.is_null()},{"passwords",!saved.document.is_null()}};
                            if(!settings.fields.is_null()) {
                                last_config=std::move(restored.config_text);
                                config_read=true;
                                flags&=~Config;
                                errors.erase("sunpack_config.json");
                                retries.erase(Config);
                            }
                        } else {
                            auto updated=save_roots(dir,std::get<RootEdits>(job),options_.root_base());
                            if(!roots_read || last_roots!=updated.file_text) {
                                roots=std::move(updated.roots);
                                last_roots=std::move(updated.file_text);
                                roots_read=roots_changed=tasks_changed=true;
                            }
                            receipt.roots=std::move(updated.receipts);
                            saved=std::move(updated.passwords);
                            flags&=~Roots;
                            errors.erase("sunpack_watch_roots.txt");
                            retries.erase(Roots);
                        }
                        if(!saved.document.is_null()) {
                            // The write validated this exact snapshot under the file lock.
                            passwords=std::move(saved.document);
                            last_passwords=std::move(saved.file_text);
                            password_spans={};
                            password_spans.select(last_passwords,password_filter.scope,passwords);
                            passwords_read=true;
                            flags&=~Passwords;
                            errors.erase("builtin_passwords.json");
                            retries.erase(Passwords);
                            // Only an unfiltered one-row replacement can preserve the displayed list.
                            receipt.delta=edit && !edit->original.is_null() && !edit->remove &&
                                saved.delta_base_matches && !saved.record.is_null() && !saved.record.contains("scopes") &&
                                (!edit->batch || edit->value.find_first_of("\r\n")==std::string::npos) &&
                                password_filter.query.empty() && password_filter.scope=="@all" && !passwords_changed && !first_update;
                            passwords_changed=true;
                            if(edit) receipt.result=std::move(saved.record);
                            receipt.rebases=std::move(saved.rebases);
                        }
                        continue;
                    }
                    if(auto* window=std::get_if<TaskWindow>(&command)) {
                        task_window=std::move(window->cursors);
                        if(window->revision==task_revision) task_window_dirty=false;
                    } else if(auto* page=std::get_if<TaskPage>(&command)) {
                        task_cursor=std::move(page->cursor);
                        task_window=std::move(page->cursors);
                        tasks_changed=task_page_requested=true;
                    } else if(auto* filter=std::get_if<TaskFilter>(&command)) {
                        view=std::move(*filter);
                        task_cursor.clear(); task_window={""};
                        tasks_changed=task_window_reset=true;
                    } else if(auto* passwords_view=std::get_if<PasswordFilter>(&command)) {
                        if(ack) ack->delta=false; // Filter changes require the whole result set.
                        patch["resetPasswordScroll"]=true;
                        if(passwords_view->scope!=password_filter.scope)
                            password_spans.select(last_passwords,passwords_view->scope,passwords);
                        password_filter=std::move(*passwords_view);
                        passwords_changed=true;
                    } else if(auto* edit=std::get_if<ContextMenuEdit>(&command)) {
                        patch["contextMenuBusy"]=false;
                        if(!options_.allow_cli) throw std::runtime_error("cliUnbound");
                        menu_edit=*edit;
                    } else if(auto* action=std::get_if<UserPathAction>(&command)) {
                        patch["userPathBusy"]=false;
                        if(!options_.allow_cli) throw std::runtime_error("cliUnbound");
                        path_action=*action;
                        flags|=UserPath;
                    } else {
                        patch["cliBusy"]=false;
                        if(!options_.allow_cli) throw std::runtime_error("cliUnbound");
                        auto result=run_cli(options_.cli,std::get<CliArgs>(command),stop_);
                        SetEvent(service_refresh_);
                        if(result.code!=0) {
                            Diagnostic failure{Diagnostic::Cli,{},result.code};
                            try { wide(result.output); failure.source=std::move(result.output); }
                            catch(...) { failure.kind=Diagnostic::CliEncoding; }
                            patch["actionError"]=failure.display(language);
                        }
                        flags|=Startup;
                    }
                } catch(const std::exception& e) {
                    auto message=Diagnostic::from(e).display(language);
                    if(save) {
                        ack.emplace().error=std::move(message);
                        if(std::holds_alternative<RootEdits>(**save)) flags|=Passwords|Roots;
                        if(auto backup=std::get_if<BackupJob>(save->get());backup && backup->restore) flags|=Config|Passwords;
                    }
                    else patch["actionError"]=std::move(message);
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
                    if(ReadRetry::conflict(e.code)) {
                        auto& retry=retries[bit];
                        retry.schedule();
                        if(retry.settling()) return;
                    } else retries.erase(bit);
                    if(bit==Roots && (e.code==ERROR_FILE_NOT_FOUND || e.code==ERROR_PATH_NOT_FOUND)) {
                        apply(std::string()); std::string().swap(previous); loaded=true; errors.erase(file);
                    } else errors[file]=Diagnostic::from(e);
                }
                catch(const std::exception& e) { retries.erase(bit); errors[file]=Diagnostic::from(e); }
            };
            read(Config,"sunpack_config.json",last_config,config_read,[&](const std::string& text){
                settings=config_snapshot(text);
            });
            if(!settings.fields.is_null()) {
                language_changed|=language!=settings.language;
                language=std::move(settings.language);
                patch["fields"]=std::move(settings.fields);
            }
            if(language_changed) {
                patch["language"]=language;
                patch["texts"]=interface_texts(language);
                patch["contextMenuScopes"]=context_menu_scopes(language);
            }
            read(Passwords,"builtin_passwords.json",last_passwords,passwords_read,[&](const std::string& text){
                if(password_spans.refresh(last_passwords,text,password_filter.scope,passwords)) {
                    passwords_changed=true;
                    if(ack) ack->delta=false;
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
                } catch(const std::exception& e) { errors["logObserver"]=Diagnostic::from(e); }
                log.set_path(log_dir/"events.json"); flags|=Log; tasks_changed=true;
                task_window={""}; task_cursor.clear(); task_window_reset=true;
            }
            bool rebuild_log=false, log_unavailable=tasks_visible && !(flags&Log) && retries.count(Log);
            auto log_error=[&](const std::exception& error) {
                log_unavailable=true;
                const auto* io=dynamic_cast<const WinError*>(&error);
                if(io && ReadRetry::conflict(io->code)) {
                    auto& retry=retries[Log];
                    retry.schedule();
                    task_query_pending=true;
                    if(!retry.settling()) errors["events.json"]=Diagnostic::from(error);
                    return;
                }
                retries.erase(Log);
                if(io && (io->code==ERROR_FILE_NOT_FOUND || io->code==ERROR_PATH_NOT_FOUND)) {
                    task_query_pending=true;
                    errors.erase("events.json");
                    return;
                }
                errors["events.json"]=Diagnostic::from(error); rebuild_log=true;
            };
            // Page and filter changes can reuse the manifest already read by
            // the directory observer. A publication conflict still forces refresh.
            // The watcher keeps the subscription while tasks are hidden.
            // Returning to the tab refreshes the latest manifest once.
            if(tasks_visible && !log_unavailable && ((flags&Log) || task_query_pending)) {
                try {
                    bool refreshed=log.refresh();
                    if(refreshed) ++task_revision;
                    task_window_dirty|=refreshed;
                    tasks_changed|=refreshed || task_query_pending;
                    errors.erase("events.json");
                }
                catch(const std::exception& e){ log_error(e); }
            }
            if(!tasks_visible) task_query_pending|=tasks_changed || language_changed;
            if(tasks_visible && !log_unavailable && (tasks_changed || language_changed || task_query_pending)) {
                log.cancelled=[this,query_generation]{
                    return !tasks_visible_.load(std::memory_order_relaxed) || task_query_generation_.load()!=query_generation;
                };
                try {
                    // Replaced/expired runs cannot keep old disk cursors alive.
                    if(task_window.empty() || std::any_of(task_window.begin(),task_window.end(),
                        [&](const auto& cursor){return !log.has_cursor(cursor);})) task_window_reset=true;
                    if(task_window_reset) { task_window={""}; task_cursor.clear(); }
                    Json pages=Json::array();
                    const bool full=!task_page_requested || task_query_pending || task_window_reset || task_window_dirty || language_changed || task_cursor==task_window.front();
                    std::vector<std::string> refreshed_window;
                    auto cursor=full?task_window.front():task_cursor;
                    const auto page_count=full?task_window.size():1;
                    for(size_t i=0;i<page_count;++i) {
                        auto projected=log.query(roots,view,language,cursor);
                        if(projected.is_null()) { pages=Json(); break; }
                        projected["cursor"]=cursor;
                        if(full) refreshed_window.push_back(std::move(cursor));
                        const bool more=projected["hasMore"].get<bool>();
                        if(more && i+1<page_count) cursor=projected["next"].get_ref<const std::string&>();
                        pages.push_back(std::move(projected));
                        if(!more) break;
                    }
                    if(!pages.is_null()) {
                        patch["tasks"]={{"generation",query_generation},{"pages",std::move(pages)},{"reset",task_window_reset},
                            {"full",full},{"window",full?Json(task_window):Json::array({task_cursor})},{"revision",task_revision},
                            {"query",view.query},{"root",view.root},{"status",view.status}};
                        if(full) task_window=std::move(refreshed_window);
                        task_query_pending=false; task_window_reset=false;
                    } else task_query_pending=true;
                    errors.erase("events.json");
                } catch(const std::exception& e) { log_error(e); }
                log.cancelled={};
            }
            if(!log_unavailable) retries.erase(Log);
            if(rebuild_log) {
                task_query_pending=true;
                task_cursor.clear();
                task_window={""}; task_window_reset=true;
                log.manifest.reset();
                try {
                    if(options_.allow_cli) run_cli(options_.cli,{L"watch",L"relog"},stop_);
                } catch(...) {} // A later log operation can request recovery again.
            }
            if(passwords_changed || first_update) {
                if(ack && ack->delta) {
                    // This worker is the sole password publisher. An earlier full
                    // snapshot can only be drained between here and publication.
                    std::lock_guard<std::mutex> lock(mutex_);
                    ack->delta=!pending_.contains("passwords");
                }
                if(!ack || !ack->delta) patch["passwords"]=password_rows(passwords,password_filter);
            }
            if(roots_changed || first_update) patch["directories"]=directory_rows(roots);
            if(flags&Startup || !startup) {
                try {
                    const bool enabled=startup_enabled();
                    if(startup!=enabled) patch["startupEnabled"]=enabled;
                    startup=enabled;
                    errors.erase("startup");
                } catch(const std::exception& e) { errors["startup"]=Diagnostic::from(e); }
            }
            const bool relabel=language_changed && !first_update && options_.allow_cli;
            if(menu_edit || relabel || flags&ContextMenu || first_update) {
                const auto previous=context_menu;
                try {
                    if(menu_edit) context_menu=change_context_menu(options_.cli,*menu_edit,language);
                    if(relabel && (!menu_edit || menu_edit->bit!=ContextMenuMaster))
                        context_menu=change_context_menu(options_.cli,{ContextMenuAction::Refresh},language);
                    else if(!menu_edit) context_menu=context_menu_state();
                    errors.erase("contextMenu");
                } catch(const std::exception& e) {
                    if(menu_edit || relabel) patch["actionError"]=Diagnostic::from(e).display(language);
                    else errors["contextMenu"]=Diagnostic::from(e);
                }
                // A failed write must undo the switch's immediate visual change.
                if(context_menu && (menu_edit || previous!=context_menu)) patch["contextMenuState"]=*context_menu;
            }
            if(options_.allow_cli && (first_update || flags&UserPath)) {
                try {
                    auto enabled=user_path(options_.cli.executable,path_action);
                    if(path_enabled!=enabled) patch["userPathEnabled"]=enabled?Json(*enabled):Json(nullptr);
                    path_enabled=enabled;
                    errors.erase("userPath");
                } catch(const std::exception& e) {
                    if(path_action==UserPathAction::Query) errors["userPath"]=Diagnostic::from(e);
                    else patch["actionError"]=Diagnostic::from(e).display(language);
                }
            }
            if(language_changed || errors!=reported_errors) {
                auto& displayed=patch["errors"]=Json::object();
                for(const auto& [key,error]:errors) displayed[tr(key,language)]=error.translate(language);
                reported_errors=errors;
            }
            // Reveal the first snapshot once observed transient reads settle.
            if(!initial_load_complete) {
                initial_load_complete=std::none_of(retries.begin(),retries.end(),[](const auto& retry){return retry.second.settling();});
                if(first_update || initial_load_complete) patch["ready"]=initial_load_complete;
            }
            first_update=false;
            if(ack || !patch.empty()) publish(std::move(patch),std::move(ack));
        }
    } catch(const std::exception& e) {
        publish({{"language",language},{"texts",interface_texts(language)},{"actionError",Diagnostic::from(e).display(language)},{"ready",true}});
    }
    CoUninitialize();
}
}
