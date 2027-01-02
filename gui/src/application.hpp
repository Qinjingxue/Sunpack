#pragma once
#include "model.hpp"
#include "date_popup.hpp"
#include <ui_core.h>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <atomic>
#include <map>
#include <optional>
#include <variant>

namespace spg {
class FindController;
struct Options {
    fs::path data_dir;
    CliCommand cli;
    bool allow_cli = true;
    std::vector<std::wstring> shell_watch;
    std::optional<ContextMenuAction> context_menu;
    const fs::path& root_base() const { return allow_cli && !cli.app_root.empty()?cli.app_root:data_dir; }
};
class Application {
    Options options_;
    UiPage page_ = 0;
    UiWindow window_ = 0;
    HWND hwnd_ = nullptr;
    HICON large_icon_ = nullptr, small_icon_ = nullptr;
    void update_icons(UINT dpi);
    Handle stop_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Handle service_refresh_{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    std::mutex mutex_;
    std::condition_variable cv_;
    using SaveJob = std::variant<ConfigEdit,PasswordEdit,PasswordSelection,RootEdits,BackupJob>;
    using Save = std::shared_ptr<const SaveJob>;
    struct TaskWindow { std::vector<std::string> cursors; uint64_t revision; };
    struct TaskPage { std::vector<std::string> cursors; std::string cursor; };
    using CliArgs = std::vector<std::wstring>;
    using Command = std::variant<Save, TaskFilter, PasswordFilter, TaskWindow, TaskPage, ContextMenuAction, UserPathAction, CliArgs>;
    std::deque<Command> commands_;
    struct SaveAck {
        Json error, result, rebases;
        std::vector<RootReceipt> roots;
        bool delta=false;
    };
    std::optional<SaveAck> pending_ack_;
    Json pending_ = Json::object();
    bool notified_ = false, stopping_ = false, choosing_directory_ = false, shown_ = false;
    bool task_range_pending_ = false;
    bool render_failed_ = false;
    void schedule_task_range();
    unsigned dirty_ = 15;
    std::atomic<bool> tasks_visible_{true};
    std::atomic<uint64_t> task_query_generation_{0};
    std::thread worker_, registry_, runtime_;
    struct ControlBinding {
        Application* owner;
        const std::string& id;
        std::string editor, type, text, original;
        Json options;
        int choice=-1;
        bool boolean=false, pending_removal=false;
        std::string mount_id() const;
        void unbind(UiPage page) const;
    };
    std::map<std::string,std::unique_ptr<ControlBinding>> controls_;
    void bind_controls(const Json& fields);
    void sync_toggles();
    void sync_tags(const std::string& id = {});
    void rebuild_theme(const std::string& language);
    void navigate(const std::string& tab);
    void work();
    void request_stop();
    void publish(Json patch,std::optional<SaveAck> ack={});
    void changed(unsigned flags);
    void dispatch();
    void handle_command(const std::string& op, Json& payload);
    void apply_pending();
    void reveal();
    // UI-thread queue: one write in flight, latest completed edit per key.
    std::deque<SaveJob> saves_;
    Save active_save_;
    std::unique_ptr<DatePopup> date_popup_;
    std::unique_ptr<FindController> find_;
    UINT_PTR date_generation_ = 0;
    void finish_date_popup(UINT_PTR generation);
    bool field_pending(const std::string& id) const;
    void save_field(const std::string& id, Json draft, const std::string& type, bool datetime_range = false);
    void queue_save(SaveJob job);
    void start_save(bool refresh_fields);
    void acknowledge_save(SaveAck& ack);
    Json localized_error(const std::exception& error) const;
    void save_error(const std::string& key, const Json& message);
    void action_error(const Json& message);
    void refresh_error_texts();
    static LRESULT CALLBACK subclass(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
public:
    explicit Application(Options options);
    ~Application();
    void open();
    int run();
    UiPage page() const { return page_; }
    UiWindow window() const { return window_; }
};
Options parse_options(const std::vector<std::wstring>& args);
}
