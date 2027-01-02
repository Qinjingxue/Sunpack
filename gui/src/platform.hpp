#pragma once
#include <windows.h>
#include <objbase.h>
#include <atomic>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>
#include <stdexcept>

namespace spg {
namespace fs = std::filesystem;
struct WinError : std::runtime_error {
    DWORD code;
    WinError(DWORD code, const std::string& message):std::runtime_error(message),code(code) {}
};
struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE h = INVALID_HANDLE_VALUE) : value(h) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, INVALID_HANDLE_VALUE)) {}
    operator HANDLE() const { return value; }
};
std::string utf8(const std::wstring& value);
std::wstring wide(std::string_view value);
[[noreturn]] void win_error(const char* operation);
constexpr size_t editable_file_limit = 16 * 1024 * 1024;
std::string read_file(const fs::path& path, size_t limit = editable_file_limit);
void atomic_write(const fs::path& path, const std::string& content);
std::wstring fold_path(std::wstring text);
std::wstring path_key(const fs::path& path);
bool is_under(const std::wstring& candidate, const std::wstring& root);
fs::path resolve_path(const fs::path& path, const fs::path& base = {});
std::wstring mutex_name(const fs::path& path, const std::wstring& prefix = L"SunPack.EditableFile");
struct MutexLock {
    Handle handle;
    explicit MutexLock(const std::wstring& name);
    ~MutexLock();
};
struct FileMutex : MutexLock {
    FileMutex(const fs::path& path, const std::wstring& prefix = L"SunPack.EditableFile")
        : MutexLock(mutex_name(path,prefix)) {}
};
// One outstanding overlapped request; cancellation joins before handles are closed.
class DirectoryWatcher {
    Handle stop_;
    std::atomic<bool> alive_{true};
    bool direct_ = false;
    std::thread thread_;
public:
    DirectoryWatcher(const fs::path& directory, std::function<unsigned(const fs::path&)> classify,
        std::function<void(unsigned)> notify);
    ~DirectoryWatcher();
    DirectoryWatcher(const DirectoryWatcher&) = delete;
    bool alive() const { return alive_; }
    bool direct() const { return direct_; }
};
bool startup_enabled();
enum class UserPathAction { Query, Add, Remove };
std::optional<bool> user_path(const fs::path& launcher,UserPathAction action);
// Per-user GUI preference, independent of the shared CLI/watch configuration.
inline constexpr wchar_t GuiPreferencesKey[] = L"Software\\SunPack\\GUI";
void save_gui_preference(const wchar_t* name, DWORD value, const char* operation);
enum class ThemeChoice : DWORD { System = 0, Light = 1, Dark = 2 };
ThemeChoice load_theme_choice() noexcept;
void save_theme_choice(ThemeChoice choice);
enum class PathDialog { Directory, SaveBackup, OpenBackup };
fs::path choose_path(HWND owner,PathDialog kind,const fs::path& initial = {});
std::wstring quote_arg(const std::wstring& arg);
struct CliCommand { fs::path executable, cwd; std::vector<std::wstring> prefix; fs::path app_root; };
enum class ContextMenuAction { Enable, Disable, Refresh, Install };
inline constexpr DWORD ContextMenuMaster = 1;
struct ContextMenuEdit {
    ContextMenuAction action;
    DWORD bit = ContextMenuMaster;
};
DWORD context_menu_state();
DWORD change_context_menu(const CliCommand& cli, ContextMenuEdit edit, const std::string& language);
// Read the captured subprocess output only when it fails.
struct CliResult { DWORD code; std::string output; };
CliResult run_cli(const CliCommand& cli, const std::vector<std::wstring>& args, HANDLE stop,const std::string* input=nullptr);
fs::path executable_path();
// Blocks on streamed runtime state; stop cancels I/O and joins the hidden client.
// The callback borrows the line for the duration of the call.
DWORD follow_watch_status(const CliCommand& cli,HANDLE stop,const std::function<void(std::string_view)>& received);
}
