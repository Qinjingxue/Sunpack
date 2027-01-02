#include "platform.hpp"
#include "presentation.hpp"

namespace spg {
namespace {
constexpr wchar_t classes[] = L"Software\\Classes\\";
constexpr wchar_t preference[] = L"ContextMenu";
enum Scope { Folder, Background, File };
struct Menu {
    Scope scope;
    const char* title;
    const wchar_t* parent;
    const wchar_t* verbs;
    const wchar_t* target;
};
// A drive or UNC root can end in a backslash. Appending \. keeps that
// backslash away from the closing quote after Explorer expands the token.
constexpr Menu menus[] = {
    {File, "contextMenuFile", L"*\\shell\\SunPack", L"SunPack.FileContextMenu", L"%1"},
    {Folder, "contextMenuFolder", L"Directory\\shell\\SunPack", L"SunPack.FolderContextMenu", L"%1\\."},
    {Background, "contextMenuBackground", L"Directory\\Background\\shell\\SunPack", L"SunPack.BackgroundContextMenu", L"%V\\."},
};

// Bit 0 is the master switch. Each scope then has one byte of independent
// selections, retained even when no Explorer keys are published.
struct Verb {
    DWORD flag;
    const wchar_t* name;
    const char* labels[3];
    const wchar_t* suffix;
    const wchar_t* file_suffix = nullptr;
    const wchar_t* watch = nullptr;
    constexpr DWORD bit(Scope scope) const { return flag << (1 + 8 * scope); }
};
constexpr Verb verbs[] = {
    {1, L"DirectExtract", {"shellExtractFolder","shellExtractBackground","shellExtractFile"}, L" -pa", L" -d -pa"},
    {2, L"PromptPassword", {"shellPromptFolder","shellPromptBackground","shellPromptFile"}, L" -a -pa", L" -a -d -pa"},
    {4, L"RecursiveExtract", {"shellRecursiveFolder","shellRecursiveBackground"}, L" -R -pa"},
    {8, L"WatchFolder", {"shellWatchFolder","shellWatchFolder"}, L"", nullptr, L"add "},
    {16, L"WatchFolderRecursive", {"shellWatchRecursive","shellWatchRecursive"}, L" -R", nullptr, L"add "},
    {32, L"UnwatchFolder", {"shellUnwatchFolder","shellUnwatchFolder"}, L"", nullptr, L"remove "},
};
constexpr DWORD scope_mask(Scope scope) {
    DWORD mask = 0;
    for (const auto& verb : verbs) if (verb.labels[scope]) mask |= verb.bit(scope);
    return mask;
}
constexpr DWORD all_items = scope_mask(Folder) | scope_mask(Background) | scope_mask(File);

bool missing(LSTATUS result) {
    return result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND;
}

void check_registry(LSTATUS result, const char* operation) {
    if (result != ERROR_SUCCESS) {
        SetLastError(result);
        win_error(operation);
    }
}

struct MenuKey {
    HKEY handle{};
    MenuKey(HKEY parent, const std::wstring& path) {
        check_registry(RegCreateKeyExW(parent, path.c_str(), 0, nullptr, 0,
            KEY_SET_VALUE | KEY_CREATE_SUB_KEY, nullptr, &handle, nullptr), "opChangeContextMenu");
    }
    ~MenuKey() { RegCloseKey(handle); }
    MenuKey(const MenuKey&) = delete;

    void set(const wchar_t* name, const std::wstring& value) const {
        check_registry(RegSetValueExW(handle, name, 0, REG_SZ,
            reinterpret_cast<const BYTE*>(value.c_str()), DWORD((value.size() + 1) * sizeof(wchar_t))),
            "opChangeContextMenu");
    }
    void label(const std::wstring& text, const std::wstring& icon) const {
        set(nullptr, text);
        set(L"MUIVerb", text);
        set(L"Icon", icon);
    }
};

void delete_menu_tree(const std::wstring& path) {
    const auto result = RegDeleteTreeW(HKEY_CURRENT_USER, (std::wstring(classes) + path).c_str());
    if (!missing(result)) check_registry(result, "opChangeContextMenu");
}

void publish(const CliCommand& cli, const std::string& language, DWORD state, DWORD update) {
    const DWORD selected = state & ContextMenuMaster ? state & all_items : 0;
    std::wstring icon, extract, watch;
    if (selected & update) {
        std::error_code error;
        if (!fs::is_regular_file(cli.executable, error)) throw std::runtime_error("cliMissing");
        const auto icon_path = cli.app_root / L"sunpack.ico";
        icon = (fs::is_regular_file(icon_path, error) ? icon_path : cli.executable).wstring();
        const auto launcher = quote_arg(cli.executable.wstring());
        extract = launcher + L" extract ";
        watch = quote_arg(executable_path().wstring()) + L" --cli " + launcher
            + L" --app-root " + quote_arg(cli.app_root.wstring()) + L" --shell-watch ";
    }
    for (const auto& menu : menus) {
        const DWORD mask = scope_mask(menu.scope);
        if (!(mask & update)) continue;
        if (!(mask & selected)) {
            delete_menu_tree(menu.parent);
            delete_menu_tree(menu.verbs);
            continue;
        }
        const auto shell = std::wstring(menu.verbs) + L"\\shell\\";
        const auto target = quote_arg(menu.target);
        const auto base = extract + target + (menu.scope == File ? L"" : L" -o " + target);
        for (const auto& verb : verbs) {
            const DWORD bit = verb.bit(menu.scope);
            if (!(bit & mask & update)) continue;
            if (!(bit & selected)) {
                delete_menu_tree(shell + verb.name);
                continue;
            }
            const auto command = verb.watch ? watch + verb.watch + target + verb.suffix
                : base + (menu.scope == File ? verb.file_suffix : verb.suffix);
            MenuKey key(HKEY_CURRENT_USER, std::wstring(classes) + shell + verb.name);
            MenuKey(key.handle, L"command").set(nullptr, command);
            key.label(wide(tr(verb.labels[menu.scope],language)), icon);
        }
        // Publish the parent only after its commands exist.
        if (selected & mask & update) {
            MenuKey parent(HKEY_CURRENT_USER, std::wstring(classes) + menu.parent);
            parent.set(L"ExtendedSubCommandsKey", menu.verbs);
            parent.label(L"sunpack", icon);
        }
    }
}
}

Json context_menu_scopes(const std::string& language) {
    Json scopes = Json::array();
    for (const auto& menu : menus) {
        auto items = Json::array();
        for (const auto& verb : verbs) if (const auto* label = verb.labels[menu.scope])
            items.push_back({{"bit",verb.bit(menu.scope)},{"id",utf8(verb.name)},{"label",tr(label,language)}});
        scopes.push_back({{"id",menu.title},{"title",tr(menu.title,language)},{"items",std::move(items)}});
    }
    return scopes;
}

DWORD context_menu_state() {
    DWORD state, bytes = sizeof(state);
    const auto result = RegGetValueW(HKEY_CURRENT_USER, GuiPreferencesKey, preference, RRF_RT_REG_DWORD,
        nullptr, &state, &bytes);
    if (missing(result)) return all_items;
    check_registry(result, "opReadContextMenu");
    return state & (ContextMenuMaster | all_items);
}

DWORD change_context_menu(const CliCommand& cli, ContextMenuEdit edit, const std::string& language) {
    MutexLock lock(L"Local\\SunPack.ContextMenu");
    const DWORD before = context_menu_state();
    const bool master = edit.bit == ContextMenuMaster;
    if (!master && (!(edit.bit & all_items) || (edit.bit & (edit.bit - 1))))
        throw std::runtime_error("guiArguments");
    DWORD state = before;
    if (edit.action == ContextMenuAction::Enable) state |= edit.bit;
    if (edit.action == ContextMenuAction::Disable) state &= ~edit.bit;
    // Explicit setup selection fills an empty menu. A normal upgrade uses
    // Enable to preserve even an intentionally empty set of selections.
    if (edit.action == ContextMenuAction::Install && (!(state & ContextMenuMaster) || !(state & all_items)))
        state = ContextMenuMaster | all_items;
    if (edit.action == ContextMenuAction::Refresh && !(state & ContextMenuMaster)) return state;
    const DWORD update = master ? all_items : (state & ContextMenuMaster ? edit.bit : 0);
    try {
        if (update) publish(cli, language, state, update);
        if (state != before) save_gui_preference(preference,state,"opChangeContextMenu");
    } catch (...) {
        if (update && state != before) {
            try { publish(cli, language, before, update); } catch (...) {}
        }
        throw;
    }
    return state;
}
}
