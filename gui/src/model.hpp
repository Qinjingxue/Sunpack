#pragma once
#include "platform.hpp"
#include <nlohmann/json.hpp>
#include <array>
#include <optional>
#include <string_view>
#include <memory>
#include <unordered_map>
#include <unordered_set>

namespace spg {
using Json = nlohmann::ordered_json;
std::wstring fold_search(const std::string& text);
std::string task_time(double timestamp);
// Empty means the query cannot occur in the displayed local timestamp.
std::string task_time_query(const std::wstring& query);
Json parse_json(std::string_view text);
Json read_json(const fs::path& path);
void validate_passwords(const Json& document);
std::string read_password_file(const fs::path& path);
class PasswordHistorySpans {
    struct Span { size_t start=0,length=0; };
    std::optional<std::array<Span,2>> fields_;
    void index(const std::string& text);
public:
    void select(const std::string& text, const std::string& scope, Json& document);
    bool refresh(const std::string& previous, const std::string& text, const std::string& scope, Json& document);
};
const char* password_history_key(std::string_view scope);
bool password_matches_scope(const Json& record, const std::string& scope);
struct WatchRoot { fs::path input; std::string output; bool deep = false; bool initial_scanned = false; bool recursive = false; bool enabled = true; };
using WatchRoots = std::vector<WatchRoot>;
WatchRoots parse_roots(std::string_view text, const fs::path& base, std::string* comments = nullptr);
WatchRoots read_roots(const fs::path& path, std::string* comments = nullptr, const fs::path& base = {});
// The saved document is already parsed while validating the write; return it
// to the GUI instead of immediately re-reading and re-projecting the file.
struct PasswordSaveSnapshot { Json document; std::string file_text; Json record, rebases; bool delta_base_matches = false; };
// Preflight every file under the existing locks, then replace each file once.
// A write failure reports completed sections so remaining drafts can be retried.
Json save_changes(const fs::path& directory, const Json& field, const Json& passwords,
    const Json& roots, PasswordSaveSnapshot* password_snapshot = nullptr, std::string_view password_baseline = {}, const fs::path& root_base = {});
class EventLog {
    fs::path path_;
public:
    Json manifest;
    std::function<bool()> cancelled;
    Json query(const WatchRoots& roots, const struct View& view, const std::string& language = "zh") const;
    void set_path(const fs::path& path);
    bool refresh();
    const fs::path& path() const { return path_; }
};
struct View {
    std::string task_query, task_root, task_status, password_query, password_scope = "@all";
    std::string task_cursor;
};
// Resolve only on activation so removed/moved output directories fall back then.
fs::path task_directory(const Json& row);
Json password_rows(const Json& passwords, const View& view);
Json config_fields(const Json& config, const std::string& source, const std::string& language = "zh");
Json directory_rows(const WatchRoots& roots);
}
