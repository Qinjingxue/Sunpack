#pragma once
#include "platform.hpp"
#include <nlohmann/json.hpp>
#include <array>
#include <exception>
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
struct ConfigSnapshot { Json fields; std::string language; };
ConfigSnapshot config_snapshot(const std::string& text);
Json password_document(std::string_view text);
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
struct RootSettings {
    std::string output;
    bool deep=false, recursive=false, enabled=true;
    bool operator==(const RootSettings& rhs) const {
        return output==rhs.output && deep==rhs.deep && recursive==rhs.recursive && enabled==rhs.enabled;
    }
};
struct WatchRoot { fs::path input; RootSettings settings; bool initial_scanned=false; };
using WatchRoots = std::vector<WatchRoot>;
WatchRoots parse_roots(std::string_view text, const fs::path& base, std::string* comments = nullptr);
WatchRoots read_roots(const fs::path& path, std::string* comments = nullptr, const fs::path& base = {});
struct ConfigEdit {
    std::string pointer, original, type;
    Json value, range;
};
struct PasswordEdit {
    std::string value, scope;
    Json original;
    bool enabled=true, batch=false, remove=false;
    std::string id;
};
struct PasswordSelection {
    std::string scope;
    Json::array_t originals;
};
struct RootDraft { std::string input; RootSettings settings; };
struct RootEdit {
    RootDraft value;
    std::optional<RootDraft> expected;
    bool remove=false;
    std::string id;
};
using RootEdits = std::vector<RootEdit>;
struct RootReceipt { std::string input, identity; bool cleared_scope=false; };
// The UI owns the immutable input rows until it consumes the save receipt.
struct RecordHash { size_t operator()(const Json* row) const { return std::hash<Json>{}(*row); } };
struct RecordEqual { bool operator()(const Json* a,const Json* b) const { return *a==*b; } };
// Reuse the validated document and exact file contents after a successful write.
struct PasswordSaveSnapshot { Json document; std::string file_text; Json record, rebases; bool delta_base_matches = false; };
struct BackupJob {
    fs::path archive;
    bool restore, config=false, passwords=false;
};
struct RestoreSnapshot {
    ConfigSnapshot config;
    std::string config_text;
    PasswordSaveSnapshot passwords;
};
RestoreSnapshot run_backup(const fs::path& directory,const BackupJob& job);
std::string save_setting(const fs::path& directory,const ConfigEdit& edit);
PasswordSaveSnapshot save_password(const fs::path& directory,const PasswordEdit& edit,std::string_view baseline = {});
PasswordSaveSnapshot delete_passwords(const fs::path& directory,const PasswordSelection& selection);
struct RootSaveSnapshot {
    WatchRoots roots;
    std::string file_text;
    std::vector<RootReceipt> receipts;
    PasswordSaveSnapshot passwords;
};
RootSaveSnapshot save_roots(const fs::path& directory,const RootEdits& edits,const fs::path& root_base = {});
struct TaskFilter {
    std::string query, root, status;
};
struct PasswordFilter {
    std::string query, scope = "@all";
};

class EventLog {
    fs::path path_;
public:
    struct Run {
        std::string name;
        int64_t first, last;
        uint64_t head, count;
        bool unordered;
    };
    struct Manifest {
        uint64_t revision;
        std::vector<Run> runs;
        std::optional<Run> live;
    };
    std::optional<Manifest> manifest;
    std::function<bool()> cancelled;
    Json query(const WatchRoots& roots, const TaskFilter& view, const std::string& language = "zh",
               std::string_view cursor = {}) const;
    void set_path(const fs::path& path);
    bool refresh();
    bool has_cursor(std::string_view text) const;
    const fs::path& path() const { return path_; }
};
// Resolve only on activation so removed/moved output directories fall back then.
fs::path task_directory(const Json& row);
Json password_rows(const Json& passwords, const PasswordFilter& view);
Json config_fields(const Json& config, const std::string& source, const std::string& language = "zh");
Json directory_rows(const WatchRoots& roots);
}
