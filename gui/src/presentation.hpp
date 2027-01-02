#pragma once
#include "model.hpp"
#include <string_view>

namespace spg {
std::string gui_language(const Json& config);
std::string startup_language(const fs::path& data_dir);
const wchar_t* gui_text_locale(std::string_view language);
std::string tr(std::string_view key, std::string_view language);
// Keep native error information until a message is rendered. Only errors the
// page can retranslate on a language change need to expose their source.
struct InvalidJson : std::runtime_error {
    size_t byte;
    explicit InvalidJson(size_t byte):std::runtime_error("invalidJson"),byte(byte) {}
};
struct Diagnostic {
    enum Kind { Key, Windows, JsonByte, Cli, CliEncoding } kind = Key;
    std::string source;
    uint64_t code = 0;
    static Diagnostic from(const std::exception& error);
    bool operator==(const Diagnostic& other) const { return kind==other.kind && source==other.source && code==other.code; }
    std::string translate(const std::string& language) const;
    Json display(const std::string& language) const;
};
struct StartupFailure : std::runtime_error {
    Diagnostic detail;
    StartupFailure(const char* stage,Diagnostic detail):std::runtime_error(stage),detail(std::move(detail)) {}
};
std::string translated_error(const std::exception& error, const std::string& language);
Json interface_texts(const std::string& language);
Json context_menu_scopes(const std::string& language);
Json describe_setting(const std::string& pointer, const std::string& module,
    const std::string& language);
void validate_setting(const std::string& pointer, const Json& value, const std::string& module = {});
}
