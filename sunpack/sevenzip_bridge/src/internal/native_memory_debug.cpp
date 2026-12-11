#include "native_memory.hpp"

namespace sunpack::sevenzip {

// Keep this default in its own object so the Job-aware worker can supply it.
std::int64_t NativeMemoryManager::debug_process_commit_headroom(std::int64_t windows_headroom) noexcept {
    return windows_headroom;
}

}
