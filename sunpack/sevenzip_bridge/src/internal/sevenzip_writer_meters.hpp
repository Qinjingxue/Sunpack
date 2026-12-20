#pragma once

#include "sevenzip_sdk.hpp"

#include <chrono>
#include <cstddef>

namespace sunpack::sevenzip
{
    struct AsyncWriterConfig
    {
        std::size_t buffer_count = 64;
        bool write_through = false;
        std::chrono::milliseconds idle_timeout{20000};

        static constexpr std::size_t kThreadsPerVolume = 4;
        static constexpr std::size_t kQueueLimit = 4096;
#ifdef SUP7Z_DEBUG
        std::size_t threads_per_volume = kThreadsPerVolume;
        std::size_t queue_limit = kQueueLimit;
        bool buffered_output = false;
#endif
    };

    AsyncWriterConfig configured_async_writer_config() noexcept;

}
