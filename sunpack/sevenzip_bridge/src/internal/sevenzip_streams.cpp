#include "sevenzip_streams.hpp"

namespace sunpack::sevenzip
{

    CMyComPtr<IInStream> open_archive_stream(
        std::reference_wrapper<const std::wstring> archive_path,
        std::reference_wrapper<const std::vector<std::wstring>> part_paths,
        ExtractInputTrace *trace, InputPrefetchConfig prefetch_config,
        std::reference_wrapper<const std::vector<ExtractInputRange>> input_ranges,
        VolumeReadUncertainty *probe_reads, ArchiveOpenMode mode)
    {
        const auto opened_stream = [](auto *stream) {
            CMyComPtr<IInStream> owner(stream);
            if (!stream->is_open()) owner.Release();
            return owner;
        };
        if (!input_ranges.get().empty())
        {
            return opened_stream(new MultiRangeInStream(input_ranges, trace, prefetch_config, probe_reads, mode));
        }
        // Ordinal byte splits share one stream. A named-volume handler opens
        // each following volume through its callback.
        const auto &parts = part_paths.get();
        if (mode == ArchiveOpenMode::NativeVolumes && parts.size() > 1)
        {
            return opened_stream(new MultiRangeInStream(part_paths, trace, prefetch_config));
        }
        const auto &single_path = parts.empty() ? archive_path.get() : parts.front();
        return opened_stream(new FileInStream(single_path, trace, prefetch_config));
    }

} // namespace sunpack::sevenzip
