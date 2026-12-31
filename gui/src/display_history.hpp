#pragma once
#include <array>
#include <cstdint>
#include <string_view>

namespace spg::display {
// Little-endian disk layout shared with io/display_store.rs.
constexpr int Format=2;
struct PathFilter {
    std::array<uint64_t,4> bits{};

    void add(std::wstring_view folded) {
        auto hash=[](uint64_t key) {
            auto h=key*0x9e3779b185ebca87ULL;
            return uint32_t(((h^(h>>32))*0xc2b2ae3d27d4eb4fULL)>>32);
        };
        uint64_t window=0,repeats=0;
        for(size_t i=0;i<folded.size();++i) {
            const auto ch=folded[i];
            repeats=i && uint16_t(window)==ch ? repeats+1 : 0;
            window=(window<<16)|ch;
            bits[0]|=ch<128 ? 1ULL<<((ch>=L'a' && ch<=L'z'?ch-32:ch)&63) : 1;
            if(ch>=128 || repeats) {
                auto h=hash((repeats<<16)|ch);
                for(size_t lane=0;lane<bits.size();++lane)
                    bits[lane]|=1ULL<<((h>>(lane*8))&63);
            }
            if(i>=1 && !repeats) bits[1]|=1ULL<<(hash(window&0xffffffff)&63);
            if(i>=2) bits[2]|=1ULL<<(hash(window&0xffffffffffffULL)&63);
            if(i>=3) bits[3]|=1ULL<<(hash(window)&63);
        }
    }
    bool includes(const PathFilter& query) const {
        uint64_t missing=0;
        for(size_t i=0;i<bits.size();++i) missing|=query.bits[i]&~bits[i];
        return !missing;
    }
};
struct Entry {
    int64_t time;
    uint64_t offset;
    uint32_t compressed,raw,kind,reserved;
    PathFilter paths;
};
static_assert(sizeof(Entry)==64);
}
