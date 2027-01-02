#pragma once
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <tuple>
#include <vector>
#include "sevenzip_bridge/bridge.hpp"

namespace sunpack::sevenzip {
struct VolumeAttemptSlot {
    unsigned int number = 0;
    std::wstring name;
    std::size_t domain = 0;
};
struct VolumeSlotVariation {
    unsigned long long length = 0;
    bool variable = false, variable_length = false;
};
struct VolumeAttemptPlan {
    unsigned long long head_size_from_total = 0;
    unsigned long long minimum_size = 0;
    std::vector<ExtractInputRange> sources;
    std::vector<unsigned long long> tail_totals;
    std::vector<std::vector<std::size_t>> domains;
    std::vector<std::vector<VolumeAttemptSlot>> layouts;
    // Wire slot numbers are strictly increasing and bounded by INT_MAX.
    struct SlotBounds { unsigned int minimum = 0, maximum = 0; };
    std::vector<SlotBounds> slot_bounds;
    std::vector<std::size_t> layout_password_domains;
    std::vector<VolumeSlotVariation> variation;
    std::vector<unsigned long long> domain_capacity;
    struct LayoutPivot {
        std::size_t slot, source, layout;
        auto key() const { return std::pair{slot, source}; }
    };
    std::vector<LayoutPivot> layout_pivots;
    std::vector<std::size_t> pivot_slots;

    std::size_t minimum_slots_for(std::size_t layout) const {
        const auto minimum = slot_bounds[layout].minimum;
        return minimum ? minimum : layouts[layout].size();
    }
    std::size_t domain_for(std::size_t layout, std::size_t count, std::size_t ordinal) const {
        const auto& slots = layouts[layout];
        return slots[ordinal + 1 == count ? slots.size() - 1 : ordinal].domain;
    }

    void prepare_layout_pivots() {
        layout_pivots.clear();
        pivot_slots.clear();
        if (layouts.size() < 8) return;
        // Index one rare fixed choice per layout. Every length represented
        // by a family must contain the choice at the same ordinal.
        const auto fixed_prefix = [&](std::size_t layout) {
            const auto count = minimum_slots_for(layout);
            return count == layouts[layout].size() ? count : count - 1;
        };
        std::vector<std::size_t> references(sources.size());
        for (std::size_t layout = 0; layout < layouts.size(); ++layout)
            for (std::size_t slot = 0; slot < fixed_prefix(layout); ++slot) {
                const auto& choices = domains[layouts[layout][slot].domain];
                if (choices.size() == 1) ++references[choices.front()];
            }
        layout_pivots.reserve(layouts.size());
        std::vector<bool> indexed(variation.size());
        for (std::size_t layout = 0; layout < layouts.size(); ++layout) {
            LayoutPivot best{SIZE_MAX, 0, layout};
            auto frequency = layouts.size();
            for (std::size_t slot = 0; slot < fixed_prefix(layout); ++slot) {
                const auto& choices = domains[layouts[layout][slot].domain];
                if (choices.size() == 1 && references[choices.front()] < frequency) {
                    frequency = references[choices.front()];
                    best = {slot, choices.front(), layout};
                }
            }
            layout_pivots.push_back(best);
            if (best.slot != SIZE_MAX && !indexed[best.slot]) {
                indexed[best.slot] = true;
                pivot_slots.push_back(best.slot);
            }
        }
        if (pivot_slots.empty()) { std::vector<LayoutPivot>().swap(layout_pivots); return; }
        std::sort(layout_pivots.begin(), layout_pivots.end(), [](const auto& a, const auto& b) {
            return std::tie(a.slot, a.source, a.layout) < std::tie(b.slot, b.source, b.layout);
        });
        std::sort(pivot_slots.begin(), pivot_slots.end());
        // Membership in layouts without a discriminating choice is checked
        // at the tail of the same index.
        if (layout_pivots.back().slot == SIZE_MAX) pivot_slots.push_back(SIZE_MAX);
    }

    // The plan is immutable after parsing. Summarize domains once, then merge
    // by ordinal AND slot number across layouts (paths alone lose slice identity).
    void prepare() {
        // Injectivity forbids using a source twice. Even counting unused or
        // overlapping ranges is a safe upper bound; unknown ends suffice.
        auto needed = minimum_size;
        for (const auto& source : sources) {
            if (!needed) break;
            needed = source.has_end ? needed - (std::min)(needed, source.end - source.start) : 0;
        }
        // Overlapping domains can each meet their own demand but together
        // have too few distinct sources. Count them during the byte-capacity
        // scan. Shorter prefixes can only remove choices from this union.
        slot_bounds.resize(layouts.size());
        {
            std::vector<std::size_t> seen_source(needed ? 0 : sources.size()), seen_domain(needed ? 0 : domains.size());
            for (std::size_t l = 0; l < layouts.size(); ++l) {
                slot_bounds[l].maximum = 0;
                if (needed || sources.size() < minimum_slots_for(l)) continue;
                const auto maximum = layouts[l].size();
                std::size_t reachable = 0;
                auto missing = minimum_size;
                for (const auto& slot : layouts[l]) {
                    if (!missing && reachable >= maximum) break;
                    if (seen_domain[slot.domain] == l + 1) continue;
                    seen_domain[slot.domain] = l + 1;
                    for (auto source : domains[slot.domain]) {
                        if (seen_source[source] == l + 1) continue;
                        seen_source[source] = l + 1;
                        ++reachable;
                        if (missing) {
                            const auto& range = sources[source];
                            missing = range.has_end ? missing - (std::min)(missing, range.end - range.start) : 0;
                        }
                        if (!missing && reachable >= maximum) break;
                    }
                }
                if (!missing && reachable >= minimum_slots_for(l))
                    slot_bounds[l].maximum = static_cast<unsigned int>((std::min)(reachable, maximum));
            }
        }
        std::vector<VolumeSlotVariation> summaries;
        summaries.reserve(domains.size());
        domain_capacity.clear();
        if (minimum_size) domain_capacity.reserve(domains.size());
        for (const auto& choices : domains) {
            VolumeSlotVariation info;
            const auto& first = sources[choices.front()];
            info.length = first.has_end ? first.end - first.start : 0;
            info.variable = choices.size() != 1;
            unsigned long long capacity = 0;
            for (auto choice : choices) {
                const auto& range = sources[choice];
                info.variable_length |= !range.has_end || range.end - range.start != info.length;
                capacity = (std::max)(capacity, range.has_end
                    ? (std::min)(minimum_size, range.end - range.start) : minimum_size);
            }
            if (minimum_size) domain_capacity.push_back(capacity);
            summaries.push_back(info);
        }
        const auto [shortest, longest] = std::minmax_element(layouts.begin(), layouts.end(),
            [](const auto& a, const auto& b) { return a.size() < b.size(); });
        variation.clear();
        if (longest == layouts.end()) { prepare_layout_pivots(); return; }
        variation.reserve(longest->size());
        for (const auto& slot : *longest) variation.push_back(summaries[slot.domain]);
        for (const auto& slots : layouts) {
            if (&slots == &*longest) continue;
            for (std::size_t i = 0; i < slots.size(); ++i) {
                const auto& reference = (*longest)[i];
                const auto& info = summaries[slots[i].domain];
                auto& merged = variation[i];
                const bool different_slot = reference.number != slots[i].number;
                merged.variable |= info.variable || different_slot ||
                    domains[reference.domain].front() != domains[slots[i].domain].front();
                merged.variable_length |= info.variable_length || different_slot || merged.length != info.length;
            }
        }
        auto variable_from = shortest->size();
        for (std::size_t l = 0; l < layouts.size(); ++l) {
            const auto minimum = minimum_slots_for(l);
            if (minimum < layouts[l].size()) variable_from = (std::min)(variable_from, minimum - 1);
        }
        for (std::size_t i = variable_from; i < variation.size(); ++i) {
            variation[i].variable = variation[i].variable_length = true;
        }
        if (!variation.empty() && (head_size_from_total || !tail_totals.empty()))
            variation.front().variable = variation.front().variable_length = true;
        prepare_layout_pivots();
    }
};

// Iterative DFS keeps only one injective composition. No product, attempt
// limit, recursion stack or archive/decoder object survives a retry.
struct VolumeAttemptCursor {
    std::size_t layout = 0, slot_count = 0, depth = 0;
    std::vector<std::size_t> digits, selected;
    struct SourceState {
        unsigned char used : 1;
        unsigned char fixed : 1;
        unsigned char references : 2;
    };
    std::vector<SourceState> sources;
    std::vector<unsigned long long> remaining, suffix_capacity;
    std::vector<std::size_t> domain_remaining, shared_domains;
    // A stopped search retains its exact DFS depth. The worker requests the
    // next composition separately from replaying an already yielded candidate.
    bool started = false, discard_pending = false, needs_next = true, searching = false;
#ifdef SUP7Z_DEBUG
    std::size_t attempts = 0;
    std::size_t previous_layout_checks = 0;
#endif
    void reserve(const VolumeAttemptPlan& plan) {
        std::size_t maximum = 0;
        for (auto bounds : plan.slot_bounds) maximum = std::max<std::size_t>(maximum, bounds.maximum);
        if (!maximum) return;
        digits.reserve(maximum); selected.reserve(maximum);
        if (plan.minimum_size) { remaining.reserve(maximum + 1); suffix_capacity.reserve(maximum + 1); }
        sources.assign(plan.sources.size(), {});
        // Selecting a source unique to its domain cannot reduce any other
        // domain's supply. Saturate at two; duplicates are conservative.
        if (plan.domains.size() > 1) {
            for (const auto& domain : plan.domains) for (auto source : domain) {
                auto& state = sources[source];
                if (state.references < 2) ++state.references;
            }
        }
        domain_remaining.resize(plan.domains.size());
    }
    // Necessary injectivity condition for each repeated domain, not a general
    // matching solver. Count only until enough unused choices are found.
    bool shared_domains_fit(const VolumeAttemptPlan& plan, std::size_t depth, std::size_t selected_domain) const {
        for (auto domain : shared_domains) {
            // Consuming a source in the slot's own domain also satisfies one
            // of its demands; only the other domains can lose capacity.
            if (domain == selected_domain) continue;
            auto needed = domain_remaining[domain];
            const auto& choices = plan.domains[domain];
            if (!needed) continue;
            if (needed > choices.size()) return false;
            // At most depth choices can have been consumed by the prefix.
            if (depth <= choices.size() - needed) continue;
            for (auto source : choices)
                if (!sources[source].used && !sources[source].fixed && --needed == 0) break;
            if (needed) return false;
        }
        return true;
    }
    void unselect(const VolumeAttemptPlan& plan, std::size_t depth) {
        sources[selected[depth]].used = false;
        ++domain_remaining[plan.domain_for(layout, slot_count, depth)];
    }
    void skip_suffix(const VolumeAttemptPlan& plan, std::size_t last_read_slot) {
        // The yielded prefix through this slot has already been rejected.
        while (depth > last_read_slot) unselect(plan, --depth);
        ++digits[depth];
        searching = true;
    }
    void clear_selection() {
        for (auto source : selected) if (source < sources.size()) {
            sources[source].used = false;
            sources[source].fixed = false;
        }
        searching = false;
        digits.clear();
        selected.clear();
    }
    void skip_layout() {
        ++layout;
        slot_count = 0;
        clear_selection();
    }
    void advance(const VolumeAttemptPlan& plan) {
        if (slot_count > plan.minimum_slots_for(layout)) --slot_count;
        else { ++layout; slot_count = 0; }
        clear_selection();
    }
    bool duplicate(const VolumeAttemptPlan& plan) {
        const auto& slots = plan.layouts[layout];
        const auto matches = [&](std::size_t old) {
#ifdef SUP7Z_DEBUG
            ++previous_layout_checks;
#endif
            if (!plan.layout_password_domains.empty() &&
                plan.layout_password_domains[old] != plan.layout_password_domains[layout]) return false;
            const auto& previous = plan.layouts[old];
            if (slot_count > plan.slot_bounds[old].maximum || slot_count < plan.minimum_slots_for(old)) return false;
            for (std::size_t i = 0; i < slot_count; ++i) {
                if (previous[i].number != slots[i].number || previous[i].name != slots[i].name) return false;
                const auto older_domain = plan.domain_for(old, slot_count, i);
                if (older_domain == plan.domain_for(layout, slot_count, i)) continue;
                const auto& choices = plan.domains[older_domain];
                if (std::find(choices.begin(), choices.end(), selected[i]) == choices.end()) return false;
            }
            return true;
        };
        if (plan.layout_pivots.empty()) {
            for (std::size_t old = 0; old < layout; ++old) if (matches(old)) return true;
            return false;
        }
        for (const auto slot : plan.pivot_slots) {
            if (slot >= slot_count && slot != SIZE_MAX) continue;
            const auto key = std::pair{slot, slot == SIZE_MAX ? 0 : selected[slot]};
            auto found = std::lower_bound(plan.layout_pivots.begin(), plan.layout_pivots.end(), key,
                [](const auto& pivot, const auto& key) { return pivot.key() < key; });
            for (; found != plan.layout_pivots.end() && found->key() == key && found->layout < layout; ++found)
                if (matches(found->layout)) return true;
        }
        return false;
    }
    bool next(const VolumeAttemptPlan& plan, const std::atomic<bool>* cancel = nullptr) {
        while (layout < plan.layouts.size()) {
            if (cancel && cancel->load(std::memory_order_relaxed)) return false;
            if (!plan.slot_bounds[layout].maximum) { skip_layout(); continue; }
            if (!slot_count) slot_count = plan.slot_bounds[layout].maximum;
            if (digits.empty()) {
                depth = 0;
                // The last slot of a shortened prefix uses the family's tail.
                for (std::size_t i = 0; i < slot_count; ++i)
                    domain_remaining[plan.domain_for(layout, slot_count, i)] = 0;
                shared_domains.clear();
                for (std::size_t i = 0; i < slot_count; ++i) {
                    const auto domain = plan.domain_for(layout, slot_count, i);
                    if (++domain_remaining[domain] == 2) shared_domains.push_back(domain);
                }
                if (plan.minimum_size) {
                    suffix_capacity.assign(slot_count + 1, 0);
                    for (std::size_t i = slot_count; i-- > 0;)
                        suffix_capacity[i] = suffix_capacity[i + 1] + (std::min)(
                            plan.minimum_size - suffix_capacity[i + 1], plan.domain_capacity[plan.domain_for(layout, slot_count, i)]);
                    // Even the largest independent choices cannot supply the
                    // declared bytes. Discard the whole subtree without I/O.
                    if (suffix_capacity[0] < plan.minimum_size) { advance(plan); continue; }
                    remaining.assign(slot_count + 1, 0);
                    remaining[0] = plan.minimum_size;
                }
                selected.assign(slot_count, plan.sources.size());
                // Publish initialization last: an allocation failure must not
                // leave a partial search looking like a yielded composition.
                digits.assign(slot_count, 0);
                // A singleton owns its source even when it is the final slot.
                // Otherwise borrowing that tail for an early unnamed part can
                // exhaust every permutation of the middle before backtracking.
                std::size_t fixed = 0;
                bool conflict = false;
                for (std::size_t i = 0; i < slot_count; ++i) {
                    const auto& choices = plan.domains[plan.domain_for(layout, slot_count, i)];
                    if (choices.size() != 1) continue;
                    const auto source = selected[i] = choices.front();
                    if (sources[source].fixed) { conflict = true; break; }
                    sources[source].fixed = true;
                    ++fixed;
                }
                if (conflict || !shared_domains_fit(plan, fixed, plan.domains.size())) { advance(plan); continue; }
            } else if (!searching) {
                depth = slot_count - 1;
                unselect(plan, depth);
                ++digits[depth];
            }
            searching = true;
            // Consecutive slots often draw from one pool of unnamed parts.
            // While descending, skip only the leading choices known to be
            // used. A choice rejected for size or feasibility can be valid
            // deeper in the search and must remain available.
            std::size_t used_prefix = 0;
            for (;;) {
                if (cancel && cancel->load(std::memory_order_relaxed)) return false;
                const auto domain = plan.domain_for(layout, slot_count, depth);
                const auto& choices = plan.domains[domain];
                if (digits[depth] == choices.size()) {
                    digits[depth] = 0;
                    if (depth == 0) break;
                    --depth;
                    unselect(plan, depth);
                    used_prefix = 0;
                    ++digits[depth];
                    continue;
                }
                const auto source = choices[digits[depth]];
                if (sources[source].used || (sources[source].fixed && choices.size() != 1)) {
                    if (digits[depth] == used_prefix) ++used_prefix;
                    ++digits[depth]; continue;
                }
                if (plan.minimum_size) {
                    const auto& range = plan.sources[source];
                    remaining[depth + 1] = range.has_end
                        ? remaining[depth] - (std::min)(remaining[depth], range.end - range.start) : 0;
                    if (remaining[depth + 1] > suffix_capacity[depth + 1]) {
                        ++digits[depth]; continue;
                    }
                }
                selected[depth] = source;
                sources[source].used = true;
                --domain_remaining[domain];
                if (sources[source].references > 1 && !shared_domains_fit(plan, depth + 1, domain)) {
                    unselect(plan, depth); ++digits[depth]; continue;
                }
                if (++depth != slot_count) {
                    if (plan.domain_for(layout, slot_count, depth) != domain) used_prefix = 0;
                    else if (digits[depth - 1] == used_prefix) ++used_prefix;
                    digits[depth] = used_prefix;
                    continue;
                }
                // Overlapping evidence tiers can denote the same composition.
                // Membership in an earlier layout avoids an ever-growing seen set.
                if (!layout || !duplicate(plan)) {
#ifdef SUP7Z_DEBUG
                    ++attempts;
#endif
                    searching = needs_next = false;
                    return true;
                }
                --depth; unselect(plan, depth); ++digits[depth];
            }
            advance(plan);
        }
        return false;
    }
};
}
