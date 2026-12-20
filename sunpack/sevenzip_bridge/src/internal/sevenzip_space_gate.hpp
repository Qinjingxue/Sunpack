#pragma once

#include "sevenzip_space_error.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sunpack::sevenzip
{
    // 卷级空间状态的唯一定义。
    enum class VolumeSpacePhase
    {
        Ready = 0,   // 正常
        Blocked = 1, // 有过一次确凿的空间失败，等待空间改善
        Probing = 2, // 已发放一个 probe 许可，等待真实 I/O 裁决
    };

    // 每次 wait 都传入当前 writer 的终态谓词；gate 不保存任何 writer 状态。
    // 谓词只能读 atomic：非 atomic 的 JobState 字段由 writer mutex_ 保护，而 wait() 不持
    // 那把锁，直接读它们是 data race / UB。
    using TerminalPredicate = std::function<bool()>;

    // Events snapshot the episode and its recipients under the gate lock.
    struct VolumeSpaceTransition
    {
        enum class Kind
        {
            Blocked, // space_blocked
            Resumed, // space_resumed
            Status,  // space_status
        };

        Kind kind = Kind::Blocked;
        std::uint64_t episode_id = 0;
#ifdef SUP7Z_DEBUG
        std::string volume_key;
        unsigned long win32_error = 0;
        std::uint64_t free_bytes = 0;
#endif
        unsigned long query_error = 0;
        std::vector<std::string> job_ids;
    };

    using VolumeSpaceChangeSink = std::function<void(const VolumeSpaceTransition &)>;

    // 把"卷身份"翻译成"可作为根目录访问的 Win32 路径"：
    //     \\?\Volume{GUID}   是身份键（map key、日志、去重）
    //     \\?\Volume{GUID}\  是同一信息的可查询形态
    //
    // 两者只差一个尾反斜杠，无尾反斜杠的查询会得到 ERROR_INVALID_FUNCTION。
    // 前缀比较必须大小写不敏感，Rust 侧传入的是全小写 \\?\volume{...}。
    // 返回空字符串表示"这个键不是路径"（synthetic key），此时由调用方改用
    // GetVolumePathNameW 从真实失败路径就地解析。
    inline std::wstring space_query_path(const std::string &key)
    {
        constexpr char prefix[] = R"(\\?\volume{)";
        if (_strnicmp(key.c_str(), prefix, sizeof(prefix) - 1) != 0) return {};
        std::wstring root;
        root.reserve(key.size() + 1);
        root.assign(key.begin(), key.end());
        if (root.back() != L'\\') root.push_back(L'\\');
        return root;
    }

    struct VolumeSpaceSample
    {
        std::wstring root;
        std::uint64_t episode;
        std::uint64_t available = 0;
        unsigned long error = ERROR_PATH_NOT_FOUND;

        void read() noexcept
        {
            ULARGE_INTEGER free{};
            if (root.empty()) error = ERROR_PATH_NOT_FOUND;
            else if (GetDiskFreeSpaceExW(root.c_str(), &free, nullptr, nullptr)) error = ERROR_SUCCESS;
            else error = GetLastError();
            available = error == ERROR_SUCCESS ? free.QuadPart : 0;
        }
    };

    class VolumeSpaceGate;
    using VolumeSpaceGatePtr = std::shared_ptr<VolumeSpaceGate>;

    // A weak subscription: a retired facility can disable its port without
    // extending either the writer or the volume's lifetime.
    struct SpaceWakeTarget
    {
        virtual ~SpaceWakeTarget() = default;
        virtual void wake() noexcept = 0;
    };

    // probe 许可的 RAII 结算句柄：
    //     report_success()           真实成功           → Probing -> Ready
    //     report_space_failure(...)  仍然空间不足        → Probing -> Blocked
    //     report_inconclusive()      非空间错误/无法判定  → 交还当前 probe 许可
    //     析构时未结算                等同 report_inconclusive()
    //
    // 非空间错误（ERROR_ACCESS_DENIED / FILE_EXISTS / PATH_NOT_FOUND / sharing violation）
    // 不能证明卷已恢复可写，绝不能当成功结算。
    // 析构兜底：一次真实尝试有多条返回路径，漏结算会让该卷永久停在 Probing。
    class ProbeLease final
    {
    public:
        ProbeLease() = default;

        ProbeLease(ProbeLease &&) noexcept = default;

        ProbeLease &operator=(ProbeLease &&other) noexcept
        {
            if (this != &other)
            {
                report_inconclusive();
                gate_ = std::move(other.gate_);
                token_ = other.token_;
            }
            return *this;
        }

        ProbeLease(const ProbeLease &) = delete;
        ProbeLease &operator=(const ProbeLease &) = delete;

        // 未结算 → 等同 report_inconclusive()（交还许可，绝不 Ready）
        ~ProbeLease() { report_inconclusive(); }

        void report_success() noexcept;
        void report_space_failure(unsigned long win32_error, const std::wstring &failed_path) noexcept;
        void report_inconclusive() noexcept;

        // 尚未结算的有效许可。
        bool valid() const noexcept { return gate_ != nullptr; }

    private:
        friend class VolumeSpaceGate;

        ProbeLease(std::shared_ptr<VolumeSpaceGate> gate, std::uint64_t token) noexcept
            : gate_(std::move(gate)), token_(token) {}

        std::shared_ptr<VolumeSpaceGate> gate_;
        std::uint64_t token_ = 0;
    };

    // 卷级空间 gate：Ready/Blocked/Probing + episode + probe 许可 + query root。
    //
    // A volume outlives the writer using it. Only weak references to IOCP
    // wake targets and monitor callbacks may cross a writer's lifetime.
    class VolumeSpaceGate final : public std::enable_shared_from_this<VolumeSpaceGate>
    {
    public:
        using ChangeSink = VolumeSpaceChangeSink;

        // The registry indexes this immutable string by string_view.
        const std::string key;
        // Only the maintenance thread reads and writes this flag.
        bool space_sample_pending = false;

        VolumeSpaceGate(const std::string &volume_key, ChangeSink sink)
            : key(volume_key), query_root_(space_query_path(key)), sink_(std::move(sink)) {}

#ifdef SUP7Z_DEBUG
        VolumeSpaceGate(const std::string &volume_key, std::wstring query_root, ChangeSink sink)
            : key(volume_key), query_root_(std::move(query_root)), sink_(std::move(sink)) {}
#endif

        // 由 job 的 volume lease scope 调用（不是 make_job / finish_job）：根输出目录创建
        // 是最常见的满盘入口，那时它还没发生，space_blocked 会发给 0 个 job。
        //
        // set 语义：空 job_id 或已存在的 id → 不注册、返回 false、绝不产生第二条事件；
        //           注册时若卷非 Ready → 立即给该 job 补发一条 space_blocked。
        // The registration owns the ID's lifetime until unregistration.
        bool register_job(std::string_view job_id);
        void unregister_job(std::string_view job_id) noexcept;

        // failed_path：引致失败的实际路径；synthetic 卷首次用它就地解析查询根，必须传。
        //
        // 按当前 phase 分派：
        //     Ready   → 开启新 episode（episode_id++、发 space_blocked）
        //     Blocked → 只更新失败证据（不改 phase、不发事件）
        //     Probing → 只更新失败证据，绝不夺走现有 probe ownership
        // 返回 true 表示本次调用开启了新 episode。
        bool report_space_failure(unsigned long win32_error,
                                  const std::wstring &failed_path) noexcept;

        struct WaitResult
        {
            enum class Kind
            {
                Ready,    // 可以正常重试一次（未持有许可，无需结算）
                Probe,    // 持有 probe 许可，必须结算（lease 有效）
                Pending,  // IOCP request stays queued; no thread waits
                Terminal, // job 取消 / writer draining → 放弃并走既有失败路径
            } kind = Kind::Ready;
            ProbeLease lease; // 仅 kind == Probe 时有效
        };

        // Ready 与 Terminal 必须可区分：把无效 lease 当成 Terminal 会让"报满后延迟进入
        // wait()"误判为取消、释放 buffer 并丢数据。
        //
        // Publish external terminal state before calling wake_waiters().
        WaitResult wait(const TerminalPredicate &terminal) noexcept;
        WaitResult try_wait(const TerminalPredicate &terminal) noexcept;
        bool can_admit_retry() const noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            return phase_ == VolumeSpacePhase::Ready || probe_available_locked();
        }
        void subscribe(const std::shared_ptr<SpaceWakeTarget> &target)
        {
            std::lock_guard<std::mutex> lock(mutex_);
            wake_targets_.erase(std::remove_if(wake_targets_.begin(), wake_targets_.end(),
                                               [](const auto &value)
                                               { return value.expired(); }),
                                wake_targets_.end());
            wake_targets_.push_back(target);
        }

        void unsubscribe(const std::shared_ptr<SpaceWakeTarget> &target) noexcept
        {
            std::lock_guard<std::mutex> lock(mutex_);
            wake_targets_.erase(std::remove_if(wake_targets_.begin(), wake_targets_.end(),
                [&target](const auto &value) {
                    return !value.owner_before(target) && !target.owner_before(value);
                }), wake_targets_.end());
        }

        // The root is assigned once. A returned pointer remains valid for the
        // lifetime of this gate, including when the writer is recreated.
        const wchar_t *resolve_query_root(const wchar_t *path) noexcept
        {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (!query_root_.empty()) return query_root_.c_str();
            }
            if (!*path) return nullptr;
            // Resolve synthetic keys outside the gate lock. A mount or UNC
            // query may block independently of cancellation and retry admission.
            try
            {
                wchar_t local[MAX_PATH];
                const wchar_t *root = local;
                std::unique_ptr<wchar_t[]> extended;
                if (!GetVolumePathNameW(path, local, MAX_PATH))
                {
                    if (std::char_traits<wchar_t>::length(path) < MAX_PATH) return nullptr;
                    extended.reset(new wchar_t[32768]);
                    if (!GetVolumePathNameW(path, extended.get(), 32768)) return nullptr;
                    root = extended.get();
                }
                if (!*root) return nullptr;
                std::wstring resolved(root);
                if (resolved.back() != L'\\') resolved.push_back(L'\\');
                std::lock_guard<std::mutex> lock(mutex_);
                if (query_root_.empty()) query_root_ = std::move(resolved);
                return query_root_.c_str();
            }
            catch (const std::bad_alloc &) { return nullptr; }
        }

        VolumeSpaceSample space_sample() const
        {
            std::lock_guard<std::mutex> lock(mutex_);
            return {query_root_, episode_id_};
        }
        bool apply_space_sample(const VolumeSpaceSample &sample) noexcept;
#ifdef SUP7Z_DEBUG
        bool poll(std::uint64_t free_bytes_now) noexcept;
#endif

        // 诊断节流随 gate 回收，并在新 episode / 最后一个 job 退出时重置。
        std::optional<VolumeSpaceTransition> take_status_report(
            std::uint64_t episode, std::chrono::steady_clock::time_point now, std::chrono::milliseconds interval)
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (episode != episode_id_ || phase_ == VolumeSpacePhase::Ready || affected_jobs_.empty() ||
                (last_status_at_ != std::chrono::steady_clock::time_point{} &&
                 now - last_status_at_ < interval))
            {
                return std::nullopt;
            }
            auto status = make_transition_locked(VolumeSpaceTransition::Kind::Status);
            last_status_at_ = now;
            return status;
        }

        // 唤醒目录等待者并通知 IOCP 重新裁决排队请求；不改变状态。
        void wake_waiters() noexcept;

        bool needs_space_sample() const noexcept;
#ifdef SUP7Z_DEBUG
        bool blocked() const noexcept { return phase() != VolumeSpacePhase::Ready; }
        unsigned long last_query_error() const noexcept;
        std::uint64_t episode_id() const noexcept;
        std::vector<std::string> affected_job_ids() const;
        VolumeSpacePhase phase() const noexcept;
        std::size_t waiter_count() const noexcept;
        std::uint64_t wait_call_count() const noexcept;
        bool query_root_resolved() const noexcept;
#endif

    private:
        friend class ProbeLease;

        // 只有 ProbeLease 能调用；仅当 phase_ == Probing && probe_owner_token_ == token 时
        // 才允许改变状态，否则 no-op（stale lease）。
        void settle_success(std::uint64_t token) noexcept;
        void settle_space_failure(std::uint64_t token,
                                  unsigned long win32_error,
                                  const std::wstring &failed_path) noexcept;
        void settle_inconclusive(std::uint64_t token) noexcept;

        bool owns_probe_locked(std::uint64_t token) const noexcept
        {
            return phase_ == VolumeSpacePhase::Probing && token != 0 &&
                   probe_owner_token_ == token;
        }

        bool probe_available_locked() const noexcept
        {
            return phase_ == VolumeSpacePhase::Probing && probe_owner_token_ == 0;
        }

        bool record_query_failure_locked(unsigned long win32_error) noexcept
        {
            last_query_error_ = win32_error;

            if (phase_ != VolumeSpacePhase::Probing)
            {
                return false;
            }

            // A failed volume query is newer evidence than the monitor sample
            // that authorised the current probe. Revoke that permit so its
            // later I/O completion cannot resurrect an unavailable volume.
            phase_ = VolumeSpacePhase::Blocked;
            probe_owner_token_ = 0;
            return true;
        }

        bool offer_probe_locked(std::uint64_t available) noexcept
        {
#ifdef SUP7Z_DEBUG
            last_free_bytes_ = available;
#endif
            if (phase_ != VolumeSpacePhase::Blocked || available == 0) return false;
            phase_ = VolumeSpacePhase::Probing;
            probe_owner_token_ = 0;
            return true;
        }

        WaitResult decide_locked(const std::shared_ptr<VolumeSpaceGate> &self,
                                 const TerminalPredicate &terminal) noexcept;
        VolumeSpaceTransition make_transition_locked(VolumeSpaceTransition::Kind kind,
                                                     std::string_view new_job = {}) const noexcept;
        void emit_transition(const std::optional<VolumeSpaceTransition> &transition) noexcept;

        mutable std::mutex mutex_;
        std::condition_variable cv_;
        std::vector<std::weak_ptr<SpaceWakeTarget>> wake_targets_;

        VolumeSpacePhase phase_ = VolumeSpacePhase::Ready;
        std::uint64_t episode_id_ = 0; // 每次 Ready→Blocked 递增
        std::uint64_t probe_owner_token_ = 0;     // 0 = 许可待领取
        std::uint64_t next_token_ = 1;
#ifdef SUP7Z_DEBUG
        unsigned long last_win32_error_ = 0;
        std::uint64_t last_free_bytes_ = 0;
#endif
        std::chrono::steady_clock::time_point last_status_at_{};
        unsigned long last_query_error_ = 0;

        std::wstring query_root_; // 身份键的可查询形态（补回尾反斜杠）或就地解析结果

        std::vector<std::string_view> affected_jobs_;

        ChangeSink sink_;
#ifdef SUP7Z_DEBUG
        std::size_t waiter_count_ = 0;
        std::uint64_t wait_call_count_ = 0;
#endif
    };

    inline void ProbeLease::report_success() noexcept
    {
        if (auto gate = std::move(gate_)) gate->settle_success(token_);
    }

    inline void ProbeLease::report_space_failure(
        unsigned long win32_error, const std::wstring &failed_path) noexcept
    {
        if (auto gate = std::move(gate_)) gate->settle_space_failure(token_, win32_error, failed_path);
    }

    inline void ProbeLease::report_inconclusive() noexcept
    {
        if (auto gate = std::move(gate_)) gate->settle_inconclusive(token_);
    }

    inline bool VolumeSpaceGate::register_job(std::string_view job_id)
    {
        if (job_id.empty())
        {
            return false;
        }

        std::optional<VolumeSpaceTransition> transition;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (std::find(affected_jobs_.begin(), affected_jobs_.end(), job_id) !=
                affected_jobs_.end())
            {
                return false;
            }
            affected_jobs_.emplace_back(job_id);
            if (sink_ && phase_ != VolumeSpacePhase::Ready)
            {
                // 事件补齐：job 已注册，却因 producer backpressure 没有任何 writer 线程
                // 进入 gate->wait()。
                transition.emplace(make_transition_locked(VolumeSpaceTransition::Kind::Blocked,
                                                          job_id));
            }
        }
        emit_transition(transition);
        return true;
    }

    inline void VolumeSpaceGate::unregister_job(std::string_view job_id) noexcept
    {
        if (job_id.empty())
        {
            return;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        const auto found = std::find(affected_jobs_.begin(), affected_jobs_.end(), job_id);
        if (found == affected_jobs_.end()) return;
        *found = affected_jobs_.back();
        affected_jobs_.pop_back();
        if (affected_jobs_.empty())
        {
            last_status_at_ = {};
        }
    }

    inline bool VolumeSpaceGate::report_space_failure(
        [[maybe_unused]] unsigned long win32_error, const std::wstring &failed_path) noexcept
    {
        std::optional<VolumeSpaceTransition> transition;
        bool opened_episode = false;

        resolve_query_root(failed_path.c_str());

        {
            std::lock_guard<std::mutex> lock(mutex_);
#ifdef SUP7Z_DEBUG
            last_win32_error_ = win32_error;
#endif

            if (phase_ == VolumeSpacePhase::Ready)
            {
                ++episode_id_;
                phase_ = VolumeSpacePhase::Blocked;
                probe_owner_token_ = 0;
                last_status_at_ = {};
                opened_episode = true;

                // blocked 事件必须在同一把锁内生成：否则"进入 Blocked"与"事件可见"之间
                // 会出现可插队窗口（新 job 收到迟到 blocked、或与补发重复投递）。
                if (sink_) transition.emplace(make_transition_locked(
                    VolumeSpaceTransition::Kind::Blocked));
            }
            // Blocked / Probing：只更新失败证据；Probing 期间绝不夺走现有 probe ownership，
            // "盘是否已恢复"的裁决权属于当前 probe owner 的真实操作。
        }

        wake_waiters();
        emit_transition(transition);
        return opened_episode;
    }

    inline VolumeSpaceGate::WaitResult VolumeSpaceGate::decide_locked(
        const std::shared_ptr<VolumeSpaceGate> &self, const TerminalPredicate &terminal) noexcept
    {
        if (!self || (terminal && terminal()))
            return {WaitResult::Kind::Terminal, {}};
        if (phase_ == VolumeSpacePhase::Ready)
            return {WaitResult::Kind::Ready, {}};
        if (probe_available_locked())
        {
            const auto token = next_token_++;
            probe_owner_token_ = token;
            return {WaitResult::Kind::Probe, ProbeLease(self, token)};
        }
        return {WaitResult::Kind::Pending, {}};
    }

    inline VolumeSpaceGate::WaitResult VolumeSpaceGate::try_wait(
        const TerminalPredicate &terminal) noexcept
    {
        auto self = weak_from_this().lock();
        std::lock_guard<std::mutex> lock(mutex_);
#ifdef SUP7Z_DEBUG
        ++wait_call_count_;
#endif
        return decide_locked(self, terminal);
    }

    inline VolumeSpaceGate::WaitResult VolumeSpaceGate::wait(
        const TerminalPredicate &terminal) noexcept
    {
        const std::shared_ptr<VolumeSpaceGate> self = weak_from_this().lock();
        if (!self)
        {
            // 生命周期不变量被破坏：必须返回 Terminal，返回 Ready 会变成无许可的忙重试。
            return {WaitResult::Kind::Terminal, ProbeLease{}};
        }

        std::unique_lock<std::mutex> lock(mutex_);
#ifdef SUP7Z_DEBUG
        ++wait_call_count_;
#endif
        auto decision = decide_locked(self, terminal);
        if (decision.kind == WaitResult::Kind::Pending)
        {
#ifdef SUP7Z_DEBUG
            ++waiter_count_;
#endif
            do
            {
                cv_.wait(lock);
                decision = decide_locked(self, terminal);
            } while (decision.kind == WaitResult::Kind::Pending);
#ifdef SUP7Z_DEBUG
            --waiter_count_;
#endif
        }
        return decision;
    }

    inline bool VolumeSpaceGate::apply_space_sample(const VolumeSpaceSample &sample) noexcept
    {
        bool wake;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            // A slow query may finish after the gate recovered and blocked again.
            if (phase_ == VolumeSpacePhase::Ready || affected_jobs_.empty() ||
                sample.episode != episode_id_ || sample.root != query_root_)
                return false;
            if (sample.error == 0)
            {
                last_query_error_ = 0;
                wake = offer_probe_locked(sample.available);
            }
            else
            {
                wake = record_query_failure_locked(sample.error);
            }
        }
        if (wake) wake_waiters();
        return true;
    }

#ifdef SUP7Z_DEBUG
    inline bool VolumeSpaceGate::poll(std::uint64_t free_bytes_now) noexcept
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!offer_probe_locked(free_bytes_now)) return false;
        }
        wake_waiters();
        return true;
    }
#endif

    inline void VolumeSpaceGate::wake_waiters() noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        // Serialize with the predicate check and its handoff to cv_.wait().
        cv_.notify_all();
        wake_targets_.erase(std::remove_if(wake_targets_.begin(), wake_targets_.end(), [](const auto &weak) {
            if (auto target = weak.lock())
            {
                target->wake();
                return false;
            }
            return true;
        }), wake_targets_.end());
    }

    inline void VolumeSpaceGate::settle_success(std::uint64_t token) noexcept
    {
        std::optional<VolumeSpaceTransition> transition;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!owns_probe_locked(token))
            {
                return; // stale lease：静默失效
            }
            // Probing → Ready 的唯一合法原因是一次真实成功。
            phase_ = VolumeSpacePhase::Ready;
            probe_owner_token_ = 0;
#ifdef SUP7Z_DEBUG
            last_win32_error_ = 0;
#endif
            if (sink_) transition.emplace(make_transition_locked(
                VolumeSpaceTransition::Kind::Resumed));
        }
        wake_waiters(); // 全部等待者恢复
        emit_transition(transition);
    }

    inline void VolumeSpaceGate::settle_space_failure(
        std::uint64_t token, [[maybe_unused]] unsigned long win32_error, const std::wstring &failed_path) noexcept
    {
        resolve_query_root(failed_path.c_str());

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!owns_probe_locked(token))
            {
                return;
            }
            phase_ = VolumeSpacePhase::Blocked;
            probe_owner_token_ = 0;
#ifdef SUP7Z_DEBUG
            last_win32_error_ = win32_error;
#endif
            // 不做新鲜查询或立即重试：下次成功的正数空间采样才可发放新许可。
        }
        wake_waiters();
    }

    inline void VolumeSpaceGate::settle_inconclusive(std::uint64_t token) noexcept
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!owns_probe_locked(token))
            {
                return;
            }
            probe_owner_token_ = 0;
        }
        // No fresh space failure: the same sample still authorises one real
        // attempt. Keep Probing so another live request can take the permit.
        wake_waiters();
    }

    inline bool VolumeSpaceGate::needs_space_sample() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return phase_ != VolumeSpacePhase::Ready && !affected_jobs_.empty();
    }

#ifdef SUP7Z_DEBUG
    inline unsigned long VolumeSpaceGate::last_query_error() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return last_query_error_;
    }

    inline std::uint64_t VolumeSpaceGate::episode_id() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return episode_id_;
    }

    inline std::vector<std::string> VolumeSpaceGate::affected_job_ids() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return {affected_jobs_.begin(), affected_jobs_.end()};
    }

    inline VolumeSpacePhase VolumeSpaceGate::phase() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return phase_;
    }

    inline bool VolumeSpaceGate::query_root_resolved() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return !query_root_.empty();
    }

    inline std::size_t VolumeSpaceGate::waiter_count() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return waiter_count_;
    }

    inline std::uint64_t VolumeSpaceGate::wait_call_count() const noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return wait_call_count_;
    }
#endif

    inline VolumeSpaceTransition VolumeSpaceGate::make_transition_locked(
        VolumeSpaceTransition::Kind kind, std::string_view new_job) const noexcept
    {
        VolumeSpaceTransition transition;
        transition.kind = kind;
        transition.episode_id = episode_id_;
#ifdef SUP7Z_DEBUG
        transition.win32_error = last_win32_error_;
        transition.free_bytes = last_free_bytes_;
        if (kind == VolumeSpaceTransition::Kind::Status)
        {
            transition.win32_error = last_query_error_;
            if (last_query_error_ != ERROR_SUCCESS) transition.free_bytes = 0;
        }
#endif
        transition.query_error = last_query_error_;
        try
        {
            if (!new_job.empty()) transition.job_ids.emplace_back(new_job);
            else transition.job_ids.assign(affected_jobs_.begin(), affected_jobs_.end());
#ifdef SUP7Z_DEBUG
            transition.volume_key = key;
#endif
        }
        catch (const std::bad_alloc &)
        {
            // Still signal Blocked to the maintenance thread. A missing
            // progress payload must not strand the queued IOCP requests.
        }
        return transition;
    }

    inline void VolumeSpaceGate::emit_transition(
        const std::optional<VolumeSpaceTransition> &transition) noexcept
    {
        // sink 必须在 gate 锁释放之后调用：sink 会取 g_output_mutex 并做 IO。
        if (transition)
        {
            try
            {
                sink_(*transition);
            }
            catch (...)
            {
                // 诊断输出失败绝不能破坏 gate 状态。
            }
        }
    }

}
