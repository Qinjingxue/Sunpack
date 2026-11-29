// Snapshot/ABI tests never exercise the native presenter's banner lifecycle.
// Run the real presenter against an in-memory Windows notification surface:
// this catches redundant popups, queued completion and deleted final history
// in one lifecycle without desktop notifications, polling or timing limits.
#include <winrt/Windows.Data.Xml.Dom.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.UI.Notifications.h>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>

namespace toast_test {
using namespace winrt::Windows::UI::Notifications;
using Key = std::pair<std::wstring, std::wstring>;
std::map<Key, ToastNotification> history;
ToastNotification banner{nullptr};
unsigned shows = 0;
unsigned hides = 0;

void require(bool condition) {
    if (!condition) throw std::runtime_error("Toast presenter lifecycle regression");
}

Key key(const ToastNotification& toast) {
    return {std::wstring(toast.Tag()), std::wstring(toast.Group())};
}
}

// Substitute only the OS presentation boundary. All production snapshot,
// XML, action and presenter code below is compiled unchanged.
namespace winrt::Windows::UI::Notifications {
struct TestToastNotifier {
    TestToastNotifier(std::nullptr_t = nullptr) {}

    void Show(const ToastNotification& toast) const {
        toast_test::history.insert_or_assign(toast_test::key(toast), toast);
        ++toast_test::shows;
        if (!toast.SuppressPopup()) {
            // A separate popup would be queued behind an existing banner.
            toast_test::require(!toast_test::banner);
            toast_test::banner = toast;
        }
    }

    void Hide(const ToastNotification& toast) const {
        ++toast_test::hides;
        if (toast == toast_test::banner) toast_test::banner = nullptr;
    }

    NotificationUpdateResult Update(const NotificationData& data, std::wstring_view tag, std::wstring_view group) const {
        const auto found = toast_test::history.find({std::wstring(tag), std::wstring(group)});
        if (found == toast_test::history.end()) return NotificationUpdateResult::NotificationNotFound;
        found->second.Data(data);
        return NotificationUpdateResult::Succeeded;
    }
};

struct TestToastHistory {
    void Remove(std::wstring_view tag, std::wstring_view group, std::wstring_view) const {
        // History removal deliberately does not dismiss the visible banner.
        toast_test::history.erase({std::wstring(tag), std::wstring(group)});
    }
};

struct TestToastNotificationManager {
    static TestToastNotifier CreateToastNotifier(std::wstring_view) { return {}; }
    static TestToastHistory History() { return {}; }
};
}

#define ToastNotifier TestToastNotifier
#define ToastNotificationManager TestToastNotificationManager
#include "../src/main.cpp"
#undef ToastNotificationManager
#undef ToastNotifier

namespace {
void check_com_activation() {
    // Probe the production class factory without registering the live CLSID.
    CLSID probe_clsid{};
    winrt::check_hresult(CoCreateGuid(&probe_clsid));
    {
        ActivationRegistration activation(probe_clsid);
        winrt::com_ptr<IClassFactory> factory;
        winrt::check_hresult(CoGetClassObject(probe_clsid, CLSCTX_LOCAL_SERVER, nullptr, IID_PPV_ARGS(factory.put())));
        winrt::com_ptr<INotificationActivationCallback> callback;
        winrt::check_hresult(factory->CreateInstance(nullptr, IID_PPV_ARGS(callback.put())));
        winrt::check_hresult(callback->Activate(kAppId, L"noop", nullptr, 0));
    }
    winrt::com_ptr<IClassFactory> factory;
    toast_test::require(FAILED(CoGetClassObject(
        probe_clsid, CLSCTX_LOCAL_SERVER, nullptr, IID_PPV_ARGS(factory.put()))));
}

void check_snapshot_and_actions() {
    using toast_test::require;
    std::vector<std::uint8_t> payload(36, 0);
    payload[0] = static_cast<std::uint8_t>(SnapshotKind::success);
    payload[1] = static_cast<std::uint8_t>(ProgressMode::determinate);
    const double progress = 0.25;
    std::memcpy(payload.data() + 4, &progress, sizeof(progress));
    require(parse_snapshot(payload).progress_value == progress);
    for (std::size_t size = 0; size < payload.size(); ++size) {
        require(FAILED(protect([&] { parse_snapshot(std::span<const std::uint8_t>(payload).first(size)); })));
    }

    ToastContext context;
    require(&context_on_owner_thread(&context) == &context);
    HRESULT wrong_thread = S_OK;
    std::thread other([&] { wrong_thread = sunpack_toast_clear(&context); });
    other.join();
    require(wrong_thread == RPC_E_WRONG_THREAD);

    Snapshot snapshot;
    snapshot.actions.push_back({ActionKind::cancel_batch, L"<Stop & clean> \"'", "0123456789abcdef0123456789abcdef"});
    XmlDocument document;
    document.LoadXml(progress_xml(snapshot));
    const auto actions = document.GetElementsByTagName(L"action");
    require(actions.Length() == 1);
    const auto action = actions.Item(0).as<winrt::Windows::Data::Xml::Dom::XmlElement>();
    require(action.GetAttribute(L"placement").empty() && action.GetAttribute(L"content") == snapshot.actions.front().label);
    const auto arguments = action.GetAttribute(L"arguments");
    ActivationCallback callback;
    winrt::check_hresult(callback.Activate(kAppId, arguments.c_str(), nullptr, 0));
    wchar_t batch[33]{};
    winrt::check_hresult(sunpack_toast_cancel_batch(batch, 33));
    require(std::wstring_view(batch) == L"0123456789abcdef0123456789abcdef");
    winrt::check_hresult(sunpack_toast_cancel_batch(batch, 33));
    require(batch[0] == L'\0');
    snapshot.actions.clear();
    document.LoadXml(progress_xml(snapshot));
    require(document.GetElementsByTagName(L"action").Length() == 0);
}
}

int main() {
    try {
        WinrtApartmentScope apartment;
        check_com_activation();
        check_snapshot_and_actions();
        Snapshot snapshot;
        snapshot.kind = SnapshotKind::progress;
        snapshot.batch_id = L"first";
        snapshot.title = L"Extracting";
        snapshot.progress_mode = ProgressMode::determinate;
        snapshot.actions.push_back({ActionKind::cancel_batch, L"Stop", "first"});
        {
            ToastPresenter presenter;
            presenter.show(snapshot, 1);
            const auto original = toast_test::banner;
            snapshot.progress_value = 0.5;
            presenter.show(snapshot, 2);
            toast_test::require(toast_test::banner == original && toast_test::shows == 1 && toast_test::hides == 0);

            // Even action changes must update in place, without another popup.
            snapshot.actions.clear();
            presenter.show(snapshot, 3);
            toast_test::require(toast_test::banner == original && toast_test::shows == 1 && toast_test::hides == 0);
            toast_test::require(toast_test::banner.Content().GetElementsByTagName(L"action").Length() == 1);
            snapshot.actions.push_back({ActionKind::cancel_batch, L"Stop", "first"});
            presenter.show(snapshot, 4);
            toast_test::require(toast_test::banner == original && toast_test::shows == 1 && toast_test::hides == 0);

            // Draining keeps the banner until the real completion notification.
            snapshot.actions.clear();
            snapshot.progress_value = 1;
            presenter.show(snapshot, 5);
            toast_test::require(toast_test::banner == original && toast_test::shows == 1 && toast_test::hides == 0);
            toast_test::require(original.Data().Values().Lookup(L"progressValue") == L"1");
            snapshot.kind = SnapshotKind::success;
            presenter.show(snapshot, 6);
            toast_test::require(toast_test::shows == 2 && toast_test::hides == 1);
            toast_test::require(toast_test::banner.Tag() == L"first-f");
            toast_test::require(toast_test::banner.Content().GetElementsByTagName(L"action").Length() == 0);
            toast_test::require(!toast_test::history.contains({L"first-p", kToastGroup}));
            presenter.clear();
            toast_test::require(toast_test::history.contains({L"first-f", kToastGroup}));

            // Windows dismisses the final banner; its history survives batches.
            toast_test::banner = nullptr;
            snapshot.kind = SnapshotKind::progress;
            snapshot.batch_id = L"second";
            presenter.show(snapshot, 7);
            snapshot.batch_id = L"third";
            presenter.show(snapshot, 8);
            toast_test::require(!toast_test::history.contains({L"second-p", kToastGroup}));
            // User dismissal makes Update fail: recreate a working progress UI.
            toast_test::banner = nullptr;
            toast_test::history.erase({L"third-p", kToastGroup});
            presenter.show(snapshot, 9);
            toast_test::require(toast_test::banner.Tag() == L"third-p");
        }
        toast_test::require(!toast_test::banner && toast_test::history.size() == 1);
        toast_test::require(toast_test::history.contains({L"first-f", kToastGroup}));
        toast_test::history.clear();

        // A legal extended-length path can exceed 64 KiB when encoded as UTF-8.
        std::vector<std::uint8_t> payload(12);
        payload[0] = static_cast<std::uint8_t>(SnapshotKind::success);
        payload[2] = 1;
        const auto text = [&](std::string_view value) {
            const auto size = static_cast<std::uint32_t>(value.size());
            for (unsigned shift = 0; shift < 32; shift += 8)
                payload.push_back(static_cast<std::uint8_t>(size >> shift));
            payload.insert(payload.end(), value.begin(), value.end());
        };
        text("large");
        for (int field = 0; field < 5; ++field) text({});
        payload.push_back(static_cast<std::uint8_t>(ActionKind::open_log));
        text("Open report");
        std::string path = "C:\\";
        std::string component;
        for (int character = 0; character < 250; ++character) component += "\xe8\xb7\xaf";
        for (int directory = 0; directory < 90; ++directory) path += component + "\\";
        path += "failure.txt";
        text(path);
        ToastContext context;
        toast_test::require(SUCCEEDED(sunpack_toast_show(&context, payload.data(),
            static_cast<std::uint32_t>(payload.size()), 10)));
        const auto actions = toast_test::banner.Content().GetElementsByTagName(L"action");
        toast_test::require(actions.Length() == 1);
        const auto arguments = actions.Item(0).as<winrt::Windows::Data::Xml::Dom::XmlElement>().GetAttribute(L"arguments");
        const std::wstring_view argument_text(arguments);
        toast_test::require(argument_text.starts_with(L"log|"));
        toast_test::require(hex_decode(argument_text.substr(4)) == utf8_to_utf16(path));
        toast_test::require(!hex_decode(L"410042")); // Embedded NUL cannot name a Windows path.
        toast_test::banner = nullptr;
        toast_test::history.clear();
        return 0;
    } catch (...) {
        return 1;
    }
}
