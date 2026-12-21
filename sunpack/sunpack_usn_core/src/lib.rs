#[cfg(feature = "client")]
mod client;
#[cfg(feature = "journal")]
mod journal;
pub mod protocol;
mod types;

#[cfg(feature = "client")]
pub use client::{
    broker_acquire, broker_for_each_directory_change, broker_read_change_reasons, broker_release,
    broker_volume_cursor,
};
#[cfg(feature = "journal")]
pub use journal::{DirectoryParents, JournalReader};
pub use types::{ChangeReasons, UsnRecord};

pub const SERVICE_NAME: &str = "SunPackWatchBroker";
pub const PIPE_NAME: &str = r"\\.\pipe\SunPack.WatchBroker.v1";
pub const SERVICE_NAME_ENV: &str = "SUNPACK_WATCH_BROKER_SERVICE_NAME";
pub const PIPE_NAME_ENV: &str = "SUNPACK_WATCH_BROKER_PIPE_NAME";
pub const TEST_SERVICE_NAME_PREFIX: &str = "SunPackWatchBrokerTest_";
pub const TEST_PIPE_NAME_PREFIX: &str = r"\\.\pipe\SunPack.WatchBroker.Test.";

// Both built-in service names and validated volume GUIDs are fixed ASCII.
#[cfg(any(feature = "client", feature = "journal"))]
const fn wide_ascii<const N: usize>(value: &str) -> [u16; N] {
    assert!(value.len() + 1 == N);
    let mut output = [0; N];
    let mut index = 0;
    while index < value.len() {
        output[index] = value.as_bytes()[index] as u16;
        index += 1;
    }
    output
}
