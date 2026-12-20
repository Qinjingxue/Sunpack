pub(crate) mod clipboard_monitor;
pub mod config;
pub mod i18n;
pub mod passwords;
pub(crate) mod process;
pub mod resources;
pub(crate) mod windows_message;

mod cpu;

/// Logical threads sharing a physical core count once. Only the topology is
/// cached, so later requests see an externally tightened affinity mask.
pub(crate) fn available_parallelism() -> usize {
    let cores = cpu::physical_cores();
    // Rayon reads its default size lazily. Configure it before the first
    // parallel operation without eagerly creating a second thread pool.
    static GLOBAL: std::sync::Once = std::sync::Once::new();
    GLOBAL.call_once(|| {
        let requested = std::env::var("RAYON_NUM_THREADS").ok()
            .or_else(|| std::env::var("RAYON_RS_NUM_CPUS").ok())
            .and_then(|value| value.parse::<usize>().ok()).filter(|n| *n != 0);
        std::env::set_var("RAYON_NUM_THREADS", requested.unwrap_or(cores).min(cores).to_string());
    });
    cores
}
