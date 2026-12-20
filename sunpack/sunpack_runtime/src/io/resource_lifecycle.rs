use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

pub(crate) struct IdleRayonPool(Mutex<RayonPoolState>);

enum RayonPoolState {
    Empty,
    Retained(Option<Arc<rayon::ThreadPool>>),
    Retiring(Weak<rayon::ThreadPool>),
}

impl IdleRayonPool {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(RayonPoolState::Empty))
    }

    pub(crate) fn acquire(&self, build: impl FnOnce() -> Option<rayon::ThreadPool>) -> Option<Arc<rayon::ThreadPool>> {
        self.acquire_with(|| Ok::<_, std::convert::Infallible>(build())).unwrap()
    }

    pub(crate) fn acquire_with<E>(
        &self,
        build: impl FnOnce() -> Result<Option<rayon::ThreadPool>, E>,
    ) -> Result<Option<Arc<rayon::ThreadPool>>, E> {
        let mut state = self.0.lock().unwrap();
        match &*state {
            RayonPoolState::Retained(pool) => return Ok(pool.clone()),
            RayonPoolState::Retiring(pool) => {
                if let Some(pool) = pool.upgrade() {
                    return Ok(Some(pool));
                }
            }
            RayonPoolState::Empty => {}
        }
        // An optional pool can cache absence. A build error remains retryable.
        let pool = build()?.map(Arc::new);
        *state = RayonPoolState::Retained(pool.clone());
        Ok(pool)
    }

    pub(crate) fn clear(&self) {
        let mut state = self.0.lock().unwrap();
        let RayonPoolState::Retained(pool) = &mut *state else { return; };
        let retired = pool.take();
        // An overlapping scan can reuse a borrowed generation without
        // retaining it again. The last borrower releases the pool.
        *state = retired.as_ref()
            .map_or(RayonPoolState::Empty, |pool| RayonPoolState::Retiring(Arc::downgrade(pool)));
        drop(state);
        drop(retired);
    }

    pub(crate) fn is_retained(&self) -> bool {
        matches!(&*self.0.lock().unwrap(), RayonPoolState::Retained(Some(_)))
    }
}

#[derive(Default)]
struct NativeRegistry {
    resources: HashMap<u64, ResourcePaths>,
    promotions: HashMap<u64, ActivePromotion>,
}

#[derive(Debug)]
enum ResourcePaths {
    Single(PathBuf),
    Multiple(Box<[PathBuf]>),
}

impl ResourcePaths {
    fn as_slice(&self) -> &[PathBuf] {
        match self {
            Self::Single(path) => std::slice::from_ref(path),
            Self::Multiple(paths) => paths,
        }
    }
}

struct ActivePromotion {
    roots: ResourceRoots,
    // The gate rejects overlapping registrations, so this count only falls.
    remaining: usize,
    after_release: Vec<Box<dyn FnOnce() + Send>>,
}

#[derive(Default)]
struct NativeRegistryState {
    registry: Mutex<NativeRegistry>,
    changed: Condvar,
}

pub(crate) struct NativeResourceGuard {
    id: u64,
}

pub(crate) struct TrackedFile {
    // Fields drop in declaration order: close the handle before unregistering it.
    file: File,
    _resource: FileResource,
}

// A batch shares only its promotion guard; file handles still close per probe.
enum FileResource {
    Owned { _guard: NativeResourceGuard },
    Shared { _guard: Arc<NativeResourceGuard> },
}

pub(crate) struct NativeReadScope {
    #[cfg(windows)]
    root: Vec<u16>,
    #[cfg(not(windows))]
    root: PathBuf,
    guard: Arc<NativeResourceGuard>,
}

impl NativeReadScope {
    pub(crate) fn new(root: &Path) -> io::Result<Self> {
        let root = normalized_path(root.to_path_buf());
        #[cfg(windows)]
        let scope_root = {
            use std::os::windows::ffi::OsStrExt;
            let mut wide: Vec<u16> = root.as_os_str().encode_wide().collect();
            while wide.last() == Some(&(b'\\' as u16)) {
                wide.pop();
            }
            wide
        };
        #[cfg(not(windows))]
        let scope_root = root.clone();
        let guard = NativeResourceGuard::register_normalized(ResourcePaths::Single(root))?;
        Ok(Self {
            root: scope_root,
            guard: Arc::new(guard),
        })
    }

    pub(crate) fn open_reader(&self, path: &str) -> io::Result<TrackedFile> {
        let file = open_shared_reader(Path::new(path))?;
        // Verify the opened object, including reparse/rename races, without
        // opening a second handle just to canonicalize every file's name.
        if handle_path_is_under(&file, &self.root).unwrap_or(false) {
            return Ok(TrackedFile {
                file,
                _resource: FileResource::Shared {
                    _guard: Arc::clone(&self.guard),
                },
            });
        }
        drop(file);
        TrackedFile::open_reader(path)
    }
}

#[cfg(windows)]
fn handle_path_is_under(file: &File, root: &[u16]) -> io::Result<bool> {
    with_handle_path(file, 0, |path| handle_path_has_root(path, root))
}

#[cfg(windows)]
pub(crate) fn resolved_reader_path(file: &File) -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    with_handle_path(file, 0, |path| PathBuf::from(std::ffi::OsString::from_wide(path)))
}

#[cfg(windows)]
pub(crate) fn with_handle_path<T>(
    file: &File,
    flags: u32,
    visit: impl FnOnce(&[u16]) -> T,
) -> io::Result<T> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFinalPathNameByHandleW(
            handle: *mut std::ffi::c_void,
            path: *mut u16,
            len: u32,
            flags: u32,
        ) -> u32;
    }
    let mut stack = [0u16; 1024];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            stack.as_mut_ptr(),
            stack.len() as u32,
            flags,
        )
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    } else if (len as usize) < stack.len() {
        Ok(visit(&stack[..len as usize]))
    } else {
        let mut data = vec![0u16; len as usize + 1];
        let actual = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                data.as_mut_ptr(),
                data.len() as u32,
                flags,
            )
        };
        if actual == 0 || actual as usize >= data.len() {
            return Err(io::Error::last_os_error());
        }
        Ok(visit(&data[..actual as usize]))
    }
}

#[cfg(windows)]
fn handle_path_has_root(actual: &[u16], root: &[u16]) -> bool {
    // Compare only the root component prefix, directly in the OS buffer. A
    // sibling named root-extra must never inherit this root's promotion guard.
    !root.is_empty()
        && actual.len() >= root.len()
        && (actual.len() == root.len() || actual[root.len()] == b'\\' as u16)
        && actual
            .iter()
            .zip(root)
            .all(|(&unit, &expected)| crate::path_keys::case_key_unit(unit) == expected)
}

#[cfg(not(windows))]
fn handle_path_is_under(_file: &File, _root: &Path) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "scoped probes require Windows",
    ))
}

fn open_shared_reader(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    configure_shared_reader(&mut options);
    options.open(path)
}

fn configure_shared_reader(options: &mut std::fs::OpenOptions) {
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0x1 | 0x2 | 0x4);
    }
}

impl TrackedFile {
    pub(crate) fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with(path, |options| {
            options.read(true);
        })
    }

    pub(crate) fn open_with<F>(
        path: impl AsRef<Path>,
        configure: F,
    ) -> io::Result<Self>
    where
        F: FnOnce(&mut std::fs::OpenOptions),
    {
        let path = path.as_ref();
        let resource = NativeResourceGuard::register([path.to_path_buf()])?;
        let mut options = std::fs::OpenOptions::new();
        configure(&mut options);
        let file = options.open(path)?;
        Ok(Self {
            file,
            _resource: FileResource::Owned { _guard: resource },
        })
    }

    pub(crate) fn open_reader(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with(path, configure_shared_reader)
    }

    pub(crate) fn write_shared(&self, buffer: &[u8]) -> io::Result<()> {
        let mut file = &self.file;
        file.write_all(buffer)
    }
}

impl Deref for TrackedFile {
    type Target = File;

    fn deref(&self) -> &Self::Target {
        &self.file
    }
}

impl DerefMut for TrackedFile {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.file
    }
}

impl Read for TrackedFile {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }
}

impl Write for TrackedFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.file.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for TrackedFile {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file.seek(position)
    }
}

/// Read one UTF-8 snapshot without blocking an atomic replacement of its path.
pub(crate) fn read_shared_utf8_text(path: &Path) -> io::Result<String> {
    let mut file = TrackedFile::open_reader(path)?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

impl NativeResourceGuard {
    pub(crate) fn register<const N: usize>(paths: [PathBuf; N]) -> io::Result<Self> {
        let paths = paths.map(normalized_path);
        // File and directory handles usually register only one path.
        let paths = if N == 1 {
            ResourcePaths::Single(paths.into_iter().next().unwrap())
        } else {
            ResourcePaths::Multiple(Box::new(paths))
        };
        Self::register_normalized(paths)
    }

    fn register_normalized(paths: ResourcePaths) -> io::Result<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let mut registry = registry()
            .registry
            .lock()
            .map_err(|_| io::Error::other("native resource registry poisoned"))?;
        if let Some((&id, _)) = registry.promotions.iter()
            .find(|(_, promotion)| promotion.roots.overlaps(paths.as_slice())) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                PromotionConflict { completion: PromotionCompletion(id), paths },
            ));
        }
        registry.resources.insert(id, paths);
        Ok(Self { id })
    }
}

impl Drop for NativeResourceGuard {
    fn drop(&mut self) {
        let state = registry();
        if let Ok(mut registry) = state.registry.lock() {
            let Some(paths) = registry.resources.remove(&self.id) else {
                return;
            };
            let mut ready = false;
            for promotion in registry.promotions.values_mut() {
                if promotion.remaining > 0 && promotion.roots.overlaps(paths.as_slice()) {
                    promotion.remaining -= 1;
                    ready |= promotion.remaining == 0;
                }
            }
            // Keep small tables reusable across short-lived probes, but
            // do not retain a concurrent workload's peak allocation.
            if registry.resources.capacity() > 256 {
                crate::collections::trim_map(&mut registry.resources);
            }
            if ready {
                state.changed.notify_all();
            }
        }
    }
}

fn registry() -> &'static NativeRegistryState {
    static REGISTRY: OnceLock<NativeRegistryState> = OnceLock::new();
    REGISTRY.get_or_init(NativeRegistryState::default)
}

fn normalized_path(path: PathBuf) -> PathBuf {
    resource_key(&resolve_path(path))
}

fn resolve_path(path: PathBuf) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(&path) {
        canonical
    } else if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(parent) = std::fs::canonicalize(parent) {
            parent.join(name)
        } else if path.is_absolute() {
            path
        } else {
            std::env::current_dir()
                .map(|current| current.join(&path))
                .unwrap_or(path)
        }
    } else if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map(|current| current.join(&path))
            .unwrap_or(path)
    }
}

fn resource_key(resolved: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(crate::path_keys::path_key(&resolved.to_string_lossy()))
    }
    #[cfg(not(windows))]
    {
        resolved.to_path_buf()
    }
}

/// Path ordering compares components. After removing nested roots, only
/// the predecessor can cover a path, and only the first successor needs
/// checking for the reverse relation (a reader covering a promoted child).
pub(crate) struct ResourceRoots(Vec<PathBuf>);

impl ResourceRoots {
    pub(crate) fn new(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut roots: Vec<_> = paths.into_iter().collect();
        roots.sort_unstable();
        roots.dedup_by(|child, parent| child.starts_with(parent));
        Self(roots)
    }

    fn matches(&self, path: &Path, bidirectional: bool) -> bool {
        if let [root] = self.0.as_slice() {
            return path.starts_with(root) || bidirectional && root.starts_with(path);
        }
        let split = self.0.partition_point(|root| root.as_path() <= path);
        let (before, after) = self.0.split_at(split);
        before.last().is_some_and(|root| path.starts_with(root))
            || bidirectional && after.first().is_some_and(|root| root.starts_with(path))
    }

    pub(crate) fn covers(&self, path: &Path) -> bool {
        self.matches(path, false)
    }

    fn overlaps(&self, paths: &[PathBuf]) -> bool {
        paths.iter().any(|path| self.matches(path, true))
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct PromotionCompletion(u64);

#[derive(Debug)]
struct PromotionConflict {
    completion: PromotionCompletion,
    paths: ResourcePaths,
}

impl std::fmt::Display for PromotionConflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "native resource registration blocked by promotion: {:?}", self.paths.as_slice())
    }
}

impl std::error::Error for PromotionConflict {}

impl PromotionCompletion {
    pub(crate) fn from_error(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<PromotionConflict>().map(|conflict| conflict.completion)
    }

    pub(crate) fn notify(self, resume: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let mut registry = registry().registry.lock()
            .map_err(|_| io::Error::other("native resource registry poisoned"))?;
        if let Some(promotion) = registry.promotions.get_mut(&self.0) {
            promotion.after_release.push(Box::new(resume));
        } else {
            // The mutation can finish between the failed probe and subscription.
            drop(registry);
            resume();
        }
        Ok(())
    }
}

pub(crate) struct Promotion(u64);

impl Promotion {
    pub(crate) fn begin(paths: impl IntoIterator<Item = PathBuf>) -> io::Result<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        // Readers use canonical handle spellings. The registry uses folded
        // Windows keys, whose ordering can differ. Build both before locking.
        let resolved = ResourceRoots::new(paths.into_iter().map(resolve_path));
        let keys = ResourceRoots::new(resolved.0.iter().map(|path| resource_key(path)));
        let state = registry();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut registry = state.registry.lock()
                .map_err(|_| io::Error::other("native resource registry poisoned"))?;
            if registry.promotions.values().any(|promotion| promotion.roots.overlaps(&keys.0)) {
                return Err(io::Error::other("overlapping native promotion already active"));
            }
            let remaining = registry
                .resources
                .values()
                .filter(|paths| keys.overlaps(paths.as_slice()))
                .count();
            registry.promotions.insert(id, ActivePromotion { roots: keys, remaining, after_release: Vec::new() });
        }
        let guard = Self(id);
        // Evict cached handles before joining live readers. The published gate
        // prevents new overlapping readers from registering during the wait.
        if !resolved.0.is_empty() {
            crate::io::reader::release_reader_resources_under_resolved_roots(resolved)?;
        }
        let registry = state.registry.lock()
            .map_err(|_| io::Error::other("native resource registry poisoned"))?;
        let _registry = state.changed.wait_while(registry, |registry| {
            registry.promotions[&id].remaining != 0
        }).map_err(|_| io::Error::other("native resource registry poisoned"))?;
        Ok(guard)
    }
}

impl Drop for Promotion {
    fn drop(&mut self) {
        let promotion = {
            let Ok(mut registry) = registry().registry.lock() else { return; };
            let promotion = registry.promotions.remove(&self.0);
            if registry.promotions.capacity() > 256 {
                crate::collections::trim_map(&mut registry.promotions);
            }
            promotion
        };
        // Re-entering Watch can take scheduler locks. The namespace gate is
        // already open and the resource registry unlocked when notifying it.
        if let Some(promotion) = promotion {
            for resume in promotion.after_release { resume(); }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/io/resource_lifecycle/tests.rs"]
mod tests;
