//! Overlapped reads on the Windows default thread pool's shared completion port.
//! A request owns its file and slots. Completion callbacks optionally match the
//! bytes in place before returning the slot to the issuing scanner.

use super::cancellation::{Cancellation, Subscription};
use super::reader::{physical_file_generation, physical_file_generation_from_metadata, ManagedReader, PhysicalFileGeneration};
use super::resource_lifecycle::TrackedFile;
use super::ScanBatch;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::{mpsc, Arc};
use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, SetFileCompletionNotificationModes, FILE_FLAG_OVERLAPPED, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::IO::GetOverlappedResult;
use windows_sys::Win32::System::Threading::{
    CancelThreadpoolIo, CloseThreadpoolIo, CreateThreadpoolIo, StartThreadpoolIo,
    WaitForThreadpoolIoCallbacks, PTP_CALLBACK_INSTANCE, PTP_IO,
};
use windows_sys::Win32::System::WindowsProgramming::FILE_SKIP_COMPLETION_PORT_ON_SUCCESS;

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

#[repr(C)]
#[derive(Default)]
pub(super) struct Overlapped {
    pub(super) internal: usize,
    pub(super) internal_high: usize,
    pub(super) offset: u32,
    pub(super) offset_high: u32,
    pub(super) event: HANDLE,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub(super) fn CancelIoEx(file: HANDLE, overlapped: *mut Overlapped) -> i32;
}

// The callback receives a pointer to the first field. The box and its buffer
// stay allocated from submission until exactly one completion takes them back.
#[repr(C)]
#[derive(Default)]
struct IocpSlot {
    overlapped: Overlapped,
    buffer: Vec<u8>,
    read_start: u64,
    leading_overlap: usize,
    bytes_read: usize,
    reverse: bool,
}

unsafe impl Send for IocpSlot {}

impl IocpSlot {
    fn new(capacity: usize) -> io::Result<Self> {
        Ok(Self { buffer: super::resource_error::zeroed_bytes(capacity)?, ..Self::default() })
    }
}

fn configure_slot(
    slot: &mut IocpSlot, base: u64, file_size: u64, chunk_bytes: usize, overlap: usize,
) -> io::Result<()> {
    let end = base.saturating_add(chunk_bytes as u64).min(file_size);
    let start = base.saturating_sub(overlap as u64);
    let len = u32::try_from(end - start)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "IOCP read exceeds DWORD"))?;
    slot.overlapped = Overlapped {
        offset: start as u32,
        offset_high: (start >> 32) as u32,
        ..Default::default()
    };
    slot.buffer.resize(len as usize, 0);
    slot.read_start = start;
    slot.leading_overlap = (base - start) as usize;
    slot.bytes_read = 0;
    Ok(())
}

type Completion<T> = std::thread::Result<io::Result<(Box<IocpSlot>, T)>>;

struct Callbacks<F, T> {
    process: F,
    tx: mpsc::Sender<Completion<T>>,
    cancellation: Cancellation,
    exact: bool,
}

impl<F: Fn(&IocpSlot) -> T, T> Callbacks<F, T> {
    fn complete(&self, mut slot: Box<IocpSlot>, bytes: usize, status: u32) -> Completion<T> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.cancellation.check_io()?;
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            if self.exact && bytes != slot.buffer.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short overlapped read"));
            }
            slot.bytes_read = bytes.min(slot.buffer.len());
            if slot.reverse { slot.buffer[..slot.bytes_read].reverse(); }
            let result = self.cancellation.run(|| (self.process)(&slot));
            Ok((slot, result))
        }))
    }
}

unsafe extern "system" fn complete_read<F, T>(
    _: PTP_CALLBACK_INSTANCE, context: *mut c_void, operation: *mut c_void,
    status: u32, bytes: usize, _: PTP_IO,
) where F: Fn(&IocpSlot) -> T + Sync, T: Send {
    // FileReads::drop joins all callbacks before this borrowed context expires.
    let callbacks = unsafe { &*context.cast::<Callbacks<F, T>>() };
    let slot = unsafe { Box::from_raw(operation.cast::<IocpSlot>()) };
    let _ = callbacks.tx.send(callbacks.complete(slot, bytes, status));
}

struct Binding(PTP_IO);

impl Drop for Binding {
    fn drop(&mut self) {
        unsafe { CloseThreadpoolIo(self.0); }
    }
}

struct FileReads<F, T> {
    // Drop subscription and handle before closing the threadpool binding.
    _subscription: Option<Subscription>,
    file: Arc<TrackedFile>,
    binding: Binding,
    callbacks: Box<Callbacks<F, T>>,
    rx: mpsc::Receiver<Completion<T>>,
    immediate: VecDeque<Completion<T>>,
    pending: usize,
    skip_sync: bool,
}

impl<F: Fn(&IocpSlot) -> T + Sync, T: Send> FileReads<F, T> {
    fn open(path: &Path, share: u32, exact: bool, inline: bool, process: F) -> io::Result<Self> {
        let cancellation = Cancellation::current();
        cancellation.check_io()?;
        let file = Arc::new(TrackedFile::open_with(path, |options| {
            options.read(true).share_mode(share).custom_flags(FILE_FLAG_OVERLAPPED | FILE_FLAG_SEQUENTIAL_SCAN);
        })?);
        let (tx, rx) = mpsc::channel();
        let mut callbacks = Box::new(Callbacks { process, tx, cancellation: cancellation.clone(), exact });
        let io = unsafe { CreateThreadpoolIo(file.as_raw_handle(), Some(complete_read::<F, T>),
            (&raw mut *callbacks).cast(), null()) };
        if io == 0 { return Err(io::Error::last_os_error()); }

        // For one-buffer work and ordered consumers, bypass the callback on a
        // cached synchronous hit if the filesystem supports this handle mode.
        // Parallel matchers instead run on Windows' I/O completion callbacks.
        let skip_sync = inline && unsafe { SetFileCompletionNotificationModes(file.as_raw_handle(),
            FILE_SKIP_COMPLETION_PORT_ON_SUCCESS as u8) } != 0;
        let wake_file = Arc::clone(&file);
        let subscription = cancellation.subscribe(move || unsafe {
            CancelIoEx(wake_file.as_raw_handle(), null_mut());
        });
        Ok(Self {
            _subscription: subscription, file, binding: Binding(io), callbacks, rx,
            immediate: VecDeque::new(), pending: 0, skip_sync,
        })
    }

    fn submit(&mut self, mut slot: Box<IocpSlot>) -> io::Result<()> {
        self.callbacks.cancellation.check_io()?;
        let len = slot.buffer.len() as u32;
        let data = slot.buffer.as_mut_ptr();
        let owned = Box::into_raw(slot);
        let operation = owned.cast();
        let file = self.file.as_raw_handle();
        unsafe { StartThreadpoolIo(self.binding.0); }
        let ok = unsafe { ReadFile(file, data, len, null_mut(), operation) };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                // No kernel completion will be queued for a submission error.
                unsafe { CancelThreadpoolIo(self.binding.0); drop(Box::from_raw(owned)); }
                return Err(error);
            }
        } else if self.skip_sync {
            unsafe { CancelThreadpoolIo(self.binding.0); }
            let mut bytes = 0;
            let ok = unsafe { GetOverlappedResult(file, operation, &mut bytes, 0) };
            let slot = unsafe { Box::from_raw(owned) };
            if ok == 0 { return Err(io::Error::last_os_error()); }
            self.immediate.push_back(self.callbacks.complete(slot, bytes as usize, 0));
        }
        self.pending += 1;
        // A caller may have cancelled between the check and ReadFile. Drop
        // cancels again after the last submission, then joins its completions.
        self.callbacks.cancellation.check_io()
    }

    fn next(&mut self) -> io::Result<(Box<IocpSlot>, T)> {
        self.callbacks.cancellation.check_io()?;
        let result = match self.immediate.pop_front() {
            Some(result) => result,
            None => self.rx.recv().expect("file I/O callback sender is alive"),
        };
        self.pending -= 1;
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }
}

impl<F, T> Drop for FileReads<F, T> {
    fn drop(&mut self) {
        if self.pending != 0 {
            unsafe { CancelIoEx(self.file.as_raw_handle(), null_mut()); }
        }
        // Never discard queued callbacks: each owns a still-allocated slot.
        // This fence also covers a callback returning after its last send.
        unsafe { WaitForThreadpoolIoCallbacks(self.binding.0, 0); }
    }
}

pub(crate) struct IocpScanOutput {
    #[cfg(test)]
    pub(crate) discarded_results: usize,
    #[cfg(test)]
    pub(crate) read_operations: u64,
}

// Read-ahead has two slots. Hold completed buffers inline until the
// next logical chunk can be consumed and its slot recycled.
struct OrderedReads {
    next_offset: u64,
    ready: [Option<Box<IocpSlot>>; 2],
    reversed: bool,
}
impl OrderedReads {
    fn new(offset: u64, reversed: bool) -> Self {
        Self { next_offset: offset, ready: [None, None], reversed }
    }
    fn completed(&mut self, slot: Box<IocpSlot>) {
        let vacant = self.ready.iter_mut().find(|ready| ready.is_none())
            .expect("ordered read has at most two completed slots");
        *vacant = Some(slot);
    }
    fn next(&mut self) -> Option<Box<IocpSlot>> {
        let offset = self.next_offset;
        let reversed = self.reversed;
        let slot = self.ready.iter_mut()
            .find(|ready| ready.as_ref().is_some_and(|slot| {
                slot.read_start + if reversed { slot.bytes_read as u64 } else { 0 } == offset
            }))?
            .take()?;
        self.next_offset = if reversed { slot.read_start } else { offset + slot.bytes_read as u64 };
        Some(slot)
    }
}

pub(crate) const ORDERED_READ_CHUNK: usize = 256 * 1024;

/// Stream one exact range of the observed file in logical offset order.
pub(crate) fn read_range_ordered(
    path: &Path,
    offset: u64,
    len: u64,
    reversed: bool,
    validate_generation: impl FnOnce(&PhysicalFileGeneration) -> io::Result<()>,
    mut consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    const CHUNK: usize = ORDERED_READ_CHUNK;
    let end = offset.checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "IOCP range overflows"))?;
    let share = if len <= CHUNK as u64 { FILE_SHARE_READ } else { SHARE_ALL };
    let mut reads = FileReads::open(path, share, true, true, |_| ())?;
    let metadata = reads.file.metadata()?;
    let before = physical_file_generation_from_metadata(&reads.file, &metadata)?;
    validate_generation(&before)?;
    if end > metadata.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "IOCP range exceeds file"));
    }
    let (first, last) = if reversed { (end, offset) } else { (offset, end) };
    let mut cursor = first;
    let mut submit = |reads: &mut FileReads<_, ()>, mut slot: Box<IocpSlot>| -> io::Result<()> {
        if cursor == last { return Ok(()); }
        let (start, stop) = if reversed {
            (cursor.saturating_sub(CHUNK as u64).max(offset), cursor)
        } else {
            (cursor, cursor.saturating_add(CHUNK as u64).min(end))
        };
        cursor = if reversed { start } else { stop };
        configure_slot(&mut slot, start, stop, CHUNK, 0)?;
        reads.submit(slot)
    };
    let mut ordered = OrderedReads::new(first, reversed);
    for _ in 0..len.div_ceil(CHUNK as u64).min(2) {
        submit(&mut reads, Box::new(IocpSlot::new(CHUNK.min(usize::try_from(len).unwrap_or(usize::MAX)))?))?;
    }
    while ordered.next_offset != last {
        let (slot, ()) = reads.next()?;
        ordered.completed(slot);
        while let Some(mut slot) = ordered.next() {
            let bytes = &mut slot.buffer[..slot.bytes_read];
            if reversed { bytes.reverse(); }
            consume(bytes)?;
            submit(&mut reads, slot)?;
        }
    }
    reads.callbacks.cancellation.check_io()?;
    if before != physical_file_generation(&reads.file)? {
        return Err(io::Error::other("file changed while streaming range"));
    }
    Ok(())
}

/// Match independent chunks in the completion callbacks. Each slot carries
/// its own overlap so the sink can accept chunks in any completion order.
/// The incoming scratch buffer holds one full chunk plus its leading overlap.
pub(crate) fn scan_file<T, F, C>(
    reader: &ManagedReader, range: std::ops::Range<u64>, buffer: Vec<u8>, slots: usize,
    overlap: usize, skip: impl Fn(u64, u64) -> bool,
    scan: F, mut collect: C,
) -> io::Result<IocpScanOutput>
where
    T: Send,
    F: Fn(&[u8], usize, u64) -> ScanBatch<T> + Send + Sync,
    C: FnMut(T, usize) -> io::Result<()> + Send,
{
    Cancellation::check_current_io()?;
    let capacity = buffer.len();
    let chunk_bytes = capacity.checked_sub(overlap).filter(|&n| n != 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty IOCP chunk"))?;
    // The first chunk of a promoted stream also looks back into its prefix.
    let file_size = range.end;
    let mut next = range.start;
    let chunks = file_size.saturating_sub(next).div_ceil(chunk_bytes as u64);
    #[allow(unused_mut)]
    let mut output = IocpScanOutput {
        #[cfg(test)]
        discarded_results: 0,
        #[cfg(test)]
        read_operations: chunks,
    };
    if chunks == 0 { return Ok(output); }
    let mut window = slots.max(1).min(usize::try_from(chunks).unwrap_or(usize::MAX));
    let path = reader.iocp_path().ok_or_else(|| io::Error::other("missing IOCP source"))?;
    let generation = reader.physical_generation();
    let view = reader.read_view();
    let mut reads = FileReads::open(path, SHARE_ALL, generation.is_some(), window == 1,
        |slot| (slot.bytes_read != 0).then(|| scan(
            &slot.buffer[..slot.bytes_read], slot.leading_overlap, slot.read_start)))?;
    let check_generation = |file: &File| -> io::Result<()> {
        if let Some(expected) = generation {
            if physical_file_generation(file)? != *expected {
                return Err(io::Error::other("file changed during embedded scan"));
            }
        }
        Ok(())
    };
    check_generation(&reads.file)?;
    let mut recycled = Some(Box::new(IocpSlot { buffer, ..IocpSlot::default() }));
    let mut completed: Option<ScanBatch<T>> = None;
    loop {
        while next < file_size && reads.pending < window {
            let stop = next.saturating_add(chunk_bytes as u64).min(file_size);
            if skip(next, stop) {
                reads.callbacks.cancellation.check_io()?;
                next = stop;
                #[cfg(test)]
                { output.read_operations -= 1; }
                continue;
            }
            let mut slot = match recycled.take() {
                Some(slot) => slot,
                None => match IocpSlot::new(capacity) {
                    Ok(slot) => Box::new(slot),
                    // Keep recycling the buffers we have. Do not retry the
                    // failed allocation on every subsequent completion.
                    Err(_) => {
                        // The caller supplied the first slot.
                        debug_assert_ne!(reads.pending, 0);
                        window = reads.pending;
                        break;
                    }
                },
            };
            configure_slot(&mut slot, next, file_size, chunk_bytes, overlap)?;
            next = stop;
            if let Some(view) = view {
                // Only the kernel offset is physical. Match and collect in logical
                // coordinates, including the overlap of a reversed chunk.
                let len = slot.buffer.len();
                if let Some(span) = view.single_run(slot.read_start, len as u64) {
                    slot.overlapped.offset = span.start as u32;
                    slot.overlapped.offset_high = (span.start >> 32) as u32;
                    slot.reverse = span.reverse;
                } else {
                    // A seam needs several physical ranges. Reuse the view reader
                    // and the same completion path while other reads are in flight.
                    if reader.read_direct_into_at(slot.read_start, &mut slot.buffer)? != len {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    slot.reverse = false;
                    reads.immediate.push_back(reads.callbacks.complete(slot, len, 0));
                    reads.pending += 1;
                    continue;
                }
            }
            reads.submit(slot)?;
        }
        // Refill before invoking the result consumer.
        drop(recycled.take());
        if let Some(batch) = completed.take() {
            #[cfg(test)]
            { output.discarded_results += batch.discarded_results; }
            // Includes callbacks that already sent their result but whose
            // slot has not yet been received.
            collect(batch.results, reads.pending + 1)?;
        }
        if reads.pending == 0 { break; }
        let (slot, batch) = reads.next()?;
        recycled = Some(slot);
        completed = batch;
    }
    reads.callbacks.cancellation.check_io()?;
    check_generation(&reads.file)?;
    Ok(output)
}

#[cfg(test)]
#[path = "../../tests/unit/io/iocp/tests.rs"]
mod tests;
