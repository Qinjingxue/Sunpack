use crate::protocol::{
    DirectoryQueryHeader, Opcode, Request, Response, Status, DIRECTORY_QUERY_HEADER_BYTES,
    FILE_ID_BYTES, MAX_DIRECTORY_QUERY_BYTES, MAX_DIRECTORY_RESPONSE_BYTES, REQUEST_BYTES,
    RESPONSE_BYTES,
};
use crate::{
    ChangeReasons, PIPE_NAME, PIPE_NAME_ENV, SERVICE_NAME, SERVICE_NAME_ENV, TEST_PIPE_NAME_PREFIX,
    TEST_SERVICE_NAME_PREFIX,
};
use std::borrow::Cow;
use std::env;
use std::io;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY,
    ERROR_SEM_TIMEOUT, ERROR_SERVICE_ALREADY_RUNNING, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::{
    SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_MESSAGE,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, NotifyServiceStatusChangeW, OpenSCManagerW, OpenServiceW,
    QueryServiceStatusEx, StartServiceW, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_NOTIFY_2W, SERVICE_NOTIFY_RUNNING, SERVICE_NOTIFY_START_PENDING,
    SERVICE_NOTIFY_STATUS_CHANGE, SERVICE_NOTIFY_STOPPED, SERVICE_NOTIFY_STOP_PENDING,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
    SERVICE_STATUS_PROCESS, SERVICE_STOPPED, SERVICE_STOP_PENDING,
};

static REQUEST_IDS: AtomicU64 = AtomicU64::new(1);
static DEFAULT_PIPE: [u16; PIPE_NAME.len() + 1] = crate::wide_ascii(PIPE_NAME);
static DEFAULT_SERVICE: [u16; SERVICE_NAME.len() + 1] = crate::wide_ascii(SERVICE_NAME);
static STATE: Mutex<ClientState> = Mutex::new(ClientState {
    idle: None,
    leases: 0,
    generation: 0,
});

struct ClientState {
    idle: Option<BrokerConnection>,
    leases: usize,
    generation: u64,
}

impl ClientState {
    fn lock() -> io::Result<MutexGuard<'static, Self>> {
        STATE
            .lock()
            .map_err(|_| io::Error::other("broker client state poisoned"))
    }

    fn generation(&self) -> io::Result<u64> {
        if self.leases == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "SunPack Watch Broker has not been acquired",
            ));
        }
        Ok(self.generation)
    }

    fn take_idle(&mut self, generation: u64) -> io::Result<Option<BrokerConnection>> {
        if self.generation()? != generation {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "SunPack Watch Broker lease ended",
            ));
        }
        Ok(self.idle.take())
    }

    fn recycle(
        &mut self,
        generation: u64,
        connection: BrokerConnection,
    ) -> Option<BrokerConnection> {
        if self.leases != 0 && self.generation == generation && self.idle.is_none() {
            self.idle = Some(connection);
            return None;
        }
        Some(connection)
    }
}

struct BrokerConnection(HANDLE);

#[derive(Clone, Copy)]
struct DirectoryQuery<'a> {
    header: [u8; DIRECTORY_QUERY_HEADER_BYTES],
    ids: &'a [u8],
}

unsafe impl Send for BrokerConnection {}

impl Drop for BrokerConnection {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

impl BrokerConnection {
    fn transact(
        &mut self,
        request_id: u64,
        request: &[u8; REQUEST_BYTES],
        query: Option<DirectoryQuery<'_>>,
        payload: &mut Vec<u8>,
    ) -> io::Result<Response> {
        write_exact(self.0, request)?;
        if let Some(query) = query {
            write_exact(self.0, &query.header)?;
            write_exact(self.0, query.ids)?;
        }
        let mut response_bytes = [0u8; RESPONSE_BYTES];
        read_exact(self.0, &mut response_bytes)?;
        let response = Response::decode(&response_bytes)?;
        if response.request_id != request_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "broker response request ID mismatch",
            ));
        }
        let payload_len = if query.is_some() && response.status == Status::Ok {
            response.reasons_all as usize
        } else {
            0
        };
        if payload_len > MAX_DIRECTORY_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "broker payload exceeds limit",
            ));
        }
        payload.resize(payload_len, 0);
        if payload_len > 0 {
            read_exact(self.0, payload)?;
        }
        Ok(response)
    }
}

pub fn broker_acquire() -> io::Result<()> {
    let mut state = ClientState::lock()?;
    if state.leases != 0 {
        state.leases += 1;
        return Ok(());
    }
    drop(state);
    let connection = connect_and_hello(None)?;
    let mut state = ClientState::lock()?;
    state.leases += 1;
    let generation = state.generation;
    let retired = state.recycle(generation, connection);
    drop(state);
    drop(retired);
    Ok(())
}

pub fn broker_release() -> io::Result<()> {
    let mut state = ClientState::lock()?;
    if state.leases == 0 {
        return Ok(());
    }
    state.leases -= 1;
    if state.leases == 0 {
        // In-flight requests close their own pipes when they finish.
        state.generation = state.generation.wrapping_add(1);
        let idle = state.idle.take();
        drop(state);
        drop(idle);
    }
    Ok(())
}

pub fn broker_volume_cursor(volume_guid: &str) -> io::Result<(u64, i64)> {
    let mut request = Request::simple(Opcode::ProbeVolume, next_request_id());
    request.volume_guid = volume_guid;
    let response = transact_request(&request, None, &mut Vec::new())?;
    Ok((response.journal_id, response.next_usn))
}

pub fn broker_read_change_reasons(
    volume_guid: &str,
    file_id: [u8; FILE_ID_BYTES],
    file_id_len: u8,
    previous_usn: i64,
    current_usn: i64,
) -> io::Result<ChangeReasons> {
    let mut request = Request::simple(Opcode::ReadChangeReasons, next_request_id());
    request.volume_guid = volume_guid;
    request.file_id = file_id;
    request.file_id_len = file_id_len;
    request.previous_usn = previous_usn;
    request.current_usn = current_usn;
    let response = transact_request(&request, None, &mut Vec::new())?;
    Ok(ChangeReasons {
        all: response.reasons_all,
        without_close: response.reasons_without_close,
    })
}

pub fn broker_for_each_directory_change(
    volume: &str,
    journal: u64,
    directories: &[[u8; FILE_ID_BYTES]],
    start: i64,
    end: i64,
    mut observe: impl FnMut(usize, &str) -> io::Result<()>,
) -> io::Result<()> {
    if directories.is_empty() || start < 0 || end <= start {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid directory recovery query",
        ));
    }
    let batch_ids = MAX_DIRECTORY_QUERY_BYTES / FILE_ID_BYTES;
    // Only the ID and cursor change between pages of this logical query.
    let mut request = Request::simple(Opcode::ReadDirectoriesChanges, 0);
    request.volume_guid = volume;
    request.current_usn = end;
    let mut payload = Vec::new();
    for (batch, ids) in directories.chunks(batch_ids).enumerate() {
        let encoded_ids = ids.as_flattened();
        let query = DirectoryQuery {
            header: DirectoryQueryHeader {
                id_bytes: encoded_ids.len(),
                journal,
            }
            .encode(),
            ids: encoded_ids,
        };
        let mut cursor = start;
        while cursor < end {
            request.request_id = next_request_id();
            request.previous_usn = cursor;
            // Return the pipe before running the caller's page observer.
            let response = transact_request(&request, Some(query), &mut payload)?;
            if response.journal_id != journal
                || response.next_usn <= cursor
                || response.next_usn > end
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid directory recovery cursor",
                ));
            }
            let mut input = payload.as_slice();
            let mut count = 0usize;
            while !input.is_empty() {
                if input.len() < 8 {
                    return Err(io::Error::other("truncated directory change"));
                }
                let index = u32::from_le_bytes(input[..4].try_into().unwrap()) as usize;
                let length = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
                input = &input[8..];
                if index >= ids.len() || length > input.len() {
                    return Err(io::Error::other("invalid directory change"));
                }
                let name = std::str::from_utf8(&input[..length])
                    .map_err(|_| io::Error::other("invalid directory change UTF-8"))?;
                observe(batch * batch_ids + index, name)?;
                input = &input[length..];
                count += 1;
            }
            if count != response.reasons_without_close as usize {
                return Err(io::Error::other("directory recovery count mismatch"));
            }
            cursor = response.next_usn;
        }
    }
    Ok(())
}

fn transact_request(
    request: &Request<'_>,
    query: Option<DirectoryQuery<'_>>,
    payload: &mut Vec<u8>,
) -> io::Result<Response> {
    // Only these read-only requests are safe to replay after the pipe dies:
    // a request may have reached the broker before the connection was lost.
    let replay_safe = matches!(
        request.opcode,
        Opcode::ProbeVolume | Opcode::ReadChangeReasons
    );
    let encoded = request.encode();
    let (generation, frame, mut idle) = {
        let mut state = ClientState::lock()?;
        let generation = state.generation()?;
        (generation, encoded?, state.idle.take())
    };
    let mut replayed = false;
    loop {
        let mut connection = match idle.take() {
            Some(connection) => connection,
            None => connect_and_hello(Some(generation))?,
        };
        match connection.transact(request.request_id, &frame, query, payload) {
            Ok(response) => {
                // Keep one idle pipe to preserve the broker lease. Surplus
                // connections release their server threads when work ends.
                let retired = ClientState::lock()?.recycle(generation, connection);
                drop(retired);
                return ensure_ok(response);
            }
            Err(error) => {
                drop(connection);
                if !replay_safe || !is_transient_broker_io(&error) {
                    return Err(error);
                }
                // A stale cached pipe can be replaced immediately. Back off
                // only when a replacement pipe also fails during this request.
                if replayed {
                    thread::sleep(Duration::from_millis(50));
                }
                replayed = true;
            }
        }
    }
}

fn is_transient_broker_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::NotConnected
    ) || matches!(
        error.raw_os_error(),
        Some(109 | 232 | 233 | 231) // BROKEN_PIPE, NO_DATA, PIPE_NOT_CONNECTED, PIPE_BUSY
    )
}

fn connect_and_hello(generation: Option<u64>) -> io::Result<BrokerConnection> {
    let pipe_name = configured_name(PIPE_NAME_ENV, &DEFAULT_PIPE, TEST_PIPE_NAME_PREFIX);
    if generation.is_none() {
        start_service()?;
    }
    let mut starting_service = false;
    loop {
        if let Some(generation) = generation {
            // Under pipe saturation, reuse a returning connection even if
            // the service still has no free pipe instance.
            match ClientState::lock()?.take_idle(generation) {
                Ok(Some(idle)) => return Ok(idle),
                Ok(None) => {}
                // Complete Hello if this request started the service. It
                // only exits automatically once it has seen a lease.
                Err(_) if starting_service => {}
                Err(error) => return Err(error),
            }
        }
        match open_pipe(&pipe_name) {
            Ok(mut connection) => {
                let request_id = next_request_id();
                let hello = Request::simple(Opcode::Hello, request_id).encode()?;
                match connection.transact(request_id, &hello, None, &mut Vec::new()) {
                    Ok(response) => {
                        ensure_ok(response)?;
                        return Ok(connection);
                    }
                    Err(error) if is_transient_broker_io(&error) => {
                        drop(connection);
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                // The broker creates its first listener before publishing
                // RUNNING. Try opening it as soon as SCM startup returns.
                start_service()?;
                starting_service = true;
            }
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                wait_for_pipe(&pipe_name)?;
            }
            Err(error) => return Err(error),
        }
    }
}

fn next_request_id() -> u64 {
    REQUEST_IDS.fetch_add(1, Ordering::Relaxed)
}

fn ensure_ok(response: Response) -> io::Result<Response> {
    if response.status == Status::Ok {
        return Ok(response);
    }
    if response.win32_error != 0 {
        return Err(io::Error::from_raw_os_error(response.win32_error as i32));
    }
    let kind = match response.status {
        Status::InvalidRequest => io::ErrorKind::InvalidInput,
        Status::NotFound => io::ErrorKind::NotFound,
        _ => io::ErrorKind::Other,
    };
    Err(io::Error::new(
        kind,
        format!("SunPack Watch Broker returned {:?}", response.status),
    ))
}

fn start_service() -> io::Result<()> {
    loop {
        match start_service_once() {
            // A last-lease shutdown can race a new connection.
            Err(error) if matches!(error.raw_os_error(), Some(1053 | 1055 | 1061)) => {
                thread::sleep(Duration::from_millis(50));
            }
            result => return result,
        }
    }
}

fn start_service_once() -> io::Result<()> {
    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(io::Error::last_os_error());
    }
    let service_name = configured_name(SERVICE_NAME_ENV, &DEFAULT_SERVICE, TEST_SERVICE_NAME_PREFIX);
    let service = unsafe {
        OpenServiceW(
            manager,
            service_name.as_ptr(),
            SERVICE_START | SERVICE_QUERY_STATUS,
        )
    };
    if service.is_null() {
        let error = io::Error::last_os_error();
        unsafe { CloseServiceHandle(manager) };
        return Err(error);
    }
    let result = drive_service_start(
        || query_service_status(service),
        || {
            if unsafe { StartServiceW(service, 0, null()) } != 0 {
                return Ok(());
            }
            let error = unsafe { GetLastError() };
            if error == ERROR_SERVICE_ALREADY_RUNNING {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(error as i32))
            }
        },
        |state| wait_service_change(service, state),
    );
    unsafe {
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
    }
    result
}

fn drive_service_start(
    mut query: impl FnMut() -> io::Result<SERVICE_STATUS_PROCESS>,
    mut start: impl FnMut() -> io::Result<()>,
    mut wait: impl FnMut(u32) -> io::Result<()>,
) -> io::Result<()> {
    let mut requested = false;
    loop {
        let status = query()?;
        match status.dwCurrentState {
            SERVICE_RUNNING => return Ok(()),
            SERVICE_STOPPED => {
                // A successful old instance can stop between StartService and
                // the status query. Re-enter the same startup path; a real
                // startup failure still propagates its OS error immediately.
                if requested && status.dwWin32ExitCode != 0 {
                    return Err(io::Error::from_raw_os_error(status.dwWin32ExitCode as i32));
                }
                start()?;
                requested = true;
            }
            SERVICE_START_PENDING => {
                requested = true;
                wait(SERVICE_START_PENDING)?;
            }
            SERVICE_STOP_PENDING => wait(SERVICE_STOP_PENDING)?,
            state => {
                return Err(io::Error::other(format!(
                    "unexpected Watch Broker service state {state}"
                )))
            }
        }
    }
}

fn wait_service_change(
    service: windows_sys::Win32::System::Services::SC_HANDLE,
    state: u32,
) -> io::Result<()> {
    use std::cell::Cell;
    use std::ffi::c_void;
    use windows_sys::Win32::System::Threading::{SleepEx, INFINITE};

    unsafe extern "system" fn changed(parameter: *const c_void) {
        let notification = &*parameter.cast::<SERVICE_NOTIFY_2W>();
        let completed = &*notification.pContext.cast::<Cell<bool>>();
        completed.set(true);
    }

    let completed = Cell::new(false);
    let mut notification = SERVICE_NOTIFY_2W {
        dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
        pfnNotifyCallback: Some(changed),
        pContext: (&completed as *const Cell<bool>).cast_mut().cast(),
        ..Default::default()
    };
    let current = match state {
        SERVICE_START_PENDING => SERVICE_NOTIFY_START_PENDING,
        SERVICE_STOP_PENDING => SERVICE_NOTIFY_STOP_PENDING,
        _ => unreachable!(),
    };
    let mask = (SERVICE_NOTIFY_STOPPED
        | SERVICE_NOTIFY_START_PENDING
        | SERVICE_NOTIFY_STOP_PENDING
        | SERVICE_NOTIFY_RUNNING)
        & !current;
    let error = unsafe { NotifyServiceStatusChangeW(service, mask, &mut notification) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    // SCM queues the callback on this thread. Keeping both stack values alive
    // through its delivery avoids an extra thread, timer, or polling loop.
    while !completed.get() {
        unsafe {
            SleepEx(INFINITE, 1);
        }
    }
    if notification.dwNotificationStatus != 0 {
        return Err(io::Error::from_raw_os_error(
            notification.dwNotificationStatus as i32,
        ));
    }
    Ok(())
}

fn query_service_status(
    service: windows_sys::Win32::System::Services::SC_HANDLE,
) -> io::Result<SERVICE_STATUS_PROCESS> {
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            &mut status as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(status)
    }
}

fn open_pipe(pipe_name: &[u16]) -> io::Result<BrokerConnection> {
    let handle = unsafe {
        CreateFileW(
            pipe_name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let connection = BrokerConnection(handle);
    let mode = PIPE_READMODE_MESSAGE;
    if unsafe { SetNamedPipeHandleState(handle, &mode, null(), null()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(connection)
}

fn wait_for_pipe(pipe_name: &[u16]) -> io::Result<()> {
    if unsafe { WaitNamedPipeW(pipe_name.as_ptr(), 50) } == 0 {
        match unsafe { GetLastError() } {
            // A busy pipe can disappear during last-lease shutdown. Reopen
            // it or drive the SCM through that transition on the next attempt.
            ERROR_SEM_TIMEOUT | ERROR_FILE_NOT_FOUND => {}
            error => return Err(io::Error::from_raw_os_error(error as i32)),
        }
    }
    Ok(())
}

fn write_exact(handle: HANDLE, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0u32;
    let ok = unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(pipe_error());
    }
    if written as usize != bytes.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "short broker pipe write"));
    }
    Ok(())
}

fn read_exact(handle: HANDLE, bytes: &mut [u8]) -> io::Result<()> {
    let mut read = 0u32;
    let ok = unsafe {
        ReadFile(
            handle,
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            &mut read,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(pipe_error());
    }
    if read as usize != bytes.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short broker pipe message"));
    }
    Ok(())
}

fn pipe_error() -> io::Error {
    let error = unsafe { GetLastError() };
    if error == ERROR_BROKEN_PIPE {
        io::Error::new(
            io::ErrorKind::BrokenPipe,
            "SunPack Watch Broker disconnected",
        )
    } else {
        io::Error::from_raw_os_error(error as i32)
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn configured_name(variable: &str, default: &'static [u16], test_prefix: &str) -> Cow<'static, [u16]> {
    env::var(variable)
        .ok()
        .filter(|value| value.starts_with(test_prefix))
        .map_or(Cow::Borrowed(default), |value| Cow::Owned(wide(&value)))
}

#[cfg(test)]
#[path = "../tests/unit/client/tests.rs"]
mod tests;
