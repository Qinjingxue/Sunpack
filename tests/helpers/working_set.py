"""Sample the sum of current working sets of live members of a Windows Job."""
import _winapi
import ctypes as c
import threading
from ctypes import wintypes as w

from tests.helpers.windows_job import _check, _in_job, _kernel_function, _query_job


class _Counters(c.Structure):
    _fields_ = [("size", w.DWORD), ("faults", w.DWORD),
                ("high_water", c.c_size_t), ("current", c.c_size_t),
                ("unused", c.c_size_t * 6)]


_memory = _kernel_function("K32GetProcessMemoryInfo", w.BOOL, w.HANDLE,
                           c.POINTER(_Counters), w.DWORD)
_timer = _kernel_function("CreateWaitableTimerExW", w.HANDLE, c.c_void_p, w.LPCWSTR,
                          w.DWORD, w.DWORD)
_arm = _kernel_function("SetWaitableTimer", w.BOOL, w.HANDLE, c.POINTER(c.c_longlong),
                        w.LONG, c.c_void_p, c.c_void_p, w.BOOL)
_event = _kernel_function("CreateEventW", w.HANDLE, c.c_void_p, w.BOOL, w.BOOL, w.LPCWSTR)
_signal = _kernel_function("SetEvent", w.BOOL, w.HANDLE)


def current_bytes(handle):
    counters = _Counters()
    counters.size = c.sizeof(counters)
    _check(_memory(handle, c.byref(counters), counters.size))
    return counters.current


class JobWorkingSet:
    """One sweep per sample. Shared pages count once per process that maps them."""
    def __init__(self, job):
        self.job = job
        self.ids = (c.c_size_t * 33)()

    def total(self, exclude_pid=None):
        # JOBOBJECT_BASIC_PROCESS_ID_LIST begins with two DWORDs, then ULONG_PTRs.
        while True:
            if _query_job(self.job, 3, self.ids, c.sizeof(self.ids), None):
                assigned, count = c.cast(self.ids, c.POINTER(w.DWORD))[:2]
                if count == assigned:
                    break
            elif c.get_last_error() != 234:  # ERROR_MORE_DATA
                raise c.WinError(c.get_last_error())
            self.ids = (c.c_size_t * (2 * len(self.ids)))()
        pids = (c.c_size_t * count).from_buffer(self.ids, 8)
        total = 0
        for pid in pids:
            if pid == exclude_pid:
                continue
            try:
                proc = _winapi.OpenProcess(0x101000, False, pid)
            except OSError as error:
                if error.winerror == 87:  # exited between enumeration and open
                    continue
                raise
            try:
                member = w.BOOL()
                _check(_in_job(proc, self.job, c.byref(member)))
                if member.value:  # PID could have been reused
                    total += current_bytes(proc)
            except OSError:
                if _winapi.WaitForSingleObject(proc, 0) != _winapi.WAIT_OBJECT_0:
                    raise
            finally:
                _winapi.CloseHandle(proc)
        return total


class WorkingSetSampler:
    """For short CLI trials, use a high-resolution timer and an interruptible stop."""
    def __init__(self, job, period_ms=1):
        self.tree = JobWorkingSet(job)
        self.period_ms = period_ms
        self.peak = self.samples = 0
        self.error = None
        self.lock = threading.Lock()

    def sample(self):
        with self.lock:
            if self.error:
                raise self.error
            current = self.tree.total()
            if current:
                self.samples += 1
                self.peak = max(self.peak, current)
            return self.peak

    def _run(self):
        try:
            while _winapi.WaitForMultipleObjects((self.stop, self.timer), False,
                                                 _winapi.INFINITE) == 1:
                self.sample()
        except Exception as exc:
            self.error = exc

    def __enter__(self):
        self.stop = _event(None, True, False, None)
        _check(self.stop)
        try:
            self.timer = _timer(None, None, 2, 0x100002)  # high resolution, modify + sync
            _check(self.timer)
            due = c.c_longlong(-10_000 * self.period_ms)
            _check(_arm(self.timer, c.byref(due), self.period_ms, None, None, False))
            self.thread = threading.Thread(target=self._run, name="working-set")
            self.thread.start()
        except BaseException:
            if self.timer:
                _winapi.CloseHandle(self.timer)
            _winapi.CloseHandle(self.stop)
            raise
        return self

    def __exit__(self, kind, *_):
        try:
            _check(_signal(self.stop))
            self.thread.join()
        finally:
            _winapi.CloseHandle(self.timer)
            _winapi.CloseHandle(self.stop)
        if kind is None and self.error:
            raise self.error
