import ctypes
import logging
import threading
import time
from ctypes import wintypes
from typing import Callable, Iterable, List, Optional, Set, Tuple

from .process_control import MemoryRange

LOG = logging.getLogger(__name__)

TH32CS_SNAPTHREAD = 0x4
TH32CS_SNAPMODULE = 0x8
THREAD_GET_CONTEXT = 0x8
THREAD_QUERY_INFORMATION = 0x40
PROCESS_SUSPEND_RESUME = 0x0800
CONTEXT_AMD64 = 0x100000
CONTEXT_FULL = CONTEXT_AMD64 | 0x1 | 0x2 | 0x4
MAX_PATH = 260
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG),
        ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * MAX_PATH),
    ]


class CONTEXT(ctypes.Structure):
    _fields_ = [
        ("P1Home", ctypes.c_uint64),
        ("P2Home", ctypes.c_uint64),
        ("P3Home", ctypes.c_uint64),
        ("P4Home", ctypes.c_uint64),
        ("P5Home", ctypes.c_uint64),
        ("P6Home", ctypes.c_uint64),
        ("ContextFlags", wintypes.DWORD),
        ("MxCsr", wintypes.DWORD),
        ("SegCs", wintypes.WORD),
        ("SegDs", wintypes.WORD),
        ("SegEs", wintypes.WORD),
        ("SegFs", wintypes.WORD),
        ("SegGs", wintypes.WORD),
        ("SegSs", wintypes.WORD),
        ("EFlags", wintypes.DWORD),
        ("Dr0", ctypes.c_uint64),
        ("Dr1", ctypes.c_uint64),
        ("Dr2", ctypes.c_uint64),
        ("Dr3", ctypes.c_uint64),
        ("Dr6", ctypes.c_uint64),
        ("Dr7", ctypes.c_uint64),
        ("Rax", ctypes.c_uint64),
        ("Rcx", ctypes.c_uint64),
        ("Rdx", ctypes.c_uint64),
        ("Rbx", ctypes.c_uint64),
        ("Rsp", ctypes.c_uint64),
        ("Rbp", ctypes.c_uint64),
        ("Rsi", ctypes.c_uint64),
        ("Rdi", ctypes.c_uint64),
        ("R8", ctypes.c_uint64),
        ("R9", ctypes.c_uint64),
        ("R10", ctypes.c_uint64),
        ("R11", ctypes.c_uint64),
        ("R12", ctypes.c_uint64),
        ("R13", ctypes.c_uint64),
        ("R14", ctypes.c_uint64),
        ("R15", ctypes.c_uint64),
        ("Rip", ctypes.c_uint64),
        ("_pad", ctypes.c_byte * (0x4d0 - 0x100)),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.Thread32First.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)
]
kernel32.Thread32First.restype = wintypes.BOOL
kernel32.Thread32Next.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)
]
kernel32.Thread32Next.restype = wintypes.BOOL
kernel32.Module32FirstW.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)
]
kernel32.Module32FirstW.restype = wintypes.BOOL
kernel32.Module32NextW.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)
]
kernel32.Module32NextW.restype = wintypes.BOOL
kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(CONTEXT)]
kernel32.GetThreadContext.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE

ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
ntdll.NtSuspendProcess.restype = wintypes.LONG
ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
ntdll.NtResumeProcess.restype = wintypes.LONG


def _create_snapshot(flags: int, pid: int) -> int:
    snapshot = kernel32.CreateToolhelp32Snapshot(flags, pid)
    if not snapshot or snapshot == INVALID_HANDLE_VALUE:
        raise OSError(
            f"CreateToolhelp32Snapshot failed (error {ctypes.get_last_error()})"
        )
    return int(snapshot)


def _enumerate_modules(pid: int) -> List[Tuple[str, int, int]]:
    snapshot = _create_snapshot(TH32CS_SNAPMODULE, pid)
    modules: List[Tuple[str, int, int]] = []
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
        found = kernel32.Module32FirstW(snapshot, ctypes.byref(entry))
        while found:
            base = entry.modBaseAddr
            if base:
                modules.append(
                    (str(entry.szModule), int(base), int(entry.modBaseSize)))
            entry = MODULEENTRY32W()
            entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
            found = kernel32.Module32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return modules


def get_remote_module_base(pid: int, module_name: str) -> Optional[int]:
    target = module_name.lower()
    for name, base, _size in _enumerate_modules(pid):
        if name.lower() == target:
            return base
    return None


def suspend_process(pid: int) -> None:
    """Suspend all threads of the target process via NtSuspendProcess."""
    handle = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not handle:
        raise OSError(
            f"OpenProcess(PROCESS_SUSPEND_RESUME) failed for pid {pid} "
            f"(error {ctypes.get_last_error()})")
    try:
        status = ntdll.NtSuspendProcess(handle)
        if status != 0:
            raise OSError(f"NtSuspendProcess failed for pid {pid} "
                          f"(status 0x{status & 0xffffffff:08x})")
    finally:
        kernel32.CloseHandle(handle)


def resume_process(pid: int) -> None:
    """Resume all threads of the target process via NtResumeProcess."""
    handle = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not handle:
        raise OSError(
            f"OpenProcess(PROCESS_SUSPEND_RESUME) failed for pid {pid} "
            f"(error {ctypes.get_last_error()})")
    try:
        status = ntdll.NtResumeProcess(handle)
        if status != 0:
            raise OSError(f"NtResumeProcess failed for pid {pid} "
                          f"(status 0x{status & 0xffffffff:08x})")
    finally:
        kernel32.CloseHandle(handle)


def snapshot_thread_ids(pid: int) -> List[int]:
    snapshot = _create_snapshot(TH32CS_SNAPTHREAD, 0)
    thread_ids: List[int] = []
    try:
        entry = THREADENTRY32()
        entry.dwSize = ctypes.sizeof(THREADENTRY32)
        found = kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while found:
            if entry.th32OwnerProcessID == pid:
                thread_ids.append(entry.th32ThreadID)
            found = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return thread_ids


def read_thread_context(tid: int) -> Optional[CONTEXT]:
    handle = kernel32.OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                 False, tid)
    if not handle:
        return None
    try:
        context = CONTEXT()
        context.ContextFlags = CONTEXT_FULL
        if not kernel32.GetThreadContext(handle, ctypes.byref(context)):
            return None
        return context
    finally:
        kernel32.CloseHandle(handle)


class TextOepWatcher(threading.Thread):
    """Polls target thread RIPs until one lands in an original executable
    section."""

    def __init__(self,
                 pid: int,
                 image_base: int,
                 executable_section_ranges: List[MemoryRange],
                 notify_oep_reached: Callable[[int, int, bool], None],
                 poll_interval: float = 0.005,
                 dense_poll_interval: Optional[float] = None) -> None:
        super().__init__(daemon=True)
        self.pid = pid
        self.image_base = image_base
        self.notify_oep_reached = notify_oep_reached
        self.poll_interval = poll_interval
        self.dense_poll_interval = (dense_poll_interval if dense_poll_interval
                                    is not None else poll_interval)
        self._ranges: List[Tuple[int, int]] = [
            (image_base + r.base, image_base + r.base + r.size)
            for r in executable_section_ranges
        ]
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._lock = threading.Lock()
        self._priority_thread_ids: Set[int] = set()
        self._dense_enabled = False
        self.found = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()

    def add_priority_threads(self, thread_ids: Iterable[int]) -> None:
        """Switch to dense polling and prioritize the given threads."""
        with self._lock:
            self._priority_thread_ids.update(thread_ids)
            self._dense_enabled = bool(self._priority_thread_ids)
        self._wake_event.set()

    def _check_threads(self, thread_ids: Iterable[int]) -> bool:
        for tid in thread_ids:
            context = read_thread_context(tid)
            if context is None:
                continue
            rip = int(context.Rip)
            if any(start <= rip < end for start, end in self._ranges):
                LOG.info(
                    "First sampled RIP in original executable section: "
                    "thread=%d RIP=%s (RVA=%s)", tid, hex(rip),
                    hex(rip - self.image_base))
                self.found.set()
                self.notify_oep_reached(self.image_base, rip, False)
                return True
        return False

    def run(self) -> None:
        last_full_scan = 0.0
        while not self._stop_event.is_set():
            try:
                thread_ids = snapshot_thread_ids(self.pid)
            except OSError:
                return
            with self._lock:
                dense = self._dense_enabled
                priority_tids = self._priority_thread_ids.intersection(
                    thread_ids)
            if dense:
                if self._check_threads(priority_tids):
                    return
                now = time.monotonic()
                if now - last_full_scan >= self.poll_interval:
                    last_full_scan = now
                    other_tids = [
                        tid for tid in thread_ids if tid not in priority_tids
                    ]
                    if self._check_threads(other_tids):
                        return
                interval = self.dense_poll_interval
            else:
                last_full_scan = time.monotonic()
                if self._check_threads(thread_ids):
                    return
                interval = self.poll_interval
            self._wake_event.wait(interval)
            self._wake_event.clear()
