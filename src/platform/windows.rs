//! Windows backend: process memory through the Win32 API.
//!
//! This preserves zhol's original behaviour; the OS calls are the same ones the
//! crate used before the platform split, only relocated behind the neutral
//! [`super`] surface and returning the neutral [`Module`]/[`Region`]/[`Protect`]
//! types instead of raw Win32 structs.

use std::time::Duration;

use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HMODULE};
use windows::Win32::System::Diagnostics::Debug::{
    FormatMessageW, ReadProcessMemory, WriteProcessMemory, FORMAT_MESSAGE_ALLOCATE_BUFFER,
    FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, VirtualProtectEx, VirtualQueryEx, MEMORY_BASIC_INFORMATION,
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_GUARD,
    PAGE_PROTECTION_FLAGS,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleFileNameExA, GetModuleInformation, LIST_MODULES_32BIT,
    LIST_MODULES_DEFAULT, MODULEINFO,
};
use windows::Win32::System::Threading::{
    GetProcessId, IsWow64Process, OpenProcess, OpenThread, ResumeThread, SuspendThread,
    PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME,
};

use super::{Module, Protect, Region};
use crate::process::SafeHandle;
use crate::{MemOpError, MemOpResult};

/// Per-process handle: a Win32 process `HANDLE`.
pub struct Target {
    pub handle: HANDLE,
}

unsafe impl Send for Target {}
unsafe impl Sync for Target {}

impl Target {
    /// Wrap an already-open process handle (the classic zhol entry point).
    pub fn from_handle(handle: HANDLE) -> Self {
        Target { handle }
    }
}

/// Open a target by pid with the access rights memory work needs.
pub fn open(pid: u32) -> MemOpResult<Target> {
    let handle = unsafe {
        OpenProcess(
            PROCESS_VM_READ
                | PROCESS_VM_WRITE
                | PROCESS_VM_OPERATION
                | PROCESS_QUERY_INFORMATION,
            false,
            pid,
        )
    }
    .map_err(|e| MemOpError::Os(format!("OpenProcess({pid}): {e}")))?;
    Ok(Target { handle })
}

pub fn last_error() -> MemOpError {
    unsafe {
        let code = GetLastError();
        let buffer = PWSTR::null();
        let n = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER
                | FORMAT_MESSAGE_FROM_SYSTEM
                | FORMAT_MESSAGE_IGNORE_INSERTS,
            None,
            code.0,
            0,
            buffer,
            0,
            None,
        );
        let msg = if n > 0 && !buffer.is_null() {
            buffer.to_string().unwrap_or_default()
        } else {
            String::new()
        };
        MemOpError::Os(format!("Windows error {:08X}: {}", code.0, msg))
    }
}

fn acquire<'a>(
    handle: &'a SafeHandle,
    timeout: Option<Duration>,
) -> MemOpResult<crate::process::SafeHandleGuard<'a>> {
    handle
        .acquire_with_timeout(timeout)
        .ok_or(MemOpError::Timeout(timeout))
}

pub fn read_mem(
    handle: &SafeHandle,
    addr: usize,
    size: usize,
    timeout: Option<Duration>,
) -> MemOpResult<Vec<u8>> {
    let guard = acquire(handle, timeout)?;
    let mut buffer = vec![0u8; size];
    let mut bytes_read = 0usize;
    unsafe {
        ReadProcessMemory(
            guard.handle,
            addr as *const _,
            buffer.as_mut_ptr() as *mut _,
            size,
            Some(&mut bytes_read),
        )
        .map_err(|e| MemOpError::Os(format!("ReadProcessMemory @ {addr:#x}: {e}")))?;
    }
    buffer.truncate(bytes_read);
    Ok(buffer)
}

pub fn write_mem(
    handle: &SafeHandle,
    addr: usize,
    bytes: &[u8],
    timeout: Option<Duration>,
) -> MemOpResult<usize> {
    let guard = acquire(handle, timeout)?;
    let mut bytes_written = 0usize;
    unsafe {
        WriteProcessMemory(
            guard.handle,
            addr as *mut _,
            bytes.as_ptr() as *const _,
            bytes.len(),
            Some(&mut bytes_written),
        )
        .map_err(|e| MemOpError::Os(format!("WriteProcessMemory @ {addr:#x}: {e}")))?;
    }
    Ok(bytes_written)
}

fn module_info(handle: HANDLE, module: HMODULE) -> MemOpResult<MODULEINFO> {
    let mut info = MODULEINFO::default();
    unsafe {
        GetModuleInformation(handle, module, &mut info, std::mem::size_of::<MODULEINFO>() as u32)
            .map_err(|e| MemOpError::Os(format!("GetModuleInformation: {e}")))?;
    }
    Ok(info)
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

pub fn enum_modules(handle: &SafeHandle, timeout: Option<Duration>) -> MemOpResult<Vec<Module>> {
    // By default a 32-bit target only lists the 64-bit modules that support it.
    let filter = if is_wow64(handle)? { LIST_MODULES_32BIT } else { LIST_MODULES_DEFAULT };
    let guard = acquire(handle, timeout)?;
    let h = guard.handle;

    let mut modules = vec![HMODULE::default(); 1024];
    let mut bytes_needed = 0u32;
    unsafe {
        EnumProcessModulesEx(
            h,
            modules.as_mut_ptr(),
            (modules.len() * std::mem::size_of::<HMODULE>()) as u32,
            &mut bytes_needed,
            filter,
        )
        .map_err(|e| MemOpError::Os(format!("EnumProcessModulesEx: {e}")))?;
        modules.truncate(bytes_needed as usize / std::mem::size_of::<HMODULE>());
    }

    let mut out = Vec::with_capacity(modules.len());
    for &module in &modules {
        let mut name_raw = [0u8; 260];
        let len = unsafe { GetModuleFileNameExA(h, module, &mut name_raw) };
        if len == 0 {
            continue;
        }
        let end = name_raw.iter().position(|&c| c == 0).unwrap_or(len as usize);
        let name = String::from_utf8_lossy(&name_raw[..end]).into_owned();
        let info = module_info(h, module)?;
        out.push(Module {
            name: basename(&name).to_string(),
            base: info.lpBaseOfDll as usize,
            size: info.SizeOfImage as usize,
        });
    }
    Ok(out)
}

pub fn query_region(
    handle: &SafeHandle,
    addr: usize,
    timeout: Option<Duration>,
) -> MemOpResult<Region> {
    let guard = acquire(handle, timeout)?;
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let n = unsafe {
        VirtualQueryEx(
            guard.handle,
            Some(addr as *const _),
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if n == 0 {
        return Err(last_error());
    }
    let p = mbi.Protect.0;
    let readable = p & 0xEE != 0; // READONLY|READWRITE|WRITECOPY|EXECUTE_READ|_READWRITE|_WRITECOPY
    let writable = p & 0xCC != 0; // READWRITE|WRITECOPY|EXECUTE_READWRITE|EXECUTE_WRITECOPY
    let executable = p & 0xF0 != 0; // EXECUTE|EXECUTE_READ|_READWRITE|_WRITECOPY
    Ok(Region {
        base: mbi.BaseAddress as usize,
        size: mbi.RegionSize,
        readable,
        writable,
        executable,
        committed: mbi.State == MEM_COMMIT,
        guarded: (p & PAGE_GUARD.0) != 0,
    })
}

pub fn alloc(handle: &SafeHandle, size: usize) -> MemOpResult<usize> {
    let guard = acquire(handle, Some(Duration::from_millis(10)))?;
    let addr = unsafe {
        VirtualAllocEx(
            guard.handle,
            None,
            size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    };
    if addr.is_null() {
        return Err(last_error());
    }
    Ok(addr as usize)
}

/// Executable scratch. On Windows `alloc` already returns `PAGE_EXECUTE_READWRITE`
/// memory, so code and data allocation are the same; the split only matters on
/// Unix, where the data cave is non-executable.
pub fn alloc_code(handle: &SafeHandle, size: usize) -> MemOpResult<usize> {
    alloc(handle, size)
}

pub fn free(handle: &SafeHandle, addr: usize, _size: usize) -> MemOpResult<()> {
    let guard = acquire(handle, Some(Duration::from_millis(10)))?;
    unsafe {
        VirtualFreeEx(guard.handle, addr as *mut _, 0, MEM_RELEASE)
            .map_err(|e| MemOpError::Os(format!("VirtualFreeEx @ {addr:#x}: {e}")))?;
    }
    Ok(())
}

/// Reclaim a block allocated via [`alloc`]. On Windows allocations are real
/// `VirtualAllocEx` regions, so this simply releases by base (the Unix backend's
/// free-list has no analogue here).
pub fn reclaim_cave(handle: &SafeHandle, addr: usize) -> MemOpResult<()> {
    free(handle, addr, 0)
}

pub fn protect(
    handle: &SafeHandle,
    addr: usize,
    size: usize,
    timeout: Option<Duration>,
    prot: Protect,
) -> MemOpResult<Protect> {
    let guard = acquire(handle, timeout)?;
    let mut old = PAGE_PROTECTION_FLAGS(0);
    unsafe {
        VirtualProtectEx(
            guard.handle,
            addr as *mut _,
            size,
            PAGE_PROTECTION_FLAGS(prot.0),
            &mut old,
        )
        .map_err(|e| MemOpError::Os(format!("VirtualProtectEx @ {addr:#x}: {e}")))?;
    }
    Ok(Protect(old.0))
}

/// No-op on Windows: remote allocation uses `VirtualAllocEx`, so there is no
/// cave to register. Present for cross-platform signature parity.
pub fn register_cave(_handle: &SafeHandle, _start: usize, _size: usize) -> MemOpResult<()> {
    Ok(())
}

/// `CONTEXT` has to be 16-byte aligned, which the binding does not guarantee.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
struct AlignedContext(windows::Win32::System::Diagnostics::Debug::CONTEXT);

struct ThreadHandle(HANDLE);
impl Drop for ThreadHandle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn target_pid(handle: &SafeHandle) -> MemOpResult<u32> {
    let guard = acquire(handle, Some(Duration::from_secs(2)))?;
    match unsafe { GetProcessId(guard.handle) } {
        0 => Err(last_error()),
        pid => Ok(pid),
    }
}

fn thread_ids(pid: u32) -> MemOpResult<Vec<u32>> {
    let os = |e: windows::core::Error| MemOpError::Os(format!("thread snapshot: {e}"));
    let snapshot =
        ThreadHandle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }.map_err(os)?);
    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut ids = Vec::new();
    let mut more = unsafe { Thread32First(snapshot.0, &mut entry) }.is_ok();
    while more {
        if entry.th32OwnerProcessID == pid {
            ids.push(entry.th32ThreadID);
        }
        more = unsafe { Thread32Next(snapshot.0, &mut entry) }.is_ok();
    }
    Ok(ids)
}

/// `None` when the thread has exited since it was listed.
fn open_thread(tid: u32) -> Option<ThreadHandle> {
    unsafe {
        OpenThread(
            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
            false,
            tid,
        )
    }
    .ok()
    .map(ThreadHandle)
}

fn resume_threads(tids: &[u32]) {
    for thread in tids.iter().filter_map(|&tid| open_thread(tid)) {
        unsafe { ResumeThread(thread.0) };
    }
}

/// Stop every thread of the target.
pub fn suspend(handle: &SafeHandle) -> MemOpResult<()> {
    let pid = target_pid(handle)?;
    if pid == std::process::id() {
        return Err(MemOpError::Message("cannot suspend the calling process".into()));
    }
    // A thread not yet stopped can still start others: repeat until none are new.
    let mut stopped: Vec<u32> = Vec::new();
    loop {
        let ids = match thread_ids(pid) {
            Ok(ids) => ids,
            Err(e) => {
                resume_threads(&stopped);
                return Err(e);
            }
        };
        let fresh: Vec<u32> = ids.into_iter().filter(|t| !stopped.contains(t)).collect();
        if fresh.is_empty() {
            return Ok(());
        }
        for tid in fresh {
            if let Some(thread) = open_thread(tid) {
                if unsafe { SuspendThread(thread.0) } == u32::MAX {
                    let e = last_error();
                    resume_threads(&stopped);
                    return Err(e);
                }
            }
            stopped.push(tid);
        }
    }
}

/// Let a target stopped by [`suspend`] run again.
pub fn resume(handle: &SafeHandle) -> MemOpResult<()> {
    resume_threads(&thread_ids(target_pid(handle)?)?);
    Ok(())
}

/// Whether the target is a 32-bit program on 64-bit Windows.
pub fn is_wow64(handle: &SafeHandle) -> MemOpResult<bool> {
    let mut wow64 = windows::Win32::Foundation::BOOL(0);
    let guard = acquire(handle, Some(Duration::from_secs(2)))?;
    unsafe { IsWow64Process(guard.handle, &mut wow64) }
        .map_err(|e| MemOpError::Os(format!("IsWow64Process: {e}")))?;
    Ok(wow64.as_bool())
}

/// Where each thread of a suspended target will continue executing.
#[cfg(target_arch = "x86_64")]
pub fn instruction_pointers(handle: &SafeHandle) -> MemOpResult<Vec<usize>> {
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, Wow64GetThreadContext, CONTEXT_CONTROL_AMD64, WOW64_CONTEXT,
        WOW64_CONTEXT_CONTROL,
    };
    let wow64 = is_wow64(handle)?;
    let os = |e: windows::core::Error| MemOpError::Os(format!("thread context: {e}"));
    let mut out = Vec::new();
    for thread in thread_ids(target_pid(handle)?)?.into_iter().filter_map(open_thread) {
        if wow64 {
            let mut context = WOW64_CONTEXT {
                ContextFlags: WOW64_CONTEXT_CONTROL,
                ..Default::default()
            };
            unsafe { Wow64GetThreadContext(thread.0, &mut context) }.map_err(os)?;
            out.push(context.Eip as usize);
        } else {
            let mut context = AlignedContext(Default::default());
            context.0.ContextFlags = CONTEXT_CONTROL_AMD64;
            unsafe { GetThreadContext(thread.0, &mut context.0) }.map_err(os)?;
            out.push(context.0.Rip as usize);
        }
    }
    Ok(out)
}

#[cfg(not(target_arch = "x86_64"))]
pub fn instruction_pointers(_handle: &SafeHandle) -> MemOpResult<Vec<usize>> {
    Err(MemOpError::Message(
        "instruction_pointers is only available in x86-64 builds".into(),
    ))
}
