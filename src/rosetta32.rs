//! Changing and running code in 32-bit clients under Rosetta. Only macOS needs
//! this: elsewhere the ordinary paths in `raw_hook` and `rpc` cover both widths.
//!
//! Rosetta ignores writes from another process to code it has already translated
//! (see `rpc`), so the client has to change its own code. One stub is placed in the client
//! and `PeekMessage`, which only the thread running the message loop calls, is
//! pointed at it whenever there is something to do. That thread also runs the
//! code being patched, so it cannot be inside it at the time.
//!
//! The stub and every hook share one block of memory: a 32-bit client has little
//! free address space, and each allocation of its own takes at least 16 KiB.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::memory::read::read_bytes;
use crate::memory::write::write_bytes;
use crate::platform;
use crate::process::module::{exe_module, find_import_slot};
use crate::process::SafeHandle;
use crate::rpc::resolve_export;
use crate::{MemOpError, MemOpResult};

const T: Option<Duration> = Some(Duration::from_secs(5));
const PATCH_TIMEOUT: Duration = Duration::from_secs(120);
const MESSAGE_IMPORTS: &[&str] = &["PeekMessageA", "PeekMessageW"];
/// Any of these leads to the 32-bit kernel32.
const KERNEL_IMPORTS: &[&str] = &["GetTickCount", "GetCurrentThreadId", "Sleep"];

const ARENA_SIZE: usize = 0x10000;
/// Block layout: the stub, then its data, then the slots handed out as caves.
const STUB: usize = 0x10;
const FLAG: usize = 0x1000;
const COUNT: usize = 0x1004;
const OLD: usize = 0x1008;
const OLD2: usize = 0x100C;
const CALL: usize = 0x1010;
const TABLE: usize = 0x1020;
const BYTES: usize = 0x2000;
const CAVES: usize = 0x4000;
const MAX_PATCHES: usize = (BYTES - TABLE) / 12;
const CAVE_SLOT: usize = 0x200;
const MAGIC: &[u8; 16] = b"zhol-wow-arena-1";

const ARMED: u32 = 1;
const RUNNING: u32 = 2;
const DONE: u32 = 3;

struct Arena {
    base: usize,
    import: usize,
    /// Oldest first, so a freed cave rests as long as possible before its reuse.
    free: VecDeque<usize>,
    /// How many slots each cave handed out takes up.
    used: HashMap<usize, usize>,
}

impl Arena {
    fn take(&mut self, size: usize) -> MemOpResult<usize> {
        let slots = size.div_ceil(CAVE_SLOT);
        let free = &self.free;
        let cave = free
            .iter()
            .copied()
            .find(|cave| (1..slots).all(|i| free.contains(&(cave + i * CAVE_SLOT))))
            .ok_or_else(|| message("no code caves left"))?;
        self.free.retain(|slot| !(cave..cave + slots * CAVE_SLOT).contains(slot));
        self.used.insert(cave, slots);
        Ok(cave)
    }

    fn give_back(&mut self, cave: usize) {
        for i in 0..self.used.remove(&cave).unwrap_or(0) {
            self.free.push_back(cave + i * CAVE_SLOT);
        }
    }
}

type Shared = Arc<Mutex<Option<Arena>>>;

fn arena_of(pid: u32) -> Shared {
    static ARENAS: OnceLock<Mutex<HashMap<u32, Shared>>> = OnceLock::new();
    ARENAS.get_or_init(Default::default).lock().unwrap().entry(pid).or_default().clone()
}

fn pid_of(handle: &SafeHandle) -> MemOpResult<u32> {
    Ok(handle.acquire_with_timeout(T).ok_or(MemOpError::Timeout(T))?.pid)
}

fn read_u32(handle: &SafeHandle, addr: usize) -> MemOpResult<u32> {
    let b = read_bytes(handle, addr, 4, T)?;
    Ok(u32::from_le_bytes(b[..4].try_into().unwrap()))
}

fn message(text: &str) -> MemOpError {
    MemOpError::Message(text.into())
}

fn exe_base(handle: &SafeHandle) -> MemOpResult<usize> {
    exe_module(handle)?.map(|m| m.base).ok_or_else(|| message("no .exe module in target"))
}

/// `VirtualProtect(RW)`, copy, `VirtualProtect(old)`, `FlushInstructionCache` for
/// each table entry (address, length, source), then the call if there is one, once
/// per arming; then the import.
fn build_stub(base: usize, protect: u32, flush: u32, import: u32) -> Vec<u8> {
    let at = |offset: usize| ((base + offset) as u32).to_le_bytes();
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&[0x8B, 0x1D]); // mov ebx,[count]
    body.extend_from_slice(&at(COUNT));
    body.push(0xBE); // mov esi,table
    body.extend_from_slice(&at(TABLE));

    let mut patch: Vec<u8> = Vec::new();
    patch.push(0x68); // push &old
    patch.extend_from_slice(&at(OLD));
    patch.extend_from_slice(&[0x6A, 0x04, 0xFF, 0x76, 0x04, 0xFF, 0x36]); // push RW; push [esi+4]; push [esi]
    patch.push(0xB8); // mov eax,VirtualProtect; call eax
    patch.extend_from_slice(&protect.to_le_bytes());
    patch.extend_from_slice(&[0xFF, 0xD0]);
    // push esi; mov edi,[esi]; mov ecx,[esi+4]; mov esi,[esi+8]; rep movsb; pop esi
    patch.extend_from_slice(&[0x56, 0x8B, 0x3E, 0x8B, 0x4E, 0x04, 0x8B, 0x76, 0x08, 0xF3, 0xA4, 0x5E]);
    patch.push(0x68); // push &old2
    patch.extend_from_slice(&at(OLD2));
    patch.extend_from_slice(&[0xFF, 0x35]); // push [old]
    patch.extend_from_slice(&at(OLD));
    patch.extend_from_slice(&[0xFF, 0x76, 0x04, 0xFF, 0x36, 0xB8]);
    patch.extend_from_slice(&protect.to_le_bytes());
    patch.extend_from_slice(&[0xFF, 0xD0]);
    patch.extend_from_slice(&[0xFF, 0x76, 0x04, 0xFF, 0x36, 0x6A, 0xFF, 0xB8]); // push len; push addr; push -1
    patch.extend_from_slice(&flush.to_le_bytes());
    patch.extend_from_slice(&[0xFF, 0xD0]);
    patch.extend_from_slice(&[0x83, 0xC6, 0x0C, 0x4B]); // add esi,12; dec ebx

    body.extend_from_slice(&[0x85, 0xDB, 0x74, (patch.len() + 2) as u8]); // test ebx,ebx; je end
    let back = -((patch.len() + 6) as i32);
    body.extend_from_slice(&patch);
    body.extend_from_slice(&[0xEB, back as i8 as u8]); // jmp test
    body.push(0xA1); // end: mov eax,[call]
    body.extend_from_slice(&at(CALL));
    // test eax,eax; je +11; push ebp; mov ebp,esp; and esp,-16; call eax; mov esp,ebp; pop ebp
    body.extend_from_slice(&[0x85, 0xC0, 0x74, 11]);
    body.extend_from_slice(&[0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0xFF, 0xD0, 0x89, 0xEC, 0x5D]);
    body.extend_from_slice(&[0xC7, 0x05]); // mov dword [flag],DONE
    body.extend_from_slice(&at(FLAG));
    body.extend_from_slice(&DONE.to_le_bytes());

    let mut code = vec![0x9C, 0x60, 0xFC]; // pushfd; pushad; cld
    code.extend_from_slice(&[0xB8, 1, 0, 0, 0, 0xB9, 2, 0, 0, 0]); // mov eax,ARMED; mov ecx,2
    code.extend_from_slice(&[0xF0, 0x0F, 0xB1, 0x0D]); // lock cmpxchg [flag],ecx
    code.extend_from_slice(&at(FLAG));
    code.extend_from_slice(&[0x0F, 0x85]); // jne past the body
    code.extend_from_slice(&(body.len() as u32).to_le_bytes());
    code.extend_from_slice(&body);
    code.extend_from_slice(&[0x61, 0x9D, 0x68]); // popad; popfd; push import; ret
    code.extend_from_slice(&import.to_le_bytes());
    code.push(0xC3);
    code
}

fn kernel32_base(handle: &SafeHandle, exe: usize) -> MemOpResult<usize> {
    for name in KERNEL_IMPORTS {
        let Some(slot) = find_import_slot(handle, exe, name)? else { continue };
        let inside = read_u32(handle, slot)? as usize;
        // Modules start on a 64 KiB boundary.
        let mut page = inside & !0xFFFF;
        while page > 0 && inside - page < 0x0200_0000 {
            if read_bytes(handle, page, 2, T).is_ok_and(|b| b[..] == *b"MZ") {
                return Ok(page);
            }
            page -= 0x10000;
        }
    }
    Err(message("32-bit kernel32 not found in target"))
}

fn create_arena(handle: &SafeHandle) -> MemOpResult<Arena> {
    let exe = exe_base(handle)?;
    let kernel32 = kernel32_base(handle, exe)?;
    let export = |name: &str| -> MemOpResult<u32> {
        resolve_export(handle, kernel32, name)?
            .map(|a| a as u32)
            .ok_or_else(|| MemOpError::Message(format!("{name} not exported by kernel32")))
    };
    let (protect, flush) = (export("VirtualProtect")?, export("FlushInstructionCache")?);
    let mut import = None;
    for name in MESSAGE_IMPORTS {
        import = import.or(find_import_slot(handle, exe, name)?);
    }
    let import = import.ok_or_else(|| message("target does not import PeekMessage"))?;
    let base = platform::alloc_code_near(handle, ARENA_SIZE, exe)?;
    let stub = build_stub(base, protect, flush, read_u32(handle, import)?);
    // Nothing here has run yet, so these outside writes are safe.
    write_bytes(handle, base + STUB, &stub, T)?;
    write_bytes(handle, base, MAGIC, T)?;
    let free = (base + CAVES..base + ARENA_SIZE).step_by(CAVE_SLOT).collect();
    Ok(Arena { base, import, free, used: HashMap::new() })
}

/// Run `action` with the target's arena, making it on first use.
fn with_arena<R>(handle: &SafeHandle, action: impl FnOnce(&mut Arena) -> MemOpResult<R>) -> MemOpResult<R> {
    let shared = arena_of(pid_of(handle)?);
    let mut arena = shared.lock().unwrap();
    // The pid may have been reused by a new client.
    let live = arena.as_ref().is_some_and(|a| {
        read_bytes(handle, a.base, MAGIC.len(), T).is_ok_and(|b| b[..] == MAGIC[..])
    });
    if !live {
        *arena = Some(create_arena(handle)?);
    }
    action(arena.as_mut().unwrap())
}

/// Have the client apply `patches` and then call `call`, unless that is 0.
/// Returns whether it finished in time.
fn execute(
    handle: &SafeHandle,
    arena: &Arena,
    patches: &[(usize, Vec<u8>)],
    call: usize,
    timeout: Duration,
) -> MemOpResult<bool> {
    let mut table = Vec::new();
    let mut data = Vec::new();
    for (addr, bytes) in patches {
        for value in [*addr, bytes.len(), arena.base + BYTES + data.len()] {
            table.extend_from_slice(&(value as u32).to_le_bytes());
        }
        data.extend_from_slice(bytes);
    }
    if patches.len() > MAX_PATCHES || data.len() > CAVES - BYTES {
        return Err(message("too many code patches at once"));
    }
    // A call that timed out earlier may still be about to run.
    if read_u32(handle, arena.base + FLAG)? == ARMED {
        write_bytes(handle, arena.base + FLAG, &0u32.to_le_bytes(), T)?;
    }
    if read_u32(handle, arena.base + FLAG)? == RUNNING {
        return Err(message("the client is still running earlier code"));
    }
    write_bytes(handle, arena.base + BYTES, &data, T)?;
    write_bytes(handle, arena.base + TABLE, &table, T)?;
    write_bytes(handle, arena.base + COUNT, &(patches.len() as u32).to_le_bytes(), T)?;
    write_bytes(handle, arena.base + CALL, &(call as u32).to_le_bytes(), T)?;
    write_bytes(handle, arena.base + FLAG, &ARMED.to_le_bytes(), T)?;

    let original = read_bytes(handle, arena.import, 4, T)?;
    write_bytes(handle, arena.import, &((arena.base + STUB) as u32).to_le_bytes(), T)?;
    let start = Instant::now();
    let result = loop {
        match read_u32(handle, arena.base + FLAG) {
            Ok(DONE) => break Ok(true),
            Ok(_) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(2)),
            Ok(_) => break Ok(false),
            Err(e) => break Err(e), // the client is gone
        }
    };
    write_bytes(handle, arena.import, &original, T)?;
    // Call it off, unless the client has already started.
    if !matches!(result, Ok(true)) && read_u32(handle, arena.base + FLAG)? == ARMED {
        write_bytes(handle, arena.base + FLAG, &0u32.to_le_bytes(), T)?;
    }
    result
}

fn apply(handle: &SafeHandle, arena: &Arena, patches: &[(usize, Vec<u8>)]) -> MemOpResult<()> {
    if execute(handle, arena, patches, 0, PATCH_TIMEOUT)? {
        Ok(())
    } else {
        Err(message("the client did not apply the code patches within 120 seconds"))
    }
}

/// Have the client call `shellcode` once; returns whether it finished in time.
pub fn run(handle: &SafeHandle, shellcode: &[u8], timeout: Duration) -> MemOpResult<bool> {
    with_arena(handle, |arena| {
        let cave = arena.take(shellcode.len())?;
        let result = execute(handle, arena, &[(cave, shellcode.to_vec())], cave, timeout);
        // Whatever may still be running has to stay where it is.
        if matches!(result, Ok(true)) || read_u32(handle, arena.base + FLAG)? != RUNNING {
            arena.give_back(cave);
        }
        result
    })
}

/// Have the client write each (address, bytes) into its own code.
pub fn write_code_batch(handle: &SafeHandle, patches: &[(usize, Vec<u8>)]) -> MemOpResult<()> {
    with_arena(handle, |arena| apply(handle, arena, patches))
}

/// Put `build(cave)` into a cave and `jump(cave)` at `site`; returns the cave.
pub fn install_hook(
    handle: &SafeHandle,
    site: usize,
    size: usize,
    build: impl FnOnce(usize) -> MemOpResult<(Vec<u8>, Vec<u8>)>,
) -> MemOpResult<usize> {
    with_arena(handle, |arena| {
        let cave = arena.take(size)?;
        let result = build(cave).and_then(|(code, jump)| apply(handle, arena, &[(cave, code), (site, jump)]));
        if let Err(e) = result {
            arena.give_back(cave);
            return Err(e);
        }
        Ok(cave)
    })
}

/// Restore a hooked site, then return its cave.
pub fn remove_hook(handle: &SafeHandle, site: usize, original: &[u8], cave: usize) -> MemOpResult<()> {
    with_arena(handle, |arena| {
        if !(arena.base..arena.base + ARENA_SIZE).contains(&cave) {
            return Ok(()); // a hook of an earlier client with this pid
        }
        apply(handle, arena, &[(site, original.to_vec())])?;
        arena.give_back(cave);
        Ok(())
    })
}
