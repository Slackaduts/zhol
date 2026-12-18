//! Event-driven resolution forcing for the Linux (XWayland) target.
//!
//! When the user drag-resizes the game window, Wine re-locks the window's aspect
//! to the D3D backbuffer on release — so a Python tick that polls the window size
//! and forces the backbuffer loses the race (it only ever reads the already-snapped
//! size). This watcher runs a native thread that listens for the window's
//! `ConfigureNotify` (size-change) X events and forces the backbuffer the instant
//! the resize settles, before Wine can snap it back. The force is the same memory
//! poke the Python `ResolutionForcer` does — write {enabled,w,h} to the setMode
//! control block, then set the video-manager's pending-apply byte — but issued from
//! this thread with no Python round-trip, so it wins the race.
//!
//! A short debounce coalesces the stream of drag events into one force when the
//! drag settles (release/pause). The forcer's hooks must already be installed; the
//! addresses come from the Python side after install.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ChangeWindowAttributesAux, ConnectionExt, EventMask};
use x11rb::protocol::Event;

use crate::memory::read::read_bytes;
use crate::memory::write::write_bytes;
use crate::process::SafeHandle;

const T: Option<Duration> = Some(Duration::from_secs(2));

pub struct ResizeWatcher {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ResizeWatcher {
    pub fn start(
        pid: u32,
        window: u32,
        control_block: usize,
        manager_ptr: usize,
        pending_off: usize,
        debounce_ms: u64,
    ) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = stop.clone();
        let handle = std::thread::Builder::new()
            .name("zhol-resize-watch".into())
            .spawn(move || {
                if let Err(e) = run(
                    pid, window, control_block, manager_ptr, pending_off, debounce_ms, stop_t,
                ) {
                    // best-effort; the Python tick's own aspect correction still runs
                    eprintln!("[zhol resize_watch] {e}");
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(ResizeWatcher { stop, handle: Some(handle) })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ResizeWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn force(handle: &SafeHandle, control_block: usize, manager_ptr: usize, pending_off: usize, w: u32, h: u32) {
    // setMode control block: {enabled: u32 = 1, width: u32, height: u32}
    let mut cb = Vec::with_capacity(12);
    cb.extend_from_slice(&1u32.to_le_bytes());
    cb.extend_from_slice(&w.to_le_bytes());
    cb.extend_from_slice(&h.to_le_bytes());
    let _ = write_bytes(handle, control_block, &cb, T);
    // the video-manager `this` captured by VideoManagerHook into manager_ptr
    if let Ok(bytes) = read_bytes(handle, manager_ptr, 8, T) {
        if let Ok(arr) = <[u8; 8]>::try_from(bytes.as_slice()) {
            let mgr = u64::from_le_bytes(arr) as usize;
            if mgr != 0 {
                // poke the pending-apply byte so the engine runs its mode change
                let _ = write_bytes(handle, mgr + pending_off, &[1u8], T);
            }
        }
    }
}

fn run(
    pid: u32,
    window: u32,
    control_block: usize,
    manager_ptr: usize,
    pending_off: usize,
    debounce_ms: u64,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let handle = SafeHandle::from_pid(pid).map_err(|e| e.to_string())?;
    let (conn, _screen) = x11rb::connect(None).map_err(|e| e.to_string())?;
    conn.change_window_attributes(
        window,
        &ChangeWindowAttributesAux::new().event_mask(EventMask::STRUCTURE_NOTIFY),
    )
    .map_err(|e| e.to_string())?;
    conn.flush().map_err(|e| e.to_string())?;

    let mut pending: Option<(u32, u32)> = None;
    let mut last_event = Instant::now();
    let debounce = Duration::from_millis(debounce_ms.max(1));

    while !stop.load(Ordering::SeqCst) {
        // Drain all queued resize events; keep the latest size.
        while let Some(ev) = conn.poll_for_event().map_err(|e| e.to_string())? {
            if let Event::ConfigureNotify(c) = ev {
                if c.width > 0 && c.height > 0 {
                    pending = Some((c.width as u32, c.height as u32));
                    last_event = Instant::now();
                }
            }
        }
        // Once the resize has settled (no events for `debounce`), force it. Small
        // debounce so this fires before Wine's snap-back; it coalesces the drag.
        if let Some((w, h)) = pending {
            if last_event.elapsed() >= debounce {
                force(&handle, control_block, manager_ptr, pending_off, w, h);
                pending = None;
            }
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    Ok(())
}
