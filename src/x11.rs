//! Synthetic X11 pointer input for the Linux (XWayland) target.
//!
//! wizwalker's "mouseless" clicking has to deliver a button to the game window at
//! an arbitrary position WITHOUT moving the real pointer. xdotool can't — it warps
//! the pointer (XWarpPointer). Instead we send synthetic MotionNotify / ButtonPress
//! / ButtonRelease events straight to the window with XSendEvent; Wine turns them
//! into WM_MOUSEMOVE / WM_LBUTTONDOWN at the event's coordinates. Verified on
//! Wizard101 both focused and unfocused — the real cursor never moves.
//!
//! Pure-Rust X11 (x11rb): speaks the protocol over the display socket, so there is
//! no libX11 to link or load.
use std::collections::HashMap;

use x11rb::connection::Connection;
use x11rb::properties::WmSizeHints;
use x11rb::protocol::shape::{self, ConnectionExt as ShapeConnectionExt};
use x11rb::protocol::xproto::{
    AtomEnum, ButtonPressEvent, ButtonReleaseEvent, ClipOrdering, ConnectionExt, EventMask,
    KeyButMask, KeyPressEvent, KeyReleaseEvent, Motion, MotionNotifyEvent, Window,
    BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, KEY_PRESS_EVENT, KEY_RELEASE_EVENT,
    MOTION_NOTIFY_EVENT,
};
use x11rb::rust_connection::RustConnection;
use x11rb::x11_utils::Serialize;

pub struct X11Input {
    conn: RustConnection,
    root: Window,
    // X keysym -> keycode, from the server's current keyboard mapping. Synthetic
    // key events carry a keycode, not a keysym, so callers pass the stable keysym
    // (e.g. 'w' = 0x77, Left = 0xff51) and we resolve it here.
    keymap: HashMap<u32, u8>,
}

impl X11Input {
    /// Connect to the display named by `$DISPLAY`.
    pub fn new() -> Result<Self, String> {
        let (conn, screen) = x11rb::connect(None).map_err(|e| e.to_string())?;
        let root = conn.setup().roots[screen].root;
        let keymap = Self::build_keymap(&conn)?;
        Ok(Self { conn, root, keymap })
    }

    fn build_keymap(conn: &RustConnection) -> Result<HashMap<u32, u8>, String> {
        let setup = conn.setup();
        let min = setup.min_keycode;
        let count = setup.max_keycode - min + 1;
        let reply = conn
            .get_keyboard_mapping(min, count)
            .map_err(|e| e.to_string())?
            .reply()
            .map_err(|e| e.to_string())?;
        let per = reply.keysyms_per_keycode as usize;
        let mut map = HashMap::new();
        for i in 0..(count as usize) {
            let kc = min + i as u8;
            for lvl in 0..per {
                let ks = reply.keysyms[i * per + lvl];
                if ks != 0 {
                    // first keycode that yields this keysym wins (level 0 preferred)
                    map.entry(ks).or_insert(kc);
                }
            }
        }
        Ok(map)
    }

    /// Press (`press=true`) or release a key identified by X keysym, delivered
    /// synthetically to `window` — no focus needed, real keyboard untouched.
    pub fn key(&self, window: Window, keysym: u32, press: bool) -> Result<(), String> {
        let keycode = *self
            .keymap
            .get(&keysym)
            .ok_or_else(|| format!("no keycode for keysym {keysym:#x}"))?;
        let ev_common = |rt: u8| (rt, keycode);
        if press {
            let (rt, detail) = ev_common(KEY_PRESS_EVENT);
            let ev = KeyPressEvent {
                response_type: rt,
                detail,
                sequence: 0,
                time: 0,
                root: self.root,
                event: window,
                child: x11rb::NONE,
                root_x: 0,
                root_y: 0,
                event_x: 0,
                event_y: 0,
                state: KeyButMask::default(),
                same_screen: true,
            };
            self.conn
                .send_event(false, window, EventMask::KEY_PRESS, ev.serialize())
                .map_err(|e| e.to_string())?;
        } else {
            let (rt, detail) = ev_common(KEY_RELEASE_EVENT);
            let ev = KeyReleaseEvent {
                response_type: rt,
                detail,
                sequence: 0,
                time: 0,
                root: self.root,
                event: window,
                child: x11rb::NONE,
                root_x: 0,
                root_y: 0,
                event_x: 0,
                event_y: 0,
                state: KeyButMask::default(),
                same_screen: true,
            };
            self.conn
                .send_event(false, window, EventMask::KEY_RELEASE, ev.serialize())
                .map_err(|e| e.to_string())?;
        }
        self.conn.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Tap a key: press, hold `hold_ms`, release. The hold runs in native code
    /// (call off the event loop).
    pub fn key_tap(&self, window: Window, keysym: u32, hold_ms: u64) -> Result<(), String> {
        self.key(window, keysym, true)?;
        std::thread::sleep(std::time::Duration::from_millis(hold_ms.max(1)));
        self.key(window, keysym, false)
    }

    /// Make the window transparent to the REAL pointer (or restore it). With an
    /// empty X input shape the server routes real pointer events (motion/clicks)
    /// to whatever is BELOW the window, so the real mouse can't disturb the game —
    /// while our directed XSendEvent synthetic events still reach it. This is the
    /// "mouseless isolation": the bot drives the game, the user's mouse passes
    /// through. `enabled=false` resets the input shape to the whole window.
    /// Input shape affects input routing only, never rendering.
    pub fn set_passthrough(&self, window: Window, enabled: bool) -> Result<(), String> {
        if enabled {
            self.conn
                .shape_rectangles(
                    shape::SO::SET,
                    shape::SK::INPUT,
                    ClipOrdering::UNSORTED,
                    window,
                    0,
                    0,
                    &[],
                )
                .map_err(|e| e.to_string())?;
        } else {
            self.conn
                .shape_mask(
                    shape::SO::SET,
                    shape::SK::INPUT,
                    window,
                    0,
                    0,
                    x11rb::NONE,
                )
                .map_err(|e| e.to_string())?;
        }
        self.conn.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Let the WM resize the window (or restore it to fixed). Wine pins a game
    /// window with WM_NORMAL_HINTS min==max==render-size, so no WM will resize it —
    /// this clears the min/max constraints (the X11 analogue of adding WS_THICKFRAME
    /// on Windows). Idempotent, so it can be re-asserted each tick to self-heal when
    /// the client re-pins the hints after a mode change.
    pub fn set_resizable(&self, window: Window, resizable: bool) -> Result<(), String> {
        let mut hints = WmSizeHints::get(&self.conn, window, AtomEnum::WM_NORMAL_HINTS)
            .map_err(|e| e.to_string())?
            .reply()
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        if resizable {
            hints.min_size = Some((1, 1));
            hints.max_size = None; // no maximum -> WM allows any size
            // Clear the aspect-ratio lock and resize-step so the WM lets the window
            // be dragged to ANY shape (else it snaps back to the old proportions).
            hints.aspect = None;
            hints.size_increment = None;
        }
        hints
            .set(&self.conn, window, AtomEnum::WM_NORMAL_HINTS)
            .map_err(|e| e.to_string())?;
        self.conn.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Window-relative (x, y) -> root coords. Only the event_x/event_y matter for
    /// Wine's hit-test; root_x/root_y are filled for completeness, best-effort.
    fn root_coords(&self, window: Window, x: i16, y: i16) -> (i16, i16) {
        self.conn
            .translate_coordinates(window, self.root, x, y)
            .ok()
            .and_then(|c| c.reply().ok())
            .map(|r| (r.dst_x, r.dst_y))
            .unwrap_or((x, y))
    }

    /// Synthetic pointer move to window-relative (x, y). Updates Wine's tracked
    /// cursor (so hover highlights and the next click hit-test at this position)
    /// without touching the real pointer.
    pub fn motion(&self, window: Window, x: i16, y: i16) -> Result<(), String> {
        let (rx, ry) = self.root_coords(window, x, y);
        let ev = MotionNotifyEvent {
            response_type: MOTION_NOTIFY_EVENT,
            detail: Motion::NORMAL,
            sequence: 0,
            time: 0, // CurrentTime
            root: self.root,
            event: window,
            child: x11rb::NONE,
            root_x: rx,
            root_y: ry,
            event_x: x,
            event_y: y,
            state: KeyButMask::default(),
            same_screen: true,
        };
        self.conn
            .send_event(false, window, EventMask::POINTER_MOTION, ev.serialize())
            .map_err(|e| e.to_string())?;
        self.conn.flush().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Synthetic click (press+release) at window-relative (x, y). `button` is the
    /// X button number: 1 = left, 2 = middle, 3 = right. A move is sent first so
    /// Wine hit-tests the press at (x, y). Each event is flushed separately with a
    /// short gap: Wine ignores a zero-duration press, so the press must reach the
    /// game and be held briefly before the release. `hold_ms` is that hold.
    ///
    /// When `isolate` is set, the window is made pointer-passthrough for the
    /// duration of the click so the user's real mouse can't disturb the cursor
    /// while we position and press — and is always restored afterwards. Because
    /// the click re-positions (the motion above) under isolation, it lands on the
    /// target even if the real pointer was moving the game cursor between clicks.
    pub fn click(
        &self,
        window: Window,
        x: i16,
        y: i16,
        button: u8,
        hold_ms: u64,
        isolate: bool,
    ) -> Result<(), String> {
        if isolate {
            self.set_passthrough(window, true)?;
        }
        let result = self.click_inner(window, x, y, button, hold_ms);
        if isolate {
            // restore input routing no matter what, so a failed click can't leave
            // the window click-through
            let _ = self.set_passthrough(window, false);
        }
        result
    }

    fn click_inner(&self, window: Window, x: i16, y: i16, button: u8, hold_ms: u64) -> Result<(), String> {
        self.motion(window, x, y)?;
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (rx, ry) = self.root_coords(window, x, y);
        let press = ButtonPressEvent {
            response_type: BUTTON_PRESS_EVENT,
            detail: button,
            sequence: 0,
            time: 0,
            root: self.root,
            event: window,
            child: x11rb::NONE,
            root_x: rx,
            root_y: ry,
            event_x: x,
            event_y: y,
            state: KeyButMask::default(),
            same_screen: true,
        };
        self.conn
            .send_event(false, window, EventMask::BUTTON_PRESS, press.serialize())
            .map_err(|e| e.to_string())?;
        self.conn.flush().map_err(|e| e.to_string())?;
        std::thread::sleep(std::time::Duration::from_millis(hold_ms.max(1)));
        // button bit set in state for the release, matching a real drag/release
        let state = match button {
            1 => KeyButMask::BUTTON1,
            2 => KeyButMask::BUTTON2,
            3 => KeyButMask::BUTTON3,
            _ => KeyButMask::default(),
        };
        let release = ButtonReleaseEvent {
            response_type: BUTTON_RELEASE_EVENT,
            detail: button,
            sequence: 0,
            time: 0,
            root: self.root,
            event: window,
            child: x11rb::NONE,
            root_x: rx,
            root_y: ry,
            event_x: x,
            event_y: y,
            state,
            same_screen: true,
        };
        self.conn
            .send_event(false, window, EventMask::BUTTON_RELEASE, release.serialize())
            .map_err(|e| e.to_string())?;
        self.conn.flush().map_err(|e| e.to_string())?;
        Ok(())
    }
}
