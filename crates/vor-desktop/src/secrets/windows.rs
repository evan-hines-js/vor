//! The Win32 controls: a small window owned by Vor's window, which stays
//! disabled behind it, holding password edits (`ES_PASSWORD`), or a
//! multi-line edit for a note; and the same window with a read-only edit to
//! show a value. Each is kept out of screen capture and Recall, as the main
//! window is, and every edit is emptied as it closes. The edit controls keep
//! their own copy of the text while the window is open and free it without
//! wiping; it stays in this process, never the web view.
#![allow(unsafe_code)]
use super::words;
use std::{cell::RefCell, ffi::c_void};
use vor_app::native_secrets::{Answer, Decision, Field, Hidden, NativeFault, Prompt, Shown, Typed};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
    Graphics::Gdi::{GetStockObject, COLOR_WINDOW, DEFAULT_GUI_FONT},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Input::KeyboardAndMouse::{
            EnableWindow, GetKeyState, SetFocus, VK_ESCAPE, VK_RETURN, VK_SHIFT, VK_TAB,
        },
        Shell::{DefSubclassProc, SetWindowSubclass},
        WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, GetDlgCtrlID, GetWindowRect,
            GetWindowTextLengthW, GetWindowTextW, LoadCursorW, PostMessageW, RegisterClassW,
            SendMessageW, SetWindowDisplayAffinity, SetWindowTextW, ShowWindow, BN_CLICKED,
            BS_DEFPUSHBUTTON, BS_PUSHBUTTON, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
            ES_PASSWORD, ES_READONLY, ES_WANTRETURN, IDCANCEL, IDC_ARROW, IDOK, SW_SHOW,
            WDA_EXCLUDEFROMCAPTURE, WINDOW_STYLE, WM_CHAR, WM_CLOSE, WM_COMMAND, WM_KEYDOWN,
            WM_SETFONT, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME, WS_POPUP,
            WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
        },
    },
};
use zeroize::Zeroizing;

const CLASS: &str = "VorSecret";
const SUBCLASS: usize = 0x0076_6f73;
const WIDTH: i32 = 380;
const MARGIN: i32 = 16;
const LINE: i32 = 24;
const TEXT: i32 = 40;
const NOTE: i32 = 140;
const BUTTON: i32 = 96;

/// What the open window does when it closes.
enum Purpose {
    Confirm {
        value: HWND,
        decision: Decision,
    },
    /// Hands what was typed in `inputs` to `answer`.
    Ask {
        field: Field,
        message: HWND,
        inputs: Vec<HWND>,
        answer: Answer,
    },
    /// Says the value in `value` was hidden.
    Show {
        value: HWND,
        hidden: Hidden,
    },
}

/// The window open now: itself, Vor's window behind it, the controls Tab
/// moves between, and what it is for.
struct Open {
    window: HWND,
    owner: HWND,
    focusable: Vec<HWND>,
    purpose: Purpose,
}

thread_local! {
    static OPEN: RefCell<Option<Open>> = const { RefCell::new(None) };
    static REGISTERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn wide(text: &str) -> Zeroizing<Vec<u16>> {
    super::utf16::terminated(text)
}

fn is_open() -> bool {
    OPEN.with(|open| open.borrow().is_some())
}

/// Register the window class once, on the window's thread.
fn register() -> Result<(), NativeFault> {
    if REGISTERED.get() {
        return Ok(());
    }
    let class = wide(CLASS);
    // SAFETY: a null name asks for this executable's own module, and a null
    // instance for a system cursor.
    let (instance, cursor) = unsafe {
        (
            GetModuleHandleW(std::ptr::null()),
            LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
        )
    };
    let description = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(procedure),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: instance,
        hIcon: std::ptr::null_mut(),
        hCursor: cursor,
        hbrBackground: std::ptr::without_provenance_mut::<c_void>((COLOR_WINDOW + 1) as usize),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class.as_ptr(),
    };
    // SAFETY: `description` is complete and its class name outlives the call.
    if unsafe { RegisterClassW(&raw const description) } == 0 {
        return Err(NativeFault::Unavailable);
    }
    REGISTERED.set(true);
    Ok(())
}

/// The handle of Vor's window.
fn owner(window: &tauri::WebviewWindow) -> Result<HWND, NativeFault> {
    window
        .hwnd()
        .map(|handle| handle.0)
        .map_err(|_| NativeFault::Unavailable)
}

/// A child control of class `class` in `parent`, with Vor's font.
fn child(
    parent: HWND,
    class: &str,
    text: &str,
    style: WINDOW_STYLE,
    (x, y, width, height): (i32, i32, i32, i32),
    id: i32,
) -> Result<HWND, NativeFault> {
    let (class, text) = (wide(class), wide(text));
    // SAFETY: both strings are NUL-terminated and outlive the call; a child
    // window's menu argument is its control id.
    let control = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            width,
            height,
            parent,
            std::ptr::without_provenance_mut(usize::try_from(id).unwrap_or(0)),
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null(),
        )
    };
    if control.is_null() {
        return Err(NativeFault::Unavailable);
    }
    // SAFETY: `control` is live; the stock font is never freed.
    unsafe {
        let font = GetStockObject(DEFAULT_GUI_FONT);
        SendMessageW(control, WM_SETFONT, font as usize, 1);
    }
    Ok(control)
}

/// An edit that answers Enter, Escape and Tab as a dialog does.
fn keyed(control: HWND, window: HWND) -> Result<HWND, NativeFault> {
    // SAFETY: `control` is a live child of `window`, which outlives it.
    if unsafe { SetWindowSubclass(control, Some(keys), SUBCLASS, window as usize) } == 0 {
        return Err(NativeFault::Unavailable);
    }
    Ok(control)
}

/// A new owned window of `height` client pixels titled `title`, centred
/// on Vor's window, kept out of screen capture.
fn owned_window(owner: HWND, title: &str, height: i32) -> Result<HWND, NativeFault> {
    register()?;
    let (class, title) = (wide(CLASS), wide(title));
    let mut area = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `owner` is live and `area` writable.
    unsafe { GetWindowRect(owner, &raw mut area) };
    let outer = height + 2 * LINE;
    let x = area.left + (area.right - area.left - WIDTH) / 2;
    let y = area.top + (area.bottom - area.top - outer) / 2;
    // SAFETY: the class was registered and both strings outlive the call;
    // a popup's parent argument is its owner.
    let window = unsafe {
        CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            class.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_CAPTION | WS_SYSMENU,
            x,
            y,
            WIDTH,
            outer,
            owner,
            std::ptr::null_mut(),
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null(),
        )
    };
    if window.is_null() {
        return Err(NativeFault::Unavailable);
    }
    // SAFETY: `window` is live and owned by this thread.
    if unsafe { SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) } == 0 {
        // SAFETY: as above; nothing else holds it yet.
        unsafe { DestroyWindow(window) };
        return Err(NativeFault::Unavailable);
    }
    Ok(window)
}

/// Show `window` in front of its disabled owner, `focus` focused, as the
/// one open now.
fn open(open: Open, focus: HWND) {
    let (window, owner) = (open.window, open.owner);
    OPEN.with(|slot| *slot.borrow_mut() = Some(open));
    // SAFETY: both windows are live and owned by this thread.
    unsafe {
        EnableWindow(owner, 0);
        ShowWindow(window, SW_SHOW);
        SetFocus(focus);
    }
}

/// The two buttons at `y`: `done`, and `cancel` when there is one.
fn buttons(
    window: HWND,
    y: i32,
    done: &str,
    cancel: Option<&str>,
) -> Result<Vec<HWND>, NativeFault> {
    let mut made = Vec::new();
    let mut x = WIDTH - MARGIN - BUTTON - 8;
    if let Some(cancel) = cancel {
        made.push(keyed(
            child(
                window,
                "BUTTON",
                cancel,
                WS_TABSTOP | BS_PUSHBUTTON as u32,
                (x, y, BUTTON, LINE + 4),
                IDCANCEL,
            )?,
            window,
        )?);
        x -= BUTTON + 8;
    }
    made.insert(
        0,
        keyed(
            child(
                window,
                "BUTTON",
                done,
                WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                (x, y, BUTTON, LINE + 4),
                IDOK,
            )?,
            window,
        )?,
    );
    Ok(made)
}

fn label(window: HWND, text: &str, y: i32, height: i32) -> Result<HWND, NativeFault> {
    child(
        window,
        "STATIC",
        text,
        0,
        (MARGIN, y, WIDTH - 2 * MARGIN - 8, height),
        0,
    )
}

/// Read-only, scrollable text keeps the complete review out of the title bar.
fn review_text(window: HWND, text: &str) -> Result<HWND, NativeFault> {
    let text = super::utf16::crlf(text);
    keyed(
        child(
            window,
            "EDIT",
            &text,
            WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32,
            (MARGIN, MARGIN, WIDTH - 2 * MARGIN - 8, NOTE),
            0,
        )?,
        window,
    )
}

pub(super) fn ask(
    window: &tauri::WebviewWindow,
    prompt: Prompt,
    answer: Answer,
) -> Result<(), NativeFault> {
    if is_open() {
        return Err(NativeFault::Busy);
    }
    let owner = owner(window)?;
    let field_height = match prompt.field {
        Field::Masked => LINE,
        Field::MaskedTwice => 3 * LINE,
        Field::Lines => NOTE,
    };
    let hint = prompt.hint.map_or(0, |_| LINE);
    let height = MARGIN + NOTE + TEXT + field_height + hint + 2 * MARGIN + LINE;
    let made = owned_window(owner, "Vor", height)?;
    let built = (|| {
        let message = review_text(made, &prompt.message)?;
        label(made, &prompt.label, MARGIN + NOTE, TEXT)?;
        let width = WIDTH - 2 * MARGIN - 8;
        let start = prompt.start.as_ref().map_or("", |start| start.as_str());
        let y = MARGIN + NOTE + TEXT;
        let masked = (ES_PASSWORD | ES_AUTOHSCROLL) as u32;
        let edit = |text: &str, style: WINDOW_STYLE, height: i32, y: i32| {
            keyed(
                child(
                    made,
                    "EDIT",
                    text,
                    WS_BORDER | WS_TABSTOP | style,
                    (MARGIN, y, width, height),
                    0,
                )?,
                made,
            )
        };
        let inputs = match prompt.field {
            Field::Masked => vec![edit(start, masked, LINE, y)?],
            Field::MaskedTwice => {
                let first = edit(start, masked, LINE, y)?;
                label(made, words::AGAIN, y + LINE + 4, LINE)?;
                vec![first, edit(start, masked, LINE, y + 2 * LINE)?]
            }
            Field::Lines => vec![edit(
                start,
                (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) as u32 | WS_VSCROLL,
                NOTE,
                y,
            )?],
        };
        let mut below = y + field_height;
        if let Some(hint) = prompt.hint {
            label(made, hint, below + 4, LINE)?;
            below += LINE;
        }
        let buttons = buttons(made, below + MARGIN, words::DONE, Some(words::CANCEL))?;
        Ok::<_, NativeFault>((message, inputs, buttons))
    })();
    let (message, inputs, buttons) = match built {
        Ok(built) => built,
        Err(fault) => {
            // SAFETY: `made` is live, owned by this thread, and not yet open.
            unsafe { DestroyWindow(made) };
            return Err(fault);
        }
    };
    let focus = inputs[0];
    let focusable = std::iter::once(message)
        .chain(inputs.iter().chain(&buttons).copied())
        .collect();
    let field = prompt.field;
    drop(prompt);
    open(
        Open {
            window: made,
            owner,
            focusable,
            purpose: Purpose::Ask {
                field,
                message,
                inputs,
                answer,
            },
        },
        focus,
    );
    Ok(())
}

pub(super) fn confirm(
    window: &tauri::WebviewWindow,
    review: Shown,
    decision: Decision,
) -> Result<(), NativeFault> {
    if is_open() {
        return Err(NativeFault::Busy);
    }
    let owner = owner(window)?;
    let made = owned_window(owner, "Vor", NOTE + 3 * MARGIN + LINE)?;
    let built = (|| {
        let message = super::utf16::review(&review.label, review.value.as_str());
        let value = review_text(made, &message)?;
        let buttons = buttons(made, NOTE + 2 * MARGIN, words::APPROVE, Some(words::CANCEL))?;
        Ok::<_, NativeFault>((value, buttons))
    })();
    let (value, buttons) = match built {
        Ok(built) => built,
        Err(fault) => {
            // SAFETY: the owned window is live on this thread and not yet open.
            unsafe { DestroyWindow(made) };
            return Err(fault);
        }
    };
    drop(review);
    let focus = buttons[1];
    let focusable = std::iter::once(value).chain(buttons).collect();
    open(
        Open {
            window: made,
            owner,
            focusable,
            purpose: Purpose::Confirm { value, decision },
        },
        focus,
    );
    Ok(())
}

pub(super) fn show(
    window: &tauri::WebviewWindow,
    shown: Shown,
    hidden: Hidden,
) -> Result<(), NativeFault> {
    if is_open() {
        return Err(NativeFault::Busy);
    }
    let owner = owner(window)?;
    let note = shown.note.as_ref().map_or(0, |_| 2 * LINE);
    let height = MARGIN + NOTE + note + 2 * MARGIN + LINE;
    let made = owned_window(owner, &shown.label, height)?;
    let built = (|| {
        // An edit control shows Windows line breaks only.
        let value = super::utf16::crlf(&shown.value);
        let view = keyed(
            child(
                made,
                "EDIT",
                &value,
                WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32,
                (MARGIN, MARGIN, WIDTH - 2 * MARGIN - 8, NOTE),
                0,
            )?,
            made,
        )?;
        let mut y = MARGIN + NOTE;
        if let Some(note) = &shown.note {
            label(made, note, y + 4, 2 * LINE)?;
            y += 2 * LINE;
        }
        let buttons = buttons(made, y + MARGIN, words::HIDE, None)?;
        Ok::<_, NativeFault>((view, buttons))
    })();
    let (view, buttons) = match built {
        Ok(built) => built,
        Err(fault) => {
            // SAFETY: `made` is live, owned by this thread, and not yet open.
            unsafe { DestroyWindow(made) };
            return Err(fault);
        }
    };
    drop(shown);
    let focus = buttons[0];
    let focusable = std::iter::once(view).chain(buttons).collect();
    open(
        Open {
            window: made,
            owner,
            focusable,
            purpose: Purpose::Show {
                value: view,
                hidden,
            },
        },
        focus,
    );
    Ok(())
}

/// The text of `edit`, then the edit emptied.
fn take_text(edit: HWND) -> Zeroizing<String> {
    // SAFETY: `edit` is a live edit control.
    let length = unsafe { GetWindowTextLengthW(edit) }.max(0);
    let mut buffer = Zeroizing::new(vec![0u16; usize::try_from(length).unwrap_or(0) + 1]);
    // SAFETY: the buffer holds `length + 1` characters, as passed.
    let copied = unsafe { GetWindowTextW(edit, buffer.as_mut_ptr(), length + 1) }.max(0);
    let text = super::utf16::lossy(&buffer[..usize::try_from(copied).unwrap_or(0)]);
    empty(edit);
    text
}

fn empty(edit: HWND) {
    let nothing = [0u16];
    // SAFETY: `edit` is live and the text is NUL-terminated.
    unsafe { SetWindowTextW(edit, nothing.as_ptr()) };
}

/// Close the open window: hand on what was typed when `done`, empty every
/// control, give Vor's window back its input, and destroy it.
fn finish(done: bool) {
    let Some(open) = OPEN.with(|open| open.borrow_mut().take()) else {
        return;
    };
    match open.purpose {
        Purpose::Confirm { value, decision } => {
            empty(value);
            if done {
                decision.approve();
            }
        }
        Purpose::Ask {
            field,
            message,
            inputs,
            answer,
        } => {
            empty(message);
            let mut texts: Vec<Zeroizing<String>> =
                inputs.iter().map(|edit| take_text(*edit)).collect();
            if done {
                let typed = match (field, texts.len()) {
                    (Field::MaskedTwice, 2) => {
                        let again = texts.pop().unwrap_or_default();
                        Typed::Twice(texts.pop().unwrap_or_default(), again)
                    }
                    _ => Typed::Once(texts.pop().unwrap_or_default()),
                };
                answer.typed(typed);
            }
        }
        Purpose::Show { value, hidden } => {
            empty(value);
            hidden.hidden();
        }
    }
    // SAFETY: both windows are live and owned by this thread; the owner is
    // enabled first, so Windows hands it the focus back.
    unsafe {
        EnableWindow(open.owner, 1);
        DestroyWindow(open.window);
    }
}

/// Every Vor secret window's procedure: its buttons and its close box.
unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let id = i32::try_from(wparam & 0xffff).unwrap_or(0);
    let code = u32::try_from((wparam >> 16) & 0xffff).unwrap_or(0);
    match message {
        WM_COMMAND if code == BN_CLICKED && (id == IDOK || id == IDCANCEL) => {
            finish(id == IDOK);
            0
        }
        WM_CLOSE => {
            finish(false);
            0
        }
        // SAFETY: forwards the message unchanged.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}

/// Enter, Escape and Tab in a control of a Vor secret window, whose handle
/// is `data`.
unsafe extern "system" fn keys(
    control: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _: usize,
    data: usize,
) -> LRESULT {
    let window = data as HWND;
    let key = u16::try_from(wparam).unwrap_or(0);
    let multiline = OPEN.with(|open| {
        open.borrow().as_ref().is_some_and(|open| {
            matches!(&open.purpose, Purpose::Ask { field: Field::Lines, inputs, .. } if inputs.contains(&control))
        })
    });
    let command = |id: i32| {
        let clicked = ((BN_CLICKED as usize) << 16) | usize::try_from(id).unwrap_or(0);
        // SAFETY: `window` is the live secret window owning this control.
        unsafe { PostMessageW(window, WM_COMMAND, clicked, 0) };
    };
    match (message, key) {
        (WM_KEYDOWN, VK_ESCAPE) => {
            command(IDCANCEL);
            return 0;
        }
        (WM_KEYDOWN, VK_RETURN) if !multiline => {
            // SAFETY: `control` is a live child window.
            let id = unsafe { GetDlgCtrlID(control) };
            let confirming = OPEN.with(|open| {
                open.borrow()
                    .as_ref()
                    .is_some_and(|open| matches!(&open.purpose, Purpose::Confirm { .. }))
            });
            let cancel = id == IDCANCEL || (confirming && id != IDOK);
            command(if cancel { IDCANCEL } else { IDOK });
            return 0;
        }
        (WM_KEYDOWN, VK_TAB) => {
            // SAFETY: a plain read of the keyboard state.
            let back = unsafe { GetKeyState(i32::from(VK_SHIFT)) } < 0;
            let next = OPEN.with(|open| {
                open.borrow().as_ref().and_then(|open| {
                    let count = open.focusable.len();
                    let at = open.focusable.iter().position(|item| *item == control)?;
                    let step = if back { count - 1 } else { 1 };
                    open.focusable.get((at + step) % count).copied()
                })
            });
            if let Some(next) = next {
                // SAFETY: `next` is a live control of the same window.
                unsafe { SetFocus(next) };
            }
            return 0;
        }
        (WM_CHAR, 0x09 | 0x1b) => return 0,
        (WM_CHAR, 0x0d) if !multiline => return 0,
        _ => {}
    }
    // SAFETY: forwards the message unchanged to the next handler.
    unsafe { DefSubclassProc(control, message, wparam, lparam) }
}

/// End the open window as cancelled.
pub(super) fn close() {
    finish(false);
}
