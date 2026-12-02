//! The GTK controls: a modal dialog over Vor's window holding password
//! entries (`gtk::Entry` with its text hidden and a password input
//! purpose), or a text view for a note; and a dialog with a selectable
//! label to show a value. Every control is emptied as its dialog closes.
//! GTK keeps its own copies of the text while the dialog is open; the C
//! heap they are freed into overwrites them
//! (`vor_fs::memory::wipe_c_heap_on_free`), and they stay in this process,
//! never the web view. Typed text is read once, straight from the
//! control's own buffer or from a copy GTK hands over, which is wiped
//! before it is freed, into memory wiped when dropped. A shown value is not
//! selectable: X11 hands a selection to any program that asks for it.
#![allow(unsafe_code)]
use super::words;
use gtk::{glib::translate::ToGlibPtr, prelude::*};
use std::{cell::RefCell, ffi::CStr};
use vor_app::native_secrets::{Answer, Decision, Field, Hidden, NativeFault, Prompt, Shown, Typed};
use zeroize::{Zeroize, Zeroizing};

const WIDTH: i32 = 320;
const NOTE_HEIGHT: i32 = 140;

thread_local! {
    static OPEN: RefCell<Option<gtk::Dialog>> = const { RefCell::new(None) };
}

fn is_open() -> bool {
    OPEN.with(|open| open.borrow().is_some())
}

/// What the person types into.
enum Input {
    Masked(gtk::Entry),
    MaskedTwice(gtk::Entry, gtk::Entry),
    Lines(gtk::TextView),
}

impl Input {
    /// What was typed, or `None` when GTK hands over text that is not
    /// UTF-8, so nothing is entered rather than an altered secret.
    fn typed(&self) -> Option<Typed> {
        Some(match self {
            Self::Masked(entry) => Typed::Once(text_of(entry)?),
            Self::MaskedTwice(entry, again) => Typed::Twice(text_of(entry)?, text_of(again)?),
            Self::Lines(view) => Typed::Once(lines_of(view)?),
        })
    }

    /// Empty every control.
    fn wipe(&self) {
        match self {
            Self::Masked(entry) => entry.set_text(""),
            Self::MaskedTwice(entry, again) => {
                entry.set_text("");
                again.set_text("");
            }
            Self::Lines(view) => {
                if let Some(buffer) = view.buffer() {
                    buffer.set_text("");
                }
            }
        }
    }

    fn first(&self) -> &gtk::Widget {
        match self {
            Self::Masked(entry) | Self::MaskedTwice(entry, _) => entry.upcast_ref(),
            Self::Lines(view) => view.upcast_ref(),
        }
    }
}

/// The entry's text, read in place from its buffer, which wipes what it
/// frees, and copied once into memory wiped when dropped: no intermediate
/// copy on the C heap.
fn text_of(entry: &gtk::Entry) -> Option<Zeroizing<String>> {
    let entry: *mut gtk::ffi::GtkEntry = entry.to_glib_none().0;
    // SAFETY: `entry` is a live entry on its own thread; the text it
    // returns is its buffer's, NUL-terminated, and valid until the entry
    // changes, which it cannot before the copy below.
    let text = unsafe { CStr::from_ptr(gtk::ffi::gtk_entry_get_text(entry)) };
    text.to_str()
        .ok()
        .map(|text| Zeroizing::new(text.to_owned()))
}

/// The view's whole text, from the copy GTK makes for the caller, which is
/// copied once into memory wiped when dropped, then overwritten and freed.
fn lines_of(view: &gtk::TextView) -> Option<Zeroizing<String>> {
    let Some(buffer) = view.buffer() else {
        return Some(Zeroizing::new(String::new()));
    };
    let (start, end) = buffer.bounds();
    let buffer: *mut gtk::ffi::GtkTextBuffer = buffer.to_glib_none().0;
    let (start, end): (*const gtk::ffi::GtkTextIter, *const gtk::ffi::GtkTextIter) =
        (start.to_glib_none().0, end.to_glib_none().0);
    // SAFETY: the buffer and both iterators are live on this thread, the
    // iterators belong to the buffer, and the result is a new
    // NUL-terminated string the caller owns.
    let copy =
        unsafe { gtk::ffi::gtk_text_buffer_get_text(buffer, start, end, gtk::glib::ffi::GFALSE) };
    if copy.is_null() {
        return None;
    }
    // SAFETY: `copy` is the NUL-terminated string from above.
    let bytes = unsafe { CStr::from_ptr(copy) }.to_bytes();
    let (typed, length) = (
        std::str::from_utf8(bytes)
            .ok()
            .map(|text| Zeroizing::new(text.to_owned())),
        bytes.len(),
    );
    // SAFETY: `copy` holds `length` bytes before its NUL, owned here and
    // no longer borrowed; it is overwritten, then freed once with the
    // allocator GTK used.
    unsafe {
        std::slice::from_raw_parts_mut(copy.cast::<u8>(), length).zeroize();
        gtk::glib::ffi::g_free(copy.cast());
    }
    typed
}

fn masked(placeholder: &str, start: Option<&str>) -> gtk::Entry {
    let entry = gtk::Entry::new();
    entry.set_visibility(false);
    entry.set_input_purpose(gtk::InputPurpose::Password);
    entry.set_activates_default(true);
    entry.set_placeholder_text(Some(placeholder));
    if let Some(start) = start {
        entry.set_text(start);
    }
    entry
}

/// A modal dialog over Vor's window, titled `title`, with `buttons`.
fn dialog(
    window: &tauri::WebviewWindow,
    title: &str,
    buttons: &[(&str, gtk::ResponseType)],
) -> Result<gtk::Dialog, NativeFault> {
    let parent = window.gtk_window().map_err(|_| NativeFault::Unavailable)?;
    let dialog = gtk::Dialog::with_buttons(
        Some(title),
        Some(&parent),
        gtk::DialogFlags::MODAL | gtk::DialogFlags::DESTROY_WITH_PARENT,
        buttons,
    );
    dialog.set_resizable(false);
    let area = dialog.content_area();
    area.set_spacing(8);
    area.set_border_width(16);
    area.set_size_request(WIDTH, -1);
    Ok(dialog)
}

fn label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_line_wrap(true);
    label
}

/// Keep the complete text reachable without growing the dialog off screen.
/// Return the label as well so the response handler can clear its contents.
fn scrolling_text(text: &str) -> (gtk::Label, gtk::ScrolledWindow) {
    let value = label(text);
    value.set_max_width_chars(48);
    value.set_line_wrap_mode(gtk::pango::WrapMode::WordChar);
    let scroll = gtk::ScrolledWindow::new(None::<&gtk::Adjustment>, None::<&gtk::Adjustment>);
    scroll.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
    scroll.set_size_request(WIDTH, NOTE_HEIGHT);
    scroll.add(&value);
    (value, scroll)
}

/// Show `dialog` as the one open now.
fn open(dialog: &gtk::Dialog) {
    OPEN.with(|open| *open.borrow_mut() = Some(dialog.clone()));
    dialog.show_all();
}

pub(super) fn ask(
    window: &tauri::WebviewWindow,
    prompt: Prompt,
    answer: Answer,
) -> Result<(), NativeFault> {
    if is_open() {
        return Err(NativeFault::Busy);
    }
    let dialog = dialog(
        window,
        "Vor",
        &[
            (words::CANCEL, gtk::ResponseType::Cancel),
            (words::DONE, gtk::ResponseType::Accept),
        ],
    )?;
    dialog.set_default_response(gtk::ResponseType::Accept);
    let area = dialog.content_area();
    // Approval plans can be longer than a window title or a single screen.
    // Keep the whole plan readable inside the native dialog.
    let (message, review) = scrolling_text(&prompt.message);
    area.pack_start(&review, true, true, 0);
    let start = prompt.start.as_ref().map(|start| start.as_str());
    let input = match prompt.field {
        Field::Masked => {
            let entry = masked(&prompt.label, start);
            area.pack_start(&label(&prompt.label), false, false, 0);
            area.pack_start(&entry, false, false, 0);
            Input::Masked(entry)
        }
        Field::MaskedTwice => {
            let (entry, again) = (masked(&prompt.label, start), masked(words::AGAIN, start));
            area.pack_start(&label(&prompt.label), false, false, 0);
            area.pack_start(&entry, false, false, 0);
            area.pack_start(&label(words::AGAIN), false, false, 0);
            area.pack_start(&again, false, false, 0);
            Input::MaskedTwice(entry, again)
        }
        Field::Lines => {
            let view = gtk::TextView::new();
            view.set_wrap_mode(gtk::WrapMode::WordChar);
            view.set_accepts_tab(false);
            if let (Some(buffer), Some(start)) = (view.buffer(), start) {
                buffer.set_text(start);
            }
            let scrolled =
                gtk::ScrolledWindow::new(None::<&gtk::Adjustment>, None::<&gtk::Adjustment>);
            scrolled.set_size_request(WIDTH, NOTE_HEIGHT);
            scrolled.add(&view);
            area.pack_start(&label(&prompt.label), false, false, 0);
            area.pack_start(&scrolled, true, true, 0);
            Input::Lines(view)
        }
    };
    if let Some(hint) = prompt.hint {
        area.pack_start(&label(hint), false, false, 0);
    }
    drop(prompt);
    let answer = RefCell::new(Some(answer));
    let first = input.first().clone();
    dialog.connect_response(move |dialog, response| {
        let typed = (response == gtk::ResponseType::Accept)
            .then(|| input.typed())
            .flatten();
        input.wipe();
        message.set_text("");
        OPEN.with(|open| open.borrow_mut().take());
        let answer = answer.borrow_mut().take();
        if let (Some(answer), Some(typed)) = (answer, typed) {
            answer.typed(typed);
        }
        // SAFETY: the dialog is Vor's own, and nothing uses it after its
        // response.
        unsafe { dialog.destroy() };
    });
    open(&dialog);
    first.grab_focus();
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
    let dialog = dialog(
        window,
        "Vor",
        &[
            (words::CANCEL, gtk::ResponseType::Cancel),
            (words::APPROVE, gtk::ResponseType::Accept),
        ],
    )?;
    dialog.set_default_response(gtk::ResponseType::Cancel);
    let area = dialog.content_area();
    let heading = label(&review.label);
    area.pack_start(&heading, false, false, 0);
    let (value, scroll) = scrolling_text(&review.value);
    area.pack_start(&scroll, true, true, 0);
    drop(review);
    let decision = RefCell::new(Some(decision));
    dialog.connect_response(move |dialog, response| {
        heading.set_text("");
        value.set_text("");
        OPEN.with(|open| open.borrow_mut().take());
        if let Some(decision) = decision.borrow_mut().take() {
            if response == gtk::ResponseType::Accept {
                decision.approve();
            }
        }
        // SAFETY: this is Vor's dialog, and no code uses it after its response.
        unsafe { dialog.destroy() };
    });
    open(&dialog);
    if let Some(cancel) = dialog.widget_for_response(gtk::ResponseType::Cancel) {
        cancel.grab_focus();
    }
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
    let dialog = dialog(
        window,
        &shown.label,
        &[(words::HIDE, gtk::ResponseType::Close)],
    )?;
    let area = dialog.content_area();
    let (value, scroll) = scrolling_text(&shown.value);
    area.pack_start(&scroll, true, true, 0);
    if let Some(note) = &shown.note {
        area.pack_start(&label(note), false, false, 0);
    }
    drop(shown);
    let hidden = RefCell::new(Some(hidden));
    dialog.connect_response(move |dialog, _| {
        value.set_text("");
        OPEN.with(|open| open.borrow_mut().take());
        if let Some(hidden) = hidden.borrow_mut().take() {
            hidden.hidden();
        }
        // SAFETY: the dialog is Vor's own, and nothing uses it after its
        // response.
        unsafe { dialog.destroy() };
    });
    open(&dialog);
    Ok(())
}

/// Answer the open dialog as cancelled; its handler empties it.
pub(super) fn close() {
    let open = OPEN.with(|open| open.borrow_mut().take());
    if let Some(dialog) = open {
        dialog.response(gtk::ResponseType::Cancel);
    }
}
