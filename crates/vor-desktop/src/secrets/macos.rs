//! The `AppKit` controls: an alert sheet on Vor's window holding secure text
//! fields (`NSSecureTextField`), or a text view for a note, with secure
//! keyboard entry on while the sheet is open; and an alert sheet with a
//! scrollable text view to show a value. Each sheet is kept out of screen
//! capture, as the window is, and every control is emptied as it closes.
//! `AppKit` keeps its own copies of the text while the sheet is open and
//! frees them without wiping; they stay in this process, never the web view.
//! The window's field editor is emptied with the controls, the note's text
//! view sends nothing to the spelling service and changes nothing typed, and
//! typed text is read once, as UTF-8, into memory wiped when dropped.
#![allow(unsafe_code)]
use super::words;
use objc2::{rc::Retained, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSModalResponse, NSModalResponseAbort, NSScrollView,
    NSSecureTextField, NSTextView, NSView, NSWindow, NSWindowSharingType,
};
use objc2_foundation::{
    ns_string, NSPoint, NSRange, NSRect, NSSize, NSString, NSStringEncodingConversionOptions,
    NSUInteger, NSUTF8StringEncoding,
};
use std::cell::RefCell;
use vor_app::native_secrets::{Answer, Decision, Field, Hidden, NativeFault, Prompt, Shown, Typed};
use zeroize::Zeroizing;

const WIDTH: f64 = 300.0;
const LINE: f64 = 24.0;
const GAP: f64 = 8.0;
const NOTE_HEIGHT: f64 = 140.0;
/// About how many characters fit on one line of a shown value.
const LINE_CHARACTERS: usize = 40;
const SHOWN_LINES: usize = 12;

#[link(name = "Carbon", kind = "framework")]
extern "C" {
    fn EnableSecureEventInput() -> i32;
    fn DisableSecureEventInput() -> i32;
}

/// The sheet open now, and the window it belongs to.
struct Open {
    parent: Retained<NSWindow>,
    sheet: Retained<NSWindow>,
}

thread_local! {
    static OPEN: RefCell<Option<Open>> = const { RefCell::new(None) };
}

fn is_open() -> bool {
    OPEN.with(|open| open.borrow().is_some())
}

fn rect(y: f64, height: f64) -> NSRect {
    NSRect::new(NSPoint::new(0.0, y), NSSize::new(WIDTH, height))
}

/// The `NSWindow` of Vor's window.
fn parent(window: &tauri::WebviewWindow) -> Result<Retained<NSWindow>, NativeFault> {
    let pointer = window.ns_window().map_err(|_| NativeFault::Unavailable)?;
    // SAFETY: `pointer` is the live `NSWindow` of a Tauri window, read on
    // the main thread; the retain keeps it alive while its sheet is open.
    unsafe { Retained::retain(pointer.cast::<NSWindow>()) }.ok_or(NativeFault::Unavailable)
}

/// What the person types into.
enum Input {
    Masked(Retained<NSSecureTextField>),
    MaskedTwice(Retained<NSSecureTextField>, Retained<NSSecureTextField>),
    Lines(Retained<NSTextView>),
}

impl Input {
    /// What was typed, or `None` when it has no UTF-8 form (an unpaired
    /// surrogate), so nothing is entered rather than an altered secret.
    fn typed(&self) -> Option<Typed> {
        Some(match self {
            Self::Masked(field) => Typed::Once(wiped_text(&field.stringValue())?),
            Self::MaskedTwice(field, again) => Typed::Twice(
                wiped_text(&field.stringValue())?,
                wiped_text(&again.stringValue())?,
            ),
            Self::Lines(view) => Typed::Once(wiped_text(&view.string())?),
        })
    }

    /// Empty every control, and the field editor of `sheet`, which held the
    /// text while a secure field was being edited.
    fn wipe(&self, sheet: &NSWindow) {
        match self {
            Self::Masked(field) => field.setStringValue(ns_string!("")),
            Self::MaskedTwice(field, again) => {
                field.setStringValue(ns_string!(""));
                again.setStringValue(ns_string!(""));
            }
            Self::Lines(view) => view.setString(ns_string!("")),
        }
        // SAFETY: no object is passed, so the window answers with the field
        // editor it already has, without creating one.
        if let Some(editor) = unsafe { sheet.fieldEditor_forObject(false, None) } {
            editor.setString(ns_string!(""));
        }
    }
}

/// The text of `string`, copied once as UTF-8 straight into memory that is
/// wiped when dropped: no temporary C string and no growing buffer.
fn wiped_text(string: &NSString) -> Option<Zeroizing<String>> {
    let length = string.lengthOfBytesUsingEncoding(NSUTF8StringEncoding);
    let mut bytes = Zeroizing::new(vec![0_u8; length]);
    let mut used: NSUInteger = 0;
    // SAFETY: `bytes` holds `length` writable bytes, `used` is a live
    // `NSUInteger`, and no leftover range is asked for.
    let whole = unsafe {
        string.getBytes_maxLength_usedLength_encoding_options_range_remainingRange(
            bytes.as_mut_ptr().cast(),
            length,
            &raw mut used,
            NSUTF8StringEncoding,
            NSStringEncodingConversionOptions(0),
            NSRange::new(0, string.length()),
            std::ptr::null_mut(),
        )
    };
    if !whole || used != length {
        return None;
    }
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|error| drop(Zeroizing::new(error.into_bytes())))
        .ok()
}

fn secure_field(
    mtm: MainThreadMarker,
    y: f64,
    placeholder: &str,
    start: Option<&str>,
) -> Retained<NSSecureTextField> {
    let field = NSSecureTextField::initWithFrame(NSSecureTextField::alloc(mtm), rect(y, LINE));
    field.setPlaceholderString(Some(&NSString::from_str(placeholder)));
    if let Some(start) = start {
        field.setStringValue(&NSString::from_str(start));
    }
    field
}

/// A note's text view that sends nothing it holds to the spelling service
/// and changes nothing typed: no spelling or grammar checking, no automatic
/// correction, replacement, quotes, dashes, links or data detection, and no
/// undo history.
fn keep_to_itself(text: &NSTextView) {
    text.setAllowsUndo(false);
    text.setContinuousSpellCheckingEnabled(false);
    text.setGrammarCheckingEnabled(false);
    text.setAutomaticSpellingCorrectionEnabled(false);
    text.setAutomaticTextReplacementEnabled(false);
    text.setAutomaticQuoteSubstitutionEnabled(false);
    text.setAutomaticDashSubstitutionEnabled(false);
    text.setAutomaticLinkDetectionEnabled(false);
    text.setAutomaticDataDetectionEnabled(false);
}

/// One bounded viewport for notes and reviews; the document grows vertically
/// so every line remains reachable without making the sheet taller.
fn scrolling_text(
    mtm: MainThreadMarker,
    height: f64,
    value: &str,
    editable: bool,
) -> (Retained<NSTextView>, Retained<NSScrollView>) {
    let scroll = NSScrollView::initWithFrame(NSScrollView::alloc(mtm), rect(0.0, height));
    scroll.setHasVerticalScroller(true);
    scroll.setAutohidesScrollers(true);
    let text = NSTextView::initWithFrame(NSTextView::alloc(mtm), rect(0.0, height));
    keep_to_itself(&text);
    text.setRichText(false);
    text.setEditable(editable);
    text.setSelectable(true);
    text.setMinSize(NSSize::new(WIDTH, height));
    text.setMaxSize(NSSize::new(WIDTH, f64::MAX));
    text.setHorizontallyResizable(false);
    text.setVerticallyResizable(true);
    text.setString(&NSString::from_str(value));
    text.sizeToFit();
    let document: &NSView = &text;
    scroll.setDocumentView(Some(document));
    (text, scroll)
}

/// The controls `prompt` needs, in one view, and the one that takes focus.
fn controls(mtm: MainThreadMarker, prompt: &Prompt) -> (Input, Retained<NSView>) {
    let start = prompt.start.as_ref().map(|start| start.as_str());
    match prompt.field {
        Field::Masked => {
            let view = NSView::initWithFrame(NSView::alloc(mtm), rect(0.0, LINE));
            let field = secure_field(mtm, 0.0, &prompt.label, start);
            view.addSubview(&field);
            (Input::Masked(field), view)
        }
        Field::MaskedTwice => {
            let view = NSView::initWithFrame(NSView::alloc(mtm), rect(0.0, 2.0 * LINE + GAP));
            let field = secure_field(mtm, LINE + GAP, &prompt.label, start);
            let again = secure_field(mtm, 0.0, words::AGAIN, start);
            view.addSubview(&field);
            view.addSubview(&again);
            (Input::MaskedTwice(field, again), view)
        }
        Field::Lines => {
            let view = NSView::initWithFrame(NSView::alloc(mtm), rect(0.0, NOTE_HEIGHT));
            let (text, scroll) = scrolling_text(mtm, NOTE_HEIGHT, start.unwrap_or(""), true);
            view.addSubview(&scroll);
            (Input::Lines(text), view)
        }
    }
}

impl Input {
    fn first(&self) -> &NSView {
        match self {
            Self::Masked(field) | Self::MaskedTwice(field, _) => field,
            Self::Lines(text) => text,
        }
    }
}

/// An alert sheet with `message`, `informative` and `buttons`, its controls
/// in `view`, kept out of screen capture.
fn alert(
    mtm: MainThreadMarker,
    message: &str,
    informative: &str,
    buttons: &[&str],
    view: &NSView,
) -> Retained<NSAlert> {
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(message));
    alert.setInformativeText(&NSString::from_str(informative));
    for title in buttons {
        alert.addButtonWithTitle(&NSString::from_str(title));
    }
    alert.setAccessoryView(Some(view));
    alert.window().setSharingType(NSWindowSharingType::None);
    alert
}

/// Begin `alert` as the sheet of `parent`, as the one open now.
fn begin(
    parent: &Retained<NSWindow>,
    alert: &NSAlert,
    handler: &block2::DynBlock<dyn Fn(NSModalResponse)>,
) {
    OPEN.with(|open| {
        *open.borrow_mut() = Some(Open {
            parent: parent.clone(),
            sheet: alert.window(),
        });
    });
    alert.beginSheetModalForWindow_completionHandler(parent, Some(handler));
}

pub(super) fn ask(
    window: &tauri::WebviewWindow,
    prompt: Prompt,
    answer: Answer,
) -> Result<(), NativeFault> {
    let mtm = MainThreadMarker::new().ok_or(NativeFault::Unavailable)?;
    if is_open() {
        return Err(NativeFault::Busy);
    }
    let parent = parent(window)?;
    let (input, view) = controls(mtm, &prompt);
    let alert = alert(
        mtm,
        &prompt.message,
        prompt.hint.unwrap_or(""),
        &[words::DONE, words::CANCEL],
        &view,
    );
    alert.window().setInitialFirstResponder(Some(input.first()));
    drop(prompt);
    // SAFETY: a plain Carbon call, balanced as the sheet ends.
    unsafe { EnableSecureEventInput() };
    let answer = RefCell::new(Some(answer));
    let sheet = alert.window();
    let handler = block2::RcBlock::new(move |response: NSModalResponse| {
        let typed = (response == NSAlertFirstButtonReturn)
            .then(|| input.typed())
            .flatten();
        input.wipe(&sheet);
        // SAFETY: balances the call as the sheet opened.
        unsafe { DisableSecureEventInput() };
        OPEN.with(|open| open.borrow_mut().take());
        let answer = answer.borrow_mut().take();
        if let (Some(answer), Some(typed)) = (answer, typed) {
            answer.typed(typed);
        }
    });
    begin(&parent, &alert, &handler);
    Ok(())
}

pub(super) fn confirm(
    window: &tauri::WebviewWindow,
    review: Shown,
    decision: Decision,
) -> Result<(), NativeFault> {
    let mtm = MainThreadMarker::new().ok_or(NativeFault::Unavailable)?;
    if is_open() {
        return Err(NativeFault::Busy);
    }
    let parent = parent(window)?;
    let (text, scroll) = scrolling_text(mtm, NOTE_HEIGHT, &review.value, false);
    // Cancel is the default first button; only the second button approves.
    let alert = alert(
        mtm,
        &review.label,
        "",
        &[words::CANCEL, words::APPROVE],
        &scroll,
    );
    drop(review);
    let decision = RefCell::new(Some(decision));
    let handler = block2::RcBlock::new(move |response: NSModalResponse| {
        text.setString(ns_string!(""));
        OPEN.with(|open| open.borrow_mut().take());
        if let Some(decision) = decision.borrow_mut().take() {
            if response == NSAlertFirstButtonReturn + 1 {
                decision.approve();
            }
        }
    });
    begin(&parent, &alert, &handler);
    Ok(())
}

pub(super) fn show(
    window: &tauri::WebviewWindow,
    shown: Shown,
    hidden: Hidden,
) -> Result<(), NativeFault> {
    let mtm = MainThreadMarker::new().ok_or(NativeFault::Unavailable)?;
    if is_open() {
        return Err(NativeFault::Busy);
    }
    let parent = parent(window)?;
    let lines: usize = shown
        .value
        .lines()
        .map(|line| line.chars().count().div_ceil(LINE_CHARACTERS).max(1))
        .sum();
    let lines = u32::try_from(lines.clamp(1, SHOWN_LINES)).unwrap_or(1);
    let height = LINE * f64::from(lines);
    let (value, scroll) = scrolling_text(mtm, height, &shown.value, false);
    let alert = alert(
        mtm,
        &shown.label,
        shown.note.as_deref().unwrap_or(""),
        &[words::HIDE],
        &scroll,
    );
    drop(shown);
    let hidden = RefCell::new(Some(hidden));
    let handler = block2::RcBlock::new(move |_: NSModalResponse| {
        value.setString(ns_string!(""));
        OPEN.with(|open| open.borrow_mut().take());
        if let Some(hidden) = hidden.borrow_mut().take() {
            hidden.hidden();
        }
    });
    begin(&parent, &alert, &handler);
    Ok(())
}

/// End the open sheet as cancelled; its handler empties it.
pub(super) fn close() {
    let open = OPEN.with(|open| open.borrow_mut().take());
    if let Some(Open { parent, sheet }) = open {
        parent.endSheet_returnCode(&sheet, NSModalResponseAbort);
    }
}
