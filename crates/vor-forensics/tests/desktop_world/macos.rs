//! The macOS desktop: the debug app started as the person who ran `sudo`,
//! its page and its `AppKit` sheets driven through the Accessibility API,
//! keys posted to it as keyboard events, and its memory read through its
//! Mach task. The web view's processes are system services the Mach APIs
//! do not open, so only the app is read; the Linux world reads the web
//! view.
#![allow(unsafe_code)]
use super::until;
use std::{
    ffi::c_void,
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command},
};
use vor_forensics::{checked::Checked, scan::Scanner, task::Task};

type CFTypeRef = *const c_void;
const UTF8: u32 = 0x0800_0100;
const KEY_TAB: u16 = 48;
const KEY_RETURN: u16 = 36;
/// How many elements a search of the app's interface visits at most.
const SEARCHED: usize = 50_000;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringCreateWithBytes(
        allocator: CFTypeRef,
        bytes: *const u8,
        length: isize,
        encoding: u32,
        external: u8,
    ) -> CFTypeRef;
    fn CFStringGetCString(string: CFTypeRef, buffer: *mut u8, size: isize, encoding: u32) -> u8;
    fn CFStringGetTypeID() -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFGetTypeID(object: CFTypeRef) -> usize;
    fn CFArrayGetCount(array: CFTypeRef) -> isize;
    fn CFArrayGetValueAtIndex(array: CFTypeRef, index: isize) -> CFTypeRef;
    fn CFRetain(object: CFTypeRef) -> CFTypeRef;
    fn CFRelease(object: CFTypeRef);
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> u8;
    fn AXUIElementCreateApplication(pid: i32) -> CFTypeRef;
    fn AXUIElementCopyAttributeValue(
        element: CFTypeRef,
        attribute: CFTypeRef,
        value: *mut CFTypeRef,
    ) -> i32;
    fn AXUIElementPerformAction(element: CFTypeRef, action: CFTypeRef) -> i32;
    fn CGEventCreateKeyboardEvent(source: CFTypeRef, key: u16, down: bool) -> CFTypeRef;
    fn CGEventKeyboardSetUnicodeString(event: CFTypeRef, length: usize, text: *const u16);
    fn CGEventPostToPid(pid: i32, event: CFTypeRef);
}

/// A Core Foundation object this code owns, released on drop.
struct Owned(CFTypeRef);

impl Owned {
    fn string(text: &str) -> Self {
        // SAFETY: `text` is valid UTF-8 of the length given; the result is
        // a new string owned here.
        Self(unsafe {
            CFStringCreateWithBytes(
                std::ptr::null(),
                text.as_ptr(),
                text.len().cast_signed(),
                UTF8,
                0,
            )
        })
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: an object owned here, released once.
            unsafe { CFRelease(self.0) };
        }
    }
}

/// One element of the app's interface.
struct Element(Owned);

impl Element {
    /// The attribute `name`, owned, or `None` when the element has none.
    fn attribute(&self, name: &str) -> Option<Owned> {
        let name = Owned::string(name);
        let mut value: CFTypeRef = std::ptr::null();
        // SAFETY: a live element and attribute name; `value` receives an
        // owned object on success.
        let code = unsafe { AXUIElementCopyAttributeValue(self.0 .0, name.0, &raw mut value) };
        (code == 0 && !value.is_null()).then_some(Owned(value))
    }

    fn text(&self, name: &str) -> Option<String> {
        let value = self.attribute(name)?;
        // SAFETY: a live object.
        if unsafe { CFGetTypeID(value.0) != CFStringGetTypeID() } {
            return None;
        }
        let mut buffer = vec![0u8; 4096];
        // SAFETY: `buffer` holds the bytes the call is told it may write.
        let copied = unsafe {
            CFStringGetCString(
                value.0,
                buffer.as_mut_ptr(),
                buffer.len().cast_signed(),
                UTF8,
            )
        };
        if copied == 0 {
            return None;
        }
        let end = buffer.iter().position(|byte| *byte == 0)?;
        buffer.truncate(end);
        String::from_utf8(buffer).ok()
    }

    fn children(&self) -> Vec<Self> {
        let Some(children) = self.attribute("AXChildren") else {
            return Vec::new();
        };
        // SAFETY: a live object.
        if unsafe { CFGetTypeID(children.0) != CFArrayGetTypeID() } {
            return Vec::new();
        }
        // SAFETY: a live array.
        let count = unsafe { CFArrayGetCount(children.0) };
        (0..count)
            .map(|index| {
                // SAFETY: an index inside the array; the element is
                // retained so it outlives the array.
                Self(Owned(unsafe {
                    CFRetain(CFArrayGetValueAtIndex(children.0, index))
                }))
            })
            .collect()
    }

    /// The first element below this one that `wanted` accepts.
    fn find(&self, wanted: &dyn Fn(&Self) -> bool) -> Option<Self> {
        let mut queue = std::collections::VecDeque::from(self.children());
        let mut visited = 0;
        while let Some(element) = queue.pop_front() {
            if wanted(&element) {
                return Some(element);
            }
            visited += 1;
            if visited > SEARCHED {
                return None;
            }
            queue.extend(element.children());
        }
        None
    }

    fn press(&self) -> bool {
        let action = Owned::string("AXPress");
        // SAFETY: a live element and action name.
        unsafe { AXUIElementPerformAction(self.0 .0, action.0) == 0 }
    }
}

/// What a page element is found by: its HTML `id`.
pub enum Control<'a> {
    Id(&'a str),
}

pub struct Mac {
    app: Child,
    root: Element,
}

impl Mac {
    pub fn new(binary: &Path, home: &Path) -> Self {
        // SAFETY: a plain query.
        assert!(
            unsafe { AXIsProcessTrusted() } != 0,
            "the desktop world drives Vor through the Accessibility API: allow this terminal \
             in System Settings › Privacy & Security › Accessibility"
        );
        let person = |name: &str| {
            std::env::var(name)
                .ok()
                .and_then(|id| id.parse::<u32>().ok())
                .expect("run the macOS desktop world with sudo, which names the person")
        };
        let (uid, gid) = (person("SUDO_UID"), person("SUDO_GID"));
        std::os::unix::fs::chown(home, Some(uid), Some(gid)).expect("the app's home");
        let app = Command::new(binary)
            .env_clear()
            .env("HOME", home)
            .env("PLANTED", super::PLANTED)
            .current_dir(home)
            .uid(uid)
            .gid(gid)
            .spawn()
            .expect("start vor-desktop");
        let pid = i32::try_from(app.id()).expect("a process id");
        // SAFETY: a plain call; the result is owned here.
        let root = Element(Owned(unsafe { AXUIElementCreateApplication(pid) }));
        let mac = Self { app, root };
        mac.find(&Control::Id("create"));
        mac
    }

    fn pid(&self) -> i32 {
        i32::try_from(self.app.id()).expect("a process id")
    }

    fn find(&self, control: &Control<'_>) -> Element {
        let wanted: Box<dyn Fn(&Element) -> bool> = match control {
            Control::Id(id) => {
                let id = (*id).to_owned();
                Box::new(move |element: &Element| {
                    element.text("AXDOMIdentifier").as_deref() == Some(id.as_str())
                })
            }
        };
        until("a control of the page", || self.root.find(&*wanted))
    }

    /// Press a control of the page.
    pub fn press(&self, control: &Control<'_>) {
        let element = self.find(control);
        assert!(element.press(), "the control did not take the press");
    }

    /// Wait for the page to show `control`.
    pub fn shows(&self, control: &Control<'_>) {
        self.find(control);
    }

    /// Wait for a secure sheet, then post `keys` to the app, where its
    /// first field has the focus. Text is posted as characters, not key
    /// codes, so any keyboard layout types it as given.
    pub fn type_in_sheet(&self, keys: &[super::Key<'_>]) {
        until("a secure sheet", || {
            self.root
                .find(&|element: &Element| element.text("AXRole").as_deref() == Some("AXSheet"))
        });
        for key in keys {
            match key {
                super::Key::Text(text) => {
                    for unit in text.encode_utf16() {
                        self.post(0, Some(unit));
                    }
                }
                super::Key::Tab => self.post(KEY_TAB, None),
                super::Key::Done => self.post(KEY_RETURN, None),
            }
        }
    }

    fn post(&self, key: u16, unit: Option<u16>) {
        for down in [true, false] {
            // SAFETY: a new event owned here, given its text when typed,
            // posted to the app and released.
            unsafe {
                let event = Owned(CGEventCreateKeyboardEvent(std::ptr::null(), key, down));
                assert!(!event.0.is_null(), "a keyboard event");
                if let Some(unit) = unit {
                    CGEventKeyboardSetUnicodeString(event.0, 1, &raw const unit);
                }
                CGEventPostToPid(self.pid(), event.0);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub fn scan(&self, scanner: &Scanner) -> Checked {
        Task::for_pid(self.app.id())
            .and_then(|task| task.scan(scanner))
            .unwrap_or_else(|error| panic!("read the app's memory: {error}"))
    }
}

impl Drop for Mac {
    fn drop(&mut self) {
        let _ = self.app.kill();
        let _ = self.app.wait();
    }
}
