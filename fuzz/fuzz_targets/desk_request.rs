//! A request from the desktop window's page, which a compromised web view
//! renderer controls: the page JSON, the secret fields' slot references
//! filled from the native fields, and the one strict `Request` decoder.
//! No native field is ever open here, so a slot reference is refused.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_app::native_secrets::{
    Answer, Decision, Desk, Hidden, NativeFault, NativeSecrets, Prompt, Shown, ViewLifetime,
};

struct Closed;

impl NativeSecrets for Closed {
    fn confirm(&self, _: Shown, _: Decision, _: ViewLifetime) -> Result<(), NativeFault> {
        Err(NativeFault::Unavailable)
    }
    fn ask(&self, _: Prompt, _: Answer, _: ViewLifetime) -> Result<(), NativeFault> {
        Err(NativeFault::Unavailable)
    }
    fn show(&self, _: Shown, _: Hidden, _: ViewLifetime) -> Result<(), NativeFault> {
        Err(NativeFault::Unavailable)
    }
    fn close(&self) {}
}

fuzz_target!(|page: &[u8]| {
    let desk = Desk::new(Closed);
    let _ = desk.execute(page, |_request| Err("not run".to_owned()));
    let _ = vor_app::refusal::decode(page);
});
