//! The local JSON-lines command transport: frame splitting, the bounded
//! frame rule, and the strict `Request` decoder (including invitation text,
//! entry keys, and revision sets). Every complete
//! frame gets exactly one response line.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_app::stdio::serve;

fuzz_target!(|input: &[u8]| {
    // The one strict request decoder, on the whole input as one request.
    let _ = vor_app::refusal::decode(input);
    let mut decoded = 0usize;
    let mut output = Vec::new();
    let served = serve(
        vor_app::stdio::request,
        |_request| -> Result<(), String> {
            decoded += 1;
            Err(vor_app::AppError::NoVault.to_string())
        },
        input,
        &mut output,
    );
    let frames = input.iter().filter(|byte| **byte == b'\n').count();
    let responses = output.iter().filter(|byte| **byte == b'\n').count();
    // Fuzz inputs stay below the frame limit, so only an unterminated
    // final frame ends the session, after every complete one is answered.
    assert_eq!(responses, frames);
    assert_eq!(
        served.is_err(),
        input.last().is_some_and(|byte| *byte != b'\n')
    );
    assert!(decoded <= responses);
    for line in output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let response: serde_json::Value =
            serde_json::from_slice(line).expect("every response is JSON");
        assert!(response["status"] == "success" || response["status"] == "error");
    }
});
