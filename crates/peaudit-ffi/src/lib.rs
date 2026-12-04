//! C ABI for `peaudit`.
//!
//! This is the only crate where `unsafe` is allowed: it is the boundary between
//! Rust and C. The boundary is kept as small as possible; all analysis logic
//! lives in `peaudit-core`. No panic is allowed to unwind into the caller:
//! every entry point wraps its work in [`std::panic::catch_unwind`] and turns a
//! panic into `PEAUDIT_ERROR_PANIC` plus a JSON error document.
//!
//! The contract is documented for embedders in `docs/ffi.md`; the generated
//! header is `include/peaudit.h`.

#![allow(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::any::Any;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use peaudit_core::analysis::AnalysisOptions;
use peaudit_core::hash::HashSelection;
use peaudit_core::limits::Limits;
use serde::Deserialize;

/// The scan succeeded and `out_json` holds the report.
pub const PEAUDIT_OK: i32 = 0;
/// An argument was invalid: a null pointer, or an input larger than the limit.
pub const PEAUDIT_ERROR_ARGUMENT: i32 = 1;
/// `options_json` was not a valid options document.
pub const PEAUDIT_ERROR_OPTIONS: i32 = 2;
/// The analysis panicked; the panic was caught at the boundary.
pub const PEAUDIT_ERROR_PANIC: i32 = 3;
/// The report could not be serialized or handed to the caller.
pub const PEAUDIT_ERROR_INTERNAL: i32 = 4;

/// Returns the library version as a NUL-terminated C string.
///
/// The returned pointer is valid for the whole process lifetime and must not be
/// freed by the caller.
#[unsafe(no_mangle)]
pub extern "C" fn peaudit_version() -> *const c_char {
    const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
    VERSION.as_ptr().cast()
}

/// Analyzes a PE image and writes its JSON report to `out_json`.
///
/// `options_json` may be null or empty for the defaults. Otherwise it must be a
/// UTF-8 JSON object; see `docs/ffi.md` for the accepted fields. Unknown fields
/// are rejected so that a typo cannot silently change the analysis.
///
/// On success the function returns `PEAUDIT_OK` and stores a
/// NUL-terminated JSON document in `*out_json`. The caller owns that string and
/// must release it with `peaudit_string_free`.
///
/// On failure the function returns a non-zero code and, when possible, stores a
/// JSON document shaped as
/// `{"error":{"code":<int>,"kind":"...","message":"..."}}` in `*out_json`;
/// it must be freed the same way. `*out_json` is assigned on every path,
/// including failure: it stays null only when no document could be produced.
///
/// The function is thread-safe: it keeps no state between calls.
///
/// # Safety
///
/// - `data` must point to at least `len` readable bytes. It is never retained
///   after the call.
/// - `options_json`, when non-null, must point to a NUL-terminated string that
///   stays valid for the duration of the call.
/// - `out_json` must be null or point to a writable `char *` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn peaudit_scan(
    data: *const u8,
    len: usize,
    options_json: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    if out_json.is_null() {
        return PEAUDIT_ERROR_ARGUMENT;
    }

    // SAFETY: the caller guarantees `out_json` is writable. Clearing the slot
    // first means a failure can never leave a stale pointer behind.
    unsafe { out_json.write(ptr::null_mut()) };

    // SAFETY: reading the input is exactly what the caller authorized with the
    // pointer/length pair.
    let outcome = guard(|| unsafe { scan(data, len, options_json) });

    match outcome {
        Ok(json) => match CString::new(json) {
            Ok(text) => {
                // SAFETY: `out_json` was checked to be non-null above.
                unsafe { out_json.write(text.into_raw()) };
                PEAUDIT_OK
            }
            Err(_) => PEAUDIT_ERROR_INTERNAL,
        },
        Err(failure) => {
            store_error(out_json, &failure);
            failure.code
        }
    }
}

/// Releases a string returned through `peaudit_scan`.
///
/// Passing null is a no-op. Passing any other pointer not produced by this
/// library, or releasing the same pointer twice, is undefined behavior.
///
/// # Safety
///
/// `text` must be null or a pointer returned by `peaudit_scan` that has not
/// been freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn peaudit_string_free(text: *mut c_char) {
    if text.is_null() {
        return;
    }

    // SAFETY: the caller guarantees the pointer came from `CString::into_raw`,
    // which is what `from_raw` expects.
    drop(unsafe { CString::from_raw(text) });
}

/// Everything that can go wrong inside the boundary, with the code the caller
/// sees.
struct Failure {
    code: i32,
    kind: &'static str,
    message: String,
}

impl Failure {
    fn argument(message: impl Into<String>) -> Self {
        Self {
            code: PEAUDIT_ERROR_ARGUMENT,
            kind: "invalid-argument",
            message: message.into(),
        }
    }

    fn options(message: impl Into<String>) -> Self {
        Self {
            code: PEAUDIT_ERROR_OPTIONS,
            kind: "invalid-options",
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            code: PEAUDIT_ERROR_INTERNAL,
            kind: "internal-error",
            message: message.into(),
        }
    }

    fn panic(payload: &(dyn Any + Send)) -> Self {
        Self {
            code: PEAUDIT_ERROR_PANIC,
            kind: "panic",
            message: panic_message(payload),
        }
    }
}

/// Runs `body`, turning a panic into a [`Failure`] instead of unwinding into C.
fn guard<F>(body: F) -> Result<String, Failure>
where
    F: FnOnce() -> Result<String, Failure>,
{
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(result) => result,
        Err(payload) => Err(Failure::panic(payload.as_ref())),
    }
}

/// # Safety
///
/// `data` must be readable for `len` bytes; `options_json` must be null or a
/// valid NUL-terminated string.
unsafe fn scan(
    data: *const u8,
    len: usize,
    options_json: *const c_char,
) -> Result<String, Failure> {
    if data.is_null() {
        return Err(Failure::argument("data is null"));
    }

    let limits = Limits::default();
    let max = usize::try_from(limits.max_file_size).unwrap_or(usize::MAX);
    if len > max {
        return Err(Failure::argument(format!(
            "input is {len} bytes, the limit is {max}"
        )));
    }

    // SAFETY: the same pointer contract as for this function is forwarded.
    let options = unsafe { parse_options(options_json) }?;

    // SAFETY: `data` is non-null and the caller guaranteed `len` readable
    // bytes; the length was checked against the limit first.
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    let report = peaudit_core::analyze(bytes, &options);
    serde_json::to_string(&report)
        .map_err(|err| Failure::internal(format!("cannot serialize the report: {err}")))
}

/// # Safety
///
/// `options_json` must be null or a valid NUL-terminated string.
unsafe fn parse_options(options_json: *const c_char) -> Result<AnalysisOptions, Failure> {
    if options_json.is_null() {
        return Ok(AnalysisOptions::default());
    }

    // SAFETY: the caller guarantees a NUL-terminated string.
    let raw = unsafe { CStr::from_ptr(options_json) };
    let text = raw
        .to_str()
        .map_err(|_| Failure::options("options JSON is not valid UTF-8"))?;

    if text.trim().is_empty() {
        return Ok(AnalysisOptions::default());
    }

    let parsed: ScanOptions = serde_json::from_str(text)
        .map_err(|err| Failure::options(format!("invalid options JSON: {err}")))?;
    Ok(parsed.into_analysis())
}

/// Options accepted through `options_json`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanOptions {
    /// Digests to compute; omitted means SHA-256 only, an empty array means
    /// none.
    #[serde(default)]
    hashes: Option<Vec<Digest>>,
}

impl ScanOptions {
    fn into_analysis(self) -> AnalysisOptions {
        let hashes = match self.hashes {
            None => HashSelection::default(),
            Some(names) => {
                let mut selection = HashSelection::NONE;
                for name in names {
                    match name {
                        Digest::Sha256 => selection.sha256 = true,
                        Digest::Sha1 => selection.sha1 = true,
                        Digest::Md5 => selection.md5 = true,
                    }
                }
                selection
            }
        };

        AnalysisOptions {
            limits: Limits::default(),
            hashes,
        }
    }
}

/// One digest name in the options document.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Digest {
    Sha256,
    Sha1,
    Md5,
}

/// Writes an error document, ignoring a second failure: the return code already
/// reports the problem.
fn store_error(out_json: *mut *mut c_char, failure: &Failure) {
    let document = serde_json::json!({
        "error": {
            "code": failure.code,
            "kind": failure.kind,
            "message": failure.message,
        }
    });

    let Ok(text) = serde_json::to_string(&document) else {
        return;
    };
    let Ok(text) = CString::new(text) else {
        return;
    };

    // SAFETY: `peaudit_scan` checked `out_json` is non-null.
    unsafe { out_json.write(text.into_raw()) };
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        return (*text).to_string();
    }
    if let Some(text) = payload.downcast_ref::<String>() {
        return text.clone();
    }
    "analysis panicked".to_string()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::ffi::{CStr, CString, c_char};

    use peaudit_core::testutil::PeBuilder;
    use serde_json::Value;

    use super::{
        PEAUDIT_ERROR_ARGUMENT, PEAUDIT_ERROR_OPTIONS, PEAUDIT_ERROR_PANIC, PEAUDIT_OK, guard,
        peaudit_scan, peaudit_string_free, peaudit_version,
    };

    #[test]
    fn version_is_a_valid_c_string() {
        let ptr = peaudit_version();
        assert!(!ptr.is_null());

        // SAFETY: `peaudit_version` returns a pointer to a static,
        // NUL-terminated string that lives for the whole process.
        let value = unsafe { CStr::from_ptr(ptr) };
        assert_eq!(
            value.to_str().unwrap_or_default(),
            env!("CARGO_PKG_VERSION")
        );
    }

    #[test]
    fn valid_pe_produces_a_complete_report() {
        let bytes = PeBuilder::pe32().into_bytes();
        let (code, json) = scan(&bytes, None);

        assert_eq!(code, PEAUDIT_OK);
        let report = json.expect("a successful scan stores a report");
        assert_eq!(report["schema_version"], "1.4");
        assert_eq!(report["parse"]["status"], "complete");
        assert_eq!(report["file"]["size"], bytes.len() as u64);
    }

    #[test]
    fn default_options_compute_only_sha256() {
        let bytes = PeBuilder::pe32().into_bytes();
        let (code, json) = scan(&bytes, None);

        assert_eq!(code, PEAUDIT_OK);
        let report = json.expect("a successful scan stores a report");
        assert!(report["file"]["sha256"].is_string());
        assert!(report["file"].get("sha1").is_none());
        assert!(report["file"].get("md5").is_none());
    }

    #[test]
    fn options_can_select_legacy_digests() {
        let bytes = PeBuilder::pe32().into_bytes();
        let (code, json) = scan(&bytes, Some(r#"{"hashes":["md5"]}"#));

        assert_eq!(code, PEAUDIT_OK);
        let report = json.expect("a successful scan stores a report");
        assert!(report["file"]["md5"].is_string());
        assert!(report["file"].get("sha256").is_none());
    }

    #[test]
    fn an_empty_options_object_means_defaults() {
        let bytes = PeBuilder::pe32().into_bytes();
        let (code, json) = scan(&bytes, Some("{}"));

        assert_eq!(code, PEAUDIT_OK);
        let report = json.expect("a successful scan stores a report");
        assert!(report["file"]["sha256"].is_string());
    }

    #[test]
    fn malformed_options_are_rejected() {
        let bytes = PeBuilder::pe32().into_bytes();
        let (code, json) = scan(&bytes, Some("{"));

        assert_eq!(code, PEAUDIT_ERROR_OPTIONS);
        let error = json.expect("an error document is stored");
        assert_eq!(error["error"]["kind"], "invalid-options");
    }

    #[test]
    fn unknown_options_are_rejected() {
        let bytes = PeBuilder::pe32().into_bytes();
        let (code, _) = scan(&bytes, Some(r#"{"hahses":["md5"]}"#));

        assert_eq!(code, PEAUDIT_ERROR_OPTIONS);
    }

    #[test]
    fn null_data_is_rejected() {
        let mut out: *mut c_char = std::ptr::null_mut();
        // SAFETY: the function only requires the flags below; a null data
        // pointer is rejected before any dereference.
        let code = unsafe { peaudit_scan(std::ptr::null(), 0, std::ptr::null(), &mut out) };
        assert_eq!(code, PEAUDIT_ERROR_ARGUMENT);

        let error = take_json(out).expect("an error document is stored");
        assert_eq!(error["error"]["kind"], "invalid-argument");
    }

    #[test]
    fn null_out_pointer_is_rejected() {
        let bytes = PeBuilder::pe32().into_bytes();
        // SAFETY: the data pointer/length pair is valid; `out_json` is null,
        // which the function rejects without writing.
        let code = unsafe {
            peaudit_scan(
                bytes.as_ptr(),
                bytes.len(),
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(code, PEAUDIT_ERROR_ARGUMENT);
    }

    #[test]
    fn an_oversized_length_is_rejected_before_it_is_dereferenced() {
        let bytes = PeBuilder::pe32().into_bytes();
        let mut out: *mut c_char = std::ptr::null_mut();
        // SAFETY: the length exceeds the accepted maximum, so the function
        // returns an error before building a slice. The buffer itself is valid,
        // but only its first byte would be reachable anyway.
        let code = unsafe { peaudit_scan(bytes.as_ptr(), usize::MAX, std::ptr::null(), &mut out) };
        assert_eq!(code, PEAUDIT_ERROR_ARGUMENT);

        let error = take_json(out).expect("an error document is stored");
        assert_eq!(error["error"]["kind"], "invalid-argument");
    }

    #[test]
    fn garbage_input_still_yields_a_report() {
        let mut out: *mut c_char = std::ptr::null_mut();
        let bytes = b"MZ";
        // SAFETY: `bytes` is a valid slice for the whole call.
        let code = unsafe { peaudit_scan(bytes.as_ptr(), bytes.len(), std::ptr::null(), &mut out) };
        assert_eq!(code, PEAUDIT_OK);

        let report = take_json(out).expect("a report is stored");
        assert_eq!(report["parse"]["status"], "failed");
        assert!(report["verdicts"].is_null());
    }

    #[test]
    fn freeing_null_is_a_no_op() {
        // SAFETY: the function accepts null by contract.
        unsafe { peaudit_string_free(std::ptr::null_mut()) };
    }

    #[test]
    fn guard_turns_a_panic_into_a_failure() {
        let result = guard(|| -> Result<String, super::Failure> { panic!("boom") });
        let failure = result.expect_err("a panic becomes an error");
        assert_eq!(failure.code, PEAUDIT_ERROR_PANIC);
        assert_eq!(failure.kind, "panic");
        assert_eq!(failure.message, "boom");
    }

    /// Runs `peaudit_scan` over `bytes` and returns the code plus the parsed
    /// JSON, freeing the string through the public API.
    fn scan(bytes: &[u8], options: Option<&str>) -> (i32, Option<Value>) {
        let options = options.map(|text| CString::new(text).unwrap());
        let options_ptr = options
            .as_ref()
            .map_or(std::ptr::null(), |text| text.as_ptr());

        let mut out: *mut c_char = std::ptr::null_mut();
        // SAFETY: `bytes` and `options` outlive the call; `out` is writable.
        let code = unsafe { peaudit_scan(bytes.as_ptr(), bytes.len(), options_ptr, &mut out) };
        (code, take_json(out))
    }

    /// Copies and frees a string returned by the library.
    fn take_json(ptr: *mut c_char) -> Option<Value> {
        if ptr.is_null() {
            return None;
        }

        // SAFETY: `ptr` was returned by `peaudit_scan`; it is valid until the
        // `peaudit_string_free` call below.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .unwrap_or_default()
            .to_owned();
        // SAFETY: the pointer has not been freed yet and is not used again.
        unsafe { peaudit_string_free(ptr) };

        serde_json::from_str(&text).ok()
    }
}
