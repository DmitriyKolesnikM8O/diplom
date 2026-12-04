//! Corkami corpus pinning and the manifest of expected findings.
//!
//! The corpus is not committed: `cargo xtask corpus fetch` clones the exact
//! commit named in `corpus/corkami.toml` into `corpus/corkami`, which is
//! ignored by git. The manifest itself is committed, so an experiment can be
//! reproduced from the repository alone.
//!
//! The manifest is also validated without the corpus present (rule IDs must be
//! registered), which lets CI reject a typo in an expectation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

/// Path of the committed manifest, relative to the repository root.
pub const MANIFEST_PATH: &str = "corpus/corkami.toml";

/// Environment variable that points at the system corpus.
pub const SYSTEM_CORPUS_ENV: &str = "PEAUDIT_SYSTEM_CORPUS";

/// Default system directory, used when the environment variable is absent.
pub const DEFAULT_SYSTEM_CORPUS: &str = r"C:\Windows\System32";

/// The committed manifest.
#[derive(Debug, Deserialize)]
pub struct Manifest {
    /// Manifest format version.
    pub version: u32,
    /// Upstream repository.
    pub source: String,
    /// Pinned commit.
    pub commit: String,
    /// Date of the pinned commit, as recorded upstream.
    pub committed: String,
    /// Upstream licence.
    pub license: String,
    /// Directory of the PE files inside the clone.
    pub path: String,
    /// Per-file expectations. Files not listed are controls.
    #[serde(default)]
    pub files: BTreeMap<String, Case>,
}

/// What one corpus file is expected to demonstrate.
#[derive(Debug, Default, Deserialize)]
pub struct Case {
    /// Rule IDs that must fire for the file.
    #[serde(default)]
    pub expect: Vec<String>,
    /// Expected parse status, when the point of the file is that it is not a PE.
    pub status: Option<String>,
    /// Why the rule is expected, in one line.
    pub note: Option<String>,
}

/// Loads and validates the manifest that does not depend on the corpus.
pub fn load_manifest() -> Result<Manifest, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(MANIFEST_PATH)?;
    let manifest: Manifest = toml::from_str(&text)?;

    if manifest.version != 1 {
        return Err(format!("unsupported manifest version {}", manifest.version).into());
    }
    if manifest.commit.len() != 40 || !manifest.commit.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(format!("manifest commit `{}` is not a full SHA-1", manifest.commit).into());
    }

    let registered: Vec<&str> = peaudit_core::analysis::registry::rules()
        .iter()
        .map(|rule| rule.meta().id)
        .collect();

    for (name, case) in &manifest.files {
        if case.expect.is_empty() && case.status.is_none() && case.note.is_none() {
            return Err(format!("`{name}` has no `expect`, `status` or `note`").into());
        }
        for id in &case.expect {
            if !registered.contains(&id.as_str()) {
                return Err(format!("`{name}` expects unregistered rule `{id}`").into());
            }
        }
        if let Some(status) = &case.status {
            if !matches!(status.as_str(), "failed" | "partial" | "complete") {
                return Err(format!("`{name}` has unknown status `{status}`").into());
            }
        }
    }

    Ok(manifest)
}

/// Returns the directory that holds the PE files of the corpus.
#[must_use]
pub fn binary_dir(manifest: &Manifest) -> PathBuf {
    corpus_root().join(manifest.path.replace('/', std::path::MAIN_SEPARATOR_STR))
}

/// Returns the checkout directory of the Corkami corpus.
#[must_use]
pub fn corpus_root() -> PathBuf {
    Path::new("corpus").join("corkami")
}

/// Clones the pinned corpus if needed and verifies its revision.
pub fn fetch() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = load_manifest()?;
    let root = corpus_root();
    let root = root.as_path();

    if root.exists() {
        if !root.join(".git").exists() {
            return Err(format!(
                "{} exists but is not a git checkout; remove it and rerun",
                root.display()
            )
            .into());
        }
    } else {
        if let Some(parent) = root.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::create_dir_all(root)?;
        git(root, &["init", "-q"])?;
        git(root, &["remote", "add", "origin", &manifest.source])?;
    }

    let remote = git(root, &["remote", "get-url", "origin"])?;
    if normalize_remote(&remote) != normalize_remote(&manifest.source) {
        return Err(format!(
            "{} points at `{remote}`, the manifest names `{}`; remove the directory and rerun",
            root.display(),
            manifest.source
        )
        .into());
    }

    let head = git(root, &["rev-parse", "--verify", "HEAD"]).unwrap_or_default();
    if head != manifest.commit {
        println!("fetching {} at {}", manifest.source, manifest.commit);
        git(root, &["fetch", "--depth", "1", "origin", &manifest.commit])?;
        git(root, &["checkout", "-q", "--detach", "FETCH_HEAD"])?;
    }

    let head = git(root, &["rev-parse", "HEAD"])?;
    if head != manifest.commit {
        return Err(format!(
            "{} is at {head}, the manifest pins {}",
            root.display(),
            manifest.commit
        )
        .into());
    }

    let directory = binary_dir(&manifest);
    let mut missing = Vec::new();
    for name in manifest.files.keys() {
        if !directory.join(name).is_file() {
            missing.push(name.clone());
        }
    }
    if !missing.is_empty() {
        // Real-time antivirus protection on the reference host quarantines a
        // few of these files (they are hand-made and look hostile). The corpus
        // checkout itself is fine, so this is a warning: the experiment records
        // the file as unreadable instead of failing the whole run.
        println!(
            "warning: {} manifest file(s) are absent from {}: {}",
            missing.len(),
            directory.display(),
            missing.join(", ")
        );
    }

    let files = collect_pe_files(&directory)?;
    let bytes: u64 = files
        .iter()
        .map(|path| path.metadata().map_or(0, |m| m.len()))
        .sum();

    println!(
        "corkami: {} at {} ({} PE files, {:.1} MiB, {}, {})",
        root.display(),
        manifest.commit.get(..12).unwrap_or(&manifest.commit),
        files.len(),
        bytes as f64 / (1024.0 * 1024.0),
        manifest.committed,
        manifest.license
    );
    println!(
        "manifest: {} expectations across {} files",
        manifest
            .files
            .values()
            .map(|case| case.expect.len())
            .sum::<usize>(),
        manifest.files.len()
    );

    let system = system_corpus_dir();
    match collect_pe_files(&system) {
        Ok(files) => println!(
            "system32: {} ({} PE files, not copied)",
            system.display(),
            files.len()
        ),
        Err(err) => println!("system32: {} ({err})", system.display()),
    }

    Ok(())
}

/// Prints what `fetch` would use without touching the network.
pub fn status() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = load_manifest()?;
    let root = corpus_root();
    let root = root.as_path();

    if root.join(".git").exists() {
        let head = git(root, &["rev-parse", "HEAD"]).unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "corkami: {} at {head} (manifest pins {})",
            root.display(),
            manifest.commit
        );
    } else {
        println!("corkami: not fetched; run `cargo xtask corpus fetch`");
    }

    let directory = binary_dir(&manifest);
    match collect_pe_files(&directory) {
        Ok(files) => println!("binaries: {} in {}", files.len(), directory.display()),
        Err(err) => println!("binaries: {} ({err})", directory.display()),
    }

    let system = system_corpus_dir();
    match collect_pe_files(&system) {
        Ok(files) => println!(
            "system32: {} ({} PE files, not copied)",
            system.display(),
            files.len()
        ),
        Err(err) => println!("system32: {} ({err})", system.display()),
    }

    Ok(())
}

/// Returns the configured system corpus directory.
#[must_use]
pub fn system_corpus_dir() -> PathBuf {
    std::env::var_os(SYSTEM_CORPUS_ENV)
        .map_or_else(|| PathBuf::from(DEFAULT_SYSTEM_CORPUS), PathBuf::from)
}

/// Returns `true` for the extensions treated as PE images.
#[must_use]
pub fn is_pe_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("exe")
                || extension.eq_ignore_ascii_case("dll")
                || extension.eq_ignore_ascii_case("sys")
                || extension.eq_ignore_ascii_case("scr")
                || extension.eq_ignore_ascii_case("cpl")
        })
}

/// Collects the PE files of a directory, sorted for determinism.
pub fn collect_pe_files(directory: &Path) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() && is_pe_extension(&path) {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Takes a deterministic stride sample of `limit` files.
#[must_use]
pub fn stride(files: Vec<PathBuf>, limit: Option<usize>) -> Vec<PathBuf> {
    let Some(limit) = limit.filter(|limit| *limit > 0) else {
        return files;
    };
    if files.len() <= limit {
        return files;
    }

    let step = files.len() / limit;
    (0..limit)
        .filter_map(|index| files.get(index.saturating_mul(step)).cloned())
        .collect()
}

/// Normalizes a remote URL for comparison: a clone may add `.git` or a slash.
fn normalize_remote(url: &str) -> &str {
    url.trim_end_matches('/').trim_end_matches(".git")
}

/// Runs git in `directory` and returns trimmed stdout, failing on a non-zero
/// exit code.
fn git(directory: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let output = Command::new("git")
        .current_dir(directory)
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
