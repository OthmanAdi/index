//! Explicit hermetic layout for native acceptance runs.
//!
//! `INDEX_HERMETIC_ROOT` is never an access or feature switch. It only narrows
//! filesystem discovery and INDEX-owned state to a deliberately prepared tree:
//!
//! ```text
//! <root>/.index-native-proof   (exact `index-native-proof/v1` sentinel)
//! <root>/home                  (synthetic operator profile)
//! <root>/cwd                   (synthetic active project)
//! <root>/state                 (INDEX-owned durable/cache state)
//! ```
//!
//! The whole layout must already exist and canonicalize beneath the exact root. Any
//! malformed opt-in is an error, so a native proof can never fall back to ambient paths.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

#[cfg(windows)]
use std::iter::once;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

pub(crate) const HERMETIC_ROOT_ENV: &str = "INDEX_HERMETIC_ROOT";
const SENTINEL_NAME: &str = ".index-native-proof";
const SENTINEL_CONTENT: &[u8] = b"index-native-proof/v1\n";
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
static DETECTED: OnceLock<Result<Option<HermeticLayout>, String>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HermeticLayout {
    pub root: PathBuf,
    pub home: PathBuf,
    pub cwd: PathBuf,
    pub state: PathBuf,
}

impl HermeticLayout {
    pub(crate) fn detect() -> Result<Option<Self>, String> {
        DETECTED
            .get_or_init(|| Self::from_raw(std::env::var_os(HERMETIC_ROOT_ENV).as_deref()))
            .clone()
    }

    pub(crate) fn from_raw(raw: Option<&OsStr>) -> Result<Option<Self>, String> {
        let Some(raw) = raw else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err(format!("{HERMETIC_ROOT_ENV} must not be empty"));
        }
        let rendered = raw
            .to_str()
            .ok_or_else(|| format!("{HERMETIC_ROOT_ENV} must be valid Unicode text"))?;
        if rendered.starts_with(r"\\") || rendered.starts_with("//") {
            return Err(format!(
                "{HERMETIC_ROOT_ENV} must be a local path; network roots are not allowed"
            ));
        }
        if rendered
            .split(['/', '\\'])
            .any(|segment| matches!(segment, "." | ".."))
        {
            return Err(format!(
                "{HERMETIC_ROOT_ENV} must not contain lexical . or .. components"
            ));
        }
        let requested = PathBuf::from(raw);
        if !requested.is_absolute()
            || !requested
                .components()
                .any(|component| matches!(component, Component::Normal(_)))
        {
            return Err(format!(
                "{HERMETIC_ROOT_ENV} must identify an absolute directory below the filesystem root"
            ));
        }
        let root = canonical_directory(&requested, HERMETIC_ROOT_ENV)?;
        validate_local_volume(&root)?;
        let sentinel = root.join(SENTINEL_NAME);
        let metadata = std::fs::symlink_metadata(&sentinel).map_err(|error| {
            format!(
                "{HERMETIC_ROOT_ENV} sentinel {} is unavailable: {error}",
                sentinel.display()
            )
        })?;
        if !metadata.is_file() || path_is_link_like(&metadata) {
            return Err(format!(
                "{HERMETIC_ROOT_ENV} sentinel must be an ordinary file"
            ));
        }
        let content = std::fs::read(&sentinel).map_err(|error| {
            format!(
                "{HERMETIC_ROOT_ENV} sentinel {} could not be read: {error}",
                sentinel.display()
            )
        })?;
        if content != SENTINEL_CONTENT {
            return Err(format!(
                "{HERMETIC_ROOT_ENV} sentinel must contain exactly index-native-proof/v1"
            ));
        }

        let home = canonical_child(&root, "home")?;
        let cwd = canonical_child(&root, "cwd")?;
        let state = canonical_child(&root, "state")?;
        Ok(Some(Self {
            root,
            home,
            cwd,
            state,
        }))
    }
}

#[cfg(any(windows, test))]
fn drive_type_policy(drive_type: u32) -> Result<(), &'static str> {
    match drive_type {
        // DRIVE_REMOTE. A mapped drive is still a network boundary even though its
        // canonical spelling can look like an ordinary drive-letter path.
        4 => Err("network and remote volumes are not allowed"),
        // DRIVE_UNKNOWN and DRIVE_NO_ROOT_DIR are not evidence of a local volume.
        0 | 1 => Err("volume type could not be verified"),
        // DRIVE_REMOVABLE, DRIVE_FIXED, DRIVE_CDROM, DRIVE_RAMDISK.
        2 | 3 | 5 | 6 => Ok(()),
        _ => Err("volume type is unsupported"),
    }
}

#[cfg(windows)]
fn validate_local_volume(root: &Path) -> Result<(), String> {
    #[link(name = "Kernel32")]
    unsafe extern "system" {
        fn GetVolumePathNameW(
            file_name: *const u16,
            volume_path_name: *mut u16,
            buffer_length: u32,
        ) -> i32;
        fn GetDriveTypeW(root_path_name: *const u16) -> u32;
    }

    let wide_root: Vec<u16> = root.as_os_str().encode_wide().chain(once(0)).collect();
    // Windows documents MAX_PATH-sized volume mount points, but a large fixed buffer
    // avoids imposing that legacy limit on the canonical proof root itself.
    let mut volume = vec![0_u16; 32_768];
    let resolved = unsafe {
        GetVolumePathNameW(
            wide_root.as_ptr(),
            volume.as_mut_ptr(),
            u32::try_from(volume.len()).expect("volume buffer length fits u32"),
        )
    };
    if resolved == 0 {
        return Err(format!(
            "{HERMETIC_ROOT_ENV} volume type could not be verified"
        ));
    }
    let drive_type = unsafe { GetDriveTypeW(volume.as_ptr()) };
    drive_type_policy(drive_type).map_err(|reason| format!("{HERMETIC_ROOT_ENV} {reason}"))
}

#[cfg(not(windows))]
fn validate_local_volume(_root: &Path) -> Result<(), String> {
    Ok(())
}

fn canonical_directory(path: &Path, label: &str) -> Result<PathBuf, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        format!(
            "{label} directory {} is unavailable: {error}",
            path.display()
        )
    })?;
    if !metadata.is_dir() || path_is_link_like(&metadata) {
        return Err(format!(
            "{label} must identify an existing ordinary directory"
        ));
    }
    std::fs::canonicalize(path)
        .map_err(|error| format!("could not canonicalize {label} {}: {error}", path.display()))
}

fn path_is_link_like(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return true;
    }
    false
}

fn canonical_child(root: &Path, name: &str) -> Result<PathBuf, String> {
    let child = canonical_directory(&root.join(name), &format!("{HERMETIC_ROOT_ENV}/{name}"))?;
    if !child.starts_with(root) || child == root {
        return Err(format!(
            "{HERMETIC_ROOT_ENV}/{name} must resolve strictly inside the hermetic root"
        ));
    }
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "index-hermetic-layout-{tag}-{}-{}",
            std::process::id(),
            crate::util::now_unix()
        ));
        for child in ["home", "cwd", "state"] {
            std::fs::create_dir_all(root.join(child)).expect("create layout child");
        }
        std::fs::write(root.join(SENTINEL_NAME), SENTINEL_CONTENT).expect("write sentinel");
        root
    }

    #[test]
    fn exact_prepared_layout_resolves_all_roots_under_one_canonical_boundary() {
        let root = layout("valid");
        let parsed = HermeticLayout::from_raw(Some(root.as_os_str()))
            .expect("valid layout")
            .expect("active");
        assert_eq!(parsed.root, std::fs::canonicalize(&root).unwrap());
        for path in [&parsed.home, &parsed.cwd, &parsed.state] {
            assert!(path.starts_with(&parsed.root), "{}", path.display());
        }
        std::fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn incomplete_or_unmarked_opt_in_fails_closed() {
        let root = layout("invalid");
        std::fs::remove_file(root.join(SENTINEL_NAME)).unwrap();
        assert!(HermeticLayout::from_raw(Some(root.as_os_str())).is_err());
        std::fs::write(root.join(SENTINEL_NAME), b"wrong").unwrap();
        assert!(HermeticLayout::from_raw(Some(root.as_os_str())).is_err());
        std::fs::write(root.join(SENTINEL_NAME), SENTINEL_CONTENT).unwrap();
        std::fs::remove_dir_all(root.join("cwd")).unwrap();
        assert!(HermeticLayout::from_raw(Some(root.as_os_str())).is_err());
        std::fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn mapped_remote_and_unverifiable_volume_types_fail_closed() {
        assert!(drive_type_policy(4).unwrap_err().contains("remote"));
        assert!(drive_type_policy(0).is_err());
        assert!(drive_type_policy(1).is_err());
        assert!(drive_type_policy(99).is_err());
        for local in [2, 3, 5, 6] {
            assert!(drive_type_policy(local).is_ok(), "drive type {local}");
        }
    }
}
