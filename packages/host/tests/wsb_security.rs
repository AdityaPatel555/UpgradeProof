//! Security, XML-escaping, path-safety, and Windows reparse tests for `WsbGenerator` (UP-025).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use upgradeproof_host::{
    is_reparse_or_symlink, GuestQuiescenceState, PreparedStaging, StagingConfig, StagingErrorKind,
    StagingManager, WsbErrorKind, WsbGenerator, GUEST_INPUT_FOLDER, GUEST_LOGON_COMMAND,
    GUEST_OUTPUT_FOLDER, WSB_FILE_NAME,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let raw_dir = std::env::temp_dir().join(format!("up025_{label}_{pid}_{nanos}_{seq}"));
        fs::create_dir(&raw_dir).expect("create temp workspace");
        Self { root: raw_dir }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = remove_tree_ignoring_junctions(&self.root);
    }
}

fn remove_tree_ignoring_junctions(path: &Path) -> std::io::Result<()> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if is_reparse_or_symlink(&meta) {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & 0x0010) != 0 {
                return fs::remove_dir(path);
            }
            return fs::remove_file(path);
        }
        #[cfg(not(windows))]
        {
            return fs::remove_file(path);
        }
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            remove_tree_ignoring_junctions(&entry.path())?;
        }
        fs::remove_dir(path)
    } else {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        fs::remove_file(path)
    }
}

#[cfg(windows)]
mod win_junction {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_ALL: u32 = 0x0001 | 0x0002 | 0x0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const INVALID_HANDLE_VALUE: *mut core::ffi::c_void = (-1isize) as *mut core::ffi::c_void;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const core::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn DeviceIoControl(
            h_device: *mut core::ffi::c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *const core::ffi::c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut core::ffi::c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }

    fn to_wide_nul(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Creates an unprivileged Windows NTFS junction (`link_dir -> target_dir`).
    pub fn create_junction(target_dir: &Path, link_dir: &Path) -> io::Result<()> {
        let canonical = std::fs::canonicalize(target_dir)?;
        let canon_str = canonical
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF8 target path"))?;
        let print_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
        let subst_str = format!(r"\??\{print_str}");

        let subst_u16: Vec<u16> = subst_str.encode_utf16().collect();
        let print_u16: Vec<u16> = print_str.encode_utf16().collect();

        let subst_byte_len = u16::try_from(subst_u16.len() * 2)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "target path too long"))?;
        let print_byte_len = u16::try_from(print_u16.len() * 2)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "print path too long"))?;

        let print_offset = subst_byte_len + 2;
        let reparse_data_len: u16 = 8 + subst_byte_len + 2 + print_byte_len + 2;

        let mut buffer = Vec::<u8>::with_capacity(8 + usize::from(reparse_data_len));
        buffer.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buffer.extend_from_slice(&reparse_data_len.to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&subst_byte_len.to_le_bytes());
        buffer.extend_from_slice(&print_offset.to_le_bytes());
        buffer.extend_from_slice(&print_byte_len.to_le_bytes());
        for w in &subst_u16 {
            buffer.extend_from_slice(&w.to_le_bytes());
        }
        buffer.extend_from_slice(&0u16.to_le_bytes());
        for w in &print_u16 {
            buffer.extend_from_slice(&w.to_le_bytes());
        }
        buffer.extend_from_slice(&0u16.to_le_bytes());

        std::fs::create_dir(link_dir)?;
        let link_wide = to_wide_nul(link_dir.as_os_str());
        // SAFETY: `link_wide` is a valid NUL-terminated UTF-16 path string.
        let handle = unsafe {
            CreateFileW(
                link_wide.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_ALL,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            let _ = std::fs::remove_dir(link_dir);
            return Err(err);
        }

        let mut returned: u32 = 0;
        // SAFETY: `handle` is an open Win32 directory handle and `buffer` holds a valid
        // `REPARSE_DATA_BUFFER` matching `buffer.len()`.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_SET_REPARSE_POINT,
                buffer.as_ptr().cast(),
                buffer.len() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        let err = if ok == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: `handle` is valid and owned locally.
        unsafe {
            CloseHandle(handle);
        }
        if let Some(e) = err {
            let _ = std::fs::remove_dir(link_dir);
            return Err(e);
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct XmlElement {
    name: String,
    text: String,
    children: Vec<XmlElement>,
}

/// Strict zero-dependency XML tree parser used by tests to validate `.wsb` structure and entities.
fn parse_strict_xml_document(xml: &str) -> Result<XmlElement, String> {
    assert!(!xml.contains("<!DOCTYPE"), "DTDs are forbidden");
    assert!(!xml.contains("<!ENTITY"), "external entities are forbidden");
    assert!(
        !xml.contains("<?xml-stylesheet"),
        "stylesheets are forbidden"
    );
    assert!(!xml.contains("<?"), "processing instructions are forbidden");
    assert!(!xml.contains("<!--"), "XML comments are forbidden");

    let trimmed = xml.trim();
    let (root, rest) = parse_xml_element(trimmed)?;
    if !rest.trim().is_empty() {
        return Err(format!(
            "trailing content after single root element: {rest:?}"
        ));
    }
    Ok(root)
}

fn parse_xml_element(mut s: &str) -> Result<(XmlElement, &str), String> {
    s = s.trim_start();
    if !s.starts_with('<') || s.starts_with("</") {
        return Err(format!("expected opening tag at {s:?}"));
    }
    let gt = s.find('>').ok_or("unclosed opening tag")?;
    let name = &s[1..gt];
    if name.is_empty()
        || name.contains(char::is_whitespace)
        || name.contains('/')
        || name.contains('=')
    {
        return Err(format!("unexpected tag header or attributes: {name:?}"));
    }
    s = &s[gt + 1..];

    let mut children = Vec::new();
    let mut raw_text = String::new();

    loop {
        if let Some(after_close) = s.trim_start().strip_prefix(&format!("</{name}>")) {
            let decoded = unescape_xml_entities(&raw_text)?;
            return Ok((
                XmlElement {
                    name: name.to_owned(),
                    text: decoded,
                    children,
                },
                after_close,
            ));
        }

        let next_lt = s
            .find('<')
            .ok_or_else(|| format!("missing closing tag for {name}"))?;
        if next_lt > 0 {
            raw_text.push_str(&s[..next_lt]);
            s = &s[next_lt..];
        }

        if s.starts_with("</") {
            let expected = format!("</{name}>");
            if let Some(after_close) = s.strip_prefix(&expected) {
                let decoded = unescape_xml_entities(&raw_text)?;
                return Ok((
                    XmlElement {
                        name: name.to_owned(),
                        text: decoded,
                        children,
                    },
                    after_close,
                ));
            }
            return Err(format!(
                "mismatched closing tag near {s:?}, expected {expected}"
            ));
        }

        let (child, remaining) = parse_xml_element(s)?;
        children.push(child);
        s = remaining;
    }
}

fn unescape_xml_entities(raw: &str) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx..];
        let semi = after_amp.find(';').ok_or("unterminated XML entity")?;
        let entity = &after_amp[..=semi];
        match entity {
            "&amp;" => out.push('&'),
            "&lt;" => out.push('<'),
            "&gt;" => out.push('>'),
            "&quot;" => out.push('"'),
            "&apos;" => out.push('\''),
            other => return Err(format!("unsupported XML entity: {other}")),
        }
        rest = &after_amp[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn child_text<'a>(el: &'a XmlElement, name: &str) -> &'a str {
    el.children
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("missing child element <{name}>"))
        .text
        .as_str()
}

fn clone_with_paths(
    base: &PreparedStaging,
    run_id: &str,
    run_root: PathBuf,
    input_root: PathBuf,
    output_root: PathBuf,
) -> PreparedStaging {
    let mut cloned = base.clone();
    cloned.run_id = run_id.to_owned();
    cloned.run_root = run_root;
    cloned.input_root = input_root;
    cloned.output_root = output_root;
    cloned
}

#[test]
fn rendered_and_written_wsb_enforces_exact_security_baseline_and_minimal_mappings() {
    let ws = TempWorkspace::new("baseline");
    let app_data = ws.path().join("LocalAppData");
    fs::create_dir(&app_data).unwrap();
    let manager = StagingManager::new(StagingConfig::new(&app_data)).expect("init manager");
    let staged = manager.prepare_run("run_wsb_01").expect("prepare run");
    let sibling = manager
        .prepare_run("run_wsb_sibling")
        .expect("prepare sibling");

    let rendered = WsbGenerator::render(&manager, &staged).expect("render wsb");
    let rendered_repeat = WsbGenerator::render(&manager, &staged).expect("repeat render");
    assert_eq!(rendered, rendered_repeat, "rendering must be deterministic");

    let generated = WsbGenerator::write(&manager, &staged).expect("write wsb");
    assert_eq!(generated.run_id, "run_wsb_01");
    assert_eq!(generated.path, staged.run_root.join(WSB_FILE_NAME));
    assert_eq!(generated.xml, rendered);

    let on_disk = fs::read_to_string(&generated.path).expect("read written sandbox.wsb");
    assert_eq!(on_disk, rendered);

    // Must remain strictly in run root, outside both mapped directories.
    assert!(!staged.input_root.join(WSB_FILE_NAME).exists());
    assert!(!staged.output_root.join(WSB_FILE_NAME).exists());
    assert_eq!(fs::read_dir(&staged.output_root).unwrap().count(), 0);

    // Parse and validate exact XML structure and baseline settings.
    let root = parse_strict_xml_document(&rendered).expect("valid XML");
    assert_eq!(root.name, "Configuration");

    assert_eq!(child_text(&root, "vGPU"), "Disable");
    assert_eq!(child_text(&root, "Networking"), "Disable");
    assert_eq!(child_text(&root, "AudioInput"), "Disable");
    assert_eq!(child_text(&root, "VideoInput"), "Disable");
    assert_eq!(child_text(&root, "ClipboardRedirection"), "Disable");
    assert_eq!(child_text(&root, "PrinterRedirection"), "Disable");
    assert_eq!(child_text(&root, "ProtectedClient"), "Disable");
    assert!(
        root.children.iter().all(|c| c.name != "MemoryInMB"),
        "MemoryInMB must be omitted in initial MVP profile"
    );

    // Verify exact mapped folders and no parent/unrelated paths.
    let mapped_folders = root
        .children
        .iter()
        .find(|c| c.name == "MappedFolders")
        .expect("MappedFolders element");
    assert_eq!(mapped_folders.children.len(), 2);

    let m1 = &mapped_folders.children[0];
    assert_eq!(m1.name, "MappedFolder");
    assert_eq!(
        PathBuf::from(child_text(m1, "HostFolder")),
        staged.input_root
    );
    assert_eq!(child_text(m1, "SandboxFolder"), GUEST_INPUT_FOLDER);
    assert_eq!(child_text(m1, "ReadOnly"), "true");

    let m2 = &mapped_folders.children[1];
    assert_eq!(m2.name, "MappedFolder");
    assert_eq!(
        PathBuf::from(child_text(m2, "HostFolder")),
        staged.output_root
    );
    assert_eq!(child_text(m2, "SandboxFolder"), GUEST_OUTPUT_FOLDER);
    assert_eq!(child_text(m2, "ReadOnly"), "false");

    // Verify no parent, sibling, home, repo, or drive roots are mapped.
    for mapping in [&m1, &m2] {
        let host = PathBuf::from(child_text(mapping, "HostFolder"));
        assert_ne!(host, manager.app_data_root());
        assert_ne!(host, manager.upgrade_proof_root());
        assert_ne!(host, manager.staging_root());
        assert_ne!(host, staged.run_root);
        assert_ne!(host, sibling.run_root);
        assert_ne!(host, sibling.input_root);
        assert_ne!(host, PathBuf::from(env!("CARGO_MANIFEST_DIR")));
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            assert_ne!(host, PathBuf::from(home));
        }
        assert!(host.parent().is_some_and(|p| p == staged.run_root));
    }

    // Verify exact fixed LogonCommand.
    let logon = root
        .children
        .iter()
        .find(|c| c.name == "LogonCommand")
        .expect("LogonCommand element");
    assert_eq!(logon.children.len(), 1);
    assert_eq!(child_text(logon, "Command"), GUEST_LOGON_COMMAND);
    assert!(!rendered.contains("http://"));
    assert!(!rendered.contains("https://"));
}

#[test]
fn xml_special_characters_in_valid_host_paths_are_escaped_correctly() {
    let ws = TempWorkspace::new("xml_escape");
    let app_data = ws.path().join("R&D's AppData");
    fs::create_dir(&app_data).unwrap();

    let manager = StagingManager::new(StagingConfig::new(&app_data)).expect("init manager");
    let staged = manager.prepare_run("run_xml_escape").expect("prepare run");

    let xml = WsbGenerator::render(&manager, &staged).expect("render escaped XML");
    assert!(xml.contains("R&amp;D&apos;s AppData"));
    assert!(!xml.contains("R&D's AppData"));

    let root = parse_strict_xml_document(&xml).expect("valid escaped XML");
    let mapped = root
        .children
        .iter()
        .find(|c| c.name == "MappedFolders")
        .unwrap();
    assert_eq!(
        PathBuf::from(child_text(&mapped.children[0], "HostFolder")),
        staged.input_root
    );
    assert_eq!(
        PathBuf::from(child_text(&mapped.children[1], "HostFolder")),
        staged.output_root
    );
}

#[test]
fn tampered_staging_handles_and_foreign_managers_are_rejected() {
    let ws_a = TempWorkspace::new("mgr_a");
    let ws_b = TempWorkspace::new("mgr_b");
    let mgr_a = StagingManager::new(StagingConfig::new(ws_a.path())).expect("mgr_a");
    let mgr_b = StagingManager::new(StagingConfig::new(ws_b.path())).expect("mgr_b");

    let staged_a = mgr_a.prepare_run("run_shared_id").expect("prepare a");
    let staged_b = mgr_b.prepare_run("run_shared_id").expect("prepare b");
    let sibling_a = mgr_a.prepare_run("run_sibling_a").expect("prepare sibling");

    // Foreign manager's handle must be rejected even with identical run_id.
    assert_eq!(
        WsbGenerator::render(&mgr_a, &staged_b).unwrap_err().kind(),
        WsbErrorKind::OwnershipMismatch
    );
    assert_eq!(
        WsbGenerator::write(&mgr_a, &staged_b).unwrap_err().kind(),
        WsbErrorKind::OwnershipMismatch
    );
    assert!(!staged_a.run_root.join(WSB_FILE_NAME).exists());
    assert!(!staged_b.run_root.join(WSB_FILE_NAME).exists());

    // Tampered public fields must be rejected.
    let swapped = clone_with_paths(
        &staged_a,
        &staged_a.run_id,
        staged_a.run_root.clone(),
        staged_a.output_root.clone(),
        staged_a.input_root.clone(),
    );
    assert_eq!(
        WsbGenerator::render(&mgr_a, &swapped).unwrap_err().kind(),
        WsbErrorKind::OwnershipMismatch
    );

    let parent_input = clone_with_paths(
        &staged_a,
        &staged_a.run_id,
        staged_a.run_root.clone(),
        staged_a.run_root.clone(),
        staged_a.output_root.clone(),
    );
    assert_eq!(
        WsbGenerator::write(&mgr_a, &parent_input)
            .unwrap_err()
            .kind(),
        WsbErrorKind::OwnershipMismatch
    );

    let sibling_input = clone_with_paths(
        &staged_a,
        &staged_a.run_id,
        staged_a.run_root.clone(),
        sibling_a.input_root.clone(),
        staged_a.output_root.clone(),
    );
    assert_eq!(
        WsbGenerator::render(&mgr_a, &sibling_input)
            .unwrap_err()
            .kind(),
        WsbErrorKind::OwnershipMismatch
    );

    let bad_run_id = clone_with_paths(
        &staged_a,
        "../escape",
        staged_a.run_root.clone(),
        staged_a.input_root.clone(),
        staged_a.output_root.clone(),
    );
    assert_eq!(
        WsbGenerator::render(&mgr_a, &bad_run_id)
            .unwrap_err()
            .kind(),
        WsbErrorKind::InvalidRunId
    );

    // Unsafe / UNC / device / extended-length paths injected into public handle fields fail closed.
    let unsafe_candidates = [
        r"\\server\share\run_shared_id\input",
        "//server/share/run_shared_id/input",
        r"\\.\PhysicalDrive0",
        r"\\?\C:\Temp\run_shared_id\input",
        "relative/input",
    ];
    for bad in unsafe_candidates {
        let tampered = clone_with_paths(
            &staged_a,
            &staged_a.run_id,
            staged_a.run_root.clone(),
            PathBuf::from(bad),
            staged_a.output_root.clone(),
        );
        assert_eq!(
            WsbGenerator::render(&mgr_a, &tampered).unwrap_err().kind(),
            WsbErrorKind::UnsafeHostPath,
            "must fail closed for {bad:?}"
        );
    }

    #[cfg(windows)]
    {
        // Prepending `\\?\` to an otherwise real canonical path must fail closed without stripping.
        let verbatim_input = PathBuf::from(format!(r"\\?\{}", staged_a.input_root.display()));
        let tampered = clone_with_paths(
            &staged_a,
            &staged_a.run_id,
            staged_a.run_root.clone(),
            verbatim_input,
            staged_a.output_root.clone(),
        );
        assert_eq!(
            WsbGenerator::write(&mgr_a, &tampered).unwrap_err().kind(),
            WsbErrorKind::UnsafeHostPath
        );

        // Trailing `\.` or `\` tampering must fail closed via both WsbGenerator and StagingManager.
        for suffix in [r"\.", r"\"] {
            let dot_input = PathBuf::from(format!("{}{suffix}", staged_a.input_root.display()));
            let tampered_dot = clone_with_paths(
                &staged_a,
                &staged_a.run_id,
                staged_a.run_root.clone(),
                dot_input,
                staged_a.output_root.clone(),
            );
            assert_eq!(
                WsbGenerator::render(&mgr_a, &tampered_dot)
                    .unwrap_err()
                    .kind(),
                WsbErrorKind::UnsafeHostPath
            );
            assert_eq!(
                mgr_a
                    .validate_initial_staging(&tampered_dot)
                    .unwrap_err()
                    .kind(),
                StagingErrorKind::CleanupRefused
            );
        }
    }
}

#[test]
fn lifecycle_states_and_non_empty_output_and_missing_layout_are_rejected() {
    let ws = TempWorkspace::new("lifecycle_layout");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("init manager");

    // 1) RunningOrWriting, Unknown, StoppedQuiescent all rejected.
    let mut run_running = manager.prepare_run("run_running").unwrap();
    run_running.mark_guest_running().unwrap();
    assert_eq!(
        WsbGenerator::render(&manager, &run_running)
            .unwrap_err()
            .kind(),
        WsbErrorKind::InvalidLifecycleState
    );
    assert_eq!(
        WsbGenerator::write(&manager, &run_running)
            .unwrap_err()
            .kind(),
        WsbErrorKind::InvalidLifecycleState
    );
    assert!(!run_running.run_root.join(WSB_FILE_NAME).exists());

    run_running.mark_guest_unknown();
    assert_eq!(
        WsbGenerator::render(&manager, &run_running)
            .unwrap_err()
            .kind(),
        WsbErrorKind::InvalidLifecycleState
    );

    run_running.mark_guest_stopped_quiescent();
    assert_eq!(
        WsbGenerator::write(&manager, &run_running)
            .unwrap_err()
            .kind(),
        WsbErrorKind::InvalidLifecycleState
    );
    assert!(!run_running.run_root.join(WSB_FILE_NAME).exists());

    // 2) Non-empty output directory is rejected without touching pre-staged artifacts.
    let run_non_empty = manager.prepare_run("run_non_empty").unwrap();
    let staged_input = run_non_empty.input_artifacts_root().join("v1.exe");
    fs::write(&staged_input, b"keep-input").unwrap();
    fs::write(run_non_empty.output_root.join("stale.txt"), b"x").unwrap();

    assert_eq!(
        WsbGenerator::render(&manager, &run_non_empty)
            .unwrap_err()
            .kind(),
        WsbErrorKind::NonEmptyOutput
    );
    assert_eq!(
        WsbGenerator::write(&manager, &run_non_empty)
            .unwrap_err()
            .kind(),
        WsbErrorKind::NonEmptyOutput
    );
    assert!(!run_non_empty.run_root.join(WSB_FILE_NAME).exists());
    assert_eq!(fs::read(&staged_input).unwrap(), b"keep-input");

    // 3) Missing or non-directory input/scripts fails closed.
    let run_missing = manager.prepare_run("run_missing_scripts").unwrap();
    fs::remove_dir(run_missing.input_scripts_root()).unwrap();
    assert_eq!(
        WsbGenerator::render(&manager, &run_missing)
            .unwrap_err()
            .kind(),
        WsbErrorKind::InvalidLayout
    );

    fs::write(run_missing.input_scripts_root(), b"not-a-dir").unwrap();
    assert_eq!(
        WsbGenerator::write(&manager, &run_missing)
            .unwrap_err()
            .kind(),
        WsbErrorKind::InvalidLayout
    );
    assert!(!run_missing.run_root.join(WSB_FILE_NAME).exists());
}

#[test]
fn existing_wsb_files_are_never_overwritten_and_root_swap_fails_closed() {
    let ws = TempWorkspace::new("no_overwrite");
    let app_a = ws.path().join("app_a");
    fs::create_dir(&app_a).unwrap();

    let manager = StagingManager::new(StagingConfig::new(&app_a)).expect("init manager");
    let staged = manager.prepare_run("run_once").expect("prepare run");
    let pre_artifact = staged.input_artifacts_root().join("v2.exe");
    fs::write(&pre_artifact, b"artifact").unwrap();

    let first = WsbGenerator::write(&manager, &staged).expect("initial write");
    assert!(first.path.is_file());

    // Second write must fail closed without altering existing sandbox.wsb or input artifacts.
    let err = WsbGenerator::write(&manager, &staged).expect_err("must not overwrite");
    assert_eq!(err.kind(), WsbErrorKind::AlreadyExists);
    assert_eq!(fs::read_to_string(&first.path).unwrap(), first.xml);
    assert_eq!(fs::read(&pre_artifact).unwrap(), b"artifact");

    // Cleanup works cleanly after transition to StoppedQuiescent and removes sandbox.wsb too.
    let mut running_staged = staged.clone();
    running_staged.mark_guest_running().unwrap();
    assert_eq!(
        manager.cleanup_run(&running_staged).unwrap_err().kind(),
        StagingErrorKind::RunNotQuiescent
    );
    running_staged.mark_guest_stopped_quiescent();
    assert_eq!(
        running_staged.quiescence_state(),
        GuestQuiescenceState::StoppedQuiescent
    );
    let report = manager
        .cleanup_run(&running_staged)
        .expect("cleanup after quiescence");
    assert!(!first.path.exists());
    assert!(report.removed_files >= 2);

    // Pre-existing read-only sandbox.wsb on a fresh run must also never be overwritten.
    let run_ro = manager.prepare_run("run_ro").unwrap();
    let ro_wsb = run_ro.run_root.join(WSB_FILE_NAME);
    fs::write(&ro_wsb, b"<CustomExisting/>").unwrap();
    let mut perms = fs::metadata(&ro_wsb).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_wsb, perms).unwrap();
    assert_eq!(
        WsbGenerator::write(&manager, &run_ro).unwrap_err().kind(),
        WsbErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&ro_wsb).unwrap(), b"<CustomExisting/>");

    // Pre-existing directory at sandbox.wsb must also fail closed without modification.
    let run_dir_collision = manager.prepare_run("run_dir_dest").unwrap();
    let dir_wsb = run_dir_collision.run_root.join(WSB_FILE_NAME);
    fs::create_dir(&dir_wsb).unwrap();
    let dir_marker = dir_wsb.join("keep.txt");
    fs::write(&dir_marker, b"keep-dir").unwrap();
    assert_eq!(
        WsbGenerator::write(&manager, &run_dir_collision)
            .unwrap_err()
            .kind(),
        WsbErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&dir_marker).unwrap(), b"keep-dir");

    // Root identity swap must fail closed without exposing raw paths in errors.
    let run_swap = manager.prepare_run("run_swap").unwrap();
    let moved = ws.path().join("runs_moved");
    fs::rename(manager.staging_root(), &moved).unwrap();
    fs::create_dir(manager.staging_root()).unwrap();
    let swap_err = WsbGenerator::render(&manager, &run_swap).unwrap_err();
    assert_eq!(swap_err.kind(), WsbErrorKind::RootChanged);
    assert!(
        !swap_err
            .message()
            .contains(&app_a.to_string_lossy().into_owned()),
        "error message must never leak raw app-data path: {}",
        swap_err.message()
    );
    assert_eq!(
        manager
            .validate_initial_staging(&run_swap)
            .unwrap_err()
            .kind(),
        StagingErrorKind::RootChanged
    );
}

#[cfg(windows)]
#[test]
fn windows_reparse_junction_at_boundaries_and_destination_is_rejected() {
    let ws = TempWorkspace::new("win_reparse");
    let outside = ws.path().join("outside");
    let app_data = ws.path().join("app_data");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(&app_data).unwrap();
    let sentinel = outside.join("outside.txt");
    fs::write(&sentinel, b"do-not-touch").unwrap();

    let manager = StagingManager::new(StagingConfig::new(&app_data)).expect("init manager");

    // 1) Junction at `output` boundary.
    let run_out_j = manager.prepare_run("run_out_junc").unwrap();
    fs::remove_dir(&run_out_j.output_root).unwrap();
    win_junction::create_junction(&outside, &run_out_j.output_root).unwrap();
    assert_eq!(
        WsbGenerator::render(&manager, &run_out_j)
            .unwrap_err()
            .kind(),
        WsbErrorKind::PathEscape
    );
    assert_eq!(
        WsbGenerator::write(&manager, &run_out_j)
            .unwrap_err()
            .kind(),
        WsbErrorKind::PathEscape
    );
    assert!(!run_out_j.run_root.join(WSB_FILE_NAME).exists());

    // 2) Junction at `input/scripts` and `input/artifacts` boundaries.
    let run_scripts_j = manager.prepare_run("run_scripts_junc").unwrap();
    fs::remove_dir(run_scripts_j.input_scripts_root()).unwrap();
    win_junction::create_junction(&outside, &run_scripts_j.input_scripts_root()).unwrap();
    assert_eq!(
        WsbGenerator::render(&manager, &run_scripts_j)
            .unwrap_err()
            .kind(),
        WsbErrorKind::PathEscape
    );

    let run_artifacts_j = manager.prepare_run("run_artifacts_junc").unwrap();
    fs::remove_dir(run_artifacts_j.input_artifacts_root()).unwrap();
    win_junction::create_junction(&outside, &run_artifacts_j.input_artifacts_root()).unwrap();
    assert_eq!(
        WsbGenerator::write(&manager, &run_artifacts_j)
            .unwrap_err()
            .kind(),
        WsbErrorKind::PathEscape
    );

    // 3) Junction at `input` boundary.
    let run_in_j = manager.prepare_run("run_in_junc").unwrap();
    fs::remove_dir_all(&run_in_j.input_root).unwrap();
    win_junction::create_junction(&outside, &run_in_j.input_root).unwrap();
    assert_eq!(
        WsbGenerator::write(&manager, &run_in_j).unwrap_err().kind(),
        WsbErrorKind::PathEscape
    );

    // 4) Junction at `run_root` boundary.
    let run_root_j = manager.prepare_run("run_root_junc").unwrap();
    remove_tree_ignoring_junctions(&run_root_j.run_root).unwrap();
    win_junction::create_junction(&outside, &run_root_j.run_root).unwrap();
    assert_eq!(
        WsbGenerator::render(&manager, &run_root_j)
            .unwrap_err()
            .kind(),
        WsbErrorKind::PathEscape
    );

    // 5) Existing junction / reparse point at destination `sandbox.wsb` must fail closed.
    let run_dest_j = manager.prepare_run("run_dest_junc").unwrap();
    let dest_wsb = run_dest_j.run_root.join(WSB_FILE_NAME);
    win_junction::create_junction(&outside, &dest_wsb).unwrap();
    assert_eq!(
        WsbGenerator::write(&manager, &run_dest_j)
            .unwrap_err()
            .kind(),
        WsbErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"do-not-touch");

    // 6) Subdirectory inside output makes output non-empty and must be rejected.
    let run_out_sub = manager.prepare_run("run_out_sub").unwrap();
    fs::create_dir(run_out_sub.output_root.join("logs")).unwrap();
    assert_eq!(
        WsbGenerator::render(&manager, &run_out_sub)
            .unwrap_err()
            .kind(),
        WsbErrorKind::NonEmptyOutput
    );

    // 7) Replacing manager `runs` root with a junction fails closed.
    let run_runs_j = manager.prepare_run("run_runs_junc").unwrap();
    let ws_j = TempWorkspace::new("runs_junc_mgr");
    let mgr_j = StagingManager::new(StagingConfig::new(ws_j.path())).unwrap();
    let staged_j = mgr_j.prepare_run("run_j").unwrap();
    remove_tree_ignoring_junctions(mgr_j.staging_root()).unwrap();
    win_junction::create_junction(&outside, mgr_j.staging_root()).unwrap();
    assert_eq!(
        WsbGenerator::render(&mgr_j, &staged_j).unwrap_err().kind(),
        WsbErrorKind::PathEscape
    );
    assert_eq!(
        WsbGenerator::write(&mgr_j, &staged_j).unwrap_err().kind(),
        WsbErrorKind::PathEscape
    );
    drop(run_runs_j);
}

#[cfg_attr(
    windows,
    ignore = "requires SeCreateSymbolicLinkPrivilege or Windows Developer Mode (ERROR_PRIVILEGE_NOT_HELD)"
)]
#[test]
fn os_symlink_at_destination_and_boundary_is_rejected() {
    let ws = TempWorkspace::new("os_symlink_wsb");
    let outside = ws.path().join("outside");
    let app_data = ws.path().join("app_data");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(&app_data).unwrap();
    let outside_file = outside.join("victim.txt");
    fs::write(&outside_file, b"untouched").unwrap();

    let manager = StagingManager::new(StagingConfig::new(&app_data)).unwrap();
    let run_dest = manager.prepare_run("run_dest_sym").unwrap();
    let dest_wsb = run_dest.run_root.join(WSB_FILE_NAME);

    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_file, &dest_wsb).expect("create file symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&outside_file, &dest_wsb).expect("create file symlink");

    assert_eq!(
        WsbGenerator::write(&manager, &run_dest).unwrap_err().kind(),
        WsbErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&outside_file).unwrap(), b"untouched");

    let run_bound = manager.prepare_run("run_bound_sym").unwrap();
    fs::remove_dir(&run_bound.output_root).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &run_bound.output_root).expect("create dir symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(&outside, &run_bound.output_root)
        .expect("create dir symlink");

    assert_eq!(
        WsbGenerator::render(&manager, &run_bound)
            .unwrap_err()
            .kind(),
        WsbErrorKind::PathEscape
    );
}

#[test]
fn host_crate_has_no_runtime_deps_and_wsb_uses_no_process_or_network_apis() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        !cargo_toml.contains("[dependencies]"),
        "upgradeproof-host must preserve zero runtime dependencies"
    );

    let wsb_src = fs::read_to_string(manifest_dir.join("src").join("wsb.rs")).expect("read wsb.rs");
    let prod_src = wsb_src
        .split("#[cfg(test)]")
        .next()
        .expect("production portion of wsb.rs");
    for forbidden in [
        "std::process::Command",
        "process::Command",
        "Command::new",
        "std::net",
        "TcpStream",
        "UdpSocket",
        "WindowsSandbox.exe",
        "wsb.exe",
    ] {
        assert!(
            !prod_src.contains(forbidden),
            "wsb.rs must not reference {forbidden}"
        );
    }
}
