//! Security, boundary, and Windows reparse-point tests for `upgradeproof-host` (UP-024).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use upgradeproof_host::{
    is_reparse_or_symlink, resolve_confined_path, validate_relative_path, validate_run_id,
    GuestQuiescenceState, ReparseCleanupPolicy, StagingConfig, StagingErrorKind, StagingManager,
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
        let raw_dir = std::env::temp_dir().join(format!("up024_{label}_{pid}_{nanos}_{seq}"));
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

/// Best-effort test fixture cleanup that unlinks junctions/symlinks without following targets.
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
        buffer.extend_from_slice(&0u16.to_le_bytes()); // Reserved
        buffer.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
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
        // SAFETY: `handle` is an open Win32 directory handle and `buffer` contains a valid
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

#[test]
fn normal_run_creation_layout_canonical_paths_and_empty_output() {
    let ws = TempWorkspace::new("normal");
    let app_data = ws.path().join("LocalAppData");
    fs::create_dir(&app_data).expect("create app_data");

    let manager = StagingManager::new(StagingConfig::new(&app_data)).expect("create manager");
    let prepared = manager
        .prepare_run("run_01J_SAMPLE-1.0")
        .expect("prepare run");

    assert_eq!(prepared.run_id, "run_01J_SAMPLE-1.0");
    assert_eq!(
        prepared.quiescence_state(),
        GuestQuiescenceState::NeverStarted
    );

    assert!(prepared.run_root.is_absolute());
    assert!(prepared.input_root.is_absolute());
    assert!(prepared.output_root.is_absolute());

    #[cfg(windows)]
    {
        assert!(
            !prepared.run_root.to_string_lossy().starts_with(r"\\?\"),
            "normal local canonical path should not retain verbatim \\\\?\\ prefix: {:?}",
            prepared.run_root
        );
    }

    assert_eq!(
        manager.staging_root(),
        manager.upgrade_proof_root().join("runs")
    );
    assert_eq!(
        manager.upgrade_proof_root(),
        manager.app_data_root().join("UpgradeProof")
    );
    assert_eq!(
        prepared.run_root,
        manager.staging_root().join("run_01J_SAMPLE-1.0")
    );
    assert_eq!(prepared.input_root, prepared.run_root.join("input"));
    assert_eq!(prepared.output_root, prepared.run_root.join("output"));
    assert_eq!(
        prepared.input_artifacts_root(),
        prepared.input_root.join("artifacts")
    );
    assert_eq!(
        prepared.input_scripts_root(),
        prepared.input_root.join("scripts")
    );

    assert!(prepared.run_root.is_dir());
    assert!(prepared.input_root.is_dir());
    assert!(prepared.input_artifacts_root().is_dir());
    assert!(prepared.input_scripts_root().is_dir());
    assert!(prepared.output_root.is_dir());

    // Output directory must be completely empty after preparation.
    assert_eq!(
        fs::read_dir(&prepared.output_root)
            .expect("read output_root")
            .count(),
        0
    );

    // No UP-025/026/027/028 placeholder manifests, WSB files, or host/guest records.
    for unexpected in [
        prepared.run_root.join("sandbox.wsb"),
        prepared.run_root.join("host-run.json"),
        prepared.input_root.join("manifest.json"),
        prepared.input_root.join("contract.snapshot.json"),
        prepared.output_root.join("guest-result.json"),
    ] {
        assert!(
            !unexpected.exists(),
            "unexpected placeholder: {unexpected:?}"
        );
    }
}

#[test]
fn independent_runs_create_isolated_directories_and_reject_duplicates() {
    let ws = TempWorkspace::new("independent_dup");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("create manager");

    let run_a = manager.prepare_run("run_alpha").expect("prepare run_alpha");
    let run_b = manager.prepare_run("run_beta").expect("prepare run_beta");

    assert_ne!(run_a.run_root, run_b.run_root);
    assert_ne!(run_a.input_root, run_b.input_root);
    assert_ne!(run_a.output_root, run_b.output_root);

    let marker_a = run_a.input_artifacts_root().join("v1.exe");
    let marker_out_a = run_a.output_root.join("marker.txt");
    fs::write(&marker_a, b"alpha-bin").expect("write alpha artifact");
    fs::write(&marker_out_a, b"alpha-out").expect("write alpha out");

    assert!(!run_b.input_artifacts_root().join("v1.exe").exists());
    assert_eq!(fs::read_dir(&run_b.output_root).unwrap().count(), 0);

    // Duplicate run ID must fail without modifying existing run contents.
    let dup_err = manager
        .prepare_run("run_alpha")
        .expect_err("duplicate run ID must fail");
    assert_eq!(dup_err.kind(), StagingErrorKind::RunAlreadyExists);
    assert_eq!(fs::read(&marker_a).unwrap(), b"alpha-bin");
    assert_eq!(fs::read(&marker_out_a).unwrap(), b"alpha-out");

    // Re-instantiating manager on the same root also preserves existing runs and blocks duplicates.
    let manager2 = StagingManager::new(StagingConfig::new(ws.path())).expect("re-open manager");
    let dup_err2 = manager2
        .prepare_run("run_alpha")
        .expect_err("duplicate run ID across manager instances must fail");
    assert_eq!(dup_err2.kind(), StagingErrorKind::RunAlreadyExists);
    assert_eq!(fs::read(&marker_a).unwrap(), b"alpha-bin");
}

#[test]
fn malicious_and_reserved_run_ids_are_rejected_without_side_effects() {
    let ws = TempWorkspace::new("bad_run_ids");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("create manager");

    let long_65 = "r".repeat(65);
    let invalid_ids = [
        "",
        "   ",
        "a",
        long_65.as_str(),
        " run_1",
        "run_1 ",
        "run_1.",
        "run..1",
        "..",
        ".",
        "../escape",
        "..\\escape",
        "dir/run_1",
        "dir\\run_1",
        "/etc/passwd",
        "\\Windows\\Temp",
        "C:\\runs\\r1",
        "D:run_1",
        "\\\\server\\share\\run",
        "//server/share/run",
        "\\\\?\\C:\\run_1",
        "\\\\.\\PhysicalDrive0",
        "run_1:Zone.Identifier",
        "run_1:$DATA",
        "run\0id",
        "run\nid",
        "run\tid",
        "run id",
        "run*1",
        "run?1",
        "run<1>",
        "run|1",
        "_leading_underscore",
        "-leading-dash",
        ".leading-dot",
        "CON",
        "con",
        "PRN",
        "aux",
        "NUL",
        "COM1",
        "com9",
        "LPT1",
        "lpt9",
        "con.txt",
        "Nul.1",
        "lpt3.run",
    ];

    for bad_id in invalid_ids {
        let err = validate_run_id(bad_id, 64).expect_err(&format!("must reject {bad_id:?}"));
        assert_eq!(err.kind(), StagingErrorKind::InvalidRunId);

        let prep_err = manager
            .prepare_run(bad_id)
            .expect_err(&format!("prepare_run must reject {bad_id:?}"));
        assert_eq!(prep_err.kind(), StagingErrorKind::InvalidRunId);
    }

    // Valid edge cases aligned with UpgradeProof ID convention still succeed.
    assert!(validate_run_id("r1", 64).is_ok());
    assert!(validate_run_id(&"r".repeat(64), 64).is_ok());
    assert!(validate_run_id("console_run", 64).is_ok());
    assert!(validate_run_id("run_01.nul", 64).is_ok());
    assert_eq!(fs::read_dir(manager.staging_root()).unwrap().count(), 0);
}

#[test]
fn unsafe_roots_and_invalid_configs_are_rejected() {
    let ws = TempWorkspace::new("bad_roots");
    let regular_file = ws.path().join("not_a_dir.txt");
    fs::write(&regular_file, b"file").expect("write file");

    let missing_dir = ws.path().join("does_not_exist");

    let invalid_roots: Vec<PathBuf> = vec![
        PathBuf::from(""),
        PathBuf::from("   "),
        PathBuf::from("relative/path"),
        PathBuf::from("."),
        PathBuf::from(".."),
        PathBuf::from(r"\root_relative"),
        PathBuf::from(r"C:drive_relative"),
        PathBuf::from(r"\\fileserver\share\UpgradeProof"),
        PathBuf::from(r"//fileserver/share/UpgradeProof"),
        PathBuf::from(r"\\?\C:\Temp"),
        PathBuf::from(r"\\?\UNC\fileserver\share"),
        PathBuf::from(r"\\.\PhysicalDrive0"),
        PathBuf::from(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\"),
        ws.path().join("..").join("escape"),
        ws.path().join("."),
        PathBuf::from(format!("{}\\.\\sub", ws.path().display())),
        PathBuf::from(format!("{}\\\\sub", ws.path().display())),
        PathBuf::from(format!("{}\\CON", ws.path().display())),
        PathBuf::from(format!("{}\\trailing_dot.", ws.path().display())),
        PathBuf::from(format!(" {} ", ws.path().display())),
        PathBuf::from(format!("{}\0evil", ws.path().display())),
        regular_file,
        missing_dir,
    ];

    for bad_root in invalid_roots {
        let err = StagingManager::new(StagingConfig::new(&bad_root))
            .expect_err(&format!("must reject root {bad_root:?}"));
        assert_eq!(
            err.kind(),
            StagingErrorKind::InvalidRoot,
            "unexpected error for {bad_root:?}: {err}"
        );
    }

    let bad_cfg_len = StagingConfig::new(ws.path()).with_max_run_id_len(1);
    assert_eq!(
        StagingManager::new(bad_cfg_len).unwrap_err().kind(),
        StagingErrorKind::InvalidConfig
    );

    let bad_rel_len = StagingConfig::new(ws.path()).with_max_relative_path_len(0);
    assert_eq!(
        StagingManager::new(bad_rel_len).unwrap_err().kind(),
        StagingErrorKind::InvalidConfig
    );

    // A single trailing directory separator on a real directory (as returned by `env::temp_dir()`)
    // is permitted and canonicalizes cleanly.
    let trailing_dir = ws.path().join("with_trailing");
    fs::create_dir(&trailing_dir).unwrap();
    let with_sep = PathBuf::from(format!(
        "{}{}",
        trailing_dir.display(),
        std::path::MAIN_SEPARATOR
    ));
    assert!(StagingManager::new(StagingConfig::new(with_sep)).is_ok());
}

#[test]
fn relative_path_validation_and_confined_resolution_reject_escapes() {
    let ws = TempWorkspace::new("rel_paths");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("create manager");
    let prepared = manager.prepare_run("run_a").expect("prepare run_a");
    let sibling = manager
        .prepare_run("run_a_evil")
        .expect("prepare run_a_evil");

    fs::write(sibling.output_root.join("secret.txt"), b"do-not-read").unwrap();
    let staged_exe = prepared.input_artifacts_root().join("Sample-1.0.0.exe");
    fs::write(&staged_exe, b"exe").unwrap();

    // Valid normalization and case handling.
    let safe_posix = validate_relative_path(r"artifacts\Sample-1.0.0.exe", 260).unwrap();
    assert_eq!(safe_posix.as_posix(), "artifacts/Sample-1.0.0.exe");

    let resolved_existing = manager
        .resolve_input_path("run_a", "artifacts/sample-1.0.0.exe", true)
        .expect("resolve existing input path");
    assert!(resolved_existing.starts_with(&prepared.input_root));

    let resolved_future = manager
        .resolve_output_path("run_a", r"logs\install\step.log", false)
        .expect("resolve future output path");
    assert_eq!(
        resolved_future,
        prepared
            .output_root
            .join("logs")
            .join("install")
            .join("step.log")
    );

    let missing_err = manager
        .resolve_output_path("run_a", "logs/missing.log", true)
        .expect_err("missing target must fail when require_exists=true");
    assert_eq!(missing_err.kind(), StagingErrorKind::TargetNotFound);

    // Traversing through an existing regular file must fail even with require_exists=false.
    let file_traverse_err = manager
        .resolve_input_path("run_a", "artifacts/Sample-1.0.0.exe/nested.json", false)
        .expect_err("traversing through regular file must fail");
    assert_eq!(
        file_traverse_err.kind(),
        StagingErrorKind::InvalidRelativePath
    );

    // Lexical attack matrix aligned with UP-012 Python tests.
    let unsafe_rel_paths = [
        "",
        "   ",
        " artifacts/setup.exe",
        "artifacts/setup.exe ",
        "artifacts/setup.exe\0.txt",
        "artifacts/setup\n.exe",
        "/etc/passwd",
        r"\Windows\System32\cmd.exe",
        r"C:\Users\demo\setup.exe",
        "c:/users/demo/setup.exe",
        "D:relative.exe",
        r"\\fileserver\share\setup.exe",
        "//fileserver/share/setup.exe",
        r"\\?\C:\Windows\win.ini",
        r"\\.\PhysicalDrive0",
        r"\\?\UNC\server\share\file.txt",
        "..",
        "../secret.txt",
        "../run_a_evil/output/secret.txt",
        "artifacts/../../secret.txt",
        r"artifacts\..\..\secret.txt",
        ".",
        "./artifacts/setup.exe",
        "artifacts/./setup.exe",
        "artifacts//setup.exe",
        "artifacts/sub/",
        r"artifacts\sub\",
        "artifacts/setup.exe:Zone.Identifier",
        "state.json:$DATA",
        "CON",
        "artifacts/CON",
        "artifacts/con.exe",
        "artifacts/Nul.json",
        "artifacts/LPT1.txt",
        "artifacts/com9",
        "artifacts/trailing-dot.",
        "artifacts/dir./file.json",
        "artifacts/dir /file.json",
        "artifacts/bad*glob.json",
        "artifacts/bad<pipe>.json",
    ];

    for bad in unsafe_rel_paths {
        assert_eq!(
            validate_relative_path(bad, 260).unwrap_err().kind(),
            StagingErrorKind::InvalidRelativePath,
            "validate_relative_path must reject {bad:?}"
        );
        assert_eq!(
            manager
                .resolve_input_path("run_a", bad, false)
                .unwrap_err()
                .kind(),
            StagingErrorKind::InvalidRelativePath,
            "resolve_input_path must reject {bad:?}"
        );
        assert_eq!(
            manager
                .resolve_output_path("run_a", bad, false)
                .unwrap_err()
                .kind(),
            StagingErrorKind::InvalidRelativePath,
            "resolve_output_path must reject {bad:?}"
        );
    }

    // Also verify resolve_confined_path refuses root itself and bad lengths.
    assert_eq!(
        resolve_confined_path(&prepared.output_root, ".", false, 260)
            .unwrap_err()
            .kind(),
        StagingErrorKind::InvalidRelativePath
    );
    assert_eq!(
        resolve_confined_path(&prepared.output_root, &"a".repeat(261), false, 260)
            .unwrap_err()
            .kind(),
        StagingErrorKind::InvalidRelativePath
    );
}

#[cfg(windows)]
#[test]
fn windows_junctions_in_roots_ancestors_and_run_subdirs_are_rejected() {
    let ws = TempWorkspace::new("win_junctions");
    let outside = ws.path().join("outside_secret");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"host-secret").unwrap();

    // 1) app_data_root itself is a junction.
    let junc_root = ws.path().join("junc_app_data");
    win_junction::create_junction(&outside, &junc_root).expect("create junction");
    let err = StagingManager::new(StagingConfig::new(&junc_root)).unwrap_err();
    assert_eq!(err.kind(), StagingErrorKind::PathEscape);

    // 2) An ancestor of app_data_root is a junction.
    let junc_parent = ws.path().join("junc_parent");
    let nested_under_junc = outside.join("nested_app");
    fs::create_dir(&nested_under_junc).unwrap();
    win_junction::create_junction(&outside, &junc_parent).expect("create parent junction");
    let err = StagingManager::new(StagingConfig::new(junc_parent.join("nested_app"))).unwrap_err();
    assert_eq!(err.kind(), StagingErrorKind::PathEscape);

    // 3) Pre-existing UpgradeProof directory is a junction (must not create `runs` through it!).
    let app_for_up = ws.path().join("app_with_up_junc");
    fs::create_dir(&app_for_up).unwrap();
    win_junction::create_junction(&outside, &app_for_up.join("UpgradeProof"))
        .expect("create UpgradeProof junction");
    let err = StagingManager::new(StagingConfig::new(&app_for_up)).unwrap_err();
    assert_eq!(err.kind(), StagingErrorKind::PathEscape);
    assert!(
        !outside.join("runs").exists(),
        "staging tree must never be created through a pre-existing reparse point"
    );

    // 4) Pre-existing runs directory is a junction.
    let app_for_runs = ws.path().join("app_with_runs_junc");
    fs::create_dir(&app_for_runs).unwrap();
    fs::create_dir(app_for_runs.join("UpgradeProof")).unwrap();
    win_junction::create_junction(&outside, &app_for_runs.join("UpgradeProof").join("runs"))
        .expect("create runs junction");
    let err = StagingManager::new(StagingConfig::new(&app_for_runs)).unwrap_err();
    assert_eq!(err.kind(), StagingErrorKind::PathEscape);

    // 5) Junction inside output/ or input/ escapes during resolve_* (both existing and future!).
    let clean_app = ws.path().join("clean_app");
    fs::create_dir(&clean_app).unwrap();
    let manager = StagingManager::new(StagingConfig::new(&clean_app)).expect("init clean manager");
    let prepared = manager.prepare_run("run_junc").expect("prepare run");
    let out_junction = prepared.output_root.join("linked_dir");
    win_junction::create_junction(&outside, &out_junction).expect("create output junction");

    let err_existing = manager
        .resolve_output_path("run_junc", "linked_dir/secret.txt", true)
        .unwrap_err();
    assert_eq!(err_existing.kind(), StagingErrorKind::PathEscape);

    let err_future = manager
        .resolve_output_path("run_junc", "linked_dir/new_file.json", false)
        .unwrap_err();
    assert_eq!(err_future.kind(), StagingErrorKind::PathEscape);

    let in_junction = prepared.input_root.join("linked_in");
    win_junction::create_junction(&outside, &in_junction).expect("create input junction");
    let err_input = manager
        .resolve_input_path("run_junc", "linked_in/secret.txt", true)
        .unwrap_err();
    assert_eq!(err_input.kind(), StagingErrorKind::PathEscape);
}

#[cfg_attr(
    windows,
    ignore = "requires SeCreateSymbolicLinkPrivilege or Windows Developer Mode (ERROR_PRIVILEGE_NOT_HELD)"
)]
#[test]
fn os_symlink_escape_is_detected_and_rejected() {
    let ws = TempWorkspace::new("os_symlink");
    let outside = ws.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let secret = outside.join("secret.txt");
    fs::write(&secret, b"escape").unwrap();

    let app_data = ws.path().join("app_data");
    fs::create_dir(&app_data).unwrap();
    let manager = StagingManager::new(StagingConfig::new(&app_data)).unwrap();
    let prepared = manager.prepare_run("run_sym").unwrap();

    let link_file = prepared.output_root.join("sym.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret, &link_file).expect("create file symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&secret, &link_file).expect("create file symlink");

    let err = manager
        .resolve_output_path("run_sym", "sym.txt", true)
        .unwrap_err();
    assert_eq!(err.kind(), StagingErrorKind::PathEscape);
}

#[test]
fn cleanup_rejects_running_and_unknown_states_and_succeeds_when_quiescent() {
    let ws = TempWorkspace::new("quiescence");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("create manager");

    // 1) NeverStarted permits cleanup (e.g. cancelled prior to Sandbox start).
    let run_never = manager.prepare_run("run_never").expect("prepare run_never");
    let report_never = manager
        .cleanup_run(&run_never)
        .expect("cleanup NeverStarted");
    assert_eq!(
        report_never.quiescence_state,
        GuestQuiescenceState::NeverStarted
    );
    assert!(!run_never.run_root.exists());

    // 2) RunningOrWriting rejects cleanup.
    let mut staged = manager
        .prepare_run("run_active")
        .expect("prepare run_active");
    staged.mark_guest_running().expect("mark running");
    fs::write(staged.output_root.join("guest-result.json"), b"untrusted").unwrap();

    let running_err = manager.cleanup_run(&staged).unwrap_err();
    assert_eq!(running_err.kind(), StagingErrorKind::RunNotQuiescent);
    assert!(staged.run_root.exists());

    let running_id_err = manager
        .cleanup_run_with_state("run_active", GuestQuiescenceState::RunningOrWriting)
        .unwrap_err();
    assert_eq!(running_id_err.kind(), StagingErrorKind::RunNotQuiescent);

    // 3) Unknown rejects cleanup.
    staged.mark_guest_unknown();
    let unknown_err = manager.cleanup_run(&staged).unwrap_err();
    assert_eq!(unknown_err.kind(), StagingErrorKind::RunNotQuiescent);
    assert!(staged.run_root.exists());

    let unknown_id_err = manager
        .cleanup_run_with_state("run_active", GuestQuiescenceState::Unknown)
        .unwrap_err();
    assert_eq!(unknown_id_err.kind(), StagingErrorKind::RunNotQuiescent);

    // Cannot transition back to running from Unknown or StoppedQuiescent.
    assert_eq!(
        staged.mark_guest_running().unwrap_err().kind(),
        StagingErrorKind::RunNotQuiescent
    );

    // 4) StoppedQuiescent permits cleanup and removes files (including read-only staged artifacts).
    let ro_file = staged.input_artifacts_root().join("readonly.bin");
    fs::write(&ro_file, b"bytes").unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();

    staged.mark_guest_stopped_quiescent();
    assert_eq!(
        staged.mark_guest_running().unwrap_err().kind(),
        StagingErrorKind::RunNotQuiescent
    );

    let report = manager
        .cleanup_run(&staged)
        .expect("cleanup succeeds after quiescence");
    assert_eq!(report.run_id, "run_active");
    assert_eq!(
        report.quiescence_state,
        GuestQuiescenceState::StoppedQuiescent
    );
    assert_eq!(report.removed_files, 2);
    assert!(report.removed_dirs >= 5);
    assert_eq!(report.unlinked_reparse_points, 0);
    assert!(!staged.run_root.exists());
}

#[cfg(windows)]
#[test]
fn cleanup_never_follows_guest_created_junction_to_external_directory() {
    let ws = TempWorkspace::new("cleanup_junction");
    let app_data = ws.path().join("app_data");
    let outside = ws.path().join("outside_sensitive");
    fs::create_dir(&app_data).unwrap();
    fs::create_dir(&outside).unwrap();
    let secret = outside.join("user_data.db");
    fs::write(&secret, b"must-not-be-deleted").unwrap();

    // Case A: Default policy unlinks the junction entry itself without touching target contents.
    let manager = StagingManager::new(StagingConfig::new(&app_data)).expect("init manager");
    let mut run1 = manager
        .prepare_run("run_unlink")
        .expect("prepare run_unlink");
    run1.mark_guest_running().unwrap();
    win_junction::create_junction(&outside, &run1.output_root.join("guest_escape"))
        .expect("create guest junction");
    run1.mark_guest_stopped_quiescent();

    let report = manager
        .cleanup_run(&run1)
        .expect("cleanup unlinks junction");
    assert_eq!(report.unlinked_reparse_points, 1);
    assert_eq!(report.reparse_relative_paths, vec!["output/guest_escape"]);
    assert!(!run1.run_root.exists());
    assert_eq!(fs::read(&secret).unwrap(), b"must-not-be-deleted");

    // Case B: FailClosed policy refuses cleanup when any reparse point is inside the run tree.
    let fail_cfg =
        StagingConfig::new(&app_data).with_reparse_cleanup_policy(ReparseCleanupPolicy::FailClosed);
    let fail_manager = StagingManager::new(fail_cfg).expect("init fail-closed manager");
    let mut run2 = fail_manager
        .prepare_run("run_fail_closed")
        .expect("prepare run_fail_closed");
    run2.mark_guest_running().unwrap();
    win_junction::create_junction(&outside, &run2.output_root.join("guest_escape"))
        .expect("create guest junction");
    run2.mark_guest_stopped_quiescent();

    let err = fail_manager.cleanup_run(&run2).unwrap_err();
    assert_eq!(err.kind(), StagingErrorKind::CleanupRefused);
    assert_eq!(fs::read(&secret).unwrap(), b"must-not-be-deleted");

    // Case C: Replacing `output` boundary directory or `run_root` itself with a junction always fails closed.
    let mut run3 = manager.prepare_run("run_tampered_out").unwrap();
    fs::remove_dir(&run3.output_root).unwrap();
    win_junction::create_junction(&outside, &run3.output_root).unwrap();
    run3.mark_guest_stopped_quiescent();
    assert_eq!(
        manager.cleanup_run(&run3).unwrap_err().kind(),
        StagingErrorKind::CleanupRefused
    );
    assert_eq!(fs::read(&secret).unwrap(), b"must-not-be-deleted");

    let mut run4 = manager.prepare_run("run_tampered_root").unwrap();
    remove_tree_ignoring_junctions(&run4.run_root).unwrap();
    win_junction::create_junction(&outside, &run4.run_root).unwrap();
    run4.mark_guest_stopped_quiescent();
    assert_eq!(
        manager.cleanup_run(&run4).unwrap_err().kind(),
        StagingErrorKind::CleanupRefused
    );
    assert_eq!(fs::read(&secret).unwrap(), b"must-not-be-deleted");
}

#[test]
fn cleanup_never_affects_siblings_or_parent_directories() {
    let ws = TempWorkspace::new("cleanup_siblings");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("create manager");

    let target = manager.prepare_run("run_target").expect("prepare target");
    let sibling = manager.prepare_run("run_sibling").expect("prepare sibling");
    let prefix_sibling = manager
        .prepare_run("run_target_2")
        .expect("prepare prefix sibling");

    let sibling_file = sibling.output_root.join("keep.json");
    let prefix_file = prefix_sibling.input_artifacts_root().join("keep.exe");
    fs::write(&sibling_file, b"keep-sibling").unwrap();
    fs::write(&prefix_file, b"keep-prefix").unwrap();

    manager
        .cleanup_run(&target)
        .expect("cleanup only target run");

    assert!(!target.run_root.exists());
    assert!(manager.app_data_root().is_dir());
    assert!(manager.upgrade_proof_root().is_dir());
    assert!(manager.staging_root().is_dir());
    assert_eq!(fs::read(&sibling_file).unwrap(), b"keep-sibling");
    assert_eq!(fs::read(&prefix_file).unwrap(), b"keep-prefix");

    // Parent/traversal or cross-manager PreparedStaging targets must be refused.
    for bad in ["..", ".", "../UpgradeProof", "runs/run_sibling"] {
        assert_eq!(
            manager
                .cleanup_run_with_state(bad, GuestQuiescenceState::StoppedQuiescent)
                .unwrap_err()
                .kind(),
            StagingErrorKind::InvalidRunId
        );
    }

    let ws_other = TempWorkspace::new("other_mgr");
    let other_mgr = StagingManager::new(StagingConfig::new(ws_other.path())).unwrap();
    let other_run = other_mgr.prepare_run("run_sibling").unwrap();
    assert_eq!(
        manager.cleanup_run(&other_run).unwrap_err().kind(),
        StagingErrorKind::CleanupRefused
    );
    assert_eq!(fs::read(&sibling_file).unwrap(), b"keep-sibling");
}

#[test]
fn canonical_root_replacement_or_unexpected_change_fails_closed() {
    let ws = TempWorkspace::new("root_changed");
    let app_a = ws.path().join("app_a");
    let app_b = ws.path().join("app_b");
    fs::create_dir(&app_a).unwrap();
    fs::create_dir(&app_b).unwrap();

    let manager = StagingManager::new(StagingConfig::new(&app_a)).expect("init manager");
    let staged = manager.prepare_run("run_existing").expect("prepare run");

    // 1) Replace `runs` directory with a freshly created different directory at the exact same path.
    let moved_runs = ws.path().join("runs_moved");
    fs::rename(manager.staging_root(), &moved_runs).expect("rename runs");
    fs::create_dir(manager.staging_root()).expect("create replacement runs dir");

    assert_eq!(
        manager.prepare_run("run_after_swap").unwrap_err().kind(),
        StagingErrorKind::RootChanged
    );
    assert_eq!(
        manager
            .resolve_input_path("run_existing", "artifacts/a.exe", false)
            .unwrap_err()
            .kind(),
        StagingErrorKind::RootChanged
    );
    assert_eq!(
        manager.cleanup_run(&staged).unwrap_err().kind(),
        StagingErrorKind::RootChanged
    );

    // 2) Replace `runs` with a regular file -> fails closed.
    fs::remove_dir(manager.staging_root()).unwrap();
    fs::write(manager.staging_root(), b"not-a-dir").unwrap();
    assert_eq!(
        manager.prepare_run("run_file_swap").unwrap_err().kind(),
        StagingErrorKind::RootChanged
    );

    // 3) On Windows, replace `runs` with an NTFS junction -> fails closed.
    #[cfg(windows)]
    {
        fs::remove_file(manager.staging_root()).unwrap();
        win_junction::create_junction(&app_b, manager.staging_root()).unwrap();
        let err = manager.prepare_run("run_junc_swap").unwrap_err();
        assert_eq!(err.kind(), StagingErrorKind::PathEscape);
        assert!(!app_b.join("run_junc_swap").exists());
    }
}

#[test]
fn dropping_staging_handle_or_manager_never_deletes_directories() {
    let ws = TempWorkspace::new("no_drop_cleanup");
    let (run_root, input_root, output_root, artifacts_root, scripts_root) = {
        let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("init manager");
        let prepared = manager.prepare_run("run_persist").expect("prepare run");
        fs::write(prepared.output_root.join("evidence.txt"), b"keep").unwrap();
        (
            prepared.run_root.clone(),
            prepared.input_root.clone(),
            prepared.output_root.clone(),
            prepared.input_artifacts_root(),
            prepared.input_scripts_root(),
        )
    };

    assert!(run_root.is_dir());
    assert!(input_root.is_dir());
    assert!(output_root.is_dir());
    assert!(artifacts_root.is_dir());
    assert!(scripts_root.is_dir());
    assert_eq!(fs::read(output_root.join("evidence.txt")).unwrap(), b"keep");
}
