//! Security, asset-staging, manifest-validation, and Windows reparse tests for UP-026.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use upgradeproof_host::{
    compute_sha256_bytes, compute_sha256_streaming, is_reparse_or_symlink, GuestBootstrapAsset,
    GuestBootstrapErrorKind, GuestInputManifest, PreparedStaging, StagedContractSnapshot,
    StagedFileKind, StagedPayloadFile, StagingConfig, StagingManager, WsbGenerator,
    GUEST_BOOTSTRAP_SCRIPT_FILE_NAME, GUEST_BOOTSTRAP_SCRIPT_REL_PATH,
    GUEST_INPUT_MANIFEST_VERSION, GUEST_LOGON_COMMAND, GUEST_MANIFEST_FILE_NAME,
    GUEST_MAX_AGGREGATE_PAYLOAD_BYTES, GUEST_MAX_INDIVIDUAL_FILE_BYTES, GUEST_MAX_PAYLOAD_FILES,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let raw_dir = std::env::temp_dir().join(format!("up026_{label}_{pid}_{nanos}_{seq}"));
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
        // SAFETY: `handle` is open and `buffer` is a valid `REPARSE_DATA_BUFFER`.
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
        // SAFETY: `handle` is locally owned.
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
fn bootstrap_asset_stages_bundled_script_safely_and_never_overwrites() {
    let ws = TempWorkspace::new("stage_script");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("init manager");
    let staged = manager.prepare_run("run_stage_ok").expect("prepare run");

    let script_path = GuestBootstrapAsset::stage(&manager, &staged).expect("stage bootstrap");
    assert_eq!(
        script_path,
        staged
            .input_scripts_root()
            .join(GUEST_BOOTSTRAP_SCRIPT_FILE_NAME)
    );
    assert!(script_path.starts_with(staged.input_scripts_root()));
    assert!(staged.output_root.read_dir().unwrap().next().is_none());

    let disk_bytes = fs::read(&script_path).expect("read staged script");
    assert_eq!(disk_bytes, GuestBootstrapAsset::bundled_script_bytes());
    assert_eq!(
        compute_sha256_bytes(&disk_bytes),
        GuestBootstrapAsset::bundled_script_sha256()
    );
    assert!(
        GUEST_LOGON_COMMAND.contains(r"C:\UpgradeProof\Input\scripts\Start-UpgradeProofGuest.ps1")
    );

    // Second stage call must fail closed without overwriting the existing script.
    let second_err = GuestBootstrapAsset::stage(&manager, &staged)
        .expect_err("must never overwrite existing bootstrap script");
    assert_eq!(second_err.kind(), GuestBootstrapErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(&script_path).unwrap(),
        GuestBootstrapAsset::bundled_script_bytes()
    );

    // Pre-existing read-only or directory entry at script destination must also fail closed.
    let staged_ro = manager.prepare_run("run_stage_ro").expect("prepare ro");
    let ro_dest = staged_ro
        .input_scripts_root()
        .join(GUEST_BOOTSTRAP_SCRIPT_FILE_NAME);
    fs::write(&ro_dest, b"# custom").unwrap();
    let mut perms = fs::metadata(&ro_dest).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_dest, perms).unwrap();
    assert_eq!(
        GuestBootstrapAsset::stage(&manager, &staged_ro)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&ro_dest).unwrap(), b"# custom");

    let staged_dir = manager.prepare_run("run_stage_dir").expect("prepare dir");
    let dir_dest = staged_dir
        .input_scripts_root()
        .join(GUEST_BOOTSTRAP_SCRIPT_FILE_NAME);
    fs::create_dir(&dir_dest).unwrap();
    assert_eq!(
        GuestBootstrapAsset::stage(&manager, &staged_dir)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::AlreadyExists
    );
}

#[test]
fn bootstrap_asset_rejects_foreign_tampered_lifecycle_and_non_empty_output() {
    let ws_a = TempWorkspace::new("stage_a");
    let ws_b = TempWorkspace::new("stage_b");
    let mgr_a = StagingManager::new(StagingConfig::new(ws_a.path())).expect("mgr_a");
    let mgr_b = StagingManager::new(StagingConfig::new(ws_b.path())).expect("mgr_b");

    let staged_a = mgr_a.prepare_run("run_shared").expect("staged_a");
    let staged_b = mgr_b.prepare_run("run_shared").expect("staged_b");

    assert_eq!(
        GuestBootstrapAsset::stage(&mgr_a, &staged_b)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::OwnershipMismatch
    );

    let swapped = clone_with_paths(
        &staged_a,
        &staged_a.run_id,
        staged_a.run_root.clone(),
        staged_a.output_root.clone(),
        staged_a.input_root.clone(),
    );
    assert_eq!(
        GuestBootstrapAsset::stage(&mgr_a, &swapped)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::OwnershipMismatch
    );

    let bad_id = clone_with_paths(
        &staged_a,
        "../bad",
        staged_a.run_root.clone(),
        staged_a.input_root.clone(),
        staged_a.output_root.clone(),
    );
    assert_eq!(
        GuestBootstrapAsset::stage(&mgr_a, &bad_id)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::InvalidRunId
    );

    #[cfg(windows)]
    {
        let verbatim = clone_with_paths(
            &staged_a,
            &staged_a.run_id,
            staged_a.run_root.clone(),
            PathBuf::from(format!(r"\\?\{}", staged_a.input_root.display())),
            staged_a.output_root.clone(),
        );
        assert_eq!(
            GuestBootstrapAsset::stage(&mgr_a, &verbatim)
                .unwrap_err()
                .kind(),
            GuestBootstrapErrorKind::PathEscape
        );
    }

    // Non-NeverStarted lifecycle states must fail closed.
    let mut running = staged_a.clone();
    running.mark_guest_running().unwrap();
    assert_eq!(
        GuestBootstrapAsset::stage(&mgr_a, &running)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::InvalidLifecycleState
    );

    let mut unknown = staged_a.clone();
    unknown.mark_guest_unknown();
    assert_eq!(
        GuestBootstrapAsset::stage(&mgr_a, &unknown)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::InvalidLifecycleState
    );

    let mut stopped = staged_a.clone();
    stopped.mark_guest_stopped_quiescent();
    assert_eq!(
        GuestBootstrapAsset::stage(&mgr_a, &stopped)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::InvalidLifecycleState
    );

    // Non-empty output directory must fail closed.
    let staged_out = mgr_a.prepare_run("run_nonempty_out").expect("prepare");
    fs::write(staged_out.output_root.join("stray.txt"), b"x").unwrap();
    assert_eq!(
        GuestBootstrapAsset::stage(&mgr_a, &staged_out)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::NonEmptyOutput
    );
}

#[cfg(windows)]
#[test]
fn bootstrap_asset_and_manifest_reject_windows_junctions() {
    let ws = TempWorkspace::new("win_junc_guest");
    let outside = ws.path().join("outside");
    let app_data = ws.path().join("app_data");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(&app_data).unwrap();
    let sentinel = outside.join("outside.txt");
    fs::write(&sentinel, b"untouched").unwrap();

    let manager = StagingManager::new(StagingConfig::new(&app_data)).expect("init");

    // 1) Junction replacing input/scripts directory.
    let run_scripts_j = manager.prepare_run("run_scripts_j").unwrap();
    fs::remove_dir(run_scripts_j.input_scripts_root()).unwrap();
    win_junction::create_junction(&outside, &run_scripts_j.input_scripts_root()).unwrap();
    assert_eq!(
        GuestBootstrapAsset::stage(&manager, &run_scripts_j)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::PathEscape
    );
    assert!(!outside.join(GUEST_BOOTSTRAP_SCRIPT_FILE_NAME).exists());

    // 2) Junction at destination Start-UpgradeProofGuest.ps1.
    let run_dest_j = manager.prepare_run("run_dest_j").unwrap();
    let dest_script = run_dest_j
        .input_scripts_root()
        .join(GUEST_BOOTSTRAP_SCRIPT_FILE_NAME);
    win_junction::create_junction(&outside, &dest_script).unwrap();
    assert_eq!(
        GuestBootstrapAsset::stage(&manager, &run_dest_j)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::PathEscape
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");

    // 3) Junction inside input/artifacts listed in manifest.
    let run_payload_j = manager.prepare_run("run_payload_j").unwrap();
    let contract_bytes = br#"{"schema_version":1}"#;
    fs::write(
        run_payload_j.input_root.join("contract.snapshot.json"),
        contract_bytes,
    )
    .unwrap();
    let link_dir = run_payload_j.input_artifacts_root().join("linked");
    win_junction::create_junction(&outside, &link_dir).unwrap();
    let manifest = GuestInputManifest::new(
        "run_payload_j",
        StagedContractSnapshot::new(
            contract_bytes.len() as u64,
            compute_sha256_bytes(contract_bytes),
        )
        .unwrap(),
        vec![StagedPayloadFile::new(
            "artifacts/linked/outside.txt",
            StagedFileKind::Other,
            9,
            compute_sha256_bytes(b"untouched"),
        )
        .unwrap()],
    )
    .unwrap();
    assert_eq!(
        manifest
            .write_to_staging(&manager, &run_payload_j)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::PathEscape
    );
}

#[test]
fn manifest_validation_determinism_limits_and_staging_verification() {
    let contract_sha = "A".repeat(64);
    let snap = StagedContractSnapshot::new(4096, &contract_sha).expect("uppercase hex normalized");
    assert_eq!(snap.path(), "contract.snapshot.json");
    assert_eq!(snap.sha256(), "a".repeat(64));

    // Reject 0-byte contract snapshot and malformed digests.
    assert_eq!(
        StagedContractSnapshot::new(0, "a".repeat(64))
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::InvalidManifest
    );
    assert_eq!(
        StagedContractSnapshot::new(10, format!("sha256:{}", "a".repeat(64)))
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::InvalidManifest
    );

    // Reject unsafe paths, reserved names, self-listing, script-listing, duplicate/case-colliding.
    for bad_path in [
        "",
        "/abs.exe",
        r"C:\abs.exe",
        r"\\server\share\a.exe",
        "artifacts/../escape.exe",
        "artifacts/a.exe:Zone.Identifier",
        "artifacts/CON.txt",
        "artifacts/trailing.",
        "artifacts/trailing ",
    ] {
        assert_eq!(
            StagedPayloadFile::new(bad_path, StagedFileKind::Other, 1, "b".repeat(64))
                .unwrap_err()
                .kind(),
            GuestBootstrapErrorKind::InvalidPath,
            "must reject unsafe path {bad_path:?}"
        );
    }

    assert_eq!(
        StagedPayloadFile::new("manifest.json", StagedFileKind::Other, 1, "b".repeat(64))
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::InvalidManifest
    );
    assert_eq!(
        StagedPayloadFile::new(
            r"Scripts\start-upgradeproofguest.ps1",
            StagedFileKind::Script,
            1,
            "b".repeat(64),
        )
        .unwrap_err()
        .kind(),
        GuestBootstrapErrorKind::InvalidManifest
    );
    assert_eq!(
        StagedPayloadFile::new(
            "contract.snapshot.json",
            StagedFileKind::Other,
            1,
            "b".repeat(64),
        )
        .unwrap_err()
        .kind(),
        GuestBootstrapErrorKind::DuplicatePath
    );

    // Case-colliding duplicates across files[] must be rejected.
    let f1 = StagedPayloadFile::new(
        r"artifacts\Setup.exe",
        StagedFileKind::Installer,
        10,
        "b".repeat(64),
    )
    .unwrap();
    let f2 = StagedPayloadFile::new(
        "artifacts/setup.exe",
        StagedFileKind::Installer,
        10,
        "b".repeat(64),
    )
    .unwrap();
    assert_eq!(
        GuestInputManifest::new("run_dup", snap.clone(), vec![f1, f2])
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::DuplicatePath
    );

    // Exceeding 512 files or 4 GiB file or 8 GiB aggregate must fail with ResourceLimitExceeded.
    assert_eq!(
        StagedPayloadFile::new(
            "artifacts/huge.bin",
            StagedFileKind::Installer,
            GUEST_MAX_INDIVIDUAL_FILE_BYTES + 1,
            "b".repeat(64),
        )
        .unwrap_err()
        .kind(),
        GuestBootstrapErrorKind::ResourceLimitExceeded
    );

    let big_a = StagedPayloadFile::new(
        "artifacts/big1.bin",
        StagedFileKind::Installer,
        3_000_000_000,
        "b".repeat(64),
    )
    .unwrap();
    let big_b = StagedPayloadFile::new(
        "artifacts/big2.bin",
        StagedFileKind::Installer,
        3_000_000_000,
        "b".repeat(64),
    )
    .unwrap();
    let big_c = StagedPayloadFile::new(
        "artifacts/big3.bin",
        StagedFileKind::Installer,
        3_000_000_000,
        "b".repeat(64),
    )
    .unwrap();
    const {
        assert!(3_000_000_000_u64 * 3 > GUEST_MAX_AGGREGATE_PAYLOAD_BYTES);
    }
    assert_eq!(
        GuestInputManifest::new("run_over_8g", snap.clone(), vec![big_a, big_b, big_c])
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::ResourceLimitExceeded
    );

    let too_many: Vec<StagedPayloadFile> = (0..=GUEST_MAX_PAYLOAD_FILES)
        .map(|i| {
            StagedPayloadFile::new(
                format!("artifacts/f_{i}.bin"),
                StagedFileKind::Other,
                0,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )
            .unwrap()
        })
        .collect();
    assert_eq!(
        GuestInputManifest::new("run_over_512", snap.clone(), too_many)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::ResourceLimitExceeded
    );

    // Deterministic output regardless of input Vec order.
    let fa = StagedPayloadFile::new(
        "scripts/install.ps1",
        StagedFileKind::Script,
        5,
        "c".repeat(64),
    )
    .unwrap();
    let fb = StagedPayloadFile::new(
        "artifacts/app.exe",
        StagedFileKind::Installer,
        7,
        "d".repeat(64),
    )
    .unwrap();
    let m1 = GuestInputManifest::new("run_det", snap.clone(), vec![fa.clone(), fb.clone()])
        .unwrap()
        .to_canonical_json()
        .unwrap();
    let m2 = GuestInputManifest::new("run_det", snap, vec![fb, fa])
        .unwrap()
        .to_canonical_json()
        .unwrap();
    assert_eq!(m1, m2);
    assert!(m1.contains("\"manifest_version\": 1"));
    assert_eq!(GUEST_INPUT_MANIFEST_VERSION, 1);

    // End-to-end staging write_to_staging verification (mismatch detection + success + no-overwrite).
    let ws = TempWorkspace::new("manifest_stage");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("init");
    let staged = manager.prepare_run("run_manifest_write").expect("prepare");
    let contract_bytes = br#"{"schema_version":1,"project":{"id":"demo"}}"#;
    let payload_bytes = b"payload-binary-content";

    fs::write(
        staged.input_root.join("contract.snapshot.json"),
        contract_bytes,
    )
    .unwrap();
    fs::write(
        staged.input_artifacts_root().join("demo.exe"),
        payload_bytes,
    )
    .unwrap();

    let bad_hash_manifest = GuestInputManifest::new(
        "run_manifest_write",
        StagedContractSnapshot::new(
            contract_bytes.len() as u64,
            compute_sha256_bytes(contract_bytes),
        )
        .unwrap(),
        vec![StagedPayloadFile::new(
            "artifacts/demo.exe",
            StagedFileKind::Installer,
            payload_bytes.len() as u64,
            "f".repeat(64),
        )
        .unwrap()],
    )
    .unwrap();
    assert_eq!(
        bad_hash_manifest
            .write_to_staging(&manager, &staged)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::HashMismatch
    );
    assert!(!staged.input_root.join(GUEST_MANIFEST_FILE_NAME).exists());

    let (stream_len, stream_sha) =
        compute_sha256_streaming(Cursor::new(payload_bytes)).expect("stream");
    let good_manifest = GuestInputManifest::new(
        "run_manifest_write",
        StagedContractSnapshot::new(
            contract_bytes.len() as u64,
            compute_sha256_bytes(contract_bytes),
        )
        .unwrap(),
        vec![StagedPayloadFile::new(
            "artifacts/demo.exe",
            StagedFileKind::Installer,
            stream_len,
            stream_sha,
        )
        .unwrap()],
    )
    .unwrap();

    let manifest_path = good_manifest
        .write_to_staging(&manager, &staged)
        .expect("write valid manifest");
    assert_eq!(
        manifest_path,
        staged.input_root.join(GUEST_MANIFEST_FILE_NAME)
    );
    assert_eq!(
        good_manifest
            .write_to_staging(&manager, &staged)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::AlreadyExists
    );
}

#[test]
fn guest_module_preserves_zero_deps_and_never_executes_processes_or_network() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        !cargo_toml.contains("[dependencies]"),
        "upgradeproof-host must preserve zero runtime dependencies"
    );

    for rel in ["src/guest.rs", "src/fs_atomic.rs"] {
        let src = fs::read_to_string(manifest_dir.join(rel)).expect("read module");
        let prod_src = src.split("#[cfg(test)]").next().unwrap_or(&src);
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
                "{rel} production code must not reference {forbidden}"
            );
        }
    }
}

#[cfg(windows)]
#[test]
fn staged_powershell_bootstrap_verifies_rust_staged_inputs_without_sandbox() {
    let ws = TempWorkspace::new("rust_ps_e2e");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("init");
    let staged = manager.prepare_run("run_rust_ps_01").expect("prepare");

    let contract_bytes = br#"{"schema_version":1,"steps":{"upgrade":{"executable":"powershell.exe","args":["-Command","exit 99"]}}}"#;
    let installer_bytes = b"MZ-not-executed-installer-bytes";
    let helper_script = b"throw 'must never execute during UP-026'\n";

    fs::write(
        staged.input_root.join("contract.snapshot.json"),
        contract_bytes,
    )
    .unwrap();
    fs::write(
        staged.input_artifacts_root().join("app-1.0.0.exe"),
        installer_bytes,
    )
    .unwrap();
    fs::write(
        staged.input_scripts_root().join("install-previous.ps1"),
        helper_script,
    )
    .unwrap();

    let staged_bootstrap = GuestBootstrapAsset::stage(&manager, &staged).expect("stage script");
    assert_eq!(
        staged_bootstrap,
        staged
            .input_root
            .join(GUEST_BOOTSTRAP_SCRIPT_REL_PATH.replace('/', r"\"))
    );

    let manifest = GuestInputManifest::new(
        "run_rust_ps_01",
        StagedContractSnapshot::new(
            contract_bytes.len() as u64,
            compute_sha256_bytes(contract_bytes),
        )
        .unwrap(),
        vec![
            StagedPayloadFile::new(
                "artifacts/app-1.0.0.exe",
                StagedFileKind::Installer,
                installer_bytes.len() as u64,
                compute_sha256_bytes(installer_bytes),
            )
            .unwrap(),
            StagedPayloadFile::new(
                "scripts/install-previous.ps1",
                StagedFileKind::Script,
                helper_script.len() as u64,
                compute_sha256_bytes(helper_script),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    manifest
        .write_to_staging(&manager, &staged)
        .expect("write manifest");
    WsbGenerator::write(&manager, &staged).expect("write sandbox.wsb");

    // Invoke the staged script's verification function directly with injected temp roots.
    // Never launches WindowsSandbox.exe and never runs staged installers or helper scripts.
    let ps_cmd = format!(
        "& {{ . '{}'; exit (Invoke-UpgradeProofGuestBootstrap -InputRoot '{}' -OutputRoot '{}') }}",
        staged_bootstrap.display().to_string().replace('\'', "''"),
        staged.input_root.display().to_string().replace('\'', "''"),
        staged.output_root.display().to_string().replace('\'', "''"),
    );

    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps_cmd,
        ])
        .output()
        .expect("run Windows PowerShell 5.1");
    assert_eq!(
        output.status.code(),
        Some(0),
        "bootstrap verification failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let result_bytes = fs::read(staged.output_root.join("guest-result.json")).expect("read result");
    assert!(
        !result_bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
        "guest-result.json must not have UTF-8 BOM"
    );
    let result_text = String::from_utf8(result_bytes).expect("valid UTF-8");
    assert!(result_text.contains(r#""bootstrap_status": "READY""#));
    assert!(result_text.contains(r#""run_id": "run_rust_ps_01""#));
    assert!(result_text.contains(r#""verified_file_count": 3"#));
    assert!(result_text.contains(r#""error_code": null"#));
}

#[cfg(windows)]
#[test]
fn staged_powershell_bootstrap_rejects_ntfs_case_colliding_entries_when_supported() {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_POSIX_SEMANTICS: u32 = 0x0100_0000;

    let ws = TempWorkspace::new("rust_ps_case");
    let manager = StagingManager::new(StagingConfig::new(ws.path())).expect("init");
    let staged = manager.prepare_run("run_case_01").expect("prepare");

    let Ok(enable_out) = std::process::Command::new("fsutil.exe")
        .args([
            "file",
            "setCaseSensitiveInfo",
            &staged.input_artifacts_root().to_string_lossy(),
            "enable",
        ])
        .output()
    else {
        return;
    };
    let Ok(query_out) = std::process::Command::new("fsutil.exe")
        .args([
            "file",
            "queryCaseSensitiveInfo",
            &staged.input_artifacts_root().to_string_lossy(),
        ])
        .output()
    else {
        return;
    };
    if !enable_out.status.success()
        || !String::from_utf8_lossy(&query_out.stdout).contains("enabled")
    {
        return;
    }

    let contract_bytes = br#"{"schema_version":1}"#;
    let payload_bytes = b"payload-one";
    fs::write(
        staged.input_root.join("contract.snapshot.json"),
        contract_bytes,
    )
    .unwrap();
    let mut first = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_POSIX_SEMANTICS)
        .open(staged.input_artifacts_root().join("app.exe"))
        .expect("create lowercase posix entry");
    first.write_all(payload_bytes).unwrap();
    drop(first);

    let manifest = GuestInputManifest::new(
        "run_case_01",
        StagedContractSnapshot::new(
            contract_bytes.len() as u64,
            compute_sha256_bytes(contract_bytes),
        )
        .unwrap(),
        vec![StagedPayloadFile::new(
            "artifacts/app.exe",
            StagedFileKind::Installer,
            payload_bytes.len() as u64,
            compute_sha256_bytes(payload_bytes),
        )
        .unwrap()],
    )
    .unwrap();
    manifest
        .write_to_staging(&manager, &staged)
        .expect("write manifest");

    // Create case-colliding sibling entry using POSIX semantics after manifest write.
    let mut dup = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_POSIX_SEMANTICS)
        .open(staged.input_artifacts_root().join("APP.EXE"))
        .expect("create case-colliding entry");
    dup.write_all(b"colliding").unwrap();
    drop(dup);

    let staged_bootstrap = GuestBootstrapAsset::stage(&manager, &staged).expect("stage script");
    let ps_cmd = format!(
        "& {{ . '{}'; exit (Invoke-UpgradeProofGuestBootstrap -InputRoot '{}' -OutputRoot '{}') }}",
        staged_bootstrap.display().to_string().replace('\'', "''"),
        staged.input_root.display().to_string().replace('\'', "''"),
        staged.output_root.display().to_string().replace('\'', "''"),
    );

    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps_cmd,
        ])
        .output()
        .expect("run powershell");
    assert_eq!(output.status.code(), Some(2));
    let result_text =
        fs::read_to_string(staged.output_root.join("guest-result.json")).expect("read result");
    assert!(result_text.contains(r#""error_code": "DUPLICATE_PATH""#));
}

#[cfg_attr(
    windows,
    ignore = "requires SeCreateSymbolicLinkPrivilege or Windows Developer Mode (ERROR_PRIVILEGE_NOT_HELD)"
)]
#[test]
fn os_symlink_at_script_and_manifest_destination_is_rejected() {
    let ws = TempWorkspace::new("os_symlink_guest");
    let outside = ws.path().join("outside");
    let app_data = ws.path().join("app_data");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(&app_data).unwrap();
    let victim = outside.join("victim.ps1");
    fs::write(&victim, b"# untouched").unwrap();

    let manager = StagingManager::new(StagingConfig::new(&app_data)).unwrap();
    let staged = manager.prepare_run("run_sym_dest").unwrap();
    let script_dest = staged
        .input_scripts_root()
        .join(GUEST_BOOTSTRAP_SCRIPT_FILE_NAME);

    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, &script_dest).expect("symlink file");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&victim, &script_dest).expect("symlink file");

    assert_eq!(
        GuestBootstrapAsset::stage(&manager, &staged)
            .unwrap_err()
            .kind(),
        GuestBootstrapErrorKind::PathEscape
    );
    assert_eq!(fs::read(&victim).unwrap(), b"# untouched");
}
