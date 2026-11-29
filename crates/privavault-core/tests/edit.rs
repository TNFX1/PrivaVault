//! Editing vaults: add/remove files, change password, verify, preview, delete originals.
use privavault_core::{create_vault, remove_originals, Error, Job, ScryptParams, Vault};
use std::fs;
use std::path::PathBuf;

const FAST: ScryptParams = ScryptParams { log_n: 14, r: 8, p: 1 };

fn names(v: &Vault) -> Vec<String> {
    v.entries().iter().map(|e| e.path.clone()).collect()
}

fn setup() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let docs = dir.path().join("docs");
    fs::create_dir_all(docs.join("old")).unwrap();
    fs::write(docs.join("a.txt"), b"alpha").unwrap();
    fs::write(docs.join("old/b.txt"), vec![7u8; 200_000]).unwrap();
    let vault = dir.path().join("v.pvault");
    create_vault(&[docs], &vault, &c("pw"), &o(FAST), &Job::none()).unwrap();
    (dir, vault)
}

#[test]
fn add_and_remove_rewrites_in_place() {
    let (dir, path) = setup();
    let extra = dir.path().join("docs.txt"); // same stem as the folder: no clash
    fs::write(&extra, b"new file").unwrap();
    let again = dir.path().join("again");
    fs::create_dir(&again).unwrap();
    fs::write(again.join("docs"), b"name clash with folder").unwrap();

    let mut v = Vault::open(&path, &c("pw"), &Job::none()).unwrap();
    v.rewrite(&path, &c("pw"), &o(FAST), &["docs/old".into()], &[extra, again.join("docs")], &Job::none()).unwrap();
    drop(v);
    let mut v = Vault::open(&path, &c("pw"), &Job::none()).unwrap();
    assert_eq!(names(&v), ["docs", "docs/a.txt", "docs.txt", "docs (2)"]);
    let i = v.entries().iter().find(|e| e.path == "docs (2)").unwrap().index;
    assert_eq!(&*v.read_entry(i, 1 << 20, &Job::none()).unwrap(), b"name clash with folder");
    assert_eq!(v.verify(&Job::none()).unwrap().bytes, 5 + 8 + 22);
}

#[test]
fn change_password_uses_fresh_salt_and_nonce() {
    let (_dir, path) = setup();
    let before = fs::read(&path).unwrap();
    let mut v = Vault::open(&path, &c("pw"), &Job::none()).unwrap();
    v.rewrite(&path, &c("new password"), &o(FAST), &[], &[], &Job::none()).unwrap();
    drop(v);
    let after = fs::read(&path).unwrap();
    assert_ne!(before[16..39], after[16..39], "salt and nonce must change");
    assert!(matches!(Vault::open(&path, &c("pw"), &Job::none()), Err(Error::WrongPassword)));
    let mut v = Vault::open(&path, &c("new password"), &Job::none()).unwrap();
    assert_eq!(names(&v), ["docs", "docs/a.txt", "docs/old", "docs/old/b.txt"]);
    assert_eq!(v.verify(&Job::none()).unwrap().bytes, 200_005);
}

#[test]
fn removing_everything_is_refused_and_keeps_the_vault() {
    let (_dir, path) = setup();
    let before = fs::read(&path).unwrap();
    let mut v = Vault::open(&path, &c("pw"), &Job::none()).unwrap();
    assert!(matches!(
        v.rewrite(&path, &c("pw"), &o(FAST), &["docs".into()], &[], &Job::none()),
        Err(Error::EmptyInput)
    ));
    drop(v);
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn verify_finds_a_damaged_chunk() {
    let (_dir, path) = setup();
    let mut bytes = fs::read(&path).unwrap();
    let n = bytes.len();
    let _ = n;
    bytes[400] ^= 1; // first chunk: file data (v3 keeps the manifest in the last chunk)
    fs::write(&path, &bytes).unwrap();
    // Compressed vaults may hold everything in one chunk, so the damage can surface at open time.
    if let Ok(mut v) = Vault::open(&path, &c("pw"), &Job::none()) {
        assert!(v.verify(&Job::none()).is_err());
    }
}

#[test]
fn preview_has_a_size_limit() {
    let (_dir, path) = setup();
    let mut v = Vault::open(&path, &c("pw"), &Job::none()).unwrap();
    let big = v.entries().iter().find(|e| e.path == "docs/old/b.txt").unwrap().index;
    assert!(v.read_entry(big, 1000, &Job::none()).is_err());
    assert_eq!(v.read_entry(big, 1 << 20, &Job::none()).unwrap().len(), 200_000);
}

#[test]
fn remove_originals_deletes_only_encrypted_files() {
    let dir = tempfile::tempdir().unwrap();
    let docs = dir.path().join("docs");
    fs::create_dir_all(docs.join("sub")).unwrap();
    fs::write(docs.join("a.txt"), b"a").unwrap();
    fs::write(docs.join("sub/b.txt"), b"b").unwrap();
    let vault = dir.path().join("v.pvault");
    let report = create_vault(std::slice::from_ref(&docs), &vault, &c("pw"), &o(FAST), &Job::none()).unwrap();
    fs::write(docs.join("sub/late.txt"), b"added after locking").unwrap(); // not in the vault
    let left = remove_originals(std::slice::from_ref(&docs), &report.encrypted);
    assert!(!docs.join("a.txt").exists() && !docs.join("sub/b.txt").exists());
    assert!(docs.join("sub/late.txt").exists(), "files that aren't in the vault are kept");
    assert!(left.contains(&docs.join("sub")) && left.contains(&docs));
    assert!(vault.exists());
}

fn c(pw: &str) -> privavault_core::Credentials {
    privavault_core::Credentials::password_only(pw)
}

#[allow(dead_code)]
fn o(kdf: privavault_core::ScryptParams) -> privavault_core::LockOptions {
    privavault_core::LockOptions { kdf, ..Default::default() }
}

#[test]
fn v2_vault_rewritten_as_v3() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.txt");
    fs::write(&f, b"old format").unwrap();
    let vault = dir.path().join("v.pvault");
    privavault_core::v2::create(std::slice::from_ref(&f), &vault, "pw", FAST, &Job::none()).unwrap();
    assert_eq!(privavault_core::detect_format(&vault).unwrap(), privavault_core::Format::V2);
    let mut v = Vault::open(&vault, &c("pw"), &Job::none()).unwrap();
    v.rewrite(&vault, &c("pw"), &o(FAST), &[], &[], &Job::none()).unwrap();
    assert_eq!(privavault_core::detect_format(&vault).unwrap(), privavault_core::Format::V3);
    let mut v = Vault::open(&vault, &c("pw"), &Job::none()).unwrap();
    assert_eq!(&*v.read_entry(0, 100, &Job::none()).unwrap(), b"old format");
}

#[test]
fn change_password_adds_keyfile() {
    let (_dir, path) = setup();
    let mut v = Vault::open(&path, &c("pw"), &Job::none()).unwrap();
    let mut with_key = c("pw2");
    with_key.keyfile = Some(zeroize::Zeroizing::new([3u8; 32]));
    v.change_password(&path, &with_key, FAST, &Job::none()).unwrap();
    assert!(privavault_core::slot_info(&path).unwrap().keyfile);
    assert!(matches!(Vault::open(&path, &c("pw2"), &Job::none()), Err(Error::WrongPassword)));
    assert!(Vault::open(&path, &with_key, &Job::none()).unwrap().verify(&Job::none()).is_ok());
}
