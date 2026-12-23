//! The file that holds the runner's keys.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use sr_trust::RunnerKeys;

#[test]
fn it_is_made_once_and_kept_private() {
    let dir = std::env::temp_dir().join(format!("sr-trust-keys-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("keys.json");

    let made = RunnerKeys::load_or_create(&path).unwrap();
    let read = RunnerKeys::load_or_create(&path).unwrap();
    assert_eq!(made.sign_key(), read.sign_key());
    assert_eq!(made.seal_key(), read.seal_key());
    assert_eq!(made.package_key("cln"), read.package_key("cln"));
    assert_ne!(made.package_key("cln"), made.package_key("aws"));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(
        format!("{made:?}"),
        "RunnerKeys { sign: [key], seal: [key], packages: [key] }"
    );

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(RunnerKeys::load_or_create(&path).is_err());

    // A broken file is an error, never a reason to make new keys over it.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, "{}").unwrap();
    assert!(RunnerKeys::load_or_create(&path).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "{}");
    fs::remove_dir_all(&dir).unwrap();
}
