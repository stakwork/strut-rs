//! `vendor/baklava` is one commit of its own repository, unchanged.

use std::path::Path;
use std::process::Command;

#[test]
fn baklava_is_the_commit_it_says() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let index = Path::new(env!("CARGO_TARGET_TMPDIR")).join("vendored-index");
    let _ = std::fs::remove_file(&index);
    // Git names a folder by its contents, the same in every repository. An
    // index of our own leaves the real one alone.
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&root)
            .env("GIT_INDEX_FILE", &index)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    git(&["add", "--all", "vendor/baklava"]);
    let tree = git(&["write-tree", "--prefix=vendor/baklava/"]);
    let readme = std::fs::read_to_string(root.join("vendor/README.md")).unwrap();
    assert!(
        readme.contains(&format!("| tree | `{tree}` |")),
        "vendor/baklava was changed: it is {tree} now"
    );
}
