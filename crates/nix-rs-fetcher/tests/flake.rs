use nix_rs_fetcher::flake::{fetch, parse_url};
use std::{fs, process::Command};

#[test]
fn pinned_git_survives_removal_and_checks_cache_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgSign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    fs::write(repo.join("value"), "one").unwrap();
    git(&["add", "value"]);
    git(&["commit", "-qm", "one"]);
    let rev = git(&["rev-parse", "HEAD"]);
    fs::write(repo.join("value"), "two").unwrap();
    git(&["commit", "-qam", "two"]);
    std::env::set_var("XDG_CACHE_HOME", dir.path().join("cache"));
    let mut attrs = parse_url(&format!("git+file://{}?rev={rev}", repo.display())).unwrap();
    let first = fetch(&attrs, dir.path(), true).unwrap();
    assert_eq!(first.tree.read_file("value").unwrap(), b"one");
    assert!(!first.tree.path_exists(".git").unwrap());
    for input in ["path:../", "git+file:///"] {
        assert!(first.fetch_input(&parse_url(input).unwrap(), true).is_err());
    }
    attrs["narHash"] = first.hash().unwrap().to_sri().into();
    let pinned = fetch(&attrs, dir.path(), true).unwrap();
    fs::remove_dir_all(repo).unwrap();
    assert_eq!(fetch(&attrs, dir.path(), true).unwrap().root, pinned.root);
    fs::write(pinned.root.join("value"), "bad").unwrap();
    assert!(fetch(&attrs, dir.path(), true)
        .err()
        .unwrap()
        .to_string()
        .contains("mismatch"));
}
