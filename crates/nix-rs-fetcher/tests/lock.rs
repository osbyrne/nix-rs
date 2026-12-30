#![forbid(unsafe_code)]
use nix_rs_fetcher::lock::LockFile;
use serde_json::{json, Value};

fn graph() -> Value {
    let source = json!({"type":"github","owner":"NixOS","repo":"nixpkgs"});
    let mut locked = source.clone();
    locked["lastModified"] = json!(1794480318);
    locked["rev"] = json!("021d8526504250669958da921b6744da60bdf6b1");
    locked["narHash"] = json!("sha256-lFrtIzHVQhP9tKp3MN3PlmKuWyZVdMVbV+StbJ5WHOc=");
    json!({"version":7, "root":"r", "nodes":{
        "r":{"inputs":{"nixpkgs":"pkgs", "lib":"lib", "alias":["lib","packages"],"other":["alias"]}},
        "pkgs":{"locked":locked,"original":source},
        "lib":{"locked":{"type":"path","path":"./lib"},"original":{"type":"path","path":"./lib"},
               "parent":[],"inputs":{"packages":["nixpkgs"],"self":[]}}
    }})
}

#[test]
fn follows_are_root_relative_and_keep_their_serialized_form() {
    let lock: LockFile = graph().to_string().parse().unwrap();
    let root = lock.root_id();
    let pkgs = lock.node_id("pkgs").unwrap();
    assert_eq!(lock.node_name(pkgs), "pkgs");
    assert_eq!(lock.node_ids().count(), 3);
    assert_eq!(lock.node("pkgs").unwrap()["locked"]["type"], "github");
    assert_eq!(lock.inputs(root).get("alias"), Some(&pkgs));
    assert_eq!(
        lock.raw_input(root, "alias"),
        Some(json!(["lib", "packages"]))
    );
    assert_eq!(
        lock.input_names(root).get("other").map(String::as_str),
        Some("pkgs")
    );
    assert_eq!(lock.resolve_id(&["other"]), Some(pkgs));
    assert_eq!(lock.resolve(&["other"]), Some("pkgs"));
    assert_eq!(lock.resolve(&["lib", "self", "alias"]), Some("pkgs"));
    assert_eq!(lock.resolve(&["missing"]), None);
    assert!(lock.deduplication_hints().is_empty());
    let canonical = lock.to_json();
    assert_eq!(
        canonical["nodes"]["root"]["inputs"]["alias"],
        json!(["lib", "packages"])
    );
    assert_eq!(canonical["nodes"]["lib"]["parent"], json!([]));
    assert_eq!(canonical["nodes"]["nixpkgs"], graph()["nodes"]["pkgs"]);
    assert_eq!(
        LockFile::parse(canonical.clone()).unwrap().to_json(),
        canonical
    );
}

#[test]
fn hints_distinguish_separate_nodes_from_multiple_edges_to_one_node() {
    let mut doc = graph();
    doc["nodes"]["lib"]["inputs"]["nixpkgs"] = json!("pkgs");
    assert!(LockFile::parse(doc.clone())
        .unwrap()
        .deduplication_hints()
        .is_empty());
    doc["nodes"]["dup"] = doc["nodes"]["pkgs"].clone();
    doc["nodes"]["lib"]["inputs"]["nixpkgs"] = json!("dup");
    let lock = LockFile::parse(doc).unwrap();
    let hints = lock.deduplication_hints();
    assert_eq!(hints.len(), 1);
    assert!(hints[0].contains(r#"inputs.lib.inputs.nixpkgs.follows = "nixpkgs";"#));
    assert_eq!(
        lock.to_json()["nodes"]["root"]["inputs"]["nixpkgs"],
        "nixpkgs_2"
    );
}

#[test]
fn invalid_structures_and_dangling_or_cyclic_edges_are_rejected() {
    for (field, bad) in [
        ("/version", json!(6)),
        ("/root", json!("absent")),
        ("/nodes/lib/locked", Value::Null),
        ("/nodes/lib/original", json!({})),
        ("/nodes/lib/parent", json!(["absent"])),
        ("/nodes/lib/inputs", json!(false)),
        ("/nodes/lib/inputs/packages", json!(["lib", 42])),
        ("/nodes/lib/inputs/packages", json!(["lib", "absent"])),
        ("/nodes/lib/inputs/packages", json!(["other"])),
        ("/nodes/lib/inputs/packages", json!("r")),
        ("/nodes/lib/inputs/packages", json!("lib")),
        ("/nodes/lib/inputs/packages", json!("unknown")),
        ("/nodes/pkgs/locked/rev", json!(23)),
        ("/nodes/pkgs/locked/rev", json!("not-a-revision")),
        ("/nodes/pkgs/locked/narHash", json!("sha256-YWJj")),
    ] {
        let mut doc = graph();
        *doc.pointer_mut(field).unwrap() = bad.clone();
        assert!(LockFile::parse(doc).is_err(), "{field} = {bad}");
    }
}

#[test]
fn long_alias_chains_do_not_recurse() {
    let mut doc = graph();
    for i in 0..10000 {
        doc["nodes"]["r"]["inputs"][format!("alias{i}")] = json!([format!("alias{}", i + 1)]);
    }
    doc["nodes"]["r"]["inputs"]["alias10000"] = json!("pkgs");
    assert_eq!(
        LockFile::parse(doc).unwrap().resolve(&["alias0"]),
        Some("pkgs")
    );
}

#[test]
fn detects_nixpkgs_channel_tarballs_under_other_input_names() {
    let mut doc = graph();
    doc["nodes"]["r"]["inputs"]["stable"] = json!("stable");
    let source =
        json!({"type":"tarball","url":"https://channels.nixos.org/nixos-26.11/nixexprs.tar.zst"});
    doc["nodes"]["stable"] = json!({"original":source,"locked":source});
    doc["nodes"]["stable"]["locked"]["narHash"] = doc["nodes"]["pkgs"]["locked"]["narHash"].clone();
    assert_eq!(LockFile::parse(doc).unwrap().deduplication_hints().len(), 1);
}

#[test]
fn validates_mercurial_revision() {
    let mut doc = graph();
    doc["nodes"]["pkgs"]["locked"] = json!({
        "type":"mercurial",
        "url":"https://example.com/repo",
        "rev":"a".repeat(40)
    });
    assert!(LockFile::parse(doc.clone()).is_ok());
    doc["nodes"]["pkgs"]["locked"]["rev"] = json!("not-a-revision");
    assert!(LockFile::parse(doc).is_err());
}
