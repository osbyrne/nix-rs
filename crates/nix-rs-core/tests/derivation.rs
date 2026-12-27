use nix_rs_core::{
    derivation::{Derivation, HashModulo, Output},
    make_store_path, make_text_path, Hash, StorePath, DEFAULT_STORE_DIR,
};
use std::{fs, path::Path};

// Real Nix 2.35.6 ATerms from nix-instantiate tests/drvs/graph.nix.
fn fixture(suffix: &str) -> (StorePath, Vec<u8>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/drvs");
    let file = fs::read_dir(dir)
        .unwrap()
        .map(Result::unwrap)
        .find(|f| f.file_name().to_str().unwrap().ends_with(suffix))
        .unwrap();
    let path = StorePath::parse(&format!(
        "/nix/store/{}",
        file.file_name().to_str().unwrap()
    ))
    .unwrap();
    (path, fs::read(file.path()).unwrap())
}

#[test]
fn upstream_roundtrip_and_modulo_reproduce_drv_and_output_paths() {
    for suffix in ["multi.drv", "root.drv", "fixed.drv", "structured.drv"] {
        let (path, bytes) = fixture(suffix);
        let drv = Derivation::parse(&bytes).unwrap();
        assert_eq!(drv.serialize(), bytes);
        let refs = drv
            .input_srcs
            .iter()
            .chain(drv.input_drvs.keys())
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            make_text_path(DEFAULT_STORE_DIR, path.name(), &bytes, &refs).unwrap(),
            path
        );
        let hash = drv
            .hash_modulo(true, |input| {
                Derivation::parse(&fixture(input.base_name()).1)
            })
            .unwrap();
        let name = path.name().strip_suffix(".drv").unwrap();
        match hash {
            HashModulo::Regular(h) => {
                for (id, output) in &drv.outputs {
                    let output_name = if id == "out" {
                        name.to_owned()
                    } else {
                        format!("{name}-{id}")
                    };
                    let computed = make_store_path(
                        DEFAULT_STORE_DIR,
                        &format!("output:{id}"),
                        &h,
                        &output_name,
                    )
                    .unwrap();
                    assert_eq!(*output, Output::InputAddressed(computed));
                }
            }
            HashModulo::Fixed(_) => assert_eq!(suffix, "fixed.drv"),
            HashModulo::Deferred => panic!("unexpected deferred hash"),
        }
    }
}

#[test]
fn escapes_bytes_multiple_outputs_and_sorted_environment() {
    let mut drv = Derivation::parse(&fixture("multi.drv").1).unwrap();
    assert_eq!(
        drv.args,
        [
            b"hello\nworld".to_vec(),
            b"a\tb\r".to_vec(),
            b"a\"\\b".to_vec()
        ]
    );
    assert_eq!(drv.outputs.keys().collect::<Vec<_>>(), ["dev", "out"]);
    drv.builder = b"\xff\n\"\\\r\t".to_vec();
    drv.env.insert(b"\x01".to_vec(), vec![0xfe]);
    assert_eq!(Derivation::parse(&drv.serialize()).unwrap(), drv);
    let unsorted = br#"Derive([("out","","","")],[],[],"s","b",["z","a"],[("z","1"),("a","2")])"#;
    let sorted = br#"Derive([("out","","","")],[],[],"s","b",["z","a"],[("a","2"),("z","1")])"#;
    assert_eq!(Derivation::parse(unsorted).unwrap().serialize(), sorted);
}

#[test]
fn fixed_hash_ignores_recipe_and_inputs() {
    let mut drv = Derivation::parse(&fixture("fixed.drv").1).unwrap();
    let Output::Fixed { algo, digest, .. } = &drv.outputs["out"] else {
        panic!()
    };
    assert_eq!(algo.method, "nar");
    assert_eq!(algo.sri(digest), Hash::sha256(b"abc").to_sri());
    let hash = drv.hash_modulo(false, |_| unreachable!()).unwrap();
    drv.builder.clear();
    drv.input_drvs = Derivation::parse(&fixture("root.drv").1)
        .unwrap()
        .input_drvs;
    assert_eq!(drv.hash_modulo(true, |_| unreachable!()).unwrap(), hash);
}

#[test]
fn dynamic_inputs_and_floating_outputs_defer_hashes() {
    for bytes in [
        &br#"DrvWithVersion("xp-dyn-drv",[("out","","","")],[("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a.drv",(["dev"],[("out",["bin"])]))],[],"s","b",[],[])"#[..],
        br#"Derive([("out","","r:sha256","")],[],[],"s","b",[],[])"#,
        br#"Derive([("out","","sha256","impure")],[],[],"s","b",[],[])"#,
    ] {
        let drv = Derivation::parse(bytes).unwrap();
        assert_eq!(drv.serialize(), bytes);
        assert_eq!(drv.hash_modulo(false, |_| unreachable!()).unwrap(), HashModulo::Deferred);
    }
}

#[test]
fn rejects_truncated_malformed_and_trailing_input() {
    let bytes = fixture("multi.drv").1;
    for n in 0..bytes.len() {
        assert!(Derivation::parse(&bytes[..n]).is_err());
    }
    for bad in [
        r#"Derive([],[],[],"s","b",[],[])extra"#,
        r#"Derive([],[],["relative"],"s","b",[],[])"#,
        r#"Derive([],[],[],"s","b",["a",],[])"#,
        r#"Derive([("out","","sha256","abc")],[],[],"s","b",[],[])"#,
        r#"Derive([],[],[],"s","b",["abc\"#,
    ] {
        assert!(Derivation::parse(bad.as_bytes()).is_err());
    }
}

#[test]
fn cycles_are_reported() {
    let root = Derivation::parse(&fixture("root.drv").1).unwrap();
    assert!(root
        .hash_modulo(true, |_| Ok(root.clone()))
        .unwrap_err()
        .contains("cyclic"));
}

#[test]
#[ignore = "requires a populated local Nix store"]
fn local_store_roundtrip() {
    let mut count = 0;
    for entry in fs::read_dir(DEFAULT_STORE_DIR).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "drv") && path.is_file() {
            let bytes = fs::read(&path).unwrap();
            let drv =
                Derivation::parse(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert!(drv.serialize() == bytes, "{}", path.display());
            count += 1;
        }
    }
    assert!(count > 0);
    eprintln!("{count} store derivations roundtripped");
}
