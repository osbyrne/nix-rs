#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use nix_rs_core::{
    derivation::{
        aterm, ContentAlgorithm, ContentIngestionMethod, Derivation, HashModulo, HashModuloCache,
        Input, Output, OutputSet,
    },
    make_store_path, make_text_path, Hash, HashAlgorithm, StorePath, DEFAULT_STORE_DIR,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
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

        let mut streamed = Vec::new();
        aterm::encode_into(&drv, &mut streamed).unwrap();
        assert_eq!(streamed, bytes);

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
                    assert_eq!(*output, Output::InputAddressed(computed.clone()));
                    assert_eq!(output.fixed_path(), Some(&computed));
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
    let Output::Fixed(fixed) = &drv.outputs["out"] else {
        panic!()
    };
    assert_eq!(fixed.algo.method, ContentIngestionMethod::Nar);
    assert_eq!(fixed.algo.algorithm, HashAlgorithm::Sha256);
    assert_eq!(fixed.algo.sri(&fixed.digest), Hash::sha256(b"abc").to_sri());
    assert_eq!(drv.outputs["out"].fixed_path(), Some(&fixed.path));
    assert_eq!(Output::Deferred.fixed_path(), None);
    assert_eq!(
        Output::Floating(ContentAlgorithm::new(
            ContentIngestionMethod::Nar,
            HashAlgorithm::Sha256
        ))
        .fixed_path(),
        None
    );
    assert_eq!(
        Output::Impure(ContentAlgorithm::new(
            ContentIngestionMethod::Flat,
            HashAlgorithm::Sha256
        ))
        .fixed_path(),
        None
    );

    let hash = drv.hash_modulo(false, |_| unreachable!()).unwrap();
    drv.builder.clear();
    drv.input_drvs = Derivation::parse(&fixture("root.drv").1)
        .unwrap()
        .input_drvs;
    assert_eq!(drv.hash_modulo(true, |_| unreachable!()).unwrap(), hash);
}

#[test]
fn dynamic_inputs_emit_uniform_2_tuples_and_defer_hashes() {
    for bytes in [
        &br#"DrvWithVersion("xp-dyn-drv",[("out","","","")],[("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a.drv",(["dev"],[("out",(["bin"],[]))])),("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-b.drv",(["out"],[]))],[],"s","b",[],[])"#[..],
        br#"Derive([("out","","r:sha256","")],[],[],"s","b",[],[])"#,
        br#"Derive([("out","","sha256","impure")],[],[],"s","b",[],[])"#,
    ] {
        let drv = Derivation::parse(bytes).unwrap();
        assert_eq!(drv.serialize(), bytes);
        assert_eq!(
            drv.hash_modulo(false, |_| unreachable!()).unwrap(),
            HashModulo::Deferred
        );
    }

    // Construct programmatically with one dynamic input and one plain `["out"]` input:
    // both entries must serialize as uniform 2-tuples `(outputs, dynamic_outputs)`.
    let mut drv = Derivation::parse(br#"Derive([("out","","","")],[],[],"s","b",[],[])"#).unwrap();
    let a = StorePath::parse("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a.drv").unwrap();
    let b = StorePath::parse("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-b.drv").unwrap();
    drv.input_drvs.insert(
        a,
        Input {
            outputs: OutputSet::single("dev"),
            dynamic_outputs: Some(Box::new(BTreeMap::from([(
                "out".into(),
                Input::single("bin"),
            )]))),
        },
    );
    drv.input_drvs.insert(b, Input::out());
    assert_eq!(
        drv.serialize(),
        br#"DrvWithVersion("xp-dyn-drv",[("out","","","")],[("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a.drv",(["dev"],[("out",(["bin"],[]))])),("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-b.drv",(["out"],[]))],[],"s","b",[],[])"#
    );

    // Non-tuple child node inside xp-dyn-drv must be rejected.
    let bad_dyn = br#"DrvWithVersion("xp-dyn-drv",[("out","","","")],[("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a.drv",(["dev"],[("out",["bin"])]))],[],"s","b",[],[])"#;
    assert!(Derivation::parse(bad_dyn).is_err());
}

#[test]
fn rejects_duplicate_keys_empty_outputs_and_signed_hex_digests() {
    let sp = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a.drv";
    let src = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-src";
    let signed_hex = format!("+a{}", "00".repeat(31));

    for bad in [
        // Duplicate output names
        r#"Derive([("out","","",""),("out","","","")],[],[],"s","b",[],[])"#.to_owned(),
        // Empty output name
        r#"Derive([("","","","")],[],[],"s","b",[],[])"#.to_owned(),
        // Duplicate input_drvs path
        format!(r#"Derive([("out","","","")],[("{sp}",["out"]),("{sp}",["dev"])],[],"s","b",[],[])"#),
        // Duplicate output in input_drvs
        format!(r#"Derive([("out","","","")],[("{sp}",["out","out"])],[],"s","b",[],[])"#),
        // Empty output name in input_drvs
        format!(r#"Derive([("out","","","")],[("{sp}",[""])],[],"s","b",[],[])"#),
        // Duplicate dynamic_outputs key
        format!(r#"DrvWithVersion("xp-dyn-drv",[("out","","","")],[("{sp}",([], [("k",(["out"],[])),("k",(["dev"],[]))]))],[],"s","b",[],[])"#),
        // Empty dynamic_outputs key
        format!(r#"DrvWithVersion("xp-dyn-drv",[("out","","","")],[("{sp}",([], [("",(["out"],[]))]))],[],"s","b",[],[])"#),
        // Duplicate input_srcs
        format!(r#"Derive([("out","","","")],[],["{src}","{src}"],"s","b",[],[])"#),
        // Duplicate env key
        r#"Derive([("out","","","")],[],[],"s","b",[],[("k","1"),("k","2")])"#.to_owned(),
        // Leading '+' in ATerm fixed-output hex digest
        format!(r#"Derive([("out","{src}","sha256","{signed_hex}")],[],[],"s","b",[],[])"#),
    ] {
        assert!(
            Derivation::parse(bad.as_bytes()).is_err(),
            "expected parse error for: {bad}"
        );
    }
}

#[test]
fn hash_modulo_cache_avoids_reloading_shared_subgraphs() {
    let (_, root_bytes) = fixture("root.drv");
    let root = Derivation::parse(&root_bytes).unwrap();
    let mut cache = HashModuloCache::new();
    let loads = AtomicUsize::new(0);

    let first = root
        .hash_modulo_with_cache(true, &mut cache, |input| {
            loads.fetch_add(1, Ordering::Relaxed);
            Derivation::parse(&fixture(input.base_name()).1)
        })
        .unwrap();
    let first_loads = loads.load(Ordering::Relaxed);
    assert!(first_loads > 0);
    assert_eq!(cache.len(), first_loads);

    let second = root
        .hash_modulo_with_cache(true, &mut cache, |_| {
            panic!("all inputs should be served from HashModuloCache");
        })
        .unwrap();
    assert_eq!(first, second);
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
