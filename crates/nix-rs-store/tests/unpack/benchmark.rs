//! Run with forge test --release -p nix-rs-store --test unpack -- --ignored --nocapture
//! Each timed sample runs in a fresh process. Generation, post-import
//! re-encoding and cleanup are outside the measured interval.
use super::*;
use nix_rs_core::hash::HashAlgorithm;
use ring::digest::{digest, SHA256};
use std::env;
use std::fs::File;
use std::process::Command;
use std::time::Instant;

// Baseline for this flat fixture. Preallocate the exact signed size, check
// the entire NAR and restore regular files sequentially without deduplication.
fn buffered(input: File, meta: &NarInfo, store: &Path) -> io::Result<std::path::PathBuf> {
    let mut decoder: Box<dyn Read> = match meta.compression.as_str() {
        "zstd" => Box::new(zstd::Decoder::new(input)?),
        "xz" => Box::new(liblzma::read::XzDecoder::new_multi_decoder(input)),
        _ => unreachable!(),
    };
    let mut bytes = vec![0; meta.nar_size as usize];
    decoder.read_exact(&mut bytes)?;
    assert_eq!(decoder.read(&mut [0])?, 0);
    assert_eq!(digest(&SHA256, &bytes).as_ref(), meta.nar_hash.as_bytes());
    drop(decoder);
    let stage = tempfile::tempdir_in(store)?;
    let mut path = stage.path().to_owned();
    nar::decode(&mut &bytes[..], |event| {
        match event {
            nar::Event::Directory | nar::Event::EndDirectory => {}
            nar::Event::Entry(name) => path.push(name),
            nar::Event::Regular { contents, .. } => {
                let mut file = File::create_new(&path)?;
                io::copy(contents, &mut file)?;
                file.set_permissions(fs::Permissions::from_mode(0o444))?;
                path.pop();
            }
            _ => unreachable!(),
        }
        Ok(())
    })?;
    let root = store.join(meta.path.base_name());
    fs::rename(stage.path(), &root)?;
    Ok(root)
}

#[cfg(target_os = "linux")]
fn peak_kib() -> i64 {
    let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let val = rest.split_whitespace().next().expect("VmHWM value");
            return val.parse().expect("parse VmHWM KiB");
        }
    }
    panic!("VmHWM not found in /proc/self/status");
}

#[cfg(not(target_os = "linux"))]
fn peak_kib() -> i64 {
    let mut usage = std::mem::MaybeUninit::uninit();
    // SAFETY: `usage` is a properly aligned writable `libc::rusage` buffer and
    // is read only after `getrusage(RUSAGE_SELF, ...)` succeeds (returns 0).
    let rss = unsafe {
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()), 0);
        usage.assume_init().ru_maxrss
    };
    if cfg!(target_os = "macos") {
        rss / 1024
    } else {
        rss
    }
}

fn sample(mode: &str) -> io::Result<()> {
    let mut meta = info(&[], &env::var("CODEC").unwrap());
    meta.nar_hash = Hash::parse_nix(None, &env::var("NAR_HASH").unwrap()).unwrap();
    meta.nar_size = env::var("NAR_SIZE").unwrap().parse().unwrap();
    let input = File::open(env::var_os("ARCHIVE").unwrap())?;
    let store = tempdir()?;
    let start = Instant::now();
    let root = match mode {
        "stream" => unpack_nar(input, &meta, store.path(), Deduplication::None)?,
        "buffer" => buffered(input, &meta, store.path())?,
        _ => unreachable!(),
    };
    let us = start.elapsed().as_micros();
    println!("sample {us} {}", peak_kib());
    let actual = HashAlgorithm::Sha256.hash_with(|out| nar::encode(&root, out))?;
    assert_eq!(actual.as_bytes(), meta.nar_hash.as_bytes());
    Ok(())
}

// Keep the generator's allocations out of the parent. Linux can include
// the resident set at exec in a child's getrusage high-water mark.
fn generate(dir: &Path) -> io::Result<()> {
    let source = tempdir()?;
    // 128 MiB of distinct files with repeated blocks and unique headers.
    for i in 0..608u32 {
        let size = if i < 512 { 64 << 10 } else { 1 << 20 };
        let mut bytes = vec![i as u8; size];
        bytes[..4].copy_from_slice(&i.to_le_bytes());
        fs::write(source.path().join(i.to_string()), bytes)?;
    }
    let nar = archive(source.path());
    source.close()?;
    let size = nar.len().to_string();
    let sri = hash(&nar).to_sri();
    fs::write(dir.join("size"), size)?;
    fs::write(dir.join("hash"), sri)?;
    for codec in ["zstd", "xz"] {
        fs::write(dir.join(codec), compress(&nar, codec))?;
    }
    Ok(())
}

fn child(mode: &str) -> io::Result<Command> {
    let mut command = Command::new(env::current_exe()?);
    command
        .args(["--ignored", "--exact", "benchmark::compare", "--nocapture"])
        .env("NIX_RS_BENCH_SAMPLE", mode);
    Ok(command)
}

#[test]
#[ignore = "release throughput and peak RSS benchmark"]
fn compare() -> io::Result<()> {
    if let Ok(mode) = env::var("NIX_RS_BENCH_SAMPLE") {
        return match mode.as_str() {
            "generate" => generate(Path::new(&env::var_os("FIXTURE_DIR").unwrap())),
            _ => sample(&mode),
        };
    }
    let dir = tempdir()?;
    let generated = child("generate")?.env("FIXTURE_DIR", dir.path()).output()?;
    assert!(generated.status.success(), "{generated:?}");
    let size = fs::read_to_string(dir.path().join("size"))?;
    let sri = fs::read_to_string(dir.path().join("hash"))?;
    for codec in ["zstd", "xz"] {
        let mut times = [vec![], vec![]];
        let mut memory = [vec![], vec![]];
        let modes = ["buffer", "stream"];
        for i in 0..10 {
            let j = i % 2;
            let output = child(modes[j])?
                .env("CODEC", codec)
                .env("ARCHIVE", dir.path().join(codec))
                .env("NAR_HASH", &sri)
                .env("NAR_SIZE", &size)
                .output()?;
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            let line = stdout
                .lines()
                .find_map(|s| s.split_once("sample ").map(|(_, data)| data))
                .unwrap();
            let (us, kib) = line.split_once(' ').unwrap();
            times[j].push(us.parse::<u64>().unwrap());
            memory[j].push(kib.parse::<u64>().unwrap());
        }
        for j in 0..2 {
            times[j].sort_unstable();
            memory[j].sort_unstable();
            println!(
                "{codec} {} median of 5: {} us, {} KiB peak RSS",
                modes[j], times[j][2], memory[j][2]
            );
        }
    }
    Ok(())
}
