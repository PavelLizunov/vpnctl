//! SQLx can name existing files in dep-info, but cannot name the next migration.
use sha2::{Digest, Sha256};
use std::{fs, io};

fn main() -> io::Result<()> {
    println!("cargo::rerun-if-changed=migrations");

    // Also change the rustc command line. Re-running Cargo alone can still
    // let sccache return the pre-addition expansion of sqlx::migrate!().
    let mut files = fs::read_dir("migrations")?
        .map(|entry| entry.map(|file| file.path()))
        .collect::<io::Result<Vec<_>>>()?;
    files.sort_unstable();
    let mut hash = Sha256::new();
    for path in files {
        if path.extension().is_some_and(|ext| ext == "sql") {
            let name = path.as_os_str().as_encoded_bytes();
            let sql = fs::read(&path)?;
            hash.update((name.len() as u64).to_le_bytes());
            hash.update(name);
            hash.update((sql.len() as u64).to_le_bytes());
            hash.update(sql);
        }
    }
    println!(
        "cargo::rustc-cfg=vpnctl_migrations=\"{:x}\"",
        hash.finalize()
    );
    Ok(())
}
