use std::path::{Path, PathBuf};

pub(crate) fn public_key_path(private_path: &Path) -> PathBuf {
    let mut path = private_path.as_os_str().to_os_string();
    path.push(".pub");
    PathBuf::from(path)
}
