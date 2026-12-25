use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

const DEFAULT_IGNORE_DIRS: &[&str] = &[
    ".git",
    "__pycache__",
    "node_modules",
    "$recycle.bin",
    "system volume information",
    "recovery",
];

fn is_ignored_dir(entry: &DirEntry, extra_ignores: &[&str]) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy().to_lowercase();
    DEFAULT_IGNORE_DIRS.contains(&name.as_str())
        || extra_ignores.iter().any(|ig| name == ig.to_lowercase())
}

// single thread walk for now skipping symlinks so loops dont hang the scan
pub fn collect_files(root: &Path, extra_ignores: &[&str], max_file_size: u64) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    if !root.exists() {
        return Vec::new();
    }

    WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir(e, extra_ignores))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| {
            max_file_size == 0
                || e.metadata()
                    .map(|m| m.len() <= max_file_size)
                    .unwrap_or(false)
        })
        .map(|e| e.into_path())
        .collect()
}

// todo phase 2 wire up rayon par_iter here to hash and check pe in paralell then send back to py via callback not exported yet
#[allow(dead_code)]
pub fn scan_dir_parallel(_root: &Path) -> usize {
    todo!("parallel scanning with rayon isn't wired up yet")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn skips_ignored_directory() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("sentinel_walk_test_{stamp}"));
        let skip_dir = base.join("node_modules");
        fs::create_dir_all(&skip_dir).unwrap();
        fs::write(base.join("keep.txt"), b"ok").unwrap();
        fs::write(skip_dir.join("ignore.js"), b"x").unwrap();

        let files = collect_files(&base, &[], 1024 * 1024);
        let _ = fs::remove_dir_all(&base);

        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("keep.txt"));
    }
}
