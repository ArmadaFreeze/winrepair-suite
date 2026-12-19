use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use winclean_core::error::CoreError;
use winclean_core::exec::validate_local_path;
use winclean_windows::collect_system_info;

const MAX_ENTRIES_PER_ROOT: usize = 100_000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResidueCategory {
    UserTemporaryFiles,
    WindowsTemporaryFiles,
    WindowsUpdateDownloadCache,
    PreviousWindowsInstallation,
}

impl ResidueCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::UserTemporaryFiles => "fichiers temporaires utilisateur",
            Self::WindowsTemporaryFiles => "fichiers temporaires Windows",
            Self::WindowsUpdateDownloadCache => "cache de telechargement Windows Update",
            Self::PreviousWindowsInstallation => "ancienne installation Windows",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ResidueEntry {
    pub category: ResidueCategory,
    pub path: String,
    pub status: ResidueScanStatus,
    pub file_count: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResidueScanStatus {
    Scanned,
    Missing,
    SkippedLink,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResidueInventory {
    pub read_only: bool,
    pub entries: Vec<ResidueEntry>,
}

struct Candidate {
    category: ResidueCategory,
    path: PathBuf,
}

pub fn scan_default_locations() -> Result<ResidueInventory, CoreError> {
    let system = collect_system_info();
    let mut temp_dirs = Vec::new();
    for key in ["TEMP", "TMP"] {
        if let Some(path) = std::env::var_os(key).filter(|value| !value.is_empty()) {
            temp_dirs.push(PathBuf::from(path));
        }
    }
    scan_locations(Path::new(&system.windows_dir), &temp_dirs)
}

fn scan_locations(
    windows_dir: &Path,
    temp_dirs: &[PathBuf],
) -> Result<ResidueInventory, CoreError> {
    let mut candidates = Vec::new();
    for path in temp_dirs {
        candidates.push(Candidate {
            category: ResidueCategory::UserTemporaryFiles,
            path: path.clone(),
        });
    }
    candidates.push(Candidate {
        category: ResidueCategory::WindowsTemporaryFiles,
        path: windows_dir.join("Temp"),
    });
    candidates.push(Candidate {
        category: ResidueCategory::WindowsUpdateDownloadCache,
        path: windows_dir.join("SoftwareDistribution").join("Download"),
    });
    if let Some(parent) = windows_dir.parent() {
        candidates.push(Candidate {
            category: ResidueCategory::PreviousWindowsInstallation,
            path: parent.join("Windows.old"),
        });
    }

    let mut entries = Vec::with_capacity(candidates.len());
    let mut seen = Vec::new();
    for candidate in candidates {
        validate_local_path(&candidate.path)?;
        if seen
            .iter()
            .any(|path: &PathBuf| same_path(path, &candidate.path))
        {
            continue;
        }
        seen.push(candidate.path.clone());
        entries.push(scan_root(candidate)?);
    }

    Ok(ResidueInventory {
        read_only: true,
        entries,
    })
}

fn same_path(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        left.to_string_lossy()
            .eq_ignore_ascii_case(&right.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

fn scan_root(candidate: Candidate) -> Result<ResidueEntry, CoreError> {
    let root = candidate.path;
    let metadata = match fs::symlink_metadata(&root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ResidueEntry {
                category: candidate.category,
                path: root.to_string_lossy().into_owned(),
                status: ResidueScanStatus::Missing,
                file_count: 0,
                bytes: 0,
            });
        }
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        return Ok(ResidueEntry {
            category: candidate.category,
            path: root.to_string_lossy().into_owned(),
            status: ResidueScanStatus::SkippedLink,
            file_count: 0,
            bytes: 0,
        });
    }
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "le dossier de residus attendu est un fichier : {}",
                root.display()
            ),
        )
        .into());
    }

    let (file_count, bytes) = summarize_tree(&root)?;
    Ok(ResidueEntry {
        category: candidate.category,
        path: root.to_string_lossy().into_owned(),
        status: ResidueScanStatus::Scanned,
        file_count,
        bytes,
    })
}

fn summarize_tree(root: &Path) -> Result<(u64, u64), CoreError> {
    let mut pending = vec![root.to_path_buf()];
    let mut examined = 0usize;
    let mut file_count = 0u64;
    let mut bytes = 0u64;

    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            examined += 1;
            if examined > MAX_ENTRIES_PER_ROOT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "inventaire interrompu : plus de {MAX_ENTRIES_PER_ROOT} elements sous {}",
                        root.display()
                    ),
                )
                .into());
            }
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() {
                file_count = file_count.checked_add(1).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "nombre de fichiers depasse")
                })?;
                bytes = bytes.checked_add(metadata.len()).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "taille totale depassee")
                })?;
            }
        }
    }

    Ok((file_count, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("horloge systeme valide")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "winclean-residues-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn inventory_summarizes_known_roots_without_exposing_file_names() {
        let base = temp_dir("summary");
        let windows = base.join("Windows");
        let user_temp = base.join("UserTemp");
        let windows_temp = windows.join("Temp");
        let update_cache = windows.join("SoftwareDistribution").join("Download");
        let old_windows = base.join("Windows.old");
        for path in [&user_temp, &windows_temp, &update_cache, &old_windows] {
            fs::create_dir_all(path).unwrap();
        }
        fs::create_dir_all(user_temp.join("nested")).unwrap();
        fs::write(user_temp.join("nested").join("private-name.tmp"), b"12345").unwrap();
        fs::write(windows_temp.join("temp.bin"), b"abc").unwrap();
        fs::write(update_cache.join("update.bin"), b"1234567").unwrap();
        fs::write(old_windows.join("old.bin"), b"123456789").unwrap();

        let inventory = scan_locations(&windows, std::slice::from_ref(&user_temp)).unwrap();

        assert!(inventory.read_only);
        assert_eq!(inventory.entries.len(), 4);
        assert_eq!(
            inventory.entries[0].category,
            ResidueCategory::UserTemporaryFiles
        );
        assert_eq!(inventory.entries[0].file_count, 1);
        assert_eq!(inventory.entries[0].bytes, 5);
        assert_eq!(inventory.entries[0].status, ResidueScanStatus::Scanned);
        assert!(inventory.entries[0].path.ends_with("UserTemp"));
        assert!(!inventory.entries[0].path.contains("private-name.tmp"));
        assert_eq!(inventory.entries[1].bytes, 3);
        assert_eq!(inventory.entries[2].bytes, 7);
        assert_eq!(inventory.entries[3].bytes, 9);
        assert_eq!(
            fs::read(user_temp.join("nested").join("private-name.tmp")).unwrap(),
            b"12345"
        );

        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn inventory_marks_missing_roots_without_creating_them() {
        let base = temp_dir("missing");
        let windows = base.join("Windows");
        fs::create_dir_all(&windows).unwrap();

        let inventory = scan_locations(&windows, &[]).unwrap();

        assert_eq!(inventory.entries.len(), 3);
        assert!(inventory
            .entries
            .iter()
            .all(|entry| entry.status == ResidueScanStatus::Missing));
        assert!(!windows.join("Temp").exists());
        assert!(!base.join("Windows.old").exists());

        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn inventory_does_not_follow_symbolic_links() {
        use std::os::unix::fs::symlink;

        let base = temp_dir("symlink");
        let windows = base.join("Windows");
        let user_temp = base.join("UserTemp");
        let external = base.join("external");
        fs::create_dir_all(&windows).unwrap();
        fs::create_dir_all(&user_temp).unwrap();
        fs::create_dir_all(&external).unwrap();
        fs::write(external.join("outside.tmp"), b"external").unwrap();
        symlink(&external, user_temp.join("link")).unwrap();

        let inventory = scan_locations(&windows, std::slice::from_ref(&user_temp)).unwrap();

        assert_eq!(inventory.entries[0].file_count, 0);
        assert_eq!(inventory.entries[0].bytes, 0);

        fs::remove_dir_all(base).unwrap();
    }
}
