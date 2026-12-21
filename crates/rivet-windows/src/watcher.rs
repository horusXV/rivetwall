//! Wildcard executable path resolver for versioned application directories (e.g. Electron / Discord).
use std::path::{Path, PathBuf};

const MAX_MATCHES: usize = 64;

/// Resolves a Windows path pattern containing `*` or `?` segments into concrete existing files.
pub fn resolve_wildcard_paths(pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains(['*', '?']) {
        let p = PathBuf::from(pattern);
        return if p.is_file() { vec![p] } else { Vec::new() };
    }
    let normalized = pattern.replace('/', "\\");
    let parts: Vec<&str> = normalized.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() || !parts[0].ends_with(':') {
        return Vec::new();
    }
    let root = PathBuf::from(format!("{}\\", parts[0]));
    let mut out = Vec::new();
    walk_segments(&root, &parts[1..], &mut out);
    out
}

fn walk_segments(dir: &Path, remaining: &[&str], out: &mut Vec<PathBuf>) {
    if out.len() >= MAX_MATCHES || remaining.is_empty() {
        return;
    }
    let seg = remaining[0];
    let is_last = remaining.len() == 1;

    if !seg.contains(['*', '?']) {
        let next = dir.join(seg);
        if is_last {
            if next.is_file() {
                out.push(next);
            }
        } else if next.is_dir() {
            walk_segments(&next, &remaining[1..], out);
        }
        return;
    }

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_MATCHES {
            break;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !rivet_policy::wildcard_match(seg, name_str) {
            continue;
        }
        let path = entry.path();
        if is_last {
            if path.is_file() {
                out.push(path);
            }
        } else if path.is_dir() {
            walk_segments(&path, &remaining[1..], out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_wildcard_executables_in_system32() {
        let matches = resolve_wildcard_paths(r"C:\Windows\System32\cmd*.exe");
        assert!(matches.iter().any(|p| {
            p.to_string_lossy()
                .eq_ignore_ascii_case(r"C:\Windows\System32\cmd.exe")
        }));
    }
}
