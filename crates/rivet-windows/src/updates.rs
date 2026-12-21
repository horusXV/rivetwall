//! Stable GitHub releases. Only fetch assets with locally constructed URLs.
use semver::Version;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

pub const RELEASES: &str = "https://github.com/horusXV/rivetwall/releases";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
const MAX_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    Setup,
    Portable,
}

#[derive(Clone, Debug)]
pub struct Release {
    version: Version,
    assets: Vec<Asset>,
}
#[derive(Clone, Debug)]
pub struct Asset {
    package: Package,
    name: String,
    path: String,
    size: usize,
    digest: String,
}
impl Release {
    pub fn version(&self) -> &Version {
        &self.version
    }
    pub fn asset(&self, package: Package) -> Option<&Asset> {
        self.assets.iter().find(|a| a.package == package)
    }
}
fn network_error(detail: String) -> String {
    match detail.as_str() {
        "0x80072EFD" | "0x80072EE7" | "0x80072EE2" => format!(
            "Нет связи с GitHub. Проверьте подключение и доступ Rivetwall к интернету ({detail})"
        ),
        "HTTP 403" | "HTTP 429" => "GitHub ограничил запросы. Повторите проверку позже".into(),
        _ => detail,
    }
}

fn metadata() -> Result<Vec<u8>, String> {
    crate::http::get(
        "api.github.com",
        "/repos/horusXV/rivetwall/releases/latest",
        true,
        1024 * 1024,
        12000,
    )
    .map_err(network_error)
}
pub fn check() -> Result<Option<Release>, String> {
    parse(&metadata()?, CURRENT)
}

fn parse(data: &[u8], current: &str) -> Result<Option<Release>, String> {
    let json: Value = serde_json::from_slice(data).map_err(|_| "Некорректный ответ GitHub")?;
    if json["draft"] != false || json["prerelease"] != false {
        return Err("Не удалось подтвердить стабильный выпуск".into());
    }
    let raw = json["tag_name"]
        .as_str()
        .and_then(|v| v.strip_prefix('v'))
        .ok_or("Отсутствует тег версии")?;
    let version = Version::parse(raw).map_err(|_| "Неизвестный формат версии")?;
    if !version.pre.is_empty() || !version.build.is_empty() {
        return Err("Ожидается стабильная версия".into());
    }
    if version <= Version::parse(current).map_err(|_| "Неверная локальная версия")?
    {
        return Ok(None);
    }
    let files = json["assets"].as_array().ok_or("Нет файлов релиза")?;
    let mut assets = Vec::new();
    for (package, suffix) in [
        (Package::Setup, "setup.exe"),
        (Package::Portable, "win64-portable.zip"),
    ] {
        let name = format!("Rivetwall-{version}-{suffix}");
        let path = format!("/horusXV/rivetwall/releases/download/v{version}/{name}");
        let Some(file) = files.iter().find(|f| f["name"] == name) else {
            continue;
        };
        if file["browser_download_url"] != format!("https://github.com{path}")
            || file["state"] != "uploaded"
        {
            continue;
        }
        let Some(size) = file["size"]
            .as_u64()
            .filter(|n| (1..=MAX_BYTES as u64).contains(n))
        else {
            continue;
        };
        let Some(digest) = file["digest"]
            .as_str()
            .and_then(|s| s.strip_prefix("sha256:"))
            .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        else {
            continue;
        };
        assets.push(Asset {
            package,
            name,
            path,
            size: size as usize,
            digest: digest.to_ascii_lowercase(),
        });
    }
    if assets.is_empty() {
        return Err("В релизе нет файлов с подтверждённым размером и SHA-256".into());
    }
    Ok(Some(Release { version, assets }))
}

impl Asset {
    fn verify(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() != self.size || format!("{:x}", Sha256::digest(bytes)) != self.digest {
            return Err("Размер или SHA-256 не совпадает. Обновление отменено".into());
        }
        Ok(())
    }
    pub fn download(&self) -> Result<Download, String> {
        let bytes = crate::http::get("github.com", &self.path, true, self.size, 30000)
            .map_err(network_error)?;
        self.verify(&bytes)?;
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or("Нет LOCALAPPDATA")?
            .join("Rivetwall")
            .join("Updates");
        self.store(&base, &bytes)
    }
    fn store(&self, base: &Path, bytes: &[u8]) -> Result<Download, String> {
        std::fs::create_dir_all(base).map_err(|e| e.to_string())?;
        let id =
            unsafe { windows::Win32::System::Com::CoCreateGuid() }.map_err(|e| e.to_string())?;
        let dir = base.join(format!("release-{id:?}"));
        std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
        let path = dir.join(&self.name);
        let mut download = Download {
            path: path.clone(),
            asset: self.clone(),
            cleanup: true,
        };
        let mut file = std::fs::File::create_new(&path).map_err(|e| e.to_string())?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        drop(file);
        download.cleanup = self.package == Package::Setup;
        Ok(download)
    }
}

pub struct Download {
    path: PathBuf,
    asset: Asset,
    cleanup: bool,
}
impl Drop for Download {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_file(&self.path);
            if let Some(dir) = self.path.parent() {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
}
impl Download {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn package(&self) -> Package {
        self.asset.package
    }
    pub fn launch(&mut self) -> Result<(), String> {
        use std::{io::Read, os::windows::fs::OpenOptionsExt};
        use windows::{
            Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
            core::{HSTRING, PCWSTR, w},
        };
        if self.package() != Package::Setup || !self.cleanup {
            return Err("Нет установщика".into());
        }
        // Deny writes and deletion between the final hash check and ShellExecute.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(self.asset.size as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        self.asset.verify(&bytes)?;
        let rc = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                &HSTRING::from(self.path.as_os_str()),
                PCWSTR::null(),
                &HSTRING::from(self.path.parent().unwrap().as_os_str()),
                SW_SHOWNORMAL,
            )
        };
        if rc.0 as isize <= 32 {
            return Err("Windows не запустила установщик или запуск отменён".into());
        }
        self.cleanup = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn metadata() -> Value {
        let files = ["setup.exe", "win64-portable.zip"].map(|suffix| {
            let name = format!("Rivetwall-1.10.0-{suffix}");
            json!({"name":name,"browser_download_url":format!("{RELEASES}/download/v1.10.0/{name}"),
               "size":3,"state":"uploaded","digest":format!("sha256:{:x}",Sha256::digest(b"abc"))})
        });
        json!({"tag_name":"v1.10.0","draft":false,"prerelease":false,"assets":files})
    }
    fn read(value: &Value) -> Result<Option<Release>, String> {
        parse(&serde_json::to_vec(value).unwrap(), "1.9.9")
    }
    #[test]
    fn compares_stable_versions_numerically() {
        let data = metadata();
        let latest = read(&data).unwrap().unwrap();
        assert_eq!(latest.version().to_string(), "1.10.0");
        for version in ["1.10.0", "2.0.0"] {
            assert!(
                parse(data.to_string().as_bytes(), version)
                    .unwrap()
                    .is_none()
            );
        }
        for kind in [Package::Setup, Package::Portable] {
            assert!(latest.asset(kind).is_some());
        }
    }
    #[test]
    fn rejects_drafts_previews_and_invalid_metadata() {
        for key in ["draft", "prerelease"] {
            let mut data = metadata();
            data[key] = json!(true);
            assert!(read(&data).is_err());
        }
        for tag in ["v2.0.0-beta.1", "v2.1.0/../evil", "latest"] {
            let mut data = metadata();
            data["tag_name"] = json!(tag);
            assert!(read(&data).is_err());
        }
        assert!(parse(b"not-json", "1.0.0").is_err());
    }
    #[test]
    fn rejects_unexpected_hosts_names_sizes_and_missing_hashes() {
        for (key, bad) in [
            (
                "browser_download_url",
                json!("https://example.org/setup.exe"),
            ),
            ("name", json!("../setup.exe")),
            ("size", json!(0)),
            ("size", json!(MAX_BYTES + 1)),
            ("digest", Value::Null),
            ("digest", json!("sha256:00")),
            ("state", json!("new")),
        ] {
            let mut data = metadata();
            data["assets"][0][key] = bad;
            let r = read(&data).unwrap().unwrap();
            assert!(r.asset(Package::Setup).is_none());
            assert!(r.asset(Package::Portable).is_some());
            data["assets"].as_array_mut().unwrap().pop();
            assert!(read(&data).is_err());
        }
    }
    #[test]
    fn verifies_size_and_digest_and_detects_changes_before_launch() {
        let release = read(&metadata()).unwrap().unwrap();
        let asset = release.asset(Package::Setup).unwrap();
        assert!(asset.verify(b"ab").is_err());
        assert!(asset.verify(b"abd").is_err());
        asset.verify(b"abc").unwrap();
        let mut file = asset.store(&std::env::temp_dir(), b"abc").unwrap();
        let path = file.path().to_owned();
        std::fs::write(&path, b"xyz").unwrap();
        assert!(file.launch().unwrap_err().contains("SHA-256"));
        drop(file);
        assert!(!path.exists());
    }
    #[test]
    #[ignore = "Set RIVET_RELEASE_DIR to a downloaded release with release.json"]
    fn verify_release_files() {
        let dir = PathBuf::from(std::env::var_os("RIVET_RELEASE_DIR").unwrap());
        let data = std::fs::read(dir.join("release.json")).unwrap();
        let release = parse(&data, "0.0.0").unwrap().unwrap();
        for kind in [Package::Setup, Package::Portable] {
            let asset = release.asset(kind).unwrap();
            let bytes = std::fs::read(dir.join(&asset.name)).unwrap();
            asset.verify(&bytes).unwrap();
        }
    }
    #[test]
    #[ignore = "Uses the public GitHub API and downloads the latest installer without running it"]
    fn github_download() {
        let data = super::metadata().unwrap();
        let release = parse(&data, "0.0.0").unwrap().unwrap();
        let asset = release.asset(Package::Setup).unwrap();
        let file = asset.download().unwrap();
        asset.verify(&std::fs::read(file.path()).unwrap()).unwrap();
    }
}
