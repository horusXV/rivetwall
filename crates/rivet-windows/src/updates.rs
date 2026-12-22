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

#[derive(Clone, Debug)]
pub struct Release {
    version: Version,
    path: String,
    size: usize,
    digest: String,
}
impl Release {
    pub fn version(&self) -> &Version {
        &self.version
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
    let name = format!("Rivetwall-{version}-win64.exe");
    let path = format!("/horusXV/rivetwall/releases/download/v{version}/{name}");
    let file = files
        .iter()
        .find(|f| f["name"] == name)
        .ok_or("В выпуске нет файла для прямого обновления. Повторите проверку позже")?;
    if file["browser_download_url"] != format!("https://github.com{path}")
        || file["state"] != "uploaded"
    {
        return Err("Не удалось подтвердить адрес файла обновления".into());
    }
    let size = file["size"]
        .as_u64()
        .filter(|n| (1..=MAX_BYTES as u64).contains(n))
        .ok_or("Некорректный размер обновления")? as usize;
    let digest = file["digest"]
        .as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
        .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or("Нет SHA-256 файла обновления")?
        .to_ascii_lowercase();
    Ok(Some(Release {
        version,
        path,
        size,
        digest,
    }))
}

impl Release {
    fn verify(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() != self.size || format!("{:x}", Sha256::digest(bytes)) != self.digest {
            return Err("Размер или SHA-256 не совпадает. Обновление отменено".into());
        }
        Ok(())
    }
    pub fn download(&self) -> Result<Download, String> {
        let target = std::env::current_exe().map_err(|e| e.to_string())?;
        let bytes = crate::http::get("github.com", &self.path, true, self.size, 90000)
            .map_err(network_error)?;
        self.stage(&target, &bytes)
    }
    fn stage(&self, target: &Path, bytes: &[u8]) -> Result<Download, String> {
        self.verify(bytes)?;
        let id =
            unsafe { windows::Win32::System::Com::CoCreateGuid() }.map_err(|e| e.to_string())?;
        let id = format!("{:032x}", id.to_u128());
        let path = target.with_file_name(format!(".rivetwall-{id}.new"));
        let mut file = std::fs::File::create_new(&path).map_err(|e| {
            format!("Нет доступа к папке программы. Запустите Rivetwall от администратора · {e}")
        })?;
        let staged = Download {
            target: target.to_owned(),
            path,
            id,
            release: self.clone(),
        };
        let write = file.write_all(bytes).and_then(|_| file.sync_all());
        drop(file);
        write.map_err(|e| e.to_string())?;
        Ok(staged)
    }
}

pub struct Download {
    target: PathBuf,
    path: PathBuf,
    id: String,
    release: Release,
}
impl Drop for Download {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn backup(target: &Path, id: &str) -> PathBuf {
    target.with_file_name(format!(".rivetwall-{id}.previous"))
}

// The old image is locked until the previous process has exited. Only accept
// our random identifier, never a path supplied by the command line.
pub fn finish_restart(id: &str) {
    if id.len() == 32
        && id.bytes().all(|c| c.is_ascii_hexdigit())
        && let Ok(target) = std::env::current_exe()
    {
        let _ = std::fs::remove_file(backup(&target, id));
    }
}

impl Download {
    fn verified_file(&self, path: &Path, share: u32) -> Result<std::fs::File, String> {
        use std::{io::Read, os::windows::fs::OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(share)
            .open(path)
            .map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        (&file)
            .take(self.release.size as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        self.release.verify(&bytes)?;
        Ok(file)
    }
    pub fn install(self) -> Result<(), String> {
        self.replace(|target, id| {
            std::process::Command::new(target)
                .arg("--no-uac")
                .arg(format!("--updated={id}"))
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("Не удалось запустить обновление · {e}"))
        })
    }
    fn replace(self, start: impl FnOnce(&Path, &str) -> Result<(), String>) -> Result<(), String> {
        // Windows permits renaming a running image on its own volume.
        // Allow rename but deny writes, then lock the final name through CreateProcess.
        let staged = self.verified_file(&self.path, 1 | 4)?;
        let old = backup(&self.target, &self.id);
        std::fs::rename(&self.target, &old)
            .map_err(|e| format!("Не удалось заменить программу · {e}"))?;
        let result = std::fs::rename(&self.path, &self.target)
            .map_err(|e| e.to_string())
            .and_then(|_| {
                let _locked = self.verified_file(&self.target, 1)?;
                start(&self.target, &self.id)
            });
        drop(staged);
        if let Err(error) = result {
            std::fs::rename(&old, &self.target).map_err(|e| {
                format!("{error}. Восстановите программу из {} · {e}", old.display())
            })?;
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn metadata() -> Value {
        let files = ["win64.exe", "setup.exe", "win64-portable.zip"].map(|suffix| {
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
        assert!(latest.path.ends_with("/Rivetwall-1.10.0-win64.exe"));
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
            assert!(read(&data).is_err());
        }
    }
    #[test]
    fn verifies_size_and_digest_and_detects_changes_before_launch() {
        let release = read(&metadata()).unwrap().unwrap();
        assert!(release.verify(b"ab").is_err());
        assert!(release.verify(b"abd").is_err());
        let dir = std::env::temp_dir().join(format!("rivet-update-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("Проверка.exe");
        std::fs::write(&target, b"old").unwrap();
        let file = release.stage(&target, b"abc").unwrap();
        let path = file.path.clone();
        std::fs::write(&path, b"xyz").unwrap();
        assert!(
            file.replace(|_, _| panic!())
                .unwrap_err()
                .contains("SHA-256")
        );
        assert!(!path.exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        let file = release.stage(&target, b"abc").unwrap();
        assert!(file.replace(|_, _| Err("failed".into())).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        let file = release.stage(&target, b"abc").unwrap();
        let old = backup(&target, &file.id);
        file.replace(|new, _| {
            assert_eq!(std::fs::read(new).unwrap(), b"abc");
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"old");
        std::fs::remove_file(old).unwrap();
        std::fs::remove_file(target).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn replaces_a_running_copy_and_starts_the_new_image() {
        use std::{fs, process::Command};
        let exe = std::env::current_exe().unwrap();
        let dir = std::env::temp_dir().join(format!("rivet-swap-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("Rivetwall.exe");
        fs::copy(&exe, &target).unwrap();
        let status = Command::new(&target)
            .args([
                "--ignored",
                "--exact",
                "updates::tests::running_copy",
                "--nocapture",
            ])
            .env("RIVET_SWAP_TEST_DIR", &dir)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(dir.join("started").exists());
        for item in fs::read_dir(&dir).unwrap() {
            fs::remove_file(item.unwrap().path()).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    #[ignore = "Only invoked inside an isolated copy of the test executable"]
    fn running_copy() {
        let target = std::env::current_exe().unwrap();
        let dir = PathBuf::from(std::env::var_os("RIVET_SWAP_TEST_DIR").unwrap());
        assert_eq!(target, dir.join("Rivetwall.exe"));
        let bytes = std::fs::read(&target).unwrap();
        let mut release = read(&metadata()).unwrap().unwrap();
        release.size = bytes.len();
        release.digest = format!("{:x}", Sha256::digest(&bytes));
        release
            .stage(&target, &bytes)
            .unwrap()
            .replace(|path, _| {
                let status = std::process::Command::new(path)
                    .args(["--list", "missing_test"])
                    .status()
                    .unwrap();
                assert!(status.success());
                std::fs::write(dir.join("started"), b"ok").unwrap();
                Ok(())
            })
            .unwrap();
    }

    #[test]
    #[ignore = "Requires a published direct-update executable"]
    fn github_download() {
        let release = parse(&super::metadata().unwrap(), "0.0.0")
            .unwrap()
            .unwrap();
        let file = release.download().unwrap();
        release.verify(&std::fs::read(&file.path).unwrap()).unwrap();
    }
}
