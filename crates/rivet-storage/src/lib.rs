//! Revision storage. The service uses a separate, ACL-protected database from the desktop editor.
#![forbid(unsafe_code)]
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct Store {
    db: Connection,
    key: [u8; 32],
}
pub struct Revision {
    pub id: i64,
    pub time: String,
}

impl Store {
    pub fn open(path: &Path, original: &[u8]) -> Result<Self, String> {
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS simulation_v1(
            id INTEGER PRIMARY KEY, source BLOB NOT NULL, created INTEGER NOT NULL DEFAULT (unixepoch()), flags BLOB NOT NULL);
            CREATE INDEX IF NOT EXISTS source_revision ON simulation_v1(source,id);").map_err(|e|e.to_string())?;
        Ok(Self {
            db,
            key: Sha256::digest(original).into(),
        })
    }
    pub fn list(&self) -> Result<Vec<Revision>, String> {
        let mut stmt=self.db.prepare("SELECT id,datetime(created,'unixepoch','localtime') FROM simulation_v1 WHERE source=? ORDER BY id DESC").map_err(|e|e.to_string())?;
        stmt.query_map([&self.key[..]], |r| {
            Ok(Revision {
                id: r.get(0)?,
                time: r.get(1)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
    }
    pub fn commit(&self, expected: Option<i64>, payload: &[u8]) -> Result<i64, String> {
        if payload.is_empty() || payload.len() > 64 * 1024 * 1024 {
            return Err("Некорректный размер версии".into());
        }
        let mut data = b"RV2".to_vec();
        data.extend(Sha256::digest(payload));
        data.extend_from_slice(payload);
        // A single statement serializes the head comparison and insertion across clients.
        let result = self.db.query_row(
            "INSERT INTO simulation_v1(source,flags) SELECT ?1,?2
             WHERE (SELECT MAX(id) FROM simulation_v1 WHERE source=?1) IS ?3 RETURNING id",
            params![&self.key[..], data, expected],
            |r| r.get(0),
        );
        match result {
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                Err("Профиль изменён в другом окне. Откройте его заново.".into())
            }
            _ => result.map_err(|e| e.to_string()),
        }
    }
    pub fn read(&self, id: i64) -> Result<Snapshot, String> {
        let data:Vec<u8>=self.db.query_row("SELECT flags FROM simulation_v1 WHERE source=? AND id=? AND length(flags)<=67108899",params![&self.key[..],id],|r|r.get(0)).map_err(|e|e.to_string())?;
        if data.starts_with(b"RV2")
            && data.len() > 35
            && Sha256::digest(&data[35..])[..] == data[3..35]
        {
            return Ok(Snapshot::Document(data[35..].to_vec()));
        }
        if data.iter().all(|v| *v <= 1) {
            return Ok(Snapshot::Legacy(data.into_iter().map(|b| b == 1).collect()));
        }
        Err("Нарушена целостность сохранённой версии".into())
    }
}
#[derive(Debug, PartialEq)]
pub enum Snapshot {
    Document(Vec<u8>),
    Legacy(Vec<bool>),
}
#[cfg(test)]
mod tests {
    use super::*;
    fn db() -> Store {
        Store::open(Path::new(":memory:"), b"A").unwrap()
    }
    #[test]
    fn revisions_are_scoped() {
        let mut s = db();
        let first = s.commit(None, b"one").unwrap();
        let last = s.commit(Some(first), b"two").unwrap();
        assert_eq!(s.list().unwrap()[0].id, last);
        assert_eq!(s.read(first).unwrap(), Snapshot::Document(b"one".to_vec()));
        s.key = Sha256::digest(b"B").into();
        assert!(s.list().unwrap().is_empty());
        assert!(s.read(first).is_err());
    }
    #[test]
    fn stale_writer_cannot_overwrite() {
        let s = db();
        s.commit(None, b"a").unwrap();
        assert!(s.commit(None, b"b").is_err());
        assert_eq!(s.list().unwrap().len(), 1)
    }
    #[test]
    fn checksum_failure() {
        let s = db();
        let id = s.commit(None, b"test").unwrap();
        s.db.execute(
            "UPDATE simulation_v1 SET flags=CAST(flags||x'05' AS BLOB)",
            [],
        )
        .unwrap();
        assert!(s.read(id).is_err())
    }
    #[test]
    fn legacy() {
        let s = db();
        s.db.execute(
            "INSERT INTO simulation_v1(source,flags) VALUES(?,x'0100')",
            [&s.key[..]],
        )
        .unwrap();
        assert_eq!(s.read(1).unwrap(), Snapshot::Legacy(vec![true, false]))
    }
}
