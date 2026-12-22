//! Versioned, framed, role-authorized IPC protocol between Rivetwall clients (UI/CLI) and service.
#![forbid(unsafe_code)]

use rivet_policy::{Action, Direction, Rule};
use rivet_wfp::CompilationStats;
use std::io::{Read, Write};
use std::net::SocketAddr;

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB hard cap
pub const PIPE_NAME: &str = r"\\.\pipe\rivetwall-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ClientRole {
    /// Read-only inspection (status, rules list, simulation, compiled plan).
    Viewer,
    /// Authorized administrator (policy mutation, revision rollback, emergency clean).
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub sid: String,
    pub session_id: u32,
    pub role: ClientRole,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub version: u16,
    pub request_id: u64,
    pub request: Request,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseEnvelope {
    pub version: u16,
    pub request_id: u64,
    pub result: Result<Response, IpcError>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    GetActivity {
        after: u64,
        include_events: bool,
    },
    TemporaryAccess {
        expected_revision: Option<i64>,
        app: String,
        minutes: Option<u64>,
    },
    GetStatus,
    GetProfile,
    GetCompiledPlan,
    ExplainFlow {
        app: String,
        remote: SocketAddr,
        protocol: u8,
        direction: Direction,
    },
    PublishProfile {
        expected_revision: Option<i64>,
        document: String,
    },
    SetAppAllowed {
        expected_revision: Option<i64>,
        app: String,
        allowed: bool,
    },
    UpsertRule {
        expected_revision: Option<i64>,
        index: Option<usize>,
        rule: Rule,
    },
    DeleteRule {
        expected_revision: Option<i64>,
        index: usize,
    },
    Rollback {
        expected_revision: Option<i64>,
        target_revision: Option<i64>,
    },
    CleanWfp,
}

impl Request {
    pub fn requires_admin(&self) -> bool {
        !matches!(
            self,
            Self::GetStatus | Self::GetCompiledPlan | Self::ExplainFlow { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    Activity {
        revision: Option<i64>,
        timers: Vec<(String, Option<u64>)>,
        events: Vec<rivet_events::RawNetEvent>,
        cursor: u64,
        missed: u64,
        dropped: u64,
        subscribed: bool,
    },
    Status {
        service_version: String,
        active_revision: Option<i64>,
        simulation_only: bool,
        wfp_available: bool,
        active_filters: usize,
    },
    Profile {
        revision: Option<i64>,
        document: String,
    },
    CompiledPlan {
        stats: CompilationStats,
        provider_guid: String,
        sublayer_guid: String,
    },
    Explanation {
        action: Action,
        reason: String,
        matches: Vec<String>,
    },
    RevisionCommitted {
        revision: i64,
        added_filters: usize,
        removed_filters: usize,
    },
    WfpCleaned {
        removed_filters: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum IpcError {
    UnsupportedVersion {
        expected: u16,
        got: u16,
    },
    Unauthorized {
        required: ClientRole,
        actual: ClientRole,
    },
    RevisionConflict {
        expected: Option<i64>,
        actual: Option<i64>,
    },
    InvalidRequest(String),
    FrameTooLarge {
        limit: usize,
        actual: usize,
    },
    BackendError(String),
}

pub fn authorize(auth: &AuthContext, req: &Request) -> Result<(), IpcError> {
    if req.requires_admin() && auth.role != ClientRole::Admin {
        return Err(IpcError::Unauthorized {
            required: ClientRole::Admin,
            actual: auth.role,
        });
    }
    Ok(())
}

pub fn check_revision(expected: Option<i64>, actual: Option<i64>) -> Result<(), IpcError> {
    if expected != actual {
        return Err(IpcError::RevisionConflict { expected, actual });
    }
    Ok(())
}

pub fn write_frame<T: serde::Serialize>(writer: &mut impl Write, msg: &T) -> Result<(), String> {
    let body = serde_json::to_vec(msg).map_err(|e| format!("ошибка сериализации IPC: {e}"))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "сообщение IPC превышает лимит {} байт ({})",
            MAX_FRAME_BYTES,
            body.len()
        ));
    }
    let len = u32::try_from(body.len()).map_err(|_| "переполнение длины IPC".to_owned())?;
    writer
        .write_all(&len.to_le_bytes())
        .map_err(|e| format!("ошибка записи заголовка IPC: {e}"))?;
    writer
        .write_all(&body)
        .map_err(|e| format!("ошибка записи тела IPC: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("ошибка сброса буфера IPC: {e}"))
}

pub fn read_frame<T: serde::de::DeserializeOwned>(reader: &mut impl Read) -> Result<T, IpcError> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|e| IpcError::InvalidRequest(format!("неполный заголовок IPC: {e}")))?;
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            limit: MAX_FRAME_BYTES,
            actual: len,
        });
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| IpcError::InvalidRequest(format!("неполное тело IPC: {e}")))?;
    serde_json::from_slice(&buf)
        .map_err(|e| IpcError::InvalidRequest(format!("некорректный JSON IPC: {e}")))
}

pub fn read_request(reader: &mut impl Read) -> Result<RequestEnvelope, IpcError> {
    let env: RequestEnvelope = read_frame(reader)?;
    if env.version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion {
            expected: PROTOCOL_VERSION,
            got: env.version,
        });
    }
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn viewer_can_read_but_cannot_mutate_or_clean_wfp() {
        let viewer = AuthContext {
            sid: "S-1-5-21-1000".into(),
            session_id: 1,
            role: ClientRole::Viewer,
        };
        let admin = AuthContext {
            sid: "S-1-5-21-500".into(),
            session_id: 1,
            role: ClientRole::Admin,
        };
        assert!(authorize(&viewer, &Request::GetStatus).is_ok());
        assert!(authorize(&viewer, &Request::GetCompiledPlan).is_ok());
        assert!(authorize(&viewer, &Request::GetProfile).is_err());
        assert!(authorize(&admin, &Request::GetProfile).is_ok());
        assert_eq!(
            authorize(
                &viewer,
                &Request::SetAppAllowed {
                    expected_revision: Some(1),
                    app: r"C:\Demo\App.exe".into(),
                    allowed: true,
                }
            ),
            Err(IpcError::Unauthorized {
                required: ClientRole::Admin,
                actual: ClientRole::Viewer,
            })
        );
        assert!(authorize(&viewer, &Request::CleanWfp).is_err());
        assert!(authorize(&admin, &Request::CleanWfp).is_ok());
    }

    #[test]
    fn framing_roundtrip_and_version_rejection() {
        let env = RequestEnvelope {
            version: PROTOCOL_VERSION,
            request_id: 42,
            request: Request::GetStatus,
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &env).unwrap();
        let decoded = read_request(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded, env);

        let bad_ver = RequestEnvelope {
            version: 99,
            request_id: 43,
            request: Request::GetStatus,
        };
        let mut bad_wire = Vec::new();
        write_frame(&mut bad_wire, &bad_ver).unwrap();
        assert_eq!(
            read_request(&mut Cursor::new(&bad_wire)),
            Err(IpcError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                got: 99,
            })
        );
    }

    #[test]
    fn oversized_frame_and_unknown_fields_are_rejected() {
        let huge_len = (MAX_FRAME_BYTES as u32 + 1).to_le_bytes();
        assert_eq!(
            read_request(&mut Cursor::new(&huge_len[..])),
            Err(IpcError::FrameTooLarge {
                limit: MAX_FRAME_BYTES,
                actual: MAX_FRAME_BYTES + 1,
            })
        );

        let raw = br#"{"version":1,"request_id":1,"request":"GetStatus","extra":true}"#;
        let mut wire = (raw.len() as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(raw);
        assert!(matches!(
            read_request(&mut Cursor::new(&wire)),
            Err(IpcError::InvalidRequest(_))
        ));
    }

    #[test]
    fn stale_revision_is_rejected() {
        assert!(check_revision(Some(3), Some(3)).is_ok());
        assert_eq!(
            check_revision(Some(2), Some(3)),
            Err(IpcError::RevisionConflict {
                expected: Some(2),
                actual: Some(3),
            })
        );
    }
}
