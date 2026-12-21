use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
};
use windows::Win32::{Foundation::ERROR_INSUFFICIENT_BUFFER, NetworkManagement::IpHelper::*};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Listen,
    SynSent,
    SynRcvd,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    DeleteTcb,
    Udp,
    Other(u32),
}

impl TcpState {
    fn from_mib(code: u32) -> Self {
        match code {
            2 => Self::Listen,
            3 => Self::SynSent,
            4 => Self::SynRcvd,
            5 => Self::Established,
            6 => Self::FinWait1,
            7 => Self::FinWait2,
            8 => Self::CloseWait,
            9 => Self::Closing,
            10 => Self::LastAck,
            11 => Self::TimeWait,
            12 => Self::DeleteTcb,
            other => Self::Other(other),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Listen => "LISTEN",
            Self::SynSent => "SYN_SENT",
            Self::SynRcvd => "SYN_RCVD",
            Self::Established => "ESTAB",
            Self::FinWait1 => "FIN_WAIT1",
            Self::FinWait2 => "FIN_WAIT2",
            Self::CloseWait => "CLOSE_WAIT",
            Self::Closing => "CLOSING",
            Self::LastAck => "LAST_ACK",
            Self::TimeWait => "TIME_WAIT",
            Self::DeleteTcb => "DELETE_TCB",
            Self::Udp => "UDP",
            Self::Other(_) => "OTHER",
        }
    }

    pub fn is_tcp(self) -> bool {
        self != Self::Udp
    }
}

#[derive(Debug, Clone)]
pub struct Connection {
    pub pid: u32,
    pub path: Option<String>,
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub state: TcpState,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

fn query_tcp4_estats(row: &MIB_TCPROW_OWNER_PID) -> (u64, u64) {
    let tcp_row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            dwState: row.dwState,
        },
        dwLocalAddr: row.dwLocalAddr,
        dwLocalPort: row.dwLocalPort,
        dwRemoteAddr: row.dwRemoteAddr,
        dwRemotePort: row.dwRemotePort,
    };
    let mut rod = TCP_ESTATS_DATA_ROD_v0::default();
    let rod_slice = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut rod as *mut TCP_ESTATS_DATA_ROD_v0).cast::<u8>(),
            size_of::<TCP_ESTATS_DATA_ROD_v0>(),
        )
    };
    let mut rw = TCP_ESTATS_DATA_RW_v0::default();
    let rw_slice = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut rw as *mut TCP_ESTATS_DATA_RW_v0).cast::<u8>(),
            size_of::<TCP_ESTATS_DATA_RW_v0>(),
        )
    };
    let code = unsafe {
        GetPerTcpConnectionEStats(
            &tcp_row,
            TcpConnectionEstatsData,
            Some(rw_slice),
            0,
            None,
            0,
            Some(rod_slice),
            0,
        )
    };
    if code == 0 && rw.EnableCollection {
        return (rod.DataBytesIn, rod.DataBytesOut);
    }
    // Enable collection for future ticks (requires administrator privileges; ignored if denied).
    let enable = TCP_ESTATS_DATA_RW_v0 {
        EnableCollection: true,
    };
    let enable_slice = unsafe {
        std::slice::from_raw_parts(
            (&enable as *const TCP_ESTATS_DATA_RW_v0).cast::<u8>(),
            size_of::<TCP_ESTATS_DATA_RW_v0>(),
        )
    };
    let _ =
        unsafe { SetPerTcpConnectionEStats(&tcp_row, TcpConnectionEstatsData, enable_slice, 0, 0) };
    (0, 0)
}

fn query_tcp6_estats(row: &MIB_TCP6ROW_OWNER_PID) -> (u64, u64) {
    let tcp_row = MIB_TCP6ROW {
        State: MIB_TCP_STATE(row.dwState as i32),
        LocalAddr: windows::Win32::Networking::WinSock::IN6_ADDR {
            u: windows::Win32::Networking::WinSock::IN6_ADDR_0 {
                Byte: row.ucLocalAddr,
            },
        },
        dwLocalScopeId: row.dwLocalScopeId,
        dwLocalPort: row.dwLocalPort,
        RemoteAddr: windows::Win32::Networking::WinSock::IN6_ADDR {
            u: windows::Win32::Networking::WinSock::IN6_ADDR_0 {
                Byte: row.ucRemoteAddr,
            },
        },
        dwRemoteScopeId: row.dwRemoteScopeId,
        dwRemotePort: row.dwRemotePort,
    };
    let mut rod = TCP_ESTATS_DATA_ROD_v0::default();
    let rod_slice = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut rod as *mut TCP_ESTATS_DATA_ROD_v0).cast::<u8>(),
            size_of::<TCP_ESTATS_DATA_ROD_v0>(),
        )
    };
    let mut rw = TCP_ESTATS_DATA_RW_v0::default();
    let rw_slice = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut rw as *mut TCP_ESTATS_DATA_RW_v0).cast::<u8>(),
            size_of::<TCP_ESTATS_DATA_RW_v0>(),
        )
    };
    let code = unsafe {
        GetPerTcp6ConnectionEStats(
            &tcp_row,
            TcpConnectionEstatsData,
            Some(rw_slice),
            0,
            None,
            0,
            Some(rod_slice),
            0,
        )
    };
    if code == 0 && rw.EnableCollection {
        return (rod.DataBytesIn, rod.DataBytesOut);
    }
    let enable = TCP_ESTATS_DATA_RW_v0 {
        EnableCollection: true,
    };
    let enable_slice = unsafe {
        std::slice::from_raw_parts(
            (&enable as *const TCP_ESTATS_DATA_RW_v0).cast::<u8>(),
            size_of::<TCP_ESTATS_DATA_RW_v0>(),
        )
    };
    let _ = unsafe {
        SetPerTcp6ConnectionEStats(&tcp_row, TcpConnectionEstatsData, enable_slice, 0, 0)
    };
    (0, 0)
}
fn port(word: u32) -> u16 {
    u16::from_be(word as u16)
}
fn v4(addr: u32, p: u32) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::from(addr.to_ne_bytes()).into(), port(p))
}
fn v6(a: [u8; 16], scope: u32, p: u32) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(a), port(p), 0, scope))
}
fn parse(
    words: &[u32],
    ipv6: bool,
    include_all: bool,
    query_stats: bool,
) -> Result<Vec<Connection>, String> {
    let Some((&count, rows)) = words.split_first() else {
        return Err("Нет заголовка таблицы TCP".into());
    };
    let size = if ipv6 {
        size_of::<MIB_TCP6ROW_OWNER_PID>()
    } else {
        size_of::<MIB_TCPROW_OWNER_PID>()
    } / size_of::<u32>();
    if count as usize > rows.len() / size {
        return Err("Неполная таблица TCP".into());
    }
    let mut connections = vec![];
    for data in rows.chunks_exact(size).take(count as usize) {
        // Each Windows row consists entirely of integers and byte arrays.
        // The size check above guarantees the complete row is initialized.
        let (pid, state_code, local, remote, bytes_in, bytes_out) = if ipv6 {
            let r = unsafe {
                data.as_ptr()
                    .cast::<MIB_TCP6ROW_OWNER_PID>()
                    .read_unaligned()
            };
            let st = TcpState::from_mib(r.dwState);
            let (bi, bo) = if query_stats
                && matches!(
                    st,
                    TcpState::Established
                        | TcpState::CloseWait
                        | TcpState::FinWait1
                        | TcpState::FinWait2
                ) {
                query_tcp6_estats(&r)
            } else {
                (0, 0)
            };
            (
                r.dwOwningPid,
                r.dwState,
                v6(r.ucLocalAddr, r.dwLocalScopeId, r.dwLocalPort),
                v6(r.ucRemoteAddr, r.dwRemoteScopeId, r.dwRemotePort),
                bi,
                bo,
            )
        } else {
            let r = unsafe {
                data.as_ptr()
                    .cast::<MIB_TCPROW_OWNER_PID>()
                    .read_unaligned()
            };
            let st = TcpState::from_mib(r.dwState);
            let (bi, bo) = if query_stats
                && matches!(
                    st,
                    TcpState::Established
                        | TcpState::CloseWait
                        | TcpState::FinWait1
                        | TcpState::FinWait2
                ) {
                query_tcp4_estats(&r)
            } else {
                (0, 0)
            };
            (
                r.dwOwningPid,
                r.dwState,
                v4(r.dwLocalAddr, r.dwLocalPort),
                v4(r.dwRemoteAddr, r.dwRemotePort),
                bi,
                bo,
            )
        };
        let state = TcpState::from_mib(state_code);
        if include_all || state == TcpState::Established {
            connections.push(Connection {
                pid,
                local,
                remote: (state != TcpState::Listen).then_some(remote),
                path: None,
                state,
                bytes_in,
                bytes_out,
            })
        }
    }
    Ok(connections)
}
fn parse_udp(words: &[u32], ipv6: bool) -> Result<Vec<Connection>, String> {
    let (&count, rows) = words.split_first().ok_or("Нет заголовка UDP")?;
    let size = if ipv6 {
        size_of::<MIB_UDP6ROW_OWNER_PID>()
    } else {
        size_of::<MIB_UDPROW_OWNER_PID>()
    } / 4;
    if count as usize > rows.len() / size {
        return Err("Неполная таблица UDP".into());
    }
    Ok(rows
        .chunks_exact(size)
        .take(count as usize)
        .map(|row| {
            // Checked complete rows above. Both Windows structs contain only integer fields.
            let (pid, local) = if ipv6 {
                let r = unsafe {
                    row.as_ptr()
                        .cast::<MIB_UDP6ROW_OWNER_PID>()
                        .read_unaligned()
                };
                (
                    r.dwOwningPid,
                    v6(r.ucLocalAddr, r.dwLocalScopeId, r.dwLocalPort),
                )
            } else {
                let r = unsafe { row.as_ptr().cast::<MIB_UDPROW_OWNER_PID>().read_unaligned() };
                (r.dwOwningPid, v4(r.dwLocalAddr, r.dwLocalPort))
            };
            Connection {
                pid,
                local,
                path: None,
                remote: None,
                state: TcpState::Udp,
                bytes_in: 0,
                bytes_out: 0,
            }
        })
        .collect())
}
fn table(ipv6: bool, udp: bool, include_all_tcp: bool) -> Result<Vec<Connection>, String> {
    let protocol = if udp { "UDP" } else { "TCP" };
    let family = if ipv6 { 23 } else { 2 };
    let mut bytes = 16384u32;
    for _ in 0..5 {
        if bytes > 64 * 1024 * 1024 {
            return Err(format!("Превышен лимит таблицы {protocol}"));
        }
        let mut words = vec![0u32; bytes.div_ceil(4) as usize];
        // The caller-owned buffer is at least 'bytes' long, no retained pointers.
        let code = unsafe {
            if udp {
                GetExtendedUdpTable(
                    Some(words.as_mut_ptr().cast()),
                    &mut bytes,
                    false,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            } else {
                GetExtendedTcpTable(
                    Some(words.as_mut_ptr().cast()),
                    &mut bytes,
                    false,
                    family,
                    if include_all_tcp {
                        TCP_TABLE_OWNER_PID_ALL
                    } else {
                        TCP_TABLE_OWNER_PID_CONNECTIONS
                    },
                    0,
                )
            }
        };
        if code == ERROR_INSUFFICIENT_BUFFER.0 {
            continue;
        }
        if code != 0 {
            return Err(format!("{protocol} AF {family}: {code}"));
        }
        return if udp {
            parse_udp(&words, ipv6)
        } else {
            parse(&words, ipv6, include_all_tcp, include_all_tcp)
        };
    }
    Err(format!("Размер таблицы {protocol} меняется слишком быстро"))
}
pub fn established() -> Result<Vec<Connection>, String> {
    snapshot_inner(false, false)
}
pub fn snapshot(udp: bool) -> Result<Vec<Connection>, String> {
    snapshot_inner(udp, udp)
}
fn snapshot_inner(udp: bool, include_all_tcp: bool) -> Result<Vec<Connection>, String> {
    let mut rows = table(false, false, include_all_tcp)?;
    rows.extend(table(true, false, include_all_tcp)?);
    if udp {
        rows.extend(table(false, true, false)?);
        rows.extend(table(true, true, false)?);
    }
    let mut cache = HashMap::new();
    let mut buf = vec![0; 32768];
    for row in &mut rows {
        row.path = cache
            .entry(row.pid)
            .or_insert_with(|| super::path(row.pid, &mut buf).ok())
            .clone()
    }
    rows.sort_by_key(|r| (r.pid, r.remote));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_has_no_remote() {
        let rows = parse_udp(&[1, 0x0100007f, 0x3500, 7], false).unwrap();
        assert_eq!(rows[0].local.to_string(), "127.0.0.1:53");
        assert!(rows[0].remote.is_none());
        assert!(parse_udp(&[1, 0], true).is_err());
    }
    #[test]
    fn udp_v6_scope_and_network_order() {
        let mut words = [0; 8];
        words[0] = 1;
        words[1] = 0x80fe;
        words[5] = 12;
        words[6] = 0x3500;
        words[7] = 7;
        let rows = parse_udp(&words, true).unwrap();
        assert_eq!(rows[0].local.to_string(), "[fe80::%12]:53");
        assert_eq!(rows[0].pid, 7);
        assert!(rows[0].remote.is_none());
    }
    #[test]
    fn udp_socket_visible() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(
            snapshot(true)
                .unwrap()
                .iter()
                .any(|r| r.pid == std::process::id()
                    && r.local == socket.local_addr().unwrap()
                    && r.remote.is_none())
        );
    }
    #[test]
    fn reject_truncated() {
        for v6 in [true, false] {
            assert!(parse(&[], v6, false, false).is_err());
            assert!(parse(&[u32::MAX, 0], v6, false, false).is_err());
            assert!(parse(&[0], v6, false, false).unwrap().is_empty())
        }
    }
    #[test]
    fn network_byte_order() {
        let mut words = [1, 5, 0x0100007f, 0x5000, 0x0a01a8c0, 0xbb01, 42];
        let rows = parse(&words, false, false, false).unwrap();
        assert_eq!(rows[0].local.to_string(), "127.0.0.1:80");
        assert_eq!(rows[0].remote.unwrap().to_string(), "192.168.1.10:443");
        assert_eq!(rows[0].pid, 42);
        assert_eq!(rows[0].state, TcpState::Established);
        words[1] = 2;
        assert!(parse(&words, false, false, false).unwrap().is_empty());
        let all = parse(&words, false, true, false).unwrap();
        assert_eq!(all[0].state, TcpState::Listen);
        assert!(all[0].remote.is_none());
    }
    #[test]
    fn ipv6_scope_and_port() {
        let mut row = [0; 15];
        row[0] = 1;
        row[7] = 0x80fe;
        row[11] = 9;
        row[12] = 0xbb01;
        row[13] = 5;
        row[14] = 12;
        let rows = parse(&row, true, false, false).unwrap();
        assert_eq!(rows[0].remote.unwrap().to_string(), "[fe80::%9]:443")
    }
    #[test]
    fn loopback_snapshot() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let rows = established().unwrap();
        assert!(rows.iter().any(|r| r.pid == std::process::id()
            && r.local == client.local_addr().unwrap()
            && r.remote == Some(client.peer_addr().unwrap())))
    }
}
