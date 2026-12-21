use rivet_core::Model;
use rivet_ipc::{
    AuthContext, ClientRole, PROTOCOL_VERSION, Request, RequestEnvelope, Response,
    ResponseEnvelope, read_frame, write_frame,
};
use rivet_policy::{Action, Direction};
use rivet_service::{ServiceCore, serve_pipe_once};
use rivet_wfp::MockWfpBackend;
use rivet_windows::pipe::{PipeServer, PipeStream};
use std::sync::mpsc;
use std::thread;

#[test]
fn real_windows_named_pipe_ipc_roundtrip() {
    let pipe_name = format!(r"\\.\pipe\rivetwall-test-{}", std::process::id());
    let pipe_server_name = pipe_name.clone();
    let (ready_tx, ready_rx) = mpsc::channel();

    let server_thread = thread::spawn(move || {
        let bytes = include_bytes!("../../../fixtures/demo.xml");
        let model = Model::new(rivet_import::parse(bytes).unwrap());
        let mut core = ServiceCore::new(model, None, MockWfpBackend::default(), true, true);
        core.sync_backend().unwrap();
        let admin = AuthContext {
            sid: "S-1-5-32-544".into(),
            session_id: 1,
            role: ClientRole::Admin,
        };

        // Pre-create first pipe instance before signaling readiness so client connects immediately.
        let first = PipeServer::create(&pipe_server_name).unwrap();
        ready_tx.send(()).unwrap();
        let mut s1 = first.accept().unwrap();
        let env1 = rivet_ipc::read_request(&mut s1).unwrap();
        let peer = s1.client_identity().unwrap();
        assert!(peer.sid.starts_with("S-1-"));
        assert_eq!(peer.admin, rivet_windows::desktop::elevated());
        let res1 = core.handle(&admin, env1.request);
        write_frame(
            &mut s1,
            &ResponseEnvelope {
                version: PROTOCOL_VERSION,
                request_id: env1.request_id,
                result: res1,
            },
        )
        .unwrap();
        drop(s1);

        // Second request uses serve_pipe_once helper.
        serve_pipe_once(&pipe_server_name, &mut core).unwrap();
    });

    ready_rx.recv().unwrap();

    // 1. Query status over real Windows Named Pipe.
    let mut client1 = PipeStream::connect(&pipe_name).unwrap();
    write_frame(
        &mut client1,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            request_id: 101,
            request: Request::GetStatus,
        },
    )
    .unwrap();
    let resp1: ResponseEnvelope = read_frame(&mut client1).unwrap();
    drop(client1);
    assert_eq!(resp1.request_id, 101);
    assert!(matches!(
        resp1.result,
        Ok(Response::Status {
            simulation_only: true,
            active_filters,
            ..
        }) if active_filters > 0
    ));

    // 2. Explain a flow over a second Named Pipe connection (retry briefly while server re-creates pipe).
    let mut client2 = None;
    for _ in 0..30 {
        if let Ok(s) = PipeStream::connect(&pipe_name) {
            client2 = Some(s);
            break;
        }
        thread::sleep(std::time::Duration::from_millis(20));
    }
    let mut client2 = client2.expect("client2 should connect to serve_pipe_once");
    write_frame(
        &mut client2,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            request_id: 102,
            request: Request::ExplainFlow {
                app: r"C:\Demo\Client.exe".into(),
                remote: "192.168.1.10:443".parse().unwrap(),
                protocol: 6,
                direction: Direction::Out,
            },
        },
    )
    .unwrap();
    let resp2: ResponseEnvelope = read_frame(&mut client2).unwrap();
    drop(client2);

    assert_eq!(resp2.request_id, 102);
    assert!(matches!(
        resp2.result,
        Ok(Response::Explanation {
            action: Action::Allow,
            ..
        })
    ));

    server_thread.join().unwrap();
}
#[test]
fn pipe_enforces_windows_role_before_cleanup() {
    let name = format!(r"\\.\pipe\rivetwall-roles-{}", std::process::id());
    let server = name.clone();
    let task = thread::spawn(move || {
        let model =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        let mut core = ServiceCore::new(model, None, MockWfpBackend::default(), true, true);
        core.sync_backend().unwrap();
        serve_pipe_once(&server, &mut core).unwrap();
    });
    let mut client = (0..100)
        .find_map(|_| {
            let stream = PipeStream::connect(&name).ok();
            if stream.is_none() {
                thread::sleep(std::time::Duration::from_millis(20));
            }
            stream
        })
        .expect("local pipe");
    write_frame(
        &mut client,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            request_id: 103,
            request: Request::CleanWfp,
        },
    )
    .unwrap();
    let reply: ResponseEnvelope = read_frame(&mut client).unwrap();
    drop(client);
    task.join().unwrap();
    assert_eq!(reply.request_id, 103);
    if rivet_windows::desktop::elevated() {
        assert!(reply.result.is_ok());
    } else {
        assert!(matches!(
            reply.result,
            Err(rivet_ipc::IpcError::Unauthorized {
                actual: ClientRole::Viewer,
                ..
            })
        ));
    }
}
