#![forbid(unsafe_code)]
use clap::{Parser, Subcommand, ValueEnum};
use rivet_policy::{Action, Direction, Flow};
use std::{net::SocketAddr, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(about = "Rivetwall • автономный анализ профиля simplewall без изменения WFP")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
    /// Использовать последнюю сохранённую версию GUI
    #[arg(long, global = true)]
    saved: bool,
}
#[derive(Clone, ValueEnum)]
enum Transport {
    Tcp,
    Udp,
}
#[derive(Subcommand)]
enum Command {
    /// Запустить read-only MCP-сервер (JSON-RPC 2.0 через stdio) для подключения нейросетей
    Mcp,
    /// Проверить доступ к WFP и получить сводку по Windows
    Windows {
        #[arg(long)]
        list: bool,
    },
    /// Запросить состояние запущенной службы rivet-service через локальный Named Pipe
    ServiceStatus {
        #[arg(long, default_value = rivet_ipc::PIPE_NAME)]
        pipe: String,
    },
    /// Разрешить приложение через запущенную службу rivet-service
    ServiceAllow {
        app: String,
        #[arg(long, default_value = rivet_ipc::PIPE_NAME)]
        pipe: String,
    },
    /// Снять общее разрешение приложения через запущенную службу rivet-service
    ServiceBlock {
        app: String,
        #[arg(long, default_value = rivet_ipc::PIPE_NAME)]
        pipe: String,
    },
    /// Выдать или отменить временный доступ приложения через службу (0 = до выхода процессов, 5/15/30 мин)
    ServiceTimer {
        app: String,
        #[arg(long)]
        minutes: Option<u64>,
        #[arg(long)]
        cancel: bool,
        #[arg(long, default_value = rivet_ipc::PIPE_NAME)]
        pipe: String,
    },
    /// Показать активный профиль и правила запущенной службы rivet-service
    ServiceRules {
        #[arg(long, default_value = rivet_ipc::PIPE_NAME)]
        pipe: String,
    },
    /// Показать журнал блокировок службы (с --follow — в реальном времени)
    ServiceLog {
        #[arg(short, long)]
        follow: bool,
        #[arg(long, default_value = rivet_ipc::PIPE_NAME)]
        pipe: String,
    },
    /// Откатить профиль службы к предыдущей или указанной ревизии
    ServiceRollback {
        #[arg(long)]
        revision: Option<i64>,
        #[arg(long, default_value = rivet_ipc::PIPE_NAME)]
        pipe: String,
    },
    /// Очистить все фильтры WFP через запущенную службу rivet-service
    ServiceCleanWfp {
        #[arg(long, default_value = rivet_ipc::PIPE_NAME)]
        pipe: String,
    },
    /// Аварийно удалить все фильтры, подслой и провайдер Rivetwall из Windows WFP
    CleanWfp,
    /// Показать состав пользовательского профиля
    Inspect { profile: PathBuf },
    /// Скомпилировать профиль в план WFP-фильтров (без записи в ОС)
    Plan {
        profile: PathBuf,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Проверить профиль на дубликаты, перекрытия, истёкшие таймеры и широкие правила
    Diagnostics { profile: PathBuf },
    /// Атомарно экспортировать профиль (или --saved версию) в XML simplewall
    Export {
        profile: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Проверить одно соединение по пользовательским правилам
    Explain {
        profile: PathBuf,
        #[arg(long)]
        app: String,
        #[arg(long)]
        remote: SocketAddr,
        #[arg(long, value_enum, default_value = "tcp")]
        protocol: Transport,
        #[arg(long)]
        inbound: bool,
    },
}

fn run() -> Result<(), String> {
    let Cli { cmd, saved } = Cli::parse();
    let path = match &cmd {
        Command::Mcp => return rivet_mcp::run_stdio(),
        Command::Windows { list } => {
            let info = rivet_windows::inspect(false);
            println!(
                "WFP: {}",
                match info.wfp {
                    Ok(()) => "сеанс открыт и закрыт".into(),
                    Err(e) => format!("код ошибки {e}"),
                }
            );
            for (name, result) in [
                ("Программы", info.programs),
                ("Службы", info.services),
                ("Пакеты", info.packages),
            ] {
                match result {
                    Ok(rows) => {
                        println!("{name}: {}", rows.len());
                        if *list {
                            for row in rows {
                                println!("{}\t{}\t{}", row.name, row.identity, row.state)
                            }
                        }
                    }
                    Err(e) => println!("{name}: {e}"),
                }
            }
            match info.connections {
                Ok(rows) => {
                    println!("TCP: {}", rows.len());
                    if *list {
                        for r in rows {
                            println!(
                                "{}\t{}\t{}\t{}",
                                r.pid,
                                r.local,
                                r.remote.map(|a| a.to_string()).unwrap_or_default(),
                                r.path.as_deref().unwrap_or("—")
                            )
                        }
                    }
                }
                Err(e) => println!("TCP: {e}"),
            }
            return Ok(());
        }
        Command::ServiceStatus { pipe } => match ipc_send(pipe, rivet_ipc::Request::GetStatus)? {
            rivet_ipc::Response::Status {
                service_version,
                active_revision,
                simulation_only,
                wfp_available,
                active_filters,
            } => {
                println!(
                    "rivet-service v{service_version} • Режим: {} • WFP: {} • Фильтров: {} • Ревизия: {}",
                    if simulation_only {
                        "симуляция"
                    } else {
                        "активен"
                    },
                    if wfp_available {
                        "доступен"
                    } else {
                        "недоступен"
                    },
                    active_filters,
                    active_revision
                        .map(|r| format!("№{r}"))
                        .unwrap_or_else(|| "исходный XML".into())
                );
                return Ok(());
            }
            other => return Err(format!("Неожиданный ответ службы: {other:?}")),
        },
        Command::ServiceAllow { app, pipe } => {
            let expected_revision = ipc_revision(pipe)?;
            match ipc_send(
                pipe,
                rivet_ipc::Request::SetAppAllowed {
                    expected_revision,
                    app: app.clone(),
                    allowed: true,
                },
            )? {
                rivet_ipc::Response::RevisionCommitted {
                    revision,
                    added_filters,
                    removed_filters,
                } => {
                    println!(
                        "Разрешено: {app} • Ревизия №{revision} (+{added_filters} / -{removed_filters})"
                    );
                    return Ok(());
                }
                other => return Err(format!("Неожиданный ответ службы: {other:?}")),
            }
        }
        Command::ServiceBlock { app, pipe } => {
            let expected_revision = ipc_revision(pipe)?;
            match ipc_send(
                pipe,
                rivet_ipc::Request::SetAppAllowed {
                    expected_revision,
                    app: app.clone(),
                    allowed: false,
                },
            )? {
                rivet_ipc::Response::RevisionCommitted {
                    revision,
                    added_filters,
                    removed_filters,
                } => {
                    println!(
                        "Снято разрешение: {app} • Ревизия №{revision} (+{added_filters} / -{removed_filters})"
                    );
                    return Ok(());
                }
                other => return Err(format!("Неожиданный ответ службы: {other:?}")),
            }
        }
        Command::ServiceTimer {
            app,
            minutes,
            cancel,
            pipe,
        } => {
            let target = if *cancel {
                None
            } else {
                Some(minutes.unwrap_or(15))
            };
            let expected_revision = ipc_revision(pipe)?;
            match ipc_send(
                pipe,
                rivet_ipc::Request::TemporaryAccess {
                    expected_revision,
                    app: app.clone(),
                    minutes: target,
                },
            )? {
                rivet_ipc::Response::Activity { timers, .. } => {
                    if target.is_some() {
                        println!(
                            "Таймер запущен для {app} • активных таймеров: {}",
                            timers.len()
                        );
                    } else {
                        println!(
                            "Таймер отменён для {app} • активных таймеров: {}",
                            timers.len()
                        );
                    }
                    return Ok(());
                }
                other => return Err(format!("Неожиданный ответ службы: {other:?}")),
            }
        }
        Command::ServiceRules { pipe } => match ipc_send(pipe, rivet_ipc::Request::GetProfile)? {
            rivet_ipc::Response::Profile { revision, document } => {
                let model = rivet_core::Model::from_backup(document.as_bytes())?;
                println!(
                    "Профиль службы • Ревизия: {} • Приложений: {} (разрешено {}) • Правил: {}",
                    revision
                        .map(|r| format!("№{r}"))
                        .unwrap_or_else(|| "—".into()),
                    model.doc.apps.len(),
                    model.policy.allowed_apps.len(),
                    model.doc.rules.len()
                );
                for (i, app) in model.doc.apps.iter().enumerate() {
                    let flag = if model.doc.flags[i] {
                        "ALLOW"
                    } else {
                        "DEFAULT"
                    };
                    println!("  [{flag:<7}] {app}");
                }
                let offset = model.doc.apps.len();
                for (i, rule) in model.doc.rules.iter().enumerate() {
                    let state = if model.doc.flags[offset + i] {
                        "ON "
                    } else {
                        "OFF"
                    };
                    println!("  [{state}] {:?}  {}", rule.action, rule.name);
                }
                return Ok(());
            }
            other => return Err(format!("Неожиданный ответ службы: {other:?}")),
        },
        Command::ServiceLog { follow, pipe } => {
            let mut cursor = 0u64;
            loop {
                match ipc_send(
                    pipe,
                    rivet_ipc::Request::GetActivity {
                        after: cursor,
                        include_events: true,
                    },
                )? {
                    rivet_ipc::Response::Activity {
                        events,
                        cursor: next,
                        missed,
                        dropped,
                        ..
                    } => {
                        if missed > 0 || dropped > 0 {
                            eprintln!("Пропущено событий: missed={missed}, dropped={dropped}");
                        }
                        for ev in events {
                            println!(
                                "{}\t{:?}\t{:?}\t{}\t{}\t{}\t#{}",
                                ev.timestamp_ms,
                                ev.action,
                                ev.direction,
                                ev.protocol,
                                ev.remote,
                                ev.app.as_deref().unwrap_or("—"),
                                ev.filter_id
                            );
                        }
                        cursor = next;
                        if !follow {
                            return Ok(());
                        }
                        std::thread::sleep(std::time::Duration::from_secs(1));
                    }
                    other => return Err(format!("Неожиданный ответ службы: {other:?}")),
                }
            }
        }
        Command::ServiceRollback { revision, pipe } => {
            let expected_revision = ipc_revision(pipe)?;
            match ipc_send(
                pipe,
                rivet_ipc::Request::Rollback {
                    expected_revision,
                    target_revision: *revision,
                },
            )? {
                rivet_ipc::Response::RevisionCommitted {
                    revision,
                    added_filters,
                    removed_filters,
                } => {
                    println!(
                        "Откат выполнен • Новая ревизия №{revision} (+{added_filters} / -{removed_filters})"
                    );
                    return Ok(());
                }
                other => return Err(format!("Неожиданный ответ службы: {other:?}")),
            }
        }
        Command::ServiceCleanWfp { pipe } => match ipc_send(pipe, rivet_ipc::Request::CleanWfp)? {
            rivet_ipc::Response::WfpCleaned { removed_filters } => {
                println!("Служба очистила WFP • удалено фильтров: {removed_filters}");
                return Ok(());
            }
            other => return Err(format!("Неожиданный ответ службы: {other:?}")),
        },
        Command::CleanWfp => {
            let mut backend = rivet_windows::wfp_live::LiveWfpBackend::open()?;
            let removed = backend.clean_all()?;
            println!("WFP очищен: удалено фильтров Rivetwall: {removed}");
            return Ok(());
        }
        Command::Inspect { profile }
        | Command::Plan { profile, .. }
        | Command::Diagnostics { profile }
        | Command::Export { profile, .. }
        | Command::Explain { profile, .. } => profile,
    };
    let bytes = rivet_import::read(path)?;
    let mut p = rivet_import::parse(&bytes)?;
    if saved {
        let db = rivet_core::storage(&bytes)?;
        let mut m = rivet_core::Model::new(rivet_import::parse(&bytes)?);
        m.load_head(&db)?;
        println!(
            "Версия №{}",
            m.head.ok_or("Для этого профиля нет сохранённых версий")?
        );
        p.apps = m.doc.apps;
        p.disabled = m
            .doc
            .rules
            .into_iter()
            .zip(&m.doc.flags[p.apps.len()..])
            .filter_map(|(r, on)| (!*on).then_some(r))
            .collect();
        p.policy = m.policy;
    }
    println!(
        "Симуляция пользовательских правил • XML v{} • состояние WFP не проверяется",
        p.version
    );
    match cmd {
        Command::Mcp
        | Command::Windows { .. }
        | Command::ServiceStatus { .. }
        | Command::ServiceAllow { .. }
        | Command::ServiceBlock { .. }
        | Command::ServiceTimer { .. }
        | Command::ServiceRules { .. }
        | Command::ServiceLog { .. }
        | Command::ServiceRollback { .. }
        | Command::ServiceCleanWfp { .. }
        | Command::CleanWfp => {
            unreachable!()
        }
        Command::Inspect { .. } => {
            println!(
                "Приложений: {} • Активных правил: {} • Отключено: {}",
                p.apps.len(),
                p.policy.rules.len(),
                p.disabled.len()
            );
            for app in p.apps {
                println!("  {app}")
            }
            for rule in p.policy.rules {
                println!("  {:?}  {}", rule.action, rule.name)
            }
        }
        Command::Plan { verbose, .. } => {
            let plan = rivet_wfp::compile(&p.policy);
            println!(
                "План WFP (сухой прогон) • Провайдер {} • Подслой {} (вес 0x{:04X})",
                plan.provider_guid, plan.sublayer_guid, plan.sublayer_weight
            );
            println!(
                "Фильтров: {} (CONNECT v4/v6: {}/{}, RECV v4/v6: {}/{}) • Диапазонов после агрегации: {}",
                plan.stats.total_filters,
                plan.stats.connect_v4,
                plan.stats.connect_v6,
                plan.stats.recv_v4,
                plan.stats.recv_v6,
                plan.stats.aggregated_ranges
            );
            if verbose {
                for f in &plan.filters {
                    let act = match f.action {
                        Action::Allow => "ALLOW",
                        Action::Block => "BLOCK",
                    };
                    println!(
                        "  [w={:02}] {:<22} {:<5} {}  —  {} ({})",
                        f.weight,
                        f.layer.name(),
                        act,
                        f.summary(),
                        f.source,
                        f.key
                    );
                }
            }
        }
        Command::Diagnostics { .. } => {
            let m = rivet_core::Model::new(p);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs());
            let items = m.diagnostics(now);
            if items.is_empty() {
                println!("Диагностика: замечаний нет");
            } else {
                println!("Диагностика: найдено {} замечаний", items.len());
                for d in items {
                    let level = match d.severity {
                        rivet_core::Severity::Warning => "WARN",
                        rivet_core::Severity::Info => "INFO",
                    };
                    println!("  [{level}] {}", d.message);
                }
            }
        }
        Command::Export { out, .. } => {
            let xml = rivet_import::export_xml(&p);
            rivet_import::write_atomic(&out, xml.as_bytes())?;
            println!("Экспортировано атомарно: {}", out.display());
        }
        Command::Explain {
            app,
            remote,
            protocol,
            inbound,
            ..
        } => {
            if app.trim().is_empty() {
                return Err("Укажите путь приложения".into());
            }
            let d = p.policy.explain(&Flow {
                app: &app,
                remote,
                direction: if inbound {
                    Direction::In
                } else {
                    Direction::Out
                },
                protocol: match protocol {
                    Transport::Tcp => 6,
                    Transport::Udp => 17,
                },
            });
            println!(
                "{} — {}",
                match d.action {
                    Action::Allow => "ALLOW",
                    Action::Block => "BLOCK",
                },
                d.reason
            );
            for name in d.matches {
                println!("  Совпадение: {name}")
            }
        }
    }
    Ok(())
}
fn ipc_send(pipe: &str, request: rivet_ipc::Request) -> Result<rivet_ipc::Response, String> {
    let mut stream = rivet_windows::pipe::PipeStream::connect(pipe)?;
    let req = rivet_ipc::RequestEnvelope {
        version: rivet_ipc::PROTOCOL_VERSION,
        request_id: 1,
        request,
    };
    rivet_ipc::write_frame(&mut stream, &req)?;
    let resp: rivet_ipc::ResponseEnvelope =
        rivet_ipc::read_frame(&mut stream).map_err(|e| format!("{e:?}"))?;
    resp.result.map_err(|e| format!("Ошибка службы: {e:?}"))
}

fn ipc_revision(pipe: &str) -> Result<Option<i64>, String> {
    match ipc_send(pipe, rivet_ipc::Request::GetStatus)? {
        rivet_ipc::Response::Status {
            active_revision, ..
        } => Ok(active_revision),
        other => Err(format!("Неожиданный ответ службы: {other:?}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Ошибка: {e}");
            ExitCode::FAILURE
        }
    }
}
