#![forbid(unsafe_code)]
mod host;
use clap::Parser;
use rivet_core::Model;
use rivet_ipc::{AuthContext, ClientRole, Request};
use rivet_service::ServiceCore;
use rivet_wfp::MockWfpBackend;
use rivet_windows::scm;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(about = "Rivetwall Service • служба Windows и автономная проверка политики")]
#[command(group(clap::ArgGroup::new("operation").args(["service","status","start","stop","install","uninstall","self_test","live_wfp"])))]
struct Args {
    #[arg(long,hide=true,conflicts_with_all=["listen","profile"])]
    service: bool,
    /// Показать состояние в диспетчере служб Windows
    #[arg(long)]
    status: bool,
    /// Запустить зарегистрированную службу и применить её профиль
    #[arg(long)]
    start: bool,
    /// Остановить службу, сохранив фильтры Windows
    #[arg(long)]
    stop: bool,
    /// Путь к профилю simplewall (если не указан — встроенный демопрофиль)
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Выполнить автономную самопроверку IPC + компиляции WFP без изменения фильтров ОС
    #[arg(long)]
    self_test: bool,
    /// Слушать локальный Named Pipe (только локальные клиенты)
    #[arg(long)]
    #[arg(conflicts_with_all=["install","uninstall","status","start","stop","self_test"])]
    listen: Option<String>,
    /// Применять фильтры напрямую в Windows WFP (требуются права администратора)
    #[arg(long)]
    #[arg(requires="profile",conflicts_with_all=["self_test","install","uninstall"])]
    live_wfp: bool,
    /// Зарегистрировать RivetwallService в Windows SCM (с зависимостью от BFE)
    #[arg(long)]
    #[arg(requires="profile",conflicts_with_all=["self_test","uninstall"])]
    install: bool,
    /// Удалить RivetwallService из Windows SCM
    #[arg(long)]
    #[arg(conflicts_with = "self_test")]
    uninstall: bool,
}

fn run() -> Result<(), String> {
    let args = Args::parse();
    if args.service {
        return scm::dispatch(host::run);
    }
    if args.start || args.stop {
        scm::request_running(args.start)?;
    }
    if args.status || args.start || args.stop {
        println!("{} · {}", scm::SERVICE_NAME, scm::state()?.label());
        return Ok(());
    }
    if args.install {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let profile = args
            .profile
            .as_ref()
            .ok_or("Укажите профиль")?
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let model = Model::new(rivet_import::load(&profile)?);
        let snapshot = model.backup()?;
        Model::from_backup(&snapshot)?;
        scm::install_service(&exe, &snapshot)?;
        println!(
            "Служба {} зарегистрирована (зависимость BFE)",
            rivet_windows::scm::SERVICE_NAME
        );
        return Ok(());
    }
    if args.uninstall {
        rivet_windows::scm::uninstall_service()?;
        println!("Служба {} удалена", rivet_windows::scm::SERVICE_NAME);
        return Ok(());
    }
    let bytes = match &args.profile {
        Some(path) => rivet_import::read(path)?,
        None => include_bytes!("../../../fixtures/desktop.xml").to_vec(),
    };
    let profile = rivet_import::parse(&bytes)?;
    let model = Model::new(profile);
    let wfp_ok = rivet_windows::inspect(false).wfp.is_ok();
    if args.live_wfp {
        if scm::state()?.owns_policy() {
            return Err("Политикой управляет служба".into());
        }
        let backend = rivet_windows::wfp_live::LiveWfpBackend::open()?;
        let mut core = ServiceCore::new(model, None, backend, false, wfp_ok);
        let report = core.sync_backend().map_err(|e| e.to_string())?;
        println!(
            "rivet-service v{} (WFP АКТИВЕН) • добавлено фильтров: {}, удалено: {}",
            env!("CARGO_PKG_VERSION"),
            report.added,
            report.removed
        );
        if let Some(pipe_name) = args.listen {
            println!("Слушаю локальный канал {pipe_name} (PIPE_REJECT_REMOTE_CLIENTS)…");
            loop {
                if let Err(e) = rivet_service::serve_pipe_once(&pipe_name, &mut core) {
                    eprintln!("Ошибка IPC: {e}");
                }
            }
        }
        return Ok(());
    }

    let mut core = ServiceCore::new(model, None, MockWfpBackend::default(), true, wfp_ok);
    let report = core.sync_backend().map_err(|e| e.to_string())?;

    println!(
        "rivet-service v{} (симуляция) • WFP сеанс: {} • скомпилировано фильтров: {}",
        env!("CARGO_PKG_VERSION"),
        if wfp_ok {
            "доступен"
        } else {
            "недоступен"
        },
        report.added
    );

    if args.self_test {
        let admin = AuthContext {
            sid: "S-1-5-32-544".into(),
            session_id: 1,
            role: ClientRole::Admin,
        };
        let status = core
            .handle(&admin, Request::GetStatus)
            .map_err(|e| format!("{e:?}"))?;
        let plan = core
            .handle(&admin, Request::GetCompiledPlan)
            .map_err(|e| format!("{e:?}"))?;
        println!("Самопроверка OK: {status:?}");
        println!("План OK: {plan:?}");
    }
    if let Some(pipe_name) = args.listen {
        println!("Слушаю локальный канал {pipe_name} (PIPE_REJECT_REMOTE_CLIENTS)…");
        loop {
            if let Err(e) = rivet_service::serve_pipe_once(&pipe_name, &mut core) {
                eprintln!("Ошибка IPC: {e}");
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Ошибка службы: {e}");
            ExitCode::FAILURE
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scm_commands_do_not_mix_with_console_modes() {
        for flag in ["--service", "--start", "--stop", "--status"] {
            assert!(Args::try_parse_from(["service", flag, "--self-test"]).is_err());
            assert!(Args::try_parse_from(["service", flag, "--listen", "pipe"]).is_err());
        }
        assert!(
            Args::try_parse_from(["service", "--service", "--profile", "profile.xml"]).is_err()
        );
    }
    #[test]
    fn live_and_install_require_explicit_profile() {
        for flag in ["--live-wfp", "--install"] {
            assert!(Args::try_parse_from(["service", flag]).is_err());
            assert!(Args::try_parse_from(["service", flag, "--profile", "policy.xml"]).is_ok());
        }
    }
    #[test]
    fn self_test_never_mutates_windows() {
        for flag in ["--live-wfp", "--install", "--uninstall"] {
            assert!(
                Args::try_parse_from(["service", "--self-test", flag, "--profile", "policy.xml"])
                    .is_err()
            );
        }
    }
}
