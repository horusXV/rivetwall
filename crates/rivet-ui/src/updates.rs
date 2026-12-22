use super::*;
use rivet_windows::updates::{self as github, Download, Package, Release};

pub(super) enum State {
    Idle,
    Checking,
    Current,
    Available(Release),
    Downloading,
    Ready(Download),
    Failed(String),
}
impl State {
    pub(super) fn available(&self) -> bool {
        matches!(self, Self::Available(_) | Self::Ready(_))
    }
    fn busy(&self) -> bool {
        matches!(self, Self::Checking | Self::Downloading)
    }
    fn message(&self) -> String {
        match self {
            Self::Idle => "Стабильные выпуски на GitHub".into(),
            Self::Checking => "Проверяем GitHub…".into(),
            Self::Current => "Установлена последняя стабильная версия".into(),
            Self::Available(r) => format!("Доступна версия {} для Windows x64", r.version()),
            Self::Downloading => "Загружаем файл и проверяем SHA-256…".into(),
            Self::Ready(d) if d.package() == Package::Portable => {
                "ZIP проверен. Закройте Rivetwall и распакуйте архив в папку программы.".into()
            }
            Self::Ready(_) => {
                "Установщик проверен. Для обновления потребуется закрыть Rivetwall.".into()
            }
            Self::Failed(e) => format!("Ошибка обновления · {e}"),
        }
    }
}

impl Desktop {
    pub(super) fn check_updates(&mut self, cx: &mut Context<Self>) {
        if self.updater.busy() {
            return;
        }
        self.updater = State::Checking;
        cx.notify();
        cx.spawn(async move |view, cx| {
            let result = cx
                .background_executor()
                .spawn(async { github::check() })
                .await;
            let _ = view.update(cx, |d, cx| {
                d.updater = match result {
                    Ok(Some(release)) => State::Available(release),
                    Ok(None) => State::Current,
                    Err(e) => State::Failed(e),
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn download_update(&mut self, package: Package, cx: &mut Context<Self>) {
        let State::Available(release) = &self.updater else {
            return;
        };
        let Some(asset) = release.asset(package).cloned() else {
            return;
        };
        self.updater = State::Downloading;
        cx.notify();
        cx.spawn(async move |view, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { asset.download() })
                .await;
            let _ = view.update(cx, |d, cx| {
                d.updater = match result {
                    Ok(file) => State::Ready(file),
                    Err(e) => State::Failed(e),
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn install_update(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.model.dirty() || self.editor.is_some() || self.file_input.is_some() || self.opening
        {
            self.notice = "Завершите редактирование и проверьте автосохранение".into();
            cx.notify();
            return;
        }
        let answer = w.prompt(
            gpui::PromptLevel::Warning,
            "Закрыть Rivetwall и запустить установщик?",
            Some("Временные разрешения могут прекратить действие при выходе."),
            &["Установить", "Отмена"],
            cx,
        );
        cx.spawn_in(w, async move |view, cx| {
            if !matches!(answer.await, Ok(0)) {
                return;
            }
            let _ = view.update_in(cx, |d, _, cx| {
                if d.model.dirty() || d.editor.is_some() || d.file_input.is_some() || d.opening {
                    d.notice = "Завершите редактирование и проверьте автосохранение".into();
                } else if let State::Ready(file) = &mut d.updater {
                    match file.launch() {
                        Ok(()) => {
                            d.exit_confirmed = true;
                            cx.quit();
                        }
                        Err(e) => d.notice = e,
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn update_controls(&self, cx: &mut Context<Self>) -> gpui::Div {
        let p = self.palette();
        let mut actions = div().flex().flex_wrap().gap_2().items_center();
        match &self.updater {
            State::Available(release) => {
                for (id, kind, label) in [
                    ("get-installer", Package::Setup, "Скачать установщик"),
                    ("get-zip", Package::Portable, "Скачать ZIP"),
                ] {
                    if release.asset(kind).is_some() {
                        actions =
                            actions.child(btn_soft(id, label, None, p).on_click(
                                cx.listener(move |d, _, _, cx| d.download_update(kind, cx)),
                            ));
                    }
                }
            }
            State::Ready(file) if file.package() == Package::Setup => {
                actions = actions.child(
                    theme::btn_primary("install-update", "Установить", None, p)
                        .on_click(cx.listener(|d, _, w, cx| d.install_update(w, cx))),
                );
            }
            State::Ready(file) => {
                let path = file.path().to_owned();
                actions = actions.child(
                    btn_soft("show-update", "Показать в папке", None, p)
                        .on_click(move |_, _, cx| cx.reveal_path(&path)),
                );
            }
            _ => {}
        }
        if !self.updater.busy() {
            actions = actions.child(
                btn_soft("check-update", "Проверить", Some(I::RefreshCw), p)
                    .on_click(cx.listener(|d, _, _, cx| d.check_updates(cx))),
            );
        }
        actions = actions.child(
            btn_ghost("releases", "GitHub", None, p)
                .on_click(|_, _, cx| cx.open_url(github::RELEASES)),
        );
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .text_size(px(13.))
                    .text_color(rgb(p.text))
                    .child(format!("Текущая версия {}", github::CURRENT))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(if matches!(self.updater, State::Failed(_)) {
                                p.red
                            } else if self.updater.available() {
                                p.accent
                            } else {
                                p.text_muted
                            }))
                            .child(self.updater.message()),
                    ),
            )
            .child(actions)
    }
}
