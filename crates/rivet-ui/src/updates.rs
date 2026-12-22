use super::*;
use crate::i18n::{is_en, t};
use rivet_windows::updates::{self as github, Release};

pub(super) enum State {
    Idle,
    Checking,
    Current,
    Available(Release),
    Downloading,
    Failed(String),
}
impl State {
    pub(super) fn available(&self) -> bool {
        matches!(self, Self::Available(_))
    }
    fn busy(&self) -> bool {
        matches!(self, Self::Checking | Self::Downloading)
    }
    fn message(&self) -> String {
        match self {
            Self::Idle => t("Стабильные выпуски на GitHub", "Stable releases on GitHub").into(),
            Self::Checking => t("Проверяем GitHub…", "Checking GitHub…").into(),
            Self::Current => t(
                "Установлена последняя стабильная версия",
                "You have the latest stable version",
            )
            .into(),
            Self::Available(r) => {
                if is_en() {
                    format!(
                        "Version {} is available. The app will restart.",
                        r.version()
                    )
                } else {
                    format!(
                        "Доступна версия {}. Приложение перезапустится.",
                        r.version()
                    )
                }
            }
            Self::Downloading => t(
                "Загружаем и проверяем обновление…",
                "Downloading and verifying update…",
            )
            .into(),
            Self::Failed(e) => {
                if is_en() {
                    format!("Update error · {e}")
                } else {
                    format!("Ошибка обновления · {e}")
                }
            }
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

    fn update_blocked(&self) -> bool {
        self.model.dirty()
            || self.failed_save.is_some()
            || self.editor.is_some()
            || self.alert_editors.iter().any(|e| e.upgrade().is_some())
            || self.file_input.is_some()
            || self.opening
    }

    fn install_update(&mut self, cx: &mut Context<Self>) {
        let State::Available(release) = &self.updater else {
            return;
        };
        if self.update_blocked() {
            self.notice = t(
                "Завершите редактирование и проверьте автосохранение",
                "Finish editing and check autosave",
            )
            .into();
            cx.notify();
            return;
        }
        let release = release.clone();
        let download = release.clone();
        self.updater = State::Downloading;
        cx.notify();
        cx.spawn(async move |view, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { download.download() })
                .await;
            let _ = view.update(cx, |d, cx| {
                if d.update_blocked() {
                    d.notice = t(
                        "Обновление отложено. Завершите редактирование и повторите попытку",
                        "Update postponed. Finish editing and try again",
                    )
                    .into();
                    d.updater = State::Available(release);
                } else {
                    match result.and_then(|file| file.install()) {
                        Ok(()) => {
                            d.exit_confirmed = true;
                            cx.quit();
                        }
                        Err(error) => d.updater = State::Failed(error),
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn update_controls(&self, cx: &mut Context<Self>) -> gpui::Div {
        let p = self.palette();
        let action = match self.updater {
            State::Available(_) => {
                theme::btn_primary("update-action", t("Обновить", "Update"), None, p)
                    .on_click(cx.listener(|d, _, _, cx| d.install_update(cx)))
            }
            State::Checking | State::Downloading => btn_soft(
                "update-action",
                if matches!(self.updater, State::Checking) {
                    t("Проверяем…", "Checking…")
                } else {
                    t("Обновляем…", "Updating…")
                },
                None,
                p,
            )
            .opacity(0.65)
            .cursor_default(),
            _ => btn_soft(
                "update-action",
                t("Проверить", "Check"),
                Some(I::RefreshCw),
                p,
            )
            .on_click(cx.listener(|d, _, _, cx| d.check_updates(cx))),
        };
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
                    .flex_1()
                    .min_w_0()
                    .gap_1()
                    .text_size(px(13.))
                    .text_color(rgb(p.text))
                    .child(format!(
                        "{} {}",
                        t("Текущая версия", "Current version"),
                        github::CURRENT
                    ))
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
            .child(action.flex_shrink_0())
    }
}
