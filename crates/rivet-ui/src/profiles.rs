//! Profile loading, atomic default profile persistence, and Import modal (Dark & Light aware).
use super::*;
use theme::{btn_ghost, btn_primary, btn_soft, icon};

pub(super) struct Loaded {
    pub model: Model,
    pub source: Option<std::path::PathBuf>,
    pub store: Result<Store, String>,
    pub versions: Vec<Revision>,
    pub title: String,
    pub notice: String,
}

pub(super) fn default_profile_path() -> Option<std::path::PathBuf> {
    let root = std::env::var_os("LOCALAPPDATA")?;
    Some(
        std::path::PathBuf::from(root)
            .join("Rivetwall")
            .join("profile.json"),
    )
}

pub(super) fn load(file: Option<std::path::PathBuf>) -> Result<Loaded, String> {
    load_profile(file, true)
}

fn load_profile(file: Option<std::path::PathBuf>, resume: bool) -> Result<Loaded, String> {
    let (bytes, title, seed_defaults) = match &file {
        Some(p) if p.as_os_str().is_empty() => (
            include_bytes!("../../../fixtures/empty.xml").to_vec(),
            i18n::t("Новый профиль", "New profile").into(),
            true,
        ),
        Some(p) => (
            rivet_import::read(p)?,
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| i18n::t("Профиль", "Profile").into()),
            false,
        ),
        None => {
            if let Some(local) = default_profile_path().map(|p| {
                if p.exists() {
                    p
                } else {
                    p.with_extension("xml")
                }
            }) && local.is_file()
            {
                (
                    rivet_import::read(&local)?,
                    i18n::t("Мой профиль", "My profile").into(),
                    false,
                )
            } else {
                (
                    include_bytes!("../../../fixtures/empty.xml").to_vec(),
                    i18n::t("Мой профиль", "My profile").into(),
                    true,
                )
            }
        }
    };
    let mut import_notice = String::new();
    let mut model = if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        Model::from_backup(&bytes)?
    } else if file.is_some() && !seed_defaults {
        let (profile, report) = rivet_import::analyze(&bytes)?;
        let fmt_label = match report.format {
            rivet_import::ContainerFormat::PlainXml => "XML",
            rivet_import::ContainerFormat::Utf8BomXml => "XML (UTF-8 BOM)",
            rivet_import::ContainerFormat::SwcContainer { .. } => "SWC",
        };
        import_notice = if i18n::is_en() {
            format!(
                "Imported {fmt_label} v{}: {} apps ({} allowed), {} rules ({} disabled)",
                report.xml_version,
                report.apps_count,
                report.allowed_apps_count,
                report.enabled_rules_count + report.disabled_rules_count,
                report.disabled_rules_count
            )
        } else {
            format!(
                "Импорт {fmt_label} v{}: {} прил. ({} разр.), {} правил ({} откл.)",
                report.xml_version,
                report.apps_count,
                report.allowed_apps_count,
                report.enabled_rules_count + report.disabled_rules_count,
                report.disabled_rules_count
            )
        };
        Model::new(profile)
    } else {
        Model::new(rivet_import::parse(&bytes)?)
    };
    if seed_defaults {
        model.ensure_system_rules();
        let snap = rivet_windows::inspect(false);
        if let Ok(programs) = snap.programs {
            for item in programs.into_iter().take(40) {
                let _ = model.add_app(&item.identity);
            }
        }
        let data = model.backup()?;
        if file.is_none()
            && let Some(local) = default_profile_path()
            && let Some(parent) = local.parent()
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            rivet_import::write_atomic(&local, &data)?;
        }
        model = Model::from_backup(&data)?;
    }
    let store = rivet_core::storage(if file.is_none() {
        b"rivetwall:local-profile:v1"
    } else {
        &bytes
    });
    let mut versions = vec![];
    let mut notice = import_notice;
    let init = (|| -> Result<(), String> {
        let db = store.as_ref().map_err(Clone::clone)?;
        versions = db.list()?;
        if file.is_none() {
            model.head = versions.first().map(|v| v.id);
        } else if resume && !seed_defaults {
            model.load_head(db)?;
            if let Some(id) = model.head {
                if notice.is_empty() {
                    notice = if i18n::is_en() {
                        format!("Version #{id}")
                    } else {
                        format!("Версия №{id}")
                    };
                } else {
                    notice = if i18n::is_en() {
                        format!("{notice} · version #{id}")
                    } else {
                        format!("{notice} · версия №{id}")
                    };
                }
            }
        }
        Ok(())
    })();
    if let Err(e) = init {
        notice = if i18n::is_en() {
            format!("History error · {e}")
        } else {
            format!("Ошибка истории · {e}")
        };
    }

    model.complete_system_catalog();
    Ok(Loaded {
        source: file,
        model,
        store,
        versions,
        title,
        notice,
    })
}

impl Desktop {
    pub(super) fn backup(&mut self) {
        let result = (|| -> Result<String, String> {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let file = default_profile_path()
                .ok_or(i18n::t("Нет LOCALAPPDATA", "LOCALAPPDATA not set"))?
                .with_file_name(format!("backup-{now}.json"));
            std::fs::create_dir_all(file.parent().unwrap()).map_err(|e| e.to_string())?;
            rivet_import::write_atomic(&file, &self.model.backup()?)?;
            Ok(if i18n::is_en() {
                format!("Backup · {}", file.display())
            } else {
                format!("Копия · {}", file.display())
            })
        })();
        self.notice = result.unwrap_or_else(|e| e);
    }
    pub(super) fn add_exe_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let response = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                i18n::t(
                    "Добавить исполняемый файл (.exe)",
                    "Add executable file (.exe)",
                )
                .into(),
            ),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = response.await
                && !paths.is_empty()
            {
                let path = paths.remove(0).to_string_lossy().into_owned();
                let _ = this.update_in(cx, |this, window, cx| {
                    match this.model.add_app(&path) {
                        Ok(idx) => {
                            this.current = idx;
                            this.inspector_open = true;
                            this.app_filter = table::AppFilter::All;
                            this.clear_search(window, cx);
                            this.switch(Tab::Apps);
                            this.refresh(cx);
                            this.notice = if i18n::is_en() {
                                format!("Added: {}", basename(&path))
                            } else {
                                format!("Добавлено: {}", basename(&path))
                            };
                        }
                        Err(e) => this.notice = e,
                    }
                    cx.notify()
                });
            }
        })
        .detach();
    }

    pub(super) fn show_open(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.file_input = Some(cx.new(|cx| {
            InputState::new(window, cx).placeholder(i18n::t(
                r"C:\Profiles\profile.xml или profile.swc",
                r"C:\Profiles\profile.xml or profile.swc",
            ))
        }));
        cx.notify()
    }

    pub(super) fn open_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let input = self.file_input.as_ref().unwrap();
        let header = div()
            .flex()
            .items_center()
            .gap_2()
            .px_4()
            .h(px(48.))
            .rounded_t_xl()
            .bg(rgb(p.surface_alt))
            .border_b_1()
            .border_color(rgb(p.border))
            .child(icon(I::FolderOpen, p.accent))
            .child(
                div()
                    .text_size(px(14.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(p.text))
                    .child(i18n::t("Импорт профиля", "Import Profile")),
            )
            .child(div().flex_1())
            .child(
                btn_ghost("close-open", "", Some(I::X), p).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.file_input = None;
                        this.notice.clear();
                        cx.notify()
                    },
                )),
            );

        let body = div()
            .flex()
            .flex_col()
            .px_4()
            .py_4()
            .gap_3()
            .bg(rgb(p.surface))
            .child(div().text_color(rgb(p.text_secondary)).child(i18n::t(
                "Выберите XML или контейнер .swc simplewall (с проверкой SHA-256) либо резервную копию JSON. Профиль будет сохранён и применён. Исходный файл не изменится.",
                "Choose a simplewall XML or .swc container (with SHA-256 check), or a JSON backup. The profile will be saved and applied. The source file will not be modified.",
            )))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(input).small().cleanable(true)),
                    )
                    .child(
                        btn_soft(
                            "browse",
                            i18n::t("Обзор…", "Browse…"),
                            Some(I::FolderOpen),
                            p,
                        ).on_click(cx.listener(
                            |this, _, w, cx| {
                                if !this.opening {
                                    this.pick_profile(None, w, cx)
                                }
                            },
                        )),
                    ),
            )
            .when(!self.notice.is_empty(), |v| {
                v.child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded_lg()
                        .bg(rgb(p.red_soft))
                        .border_1()
                        .border_color(rgb(p.red_border))
                        .text_size(px(12.))
                        .text_color(rgb(p.red))
                        .child(self.notice.clone()),
                )
            });

        let footer = div()
            .flex()
            .items_center()
            .gap_2()
            .px_4()
            .py_3()
            .rounded_b_xl()
            .bg(rgb(p.surface_alt))
            .border_t_1()
            .border_color(rgb(p.border))
            .child(
                btn_primary("load", i18n::t("Импортировать", "Import"), None, p).on_click(
                    cx.listener(|this, _, w, cx| {
                        if this.opening {
                            return;
                        }
                        let path = this.file_input.as_ref().unwrap().read(cx).value();
                        let path = path.trim().trim_matches('"');
                        if path.is_empty() {
                            this.notice = i18n::t("Введите путь к файлу", "Enter file path").into();
                            cx.notify();
                            return;
                        }
                        this.pick_profile(Some(path.into()), w, cx)
                    }),
                ),
            )
            .child(
                btn_soft(
                    "empty",
                    i18n::t("Новый профиль", "New Profile"),
                    Some(I::FileText),
                    p,
                )
                .on_click(cx.listener(|this, _, w, cx| {
                    if !this.opening {
                        this.pick_profile(Some(std::path::PathBuf::new()), w, cx)
                    }
                })),
            )
            .child(div().flex_1())
            .child(
                btn_ghost("back", i18n::t("Отмена", "Cancel"), None, p).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.file_input = None;
                        this.notice.clear();
                        cx.notify()
                    },
                )),
            );

        div()
            .flex()
            .flex_col()
            .child(header)
            .child(body)
            .child(footer)
    }

    fn pick_profile(
        &mut self,
        direct: Option<std::path::PathBuf>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let response = direct.is_none().then(|| {
            cx.prompt_for_paths(gpui::PathPromptOptions {
                files: true,
                directories: false,
                multiple: false,
                prompt: Some(i18n::t("Выбрать профиль", "Select profile").into()),
            })
        });
        self.opening = true;
        cx.spawn_in(window, async move |this, cx| {
            let result = if let Some(path) = direct {
                Some(
                    cx.background_executor()
                        .spawn(async move { load_profile(Some(path), false) })
                        .await,
                )
            } else {
                match response.unwrap().await {
                    Ok(Ok(Some(mut paths))) if !paths.is_empty() => {
                        let path = paths.remove(0);
                        let _ = this.update_in(cx, |this, window, cx| {
                            if let Some(input) = &this.file_input {
                                input.update(cx, |s, cx| {
                                    s.set_value(path.to_string_lossy().into_owned(), window, cx)
                                });
                                this.notice.clear();
                            }
                        });
                        None
                    }
                    Ok(Err(e)) => Some(Err(e.to_string())),
                    _ => None,
                }
            };
            let _ = this.update_in(cx, |this, window, cx| {
                this.opening = false;
                if this.file_input.is_none() {
                    cx.notify();
                    return;
                }
                match result {
                    Some(Ok(_)) if this.model.dirty() || this.editor.is_some() => {
                        this.notice = i18n::t(
                            "Сначала завершите редактирование профиля",
                            "Finish editing the profile first",
                        )
                        .into()
                    }
                    Some(Ok(data)) => {
                        if let Err(error) = data.model.backup() {
                            this.notice = if i18n::is_en() {
                                format!("Profile not opened · {error}")
                            } else {
                                format!("Профиль не открыт · {error}")
                            };
                            cx.notify();
                            return;
                        }
                        this.file_input = None;
                        // Import is an edit of the current profile. Retain its revision
                        // history so the user can restore the pre-import version.
                        this.model.doc = data.model.doc;
                        this.model.rebuild();

                        this.inspector_open = false;
                        this.missing.clear();
                        this.refresh(cx);
                        this.title = data.title;
                        match this.save() {
                            Ok(()) if !data.notice.is_empty() => this.notice = data.notice,
                            Ok(()) => {}
                            Err(e) => this.notice = e,
                        }
                        this.current = 0;
                        this.selected_rule = None;
                        this.app_filter = table::AppFilter::All;
                        this.rule_filter = table::RuleFilter::All;
                        this.rule_section = RuleSection::User;
                        this.query.update(cx, |s, cx| s.set_value("", window, cx));
                        this.target.update(cx, |s, cx| s.set_value("", window, cx));
                        this.switch(Tab::Apps)
                    }
                    Some(Err(e)) => {
                        this.notice = if i18n::is_en() {
                            format!("Profile not opened · {e}")
                        } else {
                            format!("Профиль не открыт · {e}")
                        }
                    }
                    None => {}
                }
                cx.notify()
            });
        })
        .detach()
    }
}
