use super::*;
use gpui_component::menu::{PopupMenu, PopupMenuItem as Item};

pub(super) fn copy(label: &'static str, text: String) -> Item {
    Item::new(label).icon(I::Copy).on_click(move |_, _, cx| {
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(text.clone()))
    })
}

pub(super) fn reveal(path: String) -> Item {
    // Do not run a command from a profile. Only reveal an existing local file.
    Item::new("Показать в проводнике")
        .icon(I::FolderOpen)
        .on_click(move |_, _, cx| {
            let p = std::path::Path::new(&path);
            if p.is_file() {
                cx.reveal_path(p)
            }
        })
}

pub(super) fn command(
    owner: &gpui::WeakEntity<Desktop>,
    label: impl Into<gpui::SharedString>,
    icon: I,
    run: impl Fn(&mut Desktop, &mut Window, &mut Context<Desktop>) + 'static,
) -> Item {
    let weak = owner.clone();
    Item::new(label.into())
        .icon(icon)
        .on_click(move |_, window, cx| {
            let _ = weak.update(cx, |this, cx| {
                run(this, window, cx);
                cx.notify()
            });
        })
}

pub(super) fn profile_menu(
    menu: PopupMenu,
    owner: &gpui::WeakEntity<Desktop>,
    index: usize,
    apps: bool,
    cx: &mut App,
) -> PopupMenu {
    let menu = menu.min_w(px(240.)).max_w(px(360.));
    let Some(entity) = owner.upgrade() else {
        return menu;
    };
    let d = entity.read(cx);
    let doc = &d.model.doc;
    let Some(&on) = doc.flags.get(index) else {
        return menu;
    };
    if apps {
        let Some(path) = doc.apps.get(index).cloned() else {
            return menu;
        };
        let count = d.rule_counts(index).0;
        let timed = path.clone();
        let cancel = d.timer_for(&path).is_some();

        let menu = menu
            .label(basename(&path).to_owned())
            .item(command(
                owner,
                if on {
                    "Сбросить к умолчанию"
                } else {
                    "Разрешить все сети"
                },
                if on { I::RefreshCw } else { I::Check },
                move |this, _, _| this.toggle(index, !on),
            ))
            .item(command(
                owner,
                "Заблокировать все сети",
                I::Ban,
                move |this, _, _| {
                    this.model.block_app_all(index);
                    this.current = index;
                    this.notice = "Доступ приложения заблокирован".into();
                },
            ))
            .item(
                command(
                    owner,
                    if cancel {
                        "Отменить таймер"
                    } else {
                        "Разрешить на 15 минут"
                    },
                    I::FileClock,
                    move |d, _, cx| d.change_timer(&timed, (!cancel).then_some(15), cx),
                )
                .disabled(!cancel && (on || !d.filtering)),
            )
            .item(command(
                owner,
                "Создать правило…",
                I::Plus,
                move |this, w, cx| {
                    this.current = index;
                    this.edit(false, w, cx)
                },
            ))
            .item(
                command(
                    owner,
                    "Показать правила",
                    I::ListChecks,
                    move |this, w, cx| this.show_rules(index, w, cx),
                )
                .disabled(count == 0),
            )
            .item(command(
                owner,
                "Проверить соединение",
                I::Network,
                move |this, w, cx| this.check_app(index, w, cx),
            ))
            .separator()
            .item(command(
                owner,
                "Пресет: только HTTPS (:443)",
                I::Shield,
                move |this, _, _| this.apply_app_preset(index, rivet_policy::AppPreset::HttpsOnly),
            ))
            .item(command(
                owner,
                "Пресет: только LAN",
                I::Globe,
                move |this, _, _| this.apply_app_preset(index, rivet_policy::AppPreset::LanOnly),
            ))
            .item(command(
                owner,
                "Пресет: только Localhost",
                I::Monitor,
                move |this, _, _| {
                    this.apply_app_preset(index, rivet_policy::AppPreset::LocalhostOnly)
                },
            ))
            .item(command(
                owner,
                "Пресет: полная блокировка",
                I::Ban,
                move |this, _, _| this.apply_app_preset(index, rivet_policy::AppPreset::BlockAll),
            ))
            .separator()
            .item(copy("Копировать путь", path.clone()))
            .item(copy("Копировать имя", basename(&path).to_owned()));
        // Local profile paths only. Disable Explorer / SHA-256 for absent demo entries.
        let exists = std::path::Path::new(&path).is_file();
        let hash_path = path.clone();
        menu.item(
            command(
                owner,
                "Подпись и SHA-256",
                I::FileText,
                move |this, _, cx| {
                    let info =
                        rivet_windows::identity::inspect_file(std::path::Path::new(&hash_path));
                    let sig = if info.signed {
                        "Подпись: валидна"
                    } else {
                        "Без цифровой подписи"
                    };
                    if let Some(hex) = info.sha256 {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(hex));
                        this.notice = format!("{sig} · SHA-256 скопирован");
                    } else {
                        this.notice = sig.into();
                    }
                },
            )
            .disabled(!exists),
        )
        .item(reveal(path).disabled(!exists))
        .separator()
        .item(
            command(
                owner,
                "Удалить из профиля",
                I::Trash,
                move |this, _, _| match this.model.remove_app(index) {
                    Ok(removed) => {
                        this.current = this
                            .current
                            .min(this.model.doc.apps.len().saturating_sub(1));
                        this.selected_rule = None;
                        this.notice = format!("Удалено: {}", basename(&removed));
                    }
                    Err(e) => this.notice = e,
                },
            )
            .danger(),
        )
    } else {
        let Some(id) = index.checked_sub(doc.apps.len()) else {
            return menu;
        };
        let Some(r) = doc.rules.get(id) else {
            return menu;
        };
        let allow = r.action == Action::Allow;
        let addr = r
            .remote
            .iter()
            .map(|e| e.input())
            .collect::<Vec<_>>()
            .join(";");
        menu.label(r.name.clone())
            .item(command(
                owner,
                "Изменить…",
                I::SlidersHorizontal,
                move |this, w, cx| {
                    this.selected_rule = Some(index);
                    this.edit(true, w, cx)
                },
            ))
            .item(command(
                owner,
                if on {
                    "Отключить правило"
                } else {
                    "Включить правило"
                },
                I::Check,
                move |this, _, _| this.toggle(index, !on),
            ))
            .item(command(
                owner,
                if allow {
                    "Сменить на «Блокировать»"
                } else {
                    "Сменить на «Разрешить»"
                },
                if allow { I::Ban } else { I::Check },
                move |this, _, _| this.toggle_rule_action(index),
            ))
            .item(command(
                owner,
                "Дублировать…",
                I::Copy,
                move |this, w, cx| this.duplicate(index, w, cx),
            ))
            .separator()
            .item(copy("Копировать название", r.name.clone()))
            .item(copy("Копировать адрес", addr))
            .when(!r.is_system, |m| {
                m.separator().item(
                    command(owner, "Удалить…", I::Trash, move |this, w, cx| {
                        this.confirm_delete(index, w, cx)
                    })
                    .danger(),
                )
            })
    }
}
