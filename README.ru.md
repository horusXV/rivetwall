<h1 align="center">Rivetwall</h1>

<p align="center">
	<a href="https://github.com/horusXV/rivetwall/releases"><img src="https://img.shields.io/github/v/release/horusXV/rivetwall?style=flat-square&include_prereleases&label=version" /></a>
	<a href="https://github.com/horusXV/rivetwall/releases"><img src="https://img.shields.io/github/downloads/horusXV/rivetwall/total.svg?style=flat-square" /></a>
	<a href="https://github.com/horusXV/rivetwall/issues"><img src="https://img.shields.io/github/issues-raw/horusXV/rivetwall.svg?style=flat-square&label=issues" /></a>
	<a href="https://github.com/horusXV/rivetwall/blob/master/LICENSE"><img src="https://img.shields.io/github/license/horusXV/rivetwall?style=flat-square" /></a>
</p>

<p align="center">
	<i>Современный форк <a href="https://github.com/henrypp/simplewall">simplewall</a> на Rust и GPUI для Windows Filtering Platform (WFP).</i>
</p>

<p align="center">
	<a href="README.md">English</a> · <b>Русский</b>
</p>

-------

<p align="center">
	<picture>
		<source media="(prefers-color-scheme: dark)" srcset="images/rivetwall-apps-dark.png" />
		<source media="(prefers-color-scheme: light)" srcset="images/rivetwall-apps-light.png" />
		<img src="images/rivetwall-apps-light.png" alt="Приложения в Rivetwall с трёхпозиционным доступом и настройками по зонам" />
	</picture>
</p>

<details>
<summary>Ещё скриншоты — светлая и тёмная темы (приложения, правила, редактор, настройки, MCP)</summary>

#### Приложения (Светлая / Тёмная)
![Приложения Rivetwall — светлая тема](images/rivetwall-apps-light.png)
![Приложения Rivetwall — тёмная тема](images/rivetwall-apps-dark.png)

#### Правила (Светлая / Тёмная)
![Правила Rivetwall — светлая тема](images/rivetwall-rules-light.png)
![Правила Rivetwall — тёмная тема](images/rivetwall-rules-dark.png)

#### Редактор правила (Светлая / Тёмная)
![Редактор правила Rivetwall — светлая тема](images/rivetwall-editor-light.png)
![Редактор правила Rivetwall — тёмная тема](images/rivetwall-editor-dark.png)

#### Настройки (Светлая / Тёмная)
![Настройки Rivetwall — светлая тема](images/rivetwall-settings-light.png)
![Настройки Rivetwall — тёмная тема](images/rivetwall-settings-dark.png)

#### Доступ для ИИ / MCP (Светлая / Тёмная)
![Настройки MCP Rivetwall — светлая тема](images/rivetwall-mcp-light.png)
![Настройки MCP Rivetwall — тёмная тема](images/rivetwall-mcp-dark.png)

</details>

### Описание
**Rivetwall** — форк [simplewall](https://github.com/henrypp/simplewall), полностью переписанный на **Rust** с интерфейсом на **GPUI**. Включает базовую функциональность simplewall по настройке [Windows Filtering Platform (WFP)](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page) и добавляет современные инструменты контроля трафика, диагностики и интеграции с ИИ.

### Nota bene
Как и simplewall, Rivetwall **не является** оболочкой над встроенным Брандмауэром Windows и не взаимодействует с ним. Приложение работает напрямую через Windows Filtering Platform (WFP) — системный API фильтрации сетевого трафика Windows.

### Что нового по сравнению с simplewall
*(Базовые возможности simplewall уже входят в Rivetwall и ниже не повторяются.)*

- **Переписан на Rust с интерфейсом GPUI:** аппаратное ускорение, светлая/тёмная/системная тема Windows, настройка акцентного цвета (включая системный), **полная локализация (английский и русский языки)** с автоопределением и мгновенным переключением, настройки по разделам с живым поиском (`Ctrl+F`), защита от запуска второго экземпляра.
- **Контроль доступа по сетевым зонам:** независимые решения (`Авто / Да / Нет`) для `localhost`, `LAN`, `Link-Local`, `VPN / CGNAT` и `WAN` без создания ручных правил, плюс трёхпозиционный общий доступ (`Разрешить | По умолч. | Запретить`) с явным статусом «Заблокировано».
- **Сетевые режимы поверх правил:** быстрое переключение профилей *Обычный*, *Публичная сеть* (блок всех входящих), *Только VPN* (блок прямого WAN) и *Офлайн* (полная блокировка) из настроек и меню трея.
- **Встроенный MCP-сервер для нейросетей:** подключение ИИ-ассистентов (T3 Code, Claude Desktop, Cursor, Codex и др.) по `stdio` JSON-RPC 2.0:
  - По умолчанию **строго на чтение** (10 инструментов: обзор WFP, приложения, зоны, правила, соединения, журнал блокировок, симуляция соединений, диагностика, системный инвентарь, история версий).
  - Опциональный переключатель **Read-Write** в *Настройки → Доступ для ИИ (MCP)* (выключен по умолчанию, включается на страх и риск пользователя) — открывает 7 инструментов изменения с автосохранением ревизии для отката.
- **Монитор активных соединений:** все состояния TCP и UDP в реальном времени, скорости `↓ / ↑` и общий трафик по каждому соединению (`GetPerTcpConnectionEStats`), зона сети, живой вердикт политики и **IPCheck** (страна, флаг, провайдер/ASN).
- **Умные уведомления о блокировках:** группировка по паре *(приложение, зона)*, отображение родительского процесса (`↳ parent.exe`), прокручиваемый список заблокированных адресов, быстрые точечные правила (*Только адрес:порт*, *Только \*:порт*, кнопка создания правила), отключаемый мягкий звук и тихий режим в полноэкранных приложениях.
- **Отдельный «Лог пакетов» и настраиваемые таблицы:** неагрегированный поток пакетов WFP, локальное время Windows, иконки `.exe`, подписи известных портов (`https`, `dns`, `mdns`, `rdp` и др.), сортировка, настройка столбцов, экспорт в CSV/JSON и ротация `events.log`.
- **Автосохранение и история версий в SQLite:** изменения сохраняются автоматически, каждая ревизия содержит краткий список отличий и восстанавливается в один клик. Поддерживается импорт профилей simplewall (`profile.xml` и `.swc`).
- **Проверка доступа и живая диагностика:** симулятор соединений без отправки пакетов (показывает точное правило/зону и причину решения) + автоматический поиск дубликатов, перекрытых правил, истёкших таймеров и отсутствующих `.exe` на диске.
- **Расширенный каталог системных правил:** 40 защищённых системных правил (включая ICMPv4/ICMPv6, раздельные IMAP/POP3/SMTP, DoT, QUIC, SSH, FTP, WireGuard, OpenVPN, STUN/WebRTC) и очистка отсутствующих приложений/всех таймеров в один клик.
- **Прямое обновление из приложения:** одна кнопка *Проверить → Обновить* со скачиванием EXE, проверкой SHA-256, заменой бинарника, перезапуском и откатом при ошибке.

### Системные требования
- Windows 10 / 11 (x64)
- Права администратора для управления фильтрами WFP

### Установка и обновление

#### Winget
```powershell
winget install horusXV.Rivetwall
```

#### Scoop
```powershell
scoop bucket add rivetwall https://github.com/horusXV/rivetwall
scoop install rivetwall/rivetwall
```

#### Скачать вручную
Скачайте установщик или портативную сборку на странице [Releases](https://github.com/horusXV/rivetwall/releases):

- `Rivetwall-X.Y.Z-setup.exe` — установщик Windows x64
- `Rivetwall-X.Y.Z-win64-portable.zip` — портативная версия (`Rivetwall.exe` + `rivet-cli.exe`)
- `Rivetwall-X.Y.Z-win64.exe` — отдельный исполняемый файл (используется автообновлением)

При включении защиты доступны два режима:
- **Постоянный режим** — фильтры сохраняются после перезагрузки до ручного отключения.
- **Временный режим** — фильтры сбрасываются после перезагрузки Windows.

Для обновления откройте **Настройки → Обновления** и нажмите **Проверить** (при наличии новой версии кнопка сменится на **Обновить**).

### Удаление
Как и в simplewall, удаление программы не снимает уже установленные постоянные фильтры WFP автоматически. Чтобы удалить все фильтры Rivetwall, нажмите **Отключить защиту** в главном окне или **Очистить WFP** в *Настройки → Профиль и обслуживание*.

### Командная строка и MCP
```text
Rivetwall.exe --mcp                         # запустить MCP-сервер по stdio
Rivetwall.exe --no-uac [путь\к\профилю.xml] # запустить без повышения прав (режим просмотра)
rivet-cli.exe mcp                           # консольный запуск MCP-сервера по stdio
```

Пример подключения в MCP-клиенте (T3 Code, Claude Desktop, Cursor, Codex):

```json
{
  "mcpServers": {
    "rivetwall": {
      "command": "C:\\Program Files\\Rivetwall\\Rivetwall.exe",
      "args": ["--mcp"]
    }
  }
}
```

### Сборка из исходников
Требуется Windows 10/11 (x64) и Rust toolchain (см. [rust-toolchain.toml](rust-toolchain.toml)):

```powershell
cargo build --release -p rivet-ui -p rivet-cli
```

Сборка установщика ([Inno Setup 6](https://jrsoftware.org/isinfo.php)) и отдельного EXE для автообновления:

```powershell
iscc installer\rivetwall.iss
.\installer\prepare-update.ps1
```

### FAQ

#### Q: Продолжают ли фильтры работать, если закрыть Rivetwall?
A: Да. В постоянном режиме установленные фильтры WFP работают в ядре Windows даже после выхода из приложения. По умолчанию нажатие крестика сворачивает окно в трей (настраивается в *Настройки → Окно и автозапуск*).

#### Q: Безопасно ли использовать Rivetwall вместе с Брандмауэром Windows?
A: Да. Они работают независимо друг от друга, отключать Брандмауэр Windows не требуется.

#### Q: Как откатить случайное изменение правил (в том числе сделанное нейросетью через MCP)?
A: Откройте **Настройки → Профиль и обслуживание → Версии**, выберите нужную ревизию, сравните отличия и восстановите её.

#### Q: Как посмотреть все установленные фильтры WFP в системе?
<details>
<summary>Выгрузить фильтры и состояние WFP через netsh (от имени администратора):</summary>

```bat
cd /d %USERPROFILE%\Desktop
netsh wfp show filters
netsh wfp show state
```

</details>

### Политика подписи кода (Code Signing Policy)
Бесплатная цифровая подпись кода предоставляется [SignPath.io](https://signpath.io/), сертификат — [SignPath Foundation](https://signpath.org/). Подробности о подписываемых файлах, сборке в CI, ролях команды и политике приватности описаны в [CODE_SIGNING.md](CODE_SIGNING.md).

---

Основано на [henrypp/simplewall](https://github.com/henrypp/simplewall). Распространяется под лицензией [GPL-3.0](LICENSE).  
По вопросам и багам Rivetwall обращайтесь в [Issues этого репозитория](https://github.com/horusXV/rivetwall/issues), а не в `henrypp/simplewall`.
