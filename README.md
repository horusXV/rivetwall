<h1 align="center">Rivetwall</h1>

<p align="center">
	<a href="https://github.com/horusXV/rivetwall/releases"><img src="https://img.shields.io/github/v/release/horusXV/rivetwall?style=flat-square&include_prereleases&label=version" /></a>
	<a href="https://github.com/horusXV/rivetwall/releases"><img src="https://img.shields.io/github/downloads/horusXV/rivetwall/total.svg?style=flat-square" /></a>
	<a href="https://github.com/horusXV/rivetwall/issues"><img src="https://img.shields.io/github/issues-raw/horusXV/rivetwall.svg?style=flat-square&label=issues" /></a>
	<a href="https://github.com/horusXV/rivetwall/blob/master/LICENSE"><img src="https://img.shields.io/github/license/horusXV/rivetwall?style=flat-square" /></a>
</p>

<p align="center">
	<i>A modern Rust &amp; GPUI fork of <a href="https://github.com/henrypp/simplewall">simplewall</a> for Windows Filtering Platform (WFP).</i>
</p>

<p align="center">
	<b>English</b> · <a href="README.ru.md">Русский</a>
</p>

<p align="center">
	<picture>
		<source media="(prefers-color-scheme: dark)" srcset="images/en/rivetwall-apps-dark.png" />
		<source media="(prefers-color-scheme: light)" srcset="images/en/rivetwall-apps-light.png" />
		<img src="images/en/rivetwall-apps-light.png" alt="Rivetwall Apps view with 3-state access control and per-zone permissions" />
	</picture>
</p>

<details>
<summary>More screenshots — Light &amp; Dark themes (apps, rules, editor, settings, MCP)</summary>

#### Apps (Light / Dark)
![Rivetwall Apps — Light theme](images/en/rivetwall-apps-light.png)
![Rivetwall Apps — Dark theme](images/en/rivetwall-apps-dark.png)

#### Rules (Light / Dark)
![Rivetwall Rules — Light theme](images/en/rivetwall-rules-light.png)
![Rivetwall Rules — Dark theme](images/en/rivetwall-rules-dark.png)

#### Rule Editor (Light / Dark)
![Rivetwall Rule Editor — Light theme](images/en/rivetwall-editor-light.png)
![Rivetwall Rule Editor — Dark theme](images/en/rivetwall-editor-dark.png)

#### Settings (Light / Dark)
![Rivetwall Settings — Light theme](images/en/rivetwall-settings-light.png)
![Rivetwall Settings — Dark theme](images/en/rivetwall-settings-dark.png)

#### AI Access / MCP (Light / Dark)
![Rivetwall MCP Settings — Light theme](images/en/rivetwall-mcp-light.png)
![Rivetwall MCP Settings — Dark theme](images/en/rivetwall-mcp-dark.png)

</details>

### Description
**Rivetwall** is a fork of [simplewall](https://github.com/henrypp/simplewall) rewritten from scratch in **Rust** with a **GPUI** interface. It includes simplewall's core functionality for configuring [Windows Filtering Platform (WFP)](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page) and adds modern traffic control, diagnostics, and AI integration features.

### Nota bene
Like simplewall, Rivetwall is **not** a UI over Windows Firewall and does not interact with it in any way. It works directly over Windows Filtering Platform (WFP) — the built-in Windows API and system services for network filtering.

### What's new compared to simplewall
*(Core simplewall features are already included in Rivetwall and are not repeated below.)*

- **Rewritten in Rust with a GPUI interface:** hardware-accelerated UI, Light / Dark / Windows system theme, customizable accent color (including Windows accent), **full English & Russian localization** (`System / Русский / English` with instant live switching), categorized settings with live search (`Ctrl+F`), and single-instance protection.
- **Per-zone access control:** independent decisions (`Auto / Allow / Block`) for `localhost`, `LAN`, `Link-Local`, `VPN / CGNAT`, and `WAN` without creating custom rules, plus a 3-state general access control (`Allow | Default | Block`) with an explicit `Blocked` state.
- **Network restriction profiles on top of rules:** instant switching between *Standard*, *Public* (blocks all inbound traffic), *VPN Only* (blocks direct WAN), and *Offline* (emergency full block) from Settings or the system tray menu.
- **Built-in MCP server for AI assistants:** connect MCP clients (T3 Code, Claude Desktop, Cursor, Codex, etc.) over `stdio` JSON-RPC 2.0:
  - **Strictly read-only by default** (10 tools: WFP overview, apps, zones, rules, live connections, blocked events, connection simulator, diagnostics, system inventory, and profile history).
  - Optional **Read-Write** toggle in *Settings → AI Access (MCP)* (disabled by default, enabled at the user's own risk) exposing 7 write tools with automatic profile revision snapshots for rollback.
- **Live Connections monitor:** all TCP states and UDP sockets in real time, per-connection `↓ / ↑` speeds and total traffic (`GetPerTcpConnectionEStats`), network zone, live policy verdict, and **IPCheck** (country, flag, ISP/ASN).
- **Smart block notifications:** grouped by *(app, zone)*, shows parent process (`↳ parent.exe`), scrollable list of blocked endpoints, quick scoped rules (*Address:port only*, *\*:port only*, rule creation button), optional subtle notification sound, and silent mode in fullscreen apps/games.
- **Dedicated Packet Log & customizable tables:** unaggregated WFP packet stream, Windows local time, `.exe` icons, well-known port labels (`https`, `dns`, `mdns`, `rdp`, etc.), sorting, per-table column visibility, CSV/JSON export, and `events.log` rotation.
- **Autosave & SQLite profile history:** edits save automatically; each revision includes a concise change summary and one-click rollback. Supports importing simplewall profiles (`profile.xml` and `.swc`).
- **Access simulator & live diagnostics:** test hypothetical connections without sending packets (shows the exact matching rule/zone and reason) plus automatic detection of duplicate rules, shadowed rules, expired timers, and missing `.exe` files on disk.
- **Expanded system rules catalog:** 40 protected system rules (including ICMPv4/ICMPv6, separate IMAP/POP3/SMTP, DoT, QUIC, SSH, FTP, WireGuard, OpenVPN, STUN/WebRTC) and one-click cleanup for missing apps and all active timers.
- **Direct in-app updates:** a single *Check → Update* button that downloads the standalone executable, verifies SHA-256, replaces itself, restarts, and rolls back on failure.

### System requirements
- Windows 10 / 11 (x64)
- Administrator rights to manage WFP filters

### Installation & updates

#### Winget
```powershell
winget install horusXV.Rivetwall
```

#### Scoop
```powershell
scoop bucket add rivetwall https://github.com/horusXV/rivetwall
scoop install rivetwall/rivetwall
```

#### Manual download
Download the installer or portable archive from [Releases](https://github.com/horusXV/rivetwall/releases):

- `Rivetwall-X.Y.Z-setup.exe` — Windows x64 installer
- `Rivetwall-X.Y.Z-win64-portable.zip` — portable bundle (`Rivetwall.exe` + `rivet-cli.exe`)
- `Rivetwall-X.Y.Z-win64.exe` — standalone executable (used by the built-in updater)

When enabling protection, two modes are available:
- **Permanent mode** — filters persist across reboots until manually disabled.
- **Temporary mode** — filters are cleared on the next Windows reboot.

To update from inside the app, open **Settings → Updates** and click **Check** (if a newer version is available, the button changes to **Update**).

### Uninstall
Like simplewall, uninstalling Rivetwall does not automatically remove permanent WFP filters. To remove all filters created by Rivetwall, click **Disable protection** in the main window or **Clean WFP** under *Settings → Profile & Maintenance*.

### Command line & MCP
```text
Rivetwall.exe --mcp                         # run the MCP server over stdio
Rivetwall.exe --no-uac [path\to\profile.xml] # launch without elevation (preview mode)
rivet-cli.exe mcp                           # console MCP server over stdio
```

Example MCP client configuration (T3 Code, Claude Desktop, Cursor, Codex):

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

### Building from source
Requires Windows 10/11 (x64) and the Rust toolchain (see [rust-toolchain.toml](rust-toolchain.toml)):

```powershell
cargo build --release -p rivet-ui -p rivet-cli
```

Building the installer ([Inno Setup 6](https://jrsoftware.org/isinfo.php)) and standalone updater binary:

```powershell
iscc installer\rivetwall.iss
.\installer\prepare-update.ps1
```

### FAQ

#### Q: Are connections still blocked when Rivetwall is closed?
A: Yes. In permanent mode, installed WFP filters stay active in the Windows kernel even after Rivetwall exits. By default, clicking the close button minimizes the window to the system tray (configurable in *Settings → Window & Autostart*).

#### Q: Is it safe to use Rivetwall alongside Windows Firewall?
A: Yes. They operate independently, so you do not need to disable Windows Firewall.

#### Q: How do I roll back an accidental rule change (including changes made via MCP)?
A: Open **Settings → Profile & Maintenance → Versions**, pick a previous revision, inspect the diff, and restore it.

#### Q: How can I inspect all installed WFP filters in Windows?
<details>
<summary>Dump WFP filters and state using netsh (as Administrator):</summary>

```bat
cd /d %USERPROFILE%\Desktop
netsh wfp show filters
netsh wfp show state
```

</details>

### Code Signing Policy
Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/). See [CODE_SIGNING.md](CODE_SIGNING.md) for details on signed artifacts, build provenance, team roles, and privacy policy.

---

Based on [henrypp/simplewall](https://github.com/henrypp/simplewall). Licensed under [GPL-3.0](LICENSE).
