# Technical References

Re-check official documentation during implementation. Windows and preview tooling can change.

## GitHub
- [Profile contributions reference](https://docs.github.com/en/account-and-profile/reference/profile-contributions-reference) — official repository / commit / issue / PR contribution criteria.

## Windows Sandbox
- [Configure Windows Sandbox](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file) — `.wsb` configuration, network, mapped folders, logon command and memory.
- [Windows Sandbox overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/) — requirements and platform behavior.

## Windows application tooling
- [Windows App Development CLI](https://learn.microsoft.com/en-us/windows/apps/dev-tools/winapp-cli) — current WinApp CLI overview; currently public preview, so optional only.
- [WinApp CLI Sandbox execution](https://learn.microsoft.com/en-us/windows/apps/dev-tools/winapp-cli/sandbox-execution) — launch / inspect / automate apps in Sandbox and collect evidence.
- [Windows UI Automation](https://learn.microsoft.com/en-us/windows/win32/winauto/entry-uiauto-win32) — native UI automation model.

## Installer / Tauri
- [Windows Installer major upgrades](https://learn.microsoft.com/en-us/windows/win32/msi/major-upgrades) — MSI upgrade behavior.
- [Preparing an app for future major upgrades](https://learn.microsoft.com/en-us/windows/win32/msi/preparing-an-application-for-future-major-upgrades) — UpgradeCode / version metadata.
- [Tauri Windows Installer](https://v2.tauri.app/distribute/windows-installer/) — MSI / NSIS packaging.
- [Tauri Updater](https://v2.tauri.app/plugin/updater/) — signatures / update artifacts. Signature verification does not prove application data continuity.
- [Tauri Shell plugin](https://tauri.app/plugin/shell/) — process APIs and capability permissions; do not expose broad execute permissions to webview.

Record tested Windows, Rust, Tauri, Python, Node, WinApp CLI (if used) and Sandbox versions in support matrix / run manifest.
