async function loadShellInfo() {
  const statusEl = document.getElementById("status-message");
  const versionEl = document.getElementById("version-badge");
  const schemaEl = document.getElementById("schema-badge");
  const appIdEl = document.getElementById("app-id");
  const appNameEl = document.getElementById("app-name");

  const invoke = window.__TAURI__?.core?.invoke;
  if (!invoke) {
    statusEl.textContent = "Tauri IPC unavailable outside desktop shell.";
    return;
  }

  try {
    const info = await invoke("get_app_info");
    appNameEl.textContent = info.app_name;
    appIdEl.textContent = info.app_id;
    versionEl.textContent = `v${info.app_version}`;
    schemaEl.textContent = `Schema v${info.state_schema_version}`;
    statusEl.textContent = `Ready (${info.app_name} v${info.app_version}).`;
  } catch (err) {
    statusEl.textContent = `Failed to load shell info: ${String(err)}`;
  }
}

window.addEventListener("DOMContentLoaded", () => {
  void loadShellInfo();
});
