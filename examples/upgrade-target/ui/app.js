function renderPayload(payload) {
  const { identity, state_file, state } = payload;
  document.getElementById("app-name").textContent = identity.app_name;
  document.getElementById("app-id").textContent = identity.app_id;
  document.getElementById("version-badge").textContent = `v${identity.app_version}`;
  document.getElementById("schema-badge").textContent = `Schema v${identity.state_schema_version}`;
  document.getElementById("state-file-path").textContent = state_file;

  const sortText = state.preferences.default_sort ? ` | Sort: ${state.preferences.default_sort}` : "";
  const migrationText = state.migration
    ? ` | Migrated from v${state.migration.from_schema} (${state.migration.migrated_from_app_version})`
    : "";
  document.getElementById("preferences-summary").textContent =
    `Theme: ${state.preferences.theme} | Autosave: ${state.preferences.autosave_seconds}s | Folders: ${state.folders.length}${sortText}${migrationText}`;
  document.getElementById("status-message").textContent =
    `Loaded ${state.records.length} record(s) from persisted v${state.schema_version} state.`;

  const folderSelect = document.getElementById("note-folder");
  folderSelect.replaceChildren();
  const noneOpt = document.createElement("option");
  noneOpt.value = "";
  noneOpt.textContent = "(No folder)";
  folderSelect.appendChild(noneOpt);
  for (const folder of state.folders) {
    const opt = document.createElement("option");
    opt.value = folder.id;
    opt.textContent = `${folder.name} (${folder.id})`;
    folderSelect.appendChild(opt);
  }

  document.getElementById("record-count").textContent = String(state.records.length);
  const listEl = document.getElementById("records-list");
  listEl.replaceChildren();

  for (const record of state.records) {
    const li = document.createElement("li");
    li.className = "record-item";

    const titleEl = document.createElement("div");
    titleEl.className = "record-title";
    titleEl.textContent = `${record.title} (${record.id})`;

    const bodyEl = document.createElement("div");
    bodyEl.textContent = record.body;

    const metaEl = document.createElement("div");
    metaEl.className = "record-meta";
    const v2Details =
      typeof record.word_count === "number"
        ? ` | Words: ${record.word_count} | Priority: ${record.priority}`
        : "";
    metaEl.textContent = `Folder: ${record.folder_id ?? "none"} | Created: ${record.created_at}${v2Details}`;

    li.appendChild(titleEl);
    li.appendChild(bodyEl);
    li.appendChild(metaEl);
    listEl.appendChild(li);
  }
}

async function refreshState() {
  const statusEl = document.getElementById("status-message");
  const invoke = window.__TAURI__?.core?.invoke;
  if (!invoke) {
    statusEl.textContent = "Tauri IPC unavailable outside desktop shell.";
    return;
  }

  try {
    const payload = await invoke("get_state");
    renderPayload(payload);
  } catch (err) {
    statusEl.textContent = `Failed to load state: ${String(err)}`;
  }
}

window.addEventListener("DOMContentLoaded", () => {
  void refreshState();

  const form = document.getElementById("add-note-form");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const invoke = window.__TAURI__?.core?.invoke;
    if (!invoke) return;

    const titleEl = document.getElementById("note-title");
    const bodyEl = document.getElementById("note-body");
    const folderEl = document.getElementById("note-folder");
    const statusEl = document.getElementById("status-message");

    try {
      const payload = await invoke("add_note", {
        title: titleEl.value,
        body: bodyEl.value,
        folderId: folderEl.value || null,
      });
      titleEl.value = "";
      bodyEl.value = "";
      renderPayload(payload);
    } catch (err) {
      statusEl.textContent = `Failed to save note: ${String(err)}`;
    }
  });
});
