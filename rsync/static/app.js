"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { data: { roots: [], remotes: [], jobs: [], runs: [] }, pathTarget: null, pathRootTarget: null, pathRoot: "", pathRelative: "" };
let refreshTimer = null;

async function api(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { "Content-Type": "application/json", ...(options.headers || {}) } });
  const value = response.status === 204 ? {} : await response.json();
  if (!response.ok) throw new Error(value.error || `Request failed (${response.status})`);
  return value;
}

function notify(message, error = false) {
  const notice = $("#notice");
  notice.textContent = message;
  notice.classList.toggle("error", error);
  notice.hidden = false;
  window.setTimeout(() => { notice.hidden = true; }, 5500);
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);
}

async function refresh() {
  state.data = await api("/api/state");
  $("#migration-notices").innerHTML = (state.data.notices || []).map((notice) => `<p class="warning">${escapeHtml(notice)}</p>`).join("");
  renderRemotes();
  renderJobs();
  renderRuns();
  if (refreshTimer) window.clearTimeout(refreshTimer);
  if ((state.data.runs || []).some((run) => run.status === "running")) refreshTimer = window.setTimeout(() => refresh().catch(() => {}), 2000);
}

function renderRemotes() {
  const host = $("#remotes");
  host.replaceChildren();
  $("#remote-count").textContent = `${state.data.remotes.length} configured`;
  $("#remote-empty").hidden = state.data.remotes.length > 0;
  for (const remote of state.data.remotes) {
    const card = document.createElement("article");
    card.className = "card";
    card.innerHTML = `<h3>${escapeHtml(remote.name)}</h3><p>${escapeHtml(remote.username)}@${escapeHtml(remote.host)}:${remote.port}</p><p>${remote.host_key ? `Host fingerprint pinned · ${remote.allow_classical_fallback ? "classical fallback allowed" : "PQ handshake required"}` : "Host fingerprint not confirmed"}</p><div class="card-actions"><button data-pin-host="${escapeHtml(remote.id)}">${remote.host_key ? "Refresh host pin" : "Verify host"}</button><button data-test="${escapeHtml(remote.id)}">Test connection</button><button data-edit-remote="${escapeHtml(remote.id)}">Edit</button><button data-public-key="${escapeHtml(remote.id)}">Show public key</button><button data-export-private="${escapeHtml(remote.id)}">Export private key</button>${remote.rotation_pending ? `<button data-resume-rotation="${escapeHtml(remote.id)}">Continue key rotation</button><button data-cancel-rotation="${escapeHtml(remote.id)}">Cancel rotation</button>` : `<button data-rotate-key="${escapeHtml(remote.id)}">Rotate key</button>`}<button data-toggle-fallback="${escapeHtml(remote.id)}">${remote.allow_classical_fallback ? "Disable legacy fallback" : "Allow legacy fallback"}</button><button data-delete-remote="${escapeHtml(remote.id)}">Remove</button></div>`;
    host.append(card);
  }
  $$('[data-test]').forEach((button) => button.addEventListener("click", async () => {
    button.disabled = true;
    try { const result = await api(`/api/remotes/${button.dataset.test}/test`, { method: "POST", body: "{}" }); notify(`Connected using ${result.negotiated_kex || "SSH"}.`); }
    catch (error) { notify(error.message, true); }
    finally { button.disabled = false; }
  }));
  $$('[data-pin-host]').forEach((button) => button.addEventListener("click", () => pinHost(button.dataset.pinHost)));
  $$('[data-resume-rotation]').forEach((button) => button.addEventListener("click", () => {
    const remote = state.data.remotes.find((item) => item.id === button.dataset.resumeRotation);
    $("#remote-dialog").showModal();
    showRotationPanel(remote.id, remote.name, remote.pending_public_key);
  }));
  $$('[data-cancel-rotation]').forEach((button) => button.addEventListener("click", async () => {
    if (!window.confirm("Discard the new key and keep using the current key?")) return;
    try { await api(`/api/remotes/${button.dataset.cancelRotation}/cancel-key-rotation`, { method: "POST", body: "{}" }); await refresh(); }
    catch (error) { notify(error.message, true); }
  }));
  $$('[data-edit-remote]').forEach((button) => button.addEventListener("click", () => openRemote(state.data.remotes.find((remote) => remote.id === button.dataset.editRemote))));
  $$('[data-public-key]').forEach((button) => button.addEventListener("click", async () => {
    try { const result = await api(`/api/remotes/${button.dataset.publicKey}.pub`); $("#remote-dialog").showModal(); showKeyPanel("Copy this public key if the remote needs it again.", result.public_key); }
    catch (error) { notify(error.message, true); }
  }));
  $$('[data-export-private]').forEach((button) => button.addEventListener("click", async () => {
    if (!window.confirm("Export the private SSH key? The downloaded file can authenticate as this remote account. Store it in an encrypted password manager or secure backup, and delete the download from shared devices.")) return;
    try {
      const result = await api(`/api/remotes/${button.dataset.exportPrivate}/export-private-key`, { method: "POST", body: "{}" });
      const url = URL.createObjectURL(new Blob([result.private_key], { type: "application/octet-stream" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `${button.dataset.exportPrivate}-ssh-private-key`;
      link.click();
      URL.revokeObjectURL(url);
      notify("Private key downloaded. Protect it like a password.");
    } catch (error) { notify(error.message, true); }
  }));
  $$('[data-rotate-key]').forEach((button) => button.addEventListener("click", async () => {
    if (!window.confirm("Create a new key? The old key stays active until you add this new public key to the remote and confirm below.")) return;
    try {
      const result = await api(`/api/remotes/${button.dataset.rotateKey}/begin-key-rotation`, { method: "POST", body: "{}" });
      $("#remote-dialog").showModal();
      showRotationPanel(result.id, result.name, result.public_key);
    } catch (error) { notify(error.message, true); }
  }));
  $$('[data-toggle-fallback]').forEach((button) => button.addEventListener("click", async () => {
    const remote = state.data.remotes.find((item) => item.id === button.dataset.toggleFallback);
    const enable = !remote.allow_classical_fallback;
    if (enable && !window.confirm("This permits classical SSH key exchange for this remote when PQ negotiation is unavailable. Continue?")) return;
    try { await api(`/api/remotes/${remote.id}`, { method: "PUT", body: JSON.stringify({ allow_classical_fallback: enable }) }); await refresh(); }
    catch (error) { notify(error.message, true); }
  }));
  $$('[data-delete-remote]').forEach((button) => button.addEventListener("click", async () => {
    if (!window.confirm("Remove this remote and its private key? Transfers using it must be removed first.")) return;
    try { await api(`/api/remotes/${button.dataset.deleteRemote}`, { method: "DELETE" }); await refresh(); }
    catch (error) { notify(error.message, true); }
  }));
}

function endpointLabel(endpoint) {
  if (endpoint.kind === "local") {
    const root = state.data.roots.find((item) => item.id === endpoint.root_id);
    return `${root?.label || "Local"}: ${endpoint.path}`;
  }
  const remote = state.data.remotes.find((item) => item.id === endpoint.remote_id);
  return `${remote ? remote.name : "Missing remote"}: ${endpoint.path}`;
}

function renderJobs() {
  const host = $("#jobs");
  host.replaceChildren();
  $("#job-empty").hidden = state.data.jobs.length > 0;
  for (const job of state.data.jobs) {
    const card = document.createElement("article");
    card.className = "card";
    card.innerHTML = `<h3>${escapeHtml(job.name)}</h3><p>${escapeHtml(endpointLabel(job.source))}</p><p>→ ${escapeHtml(endpointLabel(job.destination))}</p><p>${job.schedule ? `Scheduled: ${escapeHtml(job.schedule)} (${escapeHtml(job.timezone)})` : "Manual"}${job.delete ? " · destination mirror deletion enabled" : ""}</p><div class="card-actions"><button data-preview="${escapeHtml(job.id)}">Preview</button><button data-run="${escapeHtml(job.id)}">Run now</button><button data-edit-job="${escapeHtml(job.id)}">Edit</button><button data-delete-job="${escapeHtml(job.id)}">Remove</button></div>`;
    host.append(card);
  }
  $$('[data-preview]').forEach((button) => button.addEventListener("click", async () => {
    const job = state.data.jobs.find((item) => item.id === button.dataset.preview);
    if (job?.source.kind === "remote" && job?.destination.kind === "remote" && !window.confirm("To compare the remote source with the destination, preview temporarily copies source data into Home Assistant app storage. Continue only if there is enough free storage.")) return;
    button.disabled = true;
    try {
      const run = await api(`/api/jobs/${button.dataset.preview}/preview`, { method: "POST", body: "{}" });
      notify("Preview started. Recent activity will show the result.");
      for (let attempt = 0; attempt < 300; attempt += 1) {
        await new Promise((resolve) => window.setTimeout(resolve, 2000));
        const latest = await api("/api/state");
        const result = latest.runs.find((item) => item.id === run.id);
        if (result && result.status !== "running") {
          notify(result.preview || result.message, result.status !== "success");
          await refresh();
          return;
        }
      }
      notify("Preview is still running. Check recent activity for its result.");
    }
    catch (error) { notify(error.message, true); }
    finally { button.disabled = false; }
  }));
  $$('[data-run]').forEach((button) => button.addEventListener("click", async () => {
    if (!window.confirm("Run this transfer now? Review its preview first if you are unsure.")) return;
    button.disabled = true;
    try { const result = await api(`/api/jobs/${button.dataset.run}/run`, { method: "POST", body: "{}" }); notify(result.status === "running" ? "Transfer started. Activity will update here." : result.message, result.status === "failed"); await refresh(); }
    catch (error) { notify(error.message, true); }
    finally { button.disabled = false; }
  }));
  $$('[data-edit-job]').forEach((button) => button.addEventListener("click", () => openJob(state.data.jobs.find((job) => job.id === button.dataset.editJob))));
  $$('[data-delete-job]').forEach((button) => button.addEventListener("click", async () => {
    if (!window.confirm("Remove this transfer?")) return;
    try { await api(`/api/jobs/${button.dataset.deleteJob}`, { method: "DELETE" }); await refresh(); }
    catch (error) { notify(error.message, true); }
  }));
  updateEndpointFields();
}

function renderRuns() {
  const host = $("#runs");
  host.replaceChildren();
  for (const run of state.data.runs || []) {
    const row = document.createElement("div");
    row.className = "activity-row";
    const job = state.data.jobs.find((item) => item.id === run.job_id);
    const summary = document.createElement("span");
    summary.innerHTML = `<strong>${escapeHtml(job?.name || "Transfer")}</strong> · ${escapeHtml(run.message || "")}`;
    const status = document.createElement("span");
    status.className = `status-${run.status}`;
    status.textContent = `${run.status} · ${new Date(run.started_at).toLocaleString()}`;
    row.append(summary, status);
    if (run.preview) {
      const preview = document.createElement("button");
      preview.type = "button";
      preview.textContent = "View preview";
      preview.addEventListener("click", () => {
        $("#preview-output").textContent = run.preview;
        $("#preview-dialog").showModal();
      });
      row.append(preview);
    }
    host.append(row);
  }
  if (!host.children.length) host.innerHTML = '<p class="empty">No runs recorded yet.</p>';
}

function endpointField(endpointName, existing = null) {
  const wrapper = $(`[data-endpoint="${endpointName}"]`);
  const kind = $(`[name="${endpointName}-kind"]`).value;
  wrapper.replaceChildren();
  if (kind === "remote") {
    const label = document.createElement("label");
    label.textContent = "Remote";
    const select = document.createElement("select");
    select.name = `${endpointName}-remote`;
    select.required = true;
    select.innerHTML = `<option value="">Choose a remote</option>${state.data.remotes.map((remote) => `<option value="${escapeHtml(remote.id)}">${escapeHtml(remote.name)}</option>`).join("")}`;
    if (existing?.remote_id) select.value = existing.remote_id;
    label.append(select);
    const pathLabel = document.createElement("label");
    pathLabel.textContent = "Remote path";
    const input = document.createElement("input");
    input.name = `${endpointName}-path`;
    input.required = true;
    input.placeholder = "/path/on/remote";
    input.value = existing?.path || "";
    pathLabel.append(input);
    wrapper.append(label, pathLabel);
    return;
  }
  const rootLabel = document.createElement("label");
  rootLabel.textContent = "Allowed Home Assistant folder";
  const rootSelect = document.createElement("select");
  rootSelect.name = `${endpointName}-root`;
  rootSelect.innerHTML = state.data.roots.map((root) => `<option value="${escapeHtml(root.id)}">${escapeHtml(root.label)}</option>`).join("");
  if (existing?.root_id) rootSelect.value = existing.root_id;
  rootLabel.append(rootSelect);
  const pathLabel = document.createElement("label");
  pathLabel.textContent = "Path (relative to selected folder)";
  const row = document.createElement("div");
  row.className = "grid two";
  const input = document.createElement("input");
  input.name = `${endpointName}-path`;
  input.required = true;
  input.placeholder = ".";
  input.value = existing?.path || ".";
  const browse = document.createElement("button");
  browse.type = "button";
  browse.textContent = "Browse";
  browse.addEventListener("click", () => openPathPicker(rootSelect.value, input));
  row.append(input, browse);
  pathLabel.append(row);
  wrapper.append(rootLabel, pathLabel);
}

function updateEndpointFields(existing = null) {
  for (const name of ["source", "destination"]) {
    const endpoint = existing?.[name] || null;
    if (endpoint) $(`[name="${name}-kind"]`).value = endpoint.kind;
    endpointField(name, endpoint);
  }
  $("#relay-limit-wrap").hidden = !(["source", "destination"].every((name) => $(`[name="${name}-kind"]`).value === "remote"));
}

function openPathPicker(rootId, target) {
  state.pathTarget = target;
  state.pathRootTarget = target.closest(".endpoint-fields").querySelector("select[name$='-root']");
  state.pathRoot = rootId;
  state.pathRelative = target.value === "." ? "" : target.value;
  const rootSelect = $("#path-root");
  rootSelect.innerHTML = state.data.roots.map((root) => `<option value="${escapeHtml(root.id)}">${escapeHtml(root.label)}</option>`).join("");
  rootSelect.value = rootId;
  rootSelect.onchange = () => { state.pathRoot = rootSelect.value; state.pathRelative = ""; showPathEntries(); };
  $("#path-dialog").showModal();
  showPathEntries();
}

async function showPathEntries() {
  $("#path-current").textContent = `${state.data.roots.find((root) => root.id === state.pathRoot)?.label || "Folder"}/${state.pathRelative}`;
  const list = $("#path-list");
  list.replaceChildren();
  if (state.pathRelative) {
    const up = document.createElement("li");
    const upButton = document.createElement("button");
    upButton.textContent = "↑ Parent folder";
    upButton.addEventListener("click", () => { state.pathRelative = state.pathRelative.split("/").slice(0, -1).join("/"); showPathEntries(); });
    up.append(upButton); list.append(up);
  }
  try {
    const query = new URLSearchParams({ root: state.pathRoot, path: state.pathRelative });
    const response = await api(`/api/paths?${query}`);
    for (const entry of response.entries) {
      if (!entry.directory) continue;
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.textContent = `📁 ${entry.name}`;
      button.addEventListener("click", () => { state.pathRelative = entry.path; showPathEntries(); });
      item.append(button); list.append(item);
    }
    if (!list.children.length) list.innerHTML = '<li class="empty">No folders in this location.</li>';
  } catch (error) { notify(error.message, true); }
}

function openJob(job = null) {
  const form = $("#job-form");
  form.reset();
  form.elements.id.value = job?.id || "";
  form.elements.name.value = job?.name || "";
  form.elements.options.value = job?.options?.join(" ") || "-a --human-readable --partial";
  form.elements.delete.checked = Boolean(job?.delete);
  form.elements.confirm_delete.checked = Boolean(job?.delete);
  form.elements.schedule_enabled.checked = Boolean(job?.schedule);
  form.elements.schedule.value = job?.schedule || "";
  form.elements.timezone.value = job?.timezone || state.data.timezone || "UTC";
  form.elements.relay_limit_mb.value = job?.relay_limit_mb || 4096;
  form.elements.preset.value = "";
  $("#delete-confirm-wrap").hidden = !job?.delete;
  $("#job-dialog-title").textContent = job ? "Edit transfer" : "New transfer";
  updateEndpointFields(job);
  $("#job-dialog").showModal();
}

$("#add-remote-open").addEventListener("click", () => {
  const form = $("#remote-form");
  form.reset();
  form.elements.id.value = "";
  form.elements.private_key.disabled = false;
  form.querySelector(".advanced").hidden = false;
  form.querySelector("h2").textContent = "Connect a remote";
  form.querySelector(".primary").textContent = "Create remote and key";
  $("#remote-next").hidden = true;
  $("#remote-dialog").showModal();
});

function openRemote(remote) {
  const form = $("#remote-form");
  form.reset();
  form.elements.id.value = remote.id;
  form.elements.name.value = remote.name;
  form.elements.host.value = remote.host;
  form.elements.port.value = remote.port;
  form.elements.username.value = remote.username;
  form.elements.private_key.disabled = true;
  form.querySelector(".advanced").hidden = true;
  form.querySelector("h2").textContent = "Edit remote";
  form.querySelector(".primary").textContent = "Save remote";
  $("#remote-next").hidden = true;
  $("#remote-dialog").showModal();
}

function showKeyPanel(title, publicKey, onConfirm = null) {
  const next = $("#remote-next");
  next.innerHTML = `<strong>${escapeHtml(title)}</strong><code class="pubkey">${escapeHtml(publicKey)}</code><button type="button" id="copy-public-key">Copy public key</button>${onConfirm ? '<button type="button" id="finish-key-rotation" class="primary">I added this key; finish rotation</button>' : ""}`;
  next.hidden = false;
  $("#copy-public-key", next).addEventListener("click", async () => { await navigator.clipboard.writeText(publicKey); notify("Public key copied."); });
  if (onConfirm) $("#finish-key-rotation", next).addEventListener("click", onConfirm);
}

function showRotationPanel(remoteId, remoteName, publicKey) {
  showKeyPanel(`Add this new public key to ${remoteName}, then confirm the change. The old key remains active until the new key is tested.`, publicKey, async () => {
    await api(`/api/remotes/${remoteId}/finish-key-rotation`, { method: "POST", body: "{}" });
    $("#remote-dialog").close();
    notify("New key verified and activated.");
    await refresh();
  });
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.textContent = "Cancel rotation";
  cancel.addEventListener("click", async () => {
    await api(`/api/remotes/${remoteId}/cancel-key-rotation`, { method: "POST", body: "{}" });
    $("#remote-dialog").close();
    notify("Key rotation cancelled.");
    await refresh();
  });
  $("#remote-next").append(cancel);
}

async function pinHost(remoteId) {
  try {
    const candidate = await api(`/api/remotes/${remoteId}/discover-host-key`, { method: "POST", body: "{}" });
    $("#remote-dialog").showModal();
    const next = $("#remote-next");
    next.innerHTML = `<strong>Compare this fingerprint with the one shown directly by the remote administrator or console.</strong><code class="pubkey">${escapeHtml(candidate.fingerprint)}</code><label class="inline"><input type="checkbox" id="confirm-fingerprint"> I verified this fingerprint through a trusted channel</label><button type="button" id="pin-host-confirm" class="primary">Confirm and test connection</button>`;
    next.hidden = false;
    $("#pin-host-confirm", next).addEventListener("click", async () => {
      if (!$("#confirm-fingerprint", next).checked) { notify("Confirm only after verifying the fingerprint.", true); return; }
      await api(`/api/remotes/${remoteId}/confirm-host-key`, { method: "POST", body: JSON.stringify(candidate) });
      const result = await api(`/api/remotes/${remoteId}/test`, { method: "POST", body: "{}" });
      $("#remote-dialog").close();
      notify(`Remote verified with ${result.negotiated_kex || "SSH"}.`);
      await refresh();
    });
  } catch (error) { notify(error.message, true); }
}

$("#remote-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $('button[type="submit"]', form);
  button.disabled = true;
  const data = Object.fromEntries(new FormData(form));
  try {
    if (data.id) {
      await api(`/api/remotes/${data.id}`, { method: "PUT", body: JSON.stringify(data) });
      $("#remote-dialog").close();
      notify("Remote updated.");
      await refresh();
      return;
    }
    const created = await api("/api/remotes", { method: "POST", body: JSON.stringify(data) });
    const next = $("#remote-next");
    next.innerHTML = `<strong>1. Add this public key to ${escapeHtml(created.name)}.</strong><p>A public key is safe to copy. Never copy or share the private key.</p><code class="pubkey">${escapeHtml(created.public_key)}</code><button type="button" id="copy-public-key">Copy public key</button><p><strong>2. After adding it remotely, check the host fingerprint below.</strong></p><button type="button" id="scan-host">Read host fingerprint</button><div id="fingerprint-result"></div>`;
    next.hidden = false;
    $("#copy-public-key", next).addEventListener("click", async () => { await navigator.clipboard.writeText(created.public_key); notify("Public key copied."); });
    $("#scan-host", next).addEventListener("click", async () => {
      try {
        const key = await api(`/api/remotes/${created.id}/discover-host-key`, { method: "POST", body: "{}" });
        const result = $("#fingerprint-result");
        result.innerHTML = `<p>Compare this fingerprint with the one shown directly by the remote administrator or console:</p><code class="pubkey">${escapeHtml(key.fingerprint)}</code><label class="inline"><input type="checkbox" id="confirm-fingerprint"> I verified this fingerprint through a trusted channel</label><button type="button" id="pin-host">Confirm and test connection</button>`;
        $("#pin-host", result).addEventListener("click", async () => {
          if (!$("#confirm-fingerprint", result).checked) { notify("Confirm the fingerprint only after verifying it.", true); return; }
          await api(`/api/remotes/${created.id}/confirm-host-key`, { method: "POST", body: JSON.stringify({ candidate: key.candidate, fingerprint: key.fingerprint }) });
          const test = await api(`/api/remotes/${created.id}/test`, { method: "POST", body: "{}" });
          notify(`Remote verified with ${test.negotiated_kex || "SSH"}.`);
          await refresh();
        });
      } catch (error) { notify(error.message, true); }
    });
    form.elements.private_key.value = "";
  } catch (error) { notify(error.message, true); }
  finally { button.disabled = false; }
});

$("#add-job-open").addEventListener("click", () => openJob());
$$('[name="source-kind"], [name="destination-kind"]').forEach((select) => select.addEventListener("change", () => updateEndpointFields()));
$("[name=\"delete\"]").addEventListener("change", (event) => { $("#delete-confirm-wrap").hidden = !event.currentTarget.checked; });

$("#job-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const endpoint = (name) => {
    const kind = form.elements[`${name}-kind`].value;
    return { kind, path: form.elements[`${name}-path`].value, ...(kind === "remote" ? { remote_id: form.elements[`${name}-remote`].value } : { root_id: form.elements[`${name}-root`].value }) };
  };
  const scheduleEnabled = form.elements.schedule_enabled.checked;
  if (scheduleEnabled && !form.elements.schedule.value.trim()) {
    notify("Choose a schedule preset or enter a cron expression.", true);
    return;
  }
  const data = {
    id: form.elements.id.value || undefined,
    name: form.elements.name.value,
    source: endpoint("source"),
    destination: endpoint("destination"),
    options: form.elements.options.value.trim().split(/\s+/).filter(Boolean),
    delete: form.elements.delete.checked,
    confirm_delete: form.elements.confirm_delete.checked,
    schedule: scheduleEnabled ? form.elements.schedule.value.trim() : null,
    timezone: form.elements.timezone.value.trim() || state.data.timezone || "UTC",
    relay_limit_mb: Number(form.elements.relay_limit_mb.value || 4096),
    enabled: true,
  };
  try {
    await api(`/api/jobs${data.id ? `/${encodeURIComponent(data.id)}` : ""}`, { method: data.id ? "PUT" : "POST", body: JSON.stringify(data) });
    $("#job-dialog").close();
    notify("Transfer saved.");
    await refresh();
  } catch (error) { notify(error.message, true); }
});

$("[name=\"preset\"]").addEventListener("change", (event) => {
  if (event.currentTarget.value && event.currentTarget.value !== "custom") $("[name=\"schedule\"]").value = event.currentTarget.value;
});

$("#preview-schedule").addEventListener("click", async () => {
  try {
    const cron = $("[name=\"schedule\"]").value;
    const timezone = $("[name=\"timezone\"]").value;
    const response = await api(`/api/schedule-preview?${new URLSearchParams({ cron, timezone })}`);
    $("#schedule-preview").innerHTML = response.runs.map((run) => `<li>${escapeHtml(new Date(run).toLocaleString())}</li>`).join("");
  } catch (error) { notify(error.message, true); }
});

$("#path-use").addEventListener("click", () => {
  if (!state.pathTarget) return;
  state.pathTarget.value = state.pathRelative || ".";
  if (state.pathRootTarget) state.pathRootTarget.value = state.pathRoot;
  $("#path-dialog").close();
});
$$("[data-close]").forEach((button) => button.addEventListener("click", () => button.closest("dialog").close()));

refresh().catch((error) => notify(error.message, true));
