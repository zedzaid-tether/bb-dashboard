"use strict";

const $ = (sel) => document.querySelector(sel);

const STATUSES = ["pending", "approved", "duplicate", "rejected"];
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUS_LABEL = { pending: "Pending", approved: "Approved", duplicate: "Duplicate", rejected: "Rejected" };
const SEVERITY_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

const STORAGE_KEY = "bbdash.v1";

const state = {
  submissions: [],
  stats: { total: 0, by_status: {}, projects: [] },
  filters: { search: "", status: "", project: "" },
  cryptoKey: null,
  salt: null,
};

const escapeHTML = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function toast(message, error = false) {
  const box = $("#toast");
  box.textContent = message;
  box.classList.toggle("error", error);
  box.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { box.hidden = true; }, error ? 6000 : 3000);
}

// ---------------------------------------------------------------- crypto (password -> key, data terenkripsi di localStorage)
function b64(bytes) {
  let s = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s);
}
function unb64(text) {
  const raw = atob(text);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
  return arr;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

async function deriveKey(password, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptStore(submissions, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = enc.encode(JSON.stringify({ version: 1, submissions }));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);
  return { iv: b64(iv), data: b64(cipher) };
}

async function decryptStore(record, key) {
  const iv = unb64(record.iv);
  const cipher = unb64(record.data);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher);
  const parsed = JSON.parse(dec.decode(plain));
  if (!parsed || !Array.isArray(parsed.submissions)) throw new Error("Data tidak valid.");
  return parsed.submissions;
}

function savedRecord() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const rec = JSON.parse(raw);
    if (!rec || !rec.salt || !rec.iv || !rec.data) return null;
    return rec;
  } catch {
    return null;
  }
}

async function persist() {
  const record = await encryptStore(state.submissions, state.cryptoKey);
  localStorage.setItem(STORAGE_KEY, JSON.stringify({ salt: b64(state.salt), iv: record.iv, data: record.data }));
}

// ---------------------------------------------------------------- lock screen
function showLock(mode) {
  const screen = $("#lock-screen");
  screen.hidden = false;
  $("#app").hidden = true;
  $("#lock-error").hidden = true;
  if (mode === "create") {
    $("#lock-title").textContent = "Buat password dashboard";
    $("#lock-desc").textContent = "Data submission disimpan terenkripsi di browser ini. Pilih password (minimal 4 karakter).";
    $("#lock-confirm-row").hidden = false;
    $("#lock-submit").textContent = "Simpan password";
    $("#lock-reset").hidden = true;
    $("#lock-password").setAttribute("autocomplete", "new-password");
  } else {
    $("#lock-title").textContent = "Bug Bounty Dashboard";
    $("#lock-desc").textContent = "Masukkan password untuk membuka data.";
    $("#lock-confirm-row").hidden = true;
    $("#lock-submit").textContent = "Buka";
    $("#lock-reset").hidden = false;
    $("#lock-password").setAttribute("autocomplete", "current-password");
  }
  $("#lock-password").value = "";
  $("#lock-confirm").value = "";
  $("#lock-password").focus();
}

function showApp() {
  $("#lock-screen").hidden = true;
  $("#app").hidden = false;
  loadAll();
}

function lockAgain() {
  state.cryptoKey = null;
  state.submissions = [];
  showLock("unlock");
}

async function handleLockSubmit(event) {
  event.preventDefault();
  const password = $("#lock-password").value;
  const confirm = $("#lock-confirm").value;
  const errBox = $("#lock-error");
  errBox.hidden = true;
  const record = savedRecord();
  try {
    if (!record) {
      if (password.length < 4) throw new Error("Password minimal 4 karakter.");
      if (password !== confirm) throw new Error("Dua password tidak sama.");
      state.salt = crypto.getRandomValues(new Uint8Array(16));
      state.cryptoKey = await deriveKey(password, state.salt);
      state.submissions = [];
      await persist();
      showApp();
      toast("Password dibuat. Dashboard siap dipakai.");
    } else {
      const salt = unb64(record.salt);
      const key = await deriveKey(password, salt);
      const submissions = await decryptStore(record, key);
      state.salt = salt;
      state.cryptoKey = key;
      state.submissions = submissions;
      showApp();
    }
  } catch (err) {
    errBox.textContent = record ? "Password salah." : (err.message || "Gagal membuat password.");
    errBox.hidden = false;
    $("#lock-password").select();
  }
}

// ---------------------------------------------------------------- stats & projects
function computeStats() {
  const by_status = {};
  STATUSES.forEach((s) => { by_status[s] = 0; });
  const projects = {};
  state.submissions.forEach((item) => {
    const status = STATUSES.includes(item.status) ? item.status : "pending";
    by_status[status] += 1;
    const name = (item.project || "").trim() || "(tanpa nama)";
    if (!projects[name]) {
      projects[name] = { name, total: 0 };
      STATUSES.forEach((s) => { projects[name][s] = 0; });
    }
    projects[name].total += 1;
    projects[name][status] += 1;
  });
  const projectList = Object.values(projects).sort((a, b) => b.total - a.total || a.name.localeCompare(b.name));
  state.stats = { total: state.submissions.length, by_status, projects: projectList };
}

function renderStats() {
  const wrap = $("#stats-cards");
  const cards = [
    { key: "", label: "Total Submission", value: state.stats.total },
    ...STATUSES.map((s) => ({ key: s, label: STATUS_LABEL[s], value: state.stats.by_status[s] || 0 })),
  ];
  wrap.innerHTML = cards
    .map((c) => `
      <button type="button" class="stat-card stat-${escapeHTML(c.key || "total")}${state.filters.status === c.key ? " active" : ""}" data-status="${escapeHTML(c.key)}">
        <span class="stat-label">${escapeHTML(c.label)}</span>
        <strong class="stat-value">${Number(c.value) || 0}</strong>
        <span class="stat-bar"></span>
      </button>`)
    .join("");
  wrap.querySelectorAll(".stat-card").forEach((el) => {
    el.addEventListener("click", () => {
      state.filters.status = el.dataset.status;
      $("#filter-status").value = state.filters.status;
      renderAll();
    });
  });
}

function renderProjects() {
  const list = $("#project-list");
  const projects = state.stats.projects || [];
  $("#project-count").textContent = `${projects.length} project`;
  if (!projects.length) {
    list.innerHTML = '<p class="muted">Belum ada project.</p>';
  } else {
    list.innerHTML = projects
      .map((p) => {
        const chips = STATUSES
          .filter((s) => (p[s] || 0) > 0)
          .map((s) => `<span class="chip chip-${s}">${escapeHTML(STATUS_LABEL[s])} ${p[s]}</span>`)
          .join("");
        return `<button type="button" class="project-card${state.filters.project === p.name ? " active" : ""}" data-project="${escapeHTML(p.name)}">
          <span class="project-name">${escapeHTML(p.name)}</span>
          <span class="project-total">${p.total}</span>
          <span class="project-chips">${chips || '<span class="muted">—</span>'}</span>
        </button>`;
      })
      .join("");
  }
  list.querySelectorAll(".project-card").forEach((el) => {
    el.addEventListener("click", () => {
      state.filters.project = state.filters.project === el.dataset.project ? "" : el.dataset.project;
      $("#filter-project").value = state.filters.project;
      renderAll();
    });
  });
  const select = $("#filter-project");
  const current = state.filters.project;
  select.innerHTML = '<option value="">Semua project</option>' +
    projects.map((p) => `<option value="${escapeHTML(p.name)}">${escapeHTML(p.name)} (${p.total})</option>`).join("");
  select.value = current;
}

// ---------------------------------------------------------------- table
function visibleSubmissions() {
  const { search, status, project } = state.filters;
  const q = search.trim().toLowerCase();
  return state.submissions
    .filter((s) => (!status || s.status === status)
      && (!project || ((s.project || "").trim() || "(tanpa nama)") === project)
      && (!q || (s.project || "").toLowerCase().includes(q) || (s.title || "").toLowerCase().includes(q)
        || (s.notes || "").toLowerCase().includes(q)))
    .slice()
    .sort((a, b) => (b.submitted_at || "").localeCompare(a.submitted_at || "")
      || (b.updated_at || "").localeCompare(a.updated_at || ""));
}

function renderSubmissions() {
  const rows = $("#submission-rows");
  const items = visibleSubmissions();
  $("#empty-state").hidden = items.length > 0;
  rows.innerHTML = items
    .map((s) => {
      const status = STATUSES.includes(s.status) ? s.status : "pending";
      const options = STATUSES
        .map((x) => `<option value="${x}"${x === status ? " selected" : ""}>${escapeHTML(STATUS_LABEL[x])}</option>`)
        .join("");
      const url = s.url
        ? `<a class="ext-link" href="${escapeHTML(s.url)}" target="_blank" rel="noopener noreferrer" title="Buka laporan">↗</a>`
        : "";
      const bounty = s.bounty !== null && s.bounty !== undefined && s.bounty !== ""
        ? `$${Number(s.bounty).toLocaleString("en-US")}` : "—";
      return `<tr data-id="${escapeHTML(s.id)}">
        <td><span class="project-cell">${escapeHTML(s.project)}</span> ${url}</td>
        <td class="title-cell">${escapeHTML(s.title)}</td>
        <td><span class="badge sev-${escapeHTML(s.severity || "medium")}">${escapeHTML(SEVERITY_LABEL[s.severity] || s.severity || "Medium")}</span></td>
        <td><select class="status-select st-${status}" data-id="${escapeHTML(s.id)}" aria-label="Status">${options}</select></td>
        <td class="date-cell">${escapeHTML(s.submitted_at || "—")}</td>
        <td class="bounty-cell">${bounty}</td>
        <td class="row-actions">
          <button type="button" class="icon-btn edit-btn" data-id="${escapeHTML(s.id)}" title="Edit" aria-label="Edit">✎</button>
          <button type="button" class="icon-btn danger del-btn" data-id="${escapeHTML(s.id)}" title="Hapus" aria-label="Hapus">🗑</button>
        </td>
      </tr>`;
    })
    .join("");

  rows.querySelectorAll(".status-select").forEach((sel) => {
    sel.addEventListener("change", async () => {
      const item = state.submissions.find((x) => x.id === sel.dataset.id);
      if (!item) return;
      item.status = sel.value;
      item.updated_at = new Date().toISOString();
      try {
        await persist();
        toast(`Status diubah ke ${STATUS_LABEL[sel.value]}`);
        renderAll();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });
  rows.querySelectorAll(".edit-btn").forEach((btn) => {
    btn.addEventListener("click", () => openModal(btn.dataset.id));
  });
  rows.querySelectorAll(".del-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const item = state.submissions.find((x) => x.id === btn.dataset.id);
      if (!item) return;
      if (!confirm(`Hapus submission "${item.title}" (${item.project})?`)) return;
      state.submissions = state.submissions.filter((x) => x.id !== item.id);
      try {
        await persist();
        toast("Submission dihapus");
        renderAll();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });
}

function renderAll() {
  computeStats();
  renderStats();
  renderProjects();
  renderSubmissions();
  const options = $("#project-options");
  options.innerHTML = (state.stats.projects || [])
    .map((p) => `<option value="${escapeHTML(p.name)}"></option>`).join("");
}

// ---------------------------------------------------------------- modal
function openModal(id = null) {
  const modal = $("#modal");
  const form = $("#submission-form");
  form.reset();
  $("#form-error").hidden = true;
  const item = id ? state.submissions.find((x) => x.id === id) : null;
  $("#modal-title").textContent = item ? "Edit Submission" : "Tambah Submission";
  $("#f-id").value = item ? item.id : "";
  $("#f-project").value = item ? item.project : "";
  $("#f-title").value = item ? item.title : "";
  $("#f-severity").value = item ? item.severity || "medium" : "medium";
  $("#f-status").value = item ? item.status || "pending" : "pending";
  $("#f-date").value = item ? item.submitted_at || "" : new Date().toISOString().slice(0, 10);
  $("#f-bounty").value = item && item.bounty !== null && item.bounty !== undefined ? item.bounty : "";
  $("#f-url").value = item ? item.url || "" : "";
  $("#f-notes").value = item ? item.notes || "" : "";
  modal.hidden = false;
  $("#f-project").focus();
}

function closeModal() {
  $("#modal").hidden = true;
}

function newId() {
  const bytes = crypto.getRandomValues(new Uint8Array(6));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function saveModal(event) {
  event.preventDefault();
  const errBox = $("#form-error");
  errBox.hidden = true;
  const id = $("#f-id").value;
  const project = $("#f-project").value.trim();
  const title = $("#f-title").value.trim();
  const url = $("#f-url").value.trim();
  const bountyRaw = $("#f-bounty").value;
  if (!project || !title) {
    errBox.textContent = "Project dan judul wajib diisi.";
    errBox.hidden = false;
    return;
  }
  if (url && !/^https?:\/\//i.test(url)) {
    errBox.textContent = "URL laporan harus mulai dengan http:// atau https://.";
    errBox.hidden = false;
    return;
  }
  const payload = {
    project,
    title,
    severity: $("#f-severity").value,
    status: $("#f-status").value,
    submitted_at: $("#f-date").value || new Date().toISOString().slice(0, 10),
    bounty: bountyRaw === "" ? null : Number(bountyRaw),
    url,
    notes: $("#f-notes").value.trim(),
    updated_at: new Date().toISOString(),
  };
  try {
    if (id) {
      const item = state.submissions.find((x) => x.id === id);
      if (item) Object.assign(item, payload);
      toast("Submission diperbarui");
    } else {
      state.submissions.push({ id: newId(), ...payload, created_at: new Date().toISOString() });
      toast("Submission ditambahkan");
    }
    await persist();
    closeModal();
    renderAll();
  } catch (err) {
    errBox.textContent = err.message;
    errBox.hidden = false;
  }
}

// ---------------------------------------------------------------- import / export
async function importFile(file) {
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const items = Array.isArray(parsed) ? parsed : (parsed && parsed.submissions);
    if (!Array.isArray(items)) throw new Error("File harus list JSON atau {\"submissions\": [...]}");
    let imported = 0;
    let skipped = 0;
    for (const raw of items) {
      if (!raw || typeof raw !== "object" || !String(raw.project || "").trim() || !String(raw.title || "").trim()) {
        skipped += 1;
        continue;
      }
      const status = STATUSES.includes(raw.status) ? raw.status : "pending";
      const severity = SEVERITIES.includes(raw.severity) ? raw.severity : "medium";
      const url = String(raw.url || "").trim();
      const payload = {
        project: String(raw.project).trim().slice(0, 120),
        title: String(raw.title).trim().slice(0, 300),
        severity,
        status,
        submitted_at: String(raw.submitted_at || new Date().toISOString().slice(0, 10)).slice(0, 10),
        bounty: raw.bounty === null || raw.bounty === undefined || raw.bounty === "" ? null : Number(raw.bounty),
        url: /^https?:\/\//i.test(url) ? url.slice(0, 1000) : "",
        notes: String(raw.notes || "").slice(0, 4000),
        updated_at: new Date().toISOString(),
      };
      const existingId = typeof raw.id === "string" && /^[a-f0-9]{12}$/.test(raw.id) ? raw.id : null;
      const existing = existingId ? state.submissions.find((x) => x.id === existingId) : null;
      if (existing) Object.assign(existing, payload);
      else state.submissions.push({ id: existingId || newId(), ...payload, created_at: new Date().toISOString() });
      imported += 1;
    }
    await persist();
    toast(`Import selesai: ${imported} masuk, ${skipped} dilewati`);
    renderAll();
  } catch (err) {
    toast("Import gagal: " + err.message, true);
  }
}

function exportJSON() {
  const data = { exported_at: new Date().toISOString(), submissions: state.submissions };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `bugbounty-submissions-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(a.href);
  toast("Export selesai");
}

// ---------------------------------------------------------------- load
function loadAll() {
  renderAll();
}

function init() {
  if (!window.crypto || !window.crypto.subtle) {
    $("#lock-error").textContent = "WebCrypto tidak tersedia. Buka lewat HTTPS atau localhost.";
    $("#lock-error").hidden = false;
    return;
  }
  $("#lock-form").addEventListener("submit", handleLockSubmit);
  $("#lock-reset").addEventListener("click", () => {
    if (!confirm("Hapus semua data dashboard di browser ini? Tindakan ini tidak bisa dibatalkan.")) return;
    localStorage.removeItem(STORAGE_KEY);
    showLock("create");
  });
  $("#btn-add").addEventListener("click", () => openModal());
  $("#modal-close").addEventListener("click", closeModal);
  $("#modal-cancel").addEventListener("click", closeModal);
  $("#submission-form").addEventListener("submit", saveModal);
  $("#modal").addEventListener("click", (e) => { if (e.target === $("#modal")) closeModal(); });
  $("#btn-refresh").addEventListener("click", loadAll);
  $("#btn-export").addEventListener("click", exportJSON);
  $("#btn-lock").addEventListener("click", lockAgain);
  $("#import-file").addEventListener("change", (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) importFile(file);
    e.target.value = "";
  });
  $("#search").addEventListener("input", (e) => { state.filters.search = e.target.value; renderSubmissions(); });
  $("#filter-status").addEventListener("change", (e) => { state.filters.status = e.target.value; renderAll(); });
  $("#filter-project").addEventListener("change", (e) => { state.filters.project = e.target.value; renderAll(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

  if (savedRecord()) showLock("unlock");
  else showLock("create");
}

init();
