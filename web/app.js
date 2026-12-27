// Proxifier Visual Rule Editor — Frontend State & Logic

const state = {
  profiles: [],
  proxifierExe: null,
  profile: null,        // { path, filename, proxies, chains, rules }
  selectedRuleIndex: 0,
  apps: [],             // Scanned Windows apps
  appsLoaded: false,
  filter: "all",        // all | selected | running | installed
  search: "",
  dirty: false,
};

// DOM refs
const $ = (id) => document.getElementById(id);

const els = {
  profilePathLabel: $("profilePathLabel"),
  profileSelect: $("profileSelect"),
  btnBrowsePpx: $("btnBrowsePpx"),
  dirtyBadge: $("dirtyBadge"),
  btnSaveOnly: $("btnSaveOnly"),
  btnSaveReload: $("btnSaveReload"),
  btnAddRule: $("btnAddRule"),
  rulesList: $("rulesList"),
  proxifierStatusDot: $("proxifierStatusDot"),
  proxifierStatusText: $("proxifierStatusText"),
  ruleNameInput: $("ruleNameInput"),
  ruleActionSelect: $("ruleActionSelect"),
  ruleEnabledToggle: $("ruleEnabledToggle"),
  btnToggleAdvanced: $("btnToggleAdvanced"),
  advancedRow: $("advancedRow"),
  ruleTargetsInput: $("ruleTargetsInput"),
  rulePortsInput: $("rulePortsInput"),
  defaultRuleNotice: $("defaultRuleNotice"),
  selectedBar: $("selectedBar"),
  selectedCount: $("selectedCount"),
  selectedChips: $("selectedChips"),
  btnClearRuleApps: $("btnClearRuleApps"),
  appsToolbar: $("appsToolbar"),
  searchInput: $("searchInput"),
  btnClearSearch: $("btnClearSearch"),
  filterPills: $("filterPills"),
  countAll: $("countAll"),
  countSelected: $("countSelected"),
  countRunning: $("countRunning"),
  countInstalled: $("countInstalled"),
  btnBrowseExe: $("btnBrowseExe"),
  btnAddCustom: $("btnAddCustom"),
  btnRefreshApps: $("btnRefreshApps"),
  customAdder: $("customAdder"),
  customExeInput: $("customExeInput"),
  btnConfirmCustom: $("btnConfirmCustom"),
  btnCancelCustom: $("btnCancelCustom"),
  appsContainer: $("appsContainer"),
  appsLoading: $("appsLoading"),
  appsGrid: $("appsGrid"),
  appsEmpty: $("appsEmpty"),
  btnEmptyAddCustom: $("btnEmptyAddCustom"),
  toastContainer: $("toastContainer"),
};

function toast(message, type = "info", duration = 3500) {
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  els.toastContainer.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.2s";
    setTimeout(() => el.remove(), 220);
  }, duration);
}

function setDirty(flag) {
  state.dirty = flag;
  els.dirtyBadge.classList.toggle("hidden", !flag);
}

function currentRule() {
  if (!state.profile || !state.profile.rules.length) return null;
  return state.profile.rules[state.selectedRuleIndex] || null;
}

function actionLabel(rule) {
  if (rule.actionType === "Direct") return "Direct";
  if (rule.actionType === "Block") return "Block";
  if (rule.actionType === "Proxy") {
    const p = (state.profile?.proxies || []).find((x) => x.id === rule.actionValue);
    return p ? p.display : `Proxy #${rule.actionValue}`;
  }
  if (rule.actionType === "Chain") {
    const c = (state.profile?.chains || []).find((x) => x.id === rule.actionValue);
    return c ? c.display : `Chain #${rule.actionValue}`;
  }
  return rule.actionType;
}

function actionClass(actionType) {
  const t = (actionType || "Direct").toLowerCase();
  if (t === "direct") return "action-direct";
  if (t === "block") return "action-block";
  return "action-proxy";
}

function pickInitialRuleIndex(rules) {
  // Prefer the first rule that already has Applications (e.g. "exception"), else first non-default rule
  const withApps = rules.findIndex((r) => (r.applications || []).length > 0);
  if (withApps !== -1) return withApps;
  const nonDefault = rules.findIndex((r) => !r.isDefault && r.name.toLowerCase() !== "localhost");
  if (nonDefault !== -1) return nonDefault;
  return 0;
}

function renderProfileDropdown() {
  els.profileSelect.innerHTML = "";
  for (const p of state.profiles) {
    const opt = document.createElement("option");
    opt.value = p.path;
    opt.textContent = p.filename;
    if (state.profile && p.path.toLowerCase() === state.profile.path.toLowerCase()) {
      opt.selected = true;
    }
    els.profileSelect.appendChild(opt);
  }
  els.profilePathLabel.textContent = state.profile ? state.profile.path : "No profile loaded";
}

function renderActionDropdown() {
  const rule = currentRule();
  els.ruleActionSelect.innerHTML = "";

  const options = [
    { value: "Direct:", label: "Direct (Bypass Proxy)" },
    { value: "Block:", label: "Block Connection" },
  ];

  for (const p of state.profile?.proxies || []) {
    options.push({ value: `Proxy:${p.id}`, label: p.display });
  }
  for (const c of state.profile?.chains || []) {
    options.push({ value: `Chain:${c.id}`, label: c.display });
  }

  for (const o of options) {
    const opt = document.createElement("option");
    opt.value = o.value;
    opt.textContent = o.label;
    els.ruleActionSelect.appendChild(opt);
  }

  if (rule) {
    const val = `${rule.actionType}:${rule.actionType === "Proxy" || rule.actionType === "Chain" ? rule.actionValue : ""}`;
    els.ruleActionSelect.value = val;
  }
}

function renderRulesList() {
  els.rulesList.innerHTML = "";
  const rules = state.profile?.rules || [];

  rules.forEach((rule, idx) => {
    const card = document.createElement("div");
    card.className = "rule-item";
    if (idx === state.selectedRuleIndex) card.classList.add("active");
    if (!rule.enabled) card.classList.add("disabled-rule");

    const top = document.createElement("div");
    top.className = "rule-item-top";

    const nameSpan = document.createElement("span");
    nameSpan.className = "rule-item-name";
    nameSpan.textContent = rule.name || `Rule ${idx + 1}`;
    top.appendChild(nameSpan);

    const ctrls = document.createElement("div");
    ctrls.className = "rule-item-controls";

    if (!rule.isDefault) {
      const btnUp = document.createElement("button");
      btnUp.className = "icon-btn";
      btnUp.title = "Move rule up";
      btnUp.innerHTML = "&#9650;";
      btnUp.disabled = idx === 0;
      btnUp.addEventListener("click", (e) => {
        e.stopPropagation();
        moveRule(idx, -1);
      });

      const btnDown = document.createElement("button");
      btnDown.className = "icon-btn";
      btnDown.title = "Move rule down";
      btnDown.innerHTML = "&#9660;";
      const lastNonDefault = rules.length - 1 - (rules[rules.length - 1]?.isDefault ? 1 : 0);
      btnDown.disabled = idx >= lastNonDefault;
      btnDown.addEventListener("click", (e) => {
        e.stopPropagation();
        moveRule(idx, 1);
      });

      const btnDel = document.createElement("button");
      btnDel.className = "icon-btn danger";
      btnDel.title = "Delete rule";
      btnDel.innerHTML = "&times;";
      btnDel.addEventListener("click", (e) => {
        e.stopPropagation();
        deleteRule(idx);
      });

      ctrls.append(btnUp, btnDown, btnDel);
    }

    top.appendChild(ctrls);

    const meta = document.createElement("div");
    meta.className = "rule-item-meta";

    const badge = document.createElement("span");
    badge.className = `action-badge ${actionClass(rule.actionType)}`;
    badge.textContent = actionLabel(rule);

    const count = document.createElement("span");
    count.className = "rule-count";
    if (rule.isDefault) {
      count.textContent = "All other apps";
    } else if ((rule.applications || []).length > 0) {
      const n = rule.applications.length;
      count.textContent = `${n} ${n === 1 ? "app" : "apps"}`;
    } else if (rule.targets) {
      count.textContent = "Target host rule";
    } else {
      count.textContent = "0 apps";
    }

    meta.append(badge, count);
    card.append(top, meta);

    card.addEventListener("click", () => {
      state.selectedRuleIndex = idx;
      renderAll();
    });

    els.rulesList.appendChild(card);
  });
}

function renderRuleEditorHeader() {
  const rule = currentRule();
  if (!rule) return;

  els.ruleNameInput.value = rule.name;
  els.ruleNameInput.disabled = rule.isDefault;
  els.ruleEnabledToggle.checked = !!rule.enabled;
  els.ruleEnabledToggle.disabled = rule.isDefault;
  els.ruleTargetsInput.value = rule.targets || "";
  els.rulePortsInput.value = rule.ports || "";
  renderActionDropdown();

  const isDefault = !!rule.isDefault;
  els.defaultRuleNotice.classList.toggle("hidden", !isDefault);
  els.selectedBar.classList.toggle("hidden", isDefault);
  els.appsToolbar.classList.toggle("hidden", isDefault);
  els.appsContainer.classList.toggle("hidden", isDefault);
  if (isDefault) {
    els.customAdder.classList.add("hidden");
  }
}

function renderSelectedChips() {
  const rule = currentRule();
  if (!rule || rule.isDefault) return;

  const apps = rule.applications || [];
  els.selectedCount.textContent = String(apps.length);
  els.selectedChips.innerHTML = "";

  if (apps.length === 0) {
    const empty = document.createElement("span");
    empty.className = "chips-empty";
    empty.textContent = "No applications selected yet — click any app below to include it.";
    els.selectedChips.appendChild(empty);
    return;
  }

  for (const exe of apps) {
    const chip = document.createElement("span");
    chip.className = "chip";
    const label = document.createElement("span");
    label.textContent = exe;
    const btn = document.createElement("button");
    btn.innerHTML = "&times;";
    btn.title = `Remove ${exe}`;
    btn.addEventListener("click", () => toggleAppInRule(exe, false));
    chip.append(label, btn);
    els.selectedChips.appendChild(chip);
  }
}

function getMergedAppList() {
  const rule = currentRule();
  const ruleApps = rule ? rule.applications || [] : [];
  const scannedByExe = new Map();
  for (const a of state.apps) {
    scannedByExe.set(a.exe.toLowerCase(), a);
  }

  // Include any .exe already in the current rule that wasn't discovered by the scanner (e.g. gcc.exe)
  const extras = [];
  for (const exe of ruleApps) {
    if (!scannedByExe.has(exe.toLowerCase())) {
      extras.push({
        name: exe.replace(/\.exe$/i, ""),
        exe,
        path: "",
        running: false,
        sources: ["rule"],
        iconUrl: null,
      });
    }
  }

  return [...extras, ...state.apps];
}

function renderAppsGrid() {
  const rule = currentRule();
  if (!rule || rule.isDefault) return;

  if (!state.appsLoaded) {
    els.appsLoading.classList.remove("hidden");
    els.appsGrid.classList.add("hidden");
    els.appsEmpty.classList.add("hidden");
    return;
  }

  els.appsLoading.classList.add("hidden");

  const selectedSet = new Set((rule.applications || []).map((a) => a.toLowerCase()));
  const allApps = getMergedAppList();

  // Update filter counts
  els.countAll.textContent = String(allApps.length);
  els.countSelected.textContent = String(allApps.filter((a) => selectedSet.has(a.exe.toLowerCase())).length);
  els.countRunning.textContent = String(allApps.filter((a) => a.running).length);
  els.countInstalled.textContent = String(
    allApps.filter((a) => (a.sources || []).includes("startmenu") || (a.sources || []).includes("installed")).length
  );

  const q = state.search.trim().toLowerCase();
  const filtered = allApps.filter((app) => {
    const isSel = selectedSet.has(app.exe.toLowerCase());
    if (state.filter === "selected" && !isSel) return false;
    if (state.filter === "running" && !app.running) return false;
    if (
      state.filter === "installed" &&
      !(app.sources || []).includes("startmenu") &&
      !(app.sources || []).includes("installed")
    ) {
      return false;
    }
    if (q) {
      const hay = `${app.name} ${app.exe} ${app.path}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  // Sort: checked first (when in "all"), then running, then alphabetical
  filtered.sort((a, b) => {
    const aSel = selectedSet.has(a.exe.toLowerCase()) ? 0 : 1;
    const bSel = selectedSet.has(b.exe.toLowerCase()) ? 0 : 1;
    if (aSel !== bSel) return aSel - bSel;
    if (a.running !== b.running) return a.running ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

  els.appsGrid.innerHTML = "";
  if (filtered.length === 0) {
    els.appsGrid.classList.add("hidden");
    els.appsEmpty.classList.remove("hidden");
    return;
  }

  els.appsEmpty.classList.add("hidden");
  els.appsGrid.classList.remove("hidden");

  const frag = document.createDocumentFragment();
  for (const app of filtered) {
    const checked = selectedSet.has(app.exe.toLowerCase());
    const card = document.createElement("div");
    card.className = `app-card${checked ? " checked" : ""}`;
    card.title = app.path || app.exe;

    const cb = document.createElement("div");
    cb.className = "app-checkbox";
    if (checked) {
      cb.innerHTML = `<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="3"><polyline points="20 6 9 17 4 12"/></svg>`;
    }

    let iconEl;
    if (app.iconUrl) {
      iconEl = document.createElement("img");
      iconEl.className = "app-icon";
      iconEl.src = app.iconUrl;
      iconEl.alt = "";
      iconEl.loading = "lazy";
      iconEl.onerror = () => {
        const fb = document.createElement("div");
        fb.className = "app-icon-fallback";
        fb.textContent = (app.name || app.exe || "?").charAt(0).toUpperCase();
        iconEl.replaceWith(fb);
      };
    } else {
      iconEl = document.createElement("div");
      iconEl.className = "app-icon-fallback";
      iconEl.textContent = (app.name || app.exe || "?").charAt(0).toUpperCase();
    }

    const info = document.createElement("div");
    info.className = "app-info";

    const nameRow = document.createElement("div");
    nameRow.className = "app-name-row";

    const nameEl = document.createElement("span");
    nameEl.className = "app-name";
    nameEl.textContent = app.name;
    nameRow.appendChild(nameEl);

    if (app.running) {
      const runBadge = document.createElement("span");
      runBadge.className = "running-pill";
      runBadge.textContent = "Running";
      nameRow.appendChild(runBadge);
    }

    const exeEl = document.createElement("div");
    exeEl.className = "app-exe";
    exeEl.textContent = app.exe;

    info.append(nameRow, exeEl);
    card.append(cb, iconEl, info);

    card.addEventListener("click", () => toggleAppInRule(app.exe, !checked));
    frag.appendChild(card);
  }

  els.appsGrid.appendChild(frag);
}

function toggleAppInRule(exe, shouldInclude) {
  const rule = currentRule();
  if (!rule || rule.isDefault) return;
  const low = exe.toLowerCase();
  const list = rule.applications || [];
  const existsIdx = list.findIndex((x) => x.toLowerCase() === low);

  if (shouldInclude && existsIdx === -1) {
    list.push(exe);
    rule.applications = list;
    setDirty(true);
  } else if (!shouldInclude && existsIdx !== -1) {
    list.splice(existsIdx, 1);
    rule.applications = list;
    setDirty(true);
  }

  renderRulesList();
  renderSelectedChips();
  renderAppsGrid();
}

function moveRule(idx, delta) {
  const rules = state.profile?.rules;
  if (!rules) return;
  const target = idx + delta;
  if (target < 0 || target >= rules.length) return;
  if (rules[target].isDefault) return;

  const [item] = rules.splice(idx, 1);
  rules.splice(target, 0, item);
  if (state.selectedRuleIndex === idx) {
    state.selectedRuleIndex = target;
  } else if (state.selectedRuleIndex === target) {
    state.selectedRuleIndex = idx;
  }
  setDirty(true);
  renderAll();
}

function deleteRule(idx) {
  const rules = state.profile?.rules;
  if (!rules || rules[idx]?.isDefault) return;
  rules.splice(idx, 1);
  if (state.selectedRuleIndex >= rules.length) {
    state.selectedRuleIndex = Math.max(0, rules.length - 1);
  }
  setDirty(true);
  renderAll();
}

function addNewRule() {
  const rules = state.profile?.rules;
  if (!rules) return;
  const newRule = {
    name: `Custom Rule ${rules.length}`,
    enabled: true,
    actionType: "Direct",
    actionValue: "",
    applications: [],
    targets: "",
    ports: "",
    isDefault: false,
  };
  // Insert right before Default rule if present
  const defIdx = rules.findIndex((r) => r.isDefault);
  const insertAt = defIdx !== -1 ? defIdx : rules.length;
  rules.splice(insertAt, 0, newRule);
  state.selectedRuleIndex = insertAt;
  setDirty(true);
  renderAll();
  els.ruleNameInput.focus();
  els.ruleNameInput.select();
}

function renderAll() {
  renderProfileDropdown();
  renderRulesList();
  renderRuleEditorHeader();
  renderSelectedChips();
  renderAppsGrid();
}

async function saveProfile(reload) {
  if (!state.profile) return;
  els.btnSaveOnly.disabled = true;
  els.btnSaveReload.disabled = true;
  try {
    const res = await fetch("/api/save", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        path: state.profile.path,
        rules: state.profile.rules,
        reload,
        proxifierExe: state.proxifierExe,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Save failed");

    state.profile = data.profile;
    if (state.selectedRuleIndex >= state.profile.rules.length) {
      state.selectedRuleIndex = 0;
    }
    setDirty(false);
    renderAll();

    if (reload) {
      if (data.reload?.reloaded) {
        toast("Saved profile & reloaded Proxifier!", "success");
      } else {
        toast(`Saved profile, but reload failed: ${data.reload?.error || data.reload?.message || "unknown"}`, "error", 5000);
      }
    } else {
      toast("Profile saved (automatic backup created).", "success");
    }
  } catch (err) {
    toast(err.message, "error", 5000);
  } finally {
    els.btnSaveOnly.disabled = false;
    els.btnSaveReload.disabled = false;
  }
}

async function loadApps(refresh = false) {
  state.appsLoaded = false;
  renderAppsGrid();
  try {
    const res = await fetch(`/api/apps?refresh=${refresh ? "1" : "0"}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to scan apps");
    state.apps = data.apps || [];
    state.appsLoaded = true;
    renderAppsGrid();
    if (refresh) toast(`Found ${state.apps.length} applications.`, "info", 2200);
  } catch (err) {
    state.appsLoaded = true;
    reportLog("error", `App scan error: ${err.message}`, err.stack || "");
    toast(`App scan error: ${err.message}`, "error");
    renderAppsGrid();
  }
}

async function loadProfileByPath(path) {
  try {
    const res = await fetch(`/api/profile?path=${encodeURIComponent(path)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Could not load profile");
    state.profile = data;
    state.selectedRuleIndex = pickInitialRuleIndex(data.rules || []);
    setDirty(false);
    renderAll();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function init() {
  try {
    const res = await fetch("/api/init");
    const data = await res.json();
    state.profiles = data.profiles || [];
    state.proxifierExe = data.proxifierExe || null;
    state.profile = data.activeProfile || null;

    if (state.proxifierExe) {
      els.proxifierStatusDot.classList.add("ok");
      els.proxifierStatusText.textContent = "Proxifier detected (auto-reload ready)";
    } else {
      els.proxifierStatusDot.classList.add("warn");
      els.proxifierStatusText.textContent = "Proxifier.exe not found (manual reload)";
    }

    if (state.profile) {
      state.selectedRuleIndex = pickInitialRuleIndex(state.profile.rules || []);
    }

    renderAll();
    loadApps(false);
  } catch (err) {
    reportLog("error", `Initialization failed: ${err.message}`, err.stack || "");
    toast(`Initialization failed: ${err.message}`, "error", 6000);
  }
}

// Event Wiring
els.profileSelect.addEventListener("change", () => {
  if (els.profileSelect.value) loadProfileByPath(els.profileSelect.value);
});

els.btnBrowsePpx.addEventListener("click", async () => {
  const res = await fetch("/api/browse-ppx", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const data = await res.json();
  if (!data.cancelled && data.profile) {
    const exists = state.profiles.some((p) => p.path.toLowerCase() === data.profile.path.toLowerCase());
    if (!exists) {
      state.profiles.push({
        name: data.profile.filename.replace(/\.ppx$/i, ""),
        filename: data.profile.filename,
        path: data.profile.path,
      });
    }
    state.profile = data.profile;
    state.selectedRuleIndex = pickInitialRuleIndex(data.profile.rules || []);
    setDirty(false);
    renderAll();
    toast(`Opened ${data.profile.filename}`, "info");
  }
});

els.btnSaveOnly.addEventListener("click", () => saveProfile(false));
els.btnSaveReload.addEventListener("click", () => saveProfile(true));
els.btnAddRule.addEventListener("click", addNewRule);

els.ruleNameInput.addEventListener("input", () => {
  const rule = currentRule();
  if (!rule || rule.isDefault) return;
  rule.name = els.ruleNameInput.value;
  setDirty(true);
  renderRulesList();
});

els.ruleActionSelect.addEventListener("change", () => {
  const rule = currentRule();
  if (!rule) return;
  const [type, val] = els.ruleActionSelect.value.split(":");
  rule.actionType = type;
  rule.actionValue = val || "";
  setDirty(true);
  renderRulesList();
});

els.ruleEnabledToggle.addEventListener("change", () => {
  const rule = currentRule();
  if (!rule || rule.isDefault) return;
  rule.enabled = els.ruleEnabledToggle.checked;
  setDirty(true);
  renderRulesList();
});

els.btnToggleAdvanced.addEventListener("click", () => {
  els.advancedRow.classList.toggle("hidden");
});

els.ruleTargetsInput.addEventListener("input", () => {
  const rule = currentRule();
  if (!rule) return;
  rule.targets = els.ruleTargetsInput.value;
  setDirty(true);
});

els.rulePortsInput.addEventListener("input", () => {
  const rule = currentRule();
  if (!rule) return;
  rule.ports = els.rulePortsInput.value;
  setDirty(true);
});

els.btnClearRuleApps.addEventListener("click", () => {
  const rule = currentRule();
  if (!rule || rule.isDefault || !(rule.applications || []).length) return;
  rule.applications = [];
  setDirty(true);
  renderRulesList();
  renderSelectedChips();
  renderAppsGrid();
});

els.searchInput.addEventListener("input", () => {
  state.search = els.searchInput.value;
  els.btnClearSearch.classList.toggle("hidden", !state.search);
  renderAppsGrid();
});

els.btnClearSearch.addEventListener("click", () => {
  state.search = "";
  els.searchInput.value = "";
  els.btnClearSearch.classList.add("hidden");
  renderAppsGrid();
  els.searchInput.focus();
});

els.filterPills.addEventListener("click", (e) => {
  const btn = e.target.closest(".pill");
  if (!btn) return;
  state.filter = btn.dataset.filter;
  els.filterPills.querySelectorAll(".pill").forEach((p) => p.classList.toggle("active", p === btn));
  renderAppsGrid();
});

els.btnRefreshApps.addEventListener("click", () => loadApps(true));

els.btnBrowseExe.addEventListener("click", async () => {
  const res = await fetch("/api/browse-exe", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
  const data = await res.json();
  if (!data.cancelled && data.app) {
    const exists = state.apps.some((a) => a.exe.toLowerCase() === data.app.exe.toLowerCase());
    if (!exists) state.apps.unshift(data.app);
    toggleAppInRule(data.app.exe, true);
    toast(`Added ${data.app.exe}`, "success", 2200);
  }
});

function openCustomAdder() {
  els.customAdder.classList.remove("hidden");
  els.customExeInput.value = state.search.trim();
  els.customExeInput.focus();
}

els.btnAddCustom.addEventListener("click", openCustomAdder);
els.btnEmptyAddCustom.addEventListener("click", openCustomAdder);
els.btnCancelCustom.addEventListener("click", () => els.customAdder.classList.add("hidden"));

function confirmCustomExes() {
  const raw = els.customExeInput.value.trim();
  if (!raw) return;
  const items = raw.split(/[;,\s]+/).map((s) => s.trim()).filter(Boolean);
  for (let item of items) {
    if (!item.toLowerCase().endsWith(".exe") && !item.includes("*")) {
      item += ".exe";
    }
    toggleAppInRule(item, true);
  }
  els.customExeInput.value = "";
  els.customAdder.classList.add("hidden");
  toast(`Added ${items.length} custom ${items.length === 1 ? "entry" : "entries"}`, "success", 2200);
}

els.btnConfirmCustom.addEventListener("click", confirmCustomExes);
els.customExeInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") confirmCustomExes();
  if (e.key === "Escape") els.customAdder.classList.add("hidden");
});

function reportLog(level, message, detail = "") {
  fetch("/api/log", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ level, message, detail }),
  }).catch(() => {});
}

window.addEventListener("error", (e) => {
  reportLog("error", e.message || "Unhandled error", `${e.filename || ""}:${e.lineno || 0}`);
});

window.addEventListener("unhandledrejection", (e) => {
  reportLog("error", "Unhandled promise rejection", String(e.reason || ""));
});

// Keyboard shortcut: Ctrl+S to Save & Reload
window.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
    e.preventDefault();
    saveProfile(true);
  }
});

init();
