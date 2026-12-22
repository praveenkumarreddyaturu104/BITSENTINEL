/* ============================================================================
   BitSentinel — Mempool Surveillance Client Controller (v2.2)
   Security guarantees:
   - ZERO inline event handlers (strict CSP: script-src 'self')
   - ZERO unescaped innerHTML (pure safe DOM construction helpers)
   - CSV formula-injection neutralization + RFC 4180 quoting
   - Strict response.ok checks, error toasts, and safe Blob URL revocation
   ============================================================================ */

window.currentTargetWallet = "W-1042";

const state = {
  charts: {},
  allAlerts: [],
  alertSeverity: "All",
  alertStatus: "All",
  alertQuery: "",
  currentTxs: [],
  txDirectionFilter: "all",
  ensembleLoaded: false,
  mempoolLoaded: false,
  securityData: null,
};

const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 74; // ~464.96

// ============================================================================
// SAFE DOM & FORMATTING HELPERS
// ============================================================================
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "className") {
      node.className = String(v);
    } else if (k === "textContent") {
      node.textContent = String(v);
    } else if (k.startsWith("data-")) {
      node.setAttribute(k, String(v));
    } else if (k === "value") {
      node.value = String(v);
    } else if (k === "type" || k === "title" || k === "placeholder" || k === "aria-label" || k === "selected") {
      if (k === "selected") node.selected = Boolean(v);
      else node.setAttribute(k, String(v));
    } else if (k === "style" && typeof v === "object") {
      Object.assign(node.style, v);
    } else if (k === "onClick" && typeof v === "function") {
      node.addEventListener("click", v);
    } else if (k === "onChange" && typeof v === "function") {
      node.addEventListener("change", v);
    }
  }
  const arr = Array.isArray(children) ? children : [children];
  for (const child of arr) {
    if (child === null || child === undefined || child === false) continue;
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  }
  return node;
}

function clear(node) {
  if (!node) return;
  while (node.firstChild) node.removeChild(node.firstChild);
}

function setText(id, val) {
  const node = document.getElementById(id);
  if (node) node.textContent = val === undefined || val === null ? "—" : String(val);
}

function riskBadgeClass(level) {
  const l = String(level || "low").toLowerCase();
  if (l === "critical") return "critical";
  if (l === "high") return "high";
  if (l === "medium") return "medium";
  return "low";
}

function riskColor(score) {
  if (score >= 85) return "#ef4444";
  if (score >= 70) return "#f97316";
  if (score >= 40) return "#f59e0b";
  return "#10b981";
}

function setSvgGauge(arcId, textId, value, maxVal = 100, color = null) {
  const arc = document.getElementById(arcId);
  const pct = Math.max(0, Math.min(1, Number(value || 0) / maxVal));
  if (arc) {
    arc.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
    arc.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE * (1 - pct));
    arc.style.stroke = color || riskColor(pct * 100);
  }
  if (textId) {
    const numStr = maxVal === 1 ? Number(value || 0).toFixed(2) : String(Math.round(Number(value || 0)));
    setText(textId, numStr);
  }
}

function showToast(message, type = "info") {
  const stack = document.getElementById("toast-stack");
  if (!stack) return;
  const toast = el("div", { className: `toast ${type}`, textContent: message });
  stack.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 3800);
}
window.showToast = showToast;

function sanitizeFilename(name) {
  return String(name || "report").replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 64);
}

function csvCell(value) {
  let s = value === null || value === undefined ? "" : String(value);
  // Prevent CSV / spreadsheet formula injection (including leading-space bypasses)
  if (/^\s*[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function downloadBlob(content, mimeType, filename) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function apiFetch(url, options = {}) {
  const opts = { ...options };
  const headers = { ...(options.headers || {}) };
  if (typeof authToken === "string" && authToken && !headers.Authorization) {
    headers.Authorization = `Bearer ${authToken}`;
  }
  opts.headers = headers;
  const res = await fetch(url, opts);
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = await res.json();
      if (errBody && errBody.detail) detail = String(errBody.detail);
    } catch (_) {}
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

function showErrorBanner(bannerId, textId, message) {
  const banner = document.getElementById(bannerId);
  if (textId) setText(textId, message);
  if (banner) banner.hidden = false;
}

function hideErrorBanner(bannerId) {
  const banner = document.getElementById(bannerId);
  if (banner) banner.hidden = true;
}

function now24hLocal() {
  const d = new Date();
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function destroyChart(key) {
  if (state.charts[key]) {
    state.charts[key].destroy();
    delete state.charts[key];
  }
}

function shortHash(h) {
  const s = String(h || "");
  if (s.length <= 16) return s;
  return `${s.slice(0, 8)}…${s.slice(-6)}`;
}

function pad2(n) {
  return String(n).padStart(2, "0");
}

function formatDateTime24h(epochSec) {
  if (!epochSec) return "—";
  const d = new Date(Number(epochSec) * 1000);
  if (Number.isNaN(d.getTime())) return "—";
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function formatEpoch(sec) {
  return formatDateTime24h(sec);
}

// RBAC session token held strictly in memory (never written to localStorage to reduce XSS blast radius)
let authToken = null;
let authSession = null;

// ============================================================================
// INITIALIZATION & STORYTELLING STEPPER
// ============================================================================
const STORY_FLOW = [
  { view: "view-alerts", label: "S1 · Trigger", title: "Stage 1 · Screen 3 — Alerts Queue" },
  { view: "view-wallet-profile", label: "S2 · Profile", title: "Stage 2 · Screen 5 — Wallet Profile" },
  { view: "view-activity", label: "S3 · Activity", title: "Stage 3 · Screen 6 — Tx Activity" },
  { view: "view-network-graph", label: "S4 · Graph", title: "Stage 4 · Screen 7 — Network Graph" },
  { view: "view-suspicious-path", label: "S5 · Flow", title: "Stage 5 · Screen 8 — Suspicious Path" },
  { view: "view-ai-anomaly", label: "S6 · AI Signal", title: "Stage 6 · Screen 9 — AI / Anomaly" },
  { view: "view-risk-engine", label: "S7 · Risk Score", title: "Stage 7 · Screen 10 — Risk Engine" },
  { view: "view-why-flagged", label: "S8 · XAI Reasons", title: "Stage 8 · Screen 11 — Why Flagged?" },
  { view: "view-evidence-report", label: "S9 · Report", title: "Stage 9 · Screen 12 — Evidence Report" },
];
let currentViewId = "view-dashboard";

function renderStoryStepper() {
  const wrap = document.getElementById("story-steps");
  const prevBtn = document.getElementById("story-prev-btn");
  const nextBtn = document.getElementById("story-next-btn");
  if (!wrap) return;
  clear(wrap);
  const activeIdx = STORY_FLOW.findIndex((s) => s.view === currentViewId);

  STORY_FLOW.forEach((step, idx) => {
    const cls = ["story-step-btn"];
    if (idx === activeIdx) cls.push("active");
    else if (activeIdx > idx) cls.push("done");
    wrap.appendChild(
      el("button", {
        type: "button",
        className: cls.join(" "),
        textContent: step.label,
        title: step.title,
        onClick: () => switchView(step.view),
      })
    );
    if (idx < STORY_FLOW.length - 1) {
      wrap.appendChild(el("span", { className: "story-step-sep", textContent: "›" }));
    }
  });

  if (prevBtn) {
    prevBtn.disabled = activeIdx <= 0;
    prevBtn.textContent = activeIdx > 0 ? `← ${STORY_FLOW[activeIdx - 1].label}` : "← Prev";
  }
  if (nextBtn) {
    const nextIdx = activeIdx >= 0 ? activeIdx + 1 : 0;
    nextBtn.disabled = activeIdx >= STORY_FLOW.length - 1;
    nextBtn.textContent = nextIdx < STORY_FLOW.length ? `${STORY_FLOW[nextIdx].label} →` : "Done";
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  wireUIEvents();
  await checkExistingSessionAndStart();
});

async function checkExistingSessionAndStart() {
  try {
    const res = await fetch("/api/v1/auth/me", { credentials: "same-origin" });
    if (res.ok) {
      authSession = await res.json();
      updateRbacUI();
      hideSignInGate();
      loadWorkspaceData();
      return;
    }
  } catch (_) {}
  showSignInGate();
}

function showSignInGate() {
  const gate = document.getElementById("signin-gate");
  if (gate) gate.hidden = false;
  hideErrorBanner("signin-error-banner");
}

function hideSignInGate() {
  const gate = document.getElementById("signin-gate");
  if (gate) gate.hidden = true;
}

let workspaceBooted = false;
function loadWorkspaceData() {
  if (!workspaceBooted) {
    workspaceBooted = true;
    loadGlobalStats();
    loadTopWalletsTable();
    loadTargetWallet(window.currentTargetWallet);
    loadMempoolOverview(true);
    loadEnsembleStatus(true);
  }
  loadAlerts();
  if (authSession?.can_view_audit) loadModelAuditLog();
}

function wireUIEvents() {
  // Sidebar navigation
  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchView(btn.getAttribute("data-view"));
      closeMobileSidebar();
    });
  });

  // Declarative view jump buttons
  document.querySelectorAll("[data-goto-view]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.getAttribute("data-goto-view")));
  });

  // Mobile sidebar toggle
  const menuBtn = document.getElementById("menu-toggle-btn");
  const backdrop = document.getElementById("sidebar-backdrop");
  if (menuBtn) {
    menuBtn.addEventListener("click", () => {
      document.getElementById("sidebar").classList.toggle("open");
      backdrop.classList.toggle("open");
    });
  }
  if (backdrop) {
    backdrop.addEventListener("click", closeMobileSidebar);
  }

  // Topbar actions
  const topSearch = document.getElementById("global-search-input");
  if (topSearch) {
    topSearch.addEventListener("keydown", (e) => {
      if (e.key === "Enter") handleSmartSearch(topSearch.value.trim());
    });
  }
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (topSearch) topSearch.focus();
    } else if (e.key === "Escape") {
      closeSecurityModal();
      closeAuthModal();
      closeFeedbackModal();
    }
  });

  const topMpBtn = document.getElementById("topbar-mempool-btn");
  if (topMpBtn) topMpBtn.addEventListener("click", () => switchView("view-live-mempool"));

  const topCaseBtn = document.getElementById("topbar-case-btn");
  if (topCaseBtn) topCaseBtn.addEventListener("click", () => switchView("view-wallet-profile"));

  const topSecBtn = document.getElementById("topbar-security-btn");
  if (topSecBtn) topSecBtn.addEventListener("click", openSecurityModal);

  const topAuthBtn = document.getElementById("topbar-auth-btn");
  if (topAuthBtn) topAuthBtn.addEventListener("click", openAuthModal);

  const signinForm = document.getElementById("signin-form");
  if (signinForm) {
    signinForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const uEl = document.getElementById("signin-username");
      const pEl = document.getElementById("signin-password");
      const username = uEl ? uEl.value.trim() : "";
      const password = pEl ? pEl.value : "";
      if (!username || !password) {
        showErrorBanner("signin-error-banner", "signin-error-text", "Enter both username and password.");
        return;
      }
      hideErrorBanner("signin-error-banner");
      const ok = await performLogin(username, password, { showInlineBanner: true });
      if (ok) {
        if (pEl) pEl.value = "";
        hideSignInGate();
        loadWorkspaceData();
      }
    });
  }
  const guestBtn = document.getElementById("btn-signin-guest");
  if (guestBtn) {
    guestBtn.addEventListener("click", () => {
      hideSignInGate();
      loadWorkspaceData();
      showToast("Read-only preview enabled — sign in to triage alerts or export reports.", "info");
    });
  }
  const repSignBtn = document.getElementById("btn-report-signin");
  if (repSignBtn) repSignBtn.addEventListener("click", openAuthModal);

  const alertsSignInBtn = document.getElementById("btn-alerts-signin");
  if (alertsSignInBtn) alertsSignInBtn.addEventListener("click", openAuthModal);

  const closeAuthBtn = document.getElementById("btn-close-auth-modal");
  if (closeAuthBtn) closeAuthBtn.addEventListener("click", closeAuthModal);
  const cancelAuthBtn = document.getElementById("btn-cancel-auth-modal");
  if (cancelAuthBtn) cancelAuthBtn.addEventListener("click", closeAuthModal);
  const authModal = document.getElementById("auth-modal");
  if (authModal) {
    authModal.addEventListener("click", (e) => {
      if (e.target === authModal) closeAuthModal();
    });
  }
  const modalLoginBtn = document.getElementById("btn-modal-login-submit");
  if (modalLoginBtn) modalLoginBtn.addEventListener("click", handleModalLogin);
  const modalPw = document.getElementById("modal-password");
  if (modalPw) modalPw.addEventListener("keydown", (e) => { if (e.key === "Enter") handleModalLogin(); });
  const modalLogoutBtn = document.getElementById("btn-modal-logout");
  if (modalLogoutBtn) modalLogoutBtn.addEventListener("click", async () => { await handleRbacLogout(); closeAuthModal(); });

  const dashRetryBtn = document.getElementById("btn-dash-retry");
  if (dashRetryBtn) dashRetryBtn.addEventListener("click", () => { loadGlobalStats(); loadMempoolOverview(false); });
  const alertsRetryBtn = document.getElementById("btn-alerts-retry");
  if (alertsRetryBtn) alertsRetryBtn.addEventListener("click", loadAlerts);
  const mpRetryBtn = document.getElementById("btn-mempool-retry");
  if (mpRetryBtn) mpRetryBtn.addEventListener("click", () => { loadMempoolOverview(false); probeMempoolProviders(); });

  const closeFbBtn = document.getElementById("btn-close-feedback-modal");
  if (closeFbBtn) closeFbBtn.addEventListener("click", closeFeedbackModal);
  const cancelFbBtn = document.getElementById("btn-cancel-feedback-modal");
  if (cancelFbBtn) cancelFbBtn.addEventListener("click", closeFeedbackModal);
  const saveFbBtn = document.getElementById("btn-save-feedback-modal");
  if (saveFbBtn) saveFbBtn.addEventListener("click", saveFeedbackModal);
  const fbModal = document.getElementById("feedback-modal");
  if (fbModal) {
    fbModal.addEventListener("click", (e) => {
      if (e.target === fbModal) closeFeedbackModal();
    });
  }

  const closeSecBtn = document.getElementById("btn-close-security-modal");
  if (closeSecBtn) closeSecBtn.addEventListener("click", closeSecurityModal);

  const secModal = document.getElementById("security-modal");
  if (secModal) {
    secModal.addEventListener("click", (e) => {
      if (e.target === secModal) closeSecurityModal();
    });
  }

  // Alerts filters & actions
  document.querySelectorAll("[data-alert-sev]").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll("[data-alert-sev]").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      state.alertSeverity = chip.getAttribute("data-alert-sev");
      renderAlertsTables();
    });
  });
  const alertStatusSel = document.getElementById("alert-status-filter");
  if (alertStatusSel) {
    alertStatusSel.addEventListener("change", () => {
      state.alertStatus = alertStatusSel.value;
      renderAlertsTables();
    });
  }
  const alertTextFilter = document.getElementById("alert-text-filter");
  if (alertTextFilter) {
    alertTextFilter.addEventListener("input", () => {
      state.alertQuery = alertTextFilter.value.trim().toLowerCase();
      renderAlertsTables();
    });
  }
  const refAlerts = document.getElementById("btn-refresh-alerts");
  if (refAlerts) refAlerts.addEventListener("click", loadAlerts);

  const expAlertsCsv = document.getElementById("btn-export-alerts-csv");
  if (expAlertsCsv) expAlertsCsv.addEventListener("click", exportAlertsCSV);

  // Search view
  const btnSearchWallet = document.getElementById("btn-search-wallet");
  const searchBox = document.getElementById("search-box-input");
  if (btnSearchWallet && searchBox) {
    btnSearchWallet.addEventListener("click", () => handleSmartSearch(searchBox.value.trim()));
    searchBox.addEventListener("keydown", (e) => {
      if (e.key === "Enter") handleSmartSearch(searchBox.value.trim());
    });
  }
  document.querySelectorAll("[data-pick-wallet]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const wid = chip.getAttribute("data-pick-wallet");
      if (searchBox) searchBox.value = wid;
      loadTargetWallet(wid);
    });
  });

  // Tx direction chips
  document.querySelectorAll("[data-tx-dir]").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll("[data-tx-dir]").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      state.txDirectionFilter = chip.getAttribute("data-tx-dir");
      renderTransactionTable();
    });
  });

  // Network graph controls
  document.querySelectorAll("[data-graph-hops]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-graph-hops]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      filterGraphHops(Number(btn.getAttribute("data-graph-hops")));
    });
  });
  document.querySelectorAll("[data-graph-layout]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setGraphLayout(btn.getAttribute("data-graph-layout"));
    });
  });
  const fitBtn = document.getElementById("btn-graph-fit");
  if (fitBtn) fitBtn.addEventListener("click", () => fitGraph("cy-canvas-main"));

  // Report buttons
  const printBtn = document.getElementById("btn-print-report");
  if (printBtn) printBtn.addEventListener("click", () => window.print());
  const jsonBtn = document.getElementById("btn-export-json");
  if (jsonBtn) jsonBtn.addEventListener("click", exportReportJSON);
  const csvBtn = document.getElementById("btn-export-csv");
  if (csvBtn) csvBtn.addEventListener("click", exportReportCSV);

  // Mempool view controls
  const mpRefresh = document.getElementById("btn-refresh-mempool");
  if (mpRefresh) mpRefresh.addEventListener("click", () => { loadMempoolOverview(false); probeMempoolProviders(); });
  const mpLookupBtn = document.getElementById("btn-mempool-lookup");
  const mpHistoryBtn = document.getElementById("btn-mempool-history");
  const mpLookupInput = document.getElementById("mempool-lookup-input");
  if (mpLookupBtn && mpLookupInput) {
    mpLookupBtn.addEventListener("click", () => lookupMempoolEntity(mpLookupInput.value.trim()));
    mpLookupInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") lookupMempoolEntity(mpLookupInput.value.trim());
    });
  }
  if (mpHistoryBtn && mpLookupInput) {
    mpHistoryBtn.addEventListener("click", () => lookupAddressHistory(mpLookupInput.value.trim()));
  }

  // Story stepper prev/next buttons
  const storyPrev = document.getElementById("story-prev-btn");
  const storyNext = document.getElementById("story-next-btn");
  if (storyPrev) {
    storyPrev.addEventListener("click", () => {
      const idx = STORY_FLOW.findIndex((s) => s.view === currentViewId);
      if (idx > 0) switchView(STORY_FLOW[idx - 1].view);
    });
  }
  if (storyNext) {
    storyNext.addEventListener("click", () => {
      const idx = STORY_FLOW.findIndex((s) => s.view === currentViewId);
      const target = idx >= 0 ? Math.min(STORY_FLOW.length - 1, idx + 1) : 0;
      switchView(STORY_FLOW[target].view);
    });
  }
  renderStoryStepper();

  // AAI filters & RBAC Model Governance controls
  const stepSel = document.getElementById("lab-step-filter");
  if (stepSel) {
    for (let s = 30; s <= 49; s++) {
      stepSel.appendChild(el("option", { value: String(s), textContent: `Step ${s} (${s <= 34 ? "val" : "test"})` }));
    }
    stepSel.addEventListener("change", loadLabTopTransactions);
  }
  const labelSel = document.getElementById("lab-label-filter");
  if (labelSel) labelSel.addEventListener("change", loadLabTopTransactions);

  const loginBtn = document.getElementById("btn-rbac-login");
  const pwInput = document.getElementById("rbac-password");
  if (loginBtn) loginBtn.addEventListener("click", handleRbacLogin);
  if (pwInput) pwInput.addEventListener("keydown", (e) => { if (e.key === "Enter") handleRbacLogin(); });
  const logoutBtn = document.getElementById("btn-rbac-logout");
  if (logoutBtn) logoutBtn.addEventListener("click", handleRbacLogout);
  const saveThrBtn = document.getElementById("btn-rbac-save-thr");
  if (saveThrBtn) saveThrBtn.addEventListener("click", handleUpdateThresholds);
  const retrainBtn = document.getElementById("btn-rbac-retrain");
  if (retrainBtn) retrainBtn.addEventListener("click", handleRetrainIforest);
  const refAuditBtn = document.getElementById("btn-rbac-refresh-audit");
  if (refAuditBtn) refAuditBtn.addEventListener("click", loadModelAuditLog);
  updateRbacUI();
}

function closeMobileSidebar() {
  const sb = document.getElementById("sidebar");
  const bd = document.getElementById("sidebar-backdrop");
  if (sb) sb.classList.remove("open");
  if (bd) bd.classList.remove("open");
}

function switchView(viewId) {
  currentViewId = viewId;
  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-view") === viewId);
  });
  document.querySelectorAll(".view-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === viewId);
  });
  renderStoryStepper();

  if (viewId === "view-network-graph") {
    setTimeout(() => filterGraphHops(1), 120);
  } else if (viewId === "view-suspicious-path") {
    loadSuspiciousPath(window.currentTargetWallet);
  } else if (viewId === "view-evidence-report") {
    loadEvidenceReport(window.currentTargetWallet);
  } else if (viewId === "view-live-mempool") {
    loadMempoolOverview(false);
    probeMempoolProviders();
  } else if (viewId === "view-ai-lab") {
    loadEnsembleStatus(false);
    loadLabTopTransactions();
    loadModelAuditLog();
  }
}

function handleSmartSearch(rawQuery) {
  const q = String(rawQuery || "").trim();
  if (!q) return;
  if (/^[a-fA-F0-9]{64}$/.test(q) || /^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(q)) {
    const inp = document.getElementById("mempool-lookup-input");
    if (inp) inp.value = q;
    switchView("view-live-mempool");
    lookupMempoolEntity(q);
    return;
  }
  if (/^\d{5,12}$/.test(q)) {
    switchView("view-ai-lab");
    inspectEllipticTx(q);
    return;
  }
  const cleanId = q.toUpperCase();
  if (!/^[A-Z0-9_-]{1,64}$/.test(cleanId)) {
    showToast("Invalid ID format. Use alphanumeric wallet IDs, Elliptic TX IDs, or valid BTC txid/address.", "error");
    return;
  }
  const sb = document.getElementById("search-box-input");
  if (sb) sb.value = cleanId;
  loadTargetWallet(cleanId);
  switchView("view-search");
}

// ============================================================================
// GLOBAL STATS & COMMAND CENTER
// ============================================================================
async function loadGlobalStats() {
  try {
    const data = await apiFetch("/api/v1/stats");
    hideErrorBanner("dash-error-banner");
    setText("kpi-total-tx", Number(data.total_transactions).toLocaleString());
    setText("kpi-active-wallets", Number(data.active_wallets).toLocaleString());
    setText("kpi-high-risk", Number(data.high_risk_wallets).toLocaleString());
    setText("kpi-active-alerts", data.active_alerts);
    setText("kpi-anomalies", data.anomalies_detected);
    setText("kpi-avg-risk", Number(data.avg_risk_score).toFixed(1));
    setText("kpi-today-tx", Number(data.transactions_today).toLocaleString());
    setText("sidebar-alert-pill", data.active_alerts);
    setText("dash-last-updated", `Last updated: ${now24hLocal()} (local 24h)`);

    renderRiskDonutChart(data.risk_distribution);
    renderActivityTrendChart();
    renderRiskTrendChart();
    renderRiskDrivers(data.risk_drivers || []);
  } catch (err) {
    showErrorBanner("dash-error-banner", "dash-error-text", `Unable to load dashboard stats: ${err.message}`);
    showToast(`Failed to load dashboard stats: ${err.message}`, "error");
  }
}

function renderRiskDonutChart(dist) {
  const canvas = document.getElementById("risk-donut-chart");
  if (!canvas || typeof Chart === "undefined") return;
  destroyChart("risk-donut");
  state.charts["risk-donut"] = new Chart(canvas, {
    type: "doughnut",
    data: {
      labels: Object.keys(dist),
      datasets: [{
        data: Object.values(dist),
        backgroundColor: ["#ef4444", "#f97316", "#f59e0b", "#10b981"],
        borderWidth: 2,
        borderColor: "#0a1020",
        hoverOffset: 6,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "70%",
      plugins: {
        legend: {
          position: "right",
          labels: { color: "#cbd5e1", font: { size: 12 }, padding: 14, usePointStyle: true },
        },
      },
    },
  });
}

function renderActivityTrendChart() {
  const canvas = document.getElementById("activity-trend-chart");
  if (!canvas || typeof Chart === "undefined") return;
  destroyChart("activity-trend");
  state.charts["activity-trend"] = new Chart(canvas, {
    type: "line",
    data: {
      labels: ["00:00", "02:00", "04:00", "06:00", "08:00", "10:00", "12:00", "14:00", "16:00", "18:00", "20:00", "22:00"],
      datasets: [{
        label: "Transactions / Hour",
        data: [1120, 950, 780, 890, 1450, 2200, 3100, 2850, 2600, 2100, 1750, 1340],
        borderColor: "#38bdf8",
        backgroundColor: "rgba(56, 189, 248, 0.14)",
        pointBackgroundColor: "#38bdf8",
        pointRadius: 3,
        fill: true,
        tension: 0.38,
        borderWidth: 2.2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
        y: { ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
      },
    },
  });
}

function renderRiskTrendChart() {
  const canvas = document.getElementById("risk-trend-chart");
  if (!canvas || typeof Chart === "undefined") return;
  destroyChart("risk-trend");
  state.charts["risk-trend"] = new Chart(canvas, {
    type: "line",
    data: {
      labels: ["Apr 20", "Apr 21", "Apr 22", "Apr 23", "Apr 24", "Apr 25", "Apr 26"],
      datasets: [{
        label: "Average Risk Score",
        data: [38.2, 39.5, 41.0, 40.8, 43.5, 46.2, 42.6],
        borderColor: "#f97316",
        backgroundColor: "rgba(249, 115, 22, 0.13)",
        pointBackgroundColor: "#f97316",
        pointRadius: 3.5,
        fill: true,
        tension: 0.35,
        borderWidth: 2.2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
        y: { ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
      },
    },
  });
}

function renderRiskDrivers(drivers) {
  const container = document.getElementById("risk-drivers-list");
  if (!container) return;
  clear(container);
  const colors = ["crimson", "orange", "amber", "", "emerald"];
  drivers.forEach((d, idx) => {
    container.appendChild(
      el("div", { className: "progress-container" }, [
        el("div", { className: "progress-header" }, [
          el("span", { textContent: d.driver }),
          el("strong", { textContent: `${d.share}%` }),
        ]),
        el("div", { className: "progress-bar-bg" }, [
          el("div", {
            className: `progress-bar-fill ${colors[idx % colors.length]}`,
            style: { width: `${Math.max(0, Math.min(100, Number(d.share) * 2.8))}%` },
          }),
        ]),
      ])
    );
  });
}

async function loadTopWalletsTable() {
  const tbody = document.getElementById("risk-top-wallets-body");
  if (!tbody) return;
  try {
    const wallets = await apiFetch("/api/v1/wallets?limit=8&min_risk=0");
    clear(tbody);
    wallets.forEach((w) => {
      const tr = el("tr", {}, [
        el("td", {}, el("button", { type: "button", className: "cell-link", textContent: w.wallet_id, onClick: () => { loadTargetWallet(w.wallet_id); switchView("view-wallet-profile"); } })),
        el("td", {}, el("span", { className: `badge ${riskBadgeClass(w.risk_level)} mono`, textContent: Number(w.risk_score).toFixed(1) })),
        el("td", { textContent: w.risk_level }),
        el("td", { className: "mono", textContent: `${w.outgoing_tx_count} tx · ${w.fan_out} out` }),
        el("td", { className: "mono", textContent: `${Number(w.wallet_age_years).toFixed(1)}y` }),
        el("td", {}, el("button", { type: "button", className: "btn btn-outline btn-sm", textContent: "Inspect", onClick: () => { loadTargetWallet(w.wallet_id); switchView("view-wallet-profile"); } })),
      ]);
      tbody.appendChild(tr);
    });
  } catch (err) {
    showToast(`Failed to load watchlist: ${err.message}`, "error");
  }
}

// ============================================================================
// ALERTS QUEUE
// ============================================================================
async function loadAlerts() {
  try {
    state.allAlerts = await apiFetch("/api/v1/alerts");
    hideErrorBanner("alerts-error-banner");
    renderAlertsTables();
  } catch (err) {
    showErrorBanner("alerts-error-banner", "alerts-error-text", `Failed to load alerts: ${err.message}`);
    showToast(`Failed to load alerts: ${err.message}`, "error");
  }
}

function renderAlertsTables() {
  const dashBody = document.getElementById("dashboard-recent-alerts");
  if (dashBody) {
    clear(dashBody);
    state.allAlerts.slice(0, 5).forEach((a) => {
      const tr = el("tr", { className: "row-clickable", onClick: () => { loadTargetWallet(a.wallet_id); switchView("view-wallet-profile"); } }, [
        el("td", {}, el("strong", { className: "mono text-cyan", textContent: a.wallet_id })),
        el("td", {}, el("span", { className: `badge ${riskBadgeClass(a.risk_level)} mono`, textContent: Number(a.risk_score).toFixed(0) })),
        el("td", {}, el("span", { className: "badge muted", textContent: a.status })),
        el("td", { className: "mono text-muted", textContent: a.timestamp }),
      ]);
      dashBody.appendChild(tr);
    });
  }

  const fullBody = document.getElementById("full-alerts-table");
  if (!fullBody) return;
  clear(fullBody);

  const filtered = state.allAlerts.filter((a) => {
    if (state.alertSeverity !== "All" && a.risk_level !== state.alertSeverity) return false;
    if (state.alertStatus !== "All" && a.status !== state.alertStatus) return false;
    if (state.alertQuery) {
      const hay = `${a.alert_id} ${a.wallet_id} ${a.reason}`.toLowerCase();
      if (!hay.includes(state.alertQuery)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    fullBody.appendChild(el("tr", {}, el("td", { className: "empty-state", textContent: "No alerts match the current filters." })));
    return;
  }

  const canEditAlerts = Boolean(authSession && authSession.can_edit_alerts);
  const feedbackLabels = [
    ["pending", "Pending"],
    ["needs_investigation", "Investigate"],
    ["false_positive", "False Positive"],
    ["legitimate", "Legitimate"],
  ];

  filtered.forEach((a) => {
    const sel = el("select", {
      className: "select",
      "aria-label": `Status for ${a.alert_id}`,
      title: canEditAlerts ? "Update alert triage status" : "Sign in to update alert status",
      style: { padding: "4px 8px", fontSize: "0.75rem" },
      onChange: (e) => updateAlertStatus(a.alert_id, e.target.value),
    }, ["New", "Reviewing", "Investigating", "Resolved"].map((opt) =>
      el("option", { value: opt, textContent: opt, selected: a.status === opt })
    ));
    sel.disabled = !canEditAlerts;

    const currentFb = a.feedback || "pending";
    const fbSel = el("select", {
      className: "select",
      "aria-label": `Feedback for ${a.alert_id}`,
      title: canEditAlerts ? "Classify alert outcome" : "Sign in to submit analyst feedback",
      style: { padding: "4px 8px", fontSize: "0.75rem" },
      onChange: (e) => submitAlertFeedback(a.alert_id, e.target.value, a.feedback_note || ""),
    }, feedbackLabels.map(([val, lbl]) =>
      el("option", { value: val, textContent: lbl, selected: currentFb === val })
    ));
    fbSel.disabled = !canEditAlerts;

    const noteBtn = el("button", {
      type: "button",
      className: "btn btn-outline btn-xs",
      title: a.feedback_note ? `Note: ${a.feedback_note}` : "Add/edit analyst feedback note",
      textContent: a.feedback_note ? "Edit Note" : "Note",
      onClick: () => openFeedbackModal(a),
    });
    noteBtn.disabled = !canEditAlerts;

    const fbMeta = (a.updated_by || a.feedback_note)
      ? el("div", {
          className: "text-muted mono",
          style: { fontSize: "0.66rem", marginTop: "3px" },
          title: a.feedback_note || "",
          textContent: [a.updated_by ? `${a.updated_by}` : "", a.updated_at_24h || ""].filter(Boolean).join(" · "),
        })
      : null;

    fullBody.appendChild(
      el("tr", {}, [
        el("td", { className: "mono text-secondary", textContent: a.alert_id }),
        el("td", {}, el("button", { type: "button", className: "cell-link", textContent: a.wallet_id, onClick: () => { loadTargetWallet(a.wallet_id); switchView("view-wallet-profile"); } })),
        el("td", {}, el("span", { className: `badge ${riskBadgeClass(a.risk_level)} mono`, textContent: Number(a.risk_score).toFixed(1) })),
        el("td", { className: "mono", textContent: Number(a.anomaly_score).toFixed(2) }),
        el("td", { className: "cell-truncate", title: a.reason, textContent: a.reason }),
        el("td", { className: "mono text-muted", textContent: a.timestamp }),
        el("td", {}, sel),
        el("td", {}, [el("div", { className: "flex-gap", style: { flexWrap: "nowrap" } }, [fbSel, noteBtn]), fbMeta]),
        el("td", {}, el("button", { type: "button", className: "btn btn-outline btn-sm", textContent: "Inspect", onClick: () => { loadTargetWallet(a.wallet_id); switchView("view-wallet-profile"); } })),
      ])
    );
  });
}

let activeFeedbackAlertId = null;

function openFeedbackModal(alertObj) {
  const modal = document.getElementById("feedback-modal");
  if (!modal || !alertObj) return;
  activeFeedbackAlertId = alertObj.alert_id;
  setText("feedback-modal-title", `Feedback · ${alertObj.alert_id} (${alertObj.wallet_id})`);
  const sel = document.getElementById("feedback-modal-select");
  const note = document.getElementById("feedback-modal-note");
  if (sel) sel.value = alertObj.feedback || "pending";
  if (note) note.value = alertObj.feedback_note || "";
  modal.hidden = false;
  modal.classList.add("open");
}

function closeFeedbackModal() {
  const modal = document.getElementById("feedback-modal");
  if (modal) {
    modal.classList.remove("open");
    modal.hidden = true;
  }
  activeFeedbackAlertId = null;
}

async function saveFeedbackModal() {
  if (!activeFeedbackAlertId) return;
  const sel = document.getElementById("feedback-modal-select");
  const note = document.getElementById("feedback-modal-note");
  const ok = await submitAlertFeedback(activeFeedbackAlertId, sel ? sel.value : "pending", note ? note.value.trim() : "");
  if (ok) closeFeedbackModal();
}

async function updateAlertStatus(alertId, newStatus) {
  if (!authSession) {
    showToast("Sign in as an Analyst, ML/XML Engineer, or Admin to update alerts.", "error");
    openAuthModal();
    renderAlertsTables();
    return;
  }
  try {
    await apiFetch(`/api/v1/alerts/${encodeURIComponent(alertId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: newStatus }),
    });
    showToast(`Alert ${alertId} marked as ${newStatus}`, "success");
    await loadAlerts();
    if (authSession?.can_view_audit) loadModelAuditLog();
  } catch (err) {
    showToast(`Update failed: ${err.message}`, "error");
    renderAlertsTables();
  }
}

async function submitAlertFeedback(alertId, feedback, note = "") {
  if (!authSession) {
    showToast("Sign in to submit alert feedback.", "error");
    openAuthModal();
    renderAlertsTables();
    return false;
  }
  try {
    await apiFetch(`/api/v1/alerts/${encodeURIComponent(alertId)}/feedback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ feedback, note: String(note || "").slice(0, 240) }),
    });
    showToast(`Feedback recorded for ${alertId}: ${feedback.replace("_", " ")}`, "success");
    await loadAlerts();
    if (authSession?.can_view_audit) loadModelAuditLog();
    return true;
  } catch (err) {
    showToast(`Feedback failed: ${err.message}`, "error");
    renderAlertsTables();
    return false;
  }
}

// ============================================================================
// TARGET WALLET LOADING
// ============================================================================
async function loadTargetWallet(walletId) {
  const clean = String(walletId || "").trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(clean)) {
    showToast("Invalid wallet identifier format.", "error");
    return;
  }

  try {
    const enc = encodeURIComponent(clean);
    const [wallet, risk, txs] = await Promise.all([
      apiFetch(`/api/v1/wallet/${enc}`),
      apiFetch(`/api/v1/wallet/${enc}/risk`),
      apiFetch(`/api/v1/wallet/${enc}/transactions?limit=50`),
    ]);

    window.currentTargetWallet = wallet.wallet_id;
    state.currentTxs = Array.isArray(txs) ? txs : [];

    setText("active-case-badge", wallet.wallet_id);
    setText("sidebar-wallet-pill", wallet.wallet_id);
    setText("sidebar-anomaly-pill", Number(risk.anomaly_score).toFixed(2));
    setText("sidebar-risk-pill", `${Math.round(risk.risk_score)}/100`);

    updateQuickSearchProfile(wallet, risk);
    updateProfileDashboard(wallet, risk);
    renderTransactionTable();
    renderActivityDirectionChart();
    updateAIAnomalyDashboard(risk);
    updateRiskEngineDashboard(risk);
    updateWhyFlaggedDashboard(risk);
  } catch (err) {
    showToast(`Wallet "${clean}" not found: ${err.message}`, "error");
  }
}
window.loadTargetWallet = loadTargetWallet;

function updateQuickSearchProfile(w, r) {
  const card = document.getElementById("search-result-card");
  if (!card) return;
  clear(card);

  const head = el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "16px", flexWrap: "wrap", marginBottom: "18px" } }, [
    el("div", {}, [
      el("div", { className: "flex-gap" }, [
        el("h2", { className: "mono", style: { fontSize: "1.35rem", color: "#fff" }, textContent: `Wallet ${w.wallet_id}` }),
        el("span", { className: `badge ${riskBadgeClass(w.risk_level)}`, textContent: `${w.risk_level} RISK` }),
      ]),
      el("p", { className: "text-secondary", style: { marginTop: "4px", fontSize: "0.82rem" }, textContent: `Anomaly index ${Number(r.anomaly_score).toFixed(2)} · Tracked entity in forensic SQLite store` }),
    ]),
    el("div", { style: { textAlign: "right" } }, [
      el("div", { className: "mono", style: { fontSize: "1.8rem", fontWeight: "800", color: riskColor(w.risk_score) }, textContent: `${w.risk_score} / 100` }),
      el("div", { className: "text-muted", style: { fontSize: "0.72rem" }, textContent: "Composite Risk Score" }),
    ]),
  ]);

  const stats = el("div", { className: "grid-3 mb-14" }, [
    el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Outgoing Transfers" }), el("span", { className: "stat-tile-val crimson", textContent: String(w.outgoing_tx_count) })]),
    el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Connected Entities" }), el("span", { className: "stat-tile-val", textContent: String(w.connected_entities) })]),
    el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Wallet Age" }), el("span", { className: "stat-tile-val", textContent: `${Number(w.wallet_age_years).toFixed(1)} years` })]),
  ]);

  const tags = el("div", { className: "flex-gap mb-14" },
    (w.tags || []).map((t) => el("span", { className: "badge medium", textContent: t }))
  );

  const actions = el("div", { className: "flex-gap" }, [
    el("button", { type: "button", className: "btn btn-primary", textContent: "View Profile", onClick: () => switchView("view-wallet-profile") }),
    el("button", { type: "button", className: "btn btn-outline", textContent: "Inspect Graph", onClick: () => switchView("view-network-graph") }),
    el("button", { type: "button", className: "btn btn-outline", textContent: "Trace Path", onClick: () => switchView("view-suspicious-path") }),
    el("button", { type: "button", className: "btn btn-outline", textContent: "Evidence Report", onClick: () => switchView("view-evidence-report") }),
  ]);

  card.append(head, stats, tags, actions);
}

function updateProfileDashboard(w, r) {
  setText("prof-wallet-id", w.wallet_id);
  const badge = document.getElementById("prof-risk-badge");
  if (badge) {
    badge.textContent = `${w.risk_level} RISK`;
    badge.className = `badge ${riskBadgeClass(w.risk_level)}`;
  }
  setSvgGauge("prof-gauge-arc", "prof-risk-score-num", w.risk_score, 100);

  setText("prof-stat-age", `${Number(w.wallet_age_years).toFixed(1)} years`);
  setText("prof-stat-received", `${Number(w.total_received_btc).toFixed(2)} BTC`);
  setText("prof-stat-sent", `${Number(w.total_sent_btc).toFixed(2)} BTC`);
  setText("prof-stat-in-count", w.incoming_tx_count);
  setText("prof-stat-out-count", w.outgoing_tx_count);
  setText("prof-stat-avg-val", `${Number(w.avg_tx_value_btc).toFixed(3)} BTC`);
  setText("prof-stat-entities", w.connected_entities);
  setText("prof-stat-degree", w.degree);
  setText("prof-stat-fan-in", w.fan_in);
  setText("prof-stat-fan-out", w.fan_out);

  const tagsRow = document.getElementById("prof-tags-row");
  if (tagsRow) {
    clear(tagsRow);
    (w.tags || []).forEach((t) => tagsRow.appendChild(el("span", { className: "badge info", textContent: t })));
  }

  // Radar chart for 4 risk dimensions
  const canvas = document.getElementById("profile-radar-chart");
  if (canvas && typeof Chart !== "undefined") {
    destroyChart("prof-radar");
    const c = r.composition || {};
    state.charts["prof-radar"] = new Chart(canvas, {
      type: "radar",
      data: {
        labels: ["ML Anomaly", "Graph", "Tx Behavior", "Temporal"],
        datasets: [{
          label: w.wallet_id,
          data: [
            Number(c.ml_anomaly || 0),
            Number(c.graph_behavior || 0),
            Number(c.transaction_behavior || 0),
            Number(c.temporal_behavior || 0),
          ],
          backgroundColor: "rgba(56, 189, 248, 0.22)",
          borderColor: "#38bdf8",
          pointBackgroundColor: "#ef4444",
          borderWidth: 2,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          r: {
            angleLines: { color: "rgba(148,163,184,0.16)" },
            grid: { color: "rgba(148,163,184,0.14)" },
            pointLabels: { color: "#cbd5e1", font: { size: 10 } },
            ticks: { display: false },
          },
        },
      },
    });
  }
}

function renderActivityDirectionChart() {
  const canvas = document.getElementById("activity-direction-chart");
  if (!canvas || typeof Chart === "undefined") return;
  destroyChart("activity-dir");

  const outTxs = state.currentTxs.filter((t) => t.direction === "Outgoing");
  const inTxs = state.currentTxs.filter((t) => t.direction === "Incoming");
  const outVol = outTxs.reduce((acc, t) => acc + Number(t.amount_btc || 0), 0);
  const inVol = inTxs.reduce((acc, t) => acc + Number(t.amount_btc || 0), 0);
  setText("activity-summary-meta", `${state.currentTxs.length} shown · Out ${outVol.toFixed(2)} BTC vs In ${inVol.toFixed(2)} BTC`);

  state.charts["activity-dir"] = new Chart(canvas, {
    type: "bar",
    data: {
      labels: ["Outgoing Count", "Incoming Count", "Outgoing BTC (×10)", "Incoming BTC (×10)"],
      datasets: [{
        data: [outTxs.length, inTxs.length, Number((outVol * 10).toFixed(1)), Number((inVol * 10).toFixed(1))],
        backgroundColor: ["rgba(239,68,68,0.75)", "rgba(16,185,129,0.75)", "rgba(249,115,22,0.75)", "rgba(56,189,248,0.75)"],
        borderRadius: 6,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
        y: { ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
      },
    },
  });
}

function renderTransactionTable() {
  const table = document.getElementById("activity-tx-table");
  if (!table) return;
  clear(table);

  const rows = state.currentTxs.filter((t) =>
    state.txDirectionFilter === "all" ? true : t.direction === state.txDirectionFilter
  );

  if (!rows.length) {
    table.appendChild(el("tr", {}, el("td", { className: "empty-state", textContent: "No transactions match the selected direction filter." })));
    return;
  }

  rows.forEach((t) => {
    table.appendChild(
      el("tr", {}, [
        el("td", { className: "mono text-cyan", textContent: t.tx_id }),
        el("td", { className: "mono", textContent: t.timestamp }),
        el("td", { className: "mono", textContent: `${Number(t.amount_btc).toFixed(4)} BTC` }),
        el("td", { className: "mono text-muted", textContent: `${Number(t.fee_btc).toFixed(5)} BTC` }),
        el("td", { className: "mono", textContent: `${t.inputs} / ${t.outputs}` }),
        el("td", { className: "mono text-secondary", textContent: t.counterparty || "—" }),
        el("td", {}, el("span", { className: `badge ${t.direction === "Outgoing" ? "critical" : "low"}`, textContent: t.direction })),
      ])
    );
  });
}

function updateAIAnomalyDashboard(r) {
  setSvgGauge("ai-gauge-arc", "ai-anomaly-score-display", r.anomaly_score, 1, riskColor(Number(r.anomaly_score) * 100));
  const badge = document.getElementById("ai-anomaly-badge");
  if (badge) {
    const s = Number(r.anomaly_score);
    badge.textContent = s >= 0.8 ? "Highly Anomalous" : s >= 0.55 ? "Elevated Anomaly" : "Normal Range";
    badge.className = `badge mt-12 ${s >= 0.8 ? "critical" : s >= 0.55 ? "medium" : "low"}`;
  }
  const modeBadge = document.getElementById("ai-source-mode-badge");
  if (modeBadge) {
    const isSample = r.source_mode === "curated_demo_fixture" || r.target_id === "W-1042";
    modeBadge.textContent = isSample ? "Curated Sample Data" : "Dynamic Wallet Score";
    modeBadge.className = `prov-badge ${isSample ? "demo" : "replay"}`;
  }

  const container = document.getElementById("ai-feature-bars");
  if (!container) return;
  clear(container);
  (r.feature_contributions || []).forEach((f, idx) => {
    const cls = ["crimson", "orange", "amber", "", "emerald"][idx % 5];
    container.appendChild(
      el("div", { className: "progress-container" }, [
        el("div", { className: "progress-header" }, [
          el("span", { textContent: f.feature }),
          el("strong", { textContent: `${f.percentage}%` }),
        ]),
        el("div", { className: "progress-bar-bg" }, [
          el("div", { className: `progress-bar-fill ${cls}`, style: { width: `${Math.max(0, Math.min(100, Number(f.percentage) * 2.5))}%` } }),
        ]),
      ])
    );
  });
}

function updateRiskEngineDashboard(r) {
  setSvgGauge("risk-engine-gauge-arc", "risk-engine-total-score", r.risk_score, 100);
  const lvlBadge = document.getElementById("risk-engine-level-badge");
  if (lvlBadge) {
    lvlBadge.textContent = `${r.risk_level} RISK`;
    lvlBadge.className = `badge mt-12 ${riskBadgeClass(r.risk_level)}`;
  }

  const comp = r.composition || {};
  const vals = [
    Number(comp.ml_anomaly ?? 0),
    Number(comp.graph_behavior ?? 0),
    Number(comp.transaction_behavior ?? 0),
    Number(comp.temporal_behavior ?? 0),
  ];
  const sumVals = vals.reduce((a, b) => a + b, 0);
  const isWeightShare = Math.abs(sumVals - 100) < 0.2;
  const specs = [
    ["ML Anomaly Signal (weight 30%)", vals[0], 0.30, "crimson"],
    ["Graph Topology & Fan-out (weight 25%)", vals[1], 0.25, "orange"],
    ["Transaction Behavior (weight 25%)", vals[2], 0.25, "amber"],
    ["Temporal Burst Signal (weight 20%)", vals[3], 0.20, ""],
  ];

  const bars = document.getElementById("risk-composition-bars");
  if (bars) {
    clear(bars);
    specs.forEach(([label, val, weight, cls]) => {
      const clamped = Math.max(0, Math.min(100, Number(val)));
      const readout = isWeightShare
        ? `${clamped.toFixed(0)}% weight share`
        : `${clamped.toFixed(1)}/100 · contrib ${(clamped * weight).toFixed(1)}`;
      bars.appendChild(
        el("div", { className: "progress-container" }, [
          el("div", { className: "progress-header" }, [
            el("span", { textContent: label }),
            el("strong", { textContent: readout }),
          ]),
          el("div", { className: "progress-bar-bg" }, [
            el("div", { className: `progress-bar-fill ${cls}`, style: { width: `${isWeightShare ? Math.min(100, clamped * 2.5) : clamped}%` } }),
          ]),
        ])
      );
    });
  }

  const canvas = document.getElementById("risk-composition-chart");
  if (canvas && typeof Chart !== "undefined") {
    destroyChart("risk-comp");
    state.charts["risk-comp"] = new Chart(canvas, {
      type: "bar",
      data: {
        labels: ["ML Anomaly", "Graph", "Tx Behavior", "Temporal"],
        datasets: [{
          label: "Signal Score",
          data: specs.map((s) => Number(s[1])),
          backgroundColor: ["#ef4444", "#f97316", "#f59e0b", "#38bdf8"],
          borderRadius: 6,
        }],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { max: 100, ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
          y: { ticks: { color: "#cbd5e1" }, grid: { display: false } },
        },
      },
    });
  }
}

function updateWhyFlaggedDashboard(r) {
  const container = document.getElementById("why-flagged-cards");
  if (!container) return;
  clear(container);
  (r.reason_cards || []).forEach((card, idx) => {
    const sev = riskBadgeClass(card.severity);
    container.appendChild(
      el("div", { className: `reason-card ${sev}` }, [
        el("div", { className: "reason-header" }, [
          el("div", { className: "reason-title", textContent: `${idx + 1}. ${card.title}` }),
          el("span", { className: `badge ${sev}`, textContent: `${card.severity} Severity` }),
        ]),
        el("div", { className: "reason-desc", textContent: card.description }),
        el("div", { className: "reason-footer" }, [
          el("span", {}, ["Evidence: ", el("strong", { className: "mono", textContent: `${card.evidence_count} txs` })]),
          el("button", { type: "button", className: "btn btn-outline btn-sm", textContent: "View Evidence", onClick: () => switchView("view-activity") }),
        ]),
      ])
    );
  });
}

// ============================================================================
// SUSPICIOUS PATH TRACING (DYNAMIC — NO HARDCODED AMOUNTS!)
// ============================================================================
async function loadSuspiciousPath(walletId) {
  try {
    const data = await apiFetch(`/api/v1/suspicious-path/${encodeURIComponent(walletId)}`);
    setText("path-target-wallet", data.target_id);
    setText("path-total-amt", `${Number(data.total_amount_btc).toFixed(2)} BTC`);
    setText("path-tx-count", data.tx_count);
    setText("path-time-elapsed", `${data.time_elapsed_days} days`);
    setText("path-propagation", data.risk_propagation);

    const chain = document.getElementById("path-chain-visual");
    if (chain) {
      clear(chain);
      const pathArr = data.path || [];
      const steps = data.steps || [];
      if (!pathArr.length) {
        chain.appendChild(el("div", { className: "empty-state", textContent: "No downstream suspicious path identified." }));
      } else {
        pathArr.forEach((nodeId, idx) => {
          const isFirst = idx === 0;
          const isLast = idx === pathArr.length - 1 && pathArr.length > 1;
          const cls = isFirst ? "target" : isLast ? "sink" : "intermediate";
          const roleLabel = isFirst ? "Origin (Target)" : isLast ? "Dispersion Sink" : `Layering Hop ${idx}`;
          chain.appendChild(
            el("div", { className: "path-step-node" }, [
              el("div", { className: `node-circle ${cls}`, textContent: nodeId }),
              el("div", { className: "node-label", textContent: roleLabel }),
            ])
          );
          if (idx < pathArr.length - 1) {
            const st = steps[idx] || {};
            chain.appendChild(
              el("div", { className: "path-connector" }, [
                el("div", { className: "connector-line" }),
                el("div", { className: "connector-info", textContent: `${Number(st.amount_btc || 0).toFixed(2)} BTC` }),
              ])
            );
          }
        });
      }
    }

    const stepsBody = document.getElementById("path-steps-table");
    if (stepsBody) {
      clear(stepsBody);
      (data.steps || []).forEach((s) => {
        stepsBody.appendChild(
          el("tr", {}, [
            el("td", { className: "mono", textContent: `Hop ${s.step}` }),
            el("td", { className: "mono" }, [
              el("strong", { className: "text-cyan", textContent: s.from_wallet }),
              " → ",
              el("strong", { style: { color: "#fb923c" }, textContent: s.to_wallet }),
            ]),
            el("td", { className: "mono", textContent: `${Number(s.amount_btc).toFixed(2)} BTC` }),
            el("td", { className: "mono text-muted", textContent: s.timestamp }),
            el("td", {}, el("span", { className: `badge ${s.hop_risk >= 70 ? "high" : "medium"} mono`, textContent: `${s.hop_risk} Risk` })),
          ])
        );
      });
    }
  } catch (err) {
    showToast(`Failed to trace path: ${err.message}`, "error");
  }
}

// ============================================================================
// EVIDENCE & REPORT
// ============================================================================
async function loadEvidenceReport(walletId) {
  try {
    const r = await apiFetch(`/api/v1/report/${encodeURIComponent(walletId)}`);
    hideErrorBanner("report-auth-banner");
    setText("rep-target-id", r.target_id);
    setText("rep-risk-score", r.risk_assessment.risk_score);
    setText("rep-anomaly-score", Number(r.risk_assessment.anomaly_score).toFixed(2));
    setText("rep-tx-reviewed", r.evidence_summary.transactions_reviewed);
    setText("rep-conn-entities", r.evidence_summary.connected_entities);
    setText("rep-case-status", r.evidence_summary.case_status || "Active");
    setText("rep-compiled-date", r.evidence_summary.date_compiled || "—");
    setText("rep-schema-version", r.schema_version || "2.3.0");
    setText("rep-exported-at", r.exported_at_24h || now24hLocal());
    setText("rep-provenance-label", r.data_provenance || "synthetic_demo_case");
    if (r.disclaimer) setText("rep-disclaimer-text", r.disclaimer);
    const primaryPath = (r.connected_paths && r.connected_paths[0] && Array.isArray(r.connected_paths[0].path))
      ? `${r.connected_paths[0].path.join(" → ")} (${Number(r.connected_paths[0].total_amount_btc || 0).toFixed(2)} BTC · Risk: ${r.connected_paths[0].risk_propagation || "—"})`
      : "No downstream suspicious path recorded.";
    setText("rep-path-summary", primaryPath);

    const catGrid = document.getElementById("rep-categories-grid");
    if (catGrid) {
      clear(catGrid);
      Object.entries(r.categories || {}).forEach(([k, v]) => {
        catGrid.appendChild(
          el("div", { className: "report-cat-tile" }, [
            el("div", { style: { fontSize: "0.72rem", color: "#64748b" }, textContent: k }),
            el("div", { className: "mono", style: { fontSize: "1.18rem", fontWeight: "700", color: "#0f172a" }, textContent: String(v) }),
          ])
        );
      });
    }

    const list = document.getElementById("rep-reasons-summary");
    if (list) {
      clear(list);
      (r.risk_assessment.reasons || []).forEach((txt) => {
        list.appendChild(el("li", { textContent: txt }));
      });
    }

    const tbody = document.getElementById("rep-suspicious-txs");
    if (tbody) {
      clear(tbody);
      const txs = (r.suspicious_transactions || []).slice(0, 12);
      if (!txs.length) {
        tbody.appendChild(el("tr", {}, el("td", { textContent: "No suspicious transactions recorded for this target." })));
      } else {
        txs.forEach((t) => {
          tbody.appendChild(
            el("tr", {}, [
              el("td", { className: "mono", textContent: t.tx_id }),
              el("td", { className: "mono", textContent: t.timestamp }),
              el("td", { className: "mono", textContent: `${Number(t.amount_btc).toFixed(4)} BTC` }),
              el("td", {}, el("span", { className: `badge ${t.direction === "Outgoing" ? "critical" : "low"}`, textContent: t.direction })),
            ])
          );
        });
      }
    }
  } catch (err) {
    if (err.status === 401) {
      showErrorBanner("report-auth-banner", "report-auth-text", "Sign in required to view forensic reports, dossiers, and CSV exports.");
      showToast("Sign in required to view this forensic report.", "error");
    } else {
      showToast(`Failed to load report: ${err.message}`, "error");
    }
  }
}

async function exportReportJSON() {
  const id = window.currentTargetWallet || "W-1042";
  try {
    const data = await apiFetch(`/api/v1/report/${encodeURIComponent(id)}`);
    hideErrorBanner("report-auth-banner");
    downloadBlob(JSON.stringify(data, null, 2), "application/json", `forensic_report_${sanitizeFilename(id)}.json`);
    showToast(`Exported forensic_report_${sanitizeFilename(id)}.json`, "success");
  } catch (err) {
    if (err.status === 401) {
      showErrorBanner("report-auth-banner", "report-auth-text", "Sign in required to export JSON forensic reports.");
      openAuthModal();
    } else {
      showToast(`JSON export failed: ${err.message}`, "error");
    }
  }
}

async function exportReportCSV() {
  const id = window.currentTargetWallet || "W-1042";
  try {
    const headers = {};
    if (typeof authToken === "string" && authToken) {
      headers.Authorization = `Bearer ${authToken}`;
    }
    const res = await fetch(`/api/v1/report/${encodeURIComponent(id)}/csv?limit=100`, { headers });
    if (res.status === 401) {
      showErrorBanner("report-auth-banner", "report-auth-text", "Sign in required to export CSV forensic reports.");
      showToast("Sign in required to export CSV reports.", "error");
      openAuthModal();
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    hideErrorBanner("report-auth-banner");
    const csvText = await res.text();
    downloadBlob(csvText, "text/csv;charset=utf-8", `transactions_${sanitizeFilename(id)}.csv`);
    showToast(`Exported server-sanitized CSV for ${id}`, "success");
    if (authSession?.can_view_audit) loadModelAuditLog();
  } catch (err) {
    showToast(`CSV export failed: ${err.message}`, "error");
  }
}

function exportAlertsCSV() {
  const header = ["alert_id", "wallet_id", "risk_score", "risk_level", "anomaly_score", "reason", "timestamp", "status", "feedback", "feedback_note", "updated_by", "updated_at_24h", "data_provenance"].join(",");
  const lines = state.allAlerts.map((a) =>
    [
      a.alert_id,
      a.wallet_id,
      a.risk_score,
      a.risk_level,
      a.anomaly_score,
      a.reason,
      a.timestamp,
      a.status,
      a.feedback || "pending",
      a.feedback_note || "",
      a.updated_by || "",
      a.updated_at_24h || "",
      "synthetic_demo_case",
    ].map(csvCell).join(",")
  );
  downloadBlob([header, ...lines].join("\n"), "text/csv;charset=utf-8", "bitsentinel_alerts_queue.csv");
  showToast("Exported formula-safe alerts CSV", "success");
}

// ============================================================================
// LIVE MEMPOOL API MONITOR & LOOKUP
// ============================================================================
async function loadMempoolOverview(silent = false) {
  try {
    const data = await apiFetch("/api/v1/mempool/overview");
    state.mempoolLoaded = true;

    const topBtn = document.getElementById("topbar-mempool-btn");
    const sbPill = document.getElementById("sidebar-mempool-pill");
    if (data.online) {
      hideErrorBanner("mempool-error-banner");
      if (topBtn) {
        topBtn.classList.add("mempool-online");
        topBtn.classList.remove("mempool-offline");
      }
      setText("topbar-mempool-text", `Live #${Number(data.tip_height).toLocaleString()} · ${data.active_provider}`);
      if (sbPill) {
        sbPill.textContent = "Live";
        sbPill.className = "nav-pill emerald";
      }
      setText("dash-mp-provider", `${data.active_provider} (${data.latency_ms} ms)`);
      setText("dash-mp-height", `#${Number(data.tip_height).toLocaleString()}`);
      setText("dash-mp-count", data.mempool.count ? Number(data.mempool.count).toLocaleString() : "—");
      setText("dash-mp-fee", data.fees.fastestFee ? `${data.fees.fastestFee} sat/vB` : "—");
    } else {
      showErrorBanner("mempool-error-banner", "mempool-error-text", `All live Mempool providers unreachable (${(data.warnings || []).join("; ") || "timeout"}). Local demo & historical replay remain available.`);
      if (topBtn) {
        topBtn.classList.remove("mempool-online");
        topBtn.classList.add("mempool-offline");
      }
      setText("topbar-mempool-text", "Mempool: Offline");
      if (sbPill) {
        sbPill.textContent = "Down";
        sbPill.className = "nav-pill warning";
      }
      setText("dash-mp-provider", "Offline (Retry in Live tab)");
    }
    const mpTs = data.fetched_at ? formatDateTime24h(data.fetched_at) : (data.fetched_at_24h || now24hLocal());
    setText("mp-last-updated", `Last updated: ${mpTs}`);

    // View 13 KPIs
    setText("mp-tip-height", data.tip_height ? `#${Number(data.tip_height).toLocaleString()}` : "Offline");
    setText("mp-active-provider", `Active: ${data.active_provider}`);
    setText("mp-tx-count", data.mempool.count ? Number(data.mempool.count).toLocaleString() : "—");
    setText("mp-vsize-mb", data.mempool.vsize_mb ? `${data.mempool.vsize_mb} MB` : "—");
    setText("mp-fee-fast", data.fees.fastestFee !== undefined ? `${data.fees.fastestFee} sat/vB` : "—");
    setText("mp-fee-other", `30m: ${data.fees.halfHourFee ?? "—"} · 1h: ${data.fees.hourFee ?? "—"} sat/vB`);
    setText("mp-total-fee", data.mempool.total_fee_btc !== null ? `${data.mempool.total_fee_btc} BTC` : "—");

    // Provider health cards
    const pGrid = document.getElementById("mempool-providers-grid");
    if (pGrid) {
      clear(pGrid);
      (data.providers || []).forEach((p) => {
        const isOnline = p.status === "online";
        const isDegraded = p.status === "degraded" || p.status === "offline";
        const badgeCls = isOnline ? "low" : isDegraded ? "critical" : "muted";
        pGrid.appendChild(
          el("div", { className: `provider-card ${isOnline ? "online" : isDegraded ? "offline" : ""}` }, [
            el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } }, [
              el("strong", { className: "mono", textContent: p.name }),
              el("span", { className: `badge ${badgeCls}`, textContent: p.status.toUpperCase() }),
            ]),
            el("div", { className: "text-muted", style: { fontSize: "0.72rem" }, textContent: `#${p.priority || "—"} ${p.kind.toUpperCase()} · ${p.latency_ms ? `${p.latency_ms} ms` : (p.last_error || "Standby")} · OK ${p.requests_ok || 0} / Fail ${p.requests_fail || 0} / Fallback ${p.fallback_uses || 0}` }),
          ])
        );
      });
    }

    // Recent blocks strip
    const bStrip = document.getElementById("mempool-blocks-strip");
    if (bStrip) {
      clear(bStrip);
      (data.recent_blocks || []).forEach((b) => {
        bStrip.appendChild(
          el("div", { className: "block-tile" }, [
            el("div", { className: "block-tile-height", textContent: `#${Number(b.height).toLocaleString()}` }),
            el("div", { className: "text-secondary", textContent: `${Number(b.tx_count).toLocaleString()} txs · ${b.size_mb} MB` }),
            el("div", { className: "text-muted mono", textContent: formatEpoch(b.timestamp) }),
          ])
        );
      });
    }

    // Recent unconfirmed transactions table
    const rTable = document.getElementById("mempool-recent-table");
    if (rTable) {
      clear(rTable);
      if (!(data.recent_txs || []).length) {
        rTable.appendChild(el("tr", {}, el("td", { className: "empty-state", textContent: "No live unconfirmed transactions available." })));
      } else {
        data.recent_txs.forEach((tx) => {
          const ts24 = tx.observed_at ? formatDateTime24h(tx.observed_at) : (tx.timestamp_24h || "—");
          rTable.appendChild(
            el("tr", {}, [
              el("td", {}, el("button", { type: "button", className: "cell-link", title: tx.txid, textContent: shortHash(tx.txid), onClick: () => { const inp = document.getElementById("mempool-lookup-input"); if (inp) inp.value = tx.txid; lookupMempoolEntity(tx.txid); } })),
              el("td", { className: "mono text-secondary", textContent: ts24 }),
              el("td", { className: "mono", textContent: `${Number(tx.value_btc).toFixed(4)} BTC` }),
              el("td", { className: "mono", textContent: `${tx.fee_rate_sat_vb} sat/vB` }),
              el("td", { className: "mono", textContent: `${tx.vsize} vB` }),
              el("td", {}, el("span", { className: `badge ${riskBadgeClass(tx.risk_level)} mono`, textContent: `${tx.heuristic_score}` })),
              el("td", { className: "cell-truncate", textContent: (tx.signals || []).join(" · ") }),
              el("td", {}, el("button", { type: "button", className: "btn btn-outline btn-sm", textContent: "Inspect", onClick: () => { const inp = document.getElementById("mempool-lookup-input"); if (inp) inp.value = tx.txid; lookupMempoolEntity(tx.txid); } })),
            ])
          );
        });
      }
    }

    if (!silent) showToast(`Live Mempool refreshed via ${data.active_provider}`, data.online ? "success" : "error");
  } catch (err) {
    setText("topbar-mempool-text", "Mempool: Error");
    setText("dash-mp-provider", "Unreachable — click Retry");
    showErrorBanner("mempool-error-banner", "mempool-error-text", `Mempool telemetry fetch failed: ${err.message}`);
    if (!silent) showToast(`Mempool error: ${err.message}`, "error");
  }
}

async function probeMempoolProviders() {
  const pGrid = document.getElementById("mempool-providers-grid");
  if (!pGrid) return;
  try {
    const res = await apiFetch("/api/v1/mempool/status");
    clear(pGrid);
    (res.providers || []).forEach((p) => {
      const isOnline = Boolean(p.online);
      const badgeCls = isOnline ? "low" : "critical";
      const detail = isOnline
        ? `${p.kind.toUpperCase()} API · ${p.latency_ms} ms · Tip #${Number(p.tip_height).toLocaleString()}`
        : `${p.kind.toUpperCase()} API · ${p.error || "Unreachable"}`;
      pGrid.appendChild(
        el("div", { className: `provider-card ${isOnline ? "online" : "offline"}` }, [
          el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" } }, [
            el("strong", { className: "mono", textContent: p.name }),
            el("span", { className: `badge ${badgeCls}`, textContent: isOnline ? "ONLINE" : "OFFLINE" }),
          ]),
          el("div", { className: "text-muted", style: { fontSize: "0.72rem" }, textContent: detail }),
        ])
      );
    });
  } catch (_) {}
}

async function lookupAddressHistory(query) {
  const out = document.getElementById("mempool-lookup-result");
  if (!out) return;
  const addr = String(query || "").trim();
  if (!/^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(addr)) {
    showToast("Enter a valid Bitcoin address (bc1… / 1… / 3…) to fetch paginated history.", "error");
    return;
  }
  clear(out);
  out.appendChild(el("div", { className: "text-cyan", textContent: `Fetching up to 2 pages of live tx history for ${shortHash(addr)}…` }));
  try {
    const data = await apiFetch(`/api/v1/mempool/address/${encodeURIComponent(addr)}/txs?pages=2`);
    clear(out);
    out.appendChild(
      el("div", { className: "flex-gap mb-12" }, [
        el("strong", { className: "mono text-cyan", textContent: shortHash(data.address) }),
        el("span", { className: "badge low", textContent: `${data.txs_returned} txs (${data.pages_fetched} pages)` }),
        el("span", { className: "badge muted", textContent: `via ${data.provider}` }),
        data.has_more ? el("span", { className: "badge medium", textContent: "More older pages available" }) : null,
      ])
    );
    const tblWrap = el("div", { className: "table-container" });
    const tbody = el("tbody");
    (data.transactions || []).slice(0, 30).forEach((t) => {
      const tsLabel = t.block_time
        ? formatDateTime24h(t.block_time)
        : (t.observed_at ? `${formatDateTime24h(t.observed_at)} (pending)` : (t.timestamp_24h || "—"));
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, el("button", { type: "button", className: "cell-link", title: t.txid, textContent: shortHash(t.txid), onClick: () => { const inp = document.getElementById("mempool-lookup-input"); if (inp) inp.value = t.txid; lookupMempoolEntity(t.txid); } })),
          el("td", { className: "mono text-secondary", textContent: tsLabel }),
          el("td", { className: "mono", textContent: t.confirmed ? `#${t.block_height}` : "Mempool" }),
          el("td", { className: "mono", textContent: `${t.input_count} / ${t.output_count}` }),
          el("td", { className: "mono", textContent: `${t.fee_sat} sat` }),
          el("td", { className: `mono ${t.net_btc >= 0 ? "text-emerald" : "text-crimson"}`, textContent: `${t.net_btc >= 0 ? "+" : ""}${t.net_btc} BTC` }),
          el("td", {}, el("span", { className: `badge ${t.direction === "Incoming" ? "low" : "high"}`, textContent: t.direction })),
        ])
      );
    });
    const tbl = el("table", { className: "data-table" }, [
      el("thead", {}, el("tr", {}, ["TXID", "Date & Time (24h)", "Block", "In / Out", "Fee", "Net BTC", "Direction"].map((h) => el("th", { textContent: h })))),
      tbody,
    ]);
    tblWrap.appendChild(tbl);
    out.appendChild(tblWrap);
  } catch (err) {
    clear(out);
    out.appendChild(el("div", { className: "text-crimson", textContent: `History fetch failed: ${err.message}` }));
  }
}

async function lookupMempoolEntity(query) {
  const out = document.getElementById("mempool-lookup-result");
  if (!out) return;
  const q = String(query || "").trim();
  const isTxid = /^[a-fA-F0-9]{64}$/.test(q);
  const isAddr = /^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(q);

  if (!isTxid && !isAddr) {
    showToast("Enter a valid 64-char BTC txid or address (bc1… / 1… / 3…).", "error");
    return;
  }

  clear(out);
  out.appendChild(el("div", { className: "text-cyan", textContent: `Querying allowlisted live Mempool APIs for ${shortHash(q)}…` }));

  try {
    if (isTxid) {
      const tx = await apiFetch(`/api/v1/mempool/tx/${encodeURIComponent(q)}`);
      clear(out);
      out.appendChild(
        el("div", { className: "flex-gap mb-14" }, [
          el("strong", { className: "mono text-cyan", textContent: `TX ${shortHash(tx.txid)}` }),
          el("span", { className: `badge ${tx.confirmed ? "low" : "medium"}`, textContent: tx.confirmed ? `Confirmed #${tx.block_height}` : "Unconfirmed Mempool" }),
          el("span", { className: `badge ${riskBadgeClass(tx.risk_level)} mono`, textContent: `Heuristic ${tx.heuristic_score}` }),
          el("span", { className: "badge muted", textContent: `via ${tx.provider} (${tx.latency_ms} ms)` }),
        ])
      );
      const txTime24 = tx.block_time
        ? formatDateTime24h(tx.block_time)
        : (tx.observed_at ? `${formatDateTime24h(tx.observed_at)} (observed)` : (tx.timestamp_24h || "—"));
      out.appendChild(
        el("div", { className: "inspector-grid" }, [
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Date & Time (24h)" }), el("span", { className: "stat-tile-val", textContent: txTime24 })]),
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Inputs / Outputs" }), el("span", { className: "stat-tile-val", textContent: `${tx.input_count} / ${tx.output_count}` })]),
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Total Output" }), el("span", { className: "stat-tile-val", textContent: `${tx.total_output_btc} BTC` })]),
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Fee Rate" }), el("span", { className: "stat-tile-val", textContent: `${tx.fee_rate_sat_vb} sat/vB` })]),
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Virtual Size" }), el("span", { className: "stat-tile-val", textContent: `${tx.vsize} vB` })]),
        ])
      );
      out.appendChild(
        el("div", { className: "flex-gap mt-12" },
          (tx.signals || []).map((s) => el("span", { className: "badge info", textContent: s }))
        )
      );
    } else {
      const addr = await apiFetch(`/api/v1/mempool/address/${encodeURIComponent(q)}`);
      clear(out);
      out.appendChild(
        el("div", { className: "flex-gap mb-14" }, [
          el("strong", { className: "mono text-cyan", textContent: addr.address }),
          el("span", { className: "badge low", textContent: `via ${addr.provider} (${addr.latency_ms} ms)` }),
        ])
      );
      out.appendChild(
        el("div", { className: "inspector-grid" }, [
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Balance" }), el("span", { className: "stat-tile-val", textContent: `${addr.balance_btc} BTC` })]),
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Total Received" }), el("span", { className: "stat-tile-val", textContent: `${addr.total_received_btc} BTC` })]),
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Total Sent" }), el("span", { className: "stat-tile-val", textContent: `${addr.total_sent_btc} BTC` })]),
          el("div", { className: "stat-tile" }, [el("span", { className: "stat-tile-label", textContent: "Transactions" }), el("span", { className: "stat-tile-val", textContent: `${addr.tx_count} (${addr.mempool_tx_count} pending)` })]),
        ])
      );
    }
  } catch (err) {
    clear(out);
    out.appendChild(el("div", { className: "text-crimson", textContent: `Lookup failed: ${err.message}` }));
  }
}

// ============================================================================
// REAL ELLIPTIC AI MODEL LAB
// ============================================================================
async function loadEnsembleStatus(silent = false) {
  if (state.ensembleLoaded && silent) return;
  try {
    const st = await apiFetch("/api/v1/model/status");
    if (!st.available) {
      setText("lab-parity-badge", "Ensemble unavailable");
      return;
    }
    state.ensembleLoaded = true;

    const ds = st.dataset;
    const sage = st.models.graphsage;
    const lstm = st.models.lstm;
    const iforest = st.models.isolation_forest;
    const fusion = st.models.fusion;

    setText("dash-ai-runtime", `SAGE TP ${sage.parity_check.test_tp_computed}/${sage.parity_check.test_tp_reference}`);
    setText("lab-parity-badge", `SAGE Parity: Val ${sage.parity_check.val_tp_computed}/${sage.parity_check.val_tp_reference} · Test ${sage.parity_check.test_tp_computed}/${sage.parity_check.test_tp_reference}`);
    setText("lab-iforest-text", iforest.config.diagnostic_note || "Model ensemble loaded.");
    const bannerEl = document.getElementById("lab-iforest-text")?.closest(".advisory-banner");
    if (bannerEl && iforest.fixed_v2) {
      bannerEl.classList.remove("warning");
    }

    setText("lab-nodes", Number(ds.nodes).toLocaleString());
    setText("lab-edges", Number(ds.edges).toLocaleString());
    setText("lab-illicit", Number(ds.known_illicit).toLocaleString());
    setText("lab-val-roc", Number(fusion.val_metrics.roc_auc).toFixed(4));
    setText("lab-val-pr", `PR-AUC: ${Number(fusion.val_metrics.pr_auc).toFixed(4)}`);
    setText("lab-test-roc", Number(fusion.test_metrics.roc_auc).toFixed(4));
    setText("lab-test-pr", `PR-AUC: ${Number(fusion.test_metrics.pr_auc).toFixed(4)}`);
    setText("lab-thresholds-meta", `thr_medium=${fusion.details.thr_medium.toFixed(4)} · thr_high=${fusion.details.thr_high.toFixed(4)}`);
    const thrMedInp = document.getElementById("rbac-thr-medium");
    const thrHighInp = document.getElementById("rbac-thr-high");
    if (thrMedInp) thrMedInp.value = fusion.details.thr_medium.toFixed(4);
    if (thrHighInp) thrHighInp.value = fusion.details.thr_high.toFixed(4);

    // Populate Architecture Truth & Calibration Grids (View 9 & View 14)
    renderArchitectureSummary(st.architecture_summary);
    renderCalibrationPanel(st.calibration);
    renderHistoricalComparison(st.historical_comparison);

    // Populate AI / Anomaly Model Comparison Table (Screen 9)
    const mBody = document.getElementById("ai-model-metrics-body");
    if (mBody) {
      clear(mBody);
      const rows = [
        ["GraphSAGE (Live NumPy)", sage.val_metrics, sage.test_metrics, "info"],
        ["LSTM (Seq=5)", lstm.val_metrics, lstm.test_metrics, "info"],
        ["Isolation Forest (Legacy 99f)", iforest.val_metrics, iforest.test_metrics, "critical"],
      ];
      if (iforest.fixed_v2) {
        rows.push(["Isolation Forest (Fixed v2 · 169f)", iforest.fixed_v2.val, iforest.fixed_v2.test, "low"]);
      }
      rows.push(["Logistic Fusion (Ensemble)", fusion.val_metrics, fusion.test_metrics, "low"]);
      rows.forEach(([name, vm, tm, bCls]) => {
        mBody.appendChild(
          el("tr", {}, [
            el("td", {}, el("span", { className: `badge ${bCls}`, textContent: name })),
            el("td", { className: "mono", textContent: Number(vm.roc_auc || 0).toFixed(4) }),
            el("td", { className: "mono", textContent: Number(vm.pr_auc || 0).toFixed(4) }),
            el("td", { className: "mono", textContent: Number(tm.roc_auc || 0).toFixed(4) }),
            el("td", { className: "mono", textContent: Number(tm.pr_auc || 0).toFixed(4) }),
            el("td", { className: "mono", textContent: `${(Number(tm.recall || 0) * 100).toFixed(1)}%` }),
            el("td", { className: "mono", textContent: `${(Number(tm.precision || 0) * 100).toFixed(1)}%` }),
            el("td", { className: "mono", textContent: Number(tm.f1 || 0).toFixed(3) }),
            el("td", { className: "mono", textContent: `${(Number(tm.fpr || 0) * 100).toFixed(2)}%` }),
          ])
        );
      });
    }

    // Fusion weights bars
    const fBars = document.getElementById("lab-fusion-bars");
    if (fBars) {
      clear(fBars);
      const names = fusion.details.signal_names || [];
      const coefs = fusion.details.coef || [];
      const maxAbs = Math.max(...coefs.map((c) => Math.abs(c)), 0.1);
      names.forEach((n, i) => {
        const val = Number(coefs[i] || 0);
        const cls = n === "graphsage" ? "" : n === "lstm" ? "emerald" : "amber";
        fBars.appendChild(
          el("div", { className: "progress-container" }, [
            el("div", { className: "progress-header" }, [
              el("span", { textContent: `${n} (standardized logit/score weight)` }),
              el("strong", { textContent: `coef = ${val.toFixed(4)}` }),
            ]),
            el("div", { className: "progress-bar-bg" }, [
              el("div", { className: `progress-bar-fill ${cls}`, style: { width: `${(Math.abs(val) / maxAbs) * 100}%` } }),
            ]),
          ])
        );
      });
    }

    // History convergence chart
    const hCanvas = document.getElementById("lab-history-chart");
    if (hCanvas && typeof Chart !== "undefined") {
      destroyChart("lab-history");
      const sageHist = st.training_history.sage || [];
      const lstmHist = st.training_history.lstm || [];
      const maxLen = Math.max(sageHist.length, lstmHist.length);
      state.charts["lab-history"] = new Chart(hCanvas, {
        type: "line",
        data: {
          labels: Array.from({ length: maxLen }, (_, i) => `#${i + 1}`),
          datasets: [
            {
              label: "GraphSAGE Val PR-AUC",
              data: sageHist.map((p) => p.val_pr_auc),
              borderColor: "#38bdf8",
              tension: 0.3,
              pointRadius: 1.5,
              borderWidth: 2,
            },
            {
              label: "LSTM Val PR-AUC",
              data: lstmHist.map((p) => p.val_pr_auc),
              borderColor: "#10b981",
              tension: 0.3,
              pointRadius: 1.5,
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { labels: { color: "#cbd5e1", font: { size: 11 } } } },
          scales: {
            x: { ticks: { color: "#64748b", maxTicksLimit: 10 }, grid: { color: "rgba(148,163,184,0.06)" } },
            y: { min: 0.2, max: 1.0, ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
          },
        },
      });
    }

    // Per-step test drift chart
    const pCanvas = document.getElementById("lab-perstep-chart");
    if (pCanvas && typeof Chart !== "undefined") {
      destroyChart("lab-perstep");
      const ps = st.per_step_fused_test || [];
      state.charts["lab-perstep"] = new Chart(pCanvas, {
        type: "bar",
        data: {
          labels: ps.map((r) => `T${r.step}`),
          datasets: [
            { label: "Recall", data: ps.map((r) => Number(r.recall)), backgroundColor: "rgba(56,189,248,0.75)", borderRadius: 4 },
            { label: "F1 Score", data: ps.map((r) => Number(r.f1)), backgroundColor: "rgba(249,115,22,0.75)", borderRadius: 4 },
            { label: "PR-AUC", data: ps.map((r) => Number(r.pr_auc)), backgroundColor: "rgba(16,185,129,0.75)", borderRadius: 4 },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { labels: { color: "#cbd5e1", font: { size: 11 } } } },
          scales: {
            x: { ticks: { color: "#94a3b8" }, grid: { display: false } },
            y: { min: 0, max: 1.0, ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
          },
        },
      });
    }
  } catch (err) {
    if (!silent) showToast(`Ensemble status error: ${err.message}`, "error");
  }
}

async function loadLabTopTransactions() {
  const tbody = document.getElementById("lab-top-tx-body");
  if (!tbody) return;
  const step = document.getElementById("lab-step-filter")?.value || "";
  const label = document.getElementById("lab-label-filter")?.value || "all";
  const qs = new URLSearchParams({ limit: "20", label });
  if (step) qs.set("step", step);

  try {
    const res = await apiFetch(`/api/v1/model/replay/top?${qs.toString()}`);
    clear(tbody);
    (res.items || []).forEach((tx) => {
      const gtCls = tx.ground_truth === "Illicit" ? "critical" : tx.ground_truth === "Licit" ? "low" : "muted";
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, el("button", { type: "button", className: "cell-link", textContent: tx.tx_id, onClick: () => inspectEllipticTx(tx.tx_id) })),
          el("td", { className: "mono", textContent: `T-${tx.step}` }),
          el("td", {}, el("span", { className: `badge ${riskBadgeClass(tx.risk_level)} mono`, textContent: `${tx.risk_score_100}%` })),
          el("td", { className: "mono text-cyan", textContent: Number(tx.sage_prob).toFixed(4) }),
          el("td", { className: "mono", textContent: `${tx.total_degree} (${tx.in_degree}/${tx.out_degree})` }),
          el("td", {}, el("span", { className: `badge ${gtCls}`, textContent: tx.ground_truth })),
          el("td", {}, el("button", { type: "button", className: "btn btn-outline btn-sm", textContent: "Inspect", onClick: () => inspectEllipticTx(tx.tx_id) })),
        ])
      );
    });
  } catch (err) {
    showToast(`Failed to load replay TXs: ${err.message}`, "error");
  }
}

async function inspectEllipticTx(txId) {
  const clean = String(txId || "").trim();
  if (!/^\d{1,18}$/.test(clean)) {
    showToast("Invalid Elliptic TX ID.", "error");
    return;
  }
  try {
    const data = await apiFetch(`/api/v1/model/replay/tx/${encodeURIComponent(clean)}?hops=2`);
    setText("lab-selected-txid", `TX ${data.tx_id} · T-${data.step}`);
    initCytoscapeGraph("cy-canvas-elliptic", data.graph, {
      layout: "cose",
      inspectorId: "lab-tx-features",
      onPivot: (id) => inspectEllipticTx(id),
    });

    const box = document.getElementById("lab-tx-features");
    if (box) {
      clear(box);
      box.appendChild(
        el("div", { className: "flex-gap mb-14" }, [
          el("span", { className: `badge ${riskBadgeClass(data.risk_level)} mono`, textContent: `Fused: ${data.risk_score_100}%` }),
          el("span", { className: "badge info mono", textContent: `GraphSAGE: ${data.sage_prob} (logit ${data.sage_logit})` }),
          data.iforest_v2_score !== null && data.iforest_v2_score !== undefined
            ? el("span", { className: "badge low mono", textContent: `IForest v2: ${data.iforest_v2_score}` })
            : null,
          el("span", { className: `badge ${data.ground_truth === "Illicit" ? "critical" : data.ground_truth === "Licit" ? "low" : "muted"}`, textContent: `Truth: ${data.ground_truth}` }),
        ])
      );
      (data.top_features || []).slice(0, 6).forEach((f) => {
        const pct = Math.min(100, (f.abs_magnitude / 4.0) * 100);
        box.appendChild(
          el("div", { className: "progress-container" }, [
            el("div", { className: "progress-header" }, [
              el("span", { textContent: `${f.feature} · ${f.scope}` }),
              el("strong", { textContent: `z = ${f.z_score}` }),
            ]),
            el("div", { className: "progress-bar-bg" }, [
              el("div", { className: `progress-bar-fill ${f.z_score > 0 ? "crimson" : ""}`, style: { width: `${pct}%` } }),
            ]),
          ])
        );
      });
    }
  } catch (err) {
    showToast(`Elliptic inspection failed: ${err.message}`, "error");
  }
}

// ============================================================================
// MODEL CALIBRATION & HISTORICAL MODEL COMPARISON
// ============================================================================
function renderCalibrationPanel(cal) {
  if (!cal || !cal.fused_test) return;
  const ft = cal.fused_test;
  const basePct = (Number(ft.base_rate || 0) * 100).toFixed(2);
  setText("lab-calibration-meta", `Brier: ${ft.brier ?? "—"} · ECE: ${ft.ece ?? "—"} · Illicit base: ${basePct}%`);

  const canvas = document.getElementById("lab-calibration-chart");
  if (!canvas || typeof Chart === "undefined") return;
  destroyChart("lab-calibration");

  const bins = Array.isArray(ft.bins) ? ft.bins : [];
  const gsBins = Array.isArray(cal.graphsage_test?.bins) ? cal.graphsage_test.bins : [];
  const gsMap = new Map(gsBins.map((b) => [b.bin, b.empirical_rate]));

  state.charts["lab-calibration"] = new Chart(canvas, {
    type: "line",
    data: {
      labels: bins.map((b) => b.bin),
      datasets: [
        {
          label: "Fused Observed Illicit Rate",
          data: bins.map((b) => b.empirical_rate),
          borderColor: "#38bdf8",
          backgroundColor: "rgba(56,189,248,0.16)",
          tension: 0.25,
          pointRadius: 3.5,
          borderWidth: 2.2,
        },
        {
          label: "GraphSAGE Observed Rate",
          data: bins.map((b) => (gsMap.has(b.bin) ? gsMap.get(b.bin) : null)),
          borderColor: "#10b981",
          spanGaps: true,
          tension: 0.25,
          pointRadius: 3,
          borderWidth: 2,
        },
        {
          label: "Perfect Calibration (mean pred)",
          data: bins.map((b) => b.mean_pred),
          borderColor: "#94a3b8",
          borderDash: [5, 4],
          pointRadius: 0,
          borderWidth: 1.5,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: { color: "#cbd5e1", font: { size: 11 } } } },
      scales: {
        x: { ticks: { color: "#94a3b8" }, grid: { color: "rgba(148,163,184,0.06)" } },
        y: { min: 0, max: 1.0, ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
      },
    },
  });
}

function renderHistoricalComparison(rows) {
  const tbody = document.getElementById("lab-history-compare-body");
  if (!tbody || !Array.isArray(rows)) return;
  clear(tbody);
  rows.forEach((r) => {
    const dRoc = Number(r.delta_roc_vs_legacy || 0);
    const dLabel = dRoc === 0 ? "baseline" : `${dRoc > 0 ? "+" : ""}${dRoc.toFixed(4)}`;
    const dCls = dRoc > 0.05 ? "text-emerald" : dRoc < 0 ? "text-crimson" : "text-muted";
    const statusCls = r.status === "Deprecated" ? "critical" : r.status === "Precomputed" ? "info" : "low";
    tbody.appendChild(
      el("tr", {}, [
        el("td", { textContent: r.model }),
        el("td", {}, el("span", { className: `badge ${statusCls}`, textContent: r.version })),
        el("td", { className: "mono", textContent: Number(r.test_roc_auc).toFixed(4) }),
        el("td", { className: `mono ${dCls}`, textContent: dLabel }),
        el("td", { className: "mono", textContent: Number(r.test_pr_auc).toFixed(4) }),
        el("td", { className: "mono", textContent: Number(r.test_f1).toFixed(3) }),
        el("td", { className: "mono", textContent: `${(Number(r.test_fpr) * 100).toFixed(2)}%` }),
      ])
    );
  });
}

// ============================================================================
// ARCHITECTURE TRUTH & CALIBRATION PANELS
// ============================================================================
function renderArchitectureSummary(summary) {
  if (!summary) return;
  const tiles = [
    ["GraphSAGE (Live / Cached NumPy)", "LIVE", "low", summary.graphsage_role],
    ["LSTM (Seq=5)", "PRECOMPUTED", "info", summary.lstm_role],
    ["Isolation Forest v2 (169f)", "STANDALONE", "medium", summary.iforest_v2_role],
    ["Legacy Isolation Forest (99f)", "DEPRECATED", "critical", summary.iforest_legacy_role],
    ["Logistic Fusion Meta-Learner", "NUMPY", "info", summary.fusion_role],
    ["Drift, Imbalance & Calibration", "CAVEAT", "medium", `${summary.temporal_drift_note} ${summary.calibration_note}`],
  ];
  ["ai-arch-summary-grid", "lab-arch-summary-grid"].forEach((containerId) => {
    const grid = document.getElementById(containerId);
    if (!grid) return;
    clear(grid);
    tiles.forEach(([title, tag, badgeCls, body]) => {
      grid.appendChild(
        el("div", { className: "arch-tile" }, [
          el("div", { className: "arch-tile-title" }, [
            el("span", { textContent: title }),
            el("span", { className: `badge ${badgeCls}`, textContent: tag }),
          ]),
          el("div", { className: "arch-tile-body", textContent: body || "" }),
        ])
      );
    });
  });
}

// ============================================================================
// RBAC MODEL GOVERNANCE & GLOBAL AUTH MODAL
// ============================================================================
function openAuthModal() {
  const modal = document.getElementById("auth-modal");
  if (!modal) return;
  const form = document.getElementById("auth-modal-login-form");
  const info = document.getElementById("auth-modal-session-info");
  if (authSession) {
    if (form) form.hidden = true;
    if (info) info.hidden = false;
    setText("modal-session-detail", `${authSession.username} · ${authSession.role_label}`);
    setText("modal-session-expiry", `Session expires: ${authSession.expires_at_24h || "30m TTL"} (stored in memory only)`);
  } else {
    if (form) form.hidden = false;
    if (info) info.hidden = true;
  }
  modal.hidden = false;
  modal.classList.add("open");
}

function closeAuthModal() {
  const modal = document.getElementById("auth-modal");
  if (modal) {
    modal.classList.remove("open");
    modal.hidden = true;
  }
}

async function handleModalLogin() {
  const uEl = document.getElementById("modal-username");
  const pEl = document.getElementById("modal-password");
  const username = uEl ? uEl.value.trim() : "";
  const password = pEl ? pEl.value : "";
  if (!username || !password) {
    showToast("Enter username and password.", "error");
    return;
  }
  const ok = await performLogin(username, password);
  if (ok) {
    if (pEl) pEl.value = "";
    closeAuthModal();
  }
}

async function performLogin(username, password, opts = {}) {
  try {
    const res = await apiFetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    authToken = res.token;
    authSession = res;
    hideErrorBanner("signin-error-banner");
    hideErrorBanner("report-auth-banner");
    updateRbacUI();
    renderAlertsTables();
    loadAlerts();
    if (currentViewId === "view-evidence-report") loadEvidenceReport(window.currentTargetWallet);
    if (res.can_view_audit) loadModelAuditLog();
    showToast(
      res.can_update_model
        ? `Signed in as ${res.role_label} — model & alert controls enabled.`
        : res.can_edit_alerts
          ? `Signed in as ${res.role_label} — alert triage enabled (model updates restricted).`
          : `Signed in as ${res.role_label} — read-only access.`,
      res.can_update_model || res.can_edit_alerts ? "success" : "info"
    );
    return true;
  } catch (err) {
    if (opts.showInlineBanner) {
      showErrorBanner("signin-error-banner", "signin-error-text", err.message);
    }
    showToast(`Sign-in failed: ${err.message}`, "error");
    return false;
  }
}

function updateRbacUI() {
  const badge = document.getElementById("rbac-status-badge");
  const authBox = document.getElementById("rbac-auth-box");
  const sessBox = document.getElementById("rbac-session-box");
  const sessUser = document.getElementById("rbac-session-user");
  const canEdit = Boolean(authSession && authSession.can_update_model);
  const canEditAlerts = Boolean(authSession && authSession.can_edit_alerts);

  const topAuthBtn = document.getElementById("topbar-auth-btn");
  if (topAuthBtn) topAuthBtn.classList.toggle("signed-in", Boolean(authSession));
  setText("topbar-auth-text", authSession ? `${authSession.username}` : "Sign In");

  const alertsSignBtn = document.getElementById("btn-alerts-signin");
  if (alertsSignBtn) alertsSignBtn.textContent = canEditAlerts ? `Signed in: ${authSession.username}` : "Sign In to Triage";
  const alertsBannerText = document.getElementById("alerts-auth-text");
  if (alertsBannerText) {
    alertsBannerText.textContent = canEditAlerts
      ? `Triage enabled as ${authSession.username} (${authSession.role_label}). All status changes & feedback are audit-logged.`
      : "Read-only mode: sign in as an Analyst, ML/XML Engineer, or Admin to change alert statuses or submit analyst feedback.";
  }

  if (authBox) authBox.hidden = Boolean(authSession);
  if (sessBox) sessBox.hidden = !authSession;

  if (badge) {
    if (!authSession) {
      badge.className = "badge critical";
      badge.textContent = "Locked · Admin / ML / XML Only";
    } else if (canEdit) {
      badge.className = "badge low";
      badge.textContent = `Authorized · ${authSession.role_label}`;
    } else {
      badge.className = "badge medium";
      badge.textContent = `Read-Only · ${authSession.role_label}`;
    }
  }
  if (sessUser && authSession) {
    sessUser.textContent = `${authSession.username} (${authSession.role_label})`;
  }

  ["rbac-thr-medium", "rbac-thr-high", "btn-rbac-save-thr", "btn-rbac-retrain"].forEach((id) => {
    const node = document.getElementById(id);
    if (node) node.disabled = !canEdit;
  });
}

async function handleRbacLogin() {
  const uEl = document.getElementById("rbac-username");
  const pEl = document.getElementById("rbac-password");
  const username = uEl ? uEl.value.trim() : "";
  const password = pEl ? pEl.value : "";
  if (!username || !password) {
    showToast("Enter username and password.", "error");
    return;
  }
  const ok = await performLogin(username, password);
  if (ok && pEl) pEl.value = "";
}

async function handleRbacLogout() {
  try {
    const headers = {};
    if (authToken) headers.Authorization = `Bearer ${authToken}`;
    await fetch("/api/v1/auth/logout", {
      method: "POST",
      headers,
      credentials: "same-origin",
    });
  } catch (_) {}
  authToken = null;
  authSession = null;
  updateRbacUI();
  renderAlertsTables();
  loadAlerts();
  loadModelAuditLog();
  showSignInGate();
  showToast("Signed out — returned to Sign In page.", "info");
}

async function handleUpdateThresholds() {
  if (!authSession) {
    showToast("Sign in as an ML or XML/XAI engineer first.", "error");
    return;
  }
  const medVal = Number(document.getElementById("rbac-thr-medium")?.value);
  const highVal = Number(document.getElementById("rbac-thr-high")?.value);
  try {
    const res = await apiFetch("/api/v1/model/thresholds", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ thr_medium: medVal, thr_high: highVal }),
    });
    setText("lab-thresholds-meta", `thr_medium=${res.thr_medium.toFixed(4)} · thr_high=${res.thr_high.toFixed(4)} · updated ${res.updated_at_24h}`);
    showToast(`Thresholds updated by ${res.updated_by}`, "success");
    loadModelAuditLog();
  } catch (err) {
    showToast(`Update blocked: ${err.message}`, "error");
    loadModelAuditLog();
  }
}

async function handleRetrainIforest() {
  if (!authSession) {
    showToast("Sign in as an ML or XML/XAI engineer first.", "error");
    return;
  }
  const btn = document.getElementById("btn-rbac-retrain");
  if (btn) btn.disabled = true;
  showToast("Retraining leak-free Isolation Forest v2…", "info");
  try {
    const res = await apiFetch("/api/v1/model/retrain-iforest", {
      method: "POST",
    });
    showToast(`IForest v2 retrained at ${res.timestamp_24h} by ${res.triggered_by}`, "success");
    state.ensembleLoaded = false;
    await loadEnsembleStatus(false);
    await loadModelAuditLog();
  } catch (err) {
    showToast(`Retrain blocked: ${err.message}`, "error");
    loadModelAuditLog();
  } finally {
    updateRbacUI();
  }
}

async function loadModelAuditLog() {
  const tbody = document.getElementById("rbac-audit-body");
  if (!tbody) return;
  if (!authSession?.can_view_audit) {
    clear(tbody);
    tbody.appendChild(el("tr", {}, el("td", { className: "empty-state", textContent: "Sign in as Analyst, ML/XML Engineer, or Admin to view governance audit logs." })));
    return;
  }
  try {
    const data = await apiFetch("/api/v1/model/audit-log?limit=25");
    clear(tbody);
    const items = data.items || [];
    if (!items.length) {
      tbody.appendChild(el("tr", {}, el("td", { className: "empty-state", textContent: "No governance events recorded yet." })));
      return;
    }
    items.forEach((row) => {
      const outCls = row.outcome === "ALLOWED" ? "low" : row.outcome === "DENIED" ? "critical" : "medium";
      tbody.appendChild(
        el("tr", {}, [
          el("td", { className: "mono text-secondary", textContent: row.timestamp_24h }),
          el("td", { className: "mono", textContent: row.actor }),
          el("td", { textContent: row.role }),
          el("td", { className: "mono", textContent: row.action }),
          el("td", {}, el("span", { className: `badge ${outCls}`, textContent: row.outcome })),
          el("td", { className: "cell-truncate", title: row.details || "", textContent: row.details || "—" }),
        ])
      );
    });
  } catch (err) {
    clear(tbody);
    tbody.appendChild(el("tr", {}, el("td", { className: "empty-state", textContent: err.status === 401 || err.status === 403 ? "Sign in with authorized role to view audit logs." : `Audit log unavailable: ${err.message}` })));
  }
}

// ============================================================================
// SECURITY POSTURE MODAL
// ============================================================================
function openSecurityModal() {
  const modal = document.getElementById("security-modal");
  const list = document.getElementById("security-checklist");
  if (!modal || !list) return;
  clear(list);

  const checks = [
    ["Strict Content-Security-Policy & HSTS", "script-src 'self' with vendored Chart.js & Cytoscape.js (zero CDN risk). HSTS enforced on HTTPS / production deployments; /docs disabled in production."],
    ["Fail-Closed Server-Side Auth & RBAC", "Argon2id hashing (scrypt fallback locally), HttpOnly SameSite=Strict cookies + CSRF check, 15m idle / 60m max TTL. Postgres (TLS required) via DATABASE_URL with SQLite local fallback. Roles: admin, ml_engineer, xml_engineer, analyst, viewer."],
    ["Dual Hash-Chained Audit Trail", "Authenticated actions and throttled anonymous/unauthenticated events live in separate SHA-256 hash chains with independent caps so anonymous floods cannot evict security audit entries."],
    ["Zero-XSS DOM Architecture", "All dynamic views built via textContent / DOM APIs with zero inline event handlers or raw innerHTML."],
    ["Sandboxed PyTorch .pt Loader", "sage.pt and lstm.pt parsed through an allowlisted SafeUnpickler blocking arbitrary pickle execution."],
    ["SSRF-Hardened Mempool Proxy", "Only hardcoded HTTPS origins (mempool.emzy.de, blockstream.info, mempool.space) with regex input checks, no redirects, 2 MB cap, and provider health counters."],
    ["Cycle-Safe Graph & Strict CORS", "Graph neighborhoods cap nodes (75) and edges (300); fund tracing prevents cycles with strict visited sets. Proxy-aware rate limiting via X-Forwarded-For in production."],
    ["Formula-Safe Exports & Provenance", "RFC 4180 + formula-neutralized CSV exports, schema-versioned JSON reports, and explicit Live vs Demo vs Historical Replay badges."],
  ];

  checks.forEach(([title, desc]) => {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("width", "15");
    svg.setAttribute("height", "15");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2.5");
    const poly = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
    poly.setAttribute("points", "20 6 9 17 4 12");
    svg.appendChild(poly);

    list.appendChild(
      el("div", { className: "sec-check-item" }, [
        svg,
        el("div", {}, [
          el("strong", { style: { color: "#fff", display: "block" }, textContent: title }),
          el("span", { className: "text-secondary", textContent: desc }),
        ]),
      ])
    );
  });

  modal.hidden = false;
  modal.classList.add("open");
}

function closeSecurityModal() {
  const modal = document.getElementById("security-modal");
  if (modal) {
    modal.classList.remove("open");
    modal.hidden = true;
  }
}
