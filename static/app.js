"use strict";

(function () {
  const routeBadge = document.getElementById("route-badge");

  const researchForm = document.getElementById("research-form");
  const topicInput = document.getElementById("topic-input");
  const urlsInput = document.getElementById("urls-input");
  const filesInput = document.getElementById("files-input");
  const useCachedInput = document.getElementById("use-cached-input");
  const offlineModeInput = document.getElementById("offline-mode-input");
  const cloudInputs = [document.getElementById("allow-public-cloud"), document.getElementById("allow-sensitive-cloud")];
  const authView = document.getElementById("auth-view");
  const appView = document.getElementById("app-view");
  const authForm = document.getElementById("auth-form");
  const authStatus = document.getElementById("auth-status");
  const authUsername = document.getElementById("auth-username");
  const authPassword = document.getElementById("auth-password");
  const authConfirm = document.getElementById("auth-confirm");
  const authSubmit = document.getElementById("auth-submit");
  const authSwitch = document.getElementById("auth-switch");
  const userLabel = document.getElementById("user-label");
  const logoutBtn = document.getElementById("logout-btn");
  const toolActivity = document.getElementById("tool-activity");
  const notesPanel = document.getElementById("notes-panel");
  const workingNotes = document.getElementById("working-notes");
  const runBtn = document.getElementById("run-btn");
  const chatTestBtn = document.getElementById("chat-test-btn");

  const sourcesList = document.getElementById("sources-list");
  const routeBanner = document.getElementById("route-banner");
  const healthBanner = document.getElementById("health-banner");
  const warningBanner = document.getElementById("warning-banner");
  const pipelineError = document.getElementById("pipeline-error");
  const streamIndicator = document.getElementById("stream-indicator");
  const reportOutput = document.getElementById("report-output");
  const reportMetrics = document.getElementById("report-metrics");
  const claimsList = document.getElementById("claims-list");

  const statPctLocal = document.getElementById("stat-pct-local");
  const statBytesCloud = document.getElementById("stat-bytes-cloud");
  const statCostSaved = document.getElementById("stat-cost-saved");
  const statClaims = document.getElementById("stat-claims");
  const statGroundedness = document.getElementById("stat-groundedness");
  const verifyAuditBtn = document.getElementById("verify-audit-btn");
  const auditStatus = document.getElementById("audit-status");
  const historyList = document.getElementById("history-list");
  const refreshHistoryBtn = document.getElementById("refresh-history-btn");
  const deleteDataBtn = document.getElementById("delete-data-btn");
  const deleteStatus = document.getElementById("delete-status");

  const approvalModal = document.getElementById("approval-modal");
  const modalMeta = document.getElementById("modal-meta");
  const modalRedactions = document.getElementById("modal-redactions");
  const modalPayload = document.getElementById("modal-payload");
  const modalSha = document.getElementById("modal-sha");
  const approveSendBtn = document.getElementById("approve-send-btn");
  const denySendBtn = document.getElementById("deny-send-btn");

  let pendingApproval = null;
  let reportBuffer = "";
  let claimResults = [];
  let deleteArmed = false;
  let activeReportId = null;

  function show(el) {
    el.classList.remove("hidden");
  }

  function hide(el) {
    el.classList.add("hidden");
  }

  function setRouteBadge(where, label) {
    routeBadge.textContent = label;
    routeBadge.className = "badge " + (where === "cloud" ? "badge-cloud" : "badge-local");
  }

  function setStagePill(activeAgent) {
    const pills = document.querySelectorAll(".step-pill");
    const order = ["collector", "router", "analyst", "writer", "fact_checker"];
    const activeIdx = order.indexOf(activeAgent);
    pills.forEach(function (pill) {
      const idx = order.indexOf(pill.dataset.agent);
      pill.classList.remove("active", "done");
      if (activeAgent === "done") {
        pill.classList.add("done");
      } else if (idx < activeIdx) {
        pill.classList.add("done");
      } else if (idx === activeIdx) {
        pill.classList.add("active");
      }
    });
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  function appendCitedText(container, text) {
    const parts = text.split(/(\[\d+\])/g);
    parts.forEach(function (part) {
      const match = /^\[(\d+)\]$/.exec(part);
      if (match) {
        const link = document.createElement("a");
        link.href = "#source-" + match[1];
        link.className = "cite-link";
        link.textContent = part;
        link.addEventListener("click", function (ev) {
          ev.preventDefault();
          const target = document.getElementById("source-" + match[1]);
          if (target) {
            document.querySelectorAll(".source-item").forEach(function (n) {
              n.classList.remove("highlight");
            });
            target.classList.add("highlight");
            target.scrollIntoView({ behavior: "smooth", block: "nearest" });
          }
        });
        container.appendChild(link);
      } else {
        container.appendChild(document.createTextNode(part));
      }
    });
  }

  function renderReportWithCitations(text) {
    reportOutput.classList.remove("muted");
    reportOutput.textContent = "";

    if (!claimResults.length) {
      appendCitedText(reportOutput, text);
      return;
    }

    let cursor = 0;
    const matches = [];
    claimResults.forEach(function (claim) {
      if (!claim.sentence) return;
      const idx = text.indexOf(claim.sentence, cursor);
      if (idx !== -1) {
        matches.push({ start: idx, end: idx + claim.sentence.length, claim: claim });
        cursor = idx + claim.sentence.length;
      }
    });

    if (!matches.length) {
      appendCitedText(reportOutput, text);
      return;
    }

    let pos = 0;
    matches.forEach(function (m) {
      if (m.start > pos) {
        appendCitedText(reportOutput, text.slice(pos, m.start));
      }
      const span = document.createElement("span");
      if (m.claim.status === "SUPPORTED") {
        span.className = "claim-inline-supported";
      } else if (m.claim.status === "UNCITED" || m.claim.status === "UNVERIFIED") {
        span.className = "claim-inline-uncited";
      } else {
        span.className = "claim-inline-unsupported";
      }
      span.title = m.claim.status + ": " + (m.claim.reason || "");
      appendCitedText(span, text.slice(m.start, m.end));
      reportOutput.appendChild(span);
      pos = m.end;
    });
    if (pos < text.length) {
      appendCitedText(reportOutput, text.slice(pos));
    }
  }

  function renderRedactedPayloadPreview(text) {
    modalPayload.textContent = "";
    const parts = String(text || "").split(/(\[(?:EMAIL|PHONE|ID|PERSON)_\d+\])/g);
    parts.forEach(function (part) {
      if (/^\[(?:EMAIL|PHONE|ID|PERSON)_\d+\]$/.test(part)) {
        const pill = document.createElement("span");
        pill.className = "pii-pill";
        pill.textContent = part;
        modalPayload.appendChild(pill);
      } else {
        modalPayload.appendChild(document.createTextNode(part));
      }
    });
  }

  function renderStats(stats) {
    statPctLocal.textContent = stats.pct_local + "%";
    statBytesCloud.textContent = formatBytes(stats.bytes_cloud);
    statCostSaved.textContent = "$" + Number(stats.estimated_cost_saved_usd).toFixed(4);
    statClaims.textContent = stats.claims_verified + " / " + stats.claims_flagged;
    statGroundedness.textContent = stats.claims_verified + stats.claims_flagged > 0
      ? stats.groundedness_pct + "%" : "—";
  }

  function renderReportMetrics(stats) {
    reportMetrics.textContent = "This report · " + stats.pct_local + "% local model traffic · " +
      formatBytes(stats.bytes_cloud) + " cloud model traffic · " +
      stats.claims_verified + " verified / " + stats.claims_flagged + " flagged";
    show(reportMetrics);
  }

  async function refreshDashboard() {
    try {
      const statsRes = await fetch("/api/stats", { credentials: "same-origin" });
      if (statsRes.ok) {
        renderStats(await statsRes.json());
      }
      const histRes = await fetch("/api/reports", { credentials: "same-origin" });
      if (histRes.ok) {
        renderHistory(await histRes.json());
      }
    } catch (_) {
      // Ignore transient dashboard load issues
    }
  }

  function renderHistory(items) {
    historyList.textContent = "";
    if (!items.length) {
      const li = document.createElement("li");
      li.className = "muted small";
      li.textContent = "No saved reports yet.";
      historyList.appendChild(li);
      return;
    }
    items.forEach(function (item) {
      const li = document.createElement("li");
      li.className = "history-item";

      const title = document.createElement("div");
      title.textContent = item.topic;
      li.appendChild(title);

      const meta = document.createElement("div");
      meta.className = "muted tiny";
      meta.textContent =
        item.level +
        " • " +
        item.route +
        " • " +
        item.claims_supported +
        " verified / " +
        item.claims_unsupported +
        " flagged";
      li.appendChild(meta);

      const timestamp = document.createElement("time");
      timestamp.className = "muted tiny";
      const dateTime = /(?:Z|[+-]\d{2}:\d{2})$/.test(item.created_at) ? item.created_at : item.created_at + "Z";
      const createdAt = new Date(dateTime);
      timestamp.dateTime = dateTime;
      timestamp.textContent = Number.isNaN(createdAt.getTime()) ? item.created_at : createdAt.toLocaleString();
      li.appendChild(timestamp);

      const actions = document.createElement("div");
      actions.className = "history-actions";

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "btn btn-secondary btn-sm";
      openBtn.textContent = "Open";
      openBtn.addEventListener("click", function () {
        loadSavedReport(item.id);
      });

      const exportLink = document.createElement("a");
      exportLink.href = "/api/reports/" + item.id + "/export";
      exportLink.className = "btn btn-ghost btn-sm";
      exportLink.textContent = "Export .md";

      const proofLink = document.createElement("a");
      proofLink.href = "/api/reports/" + item.id + "/proof";
      proofLink.className = "btn btn-ghost btn-sm";
      proofLink.textContent = "JSON proof";

      const deleteBtn = document.createElement("button");
      deleteBtn.type = "button";
      deleteBtn.className = "btn btn-danger btn-sm";
      deleteBtn.textContent = "Delete";
      deleteBtn.addEventListener("click", async function () {
        if (runBtn.disabled || !window.confirm("Delete this saved report?")) return;
        try {
          const response = await fetch("/api/reports/" + item.id, { method: "DELETE" });
          if (!response.ok) throw new Error();
          if (activeReportId === item.id) resetRunOutput();
          deleteStatus.textContent = "Report deleted.";
          await refreshDashboard();
        } catch (_) {
          deleteStatus.textContent = "Could not delete the report.";
        }
      });

      actions.appendChild(openBtn);
      actions.appendChild(exportLink);
      actions.appendChild(proofLink);
      actions.appendChild(deleteBtn);
      li.appendChild(actions);
      historyList.appendChild(li);
    });
  }

  async function loadSavedReport(reportId) {
    if (runBtn.disabled) return;
    const res = await fetch("/api/reports/" + reportId, { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    resetRunOutput();
    activeReportId = reportId;
    reportBuffer = data.markdown || "";
    claimResults = data.claim_checks || [];
    renderReportWithCitations(reportBuffer);

    if (data.is_health_topic) {
      show(healthBanner);
    }
    (data.sources || []).forEach(addSourceItem);
    claimResults.forEach(addClaimItem);
    (data.activity || []).forEach(addActivity);
    showWorkingNotes(data.working_notes || []);
    if (data.stats) renderReportMetrics(data.stats);
    setRouteBadge(data.route, data.route === "cloud" ? "Cloud (Approved)" : "Local");
  }

  function addSourceItem(src) {
    const li = document.createElement("li");
    li.className = "source-item";
    li.id = "source-" + src.id;

    const head = document.createElement("div");
    const strong = document.createElement("strong");
    strong.textContent = "[" + src.id + "] " + src.title;
    head.appendChild(strong);
    li.appendChild(head);

    const meta = document.createElement("div");
    meta.className = "muted tiny";
    meta.textContent = src.origin + " • " + src.source_ref;
    li.appendChild(meta);

    if (src.preview) {
      const prev = document.createElement("div");
      prev.className = "muted small";
      prev.textContent = src.preview;
      li.appendChild(prev);
    }
    sourcesList.appendChild(li);
  }

  function addClaimItem(claim) {
    const li = document.createElement("li");
    const isUnsupported = claim.status === "UNSUPPORTED";
    li.className = "claim-item" + (isUnsupported ? " unsupported" : "");

    const badge = document.createElement("span");
    if (claim.status === "SUPPORTED") {
      badge.className = "badge badge-local";
    } else if (claim.status === "UNCITED" || claim.status === "UNVERIFIED") {
      badge.className = "badge badge-warn";
    } else {
      badge.className = "badge badge-danger";
    }
    badge.textContent =
      claim.citation_id > 0
        ? claim.status + " [" + claim.citation_id + "]"
        : claim.status;
    li.appendChild(badge);

    const sent = document.createElement("div");
    sent.textContent = claim.sentence;
    li.appendChild(sent);

    const reason = document.createElement("div");
    reason.className = "muted tiny";
    reason.textContent = claim.reason;
    li.appendChild(reason);

    claimsList.appendChild(li);
  }

  function resetRunOutput() {
    activeReportId = null;
    reportBuffer = "";
    claimResults = [];
    reportOutput.textContent = "";
    hide(reportMetrics);
    reportOutput.classList.add("muted");
    sourcesList.textContent = "";
    claimsList.textContent = "";
    toolActivity.textContent = "";
    showWorkingNotes([]);
    hide(routeBanner);
    hide(healthBanner);
    warningBanner.textContent = "";
    hide(warningBanner);
    hide(pipelineError);
    setStagePill("");
  }

  function addActivity(activity) {
    const entry = document.createElement("li");
    entry.className = "small";
    entry.textContent = activity.label + " · " + activity.detail + " · " + activity.duration_ms + " ms";
    toolActivity.appendChild(entry);
  }

  function showWorkingNotes(notes) {
    workingNotes.textContent = notes.join("\n\n");
    notesPanel.open = false;
    notesPanel.classList.toggle("hidden", notes.length === 0);
  }

  async function consumeSseResponse(response) {
    if (!response.ok) {
      const errText = await response.text();
      let msg = "Request failed (" + response.status + ")";
      try {
        const parsed = JSON.parse(errText);
        if (typeof parsed.detail === "string") msg = parsed.detail;
      } catch (_) {}
      pipelineError.textContent = msg;
      show(pipelineError);
      return;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      buffer += decoder.decode(chunk.value, { stream: true });

      const frames = buffer.split("\n\n");
      buffer = frames.pop() || "";

      for (const frame of frames) {
        const lines = frame.split("\n");
        let eventName = "message";
        let dataStr = "";
        for (const ln of lines) {
          if (ln.startsWith("event:")) {
            eventName = ln.slice(6).trim();
          } else if (ln.startsWith("data:")) {
            dataStr += ln.slice(5).trim();
          }
        }
        if (!dataStr) continue;
        try {
          handleSseEvent(eventName, JSON.parse(dataStr));
        } catch (_) {}
      }
    }
  }

  function handleSseEvent(eventName, data) {
    if (eventName === "stage") {
      setStagePill(data.agent);
      streamIndicator.textContent = data.label || data.agent;
      streamIndicator.className = "badge " + (data.where === "cloud" ? "badge-cloud" : "badge-local");
      if (data.where) {
        setRouteBadge(data.where, data.where === "cloud" ? "Cloud (Approved)" : "Local");
      }
    } else if (eventName === "source") {
      addSourceItem(data);
    } else if (eventName === "activity") {
      addActivity(data);
    } else if (eventName === "working_notes") {
      showWorkingNotes(data.notes || []);
    } else if (eventName === "source_warning") {
      warningBanner.textContent = [warningBanner.textContent, ...(data.warnings || [])].filter(Boolean).join(" | ");
      show(warningBanner);
    } else if (eventName === "route") {
      routeBanner.textContent =
        (data.level ? data.level + " • " : "") +
        "Route: " +
        String(data.route || "local").toUpperCase() +
        (data.reason ? " — " + data.reason : "");
      routeBanner.className = "route-banner" + (data.route === "cloud" ? " cloud" : "");
      show(routeBanner);
      if (data.is_health_topic) {
        show(healthBanner);
      }
      setRouteBadge(data.route, data.route === "cloud" ? "Cloud approval pending" : "Local");
    } else if (eventName === "approval_required") {
      pendingApproval = { runId: data.run_id, approvalId: data.approval_id };
      modalMeta.textContent =
        "Sensitivity: " + data.level + " | Target model: " + data.target_model;
      modalRedactions.textContent = "";
      const entries = Object.entries(data.redaction_counts || {});
      if (!entries.length) {
        const chip = document.createElement("span");
        chip.className = "badge badge-muted";
        chip.textContent = "No PII placeholders needed";
        modalRedactions.appendChild(chip);
      } else {
        entries.forEach(function ([kind, count]) {
          const chip = document.createElement("span");
          chip.className = "badge badge-warn";
          chip.textContent = count + " " + kind + " redacted";
          modalRedactions.appendChild(chip);
        });
      }
      renderRedactedPayloadPreview(data.payload_preview || "");
      modalSha.textContent = data.payload_sha256 || "";
      show(approvalModal);
    } else if (eventName === "token") {
      reportBuffer += data.text || "";
      renderReportWithCitations(reportBuffer);
    } else if (eventName === "report_revision") {
      reportBuffer = data.text || "";
      renderReportWithCitations(reportBuffer);
    } else if (eventName === "claim_check") {
      claimResults.push(data);
      addClaimItem(data);
      renderReportWithCitations(reportBuffer);
    } else if (eventName === "stats") {
      renderReportMetrics(data);
    } else if (eventName === "done") {
      activeReportId = data.report_id || null;
      setStagePill("done");
      streamIndicator.textContent = "Complete";
      streamIndicator.className = "badge badge-local";
      refreshDashboard();
    } else if (eventName === "error") {
      pipelineError.textContent = data.message || "Streaming error";
      show(pipelineError);
      streamIndicator.textContent = "Error";
      streamIndicator.className = "badge badge-danger";
    }
  }

  async function sendApprovalDecision(approve) {
    if (!pendingApproval) return;
    const target = pendingApproval;
    pendingApproval = null;
    hide(approvalModal);
    try {
      const response = await fetch("/api/research/" + encodeURIComponent(target.runId) + "/approve", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approval_id: target.approvalId, approve: approve }),
      });
      if (!response.ok) throw new Error();
    } catch (_) {
      handleSseEvent("error", { message: "Could not record the approval decision. An unanswered request stays local." });
    }
  }

  async function initWorkspace() {
    try {
      const response = await fetch("/api/auth/me");
      if (response.status === 401) return;
      if (!response.ok) throw new Error();
      const user = await response.json();
      userLabel.textContent = user.username;
      show(userLabel);
      show(logoutBtn);
      hide(authView);
      show(appView);
      await refreshDashboard();
    } catch (_) {
      authStatus.textContent = "Could not reach the workspace.";
    }
  }

  let registering = false;

  function setAuthMode(createAccount) {
    registering = createAccount;
    document.getElementById("auth-title").textContent = registering ? "Create a local account" : "Sign in to Quillgate AI";
    authSubmit.textContent = registering ? "Create account" : "Sign in";
    authSwitch.textContent = registering ? "Back to sign in" : "Create account";
    document.getElementById("auth-confirm-field").classList.toggle("hidden", !registering);
    authConfirm.disabled = !registering;
    authPassword.autocomplete = registering ? "new-password" : "current-password";
    authPassword.value = "";
    authConfirm.value = "";
    authStatus.textContent = "";
  }

  authSwitch.addEventListener("click", function () {
    setAuthMode(!registering);
    authUsername.focus();
  });

  authForm.addEventListener("submit", async function (event) {
    event.preventDefault();
    const action = registering ? "register" : "login";
    const credentials = { username: authUsername.value, password: authPassword.value };
    if (registering && authPassword.value !== authConfirm.value) {
      authStatus.textContent = "The passwords do not match.";
      authConfirm.focus();
      return;
    }
    if (registering) credentials.create_session = false;
    const buttons = authForm.querySelectorAll("button");
    buttons.forEach(button => { button.disabled = true; });
    authStatus.textContent = "";
    try {
      const response = await fetch("/api/auth/" + action, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(credentials),
      });
      if (!response.ok) {
        const data = await response.json();
        authStatus.textContent = typeof data.detail === "string" ? data.detail : "Check your details and try again.";
        return;
      }
      if (registering) {
        const user = await response.json();
        setAuthMode(false);
        authUsername.value = user.username;
        authStatus.textContent = "Account created. Enter your password to sign in.";
        authPassword.focus();
        return;
      }
      authForm.reset();
      await initWorkspace();
    } catch (_) {
      authStatus.textContent = "Could not reach the workspace.";
    } finally {
      buttons.forEach(button => { button.disabled = false; });
    }
  });

  logoutBtn.addEventListener("click", async function () {
    try {
      const response = await fetch("/api/auth/logout", { method: "POST" });
      if (!response.ok) throw new Error();
      window.location.reload();
    } catch (_) {
      handleSseEvent("error", { message: "Could not log out. Try again." });
    }
  });

  offlineModeInput.addEventListener("change", function () {
    cloudInputs.forEach(input => {
      input.disabled = offlineModeInput.checked;
      if (offlineModeInput.checked) input.checked = false;
    });
    if (offlineModeInput.checked) {
      setRouteBadge("local", "Offline Mode");
    } else {
      setRouteBadge("local", "Local-First");
    }
  });

  researchForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    resetRunOutput();
    runBtn.disabled = true;
    chatTestBtn.disabled = true;
    logoutBtn.disabled = true;
    streamIndicator.textContent = "Starting...";

    const formData = new FormData();
    formData.append("topic", topicInput.value);
    formData.append("urls", urlsInput.value);
    formData.append("use_cached", String(useCachedInput.checked));
    formData.append("offline_mode", String(offlineModeInput.checked));
    formData.append("allow_public_cloud", String(cloudInputs[0].checked));
    formData.append("allow_sensitive_cloud", String(cloudInputs[1].checked));
    for (const file of filesInput.files) {
      formData.append("files", file);
    }

    try {
      const res = await fetch("/api/research/stream", {
        method: "POST",
        credentials: "same-origin",
        body: formData,
      });
      await consumeSseResponse(res);
    } finally {
      runBtn.disabled = false;
      chatTestBtn.disabled = false;
      logoutBtn.disabled = false;
    }
  });

  chatTestBtn.addEventListener("click", async function () {
    resetRunOutput();
    runBtn.disabled = true;
    chatTestBtn.disabled = true;
    logoutBtn.disabled = true;
    streamIndicator.textContent = "Local";
    streamIndicator.className = "badge badge-local";
    setRouteBadge("local", "Local");
    try {
      const prompt = topicInput.value.trim() || "Say hello in one sentence and confirm you are running locally.";
      const res = await fetch("/api/chat-test", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: prompt }),
      });
      await consumeSseResponse(res);
    } finally {
      runBtn.disabled = false;
      chatTestBtn.disabled = false;
      logoutBtn.disabled = false;
    }
  });

  approveSendBtn.addEventListener("click", function () {
    sendApprovalDecision(true);
  });
  denySendBtn.addEventListener("click", function () {
    sendApprovalDecision(false);
  });

  verifyAuditBtn.addEventListener("click", async function () {
    const res = await fetch("/api/audit/verify", { credentials: "same-origin" });
    if (!res.ok) return;
    const data = await res.json();
    auditStatus.textContent = data.valid
      ? "Audit chain verified (" + data.entries + " entries, intact)."
      : "Audit chain mismatch detected!";
  });

  refreshHistoryBtn.addEventListener("click", refreshDashboard);

  deleteDataBtn.addEventListener("click", async function () {
    if (!deleteArmed) {
      deleteArmed = true;
      deleteDataBtn.textContent = "Confirm Permanent Delete";
      deleteStatus.textContent = "Click again within 5s to wipe all reports & audit logs.";
      setTimeout(function () {
        deleteArmed = false;
        deleteDataBtn.textContent = "Delete All My Data";
      }, 5000);
      return;
    }
    deleteArmed = false;
    deleteDataBtn.textContent = "Delete All My Data";
    const res = await fetch("/api/user/data", {
      method: "DELETE",
      credentials: "same-origin",
    });
    if (res.ok) {
      const data = await res.json();
      deleteStatus.textContent =
        "Deleted " + data.reports_deleted + " report(s) and " + data.audit_entries_deleted + " audit entry(s).";
      resetRunOutput();
      await refreshDashboard();
    }
  });

  initWorkspace();
})();
