let CURRENT_USER = null;
let CURRENT_TAB = null;
let SELECTED_MSG_ID = null;
let READING_MOBILE = false;

function getQueryParam(name) {
  return new URLSearchParams(window.location.search).get(name) || "";
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

async function boot() {
  const fromTag = getQueryParam("from");
  if (fromTag) {
    sessionStorage.setItem("pats_from", fromTag);
    const banner = document.getElementById("referral-banner");
    banner.textContent = `Social Media Link Detected (?from=${fromTag}) — Sign in to open your Training Module.`;
    banner.classList.remove("hidden");
  }
  try {
    const me = await api("/api/me");
    CURRENT_USER = me.user;
    showWorkspace();
  } catch {
    showLogin();
  }
}

function showLogin() {
  document.getElementById("topbar").classList.add("hidden");
  document.getElementById("mobile-bottom-nav").classList.add("hidden");
  document.getElementById("workspace-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
}

async function handleLogin(e) {
  e.preventDefault();
  const errBox = document.getElementById("login-error");
  errBox.classList.add("hidden");
  try {
    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;
    const res = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    CURRENT_USER = res.user;
    showWorkspace();
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove("hidden");
  }
}

async function logout() {
  await api("/api/logout", { method: "POST" });
  CURRENT_USER = null;
  SELECTED_MSG_ID = null;
  READING_MOBILE = false;
  showLogin();
}

function showWorkspace() {
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("topbar").classList.remove("hidden");
  document.getElementById("workspace-view").classList.remove("hidden");
  document.getElementById("user-label").textContent =
    `${CURRENT_USER.FirstName} ${CURRENT_USER.LastName} (${CURRENT_USER.Role})`;

  const desktopNav = document.getElementById("desktop-nav");
  const mobileNav = document.getElementById("mobile-bottom-nav");

  if (CURRENT_USER.Role === "Admin") {
    desktopNav.className = "desktop-nav";
    mobileNav.classList.add("hidden");
    const tabs = [
      ["dashboard", "Dashboard"],
      ["employees", "Employees"],
      ["templates", "Email Templates"],
      ["campaign", "Campaign"],
      ["results", "Results & Reports"],
    ];
    renderNav(desktopNav, tabs, (id) => switchTab(id));
    switchTab("dashboard");
  } else {
    desktopNav.className = "desktop-nav employee-nav";
    mobileNav.classList.remove("hidden");
    const tabs = [
      ["inbox", "Inbox"],
      ["training", "Training"],
      ["followup", "Follow-Up Test"],
      ["score", "My Score"],
    ];
    renderNav(desktopNav, tabs, (id) => switchTab(id));
    mobileNav.innerHTML = tabs
      .slice(0, 3)
      .map(([id, label]) => `<button data-tab="${id}" onclick="switchTab('${id}')">${label}</button>`)
      .join("") + `<button data-tab="followup" onclick="switchTab('followup')">Quiz</button>`;

    const landedTraining = window.location.pathname === "/training" || sessionStorage.getItem("pats_from");
    switchTab(landedTraining ? "training" : "inbox");
  }
}

function renderNav(container, tabs, onClick) {
  container.innerHTML = tabs
    .map(([id, label]) => `<button class="nav-tab" data-tab="${id}">${label}</button>`)
    .join("");
  container.querySelectorAll("button").forEach((btn) => {
    btn.onclick = () => onClick(btn.dataset.tab);
  });
}

function switchTab(tabId) {
  CURRENT_TAB = tabId;
  document.querySelectorAll("[data-tab]").forEach((el) => {
    el.classList.toggle("active", el.dataset.tab === tabId);
  });
  if (CURRENT_USER.Role === "Admin") {
    if (tabId === "dashboard") loadAdminDashboard();
    else if (tabId === "employees") loadAdminEmployees();
    else if (tabId === "templates") loadAdminTemplates();
    else if (tabId === "campaign") loadAdminCampaign();
    else if (tabId === "results") loadAdminResults();
  } else {
    if (tabId === "inbox") loadEmployeeInbox();
    else if (tabId === "training") loadEmployeeTraining();
    else if (tabId === "followup") loadEmployeeFollowUp();
    else if (tabId === "score") loadEmployeeScore();
  }
}

/* ================= ADMIN SCREENS ================= */

async function loadAdminDashboard() {
  const data = await api("/api/admin/dashboard");
  const root = document.getElementById("workspace-view");
  const alertsHtml = data.ignored_alerts.length
    ? data.ignored_alerts
        .map(
          (a) =>
            `<div class="alert alert-warning">Employee ${String(a.EmployeeID).padStart(3, "0")} (${escapeHtml(a.FirstName)} ${escapeHtml(a.LastName)}) ignored "${escapeHtml(a.TemplateName)}" at ${escapeHtml(a.ActionAt)}.</div>`
        )
        .join("")
    : `<p class="muted">No ignored message alerts yet.</p>`;

  root.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Total Active Employees</div><div class="kpi-value">${data.total_employees}</div></div>
      <div class="kpi-card"><div class="kpi-label">Baseline Campaign</div><div class="kpi-value">${escapeHtml(data.campaign?.Status || "Draft")}</div></div>
      <div class="kpi-card"><div class="kpi-label">Training Assigned</div><div class="kpi-value">${data.training_assigned} (${data.training_completed} done)</div></div>
      <div class="kpi-card"><div class="kpi-label">Avg Risk Score</div><div class="kpi-value">${data.avg_risk_score} (${data.risk_label})</div></div>
    </div>
    <div class="card">
      <h2>Ignored Email Alerts (${data.ignored_alerts.length})</h2>
      ${alertsHtml}
    </div>
  `;
}

async function loadAdminEmployees(query = "") {
  const data = await api(`/api/admin/employees?q=${encodeURIComponent(query)}`);
  const root = document.getElementById("workspace-view");
  const rowsHtml = data.employees
    .map(
      (e) => `
      <tr>
        <td>${String(e.EmployeeID).padStart(3, "0")}</td>
        <td>${escapeHtml(e.FirstName)} ${escapeHtml(e.LastName)}</td>
        <td>${escapeHtml(e.Email)}</td>
        <td><span class="badge ${e.AccountStatus === "Active" ? "badge-green" : "badge-gray"}">${e.AccountStatus}</span></td>
        <td>${e.LatestScore !== null ? e.LatestScore : "No Action"}</td>
        <td>${escapeHtml(e.TrainingStatus || "Not Assigned")}</td>
        <td>
          <button class="btn btn-sm btn-secondary" onclick="toggleEmployeeStatus(${e.EmployeeID}, '${e.AccountStatus === "Active" ? "Deactivated" : "Active"}')">
            ${e.AccountStatus === "Active" ? "Deactivate" : "Activate"}
          </button>
        </td>
      </tr>`
    )
    .join("");

  root.innerHTML = `
    <div class="card">
      <h2>Employee Management (${data.employees.length} Accounts)</h2>
      <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px;">
        <input id="emp-search" type="text" placeholder="Search name, email, or ID..." value="${escapeHtml(query)}" style="flex:1; min-width:200px; padding:8px; border:1px solid var(--maroon-4); border-radius:6px;" />
        <button class="btn btn-secondary" onclick="loadAdminEmployees(document.getElementById('emp-search').value)">Search</button>
        <button class="btn btn-primary" onclick="document.getElementById('add-emp-box').classList.toggle('hidden')">+ Add Employee</button>
      </div>
      <div id="add-emp-box" class="card hidden" style="background:var(--maroon-tint);">
        <h3>Add New Employee</h3>
        <form onsubmit="addEmployee(event)" style="display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:10px;">
          <input id="new-first" placeholder="First Name" required />
          <input id="new-last" placeholder="Last Name" required />
          <input id="new-email" type="email" placeholder="Email" required />
          <input id="new-pass" type="password" placeholder="Password (default: password123)" />
          <button type="submit" class="btn btn-primary">Save Employee</button>
        </form>
        <div id="add-emp-msg" class="muted" style="margin-top:6px;"></div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Name</th><th>Email</th><th>Status</th><th>Score</th><th>Training</th><th>Actions</th></tr></thead>
          <tbody>${rowsHtml || '<tr><td colspan="7" class="muted">No matching employees.</td></tr>'}</tbody>
        </table>
      </div>
    </div>
  `;
}

async function addEmployee(e) {
  e.preventDefault();
  try {
    await api("/api/admin/employees", {
      method: "POST",
      body: JSON.stringify({
        first_name: document.getElementById("new-first").value,
        last_name: document.getElementById("new-last").value,
        email: document.getElementById("new-email").value,
        password: document.getElementById("new-pass").value || "password123",
      }),
    });
    loadAdminEmployees();
  } catch (err) {
    document.getElementById("add-emp-msg").textContent = err.message;
  }
}

async function toggleEmployeeStatus(id, newStatus) {
  await api(`/api/admin/employees/${id}`, {
    method: "PUT",
    body: JSON.stringify({ status: newStatus }),
  });
  loadAdminEmployees(document.getElementById("emp-search")?.value || "");
}

async function loadAdminTemplates() {
  const data = await api("/api/admin/templates");
  const root = document.getElementById("workspace-view");
  root.innerHTML = data.templates
    .map(
      (t) => `
      <div class="card">
        <h3>Template: ${escapeHtml(t.Name)} <span class="badge ${t.TemplateType === "Phishing" ? "badge-red" : "badge-green"}">${t.TemplateType}</span></h3>
        <div class="form-group"><label>Template Name</label><input id="t-name-${t.TemplateID}" value="${escapeHtml(t.Name)}" /></div>
        <div class="form-group"><label>Sender Email</label><input id="t-sender-${t.TemplateID}" value="${escapeHtml(t.SenderEmail)}" /></div>
        <div class="form-group"><label>Subject Line</label><input id="t-subj-${t.TemplateID}" value="${escapeHtml(t.Subject)}" /></div>
        <div class="form-group"><label>Email Body</label><textarea id="t-body-${t.TemplateID}" rows="4">${escapeHtml(t.Content)}</textarea></div>
        <button class="btn btn-primary" onclick="saveTemplate(${t.TemplateID})">Save Template</button>
        <span id="t-msg-${t.TemplateID}" class="muted" style="margin-left:10px;"></span>
      </div>`
    )
    .join("");
}

async function saveTemplate(id) {
  await api(`/api/admin/templates/${id}`, {
    method: "PUT",
    body: JSON.stringify({
      name: document.getElementById(`t-name-${id}`).value,
      sender_email: document.getElementById(`t-sender-${id}`).value,
      subject: document.getElementById(`t-subj-${id}`).value,
      content: document.getElementById(`t-body-${id}`).value,
    }),
  });
  document.getElementById(`t-msg-${id}`).textContent = "Saved!";
}

async function loadAdminCampaign() {
  const data = await api("/api/admin/campaign");
  const root = document.getElementById("workspace-view");
  const activeCount = data.employees.filter((e) => e.AccountStatus === "Active").length;
  root.innerHTML = `
    <div class="card">
      <h2>Create &amp; Launch Single Baseline Campaign</h2>
      <p><strong>Campaign Name:</strong> ${escapeHtml(data.campaign.Name)} &bull; <strong>Status:</strong> <span class="badge badge-amber">${data.campaign.Status}</span></p>
      <p><strong>Templates:</strong> ${data.templates.map((t) => `${escapeHtml(t.Name)} (${t.TemplateType})`).join(" + ")}</p>
      <p><strong>Target Employees:</strong> All ${activeCount} Active Employees</p>
      <div style="display:flex; gap:12px; flex-wrap:wrap; margin-top:16px;">
        <button class="btn btn-primary" onclick="launchCampaign()">Launch Baseline Campaign</button>
        <button class="btn btn-success" onclick="enableFollowUp()">Enable Follow-Up Test for Eligible Employees</button>
      </div>
      <div id="camp-msg" class="alert alert-info hidden"></div>
    </div>
  `;
}

async function launchCampaign() {
  const res = await api("/api/admin/campaign/launch", { method: "POST", body: JSON.stringify({}) });
  const box = document.getElementById("camp-msg");
  box.textContent = `Baseline Campaign launched! Delivered ${res.messages_delivered} new simulated messages across ${res.target_employees} active employees.`;
  box.classList.remove("hidden");
}

async function enableFollowUp() {
  await api("/api/admin/campaign/enable-followup", { method: "POST", body: JSON.stringify({}) });
  const box = document.getElementById("camp-msg");
  box.textContent = "Follow-Up Test enabled for all eligible employees (+50/+100 baseline score who completed training).";
  box.classList.remove("hidden");
}

async function loadAdminResults() {
  const data = await api("/api/admin/results");
  const s = data.summary;
  const rowsHtml = data.results
    .map((r) => {
      const b = r.BaselineScore !== null ? r.BaselineScore : "None";
      const f = r.FollowUpScore !== null ? r.FollowUpScore : "Not Taken";
      const cmp = r.BaselineScore !== null && r.FollowUpScore !== null ? `${r.BaselineScore} &rarr; ${r.FollowUpScore}` : "-";
      const statusBadge =
        r.BaselineScore === 0 || r.FollowUpScore === 0
          ? '<span class="badge badge-green">Passed</span>'
          : r.TrainingStatus === "Assigned"
          ? '<span class="badge badge-amber">In Training</span>'
          : '<span class="badge badge-gray">Pending</span>';
      return `
        <tr>
          <td>${String(r.EmployeeID).padStart(3, "0")}</td>
          <td>${escapeHtml(r.FirstName)} ${escapeHtml(r.LastName)}</td>
          <td>${escapeHtml(r.BaselineAction || "No Action")}</td>
          <td>${b}</td>
          <td>${escapeHtml(r.TrainingStatus || "Not Assigned")}</td>
          <td>${escapeHtml(r.ReferralSource || "-")}</td>
          <td>${f}</td>
          <td>${cmp}</td>
          <td>${statusBadge}</td>
        </tr>`;
    })
    .join("");

  document.getElementById("workspace-view").innerHTML = `
    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Active Employees</div><div class="kpi-value">${s.total_active}</div></div>
      <div class="kpi-card"><div class="kpi-label">Avg Baseline Score</div><div class="kpi-value">${s.avg_baseline}</div></div>
      <div class="kpi-card"><div class="kpi-label">Avg Follow-Up Score</div><div class="kpi-value">${s.avg_followup}</div></div>
      <div class="kpi-card"><div class="kpi-label">Risk Reduction</div><div class="kpi-value">${s.improvement_pct}%</div></div>
    </div>
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:12px;">
        <h2 style="margin:0;">Employee Results &amp; Before/After Comparison</h2>
        <div class="no-print" style="display:flex; gap:8px;">
          <button class="btn btn-primary btn-sm" onclick="window.print()">Download (PDF)</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Employee</th><th>Baseline Action</th><th>Baseline</th><th>Training</th><th>Social Source</th><th>Follow-Up</th><th>Before vs. After</th><th>Status</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    </div>
  `;
}

/* ================= EMPLOYEE SCREENS ================= */

async function loadEmployeeInbox() {
  const data = await api("/api/employee/inbox");
  const root = document.getElementById("workspace-view");

  if (!data.messages.length) {
    root.innerHTML = `<div class="card"><h2>Simulated Inbox</h2><p class="muted">No campaign messages have been delivered yet. Ask the Security Administrator to launch the Baseline Campaign.</p></div>`;
    return;
  }

  if (!SELECTED_MSG_ID || !data.messages.some((m) => m.MessageID === SELECTED_MSG_ID)) {
    SELECTED_MSG_ID = data.messages[0].MessageID;
  }
  const activeMsg = data.messages.find((m) => m.MessageID === SELECTED_MSG_ID);

  const listHtml = data.messages
    .map(
      (m) => `
      <div class="inbox-item ${m.MessageID === SELECTED_MSG_ID ? "active" : ""}" onclick="selectInboxMessage(${m.MessageID})">
        <div style="display:flex; justify-content:space-between;">
          <strong>${escapeHtml(m.SenderName)}</strong>
          <span class="badge ${m.InboxStatus === "Unread" ? "badge-amber" : "badge-gray"}">${m.InboxStatus}</span>
        </div>
        <div>${escapeHtml(m.Subject)}</div>
      </div>`
    )
    .join("");

  root.innerHTML = `
    <div class="alert alert-info">Notification: You have ${data.messages.length} campaign messages in your simulated inbox. ${data.baseline_score !== null ? `Current Baseline Score: <strong>${data.baseline_score}</strong>` : ""}</div>
    <div class="inbox-split ${READING_MOBILE ? "reading-mode" : ""}">
      <div class="inbox-list">${listHtml}</div>
      <div class="inbox-pane">
        <button class="btn btn-secondary btn-sm back-mobile" onclick="READING_MOBILE=false; loadEmployeeInbox();">&larr; Back to Inbox List</button>
        <p><strong>From:</strong> ${escapeHtml(activeMsg.SenderName)} &lt;${escapeHtml(activeMsg.SenderEmail)}&gt;</p>
        <p><strong>Subject:</strong> ${escapeHtml(activeMsg.Subject)}</p>
        <hr style="border:none; border-top:1px solid var(--maroon-4); margin:12px 0;" />
        <div style="white-space:pre-wrap; margin-bottom:16px;">${escapeHtml(activeMsg.Content)}</div>
        <div class="action-bar">
          <button class="btn btn-secondary" onclick="sendMessageAction(${activeMsg.MessageID}, 'Click')">${activeMsg.TemplateType === "Phishing" ? "Click Reset Password Link" : "Click Newsletter Link"}</button>
          <button class="btn btn-primary" onclick="sendMessageAction(${activeMsg.MessageID}, 'Report')">! Report Phishing Email</button>
          <button class="btn btn-secondary" onclick="sendMessageAction(${activeMsg.MessageID}, 'Open')">Open / Read Only</button>
          <button class="btn btn-warning" onclick="sendMessageAction(${activeMsg.MessageID}, 'Ignore')">Ignore Email (No Action)</button>
        </div>
        <div id="inbox-feedback" class="alert alert-success hidden"></div>
      </div>
    </div>
  `;
}

function selectInboxMessage(msgId) {
  SELECTED_MSG_ID = msgId;
  READING_MOBILE = true;
  loadEmployeeInbox();
}

async function sendMessageAction(msgId, action) {
  const res = await api("/api/employee/message-action", {
    method: "POST",
    body: JSON.stringify({ message_id: msgId, action }),
  });
  await loadEmployeeInbox();
  const fb = document.getElementById("inbox-feedback");
  if (fb) {
    fb.textContent =
      res.admin_alert
        ? "Recorded as No Action (Ignored). Alert sent to Security Administrator."
        : `Action "${action}" recorded! Your baseline risk score is now ${res.score} points.`;
    fb.classList.remove("hidden");
  }
}

async function loadEmployeeTraining() {
  const fromParam = getQueryParam("from") || sessionStorage.getItem("pats_from") || "";
  const data = await api(`/api/employee/training${fromParam ? `?from=${encodeURIComponent(fromParam)}` : ""}`);
  const root = document.getElementById("workspace-view");

  if (!data.assignment) {
    root.innerHTML = `
      <div class="card">
        <h2>Training Status: <span class="badge badge-green">NOT ASSIGNED</span></h2>
        <p>${data.baseline_score === 0 ? "You reported the phishing email correctly (0 risk points)." : "Training is assigned automatically only if your baseline score reaches +50 or +100."}</p>
        <button class="btn btn-secondary" onclick="switchTab('score')">Go to My Score &rarr;</button>
      </div>`;
    return;
  }

  const isDone = data.assignment.Status === "Completed";
  const srcNote = data.captured_from ? `<div class="alert alert-info">Social Media Referral Recorded: <strong>${escapeHtml(data.captured_from)}</strong></div>` : "";
  root.innerHTML = `
    <div class="card">
      <h2>${escapeHtml(data.module.Title)}</h2>
      ${srcNote}
      <div class="alert ${isDone ? "alert-success" : "alert-warning"}">
        Training Status: <strong>${isDone ? "COMPLETED &#10003;" : "ASSIGNED"}</strong> (Baseline Score: +${data.baseline_score} pts)
      </div>
      <div style="white-space:pre-wrap; background:var(--maroon-tint); padding:14px; border-radius:8px; border:1px solid var(--maroon-4); margin-bottom:16px;">${escapeHtml(data.module.Content)}</div>
      ${
        isDone
          ? `<button class="btn btn-success" onclick="switchTab('followup')">Start Follow-Up Quiz (1 Attempt Unlocked!) &rarr;</button>`
          : `<button class="btn btn-primary btn-full" onclick="completeTraining('${escapeHtml(data.captured_from || "")}')">Mark Training Completed</button>`
      }
    </div>
  `;
}

async function completeTraining(refSource) {
  await api("/api/employee/training/complete", {
    method: "POST",
    body: JSON.stringify({ referral_source: refSource }),
  });
  sessionStorage.removeItem("pats_from");
  loadEmployeeTraining();
}

async function loadEmployeeFollowUp() {
  const data = await api("/api/employee/followup");
  const root = document.getElementById("workspace-view");

  if (data.training_status !== "Completed") {
    root.innerHTML = `<div class="card"><h2>Follow-Up Assessment Quiz</h2><div class="alert alert-error">Follow-Up Quiz Locked: Complete Training First.</div><button class="btn btn-primary" onclick="switchTab('training')">Go to Training</button></div>`;
    return;
  }
  if (data.result) {
    root.innerHTML = `
      <div class="card">
        <h2>Follow-Up Assessment Quiz</h2>
        <div class="alert alert-info">1 Attempt Already Used — Submitted Option <strong>${escapeHtml(data.result.SelectedOption)}</strong> (Score: <strong>${data.result.Score}</strong> points).</div>
        <button class="btn btn-primary" onclick="switchTab('score')">View My Score Comparison &rarr;</button>
      </div>`;
    return;
  }

  root.innerHTML = `
    <div class="card">
      <h2>Follow-Up Assessment Quiz (1 Attempt Only)</h2>
      <div class="alert alert-success">Prerequisite Verified: Training = COMPLETED &#10003;</div>
      <p><strong>Question 1:</strong> You receive an unexpected email saying "Your password expires in 2 hours — click below to reset immediately." What should you do?</p>
      <form onsubmit="submitFollowUp(event)">
        <label class="quiz-option"><input type="radio" name="q1" value="A" /> A. Click the reset password link inside the email</label>
        <label class="quiz-option"><input type="radio" name="q1" value="B" /> B. Click [! Report Email] to report the suspicious phishing message </label>
        <label class="quiz-option"><input type="radio" name="q1" value="C" /> C. Open and read the email only without reporting it </label>
        <label class="quiz-option"><input type="radio" name="q1" value="D" /> D. Ignore the email</label>
        <button type="submit" class="btn btn-primary btn-full">Submit Follow-Up Test (Saves 1st &amp; Only Attempt)</button>
        <div id="quiz-error" class="alert alert-error hidden"></div>
      </form>
    </div>
  `;
}

async function submitFollowUp(e) {
  e.preventDefault();
  const checked = document.querySelector('input[name="q1"]:checked');
  const err = document.getElementById("quiz-error");
  if (!checked) {
    err.textContent = "Please select an option before submitting.";
    err.classList.remove("hidden");
    return;
  }
  try {
    await api("/api/employee/followup/submit", {
      method: "POST",
      body: JSON.stringify({ option: checked.value }),
    });
    switchTab("score");
  } catch (error) {
    err.textContent = error.message;
    err.classList.remove("hidden");
  }
}

async function loadEmployeeScore() {
  const data = await api("/api/employee/score");
  const b = data.baseline_score !== null ? data.baseline_score : "N/A";
  const f = data.followup ? data.followup.Score : "N/A";
  const tStatus = data.training ? data.training.Status : "Not Assigned";
  const ref = data.training?.ReferralSource ? ` (via ${escapeHtml(data.training.ReferralSource)})` : "";
  const improved = data.baseline_score !== null && data.followup ? `${data.baseline_score - data.followup.Score} pts reduction` : "Pending";

  document.getElementById("workspace-view").innerHTML = `
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
        <h2 style="margin:0;">My Score &amp; Before-Training vs. Follow-Up Results</h2>
        <button class="btn btn-primary btn-sm no-print" onclick="window.print()">Download My Report (PDF)</button>
      </div>
      <div class="kpi-grid" style="margin-top:16px;">
        <div class="kpi-card"><div class="kpi-label">Baseline Score</div><div class="kpi-value">${b}</div></div>
        <div class="kpi-card"><div class="kpi-label">Follow-Up Score</div><div class="kpi-value">${f}</div></div>
        <div class="kpi-card"><div class="kpi-label">Overall Result</div><div class="kpi-value">${improved}</div></div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Metric</th><th>Baseline</th><th>Follow-Up</th><th>Status</th></tr></thead>
          <tbody>
            <tr><td>Phishing Email Action</td><td>${escapeHtml(data.baseline_action || "Pending")}</td><td>${data.followup ? `Option ${escapeHtml(data.followup.SelectedOption)}` : "Pending"}</td><td>${improved}</td></tr>
            <tr><td>Risk Score</td><td>${b}</td><td>${f}</td><td>${data.followup?.Score === 0 || data.baseline_score === 0 ? "Passed" : "In Progress"}</td></tr>
            <tr><td>Training Status</td><td>${tStatus}${ref}</td><td>${tStatus}</td><td>${tStatus === "Completed" ? "Done" : tStatus}</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  `;
}

boot();
