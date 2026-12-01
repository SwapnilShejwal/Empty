(function () {
  "use strict";

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // Tabs
  const tabBtns = document.querySelectorAll(".tab-btn");
  const tabPanels = document.querySelectorAll(".tab-panel");
  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      tabBtns.forEach((b) => b.classList.toggle("active", b === btn));
      tabPanels.forEach((p) => p.classList.toggle("active", p.id === `tab-${target}`));
    });
  });

  let cachedData = null;

  async function loadOverview() {
    const verdict = document.getElementById("scanVerdictFilter").value;
    const search = document.getElementById("scanSearch").value.trim();
    const qs = new URLSearchParams();
    if (verdict) qs.set("verdict", verdict);
    if (search) qs.set("search", search);

    const resp = await fetch(`/api/admin/overview?${qs.toString()}`);
    if (resp.status === 401) {
      window.location.href = "/admin/login";
      return;
    }
    const data = await resp.json();
    cachedData = data;
    renderStats(data.stats, data.settings);
    renderRules(data.rules);
    renderScans(data.scans);
    renderReports(data.reports);
    renderIpChecks(data.ip_checks);
    renderAudit(data.audit_logs);
  }

  function renderStats(stats, settings) {
    document.getElementById("akTotal").textContent = stats.total_scans;
    document.getElementById("akSafe").textContent = stats.safe_count;
    document.getElementById("akSusp").textContent = stats.suspicious_count;
    document.getElementById("akMal").textContent = stats.malicious_count;
    document.getElementById("akRules").textContent = stats.active_rules;
    document.getElementById("akReports").textContent = stats.open_reports;

    const maintOn = Boolean(settings.maintenance_mode);
    const navBadge = document.getElementById("navMaintBadge");
    const labelBadge = document.getElementById("maintStateLabel");
    if (navBadge) {
      navBadge.classList.toggle("warn", maintOn);
      navBadge.innerHTML = `<span class="dot"></span> ${maintOn ? "Maintenance ON" : "System Online"}`;
    }
    if (labelBadge) {
      labelBadge.textContent = maintOn ? "ACTIVE" : "OFF";
      labelBadge.className = `badge ${maintOn ? "badge-MALICIOUS" : "badge-SAFE"}`;
    }
  }

  function renderRules(rules) {
    const filter = document.getElementById("ruleFilter").value;
    const tbody = document.getElementById("rulesTableBody");
    const list = (rules || []).filter((r) => !filter || r.rule_type === filter);
    tbody.innerHTML = list.length
      ? list
          .map(
            (r) => `
        <tr>
          <td><span class="badge badge-${r.rule_type === "blacklist" ? "MALICIOUS" : r.rule_type === "whitelist" ? "SAFE" : "INFO"}">${escapeHtml(
              r.rule_type
            )}</span></td>
          <td><code>${escapeHtml(r.pattern)}</code><div class="muted">${escapeHtml(r.category)}</div></td>
          <td><strong>${r.severity_points}</strong></td>
          <td>${r.is_active ? '<span class="badge badge-SAFE">Active</span>' : '<span class="badge badge-LOW">Disabled</span>'}</td>
          <td>
            <div class="flex-gap">
              <button class="btn btn-sm toggle-rule-btn" data-id="${r.id}">${r.is_active ? "Disable" : "Enable"}</button>
              <button class="btn btn-sm btn-danger del-rule-btn" data-id="${r.id}">✕</button>
            </div>
          </td>
        </tr>`
          )
          .join("")
      : '<tr><td colspan="5" class="muted">No rules match this filter.</td></tr>';

    tbody.querySelectorAll(".toggle-rule-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await fetch(`/api/admin/rules/${btn.dataset.id}/toggle`, { method: "POST" });
        loadOverview();
      });
    });
    tbody.querySelectorAll(".del-rule-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await fetch(`/api/admin/rules/${btn.dataset.id}`, { method: "DELETE" });
        loadOverview();
      });
    });
  }

  function renderScans(scans) {
    const tbody = document.getElementById("adminScansBody");
    tbody.innerHTML = (scans || []).length
      ? scans
          .map(
            (s) => `
        <tr>
          <td class="muted">${escapeHtml(s.created_at)}</td>
          <td>${escapeHtml(s.source_type)}</td>
          <td style="max-width:280px;word-break:break-all">
            <code>${escapeHtml(s.raw_payload)}</code>
            ${s.domain ? `<div class="muted">Host: ${escapeHtml(s.domain)}</div>` : ""}
          </td>
          <td><code>${escapeHtml(s.resolved_ip || "-")}</code></td>
          <td><strong>${s.risk_score}</strong></td>
          <td><span class="badge badge-${escapeHtml(s.verdict)}">${escapeHtml(s.verdict)}</span></td>
          <td class="muted">${escapeHtml(s.action_taken)}</td>
          <td>
            <div class="flex-gap">
              <button class="btn btn-sm view-scan-btn" data-uid="${escapeHtml(s.scan_uid)}">Inspect</button>
              ${
                s.domain
                  ? `<button class="btn btn-sm btn-danger quick-bl-btn" data-domain="${escapeHtml(s.domain)}">Block Host</button>`
                  : ""
              }
            </div>
          </td>
        </tr>`
          )
          .join("")
      : '<tr><td colspan="8" class="muted">No scan logs found.</td></tr>';

    tbody.querySelectorAll(".view-scan-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = (cachedData.scans || []).find((x) => x.scan_uid === btn.dataset.uid);
        if (!item) return;
        const findingsHtml = (item.findings || [])
          .map((f) => `<li><strong>[${escapeHtml(f.severity)}] ${escapeHtml(f.title)}:</strong> ${escapeHtml(f.detail)} (+${f.points})</li>`)
          .join("");
        document.getElementById("scanDetailContent").innerHTML = `
          <div class="payload-code">${escapeHtml(item.raw_payload)}</div>
          <p class="muted">Scan ID: <code>${escapeHtml(item.scan_uid)}</code> · Client IP: <code>${escapeHtml(item.client_ip)}</code></p>
          <p class="mt-1"><strong>Verdict:</strong> <span class="badge badge-${escapeHtml(item.verdict)}">${escapeHtml(item.verdict)} (${item.risk_score}/100)</span></p>
          <ul style="margin-top:10px;padding-left:18px;font-size:0.86rem">${findingsHtml}</ul>`;
        document.getElementById("scanDetailModal").classList.add("open");
      });
    });

    tbody.querySelectorAll(".quick-bl-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const domain = btn.dataset.domain;
        const resp = await fetch("/api/admin/quick-blacklist", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pattern: domain }),
        });
        if (resp.ok) {
          alert(`Blacklisted '${domain}' successfully.`);
          loadOverview();
        } else {
          const d = await resp.json();
          alert(d.error || "Could not blacklist host.");
        }
      });
    });
  }

  function renderReports(reports) {
    const tbody = document.getElementById("reportsTableBody");
    tbody.innerHTML = (reports || []).length
      ? reports
          .map(
            (r) => `
        <tr>
          <td style="max-width:220px;word-break:break-all"><code>${escapeHtml(r.payload)}</code></td>
          <td>${escapeHtml(r.description || "-")}<div class="muted">${escapeHtml(r.reporter_email || "")}</div></td>
          <td><span class="badge badge-${r.status === "OPEN" ? "SUSPICIOUS" : r.status === "BLACKLISTED" ? "MALICIOUS" : "SAFE"}">${escapeHtml(
              r.status
            )}</span></td>
          <td>
            <div class="flex-gap">
              <button class="btn btn-sm btn-danger rep-act-btn" data-id="${r.id}" data-status="BLACKLISTED" data-payload="${escapeHtml(r.payload)}">Blacklist</button>
              <button class="btn btn-sm rep-act-btn" data-id="${r.id}" data-status="DISMISSED">Dismiss</button>
            </div>
          </td>
        </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="muted">No user reports yet.</td></tr>';

    tbody.querySelectorAll(".rep-act-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        let pattern = "";
        if (btn.dataset.status === "BLACKLISTED" && btn.dataset.payload) {
          try {
            const u = new URL(btn.dataset.payload.includes("://") ? btn.dataset.payload : "http://" + btn.dataset.payload);
            pattern = u.hostname;
          } catch (_) {
            pattern = btn.dataset.payload;
          }
        }
        await fetch(`/api/admin/reports/${btn.dataset.id}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            status: btn.dataset.status,
            admin_note: `Marked ${btn.dataset.status}`,
            blacklist_pattern: pattern,
          }),
        });
        loadOverview();
      });
    });
  }

  function renderIpChecks(items) {
    const tbody = document.getElementById("adminIpBody");
    tbody.innerHTML = (items || []).length
      ? items
          .map(
            (i) => `
        <tr>
          <td><code>${escapeHtml(i.target_input)}</code></td>
          <td><code>${escapeHtml(i.resolved_ip)}</code></td>
          <td>${escapeHtml(i.country)} · ${escapeHtml(i.isp)}</td>
          <td><span class="badge badge-${escapeHtml(i.verdict)}">${escapeHtml(i.verdict)} (${i.risk_score})</span></td>
        </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="muted">No IP lookups yet.</td></tr>';
  }

  function renderAudit(logs) {
    const tbody = document.getElementById("auditTableBody");
    tbody.innerHTML = (logs || []).length
      ? logs
          .map(
            (a) => `
        <tr>
          <td class="muted">${escapeHtml(a.created_at)}</td>
          <td><strong>${escapeHtml(a.admin_username)}</strong></td>
          <td><span class="badge badge-INFO">${escapeHtml(a.action)}</span></td>
          <td style="max-width:260px;word-break:break-all">${escapeHtml(a.details)}</td>
        </tr>`
          )
          .join("")
      : '<tr><td colspan="4" class="muted">No audit entries yet.</td></tr>';
  }

  // Save Settings
  document.getElementById("saveSettingsBtn").addEventListener("click", async () => {
    const statusEl = document.getElementById("settingsSaveStatus");
    const payload = {
      maintenance_mode: document.getElementById("setMaintMode").checked,
      maintenance_title: document.getElementById("setMaintTitle").value,
      maintenance_message: document.getElementById("setMaintMsg").value,
      maintenance_eta: document.getElementById("setMaintEta").value,
      safe_max_score: Number(document.getElementById("setSafeMax").value),
      suspicious_max_score: Number(document.getElementById("setSuspMax").value),
      auto_block_malicious: document.getElementById("setAutoBlock").checked,
      allow_suspicious_proceed: document.getElementById("setAllowSusp").checked,
      enable_tls_check: document.getElementById("setTls").checked,
      enable_dns_check: document.getElementById("setDns").checked,
      enable_ip_geo_check: document.getElementById("setIpGeo").checked,
      enable_shortener_unroll: document.getElementById("setUnroll").checked,
      enable_homograph_check: document.getElementById("setHomograph").checked,
      enable_upi_check: document.getElementById("setUpi").checked,
    };

    const resp = await fetch("/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json();
    if (resp.ok) {
      statusEl.innerHTML = '<span style="color:var(--safe)">✅ Settings saved to database!</span>';
      loadOverview();
    } else {
      statusEl.innerHTML = `<span style="color:var(--malicious)">❌ ${escapeHtml(data.error)}</span>`;
    }
  });

  // Add Rule
  document.getElementById("addRuleBtn").addEventListener("click", async () => {
    const statusEl = document.getElementById("ruleStatusMsg");
    const body = {
      rule_type: document.getElementById("ruleType").value,
      pattern: document.getElementById("rulePattern").value,
      category: document.getElementById("ruleCategory").value,
      severity_points: Number(document.getElementById("rulePoints").value),
      notes: document.getElementById("ruleNotes").value,
    };
    const resp = await fetch("/api/admin/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await resp.json();
    if (resp.ok) {
      statusEl.innerHTML = '<span style="color:var(--safe)">✅ Rule added!</span>';
      document.getElementById("rulePattern").value = "";
      document.getElementById("ruleNotes").value = "";
      loadOverview();
    } else {
      statusEl.innerHTML = `<span style="color:var(--malicious)">❌ ${escapeHtml(data.error)}</span>`;
    }
  });

  document.getElementById("ruleFilter").addEventListener("change", () => {
    if (cachedData) renderRules(cachedData.rules);
  });
  document.getElementById("refreshScansBtn").addEventListener("click", loadOverview);
  document.getElementById("scanVerdictFilter").addEventListener("change", loadOverview);
  document.getElementById("closeDetailModal").addEventListener("click", () => {
    document.getElementById("scanDetailModal").classList.remove("open");
  });

  // Change Password
  document.getElementById("changePwBtn").addEventListener("click", async () => {
    const el = document.getElementById("pwStatus");
    const resp = await fetch("/api/admin/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        current_password: document.getElementById("curPw").value,
        new_password: document.getElementById("newPw").value,
      }),
    });
    const data = await resp.json();
    if (resp.ok) {
      el.innerHTML = '<span style="color:var(--safe)">✅ Password updated!</span>';
      document.getElementById("curPw").value = "";
      document.getElementById("newPw").value = "";
      loadOverview();
    } else {
      el.innerHTML = `<span style="color:var(--malicious)">❌ ${escapeHtml(data.error)}</span>`;
    }
  });

  // Create Admin
  document.getElementById("createAdminBtn").addEventListener("click", async () => {
    const el = document.getElementById("createAdminStatus");
    const resp = await fetch("/api/admin/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: document.getElementById("newAdminUser").value,
        password: document.getElementById("newAdminPw").value,
        role: document.getElementById("newAdminRole").value,
      }),
    });
    const data = await resp.json();
    if (resp.ok) {
      el.innerHTML = `<span style="color:var(--safe)">✅ Created admin '${escapeHtml(data.admin.username)}'</span>`;
      document.getElementById("newAdminUser").value = "";
      document.getElementById("newAdminPw").value = "";
      loadOverview();
    } else {
      el.innerHTML = `<span style="color:var(--malicious)">❌ ${escapeHtml(data.error)}</span>`;
    }
  });

  loadOverview();
})();
