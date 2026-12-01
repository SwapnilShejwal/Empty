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

  // ------------------------------------------------------------------
  // Tabs
  // ------------------------------------------------------------------
  const tabBtns = document.querySelectorAll(".tab-btn");
  const tabPanels = document.querySelectorAll(".tab-panel");
  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      tabBtns.forEach((b) => b.classList.toggle("active", b === btn));
      tabPanels.forEach((p) => p.classList.toggle("active", p.id === `tab-${target}`));
    });
  });

  // ------------------------------------------------------------------
  // Alert Modal (Blocked / Malicious Bounce-Back Popup)
  // ------------------------------------------------------------------
  const alertModal = document.getElementById("alertModal");
  const closeAlertBtn = document.getElementById("closeAlertModalBtn");
  const modalReportBtn = document.getElementById("modalReportBtn");
  let lastBlockedPayload = "";

  function showBlockedPopup(data) {
    lastBlockedPayload = data.raw_payload || "";
    document.getElementById("modalTitle").textContent = "FAKE / MALICIOUS LINK BLOCKED!";
    document.getElementById("modalSubtitle").textContent =
      "Safety Guard stopped navigation and brought you back to prevent phishing or fraud.";
    document.getElementById("modalPayload").textContent = data.raw_payload || "";
    document.getElementById("modalScoreBadge").textContent = `RISK SCORE: ${data.risk_score}/100`;
    document.getElementById("modalDomain").textContent = data.domain ? `Host: ${data.domain}` : "";

    const reasonsEl = document.getElementById("modalReasons");
    reasonsEl.innerHTML = (data.findings || [])
      .map((f) => `<li><strong>${escapeHtml(f.title)}:</strong> ${escapeHtml(f.detail)}</li>`)
      .join("");

    alertModal.classList.add("open");
  }

  if (closeAlertBtn) {
    closeAlertBtn.addEventListener("click", () => {
      alertModal.classList.remove("open");
      if (window.location.search.includes("blocked_scan=")) {
        window.history.replaceState({}, document.title, "/");
      }
    });
  }

  if (modalReportBtn) {
    modalReportBtn.addEventListener("click", () => {
      alertModal.classList.remove("open");
      const payloadText = document.getElementById("modalPayload").textContent.trim();
      document.getElementById("repPayload").value = payloadText || lastBlockedPayload;
      document.querySelector('.tab-btn[data-tab="report"]').click();
    });
  }

  // ------------------------------------------------------------------
  // Refresh KPIs & Recent Scans
  // ------------------------------------------------------------------
  async function refreshPublicStatus() {
    try {
      const resp = await fetch("/api/public-status");
      if (!resp.ok) return;
      const data = await resp.json();
      const s = data.stats;
      document.getElementById("kpiTotal").textContent = s.total_scans;
      document.getElementById("kpiSafe").textContent = s.safe_count;
      document.getElementById("kpiSuspicious").textContent = s.suspicious_count;
      document.getElementById("kpiMalicious").textContent = s.malicious_count;
      document.getElementById("kpiIps").textContent = s.total_ip_checks;

      const tbody = document.getElementById("recentScansBody");
      if (tbody && Array.isArray(data.recent_scans)) {
        tbody.innerHTML = data.recent_scans.length
          ? data.recent_scans
              .map(
                (item) => `
              <tr>
                <td class="muted">${escapeHtml(item.created_at)}</td>
                <td>${escapeHtml(item.payload_type)}</td>
                <td style="max-width:320px;word-break:break-all"><code>${escapeHtml(item.raw_payload)}</code></td>
                <td><strong>${item.risk_score}/100</strong></td>
                <td><span class="badge badge-${escapeHtml(item.verdict)}">${escapeHtml(item.verdict)}</span></td>
                <td class="muted">${escapeHtml(item.action_taken)}</td>
              </tr>`
              )
              .join("")
          : '<tr><td colspan="6" class="muted">No scans recorded yet.</td></tr>';
      }
    } catch (_) {}
  }

  // ------------------------------------------------------------------
  // Render Scan Result
  // ------------------------------------------------------------------
  const scanResultArea = document.getElementById("scanResultArea");

  function renderScanResult(data) {
    if (data.maintenance) {
      window.location.reload();
      return;
    }
    if (data.detected === false) {
      scanResultArea.innerHTML = `
        <div class="verdict-box SUSPICIOUS">
          <strong>⚠️ ${escapeHtml(data.error || "No QR code detected.")}</strong>
        </div>`;
      return;
    }
    if (data.error) {
      scanResultArea.innerHTML = `
        <div class="verdict-box MALICIOUS">
          <strong>Error:</strong> ${escapeHtml(data.error)}
        </div>`;
      return;
    }

    const verdict = data.verdict || "SAFE";
    const score = Number(data.risk_score || 0);
    const barColor =
      verdict === "SAFE" ? "var(--safe)" : verdict === "SUSPICIOUS" ? "var(--suspicious)" : "var(--malicious)";

    const canOpenLink = data.payload_type === "URL" || data.payload_type === "UPI";
    let actionButtons = "";
    if (canOpenLink && data.scan_uid) {
      if (verdict === "SAFE") {
        actionButtons = `<a href="/go/${encodeURIComponent(data.scan_uid)}" class="btn btn-safe">🚀 Open Website Safely</a>`;
      } else if (verdict === "SUSPICIOUS") {
        actionButtons = `<a href="/go/${encodeURIComponent(data.scan_uid)}" class="btn btn-warn">⚠️ Proceed to Website (With Caution)</a>`;
      } else {
        actionButtons = `
          <a href="/go/${encodeURIComponent(data.scan_uid)}" class="btn btn-danger">🛑 Test Guard Link (Blocks &amp; Returns With Popup)</a>
          <button class="btn btn-sm" id="showBlockPopupBtn">🔔 View Alert Popup</button>`;
      }
    }

    const tlsHtml =
      data.tls_info && data.tls_info.checked
        ? `<div class="muted mt-1"><strong>SSL/TLS:</strong> ${
            data.tls_info.valid
              ? `✅ Valid (${escapeHtml(data.tls_info.issuer || "Trusted CA")}, expires in ${data.tls_info.expires_in_days}d)`
              : `❌ Invalid (${escapeHtml(data.tls_info.error)})`
          }</div>`
        : "";

    const ipHtml =
      data.ip_info && data.ip_info.resolved_ip
        ? `<div class="muted mt-1"><strong>Server IP:</strong> <code>${escapeHtml(data.ip_info.resolved_ip)}</code> · ${escapeHtml(
            data.ip_info.country || "Unknown"
          )} · ${escapeHtml(data.ip_info.isp || "")}</div>`
        : "";

    const chainHtml =
      data.redirect_chain && data.redirect_chain.length > 1
        ? `<div class="muted mt-1"><strong>Unrolled Redirect Chain:</strong> ${data.redirect_chain
            .map((u) => `<code>${escapeHtml(u)}</code>`)
            .join(" → ")}</div>`
        : "";

    const findingsRows = (data.findings || [])
      .map(
        (f) => `
        <tr>
          <td><span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
          <td><strong>${escapeHtml(f.title)}</strong></td>
          <td>${escapeHtml(f.detail)}</td>
          <td><strong>+${Number(f.points || 0)}</strong></td>
        </tr>`
      )
      .join("");

    scanResultArea.innerHTML = `
      <div class="verdict-box ${escapeHtml(verdict)}">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
          <div>
            <span class="badge badge-${escapeHtml(verdict)}">${escapeHtml(verdict)}</span>
            <span class="badge badge-INFO" style="margin-left:6px">${escapeHtml(data.payload_type)}</span>
            ${data.decode_stage ? `<span class="muted" style="margin-left:8px">Decoded via: ${escapeHtml(data.decode_stage)}</span>` : ""}
          </div>
          <div style="font-size:1.2rem;font-weight:800">Risk Score: ${score} / 100</div>
        </div>

        <div class="meter-track">
          <div class="meter-fill" style="width:${score}%;background:${barColor}"></div>
        </div>

        <p style="font-weight:600">${escapeHtml(data.recommended_action)}</p>
        <div class="payload-code">${escapeHtml(data.raw_payload)}</div>
        ${ipHtml}
        ${tlsHtml}
        ${chainHtml}

        <div class="flex-gap mt-2">
          ${actionButtons}
          <button class="btn btn-sm" id="quickInspectIpBtn" data-host="${escapeHtml(data.domain || "")}">🌐 Inspect IP</button>
          <button class="btn btn-sm" id="quickReportBtn">🚨 Report QR</button>
        </div>

        <div class="table-wrap mt-3">
          <table>
            <thead>
              <tr><th>Severity</th><th>Indicator</th><th>Security Analysis</th><th>Points</th></tr>
            </thead>
            <tbody>${findingsRows}</tbody>
          </table>
        </div>
      </div>`;

    const popupBtn = document.getElementById("showBlockPopupBtn");
    if (popupBtn) {
      popupBtn.addEventListener("click", () => showBlockedPopup(data));
    }
    const quickIpBtn = document.getElementById("quickInspectIpBtn");
    if (quickIpBtn) {
      quickIpBtn.addEventListener("click", () => {
        const host = quickIpBtn.dataset.host || data.raw_payload;
        document.getElementById("ipTargetInput").value = host;
        document.querySelector('.tab-btn[data-tab="ipchecker"]').click();
        runIpCheck(host);
      });
    }
    const quickRepBtn = document.getElementById("quickReportBtn");
    if (quickRepBtn) {
      quickRepBtn.addEventListener("click", () => {
        document.getElementById("repPayload").value = data.raw_payload;
        document.querySelector('.tab-btn[data-tab="report"]').click();
      });
    }

    // Automatically trigger popup alert if verdict is MALICIOUS
    if (verdict === "MALICIOUS") {
      showBlockedPopup(data);
    }
    refreshPublicStatus();
  }

  // ------------------------------------------------------------------
  // Image Upload Scanner
  // ------------------------------------------------------------------
  const dropzone = document.getElementById("qrDropzone");
  const fileInput = document.getElementById("qrFileInput");

  async function scanImageFile(file, sourceType = "image") {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("source_type", sourceType);
    scanResultArea.innerHTML = '<div class="card mt-2">⏳ Decoding QR code &amp; running security checks...</div>';
    try {
      const resp = await fetch("/api/scan/image", { method: "POST", body: fd });
      const data = await resp.json();
      renderScanResult(data);
    } catch (err) {
      scanResultArea.innerHTML = `<div class="verdict-box MALICIOUS">Request failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  if (dropzone && fileInput) {
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer.files.length) {
        scanImageFile(e.dataTransfer.files[0], "image");
      }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files.length) {
        scanImageFile(fileInput.files[0], "image");
        fileInput.value = "";
      }
    });
  }

  // ------------------------------------------------------------------
  // Live Webcam QR Scanner
  // ------------------------------------------------------------------
  const startCamBtn = document.getElementById("startCamBtn");
  const stopCamBtn = document.getElementById("stopCamBtn");
  const camVideo = document.getElementById("camVideo");
  const camCanvas = document.getElementById("camCanvas");
  const camBox = document.getElementById("cameraBox");
  const camPlaceholder = document.getElementById("camPlaceholder");
  const camStatus = document.getElementById("camStatus");
  let camStream = null;
  let camTimer = null;
  let camBusy = false;

  function stopCamera() {
    if (camTimer) {
      clearInterval(camTimer);
      camTimer = null;
    }
    if (camStream) {
      camStream.getTracks().forEach((t) => t.stop());
      camStream = null;
    }
    camVideo.style.display = "none";
    camPlaceholder.style.display = "block";
    camBox.classList.remove("scanning");
    startCamBtn.style.display = "inline-flex";
    stopCamBtn.style.display = "none";
    camStatus.textContent = "Camera stopped.";
  }

  async function scanWebcamFrame() {
    if (!camStream || camBusy || camVideo.readyState < 2) return;
    camBusy = true;
    try {
      camCanvas.width = camVideo.videoWidth || 640;
      camCanvas.height = camVideo.videoHeight || 480;
      const ctx = camCanvas.getContext("2d");
      ctx.drawImage(camVideo, 0, 0, camCanvas.width, camCanvas.height);

      // Try native BarcodeDetector first if available in Chromium/Edge
      if ("BarcodeDetector" in window) {
        try {
          const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
          const codes = await detector.detect(camCanvas);
          if (codes && codes.length > 0 && codes[0].rawValue) {
            stopCamera();
            await analyzePayload(codes[0].rawValue, "camera");
            camBusy = false;
            return;
          }
        } catch (_) {}
      }

      // Fallback: send snapshot to OpenCV backend
      const blob = await new Promise((resolve) => camCanvas.toBlob(resolve, "image/jpeg", 0.85));
      if (blob) {
        const fd = new FormData();
        fd.append("file", blob, "frame.jpg");
        fd.append("source_type", "camera");
        const resp = await fetch("/api/scan/image", { method: "POST", body: fd });
        const data = await resp.json();
        if (data.detected) {
          stopCamera();
          renderScanResult(data);
        }
      }
    } catch (_) {
    } finally {
      camBusy = false;
    }
  }

  if (startCamBtn) {
    startCamBtn.addEventListener("click", async () => {
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        camStatus.textContent = "Camera API unavailable in this browser context. Use image upload instead.";
        return;
      }
      try {
        camStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: "environment" },
          audio: false,
        });
        camVideo.srcObject = camStream;
        camVideo.style.display = "block";
        camPlaceholder.style.display = "none";
        camBox.classList.add("scanning");
        startCamBtn.style.display = "none";
        stopCamBtn.style.display = "inline-flex";
        camStatus.textContent = "Scanning live video frames for QR codes...";
        camTimer = setInterval(scanWebcamFrame, 800);
      } catch (err) {
        camStatus.textContent = `Camera permission error: ${err.message}`;
      }
    });
  }
  if (stopCamBtn) stopCamBtn.addEventListener("click", stopCamera);

  // ------------------------------------------------------------------
  // Manual Payload & Presets
  // ------------------------------------------------------------------
  const payloadInput = document.getElementById("payloadInput");
  const analyzePayloadBtn = document.getElementById("analyzePayloadBtn");

  async function analyzePayload(payload, sourceType = "url") {
    const clean = (payload || "").trim();
    if (!clean) return;
    scanResultArea.innerHTML = '<div class="card mt-2">⏳ Running multi-layer threat inspection...</div>';
    try {
      const resp = await fetch("/api/scan/payload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload: clean, source_type: sourceType }),
      });
      const data = await resp.json();
      renderScanResult(data);
    } catch (err) {
      scanResultArea.innerHTML = `<div class="verdict-box MALICIOUS">Request failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  if (analyzePayloadBtn) {
    analyzePayloadBtn.addEventListener("click", () => analyzePayload(payloadInput.value, "url"));
  }

  document.querySelectorAll(".chip[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const val = btn.dataset.preset;
      payloadInput.value = val;
      analyzePayload(val, "url");
    });
  });

  // ------------------------------------------------------------------
  // IP Address Checker
  // ------------------------------------------------------------------
  const ipTargetInput = document.getElementById("ipTargetInput");
  const checkIpBtn = document.getElementById("checkIpBtn");
  const ipResultArea = document.getElementById("ipResultArea");

  async function refreshIpHistory() {
    try {
      const resp = await fetch("/api/ip-history");
      if (!resp.ok) return;
      const data = await resp.json();
      const tbody = document.getElementById("ipHistoryBody");
      if (!tbody) return;
      tbody.innerHTML = (data.items || []).length
        ? data.items
            .map(
              (item) => `
          <tr>
            <td><code>${escapeHtml(item.target_input)}</code></td>
            <td><code>${escapeHtml(item.resolved_ip)}</code></td>
            <td>${escapeHtml(item.country)} · ${escapeHtml(item.isp)}</td>
            <td><span class="badge badge-${escapeHtml(item.verdict)}">${escapeHtml(item.verdict)} (${item.risk_score})</span></td>
          </tr>`
            )
            .join("")
        : '<tr><td colspan="4" class="muted">No IP checks recorded yet.</td></tr>';
    } catch (_) {}
  }

  async function runIpCheck(targetVal) {
    const target = (targetVal || "").trim();
    if (!target) return;
    ipResultArea.innerHTML = '<div class="muted">⏳ Resolving DNS, geolocation &amp; threat rules...</div>';
    try {
      const resp = await fetch("/api/ip-check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target }),
      });
      const data = await resp.json();
      if (data.error) {
        ipResultArea.innerHTML = `<div class="verdict-box MALICIOUS">${escapeHtml(data.error)}</div>`;
        return;
      }
      const flagsHtml = (data.flags || [])
        .map(
          (f) => `<li><span class="badge badge-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span> ${escapeHtml(f.detail)}</li>`
        )
        .join("");

      ipResultArea.innerHTML = `
        <div class="verdict-box ${escapeHtml(data.verdict)}" style="margin-top:0">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
            <span class="badge badge-${escapeHtml(data.verdict)}">${escapeHtml(data.verdict)} · Risk ${data.risk_score}/100</span>
            <span class="muted">${escapeHtml(data.ip_version)} · ${escapeHtml(data.ip_class)}</span>
          </div>
          <div class="mt-2" style="font-size:0.9rem;display:grid;gap:4px">
            <div><strong>Resolved IP:</strong> <code>${escapeHtml(data.resolved_ip)}</code></div>
            <div><strong>Location:</strong> ${escapeHtml([data.city, data.region, data.country].filter(Boolean).join(", ") || "Unknown")}</div>
            <div><strong>ISP / ASN:</strong> ${escapeHtml(data.isp)} ${data.asn ? `(${escapeHtml(data.asn)})` : ""}</div>
            <div><strong>Reverse DNS:</strong> <code>${escapeHtml(data.reverse_dns || "N/A")}</code></div>
          </div>
          <ul style="margin-top:10px;padding-left:18px;font-size:0.85rem">${flagsHtml}</ul>
        </div>`;

      refreshIpHistory();
      refreshPublicStatus();
    } catch (err) {
      ipResultArea.innerHTML = `<div class="verdict-box MALICIOUS">${escapeHtml(err.message)}</div>`;
    }
  }

  if (checkIpBtn) {
    checkIpBtn.addEventListener("click", () => runIpCheck(ipTargetInput.value));
  }
  document.querySelectorAll(".ip-preset").forEach((btn) => {
    btn.addEventListener("click", () => {
      ipTargetInput.value = btn.dataset.ip;
      runIpCheck(btn.dataset.ip);
    });
  });

  // ------------------------------------------------------------------
  // QR Generator
  // ------------------------------------------------------------------
  const genPayload = document.getElementById("genPayload");
  const generateQrBtn = document.getElementById("generateQrBtn");
  const scanGeneratedBtn = document.getElementById("scanGeneratedBtn");
  const genQrImg = document.getElementById("genQrImg");
  const genDownloadLink = document.getElementById("genDownloadLink");

  if (generateQrBtn) {
    generateQrBtn.addEventListener("click", () => {
      const val = encodeURIComponent(genPayload.value.trim() || "https://example.com");
      const url = `/api/qr-generate?payload=${val}&t=${Date.now()}`;
      genQrImg.src = url;
      genDownloadLink.href = `/api/qr-generate?payload=${val}`;
    });
  }
  if (scanGeneratedBtn) {
    scanGeneratedBtn.addEventListener("click", () => {
      const val = genPayload.value.trim();
      if (!val) return;
      payloadInput.value = val;
      document.querySelector('.tab-btn[data-tab="scanner"]').click();
      analyzePayload(val, "url");
    });
  }

  // ------------------------------------------------------------------
  // Report Fake QR
  // ------------------------------------------------------------------
  const submitReportBtn = document.getElementById("submitReportBtn");
  if (submitReportBtn) {
    submitReportBtn.addEventListener("click", async () => {
      const payload = document.getElementById("repPayload").value.trim();
      const description = document.getElementById("repDesc").value.trim();
      const reporter_email = document.getElementById("repEmail").value.trim();
      const statusEl = document.getElementById("reportStatus");
      if (!payload) {
        statusEl.innerHTML = '<span style="color:var(--malicious)">Please enter the QR URL or payload.</span>';
        return;
      }
      try {
        const resp = await fetch("/api/report", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ payload, description, reporter_email }),
        });
        const data = await resp.json();
        if (resp.ok) {
          statusEl.innerHTML = '<span style="color:var(--safe)">✅ Report submitted! Admin team will review it.</span>';
          document.getElementById("repPayload").value = "";
          document.getElementById("repDesc").value = "";
        } else {
          statusEl.innerHTML = `<span style="color:var(--malicious)">${escapeHtml(data.error)}</span>`;
        }
      } catch (err) {
        statusEl.innerHTML = `<span style="color:var(--malicious)">${escapeHtml(err.message)}</span>`;
      }
    });
  }
})();
