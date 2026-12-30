/* VeriMail — Verify Before You Trust
 * Exact Cyber Threat Platform Layout (Neon-Green Dark Glass)
 * - Full-viewport edge-to-edge laser scanning overlay (min 1.5s cinematic sweep).
 * - Right-side dark cyber sidebar matching the reference layout.
 * - All dynamic text rendered via textContent (XSS-safe). Never modifies emails.
 */

(function () {
  "use strict";

  const BUTTON_CLASS = "vm-scan-btn";
  const WORKSPACE_ID = "verimail-workspace";
  const OVERLAY_ID = "verimail-scan-overlay";
  const DRAWER_ID = "verimail-result-drawer";
  const ICON_URL = chrome.runtime.getURL("icons/icon48.png");
  let activeScanKey = null;
  let scanGeneration = 0;
  let currentScanHud = null;

  const SCAN_STAGES = [
    ["01", "Reading email content"],
    ["02", "Analysing sender identity"],
    ["03", "Inspecting URL destinations"],
    ["04", "Checking email authentication"],
    ["05", "Detecting suspicious patterns"],
    ["06", "Generating threat assessment"],
  ];

  const SCRIPT_RULES = [
    { name: "Hindi", code: "HI", regex: /[\u0900-\u097F]/g },
    { name: "Kannada", code: "KN", regex: /[\u0C80-\u0CFF]/g },
    { name: "Tamil", code: "TA", regex: /[\u0B80-\u0BFF]/g },
    { name: "Telugu", code: "TE", regex: /[\u0C00-\u0C7F]/g },
    { name: "Malayalam", code: "ML", regex: /[\u0D00-\u0D7F]/g },
    { name: "Bengali", code: "BN", regex: /[\u0980-\u09FF]/g },
    { name: "Gujarati", code: "GU", regex: /[\u0A80-\u0AFF]/g },
    { name: "Arabic", code: "AR", regex: /[\u0600-\u06FF]/g },
    { name: "Cyrillic script", code: "CYR", regex: /[\u0400-\u052F]/g },
    { name: "Japanese", code: "JA", regex: /[\u3040-\u30FF]/g },
    { name: "Chinese", code: "ZH", regex: /[\u4E00-\u9FFF]/g },
    { name: "Korean", code: "KO", regex: /[\uAC00-\uD7AF]/g },
    { name: "Thai", code: "TH", regex: /[\u0E00-\u0E7F]/g },
    { name: "Greek script", code: "EL", regex: /[\u0370-\u03FF]/g },
    { name: "Hebrew script", code: "HE", regex: /[\u0590-\u05FF]/g },
  ];

  const TRANSLATED_NEXT = {
    Hindi: {
      "LOW RISK": "कोई गंभीर संकेत नहीं मिला। अनपेक्षित प्रस्ताव को फिर भी आधिकारिक वेबसाइट पर सत्यापित करें।",
      "SUSPICIOUS": "भुगतान या व्यक्तिगत विवरण न भेजें। कंपनी की आधिकारिक वेबसाइट पर जाँच करें।",
      "HIGH RISK": "कोई शुल्क न दें और पासवर्ड/OTP साझा न करें। आधिकारिक स्रोत से सत्यापित करें।",
    },
    Kannada: {
      "LOW RISK": "ಗಂಭೀರ ಸೂಚನೆಗಳಿಲ್ಲ. ಅನಿರೀಕ್ಷಿತ ಆಫರ್ ಅನ್ನು ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
      "SUSPICIOUS": "ಹಣ ಅಥವಾ ವೈಯಕ್ತಿಕ ವಿವರ ಕಳುಹಿಸಬೇಡಿ. ಅಧಿಕೃತ ಕಂಪನಿ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
      "HIGH RISK": "ಯಾವುದೇ ಶುಲ್ಕ ಪಾವತಿಸಬೇಡಿ ಮತ್ತು OTP/ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
    },
  };

  let isScanning = false;

  function createShieldSvg(size, strokeColor, fillColor) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("aria-hidden", "true");
    const shield = document.createElementNS(ns, "path");
    shield.setAttribute("d", "M12 2L4 5.5v6.2C4 16.9 7.4 20.9 12 22c4.6-1.1 8-5.1 8-10.3V5.5L12 2z");
    shield.setAttribute("fill", fillColor);
    shield.setAttribute("stroke", strokeColor);
    shield.setAttribute("stroke-width", "1.8");
    shield.setAttribute("stroke-linejoin", "round");
    const check = document.createElementNS(ns, "path");
    check.setAttribute("d", "M8.3 12.2l2.5 2.5 5-5.2");
    check.setAttribute("fill", "none");
    check.setAttribute("stroke", strokeColor);
    check.setAttribute("stroke-width", "2");
    check.setAttribute("stroke-linecap", "round");
    check.setAttribute("stroke-linejoin", "round");
    svg.appendChild(shield);
    svg.appendChild(check);
    return svg;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function detectLanguage(text) {
    const sample = String(text || "").slice(0, 4000);
    let best = { name: "Language unclear", code: "?", count: 0 };
    for (const rule of SCRIPT_RULES) {
      const m = sample.match(rule.regex);
      const count = m ? m.length : 0;
      if (count > best.count && count >= 5) best = { name: rule.name, code: rule.code, count };
    }
    if (best.count >= 5) return best;
    const words = sample.toLowerCase().match(/[a-z]+/g) || [];
    const englishWords = sample.toLowerCase().match(/\b(?:the|and|you|your|we|our|is|are|for|with|from|please|this|that|will|have|offer|job|interview)\b/g) || [];
    if (words.length >= 6 && englishWords.length >= Math.max(2, Math.ceil(words.length * 0.08))) {
      return { name: "English", code: "EN", count: englishWords.length };
    }
    if (words.length > 0) return { name: "Language unclear (Latin script)", code: "LAT", count: words.length };
    return best;
  }

  function extractDomain(emailOrSender) {
    const raw = String(emailOrSender || "");
    const match = raw.match(/<([^>]+)>/);
    const addr = match ? match[1] : raw;
    const parts = addr.split("@");
    return parts.length >= 2 ? parts[parts.length - 1].trim().toLowerCase() : "";
  }

  function urlHostname(url) {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch (_) {
      return String(url || "").slice(0, 60);
    }
  }

  function extractOpenedEmail() {
    const subjectEl = document.querySelector("h2.hP");
    const senderEls = Array.from(document.querySelectorAll("span.gD"));
    const senderEl = senderEls.length > 0 ? senderEls[senderEls.length - 1] : null;
    const bodyEls = Array.from(document.querySelectorAll("div.a3s.aiL, div.a3s"));
    const bodyEl = bodyEls.length > 0 ? bodyEls[bodyEls.length - 1] : null;
    if (!subjectEl && !senderEl && !bodyEl) return null;

    const senderEmail = senderEl ? (senderEl.getAttribute("email") || "").trim() : "";
    const senderName = senderEl ? (senderEl.getAttribute("name") || senderEl.textContent || "").trim() : "";
    const fromAddress = senderEmail
      ? senderName && senderName !== senderEmail
        ? `${senderName} <${senderEmail}>`
        : senderEmail
      : senderName;

    const subject = subjectEl ? (subjectEl.textContent || "").trim() : "";
    const bodyText = bodyEl ? (bodyEl.innerText || bodyEl.textContent || "").trim() : "";
    const htmlBody = bodyEl ? bodyEl.innerHTML.slice(0, 100000) : "";
    const messageRoot = bodyEl && bodyEl.closest("[data-legacy-message-id]")
      ? bodyEl.closest("[data-legacy-message-id]")
      : bodyEl;

    const urlSet = new Set();
    if (bodyEl) {
      bodyEl.querySelectorAll("a[href]").forEach((a) => {
        const href = (a.getAttribute("href") || "").trim();
        if (href && /^https?:\/\//i.test(href)) urlSet.add(href);
      });
    }

    const attachmentNames = [];
    (messageRoot || document).querySelectorAll("span.aV3, div.aZo span.a3I").forEach((att) => {
      const name = (att.textContent || "").trim();
      if (name && !attachmentNames.includes(name)) attachmentNames.push(name);
    });

    const msgNode = (messageRoot && messageRoot.closest("[data-legacy-message-id]")) || document.querySelector("[data-legacy-message-id]");
    const routeParts = (location.hash || "").replace(/^#/, "").split("/").filter(Boolean);
    const routeMessageId = routeParts.length > 1 ? routeParts[routeParts.length - 1] : null;
    const msgId = (msgNode && msgNode.getAttribute("data-legacy-message-id")) || routeMessageId || null;

    const dateEl = bodyEl && bodyEl.closest(".adn") ? bodyEl.closest(".adn").querySelector("span.g3[title], span.g3[data-tooltip]") : null;
    const recipientEl = bodyEl && bodyEl.closest(".adn") ? bodyEl.closest(".adn").querySelector("span.go[email], span.g2[email]") : null;

    return {
      message_id: msgId,
      idempotency_key: msgId ? `ext-${msgId}` : `ext-${crypto.randomUUID()}`,
      from_address: fromAddress,
      sender_name: senderName,
      sender_email: senderEmail,
      sender_domain: extractDomain(senderEmail || fromAddress),
      recipient: recipientEl ? recipientEl.getAttribute("email") : null,
      date: dateEl ? (dateEl.getAttribute("title") || dateEl.getAttribute("data-tooltip")) : null,
      subject,
      body: bodyText,
      html_body: htmlBody,
      authentication_results: null,
      urls: Array.from(urlSet).slice(0, 100),
      attachment_names: attachmentNames.slice(0, 30),
      lang: detectLanguage(`${subject} ${bodyText}`),
    };
  }

  function removeDrawer() {
    const existing = document.getElementById(DRAWER_ID);
    if (existing) existing.remove();
  }

  function updateWorkspaceStatus(status, result) {
    const workspace = document.getElementById(WORKSPACE_ID);
    if (!workspace) return;
    const statusNode = workspace.querySelector(".vm-workspace-status");
    if (statusNode) statusNode.textContent = status;
    const tabNodes = Array.from(workspace.querySelectorAll("[data-vm-category]"));
    const counts = { suspicious: "0", phishing: "0", legitimate: "0" };
    let active = "";
    if (result) {
      const classification = friendlyClassification(result).toLowerCase();
      const isPhishing = classification.includes("phishing") || classification.includes("fraudulent");
      active = isPhishing ? "phishing" : result.risk_category === "LOW RISK" ? "legitimate" : "suspicious";
      counts[active] = "1";
    }
    tabNodes.forEach((tab) => {
      const key = tab.getAttribute("data-vm-category");
      const count = tab.querySelector(".vm-workspace-count");
      if (count) count.textContent = result ? counts[key] : "—";
      tab.setAttribute("aria-pressed", key === active ? "true" : "false");
    });
  }

  // ---------- Full-Viewport Laser Scanning Animation ----------
  function showScanningOverlay(onCancel) {
    removeDrawer();
    const old = document.getElementById(OVERLAY_ID);
    if (old) old.remove();

    const overlay = el("div", "vm-scan-overlay");
    overlay.id = OVERLAY_ID;
    overlay.appendChild(el("div", "vm-holo-grid"));

    for (const cls of ["tl", "tr", "bl", "br"]) {
      overlay.appendChild(el("div", `vm-bracket vm-bracket-${cls}`));
    }

    const laserWrap = el("div", "vm-laser-wrap");
    laserWrap.appendChild(el("div", "vm-laser-glow"));
    laserWrap.appendChild(el("div", "vm-laser-line"));
    overlay.appendChild(laserWrap);

    [[10, 18], [26, 74], [48, 12], [70, 26], [88, 70], [56, 86], [16, 52], [84, 16]].forEach(([x, y], i) => {
      const p = el("div", "vm-particle");
      p.style.left = `${x}%`;
      p.style.top = `${y}%`;
      p.style.animationDelay = `${(i * 0.25).toFixed(2)}s`;
      overlay.appendChild(p);
    });

    const hud = el("div", "vm-hud-panel");
    const top = el("div", "vm-hud-top");
    const shield = el("div", "vm-hud-shield");
    shield.appendChild(createShieldSvg(26, "#00e6a0", "#101817"));
    const tWrap = el("div");
    tWrap.appendChild(el("div", "vm-hud-title", "VERIMAIL SECURITY ENGINE"));
    const hudSub = el("div", "vm-hud-sub", "WAITING FOR SCAN WORKER...");
    tWrap.appendChild(hudSub);
    top.appendChild(shield);
    top.appendChild(tWrap);
    hud.appendChild(top);

    const track = el("div", "vm-hud-bar-track");
    const fill = el("div", "vm-hud-bar-fill");
    track.appendChild(fill);
    hud.appendChild(track);

    const list = el("ul", "vm-stage-list");
    const stageNodes = SCAN_STAGES.map(([num, label]) => {
      const li = el("li", "vm-stage-item");
      li.appendChild(el("span", "vm-stage-code", `[${num}]`));
      li.appendChild(el("span", "", label));
      list.appendChild(li);
      return li;
    });
    hud.appendChild(list);

    const actions = el("div", "vm-hud-actions");
    const cancel = el("button", "vm-hud-cancel", "Cancel scan");
    cancel.type = "button";
    cancel.addEventListener("click", onCancel);
    actions.appendChild(cancel);
    hud.appendChild(actions);

    overlay.appendChild(hud);
    document.body.appendChild(overlay);

    let closed = false;
    function closeAfterFade(callback) {
      if (closed) return;
      overlay.classList.add("vm-fade-out");
      setTimeout(() => {
        if (closed) return;
        closed = true;
        overlay.remove();
        if (callback) callback();
      }, 240);
    }

    return {
      update(status) {
        if (closed || !status) return;
        const progress = Math.max(0, Math.min(100, Number(status.progress_percent || 0)));
        fill.style.width = `${progress}%`;
        if (status.status === "queued") hudSub.textContent = "QUEUED — WAITING FOR WORKER...";
        else if (status.status === "in_progress") hudSub.textContent = "SECURITY DETECTORS RUNNING...";
        else if (status.status === "completed") hudSub.textContent = "SCAN RESULT RECEIVED";
        else if (status.status === "failed") hudSub.textContent = "SCAN FAILED";
      },
      complete(cb) {
        if (closed) return;
        stageNodes.forEach((node) => node.classList.add("done"));
        fill.style.width = "100%";
        hudSub.textContent = "THREAT ASSESSMENT COMPLETE";
        setTimeout(() => closeAfterFade(cb), 180);
      },
      fail(cb) {
        if (closed) return;
        hudSub.textContent = "SCAN FAILED — NO RESULT RETURNED";
        setTimeout(() => closeAfterFade(cb), 350);
      },
      remove() {
        if (closed) return;
        closed = true;
        overlay.remove();
      },
    };
  }

  // ---------- Helpers ----------
  function friendlyClassification(result) {
    const opp = result.opportunity_protection;
    if (opp && opp.classification) {
      const map = {
        genuine_verified_opportunity: "Legitimate Opportunity",
        potential_opportunity_unverified: "Verification Needed",
        suspicious_opportunity: "Suspicious Opportunity",
        confirmed_phishing_or_fraudulent_offer:
          result.risk_category === "HIGH RISK" ? "Potentially Fraudulent Offer" : "Phishing",
        potentially_misleading_promotional_email: "Misleading Promotional Email",
        unwanted_promotional_email: "Promotional Email",
        ordinary_spam: "Spam",
      };
      if (map[opp.classification]) return map[opp.classification];
    }
    if (result.risk_category === "HIGH RISK") return "Potentially Fraudulent Offer";
    if (result.risk_category === "SUSPICIOUS") return "Verification Needed";
    return "Legitimate Opportunity";
  }

  function friendlyReasons(result) {
    const out = [];
    const ev = Array.isArray(result.important_evidence) ? result.important_evidence : [];
    for (const f of ev) {
      const c = String(f.code || "");
      let msg = f.what_detected || "";
      if (c === "company_domain_mismatch") msg = "We could not verify the organisation behind this email.";
      else if (c === "institution_domain_unverified") msg = "The message references an institute, but the sender domain is unverified.";
      else if (c === "subject_content_mismatch") msg = "The subject promises approval or an offer, while the body reads like a promotion.";
      else if (c === "suspicious_payment_request") msg = "The message contains a request for payment.";
      else if (c === "reply_to_mismatch") msg = "Replies go to a different email domain than the sender.";
      else if (c === "free_email_for_company_recruiter") msg = "A personal webmail account is used while claiming to represent an organisation.";
      else if (c === "lookalike_domain_detected") msg = "The sender domain closely imitates a trusted official domain.";
      else if (c === "url_shortener_detected") msg = "A shortened link hides the actual destination website.";
      else if (c === "html_anchor_text_mismatch") msg = "The website does not match the sender's email domain.";
      if (msg && !out.includes(msg)) out.push(msg);
      if (out.length >= 4) break;
    }
    return out;
  }

  function groupUrlFindings(urlFindings) {
    const grouped = new Map();
    for (const uf of urlFindings || []) {
      const url = (uf.supporting_evidence && uf.supporting_evidence.url) || "";
      const domain = urlHostname(url);
      if (!grouped.has(domain)) {
        grouped.set(domain, { domain, findings: [] });
      }
      const entry = grouped.get(domain);
      if (!entry.findings.some((x) => x.code === uf.code)) entry.findings.push(uf);
    }
    return Array.from(grouped.values());
  }

  function buildRing(score, color, iconChar) {
    const wrap = el("div", "vm-ring-wrap");
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 68 68");
    svg.setAttribute("class", "vm-ring-svg");

    const r = 28;
    const circ = 2 * Math.PI * r;
    const bg = document.createElementNS(svgNS, "circle");
    bg.setAttribute("cx", "34");
    bg.setAttribute("cy", "34");
    bg.setAttribute("r", String(r));
    bg.setAttribute("class", "vm-ring-bg");

    const fg = document.createElementNS(svgNS, "circle");
    fg.setAttribute("cx", "34");
    fg.setAttribute("cy", "34");
    fg.setAttribute("r", String(r));
    fg.setAttribute("class", "vm-ring-fg");
    fg.setAttribute("stroke", color);
    fg.setAttribute("stroke-dasharray", String(circ));
    fg.setAttribute("stroke-dashoffset", String(circ));

    svg.appendChild(bg);
    svg.appendChild(fg);
    wrap.appendChild(svg);

    const icon = el("div", "vm-ring-icon", iconChar);
    icon.style.color = color;
    wrap.appendChild(icon);

    requestAnimationFrame(() => {
      fg.setAttribute("stroke-dashoffset", String(circ * (1 - Math.max(0, Math.min(100, score)) / 100)));
    });
    return wrap;
  }

  function authBadges(result) {
    const statusMap = { SPF: "UNKNOWN", DKIM: "UNKNOWN", DMARC: "UNKNOWN" };
    const findings = Array.isArray(result.important_evidence) ? result.important_evidence : [];
    if (result.sender_verification_status === "unverified_missing_header") {
      Object.keys(statusMap).forEach((method) => { statusMap[method] = "MISSING"; });
    } else {
      for (const method of Object.keys(statusMap)) {
        const prefix = method.toLowerCase() + "_";
        const finding = findings.find((item) => String(item.code || "").startsWith(prefix));
        if (!finding) continue;
        const value = String(finding.code).slice(prefix.length).toUpperCase();
        statusMap[method] = value === "PASS" ? "PASS" : ["FAIL", "SOFTFAIL"].includes(value) ? "FAIL" : "UNKNOWN";
      }
    }
    return Object.entries(statusMap).map(([method, status]) => [
      method,
      status,
      status === "PASS" ? "vm-st-ok" : status === "FAIL" ? "vm-st-bad" : "vm-st-warn",
    ]);
  }

  function createDrawerShell(scanId) {
    removeDrawer();
    const drawer = el("aside", "vm-drawer");
    drawer.id = DRAWER_ID;
    drawer.style.background = "#101a16";
    drawer.style.color = "#edf5f0";
    drawer.style.borderLeft = "1px solid #294036";

    const header = el("div", "vm-drawer-header");
    const brand = el("div", "vm-brand");
    const logoBox = el("div", "vm-logo-box");
    logoBox.appendChild(createShieldSvg(20, "#00e6a0", "#101817"));

    const tWrap = el("div");
    const line = el("div", "vm-brand-line");
    line.appendChild(el("span", "vm-brand-title", "VERIMAIL"));
    if (scanId) line.appendChild(el("span", "vm-scan-id", `SCN-${String(scanId).slice(0, 6).toUpperCase()}`));
    tWrap.appendChild(line);

    const online = el("div", "vm-online-row");
    online.appendChild(el("span", "vm-live-dot"));
    online.appendChild(document.createTextNode("SECURITY ENGINE ACTIVE"));
    tWrap.appendChild(online);

    brand.appendChild(logoBox);
    brand.appendChild(tWrap);

    const closeBtn = el("button", "vm-close-btn", "×");
    closeBtn.addEventListener("click", removeDrawer);

    header.appendChild(brand);
    header.appendChild(closeBtn);

    const body = el("div", "vm-drawer-body");
    drawer.appendChild(header);
    drawer.appendChild(body);
    document.body.appendChild(drawer);
    return body;
  }

  function addKV(card, key, value, valueColor) {
    const row = el("div", "vm-kv");
    row.appendChild(el("span", "vm-kv-k", key));
    const v = el("span", "vm-kv-v", value || "Unavailable");
    if (valueColor) v.style.color = valueColor;
    row.appendChild(v);
    card.appendChild(row);
  }

  function renderError(message) {
    updateWorkspaceStatus("SCAN FAILED", null);
    const body = createDrawerShell("");
    const card = el("div", "vm-card vm-card-high");
    card.appendChild(el("div", "vm-section-label", "SCAN ERROR"));
    card.appendChild(el("p", "vm-summary-text", message));
    body.appendChild(card);

    const row = el("div", "vm-act-row");
    const retry = el("button", "vm-act-btn vm-act-green", "Retry Scan");
    retry.addEventListener("click", startScan);
    const close = el("button", "vm-act-btn", "Close");
    close.addEventListener("click", removeDrawer);
    row.appendChild(retry);
    row.appendChild(close);
    body.appendChild(row);
  }

  function renderActionConfirm(actionType, title, desc, messageType, emailCtx, previousResult) {
    const body = createDrawerShell("");
    const senderEmail = emailCtx.sender_email || emailCtx.from_address || "";
    const card = el("div", "vm-card vm-card-warn");
    card.appendChild(el("div", "vm-section-label", "CONFIRMATION REQUIRED"));
    card.appendChild(el("p", "vm-summary-text", desc));
    addKV(card, "Action", title);
    addKV(card, "Sender", senderEmail);
    body.appendChild(card);

    const row = el("div", "vm-act-row");
    const ok = el("button", "vm-act-btn vm-act-red", `Confirm`);
    ok.addEventListener("click", () => {
      ok.disabled = true;
      ok.textContent = "Processing...";
      chrome.runtime.sendMessage(
        {
          type: messageType,
          payload: {
            message_id: emailCtx.message_id,
            sender_email: senderEmail,
            confirmed: true,
            reason: `User confirmed ${actionType} in VeriMail`,
          },
        },
        (resp) => {
          if (chrome.runtime.lastError || !resp || !resp.ok) {
            renderError((resp && resp.error) || "Action failed.");
            return;
          }
          const doneBody = createDrawerShell("");
          const c = el("div", "vm-card vm-card-low");
          c.appendChild(el("div", "vm-section-label", `${title.toUpperCase()} CONFIRMED`));
          c.appendChild(el("p", "vm-summary-text", resp.data.message || "Recorded."));
          if (resp.data.native_gmail_instruction) {
            c.appendChild(el("p", "vm-muted", resp.data.native_gmail_instruction));
          }
          doneBody.appendChild(c);
          const back = el("button", "vm-act-btn vm-act-full vm-act-green", "Back to Email");
          back.addEventListener("click", removeDrawer);
          doneBody.appendChild(back);
        }
      );
    });
    const cancel = el("button", "vm-act-btn", "Cancel");
    cancel.addEventListener("click", () => {
      if (previousResult) renderResult(previousResult, emailCtx);
      else removeDrawer();
    });
    row.appendChild(ok);
    row.appendChild(cancel);
    body.appendChild(row);
  }

  // ---------- Render Screenshot-Matched Results Sidebar ----------
  function renderResult(result, emailCtx) {
    updateWorkspaceStatus("SELECTED EMAIL SCANNED", result);
    const category = result.risk_category || "LOW RISK";
    const score = Number(result.risk_score || 0);
    const body = createDrawerShell(result.scan_id || "");

    let cardCls = "vm-card vm-card-low";
    let badgeCls = "vm-badge vm-badge-low";
    let color = "#00e6a0";
    let iconChar = "✓";
    if (category === "HIGH RISK") {
      cardCls = "vm-card vm-card-high";
      badgeCls = "vm-badge vm-badge-high";
      color = "#ff5263";
      iconChar = "!";
    } else if (category === "SUSPICIOUS") {
      cardCls = "vm-card vm-card-warn";
      badgeCls = "vm-badge vm-badge-warn";
      color = "#ffb547";
      iconChar = "⚠";
    }

    // 1. Threat Risk Assessment
    const assess = el("div", cardCls);
    const hTop = el("div", "vm-hero-top");
    const left = el("div");
    left.appendChild(el("div", "vm-section-label", "THREAT RISK ASSESSMENT"));
    const sLine = el("div", "vm-score-line");
    const big = el("span", "vm-score-big", String(score));
    big.style.color = color;
    sLine.appendChild(big);
    sLine.appendChild(el("span", "vm-score-of", "/100"));
    left.appendChild(sLine);

    const pills = el("div", "vm-pill-row");
    pills.appendChild(el("span", badgeCls, category));
    pills.appendChild(el("span", "vm-badge vm-badge-opp", friendlyClassification(result)));
    left.appendChild(pills);

    hTop.appendChild(left);
    hTop.appendChild(buildRing(score, color, iconChar));
    assess.appendChild(hTop);

    const nextStep = el("p", "vm-next-step", `Next step: ${result.recommended_action || "Verify independently."}`);
    const leadFinding = Array.isArray(result.important_evidence) ? result.important_evidence[0] : null;
    const summary = leadFinding && leadFinding.what_detected
      ? leadFinding.what_detected
      : "No strong scam indicators were detected by the available checks.";
    assess.appendChild(el("p", "vm-summary-text", summary));
    assess.appendChild(nextStep);
    body.appendChild(assess);

    // 2. Language Strip
    const langInfo = emailCtx.lang || { name: "English", code: "EN" };
    const langCard = el("div", "vm-card vm-lang-card");
    const lLeft = el("div", "vm-lang-left");
    lLeft.appendChild(el("span", "vm-lang-icon", "文"));
    const lText = el("div");
    const languageIdentified = langInfo.name !== "Language unclear" && !langInfo.name.startsWith("Language unclear ");
    lText.appendChild(el("div", "vm-lang-title", languageIdentified ? `Language: ${langInfo.name} (Detected)` : "Language: Not confidently identified"));
    lText.appendChild(el("div", "vm-lang-sub", "Unfamiliar language is not treated as a risk signal"));
    lLeft.appendChild(lText);
    langCard.appendChild(lLeft);

    const translatedGuidance = langInfo.name !== "English" && TRANSLATED_NEXT[langInfo.name];
    const langPill = el(translatedGuidance ? "button" : "span", "vm-lang-pill", langInfo.code === "EN" ? "EN" : `${langInfo.code} / EN`);
    if (translatedGuidance) {
      let tr = false;
      langPill.addEventListener("click", () => {
        tr = !tr;
        nextStep.textContent = tr
          ? TRANSLATED_NEXT[langInfo.name][category]
          : `Next step: ${result.recommended_action || "Verify independently."}`;
      });
    }
    langCard.appendChild(langPill);
    body.appendChild(langCard);

    // 3. Why VeriMail Flagged This Email
    const reasons = friendlyReasons(result);
    const flagCard = el("div", "vm-card");
    const fHead = el("div", "vm-card-head");
    fHead.appendChild(el("div", "vm-section-label vm-section-label-bright", "WHY VERIMAIL FLAGGED THIS EMAIL"));
    fHead.appendChild(el("span", "vm-count-meta", `${reasons.length} SIGNALS`));
    flagCard.appendChild(fHead);

    const rWrap = el("div", "vm-reason-rows");
    if (reasons.length === 0) {
      rWrap.appendChild(el("p", "vm-muted", "No strong warning signs detected. Low risk is not proof of legitimacy."));
    } else {
      reasons.forEach((txt, i) => {
        const rr = el("div", "vm-reason-row");
        const num = el("span", "vm-reason-num", `${i + 1}.`);
        if (category === "HIGH RISK") num.style.color = "#ff5263";
        else if (category === "LOW RISK") num.style.color = "#00e6a0";
        rr.appendChild(num);
        rr.appendChild(el("span", "", txt));
        rWrap.appendChild(rr);
      });
    }
    flagCard.appendChild(rWrap);
    body.appendChild(flagCard);

    // 4. Sender Intelligence + 3-box SPF/DKIM/DMARC
    const senderCard = el("div", "vm-card");
    senderCard.appendChild(el("div", "vm-section-label vm-section-label-bright", "SENDER INTELLIGENCE"));
    addKV(senderCard, "Sender Email", emailCtx.sender_email || emailCtx.from_address);
    addKV(senderCard, "Domain", emailCtx.sender_domain || "Unavailable");

    const domStat = String(result.domain_verification_status || "unknown");
    const domLabel = domStat.startsWith("verified_company_domain:")
      ? "VERIFIED"
      : domStat === "company_mismatch"
        ? "MISMATCH"
        : "UNVERIFIED";
    const domColor = domLabel === "VERIFIED" ? "#00e6a0" : domLabel === "MISMATCH" ? "#ff5263" : "#ffb547";
    addKV(senderCard, "Company Verification", domLabel, domColor);

    const authGrid = el("div", "vm-auth-grid");
    authBadges(result).forEach(([k, v, cls]) => {
      const box = el("div", "vm-auth-box");
      box.appendChild(el("span", "vm-auth-k", k));
      box.appendChild(el("span", cls, v));
      authGrid.appendChild(box);
    });
    senderCard.appendChild(authGrid);
    body.appendChild(senderCard);

    // 5. URL Analysis
    const groupedUrls = groupUrlFindings(result.url_findings);
    const totalFindings = Array.isArray(result.url_findings) ? result.url_findings.length : 0;
    const urlCard = el("div", "vm-card");
    const uHead = el("div", "vm-card-head");
    uHead.appendChild(el("div", "vm-section-label vm-section-label-bright", "URL ANALYSIS"));
    const meta = el("div");
    meta.appendChild(el("span", "vm-unique-pill", `${groupedUrls.length} UNIQUE`));
    meta.appendChild(el("span", "vm-count-meta", `${totalFindings} FINDINGS GROUPED`));
    uHead.appendChild(meta);
    urlCard.appendChild(uHead);

    if (groupedUrls.length === 0) {
      urlCard.appendChild(el("p", "vm-muted", `Inspected ${emailCtx.urls.length} link(s); no suspicious URLs flagged.`));
    } else {
      groupedUrls.forEach((g) => {
        const d = el("details", "vm-url-box");
        const sum = el("summary");
        const sLeft = el("div");
        sLeft.appendChild(el("div", "vm-url-domain", g.domain));
        sLeft.appendChild(el("div", "vm-url-desc", g.findings[0].what_detected || "Suspicious URL pattern"));
        sum.appendChild(sLeft);
        sum.appendChild(el("span", "vm-chev", "⌄"));
        d.appendChild(sum);

        const inner = el("div", "vm-url-body");
        g.findings.forEach((f) => {
          const p = el("div", "");
          p.style.marginBottom = "4px";
          p.appendChild(el("strong", "", f.what_detected || f.code));
          p.appendChild(document.createTextNode(` — ${f.why_it_matters || ""}`));
          inner.appendChild(p);
          const flaggedUrl = f.supporting_evidence && f.supporting_evidence.url;
          if (flaggedUrl) inner.appendChild(el("code", "vm-url-full", flaggedUrl));
        });
        d.appendChild(inner);
        urlCard.appendChild(d);
      });
    }
    body.appendChild(urlCard);

    // 6. Smart Actions (exact 2-2-1 layout)
    const actCard = el("div", "vm-card");
    actCard.appendChild(el("div", "vm-section-label vm-section-label-bright", "SMART ACTIONS"));

    const r1 = el("div", "vm-act-row");
    const keepBtn = el("button", "vm-act-btn vm-act-green", "✓ Keep Email");
    keepBtn.addEventListener("click", removeDrawer);
    const unsubBtn = el("button", "vm-act-btn", "Unsubscribe");
    unsubBtn.addEventListener("click", () => {
      const info = createDrawerShell("");
      const c = el("div", "vm-card");
      c.appendChild(el("div", "vm-section-label", "UNSUBSCRIBE SAFELY"));
      c.appendChild(el("p", "vm-summary-text", "Use Gmail's native Unsubscribe link beside the sender name. VeriMail never auto-clicks external links."));
      info.appendChild(c);
      const back = el("button", "vm-act-btn vm-act-full vm-act-green", "Close");
      back.addEventListener("click", removeDrawer);
      info.appendChild(back);
    });
    r1.appendChild(keepBtn);
    r1.appendChild(unsubBtn);
    actCard.appendChild(r1);

    const r2 = el("div", "vm-act-row");
    const spamBtn = el("button", "vm-act-btn vm-act-amber", "Report Spam");
    spamBtn.addEventListener("click", () =>
      renderActionConfirm("report_spam", "Report Spam", "Mark this unwanted bulk or marketing message as spam.", "VERIMAIL_ACTION_SPAM", emailCtx, result)
    );
    const phishBtn = el("button", "vm-act-btn vm-act-red", "Report Phishing");
    phishBtn.addEventListener("click", () =>
      renderActionConfirm("report_phishing", "Report Phishing", "Report suspected phishing or fraudulent impersonation.", "VERIMAIL_ACTION_PHISHING", emailCtx, result)
    );
    r2.appendChild(spamBtn);
    r2.appendChild(phishBtn);
    actCard.appendChild(r2);

    const blockBtn = el("button", "vm-act-btn vm-act-full vm-act-red", "⊘ Block Sender");
    blockBtn.addEventListener("click", () =>
      renderActionConfirm("block_sender", "Block Sender", "Block future emails from this sender address.", "VERIMAIL_ACTION_BLOCK", emailCtx, result)
    );
    actCard.appendChild(blockBtn);
    body.appendChild(actCard);
  }

  function startScan() {
    if (isScanning || document.getElementById(OVERLAY_ID)) return;
    const emailCtx = extractOpenedEmail();
    if (!emailCtx || !emailCtx.from_address) {
      renderError("Open a Gmail message first so VeriMail can inspect it.");
      return;
    }
    isScanning = true;
    activeScanKey = emailCtx.idempotency_key;
    const generation = ++scanGeneration;
    updateWorkspaceStatus("SCANNING SELECTED EMAIL", null);
    const hud = showScanningOverlay(() => {
      if (generation !== scanGeneration) return;
      const scanKey = activeScanKey;
      activeScanKey = null;
      isScanning = false;
      hud.remove();
      updateWorkspaceStatus("SCAN CANCELED", null);
      chrome.runtime.sendMessage({ type: "VERIMAIL_CANCEL_SCAN", scanKey }, () => {
        void chrome.runtime.lastError;
      });
    });
    currentScanHud = hud;
    chrome.runtime.sendMessage({ type: "VERIMAIL_SCAN_EMAIL", payload: emailCtx }, (response) => {
      if (generation !== scanGeneration) return;
      isScanning = false;
      activeScanKey = null;
      currentScanHud = null;
      if (chrome.runtime.lastError) {
        const errorMessage = chrome.runtime.lastError.message || "Extension error.";
        hud.fail(() => renderError(errorMessage));
        return;
      }
      if (!response || !response.ok) {
        const errorMessage = (response && response.error) || "Scan failed.";
        hud.fail(() => renderError(errorMessage));
        return;
      }
      hud.update({ status: "completed", progress_percent: 100 });
      hud.complete(() => renderResult(response.data, emailCtx));
    });
  }

  function injectWorkspace() {
    const subjectHeading = document.querySelector("h2.hP");
    const existing = document.getElementById(WORKSPACE_ID);
    if (!subjectHeading) {
      if (existing) existing.remove();
      return;
    }
    if (existing) {
      const route = location.hash || "";
      if (existing.dataset.route !== route) {
        existing.dataset.route = route;
        if (isScanning && activeScanKey) {
          chrome.runtime.sendMessage({ type: "VERIMAIL_CANCEL_SCAN", scanKey: activeScanKey }, () => {
            void chrome.runtime.lastError;
          });
          scanGeneration += 1;
          isScanning = false;
          activeScanKey = null;
          if (currentScanHud) currentScanHud.remove();
          currentScanHud = null;
        }
        removeDrawer();
        updateWorkspaceStatus("READY TO SCAN SELECTED EMAIL", null);
      }
      return;
    }

    const workspace = el("section", "vm-workspace");
    workspace.id = WORKSPACE_ID;
    workspace.dataset.route = location.hash || "";
    workspace.setAttribute("aria-label", "Gmail Threat Workspace");
    const brand = el("div", "vm-workspace-brand");
    const shield = el("div", "vm-workspace-shield");
    shield.appendChild(createShieldSvg(22, "#00e6a0", "#101817"));
    brand.appendChild(shield);
    const title = el("div", "vm-workspace-title-wrap");
    title.appendChild(el("div", "vm-workspace-title", "GMAIL THREAT WORKSPACE"));
    title.appendChild(el("div", "vm-workspace-meta", "ACTIVE EXTENSION HOOK · MUTATION OBSERVER READY"));
    brand.appendChild(title);

    const tabs = el("div", "vm-workspace-tabs");
    [["suspicious", "Suspicious"], ["phishing", "Phishing"], ["legitimate", "Legitimate"]].forEach(([key, label]) => {
      const tab = el("div", "vm-workspace-tab");
      tab.setAttribute("data-vm-category", key);
      tab.setAttribute("aria-pressed", "false");
      tab.appendChild(el("span", "vm-workspace-tab-label", label));
      tab.appendChild(el("span", "vm-workspace-count", "—"));
      tabs.appendChild(tab);
    });

    const scanButton = el("button", BUTTON_CLASS);
    scanButton.type = "button";
    scanButton.appendChild(createShieldSvg(15, "#080d0d", "none"));
    scanButton.appendChild(document.createTextNode("Scan with VeriMail"));
    scanButton.addEventListener("click", (evt) => {
      evt.stopPropagation();
      startScan();
    });
    workspace.appendChild(brand);
    workspace.appendChild(tabs);
    workspace.appendChild(scanButton);
    workspace.appendChild(el("div", "vm-workspace-note", "Only the email you explicitly scan is analysed. Counts show this selected email only."));
    document.body.appendChild(workspace);
  }

  function updateScanProgress(message) {
    if (!isScanning || !currentScanHud || message.scanKey !== activeScanKey) return;
    currentScanHud.update(message.status);
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message && message.type === "VERIMAIL_SCAN_PROGRESS") {
      updateScanProgress(message);
      sendResponse({ ok: true });
      return false;
    }
    if (message && message.type === "VERIMAIL_TRIGGER_SCAN_FROM_POPUP") {
      startScan();
      sendResponse({ ok: true });
    }
  });

  let debounceTimer = null;
  const observer = new MutationObserver(() => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(injectWorkspace, 250);
  });
  observer.observe(document.body, { childList: true, subtree: true });
  injectWorkspace();
})();
