/* VeriMail Manifest V3 Background Service Worker
 * - Uses one central API base URL (no user-facing URL configuration).
 * - Replace PRODUCTION_API_BASE before building the Chrome Web Store release.
 * - Never logs private email content or exposes backend secrets.
 * - Does not persist complete email bodies.
 */

const API_BASE = "https://verimail-7yod.onrender.com";
const POLL_INTERVAL_MS = 1000;
const MAX_POLL_ATTEMPTS = 3;
const REQUEST_TIMEOUT_MS = 10000;

async function fetchWithTimeout(url, options = {}, timeoutMs = REQUEST_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function buildScanPayload(raw) {
  const fromAddress = String(raw.from_address || "").trim();
  if (!fromAddress || fromAddress.length < 3) {
    throw new Error("Sender email address could not be extracted from the opened message.");
  }
  const urls = Array.isArray(raw.urls)
    ? raw.urls.filter((u) => typeof u === "string" && u.length > 4).slice(0, 100)
    : [];

  return {
    message_id: raw.message_id ? String(raw.message_id).slice(0, 256) : null,
    idempotency_key: raw.idempotency_key ? String(raw.idempotency_key).slice(0, 128) : null,
    from_address: fromAddress.slice(0, 320),
    reply_to: raw.reply_to ? String(raw.reply_to).slice(0, 320) : null,
    subject: raw.subject ? String(raw.subject).slice(0, 500) : null,
    body: String(raw.body || "").slice(0, 100000),
    html_body: raw.html_body ? String(raw.html_body).slice(0, 100000) : null,
    urls,
    check_dns: Boolean(raw.check_dns),
    check_rdap: Boolean(raw.check_rdap),
    check_reputation: Boolean(raw.check_reputation),
  };
}

async function handleSyncScan(payload) {
  const resp = await fetchWithTimeout(`${API_BASE}/api/v1/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const errBody = await resp.json();
      detail = errBody.detail || (errBody.error && errBody.error.message) || detail;
    } catch (_) {}
    throw new Error(`Scan failed: ${detail}`);
  }
  return await resp.json();
}

async function handleScanEmail(rawEmail) {
  const payload = buildScanPayload(rawEmail);

  // Fast path: direct /api/v1/scan (~45ms locally)
  if (!rawEmail || rawEmail.use_async !== true) {
    try {
      const syncData = await handleSyncScan(payload);
      return { ok: true, mode: "sync", data: syncData };
    } catch (syncErr) {
      throw new Error(
        syncErr && syncErr.message
          ? syncErr.message
          : "VeriMail security service is currently unavailable. Please try again later."
      );
    }
  }

  // Optional async path
  const asyncResp = await fetchWithTimeout(`${API_BASE}/api/v1/scan/async`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload),
  });
  if (!asyncResp.ok) {
    throw new Error(`Scan request failed (HTTP ${asyncResp.status}).`);
  }
  const submitData = await asyncResp.json();
  const scanId = submitData.scan_id;

  if (submitData.status === "completed") {
    const resResp = await fetchWithTimeout(`${API_BASE}/api/v1/scan/${encodeURIComponent(scanId)}/result`);
    if (resResp.ok) return { ok: true, mode: "async", data: await resResp.json() };
  }

  for (let i = 0; i < MAX_POLL_ATTEMPTS; i++) {
    await sleep(POLL_INTERVAL_MS);
    const stResp = await fetchWithTimeout(`${API_BASE}/api/v1/scan/${encodeURIComponent(scanId)}/status`);
    if (!stResp.ok) continue;
    const stData = await stResp.json();
    if (stData.status === "completed") {
      const resResp = await fetchWithTimeout(`${API_BASE}/api/v1/scan/${encodeURIComponent(scanId)}/result`);
      if (resResp.ok) return { ok: true, mode: "async", data: await resResp.json() };
      throw new Error("Scan completed, but result retrieval failed.");
    }
    if (stData.status === "failed") {
      throw new Error(stData.error || "Background scan failed.");
    }
  }

  const syncData = await handleSyncScan(payload);
  return { ok: true, mode: "sync_fallback", data: syncData };
}

async function handleReportIndicator(rawReport) {
  if (!rawReport || rawReport.consent_given !== true) {
    throw new Error("Explicit user consent is required to submit a report.");
  }
  const body = {
    indicator_type: String(rawReport.indicator_type || "domain"),
    value: String(rawReport.value || "").trim(),
    category: String(rawReport.category || "phishing"),
    reason_summary: String(rawReport.reason_summary || "Reported from VeriMail Chrome Extension").slice(0, 500),
    consent_given: true,
    submission_channel: "chrome_extension",
  };
  if (!body.value) throw new Error("Missing indicator value to report.");

  const resp = await fetchWithTimeout(`${API_BASE}/api/v1/reports`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  const json = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(json.detail || (json.error && json.error.message) || `HTTP ${resp.status}`);
  }
  return { ok: true, data: json };
}

async function handleGmailAction(actionPath, rawPayload) {
  if (!rawPayload || rawPayload.confirmed !== true) {
    throw new Error("Explicit user confirmation is required before performing this action.");
  }
  const resp = await fetchWithTimeout(`${API_BASE}${actionPath}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      message_id: rawPayload.message_id ? String(rawPayload.message_id).slice(0, 256) : null,
      sender_email: String(rawPayload.sender_email || "").trim().slice(0, 320),
      confirmed: true,
      reason: rawPayload.reason ? String(rawPayload.reason).slice(0, 500) : null,
    }),
  });
  const json = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(json.detail || `HTTP ${resp.status}`);
  return { ok: true, data: json };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: "Unauthorised message sender." });
    return false;
  }
  if (!message || typeof message.type !== "string") {
    sendResponse({ ok: false, error: "Invalid message format." });
    return false;
  }

  (async () => {
    try {
      if (message.type === "VERIMAIL_SCAN_EMAIL") {
        sendResponse(await handleScanEmail(message.payload || {}));
        return;
      }
      if (message.type === "VERIMAIL_REPORT_INDICATOR") {
        sendResponse(await handleReportIndicator(message.payload || {}));
        return;
      }
      if (message.type === "VERIMAIL_ACTION_SPAM") {
        sendResponse(await handleGmailAction("/api/v1/gmail/actions/report-spam", message.payload || {}));
        return;
      }
      if (message.type === "VERIMAIL_ACTION_BLOCK") {
        sendResponse(await handleGmailAction("/api/v1/gmail/actions/block-sender", message.payload || {}));
        return;
      }
      if (message.type === "VERIMAIL_ACTION_PHISHING") {
        sendResponse(await handleGmailAction("/api/v1/gmail/actions/report-phishing", message.payload || {}));
        return;
      }
      sendResponse({ ok: false, error: `Unknown message type: ${message.type}` });
    } catch (err) {
      sendResponse({ ok: false, error: err && err.message ? err.message : "Unexpected extension error." });
    }
  })();

  return true;
});
