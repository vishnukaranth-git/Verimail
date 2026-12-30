/**
 * VeriMail — Verify Before You Trust
 * Google Workspace Add-on (Gmail Sidebar)
 *
 * Security & privacy rules:
 * - Requests only minimum readonly current-message scope.
 * - Uses Apps Script PropertiesService for backend URL configuration.
 * - Never logs or exposes OAuth access tokens, identity tokens, or API secrets.
 * - Never deletes, replies to, forwards, or modifies emails.
 * - Requires explicit user confirmation before fallback external submission or scam reporting.
 */

// ---------------------------------------------------------------------------
// Configuration & API Helpers
// ---------------------------------------------------------------------------

var DEFAULT_REQUEST_TIMEOUT_NOTE = 'The VeriMail backend did not respond in time. Please retry.';
var MAX_EVIDENCE_ITEMS = 6;
var MAX_BODY_CHARS = 50000;

function getConfig() {
  var props = PropertiesService.getScriptProperties();
  var apiBase = (props.getProperty('VERIMAIL_API_BASE') || '').replace(/\/+$/, '');
  var logoUrl = props.getProperty('VERIMAIL_LOGO_URL') || '';
  return {
    apiBase: apiBase,
    logoUrl: logoUrl
  };
}

function getUserProps() {
  return PropertiesService.getUserProperties();
}

function getSavedScanId(messageId) {
  if (!messageId) return '';
  return getUserProps().getProperty('scan_id_' + messageId) || '';
}

function saveScanId(messageId, scanId) {
  if (messageId && scanId) {
    getUserProps().setProperty('scan_id_' + messageId, scanId);
  }
}

function isAlreadyReported(messageId, indicatorValue) {
  var key = 'reported_' + messageId + '_' + String(indicatorValue || '').toLowerCase();
  return getUserProps().getProperty(key) === '1';
}

function markReported(messageId, indicatorValue) {
  var key = 'reported_' + messageId + '_' + String(indicatorValue || '').toLowerCase();
  getUserProps().setProperty(key, '1');
}

function extractDomain(emailOrSender) {
  var raw = String(emailOrSender || '').trim();
  var match = raw.match(/<([^>]+)>/);
  var addr = match ? match[1] : raw;
  var parts = addr.split('@');
  if (parts.length < 2) return '';
  return parts[parts.length - 1].trim().toLowerCase();
}

function extractCleanEmail(emailOrSender) {
  var raw = String(emailOrSender || '').trim();
  var match = raw.match(/<([^>]+)>/);
  return (match ? match[1] : raw).trim().toLowerCase();
}

function createHeader(title, subtitle) {
  var header = CardService.newCardHeader().setTitle(title);
  if (subtitle) header.setSubtitle(subtitle);
  var cfg = getConfig();
  if (cfg.logoUrl && cfg.logoUrl.indexOf('https://') === 0) {
    header.setImageUrl(cfg.logoUrl).setImageStyle(CardService.ImageStyle.SQUARE);
  }
  return header;
}

function callVerimailApi(method, path, payload, includeIdentityAuth) {
  var cfg = getConfig();
  if (!cfg.apiBase || cfg.apiBase.indexOf('https://') !== 0) {
    return {
      ok: false,
      status: 0,
      error: 'VERIMAIL_API_BASE is not configured with an HTTPS URL in Apps Script Properties.'
    };
  }

  var headers = { Accept: 'application/json' };
  if (includeIdentityAuth) {
    try {
      var idToken = ScriptApp.getIdentityToken();
      if (idToken) {
        headers.Authorization = 'Bearer ' + idToken;
      }
    } catch (tokenErr) {
      // Do not log token errors that could contain sensitive context
    }
  }

  var options = {
    method: method,
    headers: headers,
    muteHttpExceptions: true
  };
  if (payload !== null && payload !== undefined) {
    options.contentType = 'application/json';
    options.payload = JSON.stringify(payload);
  }

  var response;
  try {
    response = UrlFetchApp.fetch(cfg.apiBase + path, options);
  } catch (networkErr) {
    return {
      ok: false,
      status: 0,
      error: DEFAULT_REQUEST_TIMEOUT_NOTE
    };
  }

  var statusCode = response.getResponseCode();
  var rawText = response.getContentText() || '';
  var parsed = null;
  if (rawText) {
    try {
      parsed = JSON.parse(rawText);
    } catch (jsonErr) {
      return {
        ok: false,
        status: statusCode,
        error: 'The VeriMail backend returned an invalid JSON response (HTTP ' + statusCode + ').'
      };
    }
  }

  if (statusCode >= 200 && statusCode < 300) {
    return { ok: true, status: statusCode, data: parsed };
  }

  var detail = (parsed && (parsed.detail || (parsed.error && parsed.error.message))) || ('HTTP ' + statusCode);
  return { ok: false, status: statusCode, error: formatApiError(statusCode, detail), data: parsed };
}

function formatApiError(statusCode, detail) {
  if (statusCode === 401) return 'Authentication failed or expired. Please reconnect your Gmail account.';
  if (statusCode === 403) return 'Access denied. You are not authorised for this action.';
  if (statusCode === 404) return 'Requested email or scan record was not found.';
  if (statusCode === 409) return 'A duplicate report for this identifier was already submitted.';
  if (statusCode === 413) return 'The email or attachment exceeds the maximum scan size limit.';
  if (statusCode === 422) return 'Invalid request data: ' + detail;
  if (statusCode === 429) return 'Too many requests. Please wait a moment and try again.';
  if (statusCode >= 500) return 'VeriMail backend encountered a server error. Please retry shortly.';
  return String(detail);
}

// ---------------------------------------------------------------------------
// Authorised Gmail Message Retrieval (Contextual Access Only)
// ---------------------------------------------------------------------------

function readCurrentMessageContext(e) {
  if (!e || !e.gmail || !e.gmail.messageId) {
    return null;
  }
  if (e.gmail.accessToken) {
    // Official Apps Script contextual access method; token is never logged or sent outbound
    GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
  }
  var message = GmailApp.getMessageById(e.gmail.messageId);
  if (!message) return null;

  var attachments = [];
  try {
    var rawAtts = message.getAttachments() || [];
    for (var i = 0; i < rawAtts.length; i++) {
      attachments.push(rawAtts[i].getName());
    }
  } catch (attErr) {
    attachments = [];
  }

  return {
    messageId: e.gmail.messageId,
    from: message.getFrom() || '',
    replyTo: message.getReplyTo() || '',
    subject: message.getSubject() || '(No subject)',
    plainBody: (message.getPlainBody() || '').slice(0, MAX_BODY_CHARS),
    htmlBody: (message.getBody() || '').slice(0, MAX_BODY_CHARS),
    attachmentNames: attachments
  };
}

// ---------------------------------------------------------------------------
// Triggers: Homepage & Contextual Email Card
// ---------------------------------------------------------------------------

function buildHomepageCard() {
  var cfg = getConfig();
  var introSection = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph().setText(
        'Open any email in Gmail to inspect it for recruitment scams, phishing links, lookalike domains, and suspicious payment requests.'
      )
    )
    .addWidget(
      CardService.newKeyValue()
        .setTopLabel('Backend Status')
        .setContent(cfg.apiBase && cfg.apiBase.indexOf('https://') === 0 ? 'Configured (HTTPS)' : 'Not configured')
        .setBottomLabel('Set VERIMAIL_API_BASE in Apps Script Properties')
    );

  var lookupSection = CardService.newCardSection()
    .setHeader('Open Previous Scan')
    .addWidget(
      CardService.newTextInput()
        .setFieldName('scan_id')
        .setTitle('Scan ID')
        .setHint('Paste a scan ID to retrieve its result')
    )
    .addWidget(
      CardService.newTextButton()
        .setText('Load Scan Result')
        .setOnClickAction(CardService.newAction().setFunctionName('onLookupScanById'))
    );

  return CardService.newCardBuilder()
    .setHeader(createHeader('VeriMail', 'Verify Before You Trust'))
    .addSection(introSection)
    .addSection(lookupSection)
    .build();
}

function buildEmailContextCard(e) {
  var messageId = (e && e.gmail && e.gmail.messageId) ? e.gmail.messageId : '';
  if (!messageId) {
    return buildErrorCard('No Gmail message is currently selected.', '', '');
  }

  var ctx = null;
  try {
    ctx = readCurrentMessageContext(e);
  } catch (err) {
    // Proceed with messageId only if contextual read fails
  }

  var senderText = ctx ? ctx.from : 'Unavailable';
  var subjectText = ctx ? ctx.subject : 'Selected message';
  var savedScanId = getSavedScanId(messageId);

  var infoSection = CardService.newCardSection()
    .addWidget(CardService.newKeyValue().setTopLabel('From').setContent(senderText))
    .addWidget(CardService.newKeyValue().setTopLabel('Subject').setContent(subjectText));

  if (ctx && ctx.attachmentNames && ctx.attachmentNames.length > 0) {
    infoSection.addWidget(
      CardService.newKeyValue()
        .setTopLabel('Attachments (' + ctx.attachmentNames.length + ')')
        .setContent(ctx.attachmentNames.join(', '))
    );
  }

  var scanAction = CardService.newAction()
    .setFunctionName('onStartScan')
    .setParameters({
      messageId: messageId,
      sender: ctx ? ctx.from : '',
      attachmentNames: ctx ? ctx.attachmentNames.join('|') : ''
    });

  var actionSection = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph().setText(
        'VeriMail only inspects this message when you click Scan. It never deletes, replies to, forwards, or modifies emails.'
      )
    )
    .addWidget(
      CardService.newTextButton()
        .setText('Scan This Email')
        .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
        .setOnClickAction(scanAction)
    );

  if (savedScanId) {
    actionSection.addWidget(
      CardService.newTextButton()
        .setText('View Last Scan')
        .setOnClickAction(
          CardService.newAction()
            .setFunctionName('onRefreshScan')
            .setParameters({
              messageId: messageId,
              scanId: savedScanId,
              sender: ctx ? ctx.from : '',
              attachmentNames: ctx ? ctx.attachmentNames.join('|') : ''
            })
        )
    );
  }

  return CardService.newCardBuilder()
    .setHeader(createHeader('VeriMail', 'Verify Before You Trust'))
    .addSection(infoSection)
    .addSection(actionSection)
    .build();
}

// ---------------------------------------------------------------------------
// Scanning Flow (Sync Primary + Explicit Consent Fallback + Async Polling)
// ---------------------------------------------------------------------------

function onStartScan(e) {
  var params = (e && e.parameters) || {};
  var messageId = params.messageId || '';
  var sender = params.sender || '';
  var attachmentNames = params.attachmentNames || '';

  if (!messageId) {
    return buildErrorCard('No Gmail message is currently selected.', '', '');
  }

  // Show backend-driven scan via POST /api/v1/gmail/messages/scan
  var res = callVerimailApi('post', '/gmail/messages/scan', { message_id: messageId }, true);

  if (res.ok && res.data) {
    saveScanId(messageId, res.data.scan_id);
    return buildResultCard(messageId, sender, attachmentNames, res.data);
  }

  // If backend Gmail OAuth connection is unavailable, offer explicit user-consent fallback
  if (res.status === 401 || res.status === 403 || res.status === 404) {
    return buildFallbackConsentCard(messageId, sender, attachmentNames, res.error);
  }

  return buildErrorCard(res.error, messageId, getSavedScanId(messageId), sender, attachmentNames);
}

function buildFallbackConsentCard(messageId, sender, attachmentNames, reason) {
  var section = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph().setText(
        'Backend Gmail retrieval is not available (' + reason + ').'
      )
    )
    .addWidget(
      CardService.newTextParagraph().setText(
        'If you consent, VeriMail can read the selected message using this add-on\'s authorised readonly access and send sender, subject, and body to POST /api/v1/scan for analysis. OAuth tokens are never transmitted.'
      )
    )
    .addWidget(
      CardService.newButtonSet()
        .addButton(
          CardService.newTextButton()
            .setText('Consent & Scan Email')
            .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
            .setOnClickAction(
              CardService.newAction()
                .setFunctionName('onFallbackAsyncScan')
                .setParameters({ messageId: messageId, sender: sender, attachmentNames: attachmentNames })
            )
        )
        .addButton(
          CardService.newTextButton()
            .setText('Cancel')
            .setOnClickAction(CardService.newAction().setFunctionName('buildHomepageCard'))
        )
    );

  return CardService.newCardBuilder()
    .setHeader(createHeader('Authorise Scan', 'User consent required'))
    .addSection(section)
    .build();
}

function onFallbackAsyncScan(e) {
  var params = (e && e.parameters) || {};
  var messageId = params.messageId || '';
  var ctx;
  try {
    ctx = readCurrentMessageContext(e);
  } catch (err) {
    return buildErrorCard('Unable to read the selected message with Gmail Add-on access.', messageId, '', params.sender || '', params.attachmentNames || '');
  }
  if (!ctx || !ctx.from) {
    return buildErrorCard('Selected message is missing sender details.', messageId, '', '', '');
  }

  var scanPayload = {
    message_id: ctx.messageId,
    idempotency_key: 'gmail-addon-' + ctx.messageId,
    from_address: ctx.from,
    reply_to: ctx.replyTo || null,
    subject: ctx.subject,
    body: ctx.plainBody,
    html_body: ctx.htmlBody || null,
    check_dns: false,
    check_rdap: false,
    check_reputation: false
  };

  var asyncResp = callVerimailApi('post', '/scan/async', scanPayload, true);
  if (!asyncResp.ok || !asyncResp.data || !asyncResp.data.scan_id) {
    return buildErrorCard(asyncResp.error || 'Could not start email scan.', messageId, '', ctx.from, ctx.attachmentNames.join('|'));
  }

  var scanId = asyncResp.data.scan_id;
  saveScanId(messageId, scanId);

  if (asyncResp.data.status === 'completed') {
    return loadAndRenderScanResult(messageId, scanId, ctx.from, ctx.attachmentNames.join('|'));
  }

  // Genuine progress card backed by GET /api/v1/scan/{scan_id}/status
  return buildProgressCard(messageId, scanId, ctx.from, ctx.attachmentNames.join('|'), asyncResp.data);
}

function buildProgressCard(messageId, scanId, sender, attachmentNames, statusObj) {
  var pct = (statusObj && statusObj.progress_percent !== undefined) ? statusObj.progress_percent : 10;
  var stage = (statusObj && statusObj.current_stage) ? statusObj.current_stage : 'queued';
  var section = CardService.newCardSection()
    .addWidget(CardService.newKeyValue().setTopLabel('Scan Status').setContent(String(statusObj.status || 'queued').toUpperCase()))
    .addWidget(CardService.newKeyValue().setTopLabel('Progress').setContent(pct + '% (' + stage + ')'))
    .addWidget(
      CardService.newTextButton()
        .setText('Check Scan Status')
        .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
        .setOnClickAction(
          CardService.newAction()
            .setFunctionName('onPollAsyncStatus')
            .setParameters({ messageId: messageId, scanId: scanId, sender: sender, attachmentNames: attachmentNames })
        )
    );

  return CardService.newCardBuilder()
    .setHeader(createHeader('Scanning Email...', 'Scan ID: ' + scanId.slice(0, 12)))
    .addSection(section)
    .build();
}

function onPollAsyncStatus(e) {
  var p = (e && e.parameters) || {};
  var res = callVerimailApi('get', '/scan/' + encodeURIComponent(p.scanId || ''), null, true);
  if (res.ok && res.data && res.data.risk_category) {
    return buildResultCard(p.messageId, p.sender, p.attachmentNames, res.data);
  }
  var st = callVerimailApi('get', '/scan/' + encodeURIComponent(p.scanId || '') + '/status', null, true);
  if (!st.ok || !st.data) {
    return buildErrorCard(st.error || 'Failed to check scan status.', p.messageId, p.scanId, p.sender, p.attachmentNames);
  }
  if (st.data.status === 'failed') {
    return buildErrorCard(st.data.error || 'Background scan failed.', p.messageId, p.scanId, p.sender, p.attachmentNames);
  }
  if (st.data.status === 'completed') {
    return loadAndRenderScanResult(p.messageId, p.scanId, p.sender, p.attachmentNames);
  }
  return buildProgressCard(p.messageId, p.scanId, p.sender, p.attachmentNames, st.data);
}

function onRefreshScan(e) {
  var p = (e && e.parameters) || {};
  return loadAndRenderScanResult(p.messageId || '', p.scanId || '', p.sender || '', p.attachmentNames || '');
}

function onLookupScanById(e) {
  var scanId = (e && e.formInput && e.formInput.scan_id) ? String(e.formInput.scan_id).trim() : '';
  if (!scanId) {
    return buildErrorCard('Please enter a valid scan ID.', '', '');
  }
  return loadAndRenderScanResult('', scanId, '', '');
}

function loadAndRenderScanResult(messageId, scanId, sender, attachmentNames) {
  if (!scanId) {
    return buildErrorCard('No scan ID provided.', messageId, '', sender, attachmentNames);
  }
  var res = callVerimailApi('get', '/scan/' + encodeURIComponent(scanId), null, true);
  if (!res.ok || !res.data) {
    return buildErrorCard(res.error || 'Scan result could not be retrieved.', messageId, scanId, sender, attachmentNames);
  }
  return buildResultCard(messageId, sender, attachmentNames, res.data);
}

// ---------------------------------------------------------------------------
// Result Card (Strictly Uses Real Backend Schema Fields)
// ---------------------------------------------------------------------------

function buildResultCard(messageId, sender, attachmentNames, result) {
  var category = result.risk_category || 'LOW RISK';
  var score = result.risk_score !== undefined ? result.risk_score : 'N/A';
  var evidence = result.important_evidence || [];
  var urlFindings = result.url_findings || [];
  var attFindings = result.attachment_findings || [];
  var phrases = result.suspicious_phrases || [];
  var senderEmail = extractCleanEmail(sender);
  var senderDomain = extractDomain(sender);

  var card = CardService.newCardBuilder()
    .setHeader(createHeader('Result: ' + category, 'Risk Score: ' + score + ' / 100'));

  // 1. Overall assessment
  var overallSection = CardService.newCardSection()
    .setHeader('Overall Assessment')
    .addWidget(CardService.newKeyValue().setTopLabel('Risk Category').setContent(category))
    .addWidget(CardService.newKeyValue().setTopLabel('Risk Score').setContent(score + ' / 100'))
    .addWidget(
      CardService.newKeyValue()
        .setTopLabel('Confidence (evidence coverage)')
        .setContent(result.confidence_score !== undefined ? String(result.confidence_score) : 'N/A')
    )
    .addWidget(
      CardService.newTextParagraph().setText(result.recommended_action || 'Verify sender details independently.')
    );
  card.addSection(overallSection);

  // 2. Sender verification
  var senderSection = CardService.newCardSection()
    .setHeader('Sender Verification')
    .addWidget(CardService.newKeyValue().setTopLabel('Sender Email').setContent(senderEmail || 'Unavailable'))
    .addWidget(CardService.newKeyValue().setTopLabel('Sender Domain').setContent(senderDomain || 'Unavailable'))
    .addWidget(
      CardService.newKeyValue()
        .setTopLabel('Status')
        .setContent(result.sender_verification_status || 'Unavailable')
    );
  card.addSection(senderSection);

  // 3. Company verification
  var companyFindings = evidence.filter(function (f) { return f.category === 'company_impersonation'; });
  var companySection = CardService.newCardSection()
    .setHeader('Company Verification')
    .addWidget(
      CardService.newKeyValue()
        .setTopLabel('Domain Status')
        .setContent(result.domain_verification_status || 'unknown')
    );
  if (companyFindings.length > 0) {
    companyFindings.slice(0, 2).forEach(function (cf) {
      companySection.addWidget(
        CardService.newKeyValue()
          .setTopLabel(String(cf.severity || 'info').toUpperCase())
          .setContent(cf.what_detected)
          .setBottomLabel(cf.why_it_matters)
      );
    });
  }
  card.addSection(companySection);

  // 4. Email authentication (SPF / DKIM / DMARC)
  var authFindings = evidence.filter(function (f) { return f.category === 'email_auth'; });
  var authSection = CardService.newCardSection().setHeader('Email Authentication (SPF / DKIM / DMARC)');
  if (authFindings.length === 0) {
    authSection.addWidget(
      CardService.newTextParagraph().setText('Status: ' + (result.sender_verification_status || 'No authentication issues reported.'))
    );
  } else {
    authFindings.slice(0, 4).forEach(function (af) {
      authSection.addWidget(
        CardService.newKeyValue()
          .setTopLabel(String(af.code || 'auth').toUpperCase())
          .setContent(af.what_detected)
          .setBottomLabel(af.why_it_matters)
      );
    });
  }
  card.addSection(authSection);

  // 5. Suspicious phrases
  if (phrases.length > 0) {
    var phraseSection = CardService.newCardSection().setHeader('Suspicious Phrases (' + phrases.length + ')');
    phrases.slice(0, 6).forEach(function (p) {
      phraseSection.addWidget(CardService.newTextParagraph().setText('• ' + p));
    });
    card.addSection(phraseSection);
  }

  // 6. Domain & URL security
  var domainFindings = evidence.filter(function (f) {
    return f.category === 'domain_intelligence' || f.category === 'sender_domain' || f.category === 'domain_age';
  });
  var secSection = CardService.newCardSection().setHeader('Domain & URL Security');
  if (domainFindings.length === 0 && urlFindings.length === 0) {
    secSection.addWidget(CardService.newTextParagraph().setText('No domain or URL risk indicators were returned.'));
  } else {
    domainFindings.slice(0, 3).forEach(function (df) {
      secSection.addWidget(
        CardService.newKeyValue().setTopLabel('DOMAIN').setContent(df.what_detected).setBottomLabel(df.why_it_matters)
      );
    });
    urlFindings.slice(0, 3).forEach(function (uf) {
      secSection.addWidget(
        CardService.newKeyValue().setTopLabel('URL').setContent(uf.what_detected).setBottomLabel(uf.why_it_matters)
      );
    });
  }
  card.addSection(secSection);

  // 7. Attachment security
  var attList = attachmentNames ? attachmentNames.split('|').filter(Boolean) : [];
  var attSection = CardService.newCardSection().setHeader('Attachment Security');
  if (attList.length > 0) {
    attSection.addWidget(CardService.newKeyValue().setTopLabel('Attachments').setContent(attList.join(', ')));
  }
  if (attFindings.length === 0) {
    attSection.addWidget(CardService.newTextParagraph().setText('No suspicious attachment findings returned.'));
  } else {
    attFindings.slice(0, 3).forEach(function (af) {
      attSection.addWidget(
        CardService.newKeyValue().setTopLabel(String(af.severity || 'medium').toUpperCase()).setContent(af.what_detected).setBottomLabel(af.why_it_matters)
      );
    });
  }
  card.addSection(attSection);

  // 8. Important evidence (up to 6)
  var evSection = CardService.newCardSection().setHeader('Key Evidence (' + Math.min(evidence.length, MAX_EVIDENCE_ITEMS) + ')');
  if (evidence.length === 0) {
    evSection.addWidget(
      CardService.newTextParagraph().setText('No strong indicators found. A LOW RISK result is not proof of legitimacy.')
    );
  } else {
    evidence.slice(0, MAX_EVIDENCE_ITEMS).forEach(function (item) {
      evSection.addWidget(
        CardService.newKeyValue()
          .setTopLabel(String(item.severity || 'info').toUpperCase())
          .setContent(item.what_detected)
          .setBottomLabel(item.why_it_matters)
      );
    });
  }
  card.addSection(evSection);

  // 9. Actions
  var actionsSection = CardService.newCardSection().addWidget(
    CardService.newButtonSet()
      .addButton(
        CardService.newTextButton()
          .setText('Rescan')
          .setOnClickAction(
            CardService.newAction()
              .setFunctionName('onStartScan')
              .setParameters({ messageId: messageId || '', sender: sender || '', attachmentNames: attachmentNames || '' })
          )
      )
      .addButton(
        CardService.newTextButton()
          .setText('Refresh')
          .setOnClickAction(
            CardService.newAction()
              .setFunctionName('onRefreshScan')
              .setParameters({
                messageId: messageId || '',
                scanId: result.scan_id || '',
                sender: sender || '',
                attachmentNames: attachmentNames || ''
              })
          )
      )
      .addButton(
        CardService.newTextButton()
          .setText('Report Suspicious')
          .setOnClickAction(
            CardService.newAction()
              .setFunctionName('onOpenReportConfirm')
              .setParameters({
                messageId: messageId || '',
                senderEmail: senderEmail || '',
                senderDomain: senderDomain || '',
                riskCategory: category,
                scanId: result.scan_id || ''
              })
          )
      )
  );
  card.addSection(actionsSection);
  return card.build();
}

// ---------------------------------------------------------------------------
// Explicit Report Suspicious Workflow (POST /api/v1/reports)
// ---------------------------------------------------------------------------

function onOpenReportConfirm(e) {
  var p = (e && e.parameters) || {};
  var targetValue = p.senderDomain || p.senderEmail || '';
  var indicatorType = p.senderDomain ? 'domain' : 'email';

  if (!targetValue) {
    return buildErrorCard('No sender email or domain is available to report.', p.messageId || '', p.scanId || '');
  }
  if (isAlreadyReported(p.messageId || '', targetValue)) {
    return CardService.newCardBuilder()
      .setHeader(createHeader('Already Reported', targetValue))
      .addSection(
        CardService.newCardSection().addWidget(
          CardService.newTextParagraph().setText('You have already submitted a report for this identifier.')
        )
      )
      .build();
  }

  var info = CardService.newCardSection()
    .addWidget(
      CardService.newTextParagraph().setText(
        'Only the structured identifier below and your brief summary will be submitted to POST /api/v1/reports. Complete email contents are never shared.'
      )
    )
    .addWidget(CardService.newKeyValue().setTopLabel('Indicator Type').setContent(indicatorType))
    .addWidget(CardService.newKeyValue().setTopLabel('Indicator Value').setContent(targetValue))
    .addWidget(
      CardService.newTextInput()
        .setFieldName('reason_summary')
        .setTitle('Brief reason (required)')
        .setValue('Reported from Gmail add-on (' + (p.riskCategory || 'suspicious') + ')')
    )
    .addWidget(
      CardService.newButtonSet()
        .addButton(
          CardService.newTextButton()
            .setText('Confirm & Submit Report')
            .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
            .setOnClickAction(
              CardService.newAction()
                .setFunctionName('onConfirmSubmitReport')
                .setParameters({
                  messageId: p.messageId || '',
                  scanId: p.scanId || '',
                  indicatorType: indicatorType,
                  targetValue: targetValue
                })
            )
        )
        .addButton(
          CardService.newTextButton()
            .setText('Cancel')
            .setOnClickAction(
              CardService.newAction()
                .setFunctionName('onRefreshScan')
                .setParameters({ messageId: p.messageId || '', scanId: p.scanId || '' })
            )
        )
    );

  return CardService.newCardBuilder()
    .setHeader(createHeader('Confirm Report', 'Explicit consent required'))
    .addSection(info)
    .build();
}

function onConfirmSubmitReport(e) {
  var p = (e && e.parameters) || {};
  var targetValue = p.targetValue || '';
  var messageId = p.messageId || '';
  var reason = (e && e.formInput && e.formInput.reason_summary)
    ? String(e.formInput.reason_summary).trim().slice(0, 500)
    : 'Reported from Gmail add-on';

  if (isAlreadyReported(messageId, targetValue)) {
    return buildErrorCard('Duplicate submission prevented: you already reported this identifier.', messageId, p.scanId || '');
  }

  var reportPayload = {
    indicator_type: p.indicatorType || 'domain',
    value: targetValue,
    category: 'phishing',
    reason_summary: reason.length >= 5 ? reason : 'Suspicious email reported',
    consent_given: true,
    submission_channel: 'gmail_addon'
  };

  var res = callVerimailApi('post', '/reports', reportPayload, true);
  if (!res.ok || !res.data) {
    return buildErrorCard(res.error || 'Report submission failed.', messageId, p.scanId || '');
  }

  markReported(messageId, targetValue);
  var d = res.data;
  var section = CardService.newCardSection()
    .addWidget(CardService.newKeyValue().setTopLabel('Report ID').setContent(d.report_id || 'N/A'))
    .addWidget(CardService.newKeyValue().setTopLabel('Report Status').setContent(d.report_status || 'pending'))
    .addWidget(CardService.newKeyValue().setTopLabel('Verification Status').setContent(d.verification_status || 'unverified'))
    .addWidget(CardService.newKeyValue().setTopLabel('Total Reports').setContent(String(d.report_count || 1)))
    .addWidget(CardService.newTextParagraph().setText(d.message || 'Report submitted for review.'));

  return CardService.newCardBuilder()
    .setHeader(createHeader('Report Submitted', targetValue))
    .addSection(section)
    .build();
}

// ---------------------------------------------------------------------------
// Error Card with Retry Action
// ---------------------------------------------------------------------------

function buildErrorCard(message, messageId, scanId, sender, attachmentNames) {
  var section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText(String(message || 'An unexpected error occurred.')));

  var buttons = CardService.newButtonSet();
  if (messageId) {
    buttons.addButton(
      CardService.newTextButton()
        .setText('Retry Scan')
        .setOnClickAction(
          CardService.newAction()
            .setFunctionName('onStartScan')
            .setParameters({ messageId: messageId, sender: sender || '', attachmentNames: attachmentNames || '' })
        )
    );
  }
  if (scanId) {
    buttons.addButton(
      CardService.newTextButton()
        .setText('Load Last Scan')
        .setOnClickAction(
          CardService.newAction()
            .setFunctionName('onRefreshScan')
            .setParameters({ messageId: messageId || '', scanId: scanId, sender: sender || '', attachmentNames: attachmentNames || '' })
        )
    );
  }
  buttons.addButton(
    CardService.newTextButton()
      .setText('Home')
      .setOnClickAction(CardService.newAction().setFunctionName('buildHomepageCard'))
  );
  section.addWidget(buttons);

  return CardService.newCardBuilder()
    .setHeader(createHeader('VeriMail Error', 'Action could not be completed'))
    .addSection(section)
    .build();
}
