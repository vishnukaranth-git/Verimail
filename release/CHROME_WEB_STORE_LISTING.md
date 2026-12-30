# VeriMail — Chrome Web Store Listing & Checklist

## Extension Name
`VeriMail — Verify Before You Trust`

## Short Description (≤ 132 chars)
Scan opened Gmail messages for fake job offers, phishing links, lookalike domains, and misleading promotions before you trust them.

## Full Description
**VeriMail — Verify Before You Trust** adds instant, on-demand cybersecurity protection directly inside Gmail.

Open any email and click **Scan with VeriMail** to check for:
- Fake job and internship offers requesting registration, training, or security deposit fees
- Company & academic institution impersonation and lookalike domains
- Phishing links, shortened URLs, and deceptive anchor text
- Misleading subject lines (e.g., "Application approved" hiding a course advertisement)
- Repetitive promotional/recruitment blast patterns
- Plain-language explanations of every risk signal — no confusing jargon

**Privacy-first by design:**
- Only analyses the email currently open when you explicitly click Scan
- Never scans your entire mailbox automatically
- Never modifies, deletes, replies to, or forwards emails
- Requires explicit confirmation before reporting or blocking any sender

## Permission Justification (for Web Store Review)
- `activeTab`: Required solely so the toolbar popup button can trigger a scan on the currently active Gmail tab when the user clicks it.
- Host permission `https://mail.google.com/*`: Required to display the Scan button and results sidebar on opened Gmail messages.
- Host permission `https://api.verimail.app/*`: Required to send the selected message fields over HTTPS to the VeriMail security engine for analysis.

## Testing Checklist Before Submission
- [ ] Replace `https://api.verimail.app` with your real deployed HTTPS backend URL
- [ ] Provide and replace the orange VeriMail logo PNG (`16`, `32`, `48`, `128`)
- [ ] Host `PRIVACY_POLICY.md` at a public HTTPS URL
- [ ] Load `release/verimail-chrome-extension/` unpacked in Chrome and test scanning a benign and suspicious email
- [ ] Confirm popup has no localhost/backend configuration fields
- [ ] Confirm sidebar matches popup theme and shows no errors in DevTools console
- [ ] Rebuild `verimail-chrome-webstore.zip` after updating the API URL & logo
