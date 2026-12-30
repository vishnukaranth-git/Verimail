# VeriMail Privacy Policy (Draft)

*Last updated: 2026-12-31. Review with legal counsel and host at a public HTTPS URL before submitting to the Chrome Web Store.*

## What VeriMail Accesses
VeriMail only accesses the **currently opened Gmail message** when you explicitly click **Scan with VeriMail**:
- Sender name and email address
- Subject line
- Visible email body text and HTML links
- Visible attachment filenames

VeriMail **never** scans your full mailbox automatically, never reads unrelated tabs or browsing history, and never modifies, deletes, replies to, or forwards emails.

## How Data Is Processed
- Message fields are sent over HTTPS to the VeriMail API solely to generate your risk assessment (AI classification, domain/company verification, URL inspection, and subject–content mismatch detection).
- Scan results are temporarily stored in backend memory/database so you can retrieve or refresh your scan.
- **Full email bodies are not stored in the shared scam intelligence registry.**
- If you explicitly choose to **Report** a suspicious email, only the selected identifier (domain/email), category, and your brief reason summary are submitted with your consent (`consent_given=true`). Reporter identifiers are hashed with HMAC-SHA256.

## Third Parties
VeriMail does not sell user data or send email contents to advertising networks. Optional URL reputation providers (e.g., VirusTotal, Google Safe Browsing) are only queried if enabled by the server operator and never receive your full email content.

## User Control & Deletion
- All scanning, reporting, and blocking actions require explicit user clicks.
- Users may request deletion of their account-linked data via `DELETE /api/v1/account/data`.

## Contact
Replace with your public support email before publishing: `support@your-verimail-domain.example`
