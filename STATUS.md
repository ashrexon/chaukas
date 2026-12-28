# Status

Updated: 2026-12-29

## Done

- Read the complete 11-page CERT-In “15 Elemental Cyber Defense Controls for MSMEs”, Version 1.0, dated 01 September 2025, from the official PDF. Opened the Delhi IT Department copy and checked it against the official source.
- Mapped all 45 recommendations in `PLAN.md` to asked, automatic, or both.
- Built Milestone 1 with a browser self-check served only on IPv4 `127.0.0.1`, while retaining the terminal questionnaire.
- Added English and Hindi setup, one-question screens, large answer choices, progress, back/edit, save/resume, and optional explicitly selected date or PNG/JPEG proof.
- Added Quick (15 questions) and Full (45 questions). The quick result names all 30 recommendations it did not ask; they are shown as not covered.
- Added up to three plain-language next steps, encrypted local save/resume, and encrypted PDF download.
- Added browser checks for the loopback listener, Host/Origin/CSRF rejection, secure session cookie attributes, escaped office text, CSP, and security headers.
- Captured 67 real browser screens in English and 67 in Hindi using fake “Sample Office” answers. The screenshots cover setup, each question in both modes, expanded proof controls, saved/resume, and quick/full result. They are under `screenshots/`.
- Updated `PLAN.md`, `THREAT-MODEL.md`, `SECURITY.md`, `README.md`, and `LEARN.md`. Hub, agents, and network discovery have not been started; the plan and threat model remain awaiting approval.

## Milestone 1 verification

- `go test ./...`: passed on Ubuntu 22.04.5 LTS with Go 1.27.5.
- `go vet ./...`: passed on Ubuntu 22.04.5 LTS with Go 1.27.5.
- `go test -race ./internal/web`: passed.
- Linux amd64 build: passed.
- Windows amd64 cross-build: passed; output is PE32+. Native Windows execution is not available here.
- Playwright Chromium screenshot capture: passed, 134 screenshots plus the screenshot index.
- Browser security integration tests: passed for loopback binding, unexpected Host including `localhost`, foreign/missing Origin, cross-site Fetch Metadata, bad CSRF, escaped owner input, CSP/security headers, plus the valid-token opaque-Origin behavior required by the tested Chromium form submission.
- Browser flow integration tests: passed for Quick count, back/edit, pause with the currently selected answer, encrypted save, process restart, resume, encrypted image/date evidence, PDF download, and the quick result's 30 uncovered items.
- The quick duration is designed for under 10 minutes but has not been measured with office owners.
- The screenshots and test answers use fake data only.

## Not started / intentionally gated

- Local audit hub and written-permission workflow, network discovery, Linux agent, Windows agent, installers, and GitHub Actions are not started. They require approval of `PLAN.md` and `THREAT-MODEL.md` first.
- No GitHub push has happened. Changes are committed locally only when the final checks finish.
- The attack/computer-inspection workflows are not part of Milestone 1 and were not tested because they do not exist yet.

## Known verification limits

- Native Windows execution cannot be established from this Linux environment; only a Windows cross-build can be checked.
- No real office owner timed the quick checkup, so the under-10-minute target is not a measured claim.
- Owner answers and selected evidence are not independently verified.
- Hindi wording has not had an independent native-reader review.
- Hindi PDF text extraction and screen-reader behavior remain unverified.
- The local browser server uses plain HTTP on loopback and cannot protect against a hostile local process or compromised browser. It does not expose hub, agent, or discovery features.
