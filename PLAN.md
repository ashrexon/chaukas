# Chaukas plan

Chaukas (चौकस, “alert”) is a free, open source, offline security self-check for small Indian offices. It uses the CERT-In *15 Elemental Cyber Defense Controls for MSMEs*, Version 1.0 (01 September 2025), as a baseline. It is not a CERT-In audit or certificate.

Source read in full: [CERT-In PDF](https://www.cert-in.org.in/PDF/Elemental_Cyber_Defense_Controls_for_MSME.pdf). Mirror: [Delhi IT Department PDF](https://it.delhi.gov.in/sites/default/files/IT/generic_multiple_files/elemental_cyber_defense.pdf). The 45 recommendation IDs below follow the source.

## Coverage map: all 45 recommendations

“Asked” means the owner answers a plain-language question. “Automatic” means a future read-only local check can collect a relevant device fact. “Both” means Chaukas asks about the office policy or practice and may compare the answer with a limited device fact. Automatic evidence never establishes office-wide or policy compliance by itself. Milestone 1 (M1) implements the questionnaire and self-reported result; it does not run automatic checks.

| ID | Coverage | What Chaukas asks or may observe |
|---|---|---|
| EAM.1 | Asked | Is there a current list of equipment, software, and important information, with sensitive items identified? |
| EAM.2 | Asked | Are asset purchase, deployment/use, location, current status, condition, and safe retirement tracked? |
| NES.1 | Both | Are office and device firewalls enabled and reviewed? A later endpoint check can read the host firewall state. |
| NES.2 | Both | Is office Wi-Fi protected and separated for guests? A later Windows check can report the connected Wi-Fi security type; it cannot audit the router or every network. |
| NES.3 | Asked | Is remote access made through an encrypted VPN with MFA? |
| NES.4 | Asked | Are SPF, DKIM, and DMARC configured for the office email domain? |
| EMS.1 | Both | Is supported endpoint protection active? A later Windows check can report antivirus state; it cannot prove licensing or coverage for every device. |
| EMS.2 | Asked | Is software licensed/approved and installation limited to authorized people? |
| EMS.3 | Asked | Does someone receive CERT-In Cyber Swachhta Kendra alerts and advisories? |
| EMS.4 | Both | Are removable drives controlled and autorun restricted? A later Windows check can report autorun settings. |
| SC.1 | Asked | Is there an approved secure setup baseline for the systems and applications the office uses? |
| SC.2 | Both | Are unneeded services, ports, features, and default apps turned off? A later endpoint check can list selected host services and listening ports. |
| SC.3 | Both | Are unused apps removed and vendor default settings changed before use? A later endpoint check can list software and selected default-risk settings. |
| PM.1 | Both | Are operating systems and applications patched on a regular schedule? A later endpoint check can report local update state and OS support status where available. |
| PM.2 | Asked | Does someone track vendor and CERT-In security advisories and decide what needs action? |
| IM.1 | Asked | Is there a written plan for reporting, containing, investigating, recovering from, and communicating about an incident? |
| IM.2 | Asked | Is that incident plan practised and reviewed? |
| IM.3 | Asked | Does the office know its applicable CERT-In reporting directions and escalation route, including the source's stated six-hour requirement? |
| LM.1 | Asked | Are useful system/application logs retained for at least 180 days with protected storage in India? |
| LM.2 | Asked | Does someone review network activity and privileged actions for unusual events? |
| LM.3 | Asked | Are monitoring tools used to analyse logs and support detection and response? |
| AT.1 | Asked | Do staff and contractors receive basic security awareness training at least twice a year? |
| AT.2 | Asked | Does the office take part in relevant CERT-In workshops, exercises, or drills? |
| TPRM.1 | Asked | Are suppliers and service providers checked for security risk in proportion to their access and impact? |
| TPRM.2 | Asked | Do contracts and working practices require suppliers to meet the office's minimum security baseline? |
| DPBP.1 | Asked | Are backups made regularly, encrypted, and kept offline or away from the same network? |
| DPBP.2 | Asked | Are backup restores tested and recorded? |
| DPBP.3 | Asked | Is there a continuity plan for the office's critical applications? |
| DPBP.4 | Asked | Are devices and storage media safely erased or destroyed before disposal or reuse? |
| GC.1 | Asked | Is a named person responsible for security and regulator/CERT-In contact? |
| GC.2 | Asked | Is an approved security policy in place for data, access, incidents, passwords, suppliers, and reviews? |
| GC.3 | Asked | Is that policy reviewed after important business, technology, or regulatory changes? |
| GC.4 | Asked | Does someone track and act on directions from CERT-In and relevant regulators? |
| RPP.1 | Both | Is a strong, unique password policy reviewed against current applicable guidance? A later Windows check can report available password-policy settings, not password quality or sharing. |
| RPP.2 | Both | Are accounts temporarily locked after repeated failed sign-ins? A later Windows check can read the local lockout policy. |
| RPP.3 | Asked | Is MFA required for critical systems, administrator access, and remote access? |
| RPP.4 | Asked | Are stored passwords protected with suitable cryptographic storage? |
| ACIM.1 | Both | Does each person use an individual account? A later endpoint check can list local accounts, not prove who uses them. |
| ACIM.2 | Both | Are permissions limited to each person's work? A later endpoint check can list local administrator/sudo membership, not establish business-role fit. |
| ACIM.3 | Asked | Are access rights reviewed quarterly and changed promptly after role changes or departures? |
| ACIM.4 | Both | Is administrator access limited and are sensitive duties separated? A later endpoint check can list local privileged accounts; separation remains an owner question. |
| PS.1 | Asked | Are important rooms and equipment protected with suitable physical access controls? |
| PS.2 | Asked | Is there an asset return checklist when staff leave? |
| VAA.1 | Asked | Are critical assets and applications independently assessed at least yearly, with fixes tracked? |
| VAA.2 | Asked | Are risk assessments repeated and tailored to the office? |

The automatic checks in this table are the only machine observations in scope. M2's one-run read-only Linux agent reports fixed local facts; M3 adds a one-run Windows agent with a separate fixed catalog. Neither agent scans a network, changes settings, runs remote commands, installs software, or accepts executable code from the hub. Their only network connection is the approved hub. Network discovery remains a separately gated milestone.

## Screens and user flow

### M1: local self-check

M1 opens a browser page served only on IPv4 loopback (`127.0.0.1`) when the owner runs `chaukas web`. The address uses an ephemeral port and the server accepts only its exact Host value. State-changing forms require an unpredictable CSRF token; requests require the local Origin or an opaque `null` Origin plus that token; the session cookie is HttpOnly and SameSite=Strict. The page uses Go's escaping HTML templates, a no-script Content Security Policy, no external assets, and no CORS. No browser request can select a network target or reach a hub, agent, or discovery function.

The M1 browser screens and flow are:

1. Setup: English/Hindi switch, owner-entered office label and date, Quick (15 questions) or Full (all 45), and a new encryption passphrase. No written audit permission is claimed or requested for this self-check.
2. One question per page, with five large answer choices, progress, a back button, language switch, and “save and continue later.” Answers are encrypted after each submission. Important questions offer an optional date or explicitly selected PNG/JPEG image; image paths are not saved.
3. First result: up to three answer-based next steps in plain words, no pass score, and a self-check notice. The quick result explicitly lists all 30 recommendations it did not ask; those items are not presented as passed or checked.
4. Optional password-encrypted PDF download after completion. The owner can return later with the passphrase to continue the encrypted draft.

The terminal questionnaire remains available as a separate path. M1 has no device inspection, network discovery, auditor account, written-permission workflow, hub, agent, or prior-checkup comparison.

### M2: approved audit, hub, and one-run Linux agent

1. **Record permission first.** In the local browser, the auditor records the office name, auditor name, date, exact audit scope, the owner's written permission text/reference, and the retention choice. The owner must explicitly confirm the scope and permission before an audit can start. No network endpoint is opened before this confirmation.
2. **Choose one hub interface.** Show available up interfaces and their numeric addresses. The auditor chooses one address. Keep the questionnaire/audit browser bound to `127.0.0.1` on its own listener. Start a separate TLS listener bound to exactly the chosen interface address and an ephemeral port only while the audit is active. Never bind the agent listener to a wildcard address. No discovery occurs.
3. **Create trust before enrollment.** Generate a standard Go TLS 1.3 certificate and private key in memory for the active audit. Display the SHA-256 fingerprint of the certificate. A per-device invite contains the hub HTTPS address, that fingerprint, and a 256-bit random secret. The agent must establish TLS 1.3 and compare the exact certificate fingerprint before it sends the secret. The fingerprint is not secret; the random code part is. Do not place a code in a URL path, browser history, process arguments, or logs.
4. **Consume each invitation once.** The hub accepts each random secret once, rejects it after ten minutes, and atomically consumes it so concurrent agents cannot both enroll. After TLS pin verification and code acceptance, the hub returns a separate short-lived random session token. Only that token authorizes the bounded result submission. The hub does not execute anything sent by an agent.
5. **Run the Linux agent once.** It is a standalone command-line binary with no install, service, startup entry, or listener. Before asking permission, show the fixed read-only checks and whether the current run is elevated. Read the join code without echoing it; verify the hub fingerprint; ask the local operator to continue; run the fixed checks; send one versioned result; and exit. Enforce a ten-minute total deadline. No retries that replay a consumed code, no helper process, no state file, and no self-update.
6. **Keep the check list fixed.** The Linux client sends exactly 13 named checks: OS/release label; local package metadata timestamp; local support status; automatic-update settings; counts of likely human accounts and explicit sudo/wheel group members; unused-account status; two SSH settings; local TCP/UDP socket counts; disk-encryption status; firewall status; desktop screen-lock status; configured Samba/NFS share counts; and a fixed list of five risky service links. Read only named paths and bounded metadata. Current supported sources cannot confirm support expiry, effective firewall rules, disk encryption, desktop lock, or account last-use; those return `could_not_check`. Never collect passwords, document contents, browsing history, account names, or arbitrary files.
7. **Handle elevation explicitly.** Normal-user execution is the default. Before any root-only observation, show its exact data and ask. When effective UID is root, clear the environment, use only absolute allowlisted paths, set the working directory to `/`, run no current-directory or user-writable code, and refuse to continue if the executable or any non-sticky parent directory can be changed by another user. A declined or unavailable elevated check is `could_not_check`.
8. **Confirm device identity and quarantine results.** The hub treats the reported hostname and every result string as hostile, caps requests, responses, fields, and counts, validates a strict fixed schema, and safely renders values as HTML and plain PDF text. It does not log result bodies or raw hostnames. A result first appears as pending. The owner/auditor confirms the exact PC name before it can count in an audit. Rejecting a pending result deletes it.
9. **Protect and delete results.** Encrypt results at rest using the existing authenticated encrypted store and an audit passphrase. The PDF export is separately password encrypted with that passphrase. Do not log result bodies, hostnames, join secrets, session tokens, or passphrases. Set a 30-day retention deadline by default and register a one-shot user-level OS cleanup task for the exact encrypted audit file. Also expire results while the hub is open and check again at launch. Offer an explicit keep choice and `Delete now`; both cancel the scheduled task. Linux uses a persistent systemd user timer. Windows uses a least-privilege Task Scheduler task without saving a password. If a machine is powered off at the deadline, cleanup runs when its scheduler resumes. File deletion is not a secure overwrite; filesystem snapshots or backups may retain old encrypted blocks.
10. **Close the audit.** Ending an audit closes the selected-interface TLS listener, invalidates unused codes and agent tokens, clears in-memory key material where Go permits, and leaves the loopback browser separate. The agent exits after sending once or at ten minutes, whichever comes first.

The one-run agent executable itself is user-provided and is not deleted by the process. “Nothing left on the PC” means no agent process, listener, installed copy, service/startup entry, state file, or unencrypted result is left by a run; the original binary remains wherever the operator placed it. Container tests can prove these process/filesystem properties in their container, not every host property. The one-shot cleanup task belongs to the hub computer, not the client PC. On Linux, a missed deadline is handled when the user's systemd manager next starts; on Windows, Task Scheduler is configured to start a missed task when available.

### Later milestones, still gated

- Approved-range network discovery: show and validate the exact numeric range before gentle, rate-limited probes of devices, likely types, open ports, and selected risky services. No exploit, credential attempt, or probe outside scope. It requires its own approval and is not part of M2.
- Final comparison and reports: compare owner answers with confirmed device observations, produce owner/IT reports, action plan, PDF, and prior-checkup comparison. It is later work.
- Final report: one-page owner summary, complete IT control list, comparison with the last checkup, PDF export, and a practical 30-day action plan. Each control outcome is `confirmed`, `contradicted`, `proof shown`, `only claimed`, or `could not check`. “Could not check” is never a pass. An owner photo/date is still `proof shown` until independently validated; an observation can only corroborate the specific host fact it checked.

### M3: one-run Windows agent and Windows verification

The Windows agent is a standalone amd64 program. It installs nothing, creates no service/startup entry or listener, makes no changes, accepts no command-line arguments, and keeps no result file. Its terminal flow displays the fixed read plan, reads the one-time invite without echo, verifies the same pinned TLS 1.3 certificate format used by Linux before sending the secret, asks for local consent, submits one shared versioned result, then exits. The total lifetime is capped at ten minutes. Windows DLL loading is restricted to System32 before collection; PowerShell is invoked only by absolute path returned by Windows system-directory APIs, with fixed script text, a clean environment, bounded output, and no user-provided commands or data.

The catalog has 12 checks: local hotfix metadata; Windows support lifecycle; antivirus registration; Domain/Private/Public firewall profile settings; BitLocker volume state; local account/admin counts and accounts without a recorded logon or with a last logon over 90 days ago; minimum password length, password age, and lockout threshold; the local Remote Desktop setting; local share count; Run/RunOnce entry count; a fixed remote-control software review list; and current Wi-Fi authentication type. It does not send account, software, Wi-Fi, share, or startup-entry names. Normal-user runs mark administrator-only checks `could_not_check`; they never turn missing access into a pass.

The Windows catalog reports observations, not security verdicts. A hotfix record does not prove all updates are installed. Supported Windows 11/Server releases are compared with a dated offline Microsoft lifecycle table reviewed 2026-12-29; the check becomes `could_not_check` after the table is 90 days old, for unknown editions/releases, and when support entitlements cannot be determined. Windows 10 22H2 reports that standard servicing ended but cannot verify ESU enrollment. Antivirus registration codes are not an antivirus health verdict; registry firewall values may differ from effective policy; only BitLocker is reported for disk encryption; account-age data is local SAM last-logon metadata; RDP is a registry setting; the software list has no current offline vendor vulnerability catalog; and no connected Wi-Fi means `could_not_check`. OWE and all named WPA/WPA2/WPA3 authentication enum values are preserved as labels without recording SSID or key.

Windows verification runs on GitHub-hosted Windows as its administrative runner user and as a newly created standard user. It tests the native hub, the Windows agent against a fake pinned TLS hub, a full owner-permission-gated audit over the chosen interface, actual Task Scheduler registration/deletion and an already-missed deadline, and that no task/marker/result remains. The already-missed deadline test exercises scheduler catch-up while Windows is running; it does not power off a physical laptop. `StartWhenAvailable` plus indefinite daily repetition keeps a missed task eligible after the scheduler resumes. No network discovery is in M3.

## Data model

The shared, versioned local result format is planned to contain:

- `assessment`: opaque ID, schema version, created/updated timestamps, chosen language, owner-provided office/checkup name, scope text, assessment date, and later the auditor/permission record.
- `responses[]`: exact control ID, answer enum (`yes`, `partly`, `no`, `dont_know`, `not_applicable`), and update time.
- `evidence[]`: opaque ID, control ID, evidence kind (`date` or `image`), owner-provided date, encrypted user-selected image bytes where chosen, media type, and a short optional label. Do not save an original full path. Do not inspect folders or collect other files.
- `observations[]`: later only, source (`owner`, `linux_agent`, `windows_agent`, `network_discovery`), control/device IDs, check name from the fixed catalog, result enum (`confirmed`, `contradicted`, `could_not_check`), timestamp, and small typed value. Never store passwords, file contents, or browser history.
- `report metadata`: generated time, language, prior-checkup reference, action-plan entries, and export format.

At rest, the complete serialized record and selected evidence are encrypted with authenticated encryption, using a key derived from a passphrase with a memory-hard KDF. File writes are atomic and private to the current user. The exported PDF is separately password encrypted. The passphrase is never saved. M1 has no cloud sync, account, analytics, or tracking.

## Milestones

| Milestone | Work | Gate |
|---|---|---|
| 0 | Read the complete CERT-In source; map all 45 recommendations and record the threat model. | Done. |
| 1 | Bilingual local questionnaire, quick/full modes, encrypted save/resume and PDF. | Done. |
| 2 | Permission-gated local hub; one chosen-interface TLS 1.3 listener; one-use fingerprint-bound join; Linux one-run agent; pending owner confirmation; encrypted results/retention/deletion. | Done; see `STATUS.md`. |
| 3 | Windows one-run read-only agent, same pinned join/result format, missed-deadline cleanup, attacker review, and native Windows CI as admin and normal user. | Approved and implemented; native CI result recorded in `STATUS.md`. |
| 4 | Approved-range network discovery with gentle limits and scope enforcement. | Not started; separate approval. |
| 5 | Answer/observation comparison, owner and IT reports, 30-day action plan, PDF, and prior-checkup comparison. | Not started; gated. |
| 6 | Installers and packaging after both agents are validated. | Not started. |
| 7 | GitHub Actions for reproducible checks/builds and release artifacts. | CI checks are part of M3; release artifacts remain gated. |

## Test plan

M1 tests must include:

- Every source ID appears exactly once, with English/Hindi text and the five allowed answer values.
- The questionnaire and report render both languages; Hindi is shaped and legible in the PDF.
- Browser binds only to `127.0.0.1`; unexpected Host, forwarded host, remote address, foreign/missing Origin, cross-site Fetch Metadata, and bad CSRF token are rejected. A `null` Origin is accepted only with a valid session CSRF token and exact Host.
- Browser output escapes office-supplied text, returns no-store/security headers, and sets a CSP with scripts disabled.
- Quick mode contains 15 unique source-mapped items; the result lists all other 30. Full mode contains all 45.
- Browser back/edit, language switch, save/restart/resume, selected evidence, and encrypted report download work in a real browser.
- Capture every question screen in English and Hindi for both quick and full progress, setup, saved/resume, and both result screens using fake office data.
- Each important question offers evidence; date/image evidence is bounded and attached only by explicit user choice.
- Encrypted store round-trips; wrong passphrase and tampered ciphertext fail closed; plaintext answers/evidence are not present in the stored file; private file permissions and atomic replacement work on Linux.
- First result counts all answer states correctly, treats “don't know” as a gap, and does not call N/A a gap or claim a pass.
- PDF opens with the chosen password, rejects a wrong password, contains all 45 IDs and answers, and excludes plaintext when inspected without the password.
- `go test ./...`, `go vet ./...`, Linux build/run, and `GOOS=windows GOARCH=amd64 go build ./...`.
- README commands are exercised as written; no network calls at app runtime. Windows execution is reported as untested unless a Windows host/VM is available.

M2 tests include a fake hub; wrong/tampered hub certificate; code replay and expiry; two agents racing to consume a code; agent deadline; exact selected-interface binding and no newly created client listener; strict size/schema limits; hostile hostname escaping; hub crash during an audit; owner confirm/reject; encrypted result retention, OS cleanup-task registration, deadline deletion, and delete-now cancellation; root executable/path/environment checks; no unencrypted/local runtime leftovers; and real Ubuntu, Debian, and Fedora containers. The live systemd user-timer test removes fake data at its deadline. Container limits are listed: shared host kernel, no proof of physical NIC isolation or hardware-backed disk encryption, and no proof of behavior on a full bare-metal desktop or every systemd/boot configuration.

M3 verification must run the Windows test suite natively as an administrator and as a standard user. Include a required selected-interface hub/agent end-to-end test; fake TLS-pinned Windows agent upload; exact fixed catalog and status checks; actual scheduler registration and action; an expired deadline that is due when the scheduler is active; task/marker/result cleanup; a normal-user privilege test where admin-only checks remain `could_not_check`; full Windows hub and agent builds; and Linux race tests/builds. Record all results and the CI URL. A GitHub-hosted Windows VM is not a physical office PC: do not claim hardware disk-encryption coverage, real Wi-Fi availability, user's local policy, or an actual power-off cycle.

