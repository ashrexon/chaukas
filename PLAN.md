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

The later automatic checks in this table are the only planned machine observations. They will report facts from an explicitly installed read-only endpoint agent; they will not scan beyond the owner's approved local network, change settings, run arbitrary commands, or call external services. No discovery, hub, or agent implementation starts until this plan and `THREAT-MODEL.md` are approved.

## Screens and user flow

### M1: local self-check

M1 is a command-line application, not a listening web server. It has these user-facing screens/prompts:

1. Language choice: English or Hindi.
2. Local checkup name, office name, and date (optional scope note; no real audit permission is claimed in M1).
3. One plain question per each of the 45 recommendation IDs. Choices are Yes, Partly, No, Don't know, and Not applicable. “Don't know” is a gap. Important items offer an evidence date or a user-selected photo/screenshot; evidence is optional and is labelled as owner-submitted, not independently verified.
4. First-result summary: response counts and a list of gaps, with no pass score or certification claim.
5. Full report export as an encrypted PDF. Answers and selected evidence stay in an encrypted local data file.

M1 intentionally has no devices, scans, auditor account, network listener, permissions workflow, or comparison with a prior report.

### Later milestones, subject to plan/threat-model approval

- Audit setup: auditor and owner names, exact scope, date, written permission, expiry, and permitted actions. No discovery begins until all required fields and consent are recorded.
- Hub pages on the auditor's Linux or Windows laptop: local welcome/consent, owner/auditor names, exact scope and written permission, one-time agent join, device inventory, evidence review, comparison, and owner/IT reports. Serve only on `127.0.0.1`; enforce same-origin request checks and CSRF tokens, escape displayed data, and reject unexpected Host/Origin values to reduce XSS, CSRF, and DNS-rebinding risk.
- Agent enrollment: show the fixed read-only checks and required privilege level before a high-entropy, one-use join code is accepted. The code expires quickly and is bound to one audit/device. Hub and agent authenticate each other and encrypt all traffic.
- Local network discovery: show and validate the exact approved numeric range before a gentle, rate-limited probe of devices, likely device type, open ports, and selected risky services. No exploit, credential attempt, or probe outside the approved range. Stop at the scope boundary.
- Linux read-only agent checks: OS support and update state; firewall; disk encryption; sudo users and unused accounts; SSH settings; open ports; automatic updates; screen lock; Samba/NFS shares; and selected risky services.
- Windows read-only agent checks: OS support and update state; antivirus; firewall; disk encryption; administrator and unused accounts; password/lock policy; Remote Desktop; shares; autorun; selected risky or outdated software; and connected Wi-Fi security type.
- Before an agent starts, show exactly what it reads and whether a check needs elevation. Run as the normal user where possible; explain a specific read-only privileged check and ask before elevation. No shell, remote command, arbitrary file access, settings change, hub-pushed update, remote install, or automatic spreading. Agents stop and remove themselves when the audit ends or after 24 hours.
- Final report: one-page owner summary, complete IT control list, comparison with the last checkup, PDF export, and a practical 30-day action plan. Each control outcome is `confirmed`, `contradicted`, `proof shown`, `only claimed`, or `could not check`. “Could not check” is never a pass. An owner photo/date is still `proof shown` until independently validated; an observation can only corroborate the specific host fact it checked.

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
| 0 | Read the complete CERT-In source; write this recommendation map and threat model. | Done for review; wait for approval before M2–M5. |
| 1 | Bilingual 45-question local questionnaire, evidence prompt/attachment, encrypted local storage, first result, encrypted PDF. Linux run and Windows cross-compile. | Build and test now. |
| 2 | Local hub, authorization record, encrypted transport, one-time join flow, session expiry, and shared data model. | Requires approval of `PLAN.md` and `THREAT-MODEL.md`. |
| 3 | Linux read-only agent (fixed allowlisted checks, consent/privilege disclosure, self-removal). | M2 review first. |
| 4 | Windows read-only agent with matching result schema. | M2 review first. |
| 5 | Approved-range network discovery with gentle limits and explicit scope enforcement. | M2 review first. |
| 6 | Cross-check answers against observations, owner and IT reports, 30-day action plan, PDF and prior-checkup comparison. | M2 review first. |
| 7 | Installers and packaging after both platforms are validated. | After M2–M6. |
| 8 | GitHub Actions for reproducible checks/builds and release artifacts. | After M1–M7; no publishing without a separate user instruction. |

## Test plan

M1 tests must include:

- Every source ID appears exactly once, with English/Hindi text and the five allowed answer values.
- The questionnaire and report render both languages; Hindi is shaped and legible in the PDF.
- Each important question offers evidence; date/image evidence is bounded and attached only by explicit user choice.
- Encrypted store round-trips; wrong passphrase and tampered ciphertext fail closed; plaintext answers/evidence are not present in the stored file; private file permissions and atomic replacement work on Linux.
- First result counts all answer states correctly, treats “don't know” as a gap, and does not call N/A a gap or claim a pass.
- PDF opens with the chosen password, rejects a wrong password, contains all 45 IDs and answers, and excludes plaintext when inspected without the password.
- `go test ./...`, `go vet ./...`, Linux build/run, and `GOOS=windows GOARCH=amd64 go build ./...`.
- README commands are exercised as written; no network calls at app runtime. Windows execution is reported as untested unless a Windows host/VM is available.

Future milestones add authorization, scope-boundary, replay/expiry, mutual-authentication, fixed-check allowlist, privilege, no-command, no-self-spread, stop/removal, network rate-limit, and comparison/report tests before those features are considered complete.

