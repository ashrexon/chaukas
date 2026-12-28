# Chaukas threat model

## Scope and boundaries

Chaukas is an offline self-check for a small office. Milestone 1 is a questionnaire and report generator with a browser server bound only to IPv4 loopback (`127.0.0.1`), encrypted local checkup storage, and an optional terminal path. It has no hub, agent, network discovery, account, or cloud service. This model also records boundaries for the proposed later hub/agent/discovery design; those features remain blocked on approval of this document and `PLAN.md`.

### Assets

- Owner answers, names, scope notes, dates, user-selected evidence, and generated reports.
- Written audit permission and approved IP range in later versions.
- One-time join codes, hub and agent identity keys, and audit session state.
- Integrity of question/control mapping and the fixed agent check catalog.
- The office devices and network that must not be changed or probed outside scope.

### Trust boundaries

- Owner/operator input to the local program.
- A browser page on loopback to the local web server; a hostile web page or DNS-rebinding name attempting to reach the loopback listener.
- Local encrypted files and exported PDFs to the OS and other local users.
- In later versions, hub-to-agent network traffic over the approved local network.
- Untrusted devices, broadcasts, services, and responses on that network.
- Any person able to obtain the hub laptop, join code, agent binary, or report.

### Security goals

Keep M1 data encrypted at rest, limit the browser server to loopback, block cross-site state changes and hostile Host values, preserve the source mapping, and make evidence provenance clear. Later, require recorded written permission before any discovery or agent connection; stay within the exact range; authenticate both endpoints; keep agents read-only and limited to a fixed check list; expire and consume codes; stop and remove agents by audit end or after 24 hours; and never collect passwords, file contents, or browsing history.

## Threats and controls

| Threat | What could happen | Planned controls | Residual risk / verification |
|---|---|---|---|
| Stolen hub laptop | Someone reads checkup answers/evidence or uses an active browser session. | M1 encrypted store and password-encrypted PDF; no saved passphrase; private filesystem permissions; browser session is in memory and expires with the process. Later use short audit sessions, lock-on-idle, OS disk encryption guidance, encrypted agent traffic, and explicit end-audit invalidation. | A live unlocked process or weak/reused passphrase can expose data. A stolen laptop can have an active session or local process access. Test wrong-key/tamper rejection; recommend full-disk encryption. |
| Stolen one-time join code | An unauthorized device enrolls before the owner uses it. | Later generate a high-entropy code bound to one audit and one agent, keep it short lived, accept once, show expected device fingerprint, require owner confirmation, and invalidate on use/end/expiry. Never put codes in logs or URLs. | An attacker who can observe the local channel may race the owner. Require mutual authentication and compare a displayed fingerprint out of band; exercise replay/race tests. M1 has no join code. |
| Fake agent | A malicious endpoint lies about results or sends hostile data to the hub. | Later authenticate each agent with a per-audit key/certificate, bind it to the one-time enrollment, validate a strict versioned schema and size limits, treat results as untrusted observations, and never execute received content. Show provenance and “could not check” when verification fails. | A compromised but properly enrolled endpoint can still lie. No software proves its host is clean; the report must say that. Test invalid signatures, malformed/oversized values, and unknown check IDs. |
| Fake hub | A malicious process impersonates the hub to an agent, collects data, or issues unauthorized instructions. | Later the agent pins/validates a hub identity established during an owner-confirmed enrollment, authenticates both directions, encrypts traffic, binds session and scope, and accepts only signed protocol messages for fixed read-only checks. No remote shell, arbitrary command, file read, pushed update, or setting change. | A user can be tricked into trusting the wrong fingerprint or running a tampered installer. Provide an explicit fingerprint confirmation and signed/reproducible release checks; test invalid hub identity and protocol downgrade rejection. M1 has no hub. |
| Malicious device on the local network | A device returns malformed discovery/service data, impersonates an endpoint, floods the auditor, or attempts to escape the approved scope. | Later require a recorded exact CIDR/range and written permission; validate targets numerically, constrain every probe to that set, use low concurrency/timeouts, cap response bytes, avoid executing or parsing active content, and stop on scope mismatch or operator stop. Agents expose only a fixed schema. | Network-layer spoofing and devices that change address remain possible. Resolve and pin approved numeric targets for each run, display the target set and rate, keep an audit log, and test boundary, redirect, spoofed response, and flood handling. M1 does no discovery. |

## Additional design rules

- **Confidentiality:** encrypted authenticated local storage; PDF encryption; no telemetry or external requests. Evidence is only the image the owner deliberately selects and should be redacted first.
- **Integrity:** version the schema, bind ciphertext to format/version metadata, authenticate all encrypted content, reject tampering, and atomically replace stores. Control IDs come from the checked-in catalog.
- **M1 web risks:** bind the listener to `127.0.0.1`; validate the exact Host and loopback peer; require CSRF tokens and accept only the exact app Origin or an opaque `null` Origin paired with the valid token; set HttpOnly/SameSite=Strict cookies; reject cross-site Fetch Metadata; use restrictive CSP with scripts disabled; escape all user text; do not use unsafe HTML; send no CORS headers. DNS rebinding names fail the exact Host check. A cross-origin page cannot read the unpredictable CSRF token; a `null` Origin request still needs the token and session cookie. The server is plain HTTP on loopback and does not defend against a hostile local process or a compromised browser.
- **Future hub risks:** keep the M1 loopback and browser controls, then add the written permission/scope workflow and separately reviewed authenticated encrypted hub-agent protocol. Browser cookies do not establish device identity.
- **Privilege:** agents run as the normal user first. A check needing elevation is clearly named with its exact read-only data, asks the operator, and can be skipped. No hidden elevation.
- **Agent boundary:** the agent exposes no shell, arbitrary remote command, file browser, file read, setting change, pushed update, remote installer, or self-spreading behavior. It reads only the enumerated host facts and stops/removes itself at audit end or 24 hours after enrollment.
- **Data minimization:** no passwords, file contents, or browser history. Do not enumerate user documents. Keep only host facts needed for listed controls; allow the owner to delete the encrypted audit data.
- **Limitations:** Chaukas is a self-check and evidence organizer, not an official CERT-In audit or certificate. A device observation is not proof of organization-wide compliance.

## M1 verification gates

Before M1 is called complete: test encryption and tamper rejection; inspect stored bytes for answer/evidence plaintext; exercise file modes and replacement on Linux; generate English and Hindi PDFs and inspect them; verify PDF password protection; test browser Host/Origin/CSRF/XSS protections and Quick/Full/save/resume flows; check the listener is loopback-only and the application makes no outbound requests; run unit tests and Linux build; cross-compile Windows. Do not mark native Windows execution as tested without running it on Windows.

