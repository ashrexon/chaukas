# Chaukas threat model

## Scope and boundaries

Milestone 1 is the questionnaire/report tool with an HTTP browser listener on IPv4 loopback only. Approved Milestone 2 adds a permission-gated hub and a one-run Linux agent. It does not add network discovery or a Windows agent. The hub keeps the existing browser listener on `127.0.0.1`; a separate temporary TLS listener binds to one exact interface address selected by the auditor. The Linux agent makes outbound connections only and never listens.

The agent is not installed. It does not create a service, startup entry, helper process, or local result file. It displays its fixed checks and asks before reading them, verifies the pinned hub certificate before sending the invite secret, submits one bounded result, and exits. Its absolute deadline is ten minutes from process start.

### Assets

- Owner answers, permission/scope record, PC names, device observations, and reports.
- One-time join secrets, the per-audit TLS certificate/private key, and per-agent session tokens.
- Encrypted results, passphrase material held in memory, retention choice/deadline, and deletion state.
- Integrity of the fixed Linux check catalog, result schema, and control mapping.
- Client PCs and their files/settings; the agent may read only its fixed named system metadata.

### Trust boundaries

- Browser input to the loopback hub UI.
- Hub loopback UI to the separately bound selected-interface TLS listener.
- Linux agent local consent and allowlisted read-only collection to TLS upload.
- Hub-issued invitation to agent TLS pin verification and one-time secret consumption.
- Untrusted PC hostname/result bytes to pending state, owner confirmation, browser rendering, storage, and logs.
- Encrypted result files to the local OS and anyone who can access the hub laptop or its passphrase.
- Docker test containers to the shared host kernel and Docker bridge; containers are not bare-metal PCs.

### Security goals

Require written owner permission before opening the agent listener. Keep that listener bound to exactly one selected interface and close it when the audit ends. Let the agent connect out only. Require TLS 1.3 and exact certificate pin verification before it sends the invite secret. Consume each invite once and within ten minutes. Run only fixed read-only checks with explicit consent and a ten-minute total deadline. Treat all client bytes as hostile, limit them, and require the owner/auditor to confirm each PC name before its result counts. Encrypt stored results, delete by default after 30 days, allow an explicit keep choice and `Delete now`, and never collect passwords, document contents, browsing history, or arbitrary files.

## Threats and controls

| Threat | What could happen | Controls | Residual risk / evidence |
|---|---|---|---|
| Stolen hub laptop | An attacker reads an active audit, uses a live listener, or reads saved weak points. | Written permission gates startup; listener is per-audit and interface-bound; ephemeral TLS private key and session tokens stay in memory; results are authenticated-encrypted at rest; invite secret is not logged; explicit end/delete; 30-day expiry. | A live unlocked process can expose results. Encryption does not protect an unlocked hub or weak/reused passphrase. Local privileged compromise is out of scope. Test close, delete, expiry, and ciphertext rejection. |
| Stolen join code | An unauthorized PC races the intended PC and consumes the invitation. | High-entropy secret, ten-minute expiry, atomic one-time consume, exact hub fingerprint in code, TLS1.3 pin check before the secret is sent, a separate short-lived upload token, and owner confirmation of the reported PC name. | Whoever steals a valid code can race first; one-time use only limits the race to one winner. The invite must be delivered over a trusted channel and the fingerprint must be compared with the auditor's displayed fingerprint. Test replay, expiry, and two-agent race. |
| Fake hub | A malicious service asks an agent to reveal its join secret or result. | The agent extracts the fingerprint from the join code, performs Go TLS 1.3, and compares SHA-256 of the presented certificate before any HTTP request containing the secret. Pin mismatch aborts. The code's exact endpoint and fingerprint are shown before consent. | If an attacker replaces the entire invite through an untrusted delivery channel, they can supply their own endpoint/fingerprint. Use a trusted handoff and compare the displayed fingerprint. Test a fake hub with a different key and assert no secret request arrives. |
| Fake/malicious agent | A client lies about its PC name, races a code, or submits malformed, oversized, or script-bearing results. | One-time secret, separate session token, strict fixed 13-check schema, body/field/count/hostname limits, request deadlines, no execution of received values, pending-by-default state, human name confirmation, escaped HTML/plain PDF output, and no raw result logging. | A user can approve a false name or a compromised PC can lie. Confirmed observations are still endpoint evidence, not proof the PC is clean. Test script-like hostname, invalid schema, oversize, replay, and concurrent consume. |
| Compromised elevated agent binary | Root execution could let a replaced binary or dependency read/change the PC. | Normal user is default. If effective UID is root, clear the environment, use fixed absolute paths with working directory `/`, do not invoke current-folder/user-writable code, verify the executable is root-owned/non-writable and every parent is protected (allow root-owned sticky `/tmp` only), or refuse. Agent is a single binary and does not load plugins. | Root can always read/change the PC if the trusted binary itself is malicious. Containers can test file owner/mode/path refusal but not prove a real host's complete supply chain. |
| Hub crashes mid-audit | A listener, pending code, or half-written result remains available or is counted incorrectly. | Listener and all codes/tokens are in memory; process exit closes the socket and invalidates codes; result files use authenticated encrypted atomic writes; an upload is not pending until the full schema validates and the encrypted write succeeds. Owner can delete now. | A crash can leave an encrypted result already written; it is recoverable or deletable after restart. Tests close the listener after pin verification, inject encrypted-write failure, and check that partial data is not pending. |
| Retention/deletion failure | Sensitive results survive past the promised deadline or a partial delete leaves an accessible file. | Default 30-day deadline, a one-shot user-level OS cleanup task, periodic cleanup while the app is running, expiry sweep on next launch, explicit keep choice that cancels the task, delete-now path, and no plaintext result cache on disk. Linux uses a persistent systemd user timer; Windows uses a least-privilege Task Scheduler task without stored credentials. | A powered-off computer cannot run a deletion task; the operating system runs it when its scheduler resumes. A Linux user timer resumes when that user's manager starts. File deletion is not a secure overwrite and may not remove snapshots/backups. Test the live systemd timer and list the Windows runtime as untested here. |
| Malicious network peer | Traffic is read/modified, or a client reaches an unintended service/address. | TLS1.3 only; agent pins the exact invite certificate; server binds only to the selected local address; no wildcard listener; only fixed HTTP routes; strict time/body limits; no redirects to other hosts; no discovery or probes. | TLS protects in-transit data, not compromised endpoints. A mistaken interface selection can expose the listener on the wrong local network. Show the exact address before opening and test the bound socket address. |

## Additional design rules

- **Permission:** record office, auditor, date, exact scope, written permission/reference, and owner confirmation before starting an audit listener. No agent code is sent from the hub; the operator runs it locally on the approved PC.
- **Hub TLS:** use only Go's `crypto/tls`, `crypto/x509`, and `crypto/rand`; require TLS 1.3. Generate a per-audit certificate/key in memory. The fingerprint is SHA-256 over the DER certificate. The secret is an independent 256-bit random value. Do not create homemade encryption or signatures.
- **Invite format:** `https://<numeric-hub-address>:<port>#<64-hex-certificate-fingerprint>.<base64url-secret>`. The fragment is read by the agent program and is never sent as part of an HTTP request. The secret is read with terminal echo disabled and is not accepted in an argument or environment variable.
- **Client lifetime:** one process run, no server socket, no install, no service, no startup entry, no child/helper process, no local database/log/result file, no spreading, and no retry after ambiguous code consumption. Apply a ten-minute deadline to consent, TLS, checks, upload, and response. Keep the operator-supplied executable where it was placed; do not self-delete it.
- **Fixed checks:** include only the M2 Linux catalog. Read bounded, named system files and kernel metadata. No recursive home-directory search, user documents, browser profile/history, secret files, arbitrary paths, shell, remote command, settings change, or update.
- **Elevated execution:** no `PATH` lookup, shell, working-directory lookup, plugin, or dynamic command from input. Clear inherited environment when root; use absolute paths and `/`; verify executable and directory ownership/modes before protected reads. Any check not safely available is `could_not_check`.
- **Hostile results:** cap total request/result size, hostname length, list length, string length, and per-field types before allocation/processing. Reject unknown fields and duplicate/invalid IDs. Log only fixed event names, random audit IDs, and bounded status codes; never log body, token, join secret, passphrase, or raw hostile strings. Escape any value shown in browser/PDF/logs.
- **Stored results:** keep only encrypted result data and minimal random-ID retention metadata, private to the current OS user. Do not put hostnames or findings in filenames. Default deletion at 30 days; register one exact-path user-level OS task and also expire while Chaukas is open and on next launch. The UI offers an explicit keep choice and `Delete now`, which remove the scheduled task. A missed deadline on a powered-off computer is handled when its scheduler resumes.
- **Container test limits:** Ubuntu/Debian/Fedora containers prove the agent works against those images' userspace and package metadata and can show that the process leaves no container-writable state. They share the host kernel and cannot prove physical disk encryption, real NIC isolation, firmware/secure boot, full desktop lock settings, real hardware, or behavior on every bare-metal init configuration.

## Required verification

- Unit/integration tests for fake hub/certificate mismatch, secret withheld until pin success, used/expired invite, two agents racing, session expiry, hostname script text, invalid/tampered/oversized result data, strict owner confirmation, deletion/retention, exact-path scheduler registration/cancellation, a short real systemd deadline, and a hub crash at every transfer/write boundary.
- Run the real Linux agent in real official Ubuntu, Debian, and Fedora containers with an isolated fake hub. Confirm Linux distribution detection, allowed checks, user/root path rules, no newly created client listener, and no run-created process/file/service/startup artifact. Record image digest and actual output for each.
- Verify root execution rejects an agent binary writable by another user and protected-path traversal attempts. Verify normal-user mode never requests root by itself.
- Verify hub's UI remains bound to `127.0.0.1`, the active TLS listener is on only the chosen address, and it is closed on audit end/crash. Cross-build Windows Task Scheduler integration and report its native runtime as untested when no Windows host is available.
- `go test ./...`, `go vet ./...`, race tests for code consumption/state, Linux amd64 build, real container runs, and honest limits for what containers cannot prove. Do not test or claim Windows agent or network discovery in M2.
