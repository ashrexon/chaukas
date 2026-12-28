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
- Updated the plan, threat model, security policy, README, and LEARN guide for the completed approved M2 scope. Network discovery and the Windows agent remain gated.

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

- Windows agent, network discovery, comparison/report integration, installers, and GitHub Actions remain out of scope/not started. No discovery or Windows-agent test was run.
- No GitHub push has happened. Changes are committed locally only.
- The Linux agent performs its fixed local checks only; it does not attack a computer or scan the network.

## Known verification limits

- Native Windows execution cannot be established from this Linux environment; only a Windows cross-build can be checked.
- No real office owner timed the quick checkup, so the under-10-minute target is not a measured claim.
- Owner answers and selected evidence are not independently verified.
- Hindi wording has not had an independent native-reader review.
- Hindi PDF text extraction and screen-reader behavior remain unverified.
- The local browser servers use plain HTTP on loopback and cannot protect against a hostile local process or compromised browser.

## Milestone 2

- Updated and locally committed the approved hub/Linux-agent scope first (commit 4e1f1ec).
- Added chaukas hub: its browser UI binds only to IPv4 127.0.0.1; it records owner permission and scope before opening a separate TLS 1.3 listener on one selected non-loopback interface address.
- Added random 256-bit one-use invites that expire in 10 minutes, include the hub certificate SHA-256 fingerprint, and are atomically consumed. The Linux agent pins the certificate before sending the invite secret and accepts no code through arguments or environment variables.
- Added the Linux chaukas-agent: fixed 13-check read plan, local consent, normal-user default, root executable/path/environment protections, outbound-only upload, and a 10-minute hard deadline. It creates no local state and no listener.
- Added bounded versioned results, strict JSON/schema/field validation, pending owner confirmation, HTML escaping, encrypted at-rest result storage, default 30-day expiry, keep choice, delete-now, and an encrypted PDF download. Hostnames and result bodies are not logged.
- Added one-shot host-side cleanup tasks: a persistent Linux systemd user timer and a least-privilege Windows Task Scheduler task without a saved password. Keep and Delete now cancel the task. Cleanup also runs while the hub is open and on startup. The live Linux timer test removed a temporary fake encrypted file at its deadline and removed its own task; Windows scheduler runtime remains untested.
- Result checks that have no reliable supported local data source are explicitly could_not_check: release support status, effective firewall, disk encryption, desktop screen lock, and account last-use/unused status. A package metadata timestamp is not presented as proof that updates are installed.
- Added isolated container integration test helper and script. The real agent ran as UID 1000 in Ubuntu 24.04.5, Debian 12, and Fedora 45 containers, plus root in a second Ubuntu container. Each reported 13 checks; all four results reached the fake hub. All agent processes exited, the TCP and UDP listener sets were unchanged from each container's baseline, and docker diff showed no client filesystem change beyond the executable copied into each test container. The script removed only its named containers and temporary internal network.

## Milestone 2 verification

- go test -race ./...: passed on Ubuntu 22.04.5 LTS with Go 1.27.5.
- go vet ./...: passed on the same host.
- Linux hub and agent builds passed. The Chaukas hub cross-built for Windows amd64; Windows runtime was not tested, and no Windows agent is included.
- Fake-hub tests: wrong certificate rejected before a join request; valid TLS 1.3 pin and upload passed; invite reuse/expiry and token reuse/expiry rejected; two agents racing accepted exactly one; oversized, duplicate-field, unknown-field, invalid-schema, and tampered ciphertext inputs rejected.
- Owner/result tests: pending result confirmation and rejection persisted; hostile script hostname escaped in HTML and did not appear in encrypted PDF bytes; PDF required the local browser session and contained an encryption marker; simulated encrypted-write failure did not create a pending result; closing/crashing the hub closed the selected socket and invalidated invites.
- Root-path tests rejected group/other-writable executable, writable parent directory, and non-root-owned binary. A root subprocess test verified environment clearing and working directory /. The normal-user container run did not request elevation.
- Live scheduler test: `CHAUKAS_TEST_SYSTEMD=1 go test -v ./internal/retention -run '^TestSystemdUserTimerDeletesFakeDataWhenEnabled$'` passed; output: `--- PASS: TestSystemdUserTimerDeletesFakeDataWhenEnabled (12.88s)` and `PASS`.
- Real container image digests and results:

    ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
      Ubuntu 24.04.5 LTS; UID 1000; 13 checks
    debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
      Debian GNU/Linux 12 (bookworm); UID 1000; 13 checks
    fedora@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c
      Fedora Linux 45 (Container Image); UID 1000; 13 checks
    ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
      Ubuntu 24.04.5 LTS; root; 13 checks

- Container output showed “The bounded result was sent once.” for all four runs, followed by “Agent process exited; container state=running; no new client TCP/UDP listener; no additional filesystem changes.” The helper reported “Fake hub received 4 bounded result(s).” No published ports were created. The container runtime's baseline loopback DNS listener was unchanged.
- The container checks share the host kernel. They do not establish bare-metal hardware, NIC/firewall behavior, full desktop lock settings, firmware/secure boot, or physical disk-encryption behavior. Containers also cannot establish Task Scheduler behavior on Windows. Linux missed deadlines run when the user's systemd manager starts again; a powered-off computer cannot delete data until its scheduler resumes. Delete-now removes the file but is not a secure overwrite.
