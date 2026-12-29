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
- M2 completed the approved permission-gated hub and Linux agent scope. M3 adds the approved Windows agent and native Windows CI. Network discovery remains gated.

## Milestone 4: supervised pilot preparation

- Added the complete pilot instructions and written owner-permission text in `PILOT.md` for exactly one Ubuntu PC and one Windows 11 PC.
- Reviewed all 12 Windows checks for Server, Windows 10/11 Home and Pro, third-party antivirus registration, and localized display names. Windows client classification uses stable product/edition identifiers; unknown editions, unsupported Server builds, missing data, and unavailable policy sources remain `could_not_check` with a reason.
- Every result carries a fixed source description, device-reported per-check read time, and a fixed Administrator-required label. The hub and encrypted PDF show those fields.
- The Windows pre-consent screen lists the full local read scope and the fields sent. The one-run agents do not read or send passwords, personal document contents, or browsing history.
- Update status is `could_not_check` even when a local hotfix is listed because that does not establish that no updates are pending. Windows 10 22H2 support is `could_not_check` because the offline check cannot verify ESU enrollment. Antivirus registration is not a health verdict.
- Added `chaukas cleanup`: it cancels this user's Chaukas expiry tasks, removes the private data directory, and deletes registered external Chaukas result/report files. It does not delete downloaded PDFs, copied executables, backups, or snapshots. Windows scheduled cleanup waits until the owning user signs in; the command deletes immediately.
- No network discovery, public release, or repository visibility change was made.

### Windows fake-output-only coverage

These checks exercise synthetic helper inputs, not the named Windows editions or products in a physical lab:

- `TestWindowsFakeOutputProfilesAcrossServerHomeProAndLocale`: Server 2025/2022, Windows 10 Home/Pro, Windows 11 Home/Pro, and a French Pro display label. It covers all 12 checks and verifies provenance/admin labels. The synthetic AV output contains only a registration count/state; it does not identify a vendor or prove that any antivirus is healthy.
- `TestAdministratorOnlyWindowsSourcesAreNotQueriedForNormalUser`: confirms normal-user PowerShell omits antivirus and BitLocker queries, Server omits the unsupported Security Center query, and the firewall check returns before querying without elevation.
- `TestSupportedVersionUsesDatedOfflineLifecycleCatalog`: Server 2016/2019/2022/2025, Windows 10 Home/Pro with unknown ESU enrollment, Windows 11 Home/Pro, unknown edition/product type, unsupported Server build, and stale catalog.
- `TestWindowsFakeUnavailableOutputsNeverBecomePasses`, `TestWindowsThirdPartyAntivirusRegistrationIsNotAHealthVerdict`, and `TestRemoteDesktopUnknownWindowsClientEditionIsNotObservedAsEnabled`: missing/denied output, no Security Center registration, unsupported Server AV, Windows Home, and unknown RDP edition.
- `TestDecodeSystemFactsAcceptsInvariantFakeOutputAndRejectsBadOutput`, `TestResolvedBuiltInAdministratorNameAllowsLocalizedWindows`, and `TestWindowsMetadataCatalogCoversEveryFixedCheck`: synthetic PowerShell JSON, localized built-in group labels, bounds, and check/source/admin map completeness.
- `TestCancelAllRemovesOnlyExactChaukasExpiryUnits` and `TestCancelAllRefusesMalformedAndSymlinkUnits` use fake systemctl calls and temporary unit files. `TestWindowsTaskListingUsesExactNamesAcrossLocalesAndEncodings` and `TestWindowsTaskOwnerParsingRequiresOneNonEmptyPrincipal` use fake scheduler CSV/XML. Native Windows Task Scheduler cleanup is separately tested in CI; no Windows 10/11 physical machine has been tested.

### M4 verification

- Local Go 1.27.5 `go test -p 1 -count=1 ./...`: PASS. `go vet ./...`: PASS. Windows amd64 `go vet ./...`, `go build ./...`, and cross-compilation of the Windows agent, app, hub UI, and retention test binaries: PASS. Native Windows tests are delegated to the Windows CI runner.
- Immediate cleanup smoke output with a temporary XDG config directory and fake data/report: `Deleted Chaukas data and this user's scheduled cleanup tasks.` Assertions passed: app data removed, registered fake report removed, unrelated owner file preserved. `go test -v -p 1 ./internal/app -run '^TestCleanupCommand'`: PASS for task-cancel success, task-cancel failure reporting, and invalid-argument safety. No real user data or task was touched.
- Local Go 1.27.5 `go test -p 1 -race -count=1 ./...`: PASS, including the web package. The earlier parallel timing timeout did not recur with the serial verification command.
- GitHub Actions is the native Windows verification gate: it runs the full suite as Administrator and selected tests as a normal user. The first M4 run (`52515897475`) exposed mismatched fake-profile/read-plan assertions; the second (`52516993708`) exposed a Task Scheduler COM cleanup timeout. Bulk cleanup now uses local `schtasks` CSV name enumeration, exact generated-name matching, XML SID ownership checks, deletion, and a post-delete query. This avoids the hanging COM path and localized error-text matching. The latest run linked from the private repository's Actions page is authoritative for the pushed state. No physical Windows edition or locale was tested here.
- Not tested on the real pilot Ubuntu and Windows 11 PCs yet: their actual registry/OS policy, third-party antivirus, login-delayed cleanup, owner permission flow, and comparison against Settings. Those are the supervised pilot's manual checks.
- Not tested: a real Windows task remaining past deadline while powered off and then running after the owner logs in. CI inspects the persistent task configuration and manually fires its action; it cannot simulate that physical power-off/login sequence.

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

- Network discovery, comparison/report integration, installers, and release artifacts remain gated. No network discovery was started.
- The Linux agent performs its fixed local checks only; it does not attack a computer or scan the network.

## Known verification limits

- Native Windows runtime evidence comes from GitHub Actions; this Linux host cannot reproduce Task Scheduler behavior directly.
- No real office owner timed the quick checkup, so the under-10-minute target is not a measured claim.
- Owner answers and selected evidence are not independently verified.
- Hindi wording has not had an independent native-reader review.
- Hindi PDF text extraction and screen-reader behavior remain unverified.
- The local browser servers use plain HTTP on loopback and cannot protect against a hostile local process or compromised browser.

## Milestone 3

- Added a Windows amd64 one-run agent with the shared TLS-pinned enrollment client and OS-specific 12-check catalog. It accepts no arguments, requires a terminal, hides the invite, asks for consent, and stops at ten minutes.
- Implemented local Windows API/registry checks for update metadata, support status, antivirus, firewall, BitLocker, local accounts/admin membership, password/lock policy, RDP, shares, Run/RunOnce, software review names, and Wi-Fi authentication type. Names, SSID, and keys are not submitted.
- Support status uses a Microsoft lifecycle table reviewed on 2026-12-29; it returns `could_not_check` when the table is over 90 days old or for unknown editions/releases. Windows 10 22H2 notes standard servicing end and leaves ESU enrollment unknown.
- Normal-user runs report administrator-only checks as `could_not_check`. PowerShell is fixed, bounded, offline, and launched by a trusted absolute System32 path; process DLL lookup is restricted to System32.
- Fixed the Windows cleanup task to catch up after a missed deadline, made cancellation independent of a marker file, and made Keep state explicit in the UI.
- Added attacker-review regression tests for spoofed system-root selection, missed deadlines, markerless cancellation, bidi hostname controls, and exact Task Scheduler root-path quoting.
- Added a native Windows process test that runs the built agent in a pseudo-terminal, proves the invite stays hidden, verifies a single upload, checks no listener under the agent PID, waits for process exit, and confirms its working directory stays empty.
- Added Windows native CI for the hub, agent process, full audit, Task Scheduler, administrator execution, and a temporary normal user.
- The first Windows CI run passed the Windows agent package tests but caught Task Scheduler rejecting UTF-8 XML, the hub offering a link-local address, and POSIX mode assertions running on Windows. Later runs fixed those issues, ConPTY input detection, test timeouts, runner firewall syntax, encoded task-name decoding, missed-run handling, and markerless cancellation. Run `52465483915` found that an S4U task could not be registered by an ordinary user. Windows now uses `InteractiveToken` with no saved password. Run `52466899082` passed Linux and the Windows administrator suite, including full audit and expiry tests, but exposed that its credential-launched normal-user process has no interactive desktop. Run `52469349081` passed both jobs on tested source commit `a4fb1d0e2353162ae6ed3a7a42cdc02ac31baca3`. The administrator job passed the full permission-gated audit, 30-day expiry, missed-deadline cleanup, and no-leftover checks. Normal-user tests passed the agent's fake-hub full audit and task registration/cancellation, then confirmed no leftovers; they skip firing interactive scheduled tasks and the admin-only selected-interface hub audit. CI does not emulate physical power loss or a human's later sign-in. Earlier runs: https://github.com/ashrexon/chaukas/actions/runs/52449953262, https://github.com/ashrexon/chaukas/actions/runs/52451402746, https://github.com/ashrexon/chaukas/actions/runs/52453367987, https://github.com/ashrexon/chaukas/actions/runs/52454674403, https://github.com/ashrexon/chaukas/actions/runs/52457095892, https://github.com/ashrexon/chaukas/actions/runs/52458580317, https://github.com/ashrexon/chaukas/actions/runs/52459766775, https://github.com/ashrexon/chaukas/actions/runs/52460913375, https://github.com/ashrexon/chaukas/actions/runs/52463090786, https://github.com/ashrexon/chaukas/actions/runs/52464185183, https://github.com/ashrexon/chaukas/actions/runs/52465483915, and https://github.com/ashrexon/chaukas/actions/runs/52466899082. Passing run: https://github.com/ashrexon/chaukas/actions/runs/52469349081.

### Threat evidence table

| Threat | Exact test name(s) | Real result |
|---|---|---|
| Fake hub | `TestPinnedClientDoesNotSendSecretToFakeHub` | PASS, local Linux race suite |
| Reused code | `TestInviteExpiresAndCanBeConsumedOnce`, `TestSessionTokenExpiresAndCannotReplay` | PASS, local Linux race suite |
| Expired code | `TestInviteExpiresAndCanBeConsumedOnce` | PASS, local Linux race suite |
| Two agents race for one code | `TestTwoAgentsRacingConsumeOnlyOneInvite` | PASS, local Linux race suite; exactly one consumer accepted |
| Tampered result/ciphertext | `TestResultStrictValidationAndLimits`, `TestStoreRejectsTamperedCiphertextAndDeletesNow` | PASS, local Linux race suite |
| Oversized result | `TestResultStrictValidationAndLimits` | PASS, local Linux race suite |
| Script text in hostname | `TestHostileResultTextIsEscaped`, `TestResultRejectsBidirectionalHostnameControls` | PASS, local Linux race suite; hostile script is escaped and bidi controls are rejected |
| Hub crash mid-audit/upload | `TestHubCrashDuringResultUploadLeavesNoPendingResult`, `TestHubCrashAfterPinButBeforeSecretSendsNothing`, `TestSelectedInterfaceTLSAndHubCrash` | PASS, local Linux race suite |
| Results deleted | `TestEncryptedStoreDeleteAndRetention`, `TestOpeningHubAfterDeadlineRemovesExpiredEncryptedFile` | PASS, local Linux race suite |
| User cancels automatic deletion | `TestPermissionFormOpensOnlySelectedInterface` | PASS, local Linux race suite; page clearly reports that 30-day deletion was cancelled and the choice persists |
| Windows missed deadline and scheduled-task cleanup | `TestWindowsPastDeadlineTaskDeletesWhenTriggered`, `TestWindowsThirtyDayTaskDeletesWhenTriggered`, `TestWindowsCancelDeletesTaskEvenWhenMarkerIsMissing` | PASS in administrator job on run `52475475293`; the past-deadline action test manually calls `/Run` and checks `StartWhenAvailable` plus indefinite daily repetition. It does not simulate a previously registered task missed during power-off. The two task-execution tests skip in the normal-user process because it has no interactive session. |
| Windows agent join/result and full audit | `TestWindowsAgentRunsPinnedFullAuditAgainstFakeHub`, `TestWindowsFullAuditThroughPermissionGatedHub` | Fake-hub full audit PASS as administrator and normal user; permission-gated selected-interface audit PASS as administrator and skips as normal user because its temporary firewall rule needs elevation; run `52475475293` |
| Windows process exits once with no listener/state | `TestBuiltWindowsAgentRunsOnceWithoutLocalStateOrListener` | PASS in Windows CI on run `52475475293` |
| Normal user privilege is accurate | `TestWindowsAgentPrivilegeMatchesCurrentToken` | PASS in normal-user Windows agent package on run `52475475293` |
| Offline Windows release lifecycle is bounded | `TestSupportedVersionUsesDatedOfflineLifecycleCatalog` | PASS in Windows native suite on run `52475475293` |
| Task Scheduler XML is Windows-readable and expiry executes | `TestWindowsTaskDefinitionIsEscapedInteractiveAndPersistent`, `TestWindowsThirtyDayTaskDeletesWhenTriggered`, `TestWindowsPastDeadlineTaskDeletesWhenTriggered` | PASS in administrator job on run `52475475293`; the normal-user noninteractive process skips firing an `InteractiveToken` task |
| Hub interface picker excludes addresses its listener rejects | `TestSelectableInterfaceIPRejectsLinkLocalAndNonUnicastAddresses` | PASS, local Linux suite and Windows administrator suite on run `52475475293` |

### Attacker review findings

| Severity | Finding | Fix and regression test |
|---|---|---|
| Medium | A Windows one-time trigger could be missed while the PC was off. | Indefinite daily repetition plus `StartWhenAvailable`; `TestWindowsTaskDefinitionIsEscapedInteractiveAndPersistent`, `TestWindowsPastDeadlineTaskDeletesWhenTriggered` |
| Medium | S4U task registration required a batch-logon right unavailable to an ordinary local user, leaving no automatic expiry task. | Use an `InteractiveToken` task with no saved password and run it when the user's session is available; `TestWindowsTaskDefinitionIsEscapedInteractiveAndPersistent`, `TestWindowsThirtyDayTaskDeletesWhenTriggered`, `TestWindowsPastDeadlineTaskDeletesWhenTriggered` |
| Medium | Spoofed `SystemRoot` could redirect child executable selection. | Windows system-directory APIs and clean child environments; `TestPowerShellPathIgnoresSpoofedSystemRoot` |
| Medium | A missing marker could prevent deletion of an existing scheduled task. | Resolve task identity from SID and exact data path; query and delete the exact task through the absolute `schtasks.exe` using separate arguments, then verify it disappeared; `TestRetentionTaskIdentityIncludesUser`, `TestWindowsCancelDeletesTaskEvenWhenMarkerIsMissing`, and `TestWindowsTaskNotFoundRecognition` |
| Medium | Task Scheduler COM root path had two literal backslashes. | Emit the one-character root path; `TestRetentionPowerShellEmbedsBase64PathsAndExactRoot`, native deletion tests |
| Medium | Task Scheduler removed the result file but left its cleanup task registered. | Query with the exact root path and remove it through absolute `schtasks.exe`; verify the task is gone with `TestWindowsThirtyDayTaskDeletesWhenTriggered`, `TestWindowsPastDeadlineTaskDeletesWhenTriggered`, and `TestWindowsCancelDeletesTaskEvenWhenMarkerIsMissing` |
| Medium | The expiry action encoded the generated task name but did not decode it before removal. | Decode the exact generated name before the fixed `schtasks.exe` call; `TestRetentionPowerShellEmbedsBase64PathsAndExactRoot` and both native expiry tests |
| Medium | Task Scheduler could expand `%NAME%` in action arguments or working directory before PowerShell received an exact user path. | Encode data/marker paths as Base64 UTF-8 and use trusted System32 as working directory; `TestRetentionPowerShellEmbedsBase64PathsAndExactRoot`, native 30-day test uses `%COMSPEC%` in the fake filename |
| Medium | Task Scheduler rejected UTF-8 XML, preventing registration of automatic expiry. | Encode the scheduled-task document as UTF-16LE with a BOM; `TestWindowsTaskDefinitionIsEscapedInteractiveAndPersistent`, `TestWindowsThirtyDayTaskDeletesWhenTriggered` |
| Low | The hub offered link-local addresses that its listener rejects. | Filter link-local/non-unicast addresses; `TestSelectableInterfaceIPRejectsLinkLocalAndNonUnicastAddresses` |
| Low | Bidi format characters could reorder a hostile hostname visually. | Reject control/format chars; `TestResultRejectsBidirectionalHostnameControls`, `TestHostileResultTextIsEscaped` |
| Low | OWE and WPA3-Enterprise Wi-Fi values were labeled unknown. | Map the Windows enum values; `TestWiFiAuthenticationNamesCoverWindowsEnums` |

### M3 local verification

- `go test -count=1 ./...`: passed on Ubuntu 22.04.5 LTS with Go 1.27.5.
- `go test -p 1 -count=1 -race ./...`: passed on the same host. A parallel local race run once hit the browser test's 8-second client timeout under concurrent test/build load; the test passed alone and in the serial full race run.
- `go vet ./...`: passed on the same host.
- `GOOS=windows GOARCH=amd64 go build ./...`: passed.
- Latest Windows and Linux CI passed on source commit `f8e274b54cf7517feb788b3416db32da6bef5e87`: [run 52475475293](https://github.com/ashrexon/chaukas/actions/runs/52475475293). Linux race tests, vet, and builds passed. Windows builds and vet passed. Administrator output included `--- PASS: TestWindowsFullAuditThroughPermissionGatedHub (39.85s)`, `--- PASS: TestWindowsThirtyDayTaskDeletesWhenTriggered (1.32s)`, `--- PASS: TestWindowsPastDeadlineTaskDeletesWhenTriggered (0.97s)`, `--- PASS: TestWindowsCancelDeletesTaskEvenWhenMarkerIsMissing (0.14s)`, and `ADMINISTRATOR tests passed; no Chaukas task or retention file remains.`
- The normal-user run passed `TestWindowsAgentRunsPinnedFullAuditAgainstFakeHub`, `TestWindowsAgentPrivilegeMatchesCurrentToken`, `TestWindowsCancelDeletesTaskEvenWhenMarkerIsMissing`, and `TestBuiltWindowsAgentRunsOnceWithoutLocalStateOrListener`; it printed `NORMAL-USER Windows tests passed; no Chaukas task or retention file remains.` That process skips firing an interactive scheduled task and the selected-interface hub audit because it has no interactive desktop and lacks admin rights. The administrator run covers those tasks. CI checks the overdue task settings and manually invokes its action; it does not simulate a task that was registered before a real power-off and missed during shutdown. Run `52473266841` failed the earlier, invalid attempt to make a newly registered past-deadline task run automatically; the current accurately named past-deadline action test passes.
- Local YAML validation, Linux race tests, vet, Windows cross-build, and Windows retention test compilation passed. Earlier native runs and their limitations remain recorded above; the current passing result is [run 52475475293](https://github.com/ashrexon/chaukas/actions/runs/52475475293).

## Milestone 2

- Updated and locally committed the approved hub/Linux-agent scope first (commit 4e1f1ec).
- Added chaukas hub: its browser UI binds only to IPv4 127.0.0.1; it records owner permission and scope before opening a separate TLS 1.3 listener on one selected non-loopback interface address.
- Added random 256-bit one-use invites that expire in 10 minutes, include the hub certificate SHA-256 fingerprint, and are atomically consumed. The Linux agent pins the certificate before sending the invite secret and accepts no code through arguments or environment variables.
- Added the Linux chaukas-agent: fixed 13-check read plan, local consent, normal-user default, root executable/path/environment protections, outbound-only upload, and a 10-minute hard deadline. It creates no local state and no listener.
- Added bounded versioned results, strict JSON/schema/field validation, pending owner confirmation, HTML escaping, encrypted at-rest result storage, default 30-day expiry, keep choice, delete-now, and an encrypted PDF download. Hostnames and result bodies are not logged.
- Added one-shot host-side cleanup tasks: a persistent Linux systemd user timer and a least-privilege Windows Task Scheduler task without a saved password. Keep and Delete now cancel the task. Cleanup also runs while the hub is open and on startup. The live Linux timer test removed a temporary fake encrypted file at its deadline and removed its own task; Windows scheduler runtime remains untested.
- Result checks that have no reliable supported local data source are explicitly could_not_check: release support status, effective firewall, disk encryption, desktop screen lock, and account last-use/unused status. A package metadata timestamp is not presented as proof that updates are installed.
- Added isolated container integration test helper and script. The real agent ran as UID 1000 in Ubuntu 24.04.5, Debian 12, and Fedora 45 containers, plus root in a second Ubuntu container. Each reported 13 checks; all four results reached the fake hub. All agent processes exited, the TCP and UDP listener sets were unchanged from each container's baseline, and docker diff showed no client filesystem change beyond the executable copied into each test container. The script removed only its named containers and temporary internal network.

## Milestone 2 verification (at the M2 checkpoint)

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
