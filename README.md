# Chaukas (चौकस)

A bilingual security self-check and permission-gated Linux audit hub for small Indian offices.

> **Warning: local training and self-check use only.** This is not an official CERT-In audit, approval, or certificate.

## What is CSRF?

CSRF is when a bad website tricks a browser into sending an unwanted request to another page that is already open. Chaukas checks the form's Origin and asks for a hidden, unpredictable session token. Its session cookie is private to the browser. The page also rejects unexpected names for its local address, which helps stop DNS rebinding: a hostile site cannot point a name at the local page and have Chaukas accept that name.

## What Milestone 1 does

The browser questionnaire asks about the office's practices. It does not inspect computers or scan a network. The quick checkup asks 15 selected questions and is designed for under 10 minutes; that timing has not yet been measured with office owners. Its result lists the other 30 CERT-In recommendations as not covered. The optional full checkup asks all 45.

Each question has five answers: **Yes**, **Partly**, **No**, **Don't know**, and **Not applicable**. “Don't know” is a gap. A result uses your answers only and shows up to three items to work on first in plain words. Dates and PNG/JPEG screenshots are optional evidence on selected questions. Chaukas reads only an image you pick; it does not check the image independently. Hide private details before attaching it.

Answers and selected images are encrypted on this computer using the passphrase you choose. The passphrase is not saved. The browser can download a password-encrypted PDF after the checkup. There is no account, cloud service, or tracking. The questionnaire makes no outbound network request.

## Requirements

- Go 1.26 or newer to run from source.
- Linux or Windows and a web browser. On Linux, `xdg-open` is needed for automatic browser opening.
- The hub's automatic 30-day deletion uses a Linux systemd user manager or Windows Task Scheduler. If the scheduler is unavailable, choose “Keep until owner deletes” or resolve the scheduler issue before starting a default-retention audit.
- Internet access may be needed the first time Go downloads the pinned modules. The running questionnaire uses only its local page.
- Docker Engine and Python 3 are needed only for the optional Linux container integration test.

## Quick start

From the repository folder, run one command:

```sh
go run ./cmd/chaukas web
```

Chaukas opens a browser at an address beginning with `http://127.0.0.1:`. Keep the terminal open while using it; press Ctrl+C there to close Chaukas. Pick English or हिन्दी, choose Quick or Full, enter an office label, then create a passphrase of at least 12 characters.

To resume a saved checkup, run the same command again and choose “Continue a saved checkup.” To use a chosen file location or skip automatic browser opening:

```sh
go run ./cmd/chaukas web --data ./sample-office.enc --no-open
```

The terminal prints the encrypted file path. Only one saved checkup is allowed at that path; remove that file after you no longer need it to start a fresh checkup.

## Screenshots

The checked-in screenshots were captured from the running local app with fake “Sample Office” answers. They show setup, every question in both checkup modes, saved/resume, and both result types.

- English: [setup](screenshots/en/home.png), [quick result](screenshots/en/quick-result.png), [full result](screenshots/en/full-result.png), [question screens](screenshots/en/)
- हिन्दी: [शुरुआत](screenshots/hi/home.png), [त्वरित नतीजा](screenshots/hi/quick-result.png), [पूरा नतीजा](screenshots/hi/full-result.png), [सवालों की स्क्रीन](screenshots/hi/)
- [Screenshot index](screenshots/README.md)

## Milestone 2: local audit hub and Linux agent

The hub has a separate browser UI at `127.0.0.1`. It opens a TLS listener on one exact interface address only after the auditor records the owner, scope, written permission reference, and confirmation. The hub does not add firewall rules and does not block outbound network access. It performs no network discovery.

To open the hub:

```sh
go run ./cmd/chaukas hub
```

Create the encrypted audit passphrase in the terminal. In the browser, enter the approved office scope and select the hub interface. Only then does the temporary listener start. Create a one-use invite and give it to the approved PC over a trusted channel. Compare the fingerprint shown by the hub with the one printed by the agent.

Build the standalone agent on Linux:

```sh
mkdir -p dist
go build -trimpath -o dist/chaukas-agent ./cmd/chaukas-agent
```

Copy that file to the approved Linux PC using a trusted method and run it once from a terminal. It installs nothing, opens no port, writes no state/result file, and exits after one result or ten minutes. It first displays the fixed read plan, verifies the hub certificate pin, asks for local consent, then reads and sends bounded system metadata. It does not receive executable code from the hub. Root is not required; if run as root, the executable and its directory must be protected and root-owned or the agent refuses.

The fixed result has 13 checks: OS/release label, local update metadata, support status, automatic update settings, administrator and likely human-account counts, unused-account status, SSH settings, local socket counts, disk-encryption status, firewall, screen lock, configured Samba/NFS shares, and five named risky services. The agent does not send account names. Unsupported checks use `could_not_check`; that is not a pass. In particular, the current Linux catalog cannot reliably confirm support expiry, effective firewall rules, disk encryption, desktop screen lock, or last-use times for accounts. The hub holds each result pending until the owner/auditor confirms the exact PC name.

Results are encrypted at rest. The hub can download an encrypted PDF using the audit passphrase. Browser templates escape hostile PC names and details; PDF values are emitted as bounded plain text; request handlers do not log result bodies or raw hostnames. The owner can delete an individual PC result or the full audit. Default retention is 30 days: Chaukas registers a one-shot user-level cleanup task for the exact encrypted audit file and also checks expiry while open and on the next launch. Linux uses a persistent systemd user timer; Windows uses a least-privilege Task Scheduler task without saving a password. If the computer is powered off at the deadline, its scheduler runs the deletion when it resumes. On Linux, that means when the user's systemd manager starts again. Choosing “Keep until owner deletes” cancels the task. “Delete now” deletes Chaukas’ encrypted audit file and cancels the task; it is not a secure overwrite and does not remove filesystem snapshots or backups. Exported PDFs are separate downloads and must be deleted separately. Close the hub with Ctrl+C to close its listeners.

If automatic cleanup cannot be registered on a new audit, Chaukas does not open the agent listener; choose owner-controlled retention or resolve the scheduler issue. A saved audit displays a warning if its cleanup task cannot be restored after a restart. A failed cleanup task retries and the hub also retries while open.

The agent makes outbound connections only to the numeric endpoint in its invite. The application does not install an outbound firewall rule, so the host network's existing outbound access remains in place. End the audit in the browser to close the selected-interface listener immediately.

## Milestone 3: Windows agent

Build the standalone Windows agent on Windows:

```powershell
go build -trimpath -o chaukas-agent.exe ./cmd/chaukas-agent
```

It uses the same one-use invite, TLS 1.3 certificate pin, result envelope, owner confirmation, one-run lifetime, and ten-minute deadline as the Linux agent. Run it from a terminal on the approved Windows PC, compare the displayed hub fingerprint, and enter the invite when asked. It accepts no command-line arguments, installs nothing, starts no listener, and leaves no result file. It asks the local person to approve its fixed read plan before collection. DLL lookup is restricted to System32. PowerShell is launched by its absolute trusted System32 path with a fixed script and no user input.

Before consent, the Windows agent prints the full fixed read plan and outbound fields. Its 12 checks cover the newest local hotfix ID/date, Windows release fields, Windows Security Center antivirus registration count/state codes, local Domain/Private/Public firewall values, BitLocker volume/protection counts, local account/admin/last-logon counts, local password/lock policy values, the local Remote Desktop flag, share count, Run/RunOnce value counts, installed-software display-name count and matches against a fixed remote-control list, and connected Wi-Fi authentication type. Account names, installed-software names, share names, startup names/commands, Wi-Fi names/keys, and antivirus product names/paths are not sent. No passwords, personal document contents, or browsing history are read or sent.

These results are `observed` or `could_not_check`; neither is a pass. A hotfix record cannot prove all updates are installed, so update status is `could_not_check` even when a recent hotfix is listed. Supported Windows 11 and Server releases are compared with a dated offline Microsoft lifecycle table; Chaukas reports `could_not_check` if the table is stale, or if the edition/release is unknown. Windows 10 22H2 support is `could_not_check` because the offline check cannot verify Extended Security Updates enrollment. Antivirus registration codes are not a health verdict; Server antivirus, missing Security Center registration, and unavailable results are `could_not_check`. Registry firewall values may not equal effective policy; other encryption tools are not checked; Windows Server account scope may be domain-backed and is `could_not_check`; account last-logon data can be missing; Windows Home cannot host incoming Remote Desktop; and the offline agent cannot compare installed app versions with a current vulnerability catalog. Without admin rights, antivirus, firewall, BitLocker, account/admin membership, password/lock policy, and shares are `could_not_check`, never a pass. No Wi-Fi connection also returns `could_not_check`.

The Windows 30-day task repeats daily without an end date and sets Task Scheduler's missed-run option. Microsoft documents that this option queues an infinitely repeated time trigger after its scheduled time passes ([`StartWhenAvailable`](https://learn.microsoft.com/en-us/windows/win32/TaskSchd/tasksettings-startwhenavailable)). The task uses `InteractiveToken`, so the owning user must be signed in for it to run ([Microsoft logon types](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype)). **Windows cleanup waits until the owning user logs in.** If the deadline passes while the PC is off or the user is signed out, deletion runs after that user signs in. The immediate command is `chaukas cleanup`; it deletes this user's Chaukas data and expiry tasks without waiting. Choosing to cancel automatic deletion is stated plainly on screen. GitHub Actions verifies the task configuration and deletion action; it does not simulate a task missed during a real power-off or power off a physical laptop.

## Milestone 3 verification

```sh
go test -count=1 -race ./...
go vet ./...
```

GitHub Actions runs Windows tests and builds on a Windows 2025 runner as the administrative runner account, then runs native test executables as a temporary standard user. The Windows suite includes the full permission-gated hub-to-agent audit over a chosen interface, TLS-pinned agent submission, Task Scheduler expiry/cancellation, and checks that no task, marker, or fake result remains. CI results and exact test names are listed in `STATUS.md`. A hosted runner is not an office PC: it cannot confirm local policy, real Wi-Fi, hardware encryption, or a physical power-off cycle.

## Milestone 2 verification

```sh
go test -race ./...
go vet ./...
scripts/test-linux-containers.sh
```

The container script uses official Ubuntu, Debian, and Fedora images on a temporary internal Docker network, publishes no ports, and removes only its own containers/network. To test the live systemd user timer on a Linux host, run `CHAUKAS_TEST_SYSTEMD=1 go test ./internal/retention -run '^TestSystemdUserTimerDeletesFakeDataWhenEnabled$'`. Containers share the host kernel, so they cannot prove real hardware behavior, firmware/secure boot, physical disk encryption, desktop lock behavior, client-site firewall behavior, or NIC isolation on bare metal.

## Reset and cleanup

“Save and continue later” encrypts the answers before returning to the start page. To remove all Chaukas files and this user's expiry tasks immediately, close Chaukas and run:

```sh
go run ./cmd/chaukas cleanup
```

For a built executable, run `chaukas cleanup` (PowerShell: `.\chaukas.exe cleanup`). This removes the private `Chaukas` data directory and any custom data/report files Chaukas registered. It refuses uncertain paths and reports incomplete cleanup. **On Windows, automatic 30-day cleanup waits until the owning user signs in; `cleanup` deletes immediately.** A PDF already downloaded by the browser, copied agent executables, backups, and storage snapshots are separate; delete downloads and copies yourself. Deletion is not a secure overwrite. The one-run agent installs no service, startup entry, or listener. Chaukas adds no firewall rules and does not block outbound access. The container test script uses Docker only when you run that test command.

For the supervised two-PC steps and owner permission template, see [`PILOT.md`](PILOT.md).

## Development and screenshot capture

```sh
go test ./...
go vet ./...
GOOS=windows GOARCH=amd64 go build -o dist/chaukas.exe ./cmd/chaukas
```

For screenshots, run these development-only commands once, then regenerate captures as needed:

```sh
python3 -m pip install -r requirements-dev.txt
python3 -m playwright install chromium
go build -o dist/chaukas ./cmd/chaukas
python3 scripts/capture_screenshots.py
```

This uses only fake answers and temporary encrypted data. Playwright is not a runtime dependency.

## Source and scope

- [CERT-In control baseline (official PDF)](https://www.cert-in.org.in/PDF/Elemental_Cyber_Defense_Controls_for_MSME.pdf)
- [Microsoft Windows 11 release support dates](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client)
- [Microsoft Windows Server support dates](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info)
- [Delhi IT Department copy](https://it.delhi.gov.in/sites/default/files/IT/generic_multiple_files/elemental_cyber_defense.pdf)
- The complete 45-item mapping and milestone gates are in [`PLAN.md`](PLAN.md).
- The browser and audit threat model is in [`THREAT-MODEL.md`](THREAT-MODEL.md).
- Direct and development dependencies and their reasons/licences are recorded in [`DEPENDENCIES.md`](DEPENDENCIES.md).

The current milestone includes the permission-gated hub and one-run Linux and Windows agents. Network discovery, comparison reports, installers, and release publishing remain gated as described in [`PLAN.md`](PLAN.md).
