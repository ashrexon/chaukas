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

## Milestone 2 verification

```sh
go test -race ./...
go vet ./...
scripts/test-linux-containers.sh
```

The container script uses official Ubuntu, Debian, and Fedora images on a temporary internal Docker network, publishes no ports, and removes only its own containers/network. To test the live systemd user timer on a Linux host, run `CHAUKAS_TEST_SYSTEMD=1 go test ./internal/retention -run '^TestSystemdUserTimerDeletesFakeDataWhenEnabled$'`. Containers share the host kernel, so they cannot prove real hardware behavior, firmware/secure boot, physical disk encryption, desktop lock behavior, client-site firewall behavior, or NIC isolation on bare metal. They also do not test a Windows agent or network discovery; neither exists in this milestone. Windows Task Scheduler behavior has not been runtime-tested here.

## Reset and cleanup

“Save and continue later” encrypts the answers before returning to the start page. To discard a saved checkup, close Chaukas, then delete only the encrypted path printed by the terminal. For the default location, it is `browser-checkup.enc` inside the `Chaukas` folder under your operating system's user configuration directory. The encrypted PDF is downloaded by your browser; delete that download separately if you want to remove it. The one-run agent does not install a service, startup entry, or listener. The hub registers only its one-shot result-cleanup task for the exact encrypted audit file; Keep until owner deletes and Delete now remove it. Chaukas does not add firewall rules or block outbound access. The container test script uses Docker only when you run that test command.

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
- [Delhi IT Department copy](https://it.delhi.gov.in/sites/default/files/IT/generic_multiple_files/elemental_cyber_defense.pdf)
- The complete 45-item mapping and milestone gates are in [`PLAN.md`](PLAN.md).
- The browser and audit threat model is in [`THREAT-MODEL.md`](THREAT-MODEL.md).
- Direct and development dependencies and their reasons/licences are recorded in [`DEPENDENCIES.md`](DEPENDENCIES.md).

The current milestone includes the permission-gated hub and Linux one-run agent. Windows agent, network discovery, comparison reports, installers, and publishing remain gated as described in [`PLAN.md`](PLAN.md).
