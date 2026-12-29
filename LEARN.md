# Learn Chaukas

Chaukas (चौकस) means “alert.” It helps a small office ask useful security questions and keep the answers together. It does not magically prove that an office is secure.

## Five questions

1. **What is a security checkup?** A careful look at how the office protects its computers, information, people, and work.
2. **Why does Chaukas ask questions?** Some important things, such as staff training or a backup restore test, cannot be learned just by looking at a computer.
3. **What does “Don't know” mean?** No one has enough information yet. Chaukas lists it as a gap so the office can find out.
4. **What is proof?** A date or a picture/screenshot you choose to attach. It shows what you provided; Chaukas does not independently check it. Hide names, customer details, and secrets before attaching an image.
5. **Does a good result mean CERT-In approved the office?** No. Chaukas is a self-check based on a CERT-In baseline. It is not an official audit or certificate.

## Using the first version

Run `go run ./cmd/chaukas web`. A browser opens a private local page at `127.0.0.1`. Choose English or हिन्दी. Quick asks 15 questions; Full asks all 45. Chaukas saves answers in an encrypted file as you go. Choose “Save and continue later” if you need a break; run the command again and enter your passphrase to continue.

The quick result shows three things to work on first when answers reveal gaps. It also lists all 30 recommendations that the quick checkup did not ask about. Those items are not checked or passed.

The checkup file and report can contain private business information. Keep the passphrase safe, share the encrypted PDF carefully, and delete encrypted files when they are no longer needed.

## Checking approved Linux PCs

The audit hub is a second local screen for an auditor. Run `go run ./cmd/chaukas hub`. It asks for a passphrase for the encrypted audit file, then opens a page on `127.0.0.1`. Enter the exact written permission and scope before starting. The hub then opens a separate, temporary TLS port on the one network address you chose. It never scans the office network.

Build `dist/chaukas-agent` on Linux and carry it to the approved PC. The agent is a plain one-run program: no install, no service, and no open port. It shows what it will read, checks the hub's certificate fingerprint from the invite before sending the invite secret, asks the local person to agree, sends one result, and stops. A one-use invite expires in 10 minutes. Do not accept an invite if its fingerprint differs from the hub screen.

The check covers a short list of system facts. It never reads documents or browser history and it does not send account names. Some facts cannot be checked on every Linux setup. “Could not check” means unknown, never good. The owner must confirm the reported PC name in the hub before the result counts.

The hub keeps the result encrypted and can make a password-protected PDF. Confirmed and pending PC results can be deleted from their rows, or the owner can delete the whole audit. By default, Chaukas schedules deletion after 30 days and checks expiry while open and again at the next launch. Linux uses a user systemd timer; Windows uses Task Scheduler without saving a password. If the computer is off at the deadline, the scheduler catches up after the computer starts; on Windows, the task runs when that user has an interactive session. Choosing “Keep until owner deletes” cancels the task and says so on screen. “Delete now” deletes the encrypted audit and cancels the task. Deleting a file does not securely overwrite backups or storage snapshots, and an exported PDF is a separate file.

## Checking approved Windows PCs

Build `chaukas-agent.exe` on a Windows PC, carry it to the approved computer, and run it from a terminal. It uses the same one-use invite and pinned TLS 1.3 certificate fingerprint as the Linux agent. It shows the fixed read plan, reads the invite without echoing it, asks the local person before checking, sends one result, and exits. It installs nothing and opens no port. The total run stops after ten minutes.

Before asking the person to agree, the Windows agent prints exactly which fixed sources and fields it will read and send. In a normal-user run, Administrator-only sources are not queried. Results also show the source, read time, and whether Administrator rights are required for every check; a source that did not return a usable value says so. Windows account, software, share, and startup names are not sent; the Wi-Fi name/key and antivirus product name/path are not queried for the result. The one-run agent never reads or sends passwords, personal document contents, or browsing history. `observed` is a limited fact, not a pass. `could_not_check` means unknown and includes a reason.

Windows Server, Windows 10/11 Home and Pro, third-party antivirus registration, and a non-English display label have synthetic-output tests. Those tests check classification and failure behavior; they do not prove how a real office product or policy is configured. Windows Home's incoming Remote Desktop state, Server account scope that may be domain-backed, unsupported editions, missing sources, Windows 10 ESU enrollment, and current app vulnerabilities remain `could_not_check` where the offline agent cannot decide. Windows update status is `could_not_check` even when a newest local hotfix is shown, because one record cannot prove all updates are present.

Windows uses the registry and Windows APIs for local facts. Its small PowerShell query is fixed and called by absolute System32 path; no question, invite, hostname, or other user input becomes PowerShell code. Windows DLL loading is restricted to System32. Windows Task Scheduler repeats the 30-day cleanup task daily and marks it to start after a missed run. The task uses the current user's interactive session and stores no password. **Automatic cleanup waits until that user logs in.** Run `chaukas cleanup` to delete this user's Chaukas data and expiry tasks immediately. Downloaded PDFs and copied agent executables are separate files; delete them yourself. If the owner chooses to cancel automatic deletion, Chaukas says so on screen and keeps the results until the owner deletes them.

GitHub Actions tests the Windows hub, agent, full audit, and cleanup on a Windows runner as an administrator and as a temporary normal user. The administrator job checks the missed-run schedule and manually fires a past-due task; the normal-user job checks task registration and cancellation. GitHub's normal-user test process has no interactive desktop session, so it cannot fire an `InteractiveToken` task. CI does not simulate a task registered before a laptop is powered off, or verify your office PC's real Wi-Fi, hardware encryption, or local policy.

See [`PILOT.md`](PILOT.md) for the one-Ubuntu/one-Windows-11 permission and comparison steps. The Windows edition, locale, antivirus, and missing-output profiles are tested with fake outputs only; compare real settings during the supervised pilot.
