# Chaukas supervised pilot

**Scope:** one owner-approved Ubuntu PC and one owner-approved Windows 11 PC. Read-only, one run each. No network discovery.

## Owner permission text

> I, **[owner]**, authorize **[auditor]** on **[date/time]** to run Chaukas's one-run read-only checks on exactly **[Ubuntu hostname/asset]** and **[Windows 11 hostname/asset]**. Each PC user sees the full read list and must consent. Each PC sends one bounded result over its invited TLS connection to **[hub operator/address]**. Chaukas will not read passwords, personal file contents, or browsing history, and will not discover other devices. Administrator-only Windows checks run only if I approve elevation. Results are encrypted on the hub and scheduled for deletion after 30 days. I may stop the audit or ask for immediate deletion. **[signature/date]**

## Run the pilot

1. Keep written permission and its short document/date reference. On the auditor's Ubuntu PC, build the agents and start the hub:

   ```sh
   mkdir -p dist
   go build -trimpath -o dist/chaukas-agent ./cmd/chaukas-agent
   GOOS=windows GOARCH=amd64 go build -trimpath -o dist/chaukas-agent.exe ./cmd/chaukas-agent
   go run ./cmd/chaukas hub
   ```

2. In the hub, enter the office, auditor, exact two-PC scope, permission reference, and intended interface. Create a one-use invite for Ubuntu and deliver it privately. On that PC run `./chaukas-agent`, compare the fingerprint, enter the invite, read the plan, and type `yes` only with owner approval.
3. Repeat with a new invite on Windows 11: run `.\chaukas-agent.exe` in Windows Terminal, compare the fingerprint, and consent after reading the plan. Normal-user mode leaves six Administrator-required checks as `could_not_check`. If approved, use an elevated terminal through Windows UAC; Chaukas never reads its password. Confirm both exact PC names in the hub, then end the audit to close its listener.

## Compare and uninstall

For each row, compare Chaukas's exact status/detail with the named screen on that same PC. `observed` records a limited fact; it is never a pass. `could_not_check` means unknown, with a reason.

| Chaukas answer | Check on the real PC |
|---|---|
| Windows version/support fields | **Settings → System → About**; compare edition/release with Microsoft's [support table](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client). |
| Newest hotfix; update status `could_not_check` | **Settings → Windows Update → Check for updates**. |
| Antivirus count/codes, not a health verdict | **Windows Security → Virus & threat protection → Security providers** and vendor app; Security Center can be stale or omit a product. |
| Stored firewall values; effective policy may differ | **Windows Security → Firewall & network protection**; compare all three profiles. |
| BitLocker counts only / Ubuntu OS label | Windows **Device encryption/Manage BitLocker**; Ubuntu **Settings → About** and its existing update/firewall/encryption tools. Chaukas changes neither PC. |

Close the hub with Ctrl+C. Delete this user's data and expiry tasks immediately with `go run ./cmd/chaukas cleanup` from source or `chaukas cleanup` from the binary. Windows scheduled cleanup waits until the owning user signs in; this command runs immediately. The agents install nothing: delete copied agent files and downloaded PDFs yourself. Cleanup is not secure overwrite and leaves backups/snapshots.
