# Security policy

## Scope

The current scope includes Milestones 1–3: the loopback browser/terminal self-check, a permission-gated local hub, one-run Linux and Windows agents, and user-level cleanup tasks for default-retention audit data. There is no network discovery, account, or cloud service.

Chaukas is a self-check based on CERT-In material. It does not certify that a device or office is secure. Owner-provided answers and evidence are not independently verified in M1.

The Linux and Windows agents read only fixed named system metadata, ask the local operator first, and send one bounded result to the hub over TLS 1.3 after pinning the invite's certificate fingerprint. They install nothing and open no client port. Windows uses fixed local API/registry checks and a fixed, bounded PowerShell query; it reports offline or unavailable checks as `could_not_check`. Results are hostile input, remain pending until the owner confirms the PC name, are escaped in browser/PDF text, and are not written to logs. Unsupported checks use `could_not_check`.

## Reporting a vulnerability

Please do not put private business data, checkup files, screenshots, or passphrases in a report. If GitHub Security Advisories are enabled for this repository, use a private advisory. Otherwise, use the maintainer contact published on the repository profile. Do not include real customer or office data in a reproduction.

## Local data

Checkup records use authenticated encryption with a key derived from the passphrase. The passphrase is not saved. The PDF uses the same passphrase. A person with access to an unlocked process or a known passphrase may read the data. Keep backups of encrypted files only if you have a safe way to protect the passphrase.

Images are read only when the owner explicitly selects them. They are stored in the encrypted checkup and included in the encrypted PDF. Remove sensitive or unrelated information from an image before attaching it.

Hub results are encrypted at rest and the PDF export is password encrypted. Default expiry uses a one-shot user-level operating-system task and also runs while Chaukas is open and at the next launch. Linux uses systemd; Windows uses Task Scheduler without storing a password. A powered-off computer runs a missed task when its scheduler resumes. Keep-until-deleted and Delete now cancel the task. Delete now removes Chaukas' file but cannot securely overwrite storage snapshots or backups. No result passphrase is saved.

The browser servers accept only their exact loopback Host, require a per-session CSRF token for each state change, reject foreign Origins and cross-site Fetch Metadata, escape rendered input, and disable scripts with CSP. An opaque `Origin: null` is accepted only when the CSRF token and exact Host are valid. They use plain HTTP on loopback and do not protect against a hostile local process or a compromised browser. The agent listener is separate, TLS-pinned, bound only to the selected interface, and open only during an audit.

