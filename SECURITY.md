# Security policy

## Scope

The current release scope is Milestone 1: a browser self-check served only from `127.0.0.1`, an optional terminal flow, encrypted local data, and password-encrypted PDF. There is no hub, agent, network discovery, account, or cloud service in this milestone.

Chaukas is a self-check based on CERT-In material. It does not certify that a device or office is secure. Owner-provided answers and evidence are not independently verified in M1.

## Reporting a vulnerability

Please do not put private business data, checkup files, screenshots, or passphrases in a report. If GitHub Security Advisories are enabled for this repository, use a private advisory. Otherwise, use the maintainer contact published on the repository profile. Do not include real customer or office data in a reproduction.

## Local data

Checkup records use authenticated encryption with a key derived from the passphrase. The passphrase is not saved. The PDF uses the same passphrase. A person with access to an unlocked process or a known passphrase may read the data. Keep backups of encrypted files only if you have a safe way to protect the passphrase.

Images are read only when the owner explicitly selects them. They are stored in the encrypted checkup and included in the encrypted PDF. Remove sensitive or unrelated information from an image before attaching it.

The browser server accepts only its exact loopback Host, requires a per-session CSRF token for each state change, rejects foreign Origins and cross-site Fetch Metadata, escapes rendered owner input, and disables scripts with CSP. An opaque `Origin: null` is accepted only when the CSRF token and exact Host are valid. It is plain HTTP on loopback; it does not protect against a hostile local process or a compromised browser.

