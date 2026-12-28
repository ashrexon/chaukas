# Status

Updated: 2026-12-28

## Done

- Read the complete 11-page CERT-In “15 Elemental Cyber Defense Controls for MSMEs”, Version 1.0, dated 01 September 2025, from the official PDF. The Delhi IT Department copy was also opened and checked against it.
- Mapped all 45 recommendation IDs in `PLAN.md` to asked, automatic, or both.
- Wrote `THREAT-MODEL.md` for a stolen hub, stolen join code, fake agent, fake hub, and malicious local network device.
- Wrote a simple five-question introduction in `LEARN.md`.

## Milestone 1 verification

- `go test ./...`: passed on Ubuntu 22.04.5 LTS with Go 1.27.5.
- `go vet ./...`: passed.
- Linux amd64 build: passed.
- Windows amd64 cross-build: passed; output identified as a PE32+ executable. It has not been run on Windows.
- Interactive CLI run with fake “Chaukas Test Office” answers: 45 Yes answers, 22 dated evidence entries, zero gaps. Re-export through the real `report` command succeeded.
- Automated integration test: selected PNG evidence was saved inside the encrypted store and included in the encrypted PDF; wrong passphrase was rejected; no original evidence path or plaintext office name was present in the encrypted file.
- `pdfinfo` reported AES-256 encryption and six pages. The report rendered visibly in a PDF viewer. `pdftotext` on Ubuntu 22.04 returned no text for the Hindi report; text extraction and screen-reader accessibility are not verified.
- `strace` observed no network syscalls while the Go test suite ran. M1 has no network listener or network discovery code.
- No test weakened or skipped.

## Not started / intentionally gated

- Local web hub, authorization workflow, network discovery, Linux agent, Windows agent, installers, and GitHub Actions are not started. They require the user's approval of `PLAN.md` and `THREAT-MODEL.md` first.
- GitHub push is not authorized and has not happened. Commits are local only.

## Known verification limits

- Native Windows execution cannot be established from this Linux environment; the Windows executable was only cross-compiled.
- Any self-check answers and owner-submitted screenshots are not independently verified in M1.
- Hindi wording has not had an independent native-reader review.
- Hindi PDF text extraction/screen-reader behavior remains unverified and is described in `README.md`.

