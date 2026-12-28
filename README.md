> **Warning: local training/self-check use only.** Chaukas is a self-check based on a CERT-In baseline. It is not a CERT-In audit, approval, or certificate.

# Chaukas (चौकस)

An offline, open source security checkup for small Indian offices.

Chaukas helps an office review 45 recommendations in the CERT-In *15 Elemental Cyber Defense Controls for MSMEs*. The first milestone asks questions in English or Hindi, lets the owner attach selected evidence, saves the checkup encrypted on the computer, and exports an encrypted PDF.

M1 does not listen on a network, scan devices, or inspect computers. It reads an image only when the owner explicitly gives its path as evidence. It does not collect passwords, other file contents, or browsing history. It has no cloud service, account, analytics, or tracking.

## Requirements

- Go 1.26 or newer to build or run from source.
- Linux or Windows. The Linux version is run-tested. Windows is cross-compiled from Linux; native Windows execution has not yet been tested.
- A terminal for the hidden checkup passphrase prompt.

The first source build downloads the recorded Go modules. After the program is built, the checkup itself does not need internet access.

## Quick start

From the repository folder:

```sh
go run ./cmd/chaukas run
go run ./cmd/chaukas report
```

The first command asks for a language, office name, date, and 45 answers. It then saves the encrypted checkup and PDF under your operating system's user configuration folder in `Chaukas/`. The second command opens the saved checkup and exports the PDF again. Both files use private permissions on Linux. On Windows, the folder uses the current user's configuration location and inherited Windows ACLs.

Choose a long passphrase of 12 to 127 bytes. It protects the checkup and the PDF. Chaukas does not save it. Keep it safe: a lost passphrase cannot be recovered.

## The first result

For each answer, Chaukas keeps the original CERT-In recommendation ID. Choices are **Yes**, **Partly**, **No**, **Don't know**, and **Not applicable**. “Don't know” is listed as a gap. “Partly” and “No” are gaps too. “Not applicable” is listed separately and is not counted as a gap or a pass.

Important questions ask whether you want to add a date or a photo/screenshot. You must choose an image path yourself. Only that selected PNG or JPEG is read; the path is not saved. Images are limited to 4 MiB each and 12 MiB total. Redact customer information, names, secrets, and unrelated details before attaching evidence.

The report uses these M1 result labels:

- **Proof shown:** you attached a date or image. Chaukas has not independently checked it.
- **Only claimed:** the result is based on your answer. This includes “Not applicable,” which stays clearly marked as your claim.
- **Could not check:** you chose “Don't know.” It is a gap and never a pass.

M1 has no automatic device checks, so it cannot report “confirmed” or “contradicted.” It gives counts and control IDs to review, not a security score.

## Commands

Pick Hindi or English directly:

```sh
go run ./cmd/chaukas run --lang hi
go run ./cmd/chaukas run --lang en
```

To use explicit locations:

```sh
go run ./cmd/chaukas run --lang en --data ./office-checkup.enc --pdf ./office-report.pdf
go run ./cmd/chaukas report --data ./office-checkup.enc --out ./office-report.pdf
```

The checkup and PDF paths must be different. The PDF is password-protected with the same passphrase. The image evidence you selected is included in the encrypted PDF and encrypted checkup file.

On Ubuntu 22.04, the report renders visibly in Poppler, but `pdftotext` returned no text for the Hindi PDF. Text extraction and screen-reader accessibility are not verified in M1; use a PDF viewer to read the current report.

## Development checks

```sh
go test ./...
go vet ./...
GOOS=windows GOARCH=amd64 go build -o dist/chaukas.exe ./cmd/chaukas
```

To build and run on Linux:

```sh
go build -o dist/chaukas ./cmd/chaukas
./dist/chaukas run --lang en
```

## Source and scope

- [CERT-In control baseline (official PDF)](https://www.cert-in.org.in/PDF/Elemental_Cyber_Defense_Controls_for_MSME.pdf)
- [Delhi IT Department copy](https://it.delhi.gov.in/sites/default/files/IT/generic_multiple_files/elemental_cyber_defense.pdf)
- The full 45-item mapping and milestones are in [`PLAN.md`](PLAN.md).
- The threat boundaries are in [`THREAT-MODEL.md`](THREAT-MODEL.md).
- Go modules and font licenses are recorded in [`DEPENDENCIES.md`](DEPENDENCIES.md).

The local hub, written authorization flow, agents, and network discovery are not part of M1. They require approval of the plan and threat model before work starts.

