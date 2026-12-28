# Dependencies

M1 uses four direct Go modules. Versions are pinned in `go.mod` and integrity hashes are in `go.sum`. Go modules are fetched at build time; the running checkup makes no network requests.

| Module | Version | License | Reason |
|---|---:|---|---|
| `github.com/edragoev1/pdfjet/v9` | `v9.2.9` | MIT | Creates the encrypted PDF report and embeds selected evidence images. Its built-in IBM Plex Sans font is SIL OFL 1.1. |
| `github.com/edragoev1/pdfjet/harfbuzz/v9` | `v9.2.9` | MIT | Shapes Hindi text in PDFs with pure-Go HarfBuzz support. |
| `golang.org/x/crypto` | `v0.62.0` | BSD-3-Clause | Argon2id key derivation for the encrypted checkup store. |
| `golang.org/x/term` | `v0.49.0` | BSD-3-Clause | Reads the checkup passphrase without echoing it in the terminal. |

Build-time transitive modules:

| Module | Version | License | Reason |
|---|---:|---|---|
| `github.com/go-text/typesetting` | `v0.3.5` | Unlicense or BSD-3-Clause | Text shaping used by PDFjet's pure-Go HarfBuzz module. |
| `golang.org/x/image` | `v0.23.0` | BSD-3-Clause | Font and image support used by text shaping. |
| `golang.org/x/sys` | `v0.51.0` | BSD-3-Clause | Terminal and platform support for `x/term` and `x/crypto`. |

PDFjet also embeds Noto Sans Devanagari Regular and Bold for Hindi text. Noto Sans Devanagari is licensed under SIL OFL 1.1. The source license file is in PDFjet's `resources/fonts/world/NotoSansDevanagari/license.txt`. IBM Plex Sans is also SIL OFL 1.1; its source license is in PDFjet's `resources/fonts/IBMPlexSans/license.txt`. The font license allows embedding in documents; generated reports remain under the report owner's control.

`github.com/go-text/typesetting-utils` is used by the upstream typesetting module's tests and is not linked into Chaukas. `golang.org/x/net` and `golang.org/x/text` appear in the broader `x/crypto` module graph but are not needed by Chaukas packages according to `go mod why -m`.

## Screenshot tooling (development only)

| Package | Version | License | Reason |
|---|---:|---|---|
| `playwright` for Python | `1.58.0` | Apache-2.0 | Drives the real local browser screens to capture bilingual screenshots with fake data. It is not linked into the application and is not needed to run Chaukas. |

Screenshot generation also requires Playwright's Chromium browser. Install it only when regenerating the checked-in screenshots with `python3 -m playwright install chromium`.

