# Chaukas (चौकस)

An offline, bilingual security self-check for small Indian offices.

> **Warning: local training and self-check use only.** This is not an official CERT-In audit, approval, or certificate.

## What is CSRF?

CSRF is when a bad website tricks a browser into sending an unwanted request to another page that is already open. Chaukas checks the form's Origin and asks for a hidden, unpredictable session token. Its session cookie is private to the browser. The page also rejects unexpected names for its local address, which helps stop DNS rebinding: a hostile site cannot point a name at the local page and have Chaukas accept that name.

## What Milestone 1 does

The browser questionnaire asks about the office's practices. It does not inspect computers or scan a network. The quick checkup asks 15 selected questions and is designed for under 10 minutes; that timing has not yet been measured with office owners. Its result lists the other 30 CERT-In recommendations as not covered. The optional full checkup asks all 45.

Each question has five answers: **Yes**, **Partly**, **No**, **Don't know**, and **Not applicable**. “Don't know” is a gap. A result uses your answers only and shows up to three items to work on first in plain words. Dates and PNG/JPEG screenshots are optional evidence on selected questions. Chaukas reads only an image you pick; it does not check the image independently. Hide private details before attaching it.

Answers and selected images are encrypted on this computer using the passphrase you choose. The passphrase is not saved. The browser can download a password-encrypted PDF after the checkup. There is no account, cloud service, tracking, or app-initiated outbound connection.

## Requirements

- Go 1.26 or newer to run from source.
- Linux or Windows and a web browser. On Linux, `xdg-open` is needed for automatic browser opening.
- Internet access may be needed the first time Go downloads the pinned modules. The running questionnaire uses only its local page.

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

## Reset and cleanup

“Save and continue later” encrypts the answers before returning to the start page. To discard a saved checkup, close Chaukas, then delete only the encrypted path printed by the terminal. For the default location, it is `browser-checkup.enc` inside the `Chaukas` folder under your operating system's user configuration directory. The encrypted PDF is downloaded by your browser; delete that download separately if you want to remove it. Chaukas does not use Docker, create a service, or change network settings.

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
- The browser threat model and later-stage boundaries are in [`THREAT-MODEL.md`](THREAT-MODEL.md).
- Direct and development dependencies and their reasons/licences are recorded in [`DEPENDENCIES.md`](DEPENDENCIES.md).

Hub authorization, agents, and network discovery are not in Milestone 1. No work on those features begins until `PLAN.md` and `THREAT-MODEL.md` are approved.
