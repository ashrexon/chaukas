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
