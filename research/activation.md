# AssetRipper Premium activation research

## Samples and method

Local files from six builds dated August 24, 2026 were analyzed. Exact SHA-256 hashes, build dates, and original/replacement bytes are in `../profiles.json`. The files contain NativeAOT code in Mach-O, ELF, and PE formats for ARM64 and x64.

The primary macOS ARM64 analysis was performed in IDA. Equivalent regions in the other files were matched using Capstone disassembly: file reading, the HTTP request, response parsing, expiration display, Premium component creation, and HTTP object cleanup. Similarity of messages alone was not used as a basis for patching.

## Activation in the August build

Main macOS ARM64 function: `sub_1002D0FE0` (image base `0x100000000`).

1. Constructs the path to `premium-access.key`, checks whether the file exists, and reads it.
2. Trims leading and trailing whitespace from the key.
3. Creates an HTTP client and access-validation request. Binary strings contain URLs in the `assetripper.com/v1/access-key/…` family; the server was not studied.
4. Checks the HTTP status with `(status - 200) <= 99` in `sub_1047B0668`.
5. Parses the response into a `ValidateResult` model containing `Valid` and `Expiration`.
6. On a positive result, formats the message `Premium access key is valid until…` and attaches the Premium components.
7. Releases HTTP objects and continues normal startup.

In this function, `Expiration` is used for display; no comparison with the current time was found. This does not establish that no other time checks exist elsewhere in the application. Key contents and server responses were outside the scope of the research.

## Modifying a local copy

The first patch replaces a call near the start of the function body with a branch to the existing Premium component creation code. Saving the startup argument, the prologue, and local-area initialization happen before the branch. Key reading, the HTTP request, and expiration formatting are skipped.

The second patch branches from the point after component attachment to the shared startup continuation. This avoids releasing HTTP objects that were never created. The original constructors, lazy initializers, epilogue, and register restoration remain intact. The activation request is omitted on this path; the patch does not block other network functionality.

The values below are **file offsets**, not virtual addresses. For PE and ELF, they do not necessarily equal RVAs.

| Platform | Branch to Premium attachment | Branch to startup continuation |
| --- | --- | --- |
| macos-arm64 | 0x2d1014 → 0x2d1294 | 0x2d12d4 → 0x2d1300 |
| macos-x64 | 0x2b9f1d → 0x2ba18a | 0x2ba1c2 → 0x2ba1ec |
| linux-arm64 | 0x385830 → 0x385ab8 | 0x385afc → 0x385b28 |
| linux-x64 | 0x36e05d → 0x36e2ca | 0x36e302 → 0x36e32c |
| windows-arm64 | 0x1582d0 → 0x158558 | 0x15859c → 0x1585c8 |
| windows-x64 | 0x120907 → 0x120b89 | 0x120bc1 → 0x120beb |

ARM64 uses four-byte `B` instructions. On x64, the first patch is a `JMP rel32` in place of a five-byte `CALL`; the second is a two-byte short `JMP` with a changed displacement. File sizes are preserved before re-signing. Branch targets were checked by independent decoding.

## Verification and limitations

All six files were checked for exact edits, preservation of the original, branch-target decoding, non-overlapping patches, rejection of unknown or modified files, and preservation of existing output files.

The macOS ARM64 and x64 builds were run without a key file and with external outbound connections blocked through `sandbox-exec`; localhost was allowed for interface inspection. The local page title was `AssetRipper Premium`. In control tests, the original builds displayed `AssetRipper Free`. The processes were stopped after testing. macOS x64 was tested through Rosetta on an ARM64 host.

Windows and Linux were checked statically; they were not run on their respective operating systems. Asset export was not tested. Results are in `../verification.json`.

The newer-activation patcher is tied to the full SHA-256 hashes of the six samples. Other builds require new analysis and a new profile. It deliberately does not transfer unknown function structures based on a single matching text string.

## Earlier build-expiration scheme

The April samples compared the current time with the DateTime constant `639163872000000000` (2026-06-07 00:00 UTC), despite their different build dates. ARM64: DateTime mask, constant load, `CMP`, `B.LT`. x64: mask, constant load, `CMP`, `JL`.

The patcher in `../legacy/` excludes the date value from its signature, checks the observed branch structure, and replaces the conditional branch with an unconditional branch to the same address. The date is decoded for the report. Six April files and synthetic copies with dates in 2025, 2027, and 2030 were checked. This patcher is not intended for the newer server-based activation.
