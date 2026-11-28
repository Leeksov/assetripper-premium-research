# AssetRipper: expiration-check patcher

Requires Python 3.9+ and no third-party libraries. The script runs on Windows, Linux, and macOS. Supported target files are Windows PE, Linux ELF64, and thin macOS Mach-O64 executables on x64 and ARM64.

It was tested on six supplied builds from April 2026. All compare the current time with the fixed date 2026-06-07 00:00 UTC. The script replaces the conditional branch with an unconditional branch to the same destination, selecting the pre-expiration path.

## Version 2: search without a fixed date

The date value is no longer part of the signature. For x64, the 64-bit constant is masked; for ARM64, the imm16 fields of four MOVZ/MOVK instructions are masked. Registers, instruction types, and shifts remain part of the validation. The discovered date is extracted into `expiry_utc` and `expiry_ticks` in the JSON report.

The script also checks the preceding call, DateTime mask, comparison, conditional branch, instructions in both branches, and jump to the shared continuation. This validates a known machine-code structure; it does not prove the purpose of called functions in an arbitrary different program.

**Changing only the date does not require a new profile** if the compiler preserves the supported instruction sequence. A different register layout, number of constant-loading instructions, condition, branch length, or branch structure requires a profile update. If there is not exactly one valid match, the script changes nothing.

Copy creation, byte replacement, and preservation of originals were checked on the six real files. Test copies were checked with dates in 2025, 2027, and 2030, including 100 ns precision. The script was also checked for rejection of damaged structures, invalid dates, ambiguous matches, and repeated patching. These test copies are not independent new builds. Results are listed in `verification.json`.

The user confirmed that the previous patch worked on macOS. Version 2 changes how the check is found; the branch replacement on the supplied files is unchanged. Version 2 outputs were not run on every target operating system.

## Usage

Extract the original archive first. Pass the executable path, not the ZIP archive. Place the output copy beside the original executable so its libraries remain available.

Inspect a file without writing:

```sh
python3 patch.py "/path/AssetRipper.GUI.Premium"
```

macOS (ARM64 or x64), create a copy and sign it again:

```sh
python3 patch.py "/path/AssetRipper.GUI.Premium" --output "/path/AssetRipper.GUI.Premium.patched" --sign
```

Linux (ARM64 or x64):

```sh
python3 patch.py "/path/AssetRipper.GUI.Premium" --output "/path/AssetRipper.GUI.Premium.patched"
```

Windows (ARM64 or x64), in PowerShell:

```powershell
py -3 .\patch.py "C:\path\AssetRipper.GUI.Premium.exe" --output "C:\path\AssetRipper.GUI.Premium.patched.exe"
```

The script detects the platform and architecture from the file headers. It can patch a target for another platform on the current host. The `--sign` option works only on macOS and only for macOS targets. It creates a local ad-hoc signature; the developer's original signature is not preserved. Existing Windows Authenticode signatures are not preserved either.

Without `--output`, the script writes nothing. With `--output`, it creates a separate binary and a `.patch.json` report containing SHA-256 hashes, the offset, and replacement bytes. The original is unchanged, and existing output is not overwritten. A missing, ambiguous, or already modified signature causes rejection. The search is limited to executable regions of the file.

If the external signing command fails, the output copy may remain on disk without a successful JSON report. Use a different output filename when retrying.

To undo the change, use the original executable.
