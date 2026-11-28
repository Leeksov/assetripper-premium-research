# AssetRipper: running Premium locally

Patcher for six supplied builds dated August 24, 2026: Windows, Linux, and macOS on x64 and ARM64. It requires Python 3.9+ and no third-party libraries.

This patcher covers the newer activation scheme involving a key file and server. It does not use the older build-expiration patcher.

## What changes

In the verified startup function, the first branch goes to the existing code that creates and attaches the Premium components. It skips reading the key, making the validation request, and displaying the expiration date. The second branch goes to normal startup continuation, skipping cleanup of HTTP objects that were never created. The prologue, epilogue, and Premium component initialization remain intact.

The patcher does not block network access. It omits the activation request on this execution path; other application features may still connect to the network.

## Usage

Extract the AssetRipper archive. Pass the path to the executable, not the ZIP or TAR.XZ archive. Place the output copy beside the original so its libraries remain available. Keep `patch.py` and `profiles.json` in the same directory.

List supported platforms and SHA-256 hashes:

```sh
python3 patch.py --list
```

Inspect a file without writing:

```sh
python3 patch.py "/path/AssetRipper.GUI.Premium"
```

macOS ARM64 or x64:

```sh
python3 patch.py "/path/AssetRipper.GUI.Premium" --output "/path/AssetRipper.GUI.Premium.offline" --sign
```

Linux ARM64 or x64:

```sh
python3 patch.py "/path/AssetRipper.GUI.Premium" --output "/path/AssetRipper.GUI.Premium.offline"
```

Windows ARM64 or x64 (PowerShell):

```powershell
py -3 .\patch.py "C:\path\AssetRipper.GUI.Premium.exe" --output "C:\path\AssetRipper.GUI.Premium.offline.exe"
```

The script identifies the build automatically. You can run it on any of the three operating systems to process files for the other platforms. The `--sign` option requires macOS: it creates and verifies a new ad-hoc signature. Without it, the modified Mach-O signature is invalid; sign the copy on a Mac before running it. Any existing Windows Authenticode signature is not preserved.

The original remains unchanged. The output copy gets a neighboring `.patch.json` file with SHA-256 hashes and exact replacements. Existing files are not overwritten. To undo the change, use the original executable. If signing fails, the output copy may remain without a successful report; use a different output name when retrying.

## Scope of support

Only the six verified files listed in `profiles.json` are supported. The script checks the full SHA-256 hash, file format, architecture, original bytes, and whether the branches lie inside executable regions. It refuses unknown or already modified files without writing output. A new build requires separate analysis of the function and a new profile; there is no universal search for the newer server-based activation.

Static verification includes branch decoding, destination checks, exact byte changes, preservation of originals, rejection of unsupported or already patched files, and protection of existing outputs. Runtime verification details are in `verification.json`. Asset export was not tested.
