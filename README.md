# AssetRipper Premium: research and local execution

Research on two AssetRipper Premium activation schemes and patchers for local copies. The main patcher supports six supplied builds dated **August 24, 2026**: Windows, Linux, and macOS on x64 and ARM64.

## Contents

- [Activation research](research/activation.md): check sequence, startup function, offsets, and limits of the findings.
- [patch.py](patch.py) and [profiles.json](profiles.json): patcher for the newer activation scheme, with SHA-256 verification.
- [Patcher guide](PATCHER.md): instructions for each platform.
- [build_releases.py](build_releases.py): builds all six distributions from the original archives.
- [verification.json](verification.json): static verification and macOS runtime results.
- [legacy](legacy/): earlier build-expiration patcher with a masked date.

## Patch a single file

Requires Python 3.9+ and no third-party dependencies. Extract the original archive and place the output copy beside the original executable so its libraries remain available.

```sh
python3 patch.py --list
python3 patch.py /path/AssetRipper.GUI.Premium
python3 patch.py /path/AssetRipper.GUI.Premium --output /path/AssetRipper.GUI.Premium.offline --sign
```

Use `--sign` only for macOS files on a macOS host. Omit it for Linux. On Windows, use `py -3` and the filename `AssetRipper.GUI.Premium.exe`. Without `--output`, the script only inspects the file.

The originals are not changed. Unknown or already modified binaries are rejected. A different build requires a new profile after analysis; the newer server-based activation is not located through a universal signature.

## Build release archives

On macOS, so both macOS versions can be signed again:

```sh
python3 build_releases.py \
  --input-dir /path/to/original-archives \
  --mac-arm64-dir /path/to/original/AssetRipper_mac_arm64 \
  --output release-assets
```

The input must include `AssetRipper_mac_x64.tar.xz`, `AssetRipper_linux_x64.tar.xz`, `AssetRipper_linux_arm64.tar.xz`, `AssetRipper_win_x64.zip`, `AssetRipper_win_arm64.zip`, and the extracted original macOS ARM64 directory. The output directory must be empty.

Each archive contains the executable under its original name, four standard libraries, the build date, and a patch report. The build also creates `manifest.json` and `SHA256SUMS.txt`. macOS and Linux outputs use TAR.GZ with executable permissions; Windows outputs use ZIP. Key files, logs, IDA databases, and user settings are excluded.

## Verification

```sh
python3 -m unittest discover -s tests -v
```

The bytes and branch destinations were checked for all six original files. The macOS ARM64 and x64 builds were launched without a key and with external connections blocked: the interface showed Premium, while the originals showed Free in control tests. Windows and Linux were checked statically. Asset export was not tested.

The patch omits the activation request from the analyzed startup path; other network functionality is unchanged.
