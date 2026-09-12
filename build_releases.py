#!/usr/bin/env python3
"""Build all six offline distributions from the supplied upstream archives.
Uses only Python's standard library. Run on macOS to sign both macOS builds.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

TARGETS = [
    ('macos-arm64', None),
    ('macos-x64', 'AssetRipper_mac_x64.tar.xz'),
    ('linux-arm64', 'AssetRipper_linux_arm64.tar.xz'),
    ('linux-x64', 'AssetRipper_linux_x64.tar.xz'),
    ('windows-arm64', 'AssetRipper_win_arm64.zip'),
    ('windows-x64', 'AssetRipper_win_x64.zip'),
]


def expected_files(platform):
    binary = 'AssetRipper.GUI.Premium' + ('.exe' if platform == 'windows' else '')
    libraries = (['capstone.dll', 'dxil-spirv-c-shared.dll', 'glslang.dll', 'spirv-cross.dll']
                 if platform == 'windows' else
                 ['lib' + n + ('.dylib' if platform == 'macos' else '.so')
                  for n in ['capstone', 'dxil-spirv-c-shared', 'glslang', 'spirv-cross']])
    return binary, {binary, 'compile_time.txt', *libraries}


def extract_files(archive, source_dir, dest, names):
    seen = set()
    def write(name, contents):
        if name in seen:
            raise ValueError('Duplicate archive member: ' + name)
        seen.add(name)
        (dest / name).write_bytes(contents)
    if archive is None:
        for name in sorted(names):
            write(name, (source_dir / name).read_bytes())
    elif archive.suffix == '.zip':
        with zipfile.ZipFile(archive) as z:
            for member in z.infolist():
                # Only exact distribution filenames, never filesystem paths.
                if member.filename in names and not member.is_dir():
                    write(member.filename, z.read(member))
    else:
        with tarfile.open(archive, 'r:*') as t:
            for member in t:
                if member.name in names and member.isfile():
                    with t.extractfile(member) as stream:
                        write(member.name, stream.read())
    if seen != names:
        raise ValueError('Missing distribution files: ' + ', '.join(sorted(names - seen)))


def package(stage, output, windows):
    if windows:
        with zipfile.ZipFile(output, 'x', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for p in sorted(stage.iterdir()):
                info = zipfile.ZipInfo(p.name, (2026, 8, 24, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                z.writestr(info, p.read_bytes())
    else:
        with output.open('xb') as raw:
            with gzip.GzipFile(filename='', fileobj=raw, mode='wb', compresslevel=6, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode='w') as t:
                    for p in sorted(stage.iterdir()):
                        info = t.gettarinfo(str(p), arcname=p.name)
                        info.uid = info.gid = 0
                        info.uname = info.gname = ''
                        info.mtime = 0
                        info.mode = 0o755 if p.name.startswith('AssetRipper.GUI') or p.suffix in ['.so', '.dylib'] else 0o644
                        with p.open('rb') as stream:
                            t.addfile(info, stream)


def build(args):
    if sys.platform != 'darwin':
        raise ValueError('Building all six release archives requires macOS for ad-hoc signing.')
    output = args.output.resolve()
    if output.exists() and any(output.iterdir()):
        raise ValueError('Output directory must be empty.')
    output.mkdir(parents=True, exist_ok=True)
    patcher = Path(__file__).with_name('patch.py')
    # Validate required inputs before producing any artifacts.
    for target, name in TARGETS:
        platform = target.split('-')[0]
        _, names = expected_files(platform)
        required = [args.input_dir / name] if name else [args.mac_arm64_dir / n for n in names]
        for p in required:
            if not p.is_file():
                raise ValueError('Missing input: ' + str(p))
    manifest = {'version': 'v1.0.0', 'builds': [], 'asset_export_tested': False}
    for target, name in TARGETS:
        print('Building ' + target, flush=True)
        platform = target.split('-')[0]
        binary, names = expected_files(platform)
        archive = args.input_dir / name if name else None
        with tempfile.TemporaryDirectory(prefix='assetripper-release-') as tmp:
            stage = Path(tmp)
            extract_files(archive, args.mac_arm64_dir, stage, names)
            upstream_members = {n: hashlib.sha256((stage / n).read_bytes()).hexdigest() for n in sorted(names)}
            original = stage / binary
            patched = stage / (binary + '.patched')
            command = [sys.executable, str(patcher), str(original), '--output', str(patched)]
            if platform == 'macos':
                command.append('--sign')
            run = subprocess.run(command, capture_output=True, text=True, check=True)
            report = json.loads(run.stdout)
            report.pop('input', None)
            report.pop('output', None)
            patched.replace(original)
            patched.with_name(patched.name + '.patch.json').unlink()
            (stage / 'PATCH-REPORT.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
            (stage / 'OFFLINE-README.txt').write_text(
                'AssetRipper Premium: offline startup copy, August 24 2026 build.\n'
                'Original executable filename and bundled libraries are retained.\n'
                'The startup access-key request is skipped. Other networking is unchanged.\n'
                'Patch details and input/output SHA-256: PATCH-REPORT.json.\n'
                'macOS ARM64/x64: startup tested without a key and with external connections denied.\n'
                'Windows/Linux: statically verified only. Asset export has not been tested.\n', encoding='utf-8')
            members = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in stage.iterdir()}
            for n in names - {binary}:
                if upstream_members[n] != members[n]:
                    raise ValueError('Bundled dependency changed: ' + n)
            filename = 'AssetRipper-offline-' + target + ('.zip' if platform == 'windows' else '.tar.gz')
            artifact = output / filename
            package(stage, artifact, platform == 'windows')
            manifest['builds'].append({'target': target, 'artifact': filename,
                'artifact_sha256': hashlib.sha256(artifact.read_bytes()).hexdigest(),
                'original_binary_sha256': upstream_members[binary],
                'patched_binary_sha256': members[binary], 'members': members,
                'upstream_archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest() if archive else None})
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    with (output / 'SHA256SUMS.txt').open('x', encoding='utf-8') as stream:
        for p in sorted(output.iterdir()):
            if p.name != 'SHA256SUMS.txt':
                stream.write(hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name + '\n')
    print('Completed: ' + str(output), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-dir', type=Path, required=True, help='Directory containing the five ZIP/TAR.XZ archives.')
    parser.add_argument('--mac-arm64-dir', type=Path, required=True, help='Unmodified extracted macOS ARM64 distribution.')
    parser.add_argument('--output', type=Path, required=True, help='New or empty release directory.')
    try:
        build(parser.parse_args())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'Error: {error}', file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr, file=sys.stderr)
        sys.exit(1)
