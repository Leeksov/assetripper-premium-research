#!/usr/bin/env python3
"""Offline startup patch for six verified AssetRipper builds. Python 3.9+.
Inspect by default; --output writes a separate executable. No network requests.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

def layout(data):
    def unpack(fmt, offset):
        if offset < 0 or offset + struct.calcsize(fmt) > len(data):
            raise ValueError('Truncated executable header.')
        return struct.unpack_from(fmt, data, offset)
    regions = []
    def region(offset, size):
        if offset + size > len(data):
            raise ValueError('Executable region outside file.')
        if size:
            regions.append((offset, offset + size))
    if data[:4] == bytes.fromhex('cffaedfe'):
        kind = 'macos'
        cpu = unpack('<I', 4)[0]
        arch = {0x0100000C: 'arm64', 0x01000007: 'x64'}.get(cpu)
        count, size = unpack('<II', 16)
        end = 32 + size
        if end > len(data):
            raise ValueError('Invalid Mach-O command table.')
        offset = 32
        for _ in range(count):
            cmd, length = unpack('<II', offset)
            if length < 8 or offset + length > end:
                raise ValueError('Invalid Mach-O load command.')
            if cmd == 0x19:
                if length < 72:
                    raise ValueError('Invalid Mach-O segment.')
                nsects = unpack('<I', offset + 64)[0]
                if 72 + 80 * nsects > length:
                    raise ValueError('Invalid Mach-O section table.')
                for n in range(nsects):
                    section = offset + 72 + n * 80
                    size = unpack('<Q', section + 40)[0]
                    file_offset = unpack('<I', section + 48)[0]
                    flags = unpack('<I', section + 64)[0]
                    if flags & 0x80000400:  # PURE_INSTRUCTIONS / SOME_INSTRUCTIONS
                        region(file_offset, size)
            offset += length
    elif data[:2] == b'MZ':
        kind = 'windows'
        pe = unpack('<I', 0x3c)[0]
        if data[pe:pe + 4] != b'PE\0\0':
            raise ValueError('Invalid PE signature.')
        machine, count = unpack('<HH', pe + 4)
        arch = {0x8664: 'x64', 0xAA64: 'arm64'}.get(machine)
        optional = unpack('<H', pe + 20)[0]
        if optional < 2 or unpack('<H', pe + 24)[0] != 0x20b:
            raise ValueError('Expected PE32+ executable.')
        for n in range(count):
            section = pe + 24 + optional + 40 * n
            size, offset = unpack('<II', section + 16)
            flags = unpack('<I', section + 36)[0]
            if flags & 0x20000000:
                region(offset, size)
    elif data[:4] == b'\x7fELF':
        kind = 'linux'
        if data[4:6] != b'\x02\x01':
            raise ValueError('Expected little-endian ELF64.')
        arch = {62: 'x64', 183: 'arm64'}.get(unpack('<H', 18)[0])
        table = unpack('<Q', 32)[0]
        size, count = unpack('<HH', 54)
        if size < 56 or count == 0xffff:
            raise ValueError('Unsupported ELF program headers.')
        for n in range(count):
            entry = table + n * size
            typ, flags, offset = unpack('<IIQ', entry)
            file_size = unpack('<Q', entry + 32)[0]
            if typ == 1 and flags & 1:
                region(offset, file_size)
    else:
        raise ValueError('Unsupported format; expected PE, ELF64 or thin Mach-O64.')
    if arch is None or not regions:
        raise ValueError('Unsupported architecture or no executable regions.')
    return kind, arch, regions



def load_profiles():
    return json.loads(Path(__file__).with_name('profiles.json').read_text(encoding='utf-8'))


def prepare(data):
    digest = hashlib.sha256(data).hexdigest()
    profiles = [p for p in load_profiles() if p['sha256'] == digest and p['size'] == len(data)]
    if len(profiles) != 1:
        raise ValueError('Unsupported or modified binary (including already-patched files). No output written.')
    profile = profiles[0]
    platform, arch, regions = layout(data)
    if (platform, arch) != (profile['platform'], profile['arch']):
        raise ValueError('Profile does not match executable format.')
    result = bytearray(data)
    used = set()
    for edit in profile['patches']:
        offset, target = edit['offset'], edit['target']
        before, after = bytes.fromhex(edit['before']), bytes.fromhex(edit['after'])
        if len(before) != len(after) or data[offset:offset+len(before)] != before:
            raise ValueError('Original bytes do not match profile.')
        if not any(a <= offset and offset+len(before) <= b and a <= target < b for a,b in regions):
            raise ValueError('Patch or destination outside executable region.')
        span = set(range(offset, offset+len(before)))
        if used & span:
            raise ValueError('Overlapping patches.')
        used |= span
        if arch == 'arm64':
            if offset % 4 or target % 4 or len(after) != 4:
                raise ValueError('Invalid ARM64 alignment.')
            expected = struct.pack('<I', 0x14000000 | (((target-offset)//4) & 0x3ffffff))
        elif len(after) == 5:
            expected = b'\xe9' + struct.pack('<i', target-offset-5)
        elif len(after) == 2:
            expected = b'\xeb' + struct.pack('<b', target-offset-2)
        else:
            raise ValueError('Unsupported instruction size.')
        if expected != after:
            raise ValueError('Incorrect branch destination in profile.')
        result[offset:offset+len(after)] = after
    return profile, bytes(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', type=Path)
    parser.add_argument('--list', action='store_true', help='List supported build hashes.')
    parser.add_argument('--output', type=Path, help='Write a copy; must not exist.')
    parser.add_argument('--sign', action='store_true', help='Ad-hoc sign macOS output on a macOS host.')
    args = parser.parse_args()
    if args.list:
        for p in load_profiles():
            print(p['id'], p['compile_time'], p['sha256'])
        return
    if args.binary is None:
        parser.error('binary is required unless --list is used')
    source = args.binary.resolve(strict=True)
    original = source.read_bytes()
    profile, result = prepare(original)
    if args.sign and (sys.platform != 'darwin' or profile['platform'] != 'macos' or not args.output):
        raise ValueError('--sign requires a macOS host, macOS target and --output.')
    report = {'profile': profile['id'], 'input': str(source), 'input_sha256': profile['sha256'],
              'patches': profile['patches'], 'mode': 'inspect-only' if not args.output else 'patched-copy',
              'runtime_tested_by_this_run': False}
    if not args.output:
        print(json.dumps(report, indent=2))
        return
    output = args.output.absolute()
    report_path = output.with_name(output.name + '.patch.json')
    if output.exists() or output.is_symlink() or report_path.exists() or report_path.is_symlink() or output.resolve() == source:
        raise ValueError('Output or report already exists; choose another path.')
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as stream:
        stream.write(result)
    shutil.copymode(source, output)
    if profile['platform'] != 'windows':
        output.chmod(output.stat().st_mode | 0o100)
    report['signature'] = ('invalidated; sign on macOS before launching' if profile['platform'] == 'macos'
                           else 'Authenticode not preserved if present' if profile['platform'] == 'windows'
                           else 'not applicable')
    if args.sign:
        subprocess.run(['codesign','--force','--sign','-',str(output)],check=True)
        subprocess.run(['codesign','--verify','--verbose',str(output)],check=True)
        report['signature'] = 'ad-hoc verified'
    final = output.read_bytes()
    if not args.sign and final != result:
        raise ValueError('Output verification failed.')
    for edit in profile['patches']:
        offset = edit['offset']; after = bytes.fromhex(edit['after'])
        if final[offset:offset+len(after)] != after:
            raise ValueError('Patch verification failed after signing.')
    if hashlib.sha256(source.read_bytes()).hexdigest() != profile['sha256']:
        raise ValueError('Input changed during processing.')
    report.update(output=str(output), output_sha256=hashlib.sha256(final).hexdigest())
    with report_path.open('x',encoding='utf-8') as stream:
        json.dump(report,stream,indent=2)
    print(json.dumps(report,indent=2))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, struct.error, subprocess.CalledProcessError) as error:
        print(f'Error: {error}',file=sys.stderr)
        sys.exit(1)
