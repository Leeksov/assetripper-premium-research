#!/usr/bin/env python3
"""AssetRipper expiry-check patcher: Windows/Linux/macOS, x64/ARM64.
Python 3.9+, standard library only. Inspects by default; --output writes a copy.
Masked date profiles match the observed control flow, not arbitrary compiler output.
"""
import argparse
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ARM = bytes.fromhex('00f44092010098d241fab6f2e184d8f2c11be1f21f0001ebab000054')
UNIX_X64 = bytes.fromhex('48bfffffffffffffff3f4823f848b800c0d2b727c4de08483bf87c0e')
WIN_X64 = bytes.fromhex('48b9ffffffffffffff3f4823c848b800c0d2b727c4de08483bc87c0e')


def positions(data, pattern):
    start = 0
    while True:
        index = data.find(pattern, start)
        if index < 0:
            return
        yield index
        start = index + 1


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


def expiry_ticks(data, arch, branch):
    if arch == 'arm64':
        return sum(((struct.unpack_from('<I', data, branch - 20 + n * 4)[0] >> 5) & 0xffff)
                   << (16 * n) for n in range(4))
    return struct.unpack_from('<Q', data, branch - 11)[0]


def expiry_text(ticks):
    if not 0 < ticks <= 3155378975999999999:
        raise ValueError('Invalid DateTime threshold.')
    # DateTime uses 100 ns ticks; preserve the seventh fractional digit.
    dt = datetime(1, 1, 1) + timedelta(microseconds=ticks // 10)
    return dt.isoformat(timespec='microseconds') + str(ticks % 10) + 'Z'


def inspect(data):
    kind, arch, regions = layout(data)
    anchor = ARM[:4] if arch == 'arm64' else (WIN_X64[:15] if kind == 'windows' else UNIX_X64[:15])
    before, after = (bytes.fromhex('ab000054'), bytes.fromhex('05000014')) if arch == 'arm64' else (b'\x7c\x0e', b'\xeb\x0e')
    found, existing = [], []
    for start in positions(data, anchor):
        # Require the preceding call, complete comparison and both branch entries
        # to be inside a single executable region.
        left, right = (start - 4, start + 60) if arch == 'arm64' else (start - 5, start + 55)
        if not any(a <= left and right <= b for a, b in regions):
            continue
        if arch == 'arm64':
            if start % 4:
                continue
            word = lambda pos: struct.unpack_from('<I', data, pos)[0]
            if word(start - 4) & 0xfc000000 != 0x94000000:  # BL (time getter)
                continue
            # Ignore only imm16; retain MOVZ/MOVK, X1 and shifts 0/16/32/48.
            if any(word(start + 4 + n * 4) & 0xffe0001f != expected
                   for n, expected in enumerate((0xd2800001, 0xf2a00001, 0xf2c00001, 0xf2e00001))):
                continue
            if word(start + 20) != 0xeb01001f:  # CMP X0, X1
                continue
            branch = start + 24
            # Expired branch: ADRP X0; ADD X0,X0; BL; B join.
            # Before-expiry branch: ADRP X0; ADD X0,X0; BL; MOV X20,X0.
            if any(word(branch + n) & mask != value for n, mask, value in (
                    (4, 0x9f00001f, 0x90000000), (8, 0xffc003ff, 0x91000000),
                    (12, 0xfc000000, 0x94000000), (16, 0xfc000000, 0x14000000),
                    (20, 0x9f00001f, 0x90000000), (24, 0xffc003ff, 0x91000000),
                    (28, 0xfc000000, 0x94000000), (32, 0xffffffff, 0xaa0003f4))):
                continue
            # Require a forward join after the before-expiry branch entry.
            delta = word(branch + 16) & 0x03ffffff
            if delta & 0x02000000:
                delta -= 0x04000000
            join = branch + 16 + delta * 4
        else:
            if data[start - 5] != 0xe8:  # direct call (time getter)
                continue
            if data[start + 13:start + 15] != b'\x48\xb8':
                continue
            branch = start + 26
            cmp_code = b'\x48\x3b\xc8' if kind == 'windows' else b'\x48\x3b\xf8'
            lea_code = b'\x48\x8d\x0d' if kind == 'windows' else b'\x48\x8d\x3d'
            if data[branch - 3:branch] != cmp_code:
                continue
            if (data[branch + 2:branch + 5] != lea_code or data[branch + 9] != 0xe8
                    or data[branch + 14] != 0xeb
                    or data[branch + 16:branch + 19] != lea_code or data[branch + 23] != 0xe8):
                continue
            join = branch + 16 + struct.unpack_from('<b', data, branch + 15)[0]
        if not (right <= join <= branch + 512 and any(a <= join < b for a, b in regions)):
            continue
        try:
            expiry_text(expiry_ticks(data, arch, branch))
        except ValueError:
            continue
        instruction = data[branch:branch + len(before)]
        if instruction == before:
            found.append(branch)
        elif instruction == after:
            existing.append(branch)
    if existing:
        raise ValueError('Already-patched signature found; refusing further changes.')
    if len(found) != 1:
        raise ValueError(f'Expected exactly one validated masked signature; found {len(found)}. No output written.')
    return kind, arch, found[0], before, after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--output', type=Path, help='Write a new file; otherwise inspect only.')
    parser.add_argument('--sign', action='store_true', help='Ad-hoc sign a macOS output (requires macOS host).')
    args = parser.parse_args()
    source = args.binary.resolve(strict=True)
    data = source.read_bytes()
    kind, arch, offset, before, after = inspect(data)
    if args.sign and (sys.platform != 'darwin' or not args.output or kind != 'macos'):
        raise ValueError('--sign requires a macOS target, macOS host and --output.')
    report = {'profile': f'{kind}-{arch}-masked-date-v2', 'input': str(source),
              'input_sha256': hashlib.sha256(data).hexdigest(),
              'branch_file_offset': hex(offset), 'before': before.hex(), 'after': after.hex(),
              'expiry_utc': expiry_text(expiry_ticks(data, arch, offset)),
              'expiry_ticks': expiry_ticks(data, arch, offset),
              'runtime_premium_verified': False}
    if not args.output:
        report['mode'] = 'inspect-only'
        print(json.dumps(report, indent=2))
        return
    output = args.output.absolute()
    report_path = output.with_name(output.name + '.patch.json')
    if output.exists() or report_path.exists() or output.resolve() == source:
        raise ValueError('Output or report already exists; choose a new output path.')
    result = data[:offset] + after + data[offset + len(before):]
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as stream:
        stream.write(result)
    shutil.copymode(source, output)
    if kind != 'windows':
        output.chmod(output.stat().st_mode | 0o100)
    report['signature'] = ('invalidated; sign on macOS before use' if kind == 'macos'
                           else 'Authenticode not preserved if present' if kind == 'windows'
                           else 'not applicable')
    if args.sign:
        subprocess.run(['codesign', '--force', '--sign', '-', str(output)], check=True)
        subprocess.run(['codesign', '--verify', '--verbose', str(output)], check=True)
        report['signature'] = 'ad-hoc verified'
    final = output.read_bytes()
    if final[offset:offset + len(after)] != after:
        raise ValueError('Output verification failed.')
    if not args.sign and final != result:
        raise ValueError('Unexpected output changes.')
    report['output'] = str(output)
    report['output_sha256'] = hashlib.sha256(final).hexdigest()
    with report_path.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'Error: {error}', file=sys.stderr)
        sys.exit(1)
