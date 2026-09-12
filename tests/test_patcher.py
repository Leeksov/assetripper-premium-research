import contextlib
import hashlib
import importlib.util
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch as mock_patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('patcher', ROOT / 'patch.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def fixture():
    data = bytearray(512)
    struct.pack_into('<IIIIIIII', data, 0, 0xfeedfacf, 0x0100000c, 0, 2, 1, 152, 0, 0)
    struct.pack_into('<II', data, 32, 0x19, 152)
    struct.pack_into('<I', data, 32 + 64, 1)
    section = 32 + 72
    struct.pack_into('<Q', data, section + 40, 256)
    struct.pack_into('<I', data, section + 48, 256)
    struct.pack_into('<I', data, section + 64, 0x80000000)
    struct.pack_into('<II', data, 256, 0x94000001, 0x14000001)
    edits = []
    for offset, target in [(256, 384), (260, 448)]:
        edits.append({'offset': offset, 'target': target, 'before': data[offset:offset+4].hex(),
                      'after': struct.pack('<I', 0x14000000 | ((target-offset)//4)).hex()})
    profile = {'id': 'test-arm64', 'platform': 'macos', 'arch': 'arm64', 'size': len(data),
               'sha256': hashlib.sha256(data).hexdigest(), 'patches': edits}
    return bytes(data), profile


class PatcherTests(unittest.TestCase):
    def test_all_real_profiles_encode_expected_branches(self):
        profiles = p.load_profiles()
        self.assertEqual(len(profiles), 6)
        for profile in profiles:
            self.assertEqual(len(profile['sha256']), 64)
            self.assertEqual(len(profile['patches']), 2)
            for e in profile['patches']:
                b = bytes.fromhex(e['after'])
                if profile['arch'] == 'arm64':
                    value = struct.unpack('<I', b)[0]
                    self.assertEqual(value >> 26, 5)
                    delta = value & 0x3ffffff
                    if delta & 0x2000000:
                        delta -= 0x4000000
                    dest = e['offset'] + delta * 4
                else:
                    self.assertIn(b[0], [0xe9, 0xeb])
                    delta = struct.unpack('<i' if len(b) == 5 else '<b', b[1:])[0]
                    dest = e['offset'] + len(b) + delta
                self.assertEqual(dest, e['target'])

    def test_copy_changes_only_declared_bytes(self):
        data, profile = fixture()
        with mock_patch.object(p, 'load_profiles', return_value=[profile]):
            _, result = p.prepare(data)
            allowed = {i for e in profile['patches'] for i in range(e['offset'], e['offset'] + 4)}
            self.assertEqual(len(data), len(result))
            self.assertTrue(all(i in allowed for i, (a, b) in enumerate(zip(data, result)) if a != b))
            with self.assertRaises(ValueError):
                p.prepare(result)
            with self.assertRaises(ValueError):
                p.prepare(data[:-1])

    def test_invalid_destination_and_original_bytes(self):
        for mode in ['target', 'before', 'overlap']:
            data, profile = fixture()
            if mode == 'target':
                profile['patches'][0]['target'] = 32
            elif mode == 'before':
                profile['patches'][0]['before'] = 'ffffffff'
            else:
                profile['patches'][1] = dict(profile['patches'][0])
            with mock_patch.object(p, 'load_profiles', return_value=[profile]):
                with self.assertRaises(ValueError):
                    p.prepare(data)

    def test_cli_preserves_input_and_existing_output(self):
        data, profile = fixture()
        with tempfile.TemporaryDirectory() as d:
            source = Path(d) / 'input'
            output = Path(d) / 'output'
            source.write_bytes(data)
            args = ['patch.py', str(source), '--output', str(output)]
            with mock_patch.object(p, 'load_profiles', return_value=[profile]), mock_patch.object(sys, 'argv', args), contextlib.redirect_stdout(io.StringIO()):
                p.main()
                first = output.read_bytes()
                self.assertEqual(source.read_bytes(), data)
                with self.assertRaises(ValueError):
                    p.main()
                self.assertEqual(output.read_bytes(), first)


if __name__ == '__main__':
    unittest.main()
