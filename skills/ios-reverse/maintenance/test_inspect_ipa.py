#!/usr/bin/env python3
"""合成格式回归测试，不代表真实 IPA、签名或设备验收。"""

import hashlib
import datetime
import importlib.util
import json
import plistlib
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'inspect_ipa.py'
SPEC = importlib.util.spec_from_file_location('ios_inspector', SCRIPT)
INSPECTOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSPECTOR)


def thin(endian='<', bits=64, cryptid=0, platform=2, cpu=0x0100000C, subtype=0,
         encryption=True, signature=None, code_signature=True):
    header_size = 32 if bits == 64 else 28
    commands = []
    commands.append(struct.pack(endian + 'II16s', 0x1B, 24, bytes(range(16))))
    commands.append(struct.pack(endian + 'IIIIII', 0x32, 24, platform, 0x100200, 0x110000, 0))
    if encryption:
        if bits == 64:
            commands.append(struct.pack(endian + 'IIIIII', 0x2C, 24, 0, 0, cryptid, 0))
        else:
            commands.append(struct.pack(endian + 'IIIII', 0x21, 20, 0, 0, cryptid))
    if code_signature:
        offset = header_size + sum(len(command) for command in commands) + 16 if signature else 0
        commands.append(struct.pack(endian + 'IIII', 0x1D, 16, offset, len(signature or b'')))
    body = b''.join(commands)
    header = struct.pack(endian + 'IiiIIII', 0xFEEDFACF if bits == 64 else 0xFEEDFACE,
                         cpu, subtype, 2, len(commands), len(body), 0)
    return header + (b'\0' * 4 if header_size == 32 else b'') + body + (signature or b'')


def fat(fat64=False, endian='>', signature=None):
    slices = [thin(signature=signature), thin(cpu=0x01000007, platform=7, signature=signature)]
    positions = [4096, 8192]
    header = struct.pack(endian + 'II', 0xCAFEBABF if fat64 else 0xCAFEBABE, 2)
    entries = []
    for cpu, offset, payload in zip([0x0100000C, 0x01000007], positions, slices):
        fields = (cpu, 0, offset, len(payload), 12, 0) if fat64 else (cpu, 0, offset, len(payload), 12)
        entries.append(struct.pack(endian + ('iiQQII' if fat64 else 'iiIII'), *fields))
    data = bytearray(header + b''.join(entries))
    for offset, payload in zip(positions, slices):
        data.extend(b'\0' * (offset - len(data)))
        data.extend(payload)
    return bytes(data)


def info(executable='Demo', binary=False):
    return plistlib.dumps({'CFBundleIdentifier': 'test.synthetic.demo', 'CFBundleExecutable': executable,
                           'CFBundleVersion': '1'}, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)


def blob(magic, payload):
    return struct.pack('>II', magic, 8 + len(payload)) + payload


def superblob(entries):
    offset = 12 + 8 * len(entries)
    indexes, payloads = [], []
    for slot, payload in entries:
        indexes.append(struct.pack('>II', slot, offset))
        payloads.append(payload)
        offset += len(payload)
    return struct.pack('>III', 0xFADE0CC0, offset, len(entries)) + b''.join(indexes + payloads)


def xml_signature(value):
    return superblob([(5, blob(0xFADE7171, plistlib.dumps(value)))])


def signature_result(payload):
    return INSPECTOR.inspect_macho(payload)['slices'][0]['code_signatures'][0]['entitlements']


class EntitlementsTests(unittest.TestCase):
    def test_xml_preserves_types_in_all_thin_formats(self):
        value = {'application-identifier': 'TEAM.test.synthetic.demo', 'get-task-allow': False,
                 'keychain-access-groups': ['TEAM.test.synthetic.demo'], 'test.integer': 3,
                 'test.nested': {'enabled': True}, 'error': 'ordinary declared value'}
        for endian in ('<', '>'):
            for bits in (32, 64):
                payload = thin(endian=endian, bits=bits, signature=xml_signature(value))
                parsed = INSPECTOR.inspect_macho(payload)
                result = signature_result(payload)
                self.assertEqual(result['xml']['value'], value)
                self.assertEqual(result['status'], 'xml-parsed')
                self.assertFalse(INSPECTOR.has_partial_errors(parsed))

    def test_signature_offsets_are_slice_relative(self):
        for fat64 in (False, True):
            for endian in ('<', '>'):
                parsed = INSPECTOR.inspect_macho(fat(fat64, endian, xml_signature({'flag': True})))
                for part in parsed['slices']:
                    self.assertTrue(part['code_signatures'][0]['entitlements']['xml']['value']['flag'])

    def test_json_representation_of_data_and_date(self):
        value = {'data': b'\x00\xff', 'date': datetime.datetime(2026, 1, 2, 3, 4, 5)}
        parsed = signature_result(thin(signature=xml_signature(value)))['xml']['value']
        self.assertEqual(parsed['data'], {'plist_type': 'data', 'base64': 'AP8='})
        self.assertEqual(parsed['date'], {'plist_type': 'date', 'iso8601': '2026-01-02T03:04:05'})
        json.dumps(parsed)

    def test_absent_empty_and_missing_command_are_distinct(self):
        self.assertEqual(signature_result(thin(signature=superblob([])))['status'], 'absent')
        self.assertEqual(signature_result(thin())['status'], 'empty-signature-region')
        parsed = INSPECTOR.inspect_macho(thin(code_signature=False))
        self.assertEqual(parsed['slices'][0]['code_signatures'], [])

    def test_der_only_is_explicitly_unsupported(self):
        signature = superblob([(7, blob(0xFADE7172, b'\x31\x00'))])
        result = signature_result(thin(signature=signature))
        self.assertEqual(result['status'], 'der-present-unsupported')
        self.assertEqual(result['xml']['status'], 'absent')
        self.assertEqual(result['der']['status'], 'present-unsupported')

    def test_xml_with_der_does_not_claim_der_decoded(self):
        signature = superblob([(5, blob(0xFADE7171, plistlib.dumps({'flag': True}))),
                               (7, blob(0xFADE7172, b'\x31\x00'))])
        result = signature_result(thin(signature=signature))
        self.assertEqual(result['status'], 'xml-parsed')
        self.assertEqual(result['der']['status'], 'present-unsupported')

    def test_unknown_signature_format_is_not_absent(self):
        result = signature_result(thin(signature=blob(0x12345678, b'')))
        self.assertEqual(result['status'], 'unsupported-signature-format')

    def test_malformed_signature_is_local_not_lost_macho(self):
        for signature in (b'x', struct.pack('>II', 0xFADE0CC0, 10000),
                          struct.pack('>III', 0xFADE0CC0, 12, 1),
                          struct.pack('>III', 0xFADE0CC0, 12, 4097)):
            parsed = INSPECTOR.inspect_macho(thin(signature=signature))
            self.assertEqual(parsed['slices'][0]['code_signatures'][0]['entitlements']['status'],
                             'malformed')
            self.assertTrue(parsed['slices'][0]['uuids'])
            self.assertTrue(INSPECTOR.has_partial_errors(parsed))

    def test_duplicate_slots_rejected(self):
        item = blob(0xFADE7171, plistlib.dumps({}))
        result = signature_result(thin(signature=superblob([(5, item), (5, item)])))
        self.assertIn('duplicate', result['error'])

    def test_signature_index_limit_is_not_claimed_as_malformed(self):
        signature = superblob([(slot, blob(0xFADE0C02, b'')) for slot in range(4097)])
        payload = thin(signature=signature)
        result = signature_result(payload)
        self.assertEqual(result['status'], 'index-limit-exceeded')
        self.assertEqual(result['entry_count'], 4097)
        self.assertTrue(INSPECTOR.has_partial_errors(INSPECTOR.inspect_macho(payload)))

    def test_index_overlap_and_child_range_rejected(self):
        valid = superblob([(5, blob(0xFADE7171, plistlib.dumps({})))])
        for offset in (0, len(valid) + 1):
            payload = bytearray(valid)
            struct.pack_into('>I', payload, 16, offset)
            self.assertEqual(signature_result(thin(signature=bytes(payload)))['status'], 'malformed')

    def test_overlapping_blobs_rejected(self):
        payload = bytearray(superblob([(0, blob(0xFADE0C02, b'')),
                                      (7, blob(0xFADE7172, b'\x31\x00'))]))
        struct.pack_into('>I', payload, 24, 28)
        self.assertIn('overlapping', signature_result(thin(signature=bytes(payload)))['error'])

    def test_wrong_slot_magic_and_invalid_plist_rejected(self):
        for slot, magic, payload in [(5, 0xFADE7172, b'x'), (7, 0xFADE7171, b'x'),
                                     (5, 0xFADE7171, b'<plist><dict>'),
                                     (5, 0xFADE7171, plistlib.dumps(['not a dictionary'])),
                                     (5, 0xFADE7171, plistlib.dumps({}, fmt=plistlib.FMT_BINARY))]:
            signature = superblob([(slot, blob(magic, payload))])
            self.assertEqual(signature_result(thin(signature=signature))['status'], 'malformed')


class MachOTests(unittest.TestCase):
    def test_thin_endian_and_width(self):
        for endian in ('<', '>'):
            for bits in (32, 64):
                with self.subTest(endian=endian, bits=bits):
                    result = INSPECTOR.inspect_macho(thin(endian=endian, bits=bits))['slices'][0]
                    self.assertEqual(result['bits'], bits)
                    self.assertEqual(result['uuids'], ['00010203-0405-0607-0809-0a0b0c0d0e0f'])
                    self.assertEqual(result['build_versions'][0]['platform'], 'ios')

    def test_arm64e_subtype(self):
        result = INSPECTOR.inspect_macho(thin(subtype=2))['slices'][0]
        self.assertEqual(result['architecture'], 'arm64e')

    def test_encryption_states_are_distinct(self):
        for payload, expected in [(thin(), 'zero-cryptid'), (thin(cryptid=1), 'nonzero-cryptid'),
                                  (thin(encryption=False), 'no-encryption-command')]:
            self.assertEqual(INSPECTOR.inspect_macho(payload)['slices'][0]['encryption_declaration'], expected)

    def test_unknown_platform_is_not_inferred(self):
        result = INSPECTOR.inspect_macho(thin(platform=99))['slices'][0]['build_versions'][0]
        self.assertEqual((result['platform'], result['platform_id']), ('unknown', 99))

    def test_fat_all_formats(self):
        for fat64 in (False, True):
            for endian in ('<', '>'):
                with self.subTest(fat64=fat64, endian=endian):
                    result = INSPECTOR.inspect_macho(fat(fat64, endian))
                    self.assertEqual([s['offset'] for s in result['slices']], [4096, 8192])
                    self.assertEqual(result['slices'][1]['build_versions'][0]['platform'], 'ios-simulator')

    def test_truncation_rejected(self):
        for payload in (b'', b'nope', thin()[:20], fat()[:25]):
            with self.subTest(length=len(payload)), self.assertRaises(INSPECTOR.InspectionError):
                INSPECTOR.inspect_macho(payload)

    def test_zero_command_size_rejected(self):
        payload = bytearray(thin())
        struct.pack_into('<I', payload, 36, 0)
        with self.assertRaises(INSPECTOR.InspectionError):
            INSPECTOR.inspect_macho(bytes(payload))

    def test_encryption_range_rejected(self):
        payload = bytearray(thin())
        struct.pack_into('<II', payload, 32 + 24 + 24 + 8, 100000, 4)
        with self.assertRaises(INSPECTOR.InspectionError):
            INSPECTOR.inspect_macho(bytes(payload))

    def test_signature_range_rejected(self):
        payload = bytearray(thin())
        struct.pack_into('<II', payload, len(payload) - 8, 100000, 8)
        with self.assertRaises(INSPECTOR.InspectionError):
            INSPECTOR.inspect_macho(bytes(payload))

    def test_fat_overlap_rejected(self):
        payload = bytearray(fat())
        struct.pack_into('>I', payload, 8 + 20 + 8, 4096)
        with self.assertRaises(INSPECTOR.InspectionError):
            INSPECTOR.inspect_macho(bytes(payload))

    def test_fat_cpu_mismatch_rejected(self):
        payload = bytearray(fat())
        struct.pack_into('>i', payload, 8, 12)
        with self.assertRaises(INSPECTOR.InspectionError):
            INSPECTOR.inspect_macho(bytes(payload))


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='ios-reverse-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def make_ipa(self, entries=None):
        path = self.root / 'synthetic.ipa'
        if entries is None:
            entries = [('Payload/Demo.app/Info.plist', info(binary=True)),
                       ('Payload/Demo.app/Demo', thin())]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                for name, payload in entries:
                    archive.writestr(name, payload)
        return path

    def test_ipa_binary_plist_and_hash(self):
        path = self.make_ipa()
        original = path.read_bytes()
        result = INSPECTOR.inspect_path(path, 1024 * 1024)
        self.assertEqual(result['sha256'], hashlib.sha256(original).hexdigest())
        self.assertEqual(result['bundles'][0]['info']['CFBundleIdentifier'], 'test.synthetic.demo')
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['synthetic.ipa'])

    def test_direct_extension_has_own_result(self):
        path = self.make_ipa([('Payload/Demo.app/Info.plist', info()), ('Payload/Demo.app/Demo', thin()),
                              ('Payload/Demo.app/PlugIns/Share.appex/Info.plist', info('Share')),
                              ('Payload/Demo.app/PlugIns/Share.appex/Share', thin(cryptid=1))])
        result = INSPECTOR.inspect_path(path, 1024 * 1024)
        self.assertEqual(len(result['bundles']), 2)
        self.assertEqual(result['bundles'][1]['executable']['slices'][0]['encryption_declaration'],
                         'nonzero-cryptid')

    def test_duplicate_zip_name_rejected(self):
        path = self.make_ipa([('Payload/Demo.app/Info.plist', info())] * 2)
        with self.assertRaisesRegex(INSPECTOR.InspectionError, 'duplicate'):
            INSPECTOR.inspect_path(path, 1024 * 1024)

    def test_unsafe_paths_rejected(self):
        for name in ('../outside', '/outside', 'C:/outside', 'Payload\\outside', 'Payload/./outside'):
            with self.subTest(name=name), self.assertRaises(INSPECTOR.InspectionError):
                INSPECTOR.inspect_path(self.make_ipa([(name, b'x')]), 1024 * 1024)
        self.assertFalse((self.root.parent / 'outside').exists())

    def test_executable_traversal_is_local_error(self):
        path = self.make_ipa([('Payload/Demo.app/Info.plist', info('../outside'))])
        result = INSPECTOR.inspect_path(path, 1024 * 1024)
        self.assertIn('plain filename', result['bundles'][0]['error'])

    def test_missing_executable_is_not_silent(self):
        path = self.make_ipa([('Payload/Demo.app/Info.plist', info())])
        self.assertIn('missing ZIP member', INSPECTOR.inspect_path(path, 1024 * 1024)['bundles'][0]['error'])

    def test_malformed_plist_is_local_error(self):
        for payload in (b'<plist><dict><key>x</key>', b'not plist', b'bplist00bad'):
            with self.subTest(payload=payload):
                path = self.make_ipa([('Payload/Demo.app/Info.plist', payload)])
                self.assertIn('error', INSPECTOR.inspect_path(path, 1024 * 1024)['bundles'][0])

    def test_nontext_identity_is_explicit_error(self):
        payload = plistlib.dumps({'CFBundleExecutable': 'Demo', 'CFBundleIdentifier': b'not a string'})
        path = self.make_ipa([('Payload/Demo.app/Info.plist', payload)])
        result = INSPECTOR.inspect_path(path, 1024 * 1024)
        self.assertIn('unexpected plist field type', result['bundles'][0]['error'])

    def test_member_limit_is_explicit(self):
        result = INSPECTOR.inspect_path(self.make_ipa(), 16)
        self.assertIn('read limit', result['bundles'][0]['error'])

    def test_selected_zip_symlink_is_rejected(self):
        link = zipfile.ZipInfo('Payload/Demo.app/Demo')
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        path = self.make_ipa([('Payload/Demo.app/Info.plist', info()), (link, b'outside')])
        self.assertIn('symbolic link', INSPECTOR.inspect_path(path, 1024 * 1024)['bundles'][0]['error'])

    def test_app_directory_and_raw_macho(self):
        app = self.root / 'Demo.app'
        app.mkdir()
        (app / 'Info.plist').write_bytes(info())
        (app / 'Demo').write_bytes(thin())
        self.assertIn('executable', INSPECTOR.inspect_path(app, 1024 * 1024)['bundles'][0])
        self.assertEqual(INSPECTOR.inspect_path(app / 'Demo', 1024 * 1024)['kind'], 'macho')

    def test_app_escape_symlink_when_supported(self):
        app = self.root / 'Demo.app'
        app.mkdir()
        (app / 'Info.plist').write_bytes(info())
        outside = self.root / 'outside-macho'
        outside.write_bytes(thin())
        try:
            (app / 'Demo').symlink_to(outside)
        except OSError as exc:
            self.skipTest(f'host cannot create symlink: {exc}')
        self.assertIn('escapes app root', INSPECTOR.inspect_path(app, 1024 * 1024)['bundles'][0]['error'])

    def test_cli_help_and_failure_exit(self):
        help_run = subprocess.run([sys.executable, '-B', str(SCRIPT), '--help'], capture_output=True)
        self.assertEqual(help_run.returncode, 0)
        failure = subprocess.run([sys.executable, '-B', str(SCRIPT), str(self.root / 'missing')],
                                 capture_output=True)
        self.assertEqual(failure.returncode, 2)
        self.assertIn('error', json.loads(failure.stderr))

    def test_cli_success_and_partial_exit(self):
        for entries, code in [(None, 0), ([('Payload/Demo.app/Info.plist', info())], 1)]:
            path = self.make_ipa(entries)
            result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(path)], capture_output=True)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertIn('limits', json.loads(result.stdout))

    def test_configuration_fields_preserve_declared_values(self):
        config = {
            'CFBundleURLTypes': [{'CFBundleURLName': 'test.demo', 'CFBundleURLSchemes': ['demo']}],
            'LSApplicationQueriesSchemes': ['other'],
            'NSAppTransportSecurity': {'NSAllowsArbitraryLoads': False},
            'UIBackgroundModes': ['fetch'], 'BGTaskSchedulerPermittedIdentifiers': ['test.task'],
            'UIApplicationSceneManifest': {'UIApplicationSupportsMultipleScenes': True},
            'NSExtension': {'NSExtensionPointIdentifier': 'com.apple.share-services'},
            'UIMainStoryboardFile': 'Main', 'UILaunchStoryboardName': 'Launch',
            'NSCameraUsageDescription': 'Synthetic fixture camera purpose',
            'NSLocationTemporaryUsageDescriptionDictionary': {'Fixture': 'Synthetic purpose'},
        }
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            payload = plistlib.loads(info())
            payload.update(config)
            payload['UnselectedFixtureField'] = 'not a selected configuration field'
            path = self.make_ipa([('Payload/Demo.app/Info.plist', plistlib.dumps(payload, fmt=fmt)),
                                  ('Payload/Demo.app/Demo', thin())])
            bundle = INSPECTOR.inspect_path(path, 1024 * 1024)['bundles'][0]
            self.assertEqual(bundle['configuration'], config)
            self.assertEqual(bundle['configuration_type_errors'], [])

    def test_absent_configuration_is_not_default_authorization(self):
        bundle = INSPECTOR.inspect_path(self.make_ipa(), 1024 * 1024)['bundles'][0]
        self.assertEqual(bundle['configuration'], {})
        self.assertNotIn('NSAppTransportSecurity', bundle['configuration'])

    def test_bad_configuration_type_keeps_executable_and_cli_partial(self):
        payload = plistlib.loads(info())
        payload.update({'NSAppTransportSecurity': 'incorrect type', 'NSCameraUsageDescription': 123})
        path = self.make_ipa([('Payload/Demo.app/Info.plist', plistlib.dumps(payload)),
                              ('Payload/Demo.app/Demo', thin())])
        bundle = INSPECTOR.inspect_path(path, 1024 * 1024)['bundles'][0]
        self.assertEqual(set(bundle['configuration_type_errors']),
                         {'NSAppTransportSecurity', 'NSCameraUsageDescription'})
        self.assertIn('executable', bundle)
        result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(path)], capture_output=True)
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_zip_framework_inventory_implicit_directories_and_extension_ownership(self):
        path = self.make_ipa([
            ('Payload/Demo.app/Info.plist', info()), ('Payload/Demo.app/Demo', thin()),
            ('Payload/Demo.app/Frameworks/Engine.framework/Engine', b'not parsed by inventory'),
            ('Payload/Demo.app/Frameworks/Engine.framework/Resources/Info.plist', b'x'),
            ('Payload/Demo.app/Frameworks/Helper.dylib', b'not parsed by inventory'),
            ('Payload/Demo.app/Other/Hidden.framework/Hidden', b'outside direct scope'),
            ('Payload/Demo.app/PlugIns/Share.appex/Info.plist', info('Share')),
            ('Payload/Demo.app/PlugIns/Share.appex/Share', thin()),
            ('Payload/Demo.app/PlugIns/Share.appex/Frameworks/ShareSDK.framework/ShareSDK', b'x'),
        ])
        result = INSPECTOR.inspect_path(path, 1024 * 1024)
        main, extension = result['bundles']
        self.assertEqual([item['path'] for item in main['embedded_code']],
                         ['Payload/Demo.app/Frameworks/Engine.framework',
                          'Payload/Demo.app/Frameworks/Helper.dylib'])
        self.assertEqual([item['kind'] for item in main['embedded_code']], ['framework', 'dylib'])
        self.assertEqual(len(extension['embedded_code']), 1)
        self.assertTrue(extension['embedded_code'][0]['path'].endswith('ShareSDK.framework'))
        self.assertFalse(INSPECTOR.has_partial_errors(result))

    def test_framework_zip_symlink_is_reported_without_following(self):
        link = zipfile.ZipInfo('Payload/Demo.app/Frameworks/Linked.framework')
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        path = self.make_ipa([('Payload/Demo.app/Info.plist', info()),
                              ('Payload/Demo.app/Demo', thin()), (link, b'../../outside')])
        result = INSPECTOR.inspect_path(path, 1024 * 1024)
        self.assertTrue(result['bundles'][0]['embedded_code'][0]['symbolic_link'])

    def test_app_framework_inventory_is_names_only(self):
        app = self.root / 'Demo.app'
        app.mkdir()
        (app / 'Info.plist').write_bytes(info())
        (app / 'Demo').write_bytes(thin())
        frameworks = app / 'Frameworks'
        frameworks.mkdir()
        (frameworks / 'Engine.framework').mkdir()
        (frameworks / 'Engine.framework' / 'Engine').write_bytes(b'not parsed')
        (frameworks / 'Helper.dylib').write_bytes(b'not parsed')
        bundle = INSPECTOR.inspect_path(app, 1024 * 1024)['bundles'][0]
        self.assertEqual([item['path'] for item in bundle['embedded_code']],
                         ['Frameworks/Engine.framework', 'Frameworks/Helper.dylib'])
        self.assertIn('executable', bundle)

    def test_framework_directory_symlink_rejected_when_supported(self):
        app = self.root / 'Demo.app'
        app.mkdir()
        (app / 'Info.plist').write_bytes(info())
        (app / 'Demo').write_bytes(thin())
        outside = self.root / 'outside-frameworks'
        outside.mkdir()
        try:
            (app / 'Frameworks').symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f'host cannot create symlink: {exc}')
        result = INSPECTOR.inspect_path(app, 1024 * 1024)
        self.assertIn('symbolic link', result['bundles'][0]['error'])

    def test_cli_signature_error_and_unsupported_states(self):
        for payload, code in [(b'bad signature', 1),
                               (superblob([(7, blob(0xFADE7172, b'\x31\x00'))]), 0)]:
            with self.subTest(code=code):
                path = self.root / 'signed-fixture'
                path.write_bytes(thin(signature=payload))
                result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(path)],
                                        capture_output=True)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn('slices', json.loads(result.stdout))

    def test_ipa_entitlements_and_local_error_preserve_identity(self):
        for signature, status in [(xml_signature({'get-task-allow': False}), 'xml-parsed'),
                                  (b'bad signature', 'malformed')]:
            path = self.make_ipa([('Payload/Demo.app/Info.plist', info()),
                                  ('Payload/Demo.app/Demo', thin(signature=signature))])
            result = INSPECTOR.inspect_path(path, 1024 * 1024)
            bundle = result['bundles'][0]
            self.assertEqual(bundle['info']['CFBundleIdentifier'], 'test.synthetic.demo')
            parsed = bundle['executable']['slices'][0]['code_signatures'][0]['entitlements']
            self.assertEqual(parsed['status'], status)
            self.assertEqual(INSPECTOR.has_partial_errors(result), status == 'malformed')


if __name__ == '__main__':
    unittest.main(verbosity=2)
