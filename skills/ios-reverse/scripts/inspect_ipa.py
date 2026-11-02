#!/usr/bin/env python3
"""只读盘点 IPA、app bundle 或 Mach-O；不提取、不执行、不验证签名。"""

import argparse
import base64
import datetime
import hashlib
import json
import plistlib
import re
import stat
import struct
import sys
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from xml.parsers.expat import ExpatError


class InspectionError(ValueError):
    """输入不能按当前解析范围可靠处理。"""


THIN = {
    b'\xce\xfa\xed\xfe': ('<', 28), b'\xcf\xfa\xed\xfe': ('<', 32),
    b'\xfe\xed\xfa\xce': ('>', 28), b'\xfe\xed\xfa\xcf': ('>', 32),
}
FAT = {
    b'\xca\xfe\xba\xbe': ('>', False), b'\xbe\xba\xfe\xca': ('<', False),
    b'\xca\xfe\xba\xbf': ('>', True), b'\xbf\xba\xfe\xca': ('<', True),
}
CPU = {7: 'x86', 12: 'arm', 0x01000007: 'x86_64', 0x0100000C: 'arm64'}
PLATFORMS = {
    1: 'macos', 2: 'ios', 3: 'tvos', 4: 'watchos', 5: 'bridgeos',
    6: 'maccatalyst', 7: 'ios-simulator', 8: 'tvos-simulator',
    9: 'watchos-simulator', 10: 'driverkit', 11: 'visionos', 12: 'visionos-simulator',
}
PLIST_FIELDS = (
    'CFBundleIdentifier', 'CFBundleExecutable', 'CFBundleShortVersionString',
    'CFBundleVersion', 'CFBundlePackageType', 'CFBundleSupportedPlatforms',
    'MinimumOSVersion', 'DTPlatformName',
)
CONFIG_FIELDS = {
    'CFBundleURLTypes': list, 'LSApplicationQueriesSchemes': list,
    'NSAppTransportSecurity': dict, 'UIBackgroundModes': list,
    'BGTaskSchedulerPermittedIdentifiers': list, 'UIApplicationSceneManifest': dict,
    'NSExtension': dict, 'UIMainStoryboardFile': str, 'UILaunchStoryboardName': str,
    'NSLocationTemporaryUsageDescriptionDictionary': dict,
}


def json_plist(value):
    """保留 plist 的容器与标量类型；JSON 无对应类型时显式标记。"""
    if isinstance(value, bytes):
        return {'plist_type': 'data', 'base64': base64.b64encode(value).decode('ascii')}
    if isinstance(value, datetime.datetime):
        return {'plist_type': 'date', 'iso8601': value.isoformat()}
    if isinstance(value, plistlib.UID):
        return {'plist_type': 'uid', 'value': value.data}
    if isinstance(value, dict):
        return {key: json_plist(item) for key, item in value.items()}
    if isinstance(value, list):
        return [json_plist(item) for item in value]
    return value


def inspect_entitlements(data):
    """读取 embedded SuperBlob 声明，不验证 CodeDirectory、CMS 或授权。"""
    if not data:
        return {'status': 'empty-signature-region'}
    try:
        require_range(len(data), 0, 8)
        magic, length = struct.unpack_from('>II', data)
        if length < 8:
            raise InspectionError('invalid signature blob length')
        require_range(len(data), 0, length)
        if magic != 0xFADE0CC0:
            return {'status': 'unsupported-signature-format', 'magic': hex(magic)}
        require_range(length, 0, 12)
        count = struct.unpack_from('>I', data, 8)[0]
        table_end = 12 + count * 8
        require_range(length, 12, count * 8)
        if count > 4096:
            return {'status': 'index-limit-exceeded', 'entry_count': count,
                    'error': 'signature index exceeds supported 4096-entry limit; not inspected'}
        slots, regions = {}, []
        for index in range(count):
            slot, offset = struct.unpack_from('>II', data, 12 + index * 8)
            if slot in slots or offset < table_end:
                raise InspectionError('duplicate signature slot or index overlaps blob')
            require_range(length, offset, 8)
            blob_magic, blob_length = struct.unpack_from('>II', data, offset)
            if blob_length < 8:
                raise InspectionError('invalid child signature blob length')
            require_range(length, offset, blob_length)
            if any(offset < end and start < offset + blob_length for start, end in regions):
                raise InspectionError('overlapping signature blobs')
            regions.append((offset, offset + blob_length))
            slots[slot] = (blob_magic, data[offset + 8:offset + blob_length])
        result = {'status': 'absent', 'xml': {'status': 'absent'}, 'der': {'status': 'absent'}}
        if 7 in slots:
            if slots[7][0] != 0xFADE7172:
                raise InspectionError('unexpected magic in DER entitlements slot')
            result['der'] = {'status': 'present-unsupported', 'size': len(slots[7][1])}
            result['status'] = 'der-present-unsupported'
        if 5 in slots:
            if slots[5][0] != 0xFADE7171:
                raise InspectionError('unexpected magic in XML entitlements slot')
            payload = bytes(slots[5][1])
            if not payload.lstrip().startswith(b'<'):
                raise InspectionError('entitlements slot does not contain XML plist')
            value = plistlib.loads(payload)
            if not isinstance(value, dict):
                raise InspectionError('entitlements plist root is not a dictionary')
            result['xml'] = {'status': 'parsed', 'value': json_plist(value)}
            result['status'] = 'xml-parsed'
        return result
    except (InspectionError, ValueError, TypeError, struct.error, ExpatError,
            OverflowError, RecursionError) as exc:
        return {'status': 'malformed', 'error': f'{type(exc).__name__}: {exc}'}


def require_range(length, offset, size):
    if offset < 0 or size < 0 or offset > length or size > length - offset:
        raise InspectionError(f'out-of-range region: offset={offset}, size={size}, length={length}')


def version(value):
    return f'{value >> 16}.{(value >> 8) & 255}.{value & 255}'


def inspect_slice(data, offset, size):
    require_range(len(data), offset, size)
    view = memoryview(data)[offset:offset + size]
    magic = bytes(view[:4])
    if magic not in THIN:
        raise InspectionError(f'unsupported Mach-O slice magic at offset {offset}')
    endian, header_size = THIN[magic]
    require_range(size, 0, header_size)
    _, cpu, subtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(endian + 'IiiIIII', view)
    require_range(size, header_size, sizeofcmds)
    if ncmds > sizeofcmds // 8:
        raise InspectionError('load command count exceeds command region')
    result = {
        'offset': offset, 'size': size, 'bits': 64 if header_size == 32 else 32,
        'byte_order': 'little' if endian == '<' else 'big',
        'cpu_type': cpu, 'cpu_subtype': subtype, 'architecture': CPU.get(cpu, f'cpu-{cpu}'),
        'file_type': filetype, 'flags': flags, 'load_command_count': ncmds,
        'uuids': [], 'build_versions': [], 'encryption_commands': [], 'code_signatures': [],
    }
    if cpu == 0x0100000C and subtype & 0xFFFFFF == 2:
        result['architecture'] = 'arm64e'
    cursor, end = header_size, header_size + sizeofcmds
    for _ in range(ncmds):
        require_range(end, cursor, 8)
        cmd, cmdsize = struct.unpack_from(endian + 'II', view, cursor)
        if cmdsize < 8 or cmdsize % (8 if header_size == 32 else 4):
            raise InspectionError('invalid load command size/alignment')
        require_range(end, cursor, cmdsize)
        if cmd in (0x21, 0x2C):
            minimum = 24 if cmd == 0x2C else 20
            if cmdsize < minimum:
                raise InspectionError('truncated encryption command')
            cryptoff, cryptsize, cryptid = struct.unpack_from(endian + 'III', view, cursor + 8)
            require_range(size, cryptoff, cryptsize)
            result['encryption_commands'].append({
                'command': 'LC_ENCRYPTION_INFO_64' if cmd == 0x2C else 'LC_ENCRYPTION_INFO',
                'cryptoff': cryptoff, 'cryptsize': cryptsize, 'cryptid': cryptid,
            })
        elif cmd == 0x1B:
            if cmdsize < 24:
                raise InspectionError('truncated UUID command')
            result['uuids'].append(str(uuid.UUID(bytes=bytes(view[cursor + 8:cursor + 24]))))
        elif cmd == 0x32:
            if cmdsize < 24:
                raise InspectionError('truncated build-version command')
            platform, minos, sdk, ntools = struct.unpack_from(endian + 'IIII', view, cursor + 8)
            require_range(cmdsize, 24, ntools * 8)
            result['build_versions'].append({
                'platform_id': platform, 'platform': PLATFORMS.get(platform, 'unknown'),
                'minimum_os': version(minos), 'sdk': version(sdk),
            })
        elif cmd in (0x24, 0x25, 0x2F, 0x30):
            if cmdsize < 16:
                raise InspectionError('truncated legacy-version command')
            minos, sdk = struct.unpack_from(endian + 'II', view, cursor + 8)
            result['build_versions'].append({
                'legacy_command': hex(cmd), 'minimum_os': version(minos), 'sdk': version(sdk),
                'platform': {0x24: 'macos', 0x25: 'ios-or-ios-simulator',
                             0x2F: 'tvos-or-tvos-simulator', 0x30: 'watchos-or-watchos-simulator'}[cmd],
            })
        elif cmd == 0x1D:
            if cmdsize < 16:
                raise InspectionError('truncated code-signature command')
            dataoff, datasize = struct.unpack_from(endian + 'II', view, cursor + 8)
            require_range(size, dataoff, datasize)
            result['code_signatures'].append({
                'offset': dataoff, 'size': datasize,
                'entitlements': inspect_entitlements(view[dataoff:dataoff + datasize]),
            })
        cursor += cmdsize
    if cursor != end:
        raise InspectionError('load command count and total size disagree')
    commands = result['encryption_commands']
    result['encryption_declaration'] = (
        'nonzero-cryptid' if any(c['cryptid'] for c in commands)
        else 'zero-cryptid' if commands else 'no-encryption-command'
    )
    return result


def inspect_macho(data):
    magic = data[:4]
    if magic in THIN:
        return {'format': 'thin', 'slices': [inspect_slice(data, 0, len(data))]}
    if magic not in FAT:
        raise InspectionError('input is not a supported thin/fat Mach-O')
    endian, fat64 = FAT[magic]
    require_range(len(data), 0, 8)
    count = struct.unpack_from(endian + 'I', data, 4)[0]
    entry_size = 32 if fat64 else 20
    if not count or count > 128:
        raise InspectionError('invalid or excessive fat slice count')
    table_end = 8 + count * entry_size
    require_range(len(data), 8, count * entry_size)
    regions, slices = [], []
    for index in range(count):
        entry = 8 + index * entry_size
        if fat64:
            cpu, subtype, offset, size, align, _ = struct.unpack_from(endian + 'iiQQII', data, entry)
        else:
            cpu, subtype, offset, size, align = struct.unpack_from(endian + 'iiIII', data, entry)
        if offset < table_end or not size or align > 63 or offset % (1 << align):
            raise InspectionError('invalid fat slice position/alignment')
        require_range(len(data), offset, size)
        if any(offset < old_end and old_start < offset + size for old_start, old_end in regions):
            raise InspectionError('overlapping fat slices')
        regions.append((offset, offset + size))
        parsed = inspect_slice(data, offset, size)
        if (parsed['cpu_type'], parsed['cpu_subtype']) != (cpu, subtype):
            raise InspectionError('fat table and Mach-O CPU metadata disagree')
        slices.append(parsed)
    return {'format': 'fat64' if fat64 else 'fat', 'slices': slices}


def digest(path):
    hasher = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            hasher.update(chunk)
    return hasher.hexdigest()


def safe_name(name):
    parts = name.rstrip('/').split('/')
    if (not name or '\\' in name or name.startswith('/') or re.match(r'^[A-Za-z]:', name)
            or any(part in ('', '.', '..') for part in parts)):
        raise InspectionError(f'unsafe archive path: {name!r}')


def executable_name(value):
    if (not isinstance(value, str) or not value or value in ('.', '..')
            or any(c in value for c in '/\\:\x00')):
        raise InspectionError('CFBundleExecutable is missing or is not a plain filename')
    return value


def bundle_record(root, info_data, read_member, embedded_code=None):
    result = {'bundle_path': root, 'embedded_code': embedded_code or []}
    try:
        info = plistlib.loads(info_data)
        if not isinstance(info, dict):
            raise InspectionError('Info.plist root is not a dictionary')
        selected = {key: info[key] for key in PLIST_FIELDS if key in info}
        for key, value in selected.items():
            if key == 'CFBundleSupportedPlatforms':
                valid = isinstance(value, list) and all(isinstance(item, str) for item in value)
            else:
                valid = isinstance(value, str)
            if not valid:
                raise InspectionError(f'unexpected plist field type: {key}')
        result['info'] = selected
        config = {key: value for key, value in info.items()
                  if key in CONFIG_FIELDS or key.endswith('UsageDescription')}
        result['configuration'] = json_plist(config)
        result['configuration_type_errors'] = [
            key for key, value in config.items()
            if not isinstance(value, CONFIG_FIELDS.get(key, str))
        ]
        exe = executable_name(info.get('CFBundleExecutable'))
        data = read_member(root + '/' + exe)
        result['executable'] = {'name': exe, 'size': len(data),
                                'sha256': hashlib.sha256(data).hexdigest(), **inspect_macho(data)}
    except (InspectionError, OSError, ValueError, TypeError, KeyError, struct.error,
            OverflowError, ExpatError, RecursionError, zipfile.BadZipFile, RuntimeError) as exc:
        result['error'] = f'{type(exc).__name__}: {exc}'
    return result


def read_bounded(path, limit):
    if path.is_symlink():
        raise InspectionError(f'selected file is a symbolic link: {path}')
    if not path.is_file():
        raise InspectionError(f'selected file is missing or not regular: {path}')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise InspectionError(f'file exceeds read limit: {path}')
    return data


def local_embedded_code(base, root):
    directory = base / root / 'Frameworks'
    if directory.is_symlink():
        raise InspectionError('Frameworks directory is a symbolic link')
    if not directory.exists():
        return []
    if not directory.is_dir():
        raise InspectionError('Frameworks is not a directory')
    return [{'path': child.relative_to(base).as_posix(),
             'kind': 'framework' if child.suffix == '.framework' else 'dylib',
             'symbolic_link': child.is_symlink()}
            for child in sorted(directory.iterdir()) if child.suffix in ('.framework', '.dylib')]


def zip_embedded_code(root, members):
    prefix = root + '/Frameworks/'
    found = {}
    for name, item in members.items():
        if not name.startswith(prefix):
            continue
        tail = name[len(prefix):].rstrip('/')
        child, _, nested = tail.partition('/')
        if child.endswith('.framework') or (child.endswith('.dylib') and not nested):
            path = prefix + child
            record = found.setdefault(path, {'path': path, 'kind': (
                'framework' if child.endswith('.framework') else 'dylib'), 'symbolic_link': False})
            if not nested:
                record['symbolic_link'] |= stat.S_ISLNK(item.external_attr >> 16)
    return [found[path] for path in sorted(found)]


def has_partial_errors(result):
    bundles = result.get('bundles', [])
    if any('error' in bundle or bundle.get('configuration_type_errors') for bundle in bundles):
        return True
    binaries = [result] + [bundle.get('executable', {}) for bundle in bundles]
    return any('error' in signature['entitlements']
               for binary in binaries for part in binary.get('slices', [])
               for signature in part['code_signatures'])


def inspect_path(path, limit):
    path = Path(path).absolute()
    if path.is_symlink():
        raise InspectionError('input must not be a symbolic link')
    if path.is_dir():
        if path.suffix.lower() != '.app':
            raise InspectionError('directory input must be an app bundle')
        base = path.resolve()

        def read_local(name):
            relative = PurePosixPath(name)
            safe_name(name)
            candidate = base.joinpath(*relative.parts)
            if not candidate.resolve().is_relative_to(base):
                raise InspectionError('selected bundle file escapes app root')
            return read_bounded(candidate, limit)

        bundles, roots = [], ['']
        plugins = base / 'PlugIns'
        if plugins.is_symlink():
            raise InspectionError('PlugIns directory is a symbolic link')
        if plugins.is_dir():
            roots.extend('PlugIns/' + p.name for p in sorted(plugins.iterdir()) if p.suffix == '.appex')
        for root in roots:
            try:
                member = root + '/Info.plist' if root else 'Info.plist'
                prefix = root or '.'
                record = bundle_record(prefix, read_local(member),
                                       lambda name: read_local(name.removeprefix('./')),
                                       local_embedded_code(base, root))
            except (InspectionError, OSError) as exc:
                record = {'bundle_path': root or '.', 'error': str(exc)}
            bundles.append(record)
        return {'input': str(path), 'kind': 'app', 'bundles': bundles,
                'scope': 'main-app-and-direct-extensions; direct Frameworks inventory only; '
                         'directory has no aggregate hash'}
    if not path.is_file():
        raise InspectionError('input file does not exist')
    result = {'input': str(path), 'size': path.stat().st_size, 'sha256': digest(path)}
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            members = {}
            for item in archive.infolist():
                safe_name(item.filename)
                if item.filename in members:
                    raise InspectionError(f'duplicate ZIP entry: {item.filename}')
                members[item.filename] = item

            def read_zip(name):
                if name not in members:
                    raise InspectionError(f'missing ZIP member: {name}')
                item = members[name]
                if stat.S_ISLNK(item.external_attr >> 16):
                    raise InspectionError(f'selected ZIP member is a symbolic link: {name}')
                if item.file_size > limit:
                    raise InspectionError(f'ZIP member exceeds read limit: {name}')
                with archive.open(item) as stream:
                    data = stream.read(limit + 1)
                if len(data) > limit:
                    raise InspectionError(f'ZIP member exceeds read limit: {name}')
                return data

            roots = sorted({name[:-11] for name in members
                            if re.fullmatch(r'Payload/[^/]+\.app/Info\.plist', name)
                            or re.fullmatch(r'Payload/[^/]+\.app/PlugIns/[^/]+\.appex/Info\.plist', name)})
            if not any(re.fullmatch(r'Payload/[^/]+\.app', root) for root in roots):
                raise InspectionError('ZIP has no main Payload/*.app/Info.plist')
            bundles = []
            for root in roots:
                try:
                    bundles.append(bundle_record(root, read_zip(root + '/Info.plist'), read_zip,
                                                 zip_embedded_code(root, members)))
                except (InspectionError, OSError, zipfile.BadZipFile, RuntimeError) as exc:
                    bundles.append({'bundle_path': root, 'error': f'{type(exc).__name__}: {exc}'})
        return {**result, 'kind': 'ipa-zip', 'bundles': bundles,
                'scope': 'main-apps-and-direct-extensions; direct Frameworks inventory only; '
                         'embedded binaries are not parsed'}
    return {**result, 'kind': 'macho', **inspect_macho(read_bounded(path, limit))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='IPA/ZIP、app 目录或 Mach-O 的实际路径')
    parser.add_argument('--max-member-mib', type=int, default=256, help='单个读取文件上限，默认 256 MiB')
    args = parser.parse_args()
    if args.max_member_mib < 1:
        parser.error('--max-member-mib 必须为正整数')
    try:
        result = inspect_path(args.input, args.max_member_mib * 1024 * 1024)
        result['limits'] = 'metadata only; no signature/decryption/runtime verification'
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 1 if has_partial_errors(result) else 0
    except (InspectionError, OSError, ValueError, zipfile.BadZipFile, RuntimeError, struct.error) as exc:
        print(json.dumps({'error': f'{type(exc).__name__}: {exc}'}, ensure_ascii=True), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
