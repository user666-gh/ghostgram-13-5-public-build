"""Add the supplied ARM64 MasterSideloadFix to an Actions build for LC Sign."""

import argparse
import hashlib
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


BUNDLE_ID = 'org.ghostgram.app'
GROUP = 'group.org.ghostgram.app'
LIBRARY = 'masterSideloadFix.dylib'
LOAD_PATH = f'@rpath/{LIBRARY}'
LC_LOAD_DYLIB = 0xC
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_64 = 0x19


def commands(binary):
    magic, cpu, _, _, count, size = struct.unpack_from('<6I', binary)
    if magic != 0xFEEDFACF or cpu != 0x0100000C:
        raise ValueError('Expected a thin ARM64 Mach-O')
    offset = 32
    for _ in range(count):
        command, length = struct.unpack_from('<2I', binary, offset)
        if length < 8 or length % 8 or offset + length > 32 + size:
            raise ValueError('Malformed Mach-O load command')
        yield command, offset, length
        offset += length
    if offset != 32 + size:
        raise ValueError('Malformed Mach-O load-command table')


def command_path(binary, offset, length):
    start = struct.unpack_from('<I', binary, offset + 8)[0]
    return binary[offset + start:offset + length].split(b'\0', 1)[0].decode('utf-8')


def add_library(binary, expected_rpath):
    count, size = struct.unpack_from('<2I', binary, 16)
    first_section = len(binary)
    for command, offset, length in commands(binary):
        if command in (LC_LOAD_DYLIB, 0x80000018, 0x8000001F) and command_path(binary, offset, length) == LOAD_PATH:
            raise ValueError('MasterSideloadFix is already linked')
        if command == LC_SEGMENT_64:
            sections = struct.unpack_from('<I', binary, offset + 64)[0]
            for i in range(sections):
                file_offset = struct.unpack_from('<I', binary, offset + 72 + 80 * i + 48)[0]
                if file_offset:
                    first_section = min(first_section, file_offset)

    rpaths = {command_path(binary, at, n) for cmd, at, n in commands(binary) if cmd == LC_RPATH}
    if expected_rpath not in rpaths:
        raise ValueError(f'Missing expected LC_RPATH {expected_rpath}')
    path = LOAD_PATH.encode() + b'\0'
    length = (24 + len(path) + 7) & ~7
    end = 32 + size
    if end + length > first_section or any(binary[end:end + length]):
        raise ValueError('Mach-O header has insufficient padding for LC_LOAD_DYLIB')
    load = struct.pack('<6I', LC_LOAD_DYLIB, length, 24, 0, 0, 0) + path
    patched = bytearray(binary)
    patched[end:end + length] = load.ljust(length, b'\0')
    struct.pack_into('<2I', patched, 16, count + 1, size + length)
    return patched


def entitlements(binary):
    sig_offset = next(struct.unpack_from('<I', binary, off + 8)[0]
                      for cmd, off, _ in commands(binary) if cmd == LC_CODE_SIGNATURE)
    magic, _, count = struct.unpack_from('>3I', binary, sig_offset)
    if magic != 0xFADE0CC0:
        raise ValueError('Unexpected Mach-O signature format')
    for i in range(count):
        slot, offset = struct.unpack_from('>2I', binary, sig_offset + 12 + 8 * i)
        if slot == 5:
            start = sig_offset + offset
            _, size = struct.unpack_from('>2I', binary, start)
            return plistlib.loads(binary[start + 8:start + size])
    raise ValueError('Missing entitlement requests')


def sign_placeholder(zsign, path, requested=None):
    command = [str(zsign), '--adhoc']
    if requested is not None:
        plist = path.with_suffix('.entitlements')
        plist.write_bytes(plistlib.dumps(requested))
        command.extend(('--entitlements', str(plist)))
    subprocess.run([*command, str(path)], check=True)


def package(input_ipa, output_ipa, dylib, zsign):
    if input_ipa.resolve() == output_ipa.resolve():
        raise ValueError('Use a new path for the output IPA')
    with tempfile.TemporaryDirectory() as working, ZipFile(input_ipa) as source:
        working = Path(working)
        names = source.namelist()
        apps = [name for name in names if name.startswith('Payload/') and name.count('/') == 2
                and name.endswith('.app/Info.plist')]
        if len(apps) != 1 or any(name.endswith('/embedded.mobileprovision') for name in names):
            raise ValueError('Expected an Actions build with one application and no provisioning profiles')
        app_info = plistlib.loads(source.read(apps[0]))
        app = apps[0].removesuffix('/Info.plist')
        if app_info['CFBundleIdentifier'] != BUNDLE_ID or app_info['CFBundleShortVersionString'] != '13.5':
            raise ValueError('Unexpected Ghostgram application bundle')
        services = []
        for name in names:
            if name.startswith(app + '/PlugIns/') and name.endswith('.appex/Info.plist'):
                info = plistlib.loads(source.read(name))
                if info.get('NSExtension', {}).get('NSExtensionPointIdentifier') == 'com.apple.usernotifications.service':
                    services.append((name.removesuffix('/Info.plist'), info))
        if len(services) != 1:
            raise ValueError('Expected one Notification Service Extension')
        (service, service_info), = services
        if service_info['CFBundleIdentifier'] != BUNDLE_ID + '.NotificationService' or service_info['CFBundleShortVersionString'] != '13.5':
            raise ValueError('Unexpected Ghostgram 13.5 Notification Service Extension')

        replacements = {}
        bundles = [(app, app_info, '@executable_path/Frameworks'),
                   (service, service_info, '@executable_path/../../Frameworks')]
        for bundle, info, rpath in bundles:
            executable = info['CFBundleExecutable']
            path = f'{bundle}/{executable}'
            binary = source.read(path)
            requested = entitlements(binary)
            if requested.get('com.apple.security.application-groups') != [GROUP]:
                raise ValueError(f'Unexpected App Groups in {bundle}')
            if bundle == app and requested.get('aps-environment') != 'production':
                raise ValueError('Expected production APNs for Release ARM64')
            temp = working / executable
            temp.write_bytes(add_library(binary, rpath))
            sign_placeholder(zsign, temp, requested)
            result = temp.read_bytes()
            strong_loads = [command_path(result, off, n) for cmd, off, n in commands(result) if cmd == LC_LOAD_DYLIB]
            if strong_loads.count(LOAD_PATH) != 1 or entitlements(result) != requested:
                raise ValueError(f'Could not verify LC_LOAD_DYLIB and entitlements in {bundle}')
            replacements[path] = result
            print(f'Validated ARM64 {executable}, {LOAD_PATH}, {GROUP}')

        dylib_data = dylib.read_bytes()
        list(commands(dylib_data))
        if struct.unpack_from('<I', dylib_data, 12)[0] != 6:
            raise ValueError('Expected an ARM64 dynamic library')
        temp = working / LIBRARY
        temp.write_bytes(dylib_data)
        sign_placeholder(zsign, temp)
        destination = f'{app}/Frameworks/{LIBRARY}'
        if destination in names:
            raise ValueError('Actions build already contains MasterSideloadFix')
        with ZipFile(output_ipa, 'x') as output:
            for item in source.infolist():
                data = replacements[item.filename] if item.filename in replacements else source.read(item)
                output.writestr(item, data)
            item = ZipInfo(destination)
            item.external_attr = 0o100755 << 16
            output.writestr(item, temp.read_bytes(), compress_type=ZIP_DEFLATED)

    with ZipFile(output_ipa) as output, output_ipa.open('rb') as binary:
        if output.testzip() is not None:
            raise ValueError('IPA archive integrity check failed')
        print(f'{hashlib.file_digest(binary, "sha256").hexdigest()}  {output_ipa.name}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--dylib', type=Path, required=True)
    parser.add_argument('--zsign', type=Path, required=True)
    args = parser.parse_args()
    package(args.input, args.output, args.dylib, args.zsign.resolve())
