#!/usr/bin/env python3
"""Dependency-free read-only Android APK inventory.

Does not export raw DEX strings, private keys, signed packages, or app binaries.
It is an analytical inventory, NOT a Java source decompiler or decryptor.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import zipfile

ANDROID_NS = 'http://schemas.android.com/apk/res/android'
FEATURES = {
    'SFTP / SSH': (r'sftp', r'com/.*(ssh|sftp)', r'jsch', r'sshj'),
    'SMB / CIFS': (r'\bsmb\b', r'cifs', r'smb2', r'jcifs'),
    'WebDAV': (r'webdav', r'davresource', r'davclient'),
    'FTP / FTPS': (r'\bftp\b', r'ftps', r'ftpclient'),
    'Dropbox': (r'dropbox',),
    'OneDrive': (r'onedrive', r'microsoft\.graph'),
    'Google Drive': (r'googledrive', r'drive\.google', r'googleapis/drive'),
    'Shizuku': (r'shizuku',),
    'Archives': (r'\b7z\b', r'rar', r'zipfile', r'archive'),
    'Cryptography': (r'javax/crypto', r'conscrypt', r'cipher', r'keystore'),
    'Web server': (r'httpserver', r'webserver', r'websocket', r'index\.htm'),
    'Root operations': (r'\bsu\b', r'rootservice', r'rootaccess'),
}

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def u16(data: bytes, pos: int) -> int:
    return struct.unpack_from('<H', data, pos)[0]

def u32(data: bytes, pos: int) -> int:
    return struct.unpack_from('<I', data, pos)[0]

def uleb128(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for n in range(5):
        c = data[offset]
        offset += 1
        value |= (c & 0x7f) << (7*n)
        if c < 0x80:
            return value, offset
    raise ValueError('bad uleb128')

def pool_length8(data: bytes, offset: int) -> tuple[int,int]:
    a = data[offset]
    offset += 1
    if a & 0x80:
        a = ((a & 0x7f) << 8) | data[offset]
        offset += 1
    return a, offset

def pool_length16(data: bytes, offset: int) -> tuple[int,int]:
    a = u16(data, offset)
    offset += 2
    if a & 0x8000:
        a = ((a & 0x7fff) << 16) | u16(data, offset)
        offset += 2
    return a, offset

def parse_string_pool(data: bytes, offset: int) -> list[str]:
    typ, header_size, size = struct.unpack_from('<HHI', data, offset)
    if typ != 1 or header_size < 28 or offset+size > len(data):
        raise ValueError('invalid AXML string pool')
    count, _, flags, strings_start, _ = struct.unpack_from('<IIIII', data, offset+8)
    if count > 1000000:
        raise ValueError('unreasonable pool')
    values = []
    for i in range(count):
        item_off = u32(data, offset + header_size + 4*i)
        start = offset + strings_start + item_off
        if flags & 0x100:
            _, start = pool_length8(data, start)
            count_bytes, start = pool_length8(data, start)
            values.append(data[start:start+count_bytes].decode('utf-8', 'replace'))
        else:
            count_chars, start = pool_length16(data, start)
            values.append(data[start:start+count_chars*2].decode('utf-16-le', 'replace'))
    return values

def parse_axml(data: bytes) -> dict:
    if len(data) < 8 or u16(data, 0) != 0x0003:
        raise ValueError('not binary AXML')
    strings: list[str] = []
    pos = u16(data, 2)
    end = min(u32(data, 4), len(data))
    out: dict = {'manifest': {}, 'uses_sdk': {}, 'permissions': [], 'components': [], 'features': []}
    tags: list[str] = []
    while pos + 8 <= end:
        typ, header, size = struct.unpack_from('<HHI', data, pos)
        if size < 8 or pos + size > end:
            raise ValueError(f'bad AXML chunk at {pos}')
        if typ == 1:
            strings = parse_string_pool(data, pos)
        elif typ == 0x0102:
            ns, name = struct.unpack_from('<II', data, pos+16)
            attr_start, attr_size, attr_count = struct.unpack_from('<HHH', data, pos+24)
            tag = strings[name] if name < len(strings) else f'unknown-{name}'
            attrs = {}
            for i in range(attr_count):
                ap = pos + 16 + attr_start + i*attr_size
                attr_ns, attr_name, raw = struct.unpack_from('<III', data, ap)
                dtype, val = struct.unpack_from('<BI', data, ap+15)
                key = strings[attr_name] if attr_name < len(strings) else f'index-{attr_name}'
                if attr_ns != 0xffffffff and attr_ns < len(strings) and strings[attr_ns] == ANDROID_NS:
                    key = f'android:{key}'
                if raw != 0xffffffff and raw < len(strings):
                    value: object = strings[raw]
                elif dtype == 0x03 and val < len(strings):
                    value = strings[val]
                elif dtype == 0x12:
                    value = bool(val)
                elif dtype == 0x10:
                    value = val
                else:
                    value = f'0x{val:08x}'
                attrs[key] = value
            if tag == 'manifest':
                out['manifest'] = attrs
            elif tag == 'uses-sdk':
                out['uses_sdk'] = attrs
            elif tag in ('uses-permission', 'uses-permission-sdk-23', 'uses-permission-sdk-m'):
                if attrs.get('android:name'):
                    out['permissions'].append(attrs['android:name'])
            elif tag in ('activity','activity-alias','service','receiver','provider'):
                out['components'].append({'type':tag,'name':attrs.get('android:name'),
                                          'exported':attrs.get('android:exported'),
                                          'permission':attrs.get('android:permission')})
            elif tag == 'uses-feature':
                out['features'].append(attrs)
            tags.append(tag)
        elif typ == 0x0103:
            if tags:
                tags.pop()
        pos += size
    out['permissions'] = sorted(set(out['permissions']))
    return out

def dex_strings(data: bytes, off: int, count: int) -> list[str]:
    strings = []
    for i in range(count):
        p = u32(data, off + i*4)
        _, p = uleb128(data, p)
        end = data.find(b'\x00', p)
        if end < 0:
            raise ValueError('unterminated DEX string')
        strings.append(data[p:end].decode('utf-8', 'replace'))
    return strings

def parse_dex(data: bytes) -> dict:
    if not data.startswith(b'dex\n'):
        raise ValueError('not standard DEX')
    if len(data) < 112 or u32(data, 32) != len(data):
        raise ValueError('bad DEX header/size')
    spec = {n:(u32(data, loc),u32(data, loc+4)) for n,loc in [
        ('strings',56),('types',64),('protos',72),('fields',80),('methods',88),('classes',96)]}
    strings = dex_strings(data,spec['strings'][1],spec['strings'][0])
    tc,to = spec['types']
    type_names = [strings[u32(data,to+i*4)] for i in range(tc)]
    cc,co = spec['classes']
    classes = [type_names[u32(data,co+i*32)] for i in range(cc)]
    packages: collections.Counter[str] = collections.Counter()
    for cls in classes:
        bits = cls.strip('L;').split('/')
        if len(bits)>1:
            packages['.'.join(bits[:min(len(bits)-1,3)])] += 1
    searchable = set(strings) | set(type_names)
    evidence = {}
    for label, patterns in FEATURES.items():
        compiled = [re.compile(p, re.IGNORECASE) for p in patterns]
        matched = [s for s in searchable if any(r.search(s) for r in compiled)]
        examples = sorted(s for s in matched if re.fullmatch(r'L?[A-Za-z0-9_/$.;-]{4,150}', s)
                          and ('/' in s or '.' in s))[:8]
        evidence[label] = {'matching_identifiers_or_strings': len(matched), 'class_identifiers':examples}
    return {'version':data[4:7].decode('ascii','replace'),
            'bytes':len(data), 'header_counts':{k:v[0] for k,v in spec.items()},
            'top_namespaces':[{'prefix':k,'class_count':v} for k,v in packages.most_common(25)],
            'feature_signals':evidence}

def audit(apk_path: Path) -> dict:
    if not apk_path.is_file():
        raise FileNotFoundError(apk_path)
    info = {'apk_name':apk_path.name,'sha256':sha256(apk_path.read_bytes()),
            'apk_size_bytes':apk_path.stat().st_size}
    with zipfile.ZipFile(apk_path) as z:
        entries=z.infolist()
        info['zip_entries']=len(entries)
        info['uncompressed_size_bytes']=sum(e.file_size for e in entries)
        info['dex_files']=[n for n in z.namelist() if re.fullmatch(r'classes\d*\.dex',n)]
        info['native_libraries']=sorted(n for n in z.namelist() if n.startswith('lib/') and n.endswith('.so'))
        info['file_extensions']=dict(collections.Counter((Path(n).suffix.lower() or '[none]') for n in z.namelist()).most_common())
        info['sensitive_assets']={'bundled_pk8_key_file_count':sum(n.lower().endswith('.pk8') for n in z.namelist()),
                                  'note':'Do not publish APK-bundled key materials or secrets.'}
        try:
            info['android_manifest']=parse_axml(z.read('AndroidManifest.xml'))
        except (ValueError, KeyError, struct.error, IndexError) as e:
            info['android_manifest_error']=str(e)
        info['dex_analyses']={}
        for name in info['dex_files']:
            try:
                info['dex_analyses'][name]=parse_dex(z.read(name))
            except (ValueError, struct.error, IndexError) as e:
                info['dex_analyses'][name]={'error':str(e)}
    return info

def main(argv: list[str]|None=None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk',type=Path)
    parser.add_argument('--json',type=Path,help='write metadata JSON (does not include secrets or raw code)')
    args=parser.parse_args(argv)
    try:
        info=audit(args.apk)
    except (OSError,ValueError,zipfile.BadZipFile) as e:
        parser.error(str(e))
    value=json.dumps(info,ensure_ascii=False,indent=2)
    if args.json:
        args.json.parent.mkdir(parents=True,exist_ok=True)
        args.json.write_text(value+'\n',encoding='utf-8')
        print(f'Wrote {args.json}')
    else:
        print(value)
    return 0

if __name__=='__main__':
    sys.exit(main())
