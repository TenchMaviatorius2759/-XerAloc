#!/usr/bin/env python3
"""Recover DEX class/field/method identities (NOT decompiled source).

Read-only local recovery. Exported identifiers may disclose proprietary API
structure: store them privately; do not commit generated output to public repos.
No string literals, cryptographic assets, tokens, or embedded credentials exported.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path
import struct
import sys
import zipfile

from apk_static_audit import dex_strings, u16, u32, uleb128

def decode_symbols(dex: bytes) -> dict:
    if not dex.startswith(b'dex\n') or len(dex) < 112 or u32(dex, 32) != len(dex):
        raise ValueError('not standard DEX')
    nstr, offstr = u32(dex, 56), u32(dex, 60)
    strings = dex_strings(dex, offstr, nstr)
    ntype, offtype = u32(dex, 64), u32(dex, 68)
    types = [strings[u32(dex, offtype + i*4)] for i in range(ntype)]
    nproto, offproto = u32(dex, 72), u32(dex, 76)
    protos = []
    for i in range(nproto):
        _, rt, params_off = struct.unpack_from('<III', dex, offproto + 12*i)
        params = []
        if params_off:
            count = u32(dex, params_off)
            if count > 10000:
                raise ValueError('unexpected parameter count')
            params = [types[u16(dex, params_off+4+2*j)] for j in range(count)]
        protos.append((types[rt],params))
    nf, off_f = u32(dex, 80), u32(dex, 84)
    fields = []
    for i in range(nf):
        cls, typ, name = struct.unpack_from('<HHI',dex,off_f+8*i)
        fields.append((types[cls],strings[name],types[typ]))
    nm, off_m = u32(dex, 88), u32(dex, 92)
    methods=[]
    for i in range(nm):
        cls, proto, name = struct.unpack_from('<HHI',dex,off_m+8*i)
        ret, params=protos[proto]
        methods.append((types[cls],strings[name],','.join(params),ret))
    nc, off_c = u32(dex, 96), u32(dex, 100)
    classes=[]
    defmap={}
    for i in range(nc):
        cls, access, super_idx, interfaces, src, annot, data_off, statics = struct.unpack_from('<IIIIIIII',dex,off_c+32*i)
        clname=types[cls]
        super_name=types[super_idx] if super_idx!=0xffffffff else ''
        classes.append((clname,super_name,f'0x{access:x}'))
        if data_off:
            p=data_off
            static_size,p=uleb128(dex,p)
            instance_size,p=uleb128(dex,p)
            direct_size,p=uleb128(dex,p)
            virtual_size,p=uleb128(dex,p)
            if any(x>100000 for x in (static_size,instance_size,direct_size,virtual_size)):
                raise ValueError('unreasonable class_data counts')
            for sz in (static_size,instance_size):
                index=0
                for _ in range(sz):
                    diff,p=uleb128(dex,p)
                    flags,p=uleb128(dex,p)
                    index+=diff
            for sz in (direct_size,virtual_size):
                index=0
                for _ in range(sz):
                    diff,p=uleb128(dex,p)
                    flags,p=uleb128(dex,p)
                    code_off,p=uleb128(dex,p)
                    index+=diff
                    defmap[index]=(code_off,flags)
    return {'classes':classes,'fields':fields,'methods':methods,'defined_methods':defmap}

def write_tsv(path:Path,headers,rows)->None:
    with path.open('w',encoding='utf-8',newline='') as stream:
        writer=csv.writer(stream,delimiter='\t',lineterminator='\n')
        writer.writerow(headers)
        writer.writerows(rows)

def main(argv:list[str]|None=None)->int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('apk',type=Path)
    p.add_argument('--out',type=Path,required=True,help='private local directory (never a public GitHub repository)')
    args=p.parse_args(argv)
    args.out.mkdir(parents=True,exist_ok=True)
    if not args.apk.exists():
        p.error('APK does not exist')
    with zipfile.ZipFile(args.apk) as z:
        dex_paths=[n for n in z.namelist() if n.startswith('classes') and n.endswith('.dex')]
        for path in dex_paths:
            symbols=decode_symbols(z.read(path))
            prefix=args.out/Path(path).stem
            write_tsv(prefix.with_name(prefix.name+'_classes.tsv'),['class','superclass','access_flags'],symbols['classes'])
            write_tsv(prefix.with_name(prefix.name+'_fields.tsv'),['class','name','type'],symbols['fields'])
            write_tsv(prefix.with_name(prefix.name+'_methods.tsv'),['class','method','parameter_types','return_type','code_off','access_flags'],
                [(cls,name,params,ret,*[hex(v) for v in symbols['defined_methods'].get(i,(0,0))])
                 for i,(cls,name,params,ret) in enumerate(symbols['methods'])])
            print(f'{path}: {len(symbols["classes"])} classes, {len(symbols["fields"])} fields, {len(symbols["methods"])} methods')
    return 0

if __name__=='__main__':
    sys.exit(main())
