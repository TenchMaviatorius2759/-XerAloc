#!/usr/bin/env python3
"""Decode Android binary XML and enumerate compiled resources. 100% offline.

This is a best-effort semantic XML and resource table export, not original
AAPT2 input restoration. Original bytes remain in unpacked_apk/.
"""
from __future__ import annotations
import argparse
import collections
import csv
import json
from pathlib import Path
import struct
import xml.etree.ElementTree as ET
import zipfile

from apk_static_audit import parse_string_pool, u16, u32

ANDROID_NS='http://schemas.android.com/apk/res/android'
ET.register_namespace('android',ANDROID_NS)
ET.register_namespace('tools','http://schemas.android.com/tools')

def chunks(data:bytes,offset:int,end:int):
    p=offset
    while p+8<=end:
        typ,hsize,size=struct.unpack_from('<HHI',data,p)
        if size<8 or hsize<8 or p+size>end:raise ValueError(f'bad chunk {typ:x} at 0x{p:x} size={size}')
        yield p,typ,hsize,size
        p+=size
    if p!=end:raise ValueError(f'chunk gap {p} != {end}')

def resource_value(kind:int,val:int,strings:list[str],names:dict[int,str]|None=None)->str:
    names=names or {}
    if kind==0x00:return '@null' if val==0 else f'null@{val:x}'
    if kind in (0x01,0x07):return '@'+names.get(val,'0x%08x'%val)
    if kind in (0x02,0x08):return '?'+names.get(val,'0x%08x'%val)
    if kind==0x03:return strings[val] if val<len(strings) else f'@string-table:{val}'
    if kind==0x04:return str(struct.unpack('<f',struct.pack('<I',val))[0])
    if kind==0x10:return str(val-(1<<32) if val & (1<<31) else val)
    if kind==0x11:return f'0x{val:x}'
    if kind==0x12:return 'true' if val else 'false'
    if 0x1c<=kind<=0x1f:return f'#{val:08x}'
    if kind in (0x05,0x06):return f'0x{val:x} (complex dimension/fraction)'
    return f'0x{val:08x} (type 0x{kind:02x})'

def binary_xml(data:bytes,names:dict[int,str]|None=None)->str:
    if u16(data,0)!=0x0003:raise ValueError('not binary XML')
    length=u32(data,4)
    if length>len(data):raise ValueError('truncated binary XML')
    strings=[];nsmap={};root=None;parent=[];texts=[]
    for pos,typ,header,size in chunks(data,u16(data,2),length):
        if typ==0x0001:
            strings=parse_string_pool(data,pos)
        elif typ==0x0100:
            pre,uri=struct.unpack_from('<II',data,pos+16)
            if pre<len(strings) and uri<len(strings):
                nsmap[strings[pre]]=strings[uri]
                try:ET.register_namespace(strings[pre],strings[uri])
                except ValueError:pass
        elif typ==0x0102:
            ns,name=struct.unpack_from('<II',data,pos+16)
            name_str=strings[name]
            if ns!=0xffffffff and ns<len(strings):name_str='{'+strings[ns]+'}'+name_str
            elem=ET.Element(name_str)
            attr_start,attr_size,attr_count=struct.unpack_from('<HHH',data,pos+24)
            for i in range(attr_count):
                at=pos+16+attr_start+i*attr_size
                an,ai,raw=struct.unpack_from('<III',data,at)
                dtype=struct.unpack_from('<B',data,at+15)[0]
                value=u32(data,at+16)
                key=strings[ai]
                if an!=0xffffffff and an<len(strings): key='{'+strings[an]+'}'+key
                if raw!=0xffffffff and raw<len(strings):v=strings[raw]
                else:v=resource_value(dtype,value,strings,names)
                elem.set(key,v)
            if parent:parent[-1].append(elem)
            else:root=elem
            parent.append(elem)
        elif typ==0x0103:
            if parent:parent.pop()
        elif typ==0x0104:
            text_id=u32(data,pos+16)
            if parent and text_id<len(strings):
                item=parent[-1];item.text=(item.text or '')+strings[text_id]
    if root is None:raise ValueError('no binary XML root')
    ET.indent(root,space='  ')
    return '<?xml version="1.0" encoding="utf-8"?>\n'+ET.tostring(root,encoding='unicode')+'\n'

def read_arsc(data:bytes):
    if u16(data,0)!=0x0002:raise ValueError('not Android resources.arsc')
    end=u32(data,4)
    global_strings=[];entries=[];resource_names={};summary=[]
    for off,t,hs,size in chunks(data,u16(data,2),end):
        if t==0x0001:global_strings=parse_string_pool(data,off)
        if t!=0x0200:continue
        pkg_id=u32(data,off+8)
        rawpkg=data[off+12:off+268]
        pkgname=rawpkg.decode('utf-16-le','replace').split('\0',1)[0]
        tso=u32(data,off+268);kso=u32(data,off+276)
        type_strings=parse_string_pool(data,off+tso) if tso else []
        key_strings=parse_string_pool(data,off+kso) if kso else []
        type_id_offset=u32(data,off+284) if hs>=288 else 0
        pkg_rows=0
        for co,ct,ch,cs in chunks(data,off+hs,off+size):
            if ct!=0x0201:continue
            typid=data[co+8]
            tflag=data[co+9]
            n=u32(data,co+12); entries_start=u32(data,co+16)
            typename=type_strings[typid-1] if 1<=typid<=len(type_strings) else f'unknown_type_{typid}'
            if n>100000: raise ValueError('unreasonable resource entry count')
            offsets_start=co+ch
            sparse=tflag & 1
            offset16=tflag & 2
            for i in range(n):
                if sparse:
                    entry_idx=u16(data,offsets_start+i*4)
                    entry_offset=u16(data,offsets_start+i*4+2)*4
                elif offset16:
                    entry_idx=i;entry_offset=u16(data,offsets_start+i*2)*4
                    if entry_offset==0x3fffc:continue
                else:
                    entry_idx=i;entry_offset=u32(data,offsets_start+i*4)
                    if entry_offset==0xffffffff:continue
                ep=co+entries_start+entry_offset
                if ep+8>co+cs:continue
                esize,eflags,keyid=struct.unpack_from('<HHI',data,ep)
                if keyid>=len(key_strings):continue
                name=key_strings[keyid]
                resid=(pkg_id<<24)|((typid+type_id_offset)<<16)|entry_idx
                full=f'{pkgname}:{typename}/{name}'
                resource_names[resid]=full
                row={'id':f'0x{resid:08x}','package':pkgname,'type':typename,'name':name,'complex':bool(eflags&1)}
                if eflags&1:
                    parent,mcount=struct.unpack_from('<II',data,ep+esize)
                    row.update(parent_id=f'0x{parent:08x}',map_entries=mcount)
                else:
                    valoff=ep+esize
                    if valoff+8<=co+cs:
                        valtype=data[valoff+3];valdata=u32(data,valoff+4)
                        row['value_type']=f'0x{valtype:02x}'
                        row['value']=resource_value(valtype,valdata,global_strings,resource_names)
                entries.append(row);pkg_rows+=1
        summary.append({'name':pkgname,'package_id':pkg_id,'entry_configurations':pkg_rows,'type_strings':len(type_strings),'key_strings':len(key_strings)})
    return resource_names,entries,summary,global_strings

def export_apk(apk_path:Path,out:Path):
    out.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(apk_path) as z:
        names,entries,packages,gstr=read_arsc(z.read('resources.arsc'))
        # Second pass decodes references once full identifier map is known
        paths=[];fail=[]
        for path in z.namelist():
            if path!='AndroidManifest.xml' and (not path.endswith('.xml') or path.startswith('assets/')):continue
            try:
                src=z.read(path)
                decoded=binary_xml(src,names) if src.startswith(b'\x03\x00') else src.decode('utf-8')
                target=out/'xml'/path
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_text(decoded,encoding='utf-8')
                paths.append(path)
            except Exception as exc:
                fail.append({'path':path,'error':str(exc)})
        (out/'resource_table.json').write_text(json.dumps({'packages':packages,'entries':entries},ensure_ascii=False,indent=2)+'\n')
        (out/'resource_id_names.json').write_text(json.dumps({f'0x{k:08x}':v for k,v in sorted(names.items())},ensure_ascii=False,indent=2)+'\n')
        with (out/'resource_table.csv').open('w',newline='',encoding='utf-8') as f:
            fields=['id','package','type','name','complex','parent_id','map_entries','value_type','value']
            w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(entries)
    summary={'xml_decoded_count':len(paths),'xml_errors':fail,'resource_id_count':len(names),
             'resource_entries_across_configs':len(entries),'resource_packages':packages,'global_string_count':len(gstr)}
    (out/'resource_summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
    return summary

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=Path);p.add_argument('--out',type=Path,required=True)
    args=p.parse_args();print(json.dumps(export_apk(args.apk,args.out),indent=2))
if __name__=='__main__':main()