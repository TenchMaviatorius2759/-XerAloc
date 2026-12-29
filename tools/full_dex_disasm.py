#!/usr/bin/env python3
"""Recover all locally defined DEX methods as human-readable Dalvik instructions.

This exporter does not reconstruct original Kotlin/Java source, variable names,
Git history or encryption keys. It preserves original APK bytecode separately.
Standard DEX 035..041 bytecode only; annotations/debug metadata are not emitted.
No APK code executes during parsing. Output disassembly is intentionally not
advertised as byte-for-byte reassemblable smali.
"""
from __future__ import annotations
import argparse
import collections
import json
from pathlib import Path
import struct
import sys
import zipfile

from apk_static_audit import dex_strings, u16, u32, uleb128

OPC={}
def reg(lo,hi,names,fmt):
    for i,op in enumerate(range(lo,hi+1)):
        OPC[op]=(names[i],fmt)
reg(0x01,0x09,['move','move/from16','move/16','move-wide','move-wide/from16','move-wide/16','move-object','move-object/from16','move-object/16'],None)
for i in [1,4,7]: OPC[i]=(OPC[i][0],'12x')
for i in [2,5,8]: OPC[i]=(OPC[i][0],'22x')
for i in [3,6,9]: OPC[i]=(OPC[i][0],'32x')
reg(0x0a,0x11,['move-result','move-result-wide','move-result-object','move-exception','return-void','return','return-wide','return-object'],'11x')
OPC[0x0e]=('return-void','10x')
for x,n,fmt in [(0x12,'const/4','11n'),(0x13,'const/16','21s'),(0x14,'const','31i'),(0x15,'const/high16','21h'),(0x16,'const-wide/16','21s'),(0x17,'const-wide/32','31i'),(0x18,'const-wide','51l'),(0x19,'const-wide/high16','21h'),(0x1a,'const-string','21c'),(0x1b,'const-string/jumbo','31c'),(0x1c,'const-class','21c'),(0x1d,'monitor-enter','11x'),(0x1e,'monitor-exit','11x'),(0x1f,'check-cast','21c'),(0x20,'instance-of','22c'),(0x21,'array-length','12x'),(0x22,'new-instance','21c'),(0x23,'new-array','22c'),(0x24,'filled-new-array','35c'),(0x25,'filled-new-array/range','3rc'),(0x26,'fill-array-data','31t'),(0x27,'throw','11x'),(0x28,'goto','10t'),(0x29,'goto/16','20t'),(0x2a,'goto/32','30t'),(0x2b,'packed-switch','31t'),(0x2c,'sparse-switch','31t')]: OPC[x]=(n,fmt)
reg(0x2d,0x31,['cmpl-float','cmpg-float','cmpl-double','cmpg-double','cmp-long'],'23x')
reg(0x32,0x37,['if-eq','if-ne','if-lt','if-ge','if-gt','if-le'],'22t')
reg(0x38,0x3d,['if-eqz','if-nez','if-ltz','if-gez','if-gtz','if-lez'],'21t')
reg(0x44,0x51,['aget','aget-wide','aget-object','aget-boolean','aget-byte','aget-char','aget-short','aput','aput-wide','aput-object','aput-boolean','aput-byte','aput-char','aput-short'],'23x')
reg(0x52,0x5f,['iget','iget-wide','iget-object','iget-boolean','iget-byte','iget-char','iget-short','iput','iput-wide','iput-object','iput-boolean','iput-byte','iput-char','iput-short'],'22c')
reg(0x60,0x6d,['sget','sget-wide','sget-object','sget-boolean','sget-byte','sget-char','sget-short','sput','sput-wide','sput-object','sput-boolean','sput-byte','sput-char','sput-short'],'21c')
reg(0x6e,0x72,['invoke-virtual','invoke-super','invoke-direct','invoke-static','invoke-interface'],'35c')
reg(0x74,0x78,['invoke-virtual/range','invoke-super/range','invoke-direct/range','invoke-static/range','invoke-interface/range'],'3rc')
reg(0x7b,0x8f,['neg-int','not-int','neg-long','not-long','neg-float','neg-double','int-to-long','int-to-float','int-to-double','long-to-int','long-to-float','long-to-double','float-to-int','float-to-long','float-to-double','double-to-int','double-to-long','double-to-float','int-to-byte','int-to-char','int-to-short'],'12x')
arith=['add','sub','mul','div','rem','and','or','xor','shl','shr','ushr']
names=[]
for typ in ['int','long','float','double']:
    for name in arith if typ in ('int','long') else arith[:5]: names.append(name+'-'+typ)
reg(0x90,0xaf,names,'23x')
reg(0xb0,0xcf,[n+'/2addr' for n in names],'12x')
reg(0xd0,0xd7,['add-int/lit16','rsub-int','mul-int/lit16','div-int/lit16','rem-int/lit16','and-int/lit16','or-int/lit16','xor-int/lit16'],'22s')
reg(0xd8,0xe2,['add-int/lit8','rsub-int/lit8','mul-int/lit8','div-int/lit8','rem-int/lit8','and-int/lit8','or-int/lit8','xor-int/lit8','shl-int/lit8','shr-int/lit8','ushr-int/lit8'],'22b')
for op,name,fmt in [(0xfa,'invoke-polymorphic','45cc'),(0xfb,'invoke-polymorphic/range','4rcc'),(0xfc,'invoke-custom','35c'),(0xfd,'invoke-custom/range','3rc'),(0xfe,'const-method-handle','21c'),(0xff,'const-method-type','21c')]: OPC[op]=(name,fmt)
WIDTH={'10x':1,'11x':1,'12x':1,'11n':1,'10t':1,'20t':2,'21t':2,'22t':2,'21s':2,'21h':2,'21c':2,'22x':2,'22c':2,'22s':2,'22b':2,'23x':2,'30t':3,'31t':3,'31i':3,'31c':3,'32x':3,'35c':3,'3rc':3,'45cc':4,'4rcc':4,'51l':5}

def sleb128(data:bytes,offset:int):
    value=0;shift=0
    for _ in range(5):
        c=data[offset];offset+=1
        value|=(c & 0x7f)<<shift
        shift+=7
        if c<0x80:
            if c&0x40:value-=1<<shift
            return value,offset
    raise ValueError('bad sleb128')

def sx(value,bits):
    return value-(1<<bits) if value & (1<<(bits-1)) else value

def as_name(value):
    return str(value).replace('\\','\\\\').replace('"','\\"').replace('\n','\\n').replace('\r','\\r')

class Dex:
    def __init__(self,data:bytes):
        if not data.startswith(b'dex\n') or len(data)<112 or u32(data,32)!=len(data): raise ValueError('bad DEX')
        self.d=data
        ns,offs=u32(data,56),u32(data,60)
        self.strings=dex_strings(data,offs,ns)
        nt,ot=u32(data,64),u32(data,68)
        self.types=[self.strings[u32(data,ot+i*4)] for i in range(nt)]
        np,op=u32(data,72),u32(data,76)
        self.protos=[]
        for i in range(np):
            _,ret,po=struct.unpack_from('<III',data,op+12*i)
            n=u32(data,po) if po else 0
            if n>10000:raise ValueError('too many proto parameters')
            params=[self.types[u16(data,po+4+2*j)] for j in range(n)] if po else []
            self.protos.append((''.join(params)+self.types[ret],params))
        nf,of=u32(data,80),u32(data,84)
        self.fields=[]
        for i in range(nf):
            ci,ti,ni=struct.unpack_from('<HHI',data,of+8*i)
            self.fields.append(self.types[ci]+'->'+self.strings[ni]+':'+self.types[ti])
        nm,om=u32(data,88),u32(data,92)
        self.methods=[]
        for i in range(nm):
            ci,pi,ni=struct.unpack_from('<HHI',data,om+8*i)
            self.methods.append(self.types[ci]+'->'+self.strings[ni]+'('+''.join(self.protos[pi][1])+')'+self.protos[pi][0][len(''.join(self.protos[pi][1])):])
        nc,oc=u32(data,96),u32(data,100)
        self.classes=[]
        for i in range(nc):
            ci,acc,si,io,src,anno,cdo,so=struct.unpack_from('<IIIIIIII',data,oc+32*i)
            interfaces=[]
            if io:
                count=u32(data,io)
                interfaces=[self.types[u16(data,io+4+2*j)] for j in range(count)]
            self.classes.append((self.types[ci],acc,self.types[si] if si!=0xffffffff else '',interfaces,cdo,anno,src))
    def fmtref(self,opcode,idx):
        if opcode in (0x1a,0x1b):
            try:return '"'+as_name(self.strings[idx])+'"'
            except IndexError:return f'string@{idx} (invalid)'
        if opcode in (0x1c,0x1f,0x20,0x22,0x23,0x24,0x25): coll=self.types
        elif 0x52<=opcode<=0x6d: coll=self.fields
        elif opcode in (*range(0x6e,0x73),*range(0x74,0x79),0xfa,0xfb): coll=self.methods
        elif opcode in (0xff,): coll=[x[0] for x in self.protos]
        else: return f'index@{idx}'
        return coll[idx] if idx<len(coll) else f'invalid@{idx}'
    def instructions(self,code_off):
        d=self.d
        regs,ins,outs,tries,debug,n=struct.unpack_from('<HHHHII',d,code_off)
        ins_start=code_off+16
        if ins_start+2*n>len(d):raise ValueError('truncated instructions')
        u=list(struct.unpack_from('<'+'H'*n,d,ins_start))
        lines=[]; counter=collections.Counter();errors=[];pos=0
        def word(i): return u[i] if i<n else 0
        while pos<n:
            opword=u[pos]; op=opword&255; hi=opword>>8
            if op==0 and hi in (1,2,3):
                ident=hi
                if ident==1:
                    sz=word(pos+1); width=4+sz*2
                    if pos+width<=n:
                        first=struct.unpack('<i',struct.pack('<HH',word(pos+2),word(pos+3)))[0]
                        offsets=[sx(word(pos+4+i*2)|(word(pos+5+i*2)<<16),32) for i in range(sz)]
                        line=f'packed-switch-payload count={sz} first_key={first} targets={offsets[:120]}'
                    else:line=f'packed-switch-payload TRUNCATED count={sz}'
                elif ident==2:
                    sz=word(pos+1);width=2+sz*4
                    if pos+width<=n:
                        keys=[sx(word(pos+2+i*2)|(word(pos+3+i*2)<<16),32) for i in range(sz)]
                        offs=[sx(word(pos+2+sz*2+i*2)|(word(pos+3+sz*2+i*2)<<16),32) for i in range(sz)]
                        line=f'sparse-switch-payload count={sz} pairs={list(zip(keys,offs))[:120]}'
                    else:line=f'sparse-switch-payload TRUNCATED count={sz}'
                else:
                    elem=word(pos+1); size=word(pos+2)|(word(pos+3)<<16)
                    width=4+(elem*size+1)//2
                    line=f'fill-array-data-payload width={size} count={elem} raw_hex={d[ins_start+(pos+4)*2:ins_start+min(n,pos+width)*2].hex()}'
                if pos+width>n:
                    errors.append(f'payload truncated at +0x{pos:x}'); width=n-pos
                lines.append((pos,line));counter['payload']+=1;pos+=max(width,1);continue
            if op==0:
                lines.append((pos,'nop' if hi==0 else f'.word 0x{opword:04x}  # nonzero nop payload'))
                pos+=1;counter['nop']+=1;continue
            name,fmt=OPC.get(op,(f'unsupported-op-{op:02x}','10x'))
            width=WIDTH[fmt]
            if pos+width>n:
                lines.append((pos,f'.word 0x{opword:04x}  # TRUNCATED {name}'))
                errors.append(f'truncated instruction {name} at +0x{pos:x}')
                pos+=1;counter['truncated']+=1;continue
            b=word(pos+1);c=word(pos+2);e=word(pos+3)
            a=hi&15; aa=(hi>>4)&15
            regref=lambda i:'v'+str(i)
            try:
                if fmt=='10x':operand=''
                elif fmt=='11x':operand=f'v{hi}'
                elif fmt=='12x':operand=f'v{a}, v{aa}'
                elif fmt=='11n':operand=f'v{a}, {sx(aa,4)}'
                elif fmt=='10t':operand=f':L{pos+sx(hi,8):04x}'
                elif fmt=='20t':operand=f':L{pos+sx(b,16):04x}'
                elif fmt=='30t':operand=f':L{pos+sx(b|(c<<16),32):04x}'
                elif fmt=='21t':operand=f'v{hi}, :L{pos+sx(b,16):04x}'
                elif fmt=='22t':operand=f'v{a}, v{aa}, :L{pos+sx(b,16):04x}'
                elif fmt=='21s':operand=f'v{hi}, {sx(b,16)}'
                elif fmt=='21h':operand=f'v{hi}, 0x{(b<< (48 if op==0x19 else 16)):x}'
                elif fmt=='31i':operand=f'v{hi}, {sx(b|(c<<16),32)}'
                elif fmt=='51l':
                    val=word(pos+1)|(word(pos+2)<<16)|(word(pos+3)<<32)|(word(pos+4)<<48)
                    operand=f'v{hi}, {sx(val,64)}'
                elif fmt=='21c':operand=f'v{hi}, {self.fmtref(op,b)}'
                elif fmt=='31c':operand=f'v{hi}, {self.fmtref(op,b|(c<<16))}'
                elif fmt=='22x':operand=f'v{hi}, v{b}'
                elif fmt=='32x':operand=f'v{b}, v{c}'
                elif fmt=='22c':operand=f'v{a}, v{aa}, {self.fmtref(op,b)}'
                elif fmt=='22s':operand=f'v{a}, v{aa}, {sx(b,16)}'
                elif fmt=='22b':operand=f'v{hi}, v{b&255}, {sx(b>>8,8)}'
                elif fmt=='23x':operand=f'v{hi}, v{b&255}, v{b>>8}'
                elif fmt=='31t':operand=f'v{hi}, :L{pos+sx(b|(c<<16),32):04x}'
                elif fmt in ('35c','45cc'):
                    count=aa
                    regs_=[c & 15, c>>4 & 15,c>>8 & 15,c>>12 & 15, a][:count]
                    operand='{'+', '.join('v'+str(r) for r in regs_)+'}, '+self.fmtref(op,b)
                    if fmt=='45cc':operand+=f', proto@{e}'
                elif fmt in ('3rc','4rcc'):
                    nregs=hi; start=c
                    operand='{'+', '.join(f'v{j}' for j in range(start,start+nregs))+'}, '+self.fmtref(op,b)
                    if fmt=='4rcc':operand+=f', proto@{e}'
                else:operand=f'0x{opword:04x}'
            except Exception as exc:
                errors.append(f'{name} decoding at +0x{pos:x}: {exc}')
                operand=f'<operand error: {exc}>'
            raw=' '.join(f'{x:04x}' for x in u[pos:pos+width])
            lines.append((pos,name+(' '+operand if operand else '')+'  # '+raw))
            counter[name]+=1;pos+=width
        # Preserve exception table even without reconstructing the handler trees.
        try_rows=[]
        if tries:
            try_off=ins_start+2*n+(2 if n&1 else 0)
            for i in range(tries):
                start_addr,insn_count,handler_off=struct.unpack_from('<IHH',d,try_off+i*8)
                try_rows.append(f'try +0x{start_addr:x}..+0x{start_addr+insn_count:x} handler_offset=+0x{handler_off:x}')
            handler_base=try_off+8*tries
            p=handler_base
            count,p=uleb128(d,p)
            if count>10000:raise ValueError('unreasonable handler count')
            for i in range(count):
                index=p-handler_base
                typed_count,p=sleb128(d,p)
                pairs=[]
                for _ in range(abs(typed_count)):
                    typ,p=uleb128(d,p);addr,p=uleb128(d,p)
                    pairs.append(f'{self.types[typ]} -> :L{addr:04x}')
                if typed_count<=0:
                    catchall,p=uleb128(d,p)
                    pairs.append(f'catchall -> :L{catchall:04x}')
                try_rows.append(f'handler at +0x{index:x}: '+', '.join(pairs))
        debug_lines=[]
        if debug:
            try:
                p=debug
                line,p=uleb128(d,p);params,p=uleb128(d,p)
                debug_lines.append(f'initial_line={line}, parameter_count={params}')
                for _ in range(params):
                    nameid,p=uleb128(d,p)
                    debug_lines.append('parameter='+ (self.strings[nameid-1] if nameid else '(unspecified)'))
                addr=0
                for _ in range(100000):
                    opcode=d[p];p+=1
                    if opcode==0:break
                    elif opcode==1:
                        step,p=uleb128(d,p);addr+=step
                    elif opcode==2:
                        step,p=sleb128(d,p);line+=step
                    elif opcode in (3,4):
                        regid,p=uleb128(d,p)
                        nameid,p=uleb128(d,p);typid,p=uleb128(d,p)
                        sig=''
                        if opcode==4:
                            sigid,p=uleb128(d,p)
                            sig=' sig='+ (self.strings[sigid-1] if sigid else '')
                        debug_lines.append(f'local v{regid} @+0x{addr:x} name={self.strings[nameid-1] if nameid else "?"} type={self.types[typid-1] if typid else "?"}'+sig)
                    elif opcode in (5,6):
                        regid,p=uleb128(d,p)
                        debug_lines.append(f'{"end" if opcode==5 else "restart"} local v{regid} @+0x{addr:x}')
                    elif opcode==9:
                        fileid,p=uleb128(d,p)
                        debug_lines.append(f'source_file={self.strings[fileid-1] if fileid else "?"}')
                    elif opcode>=10:
                        x=opcode-10;addr+=x//15;line+=x%15-4
                        debug_lines.append(f'line {line} @+0x{addr:x}')
                else:raise ValueError('debug info did not terminate')
            except Exception as exc:
                debug_lines.append(f'ERROR parsing debug info: {exc}')
        return {'regs':regs,'ins':ins,'outs':outs,'tries':tries,'debug_off':debug,'insn_units':n,'lines':lines,'try_rows':try_rows,'debug_lines':debug_lines,'errors':errors,'opcounts':counter}
    def iter_defined(self):
        d=self.d
        for cls,flags,super_name,interfaces,cd,ann,src in self.classes:
            field_items=[];methods=[]
            if cd:
                pos=cd
                ns,pos=uleb128(d,pos);ni,pos=uleb128(d,pos)
                nd,pos=uleb128(d,pos);nv,pos=uleb128(d,pos)
                if max(ns,ni,nd,nv)>100000: raise ValueError(f'implausible class member count {cls}')
                for kind,n in [('static',ns),('instance',ni)]:
                    idx=0
                    for _ in range(n):
                        delta,pos=uleb128(d,pos);acc,pos=uleb128(d,pos);idx+=delta
                        field_items.append((kind,self.fields[idx],acc))
                for kind,n in [('direct',nd),('virtual',nv)]:
                    idx=0
                    for _ in range(n):
                        delta,pos=uleb128(d,pos);acc,pos=uleb128(d,pos);code,pos=uleb128(d,pos);idx+=delta
                        methods.append((kind,self.methods[idx],acc,code))
            yield (cls,flags,super_name,interfaces,field_items,methods,ann,src)

def export_apk(apk:Path,out:Path):
    out.mkdir(parents=True,exist_ok=True)
    totals=collections.Counter(); opcounts=collections.Counter();errors=[]
    with zipfile.ZipFile(apk) as z:
        dexes=[n for n in z.namelist() if n.startswith('classes') and n.endswith('.dex')]
        for dn in dexes:
            d=Dex(z.read(dn));dexname=Path(dn).stem
            for cls,flags,sup,itfs,fields,methods,ann,src in d.iter_defined():
                totals['class_definitions']+=1
                rel=cls[1:-1] if cls.startswith('L') and cls.endswith(';') else cls
                chunks=[p for p in rel.split('/') if p not in ('..','.','')]
                relpath=Path(*chunks)
                if not chunks or relpath.is_absolute() or any(len(s)>245 for s in chunks):
                    relpath=Path('_invalid',str(totals['class_definitions']))
                dest=out/dexname/relpath.with_suffix('.dalvik.txt')
                dest.parent.mkdir(parents=True,exist_ok=True)
                body=[f'# {dn} - recovered Dalvik bytecode; NOT original Java source',
                      f'.class {cls} access=0x{flags:x}',
                      f'.super {sup}']
                for itf in itfs:body.append(f'.implements {itf}')
                if ann:body.append(f'# annotation_directory_off=0x{ann:x} (raw DEX contains the annotation data)')
                if src!=0xffffffff:body.append(f'# source_file={d.strings[src]!r}')
                body.append('')
                for kind,f,acc in fields:
                    body.append(f'.field {f}  # {kind} flags=0x{acc:x}')
                    totals['defined_fields']+=1
                for kind,m,acc,codeoff in methods:
                    totals['defined_methods']+=1
                    body.append('')
                    body.append(f'.method {m}  # {kind} flags=0x{acc:x} code_offset=0x{codeoff:x}')
                    if codeoff:
                        totals['methods_with_code']+=1
                        try:
                            ci=d.instructions(codeoff);opcounts.update(ci['opcounts']);
                            body.append(f'    .registers {ci["regs"]}  # params_in={ci["ins"]}, outs={ci["outs"]}, instruction_units={ci["insn_units"]}, debug_off=0x{ci["debug_off"]:x}')
                            body.extend('    # '+x for x in ci['try_rows'])
                            body.extend('    # debug '+x for x in ci['debug_lines'])
                            body.extend(f'    :L{off:04x}  {text}' for off,text in ci['lines'])
                            totals['instructions']+=len(ci['lines'])
                            if ci['errors']:
                                totals['methods_with_disassembly_errors']+=1
                                errors.extend(f'{m}: {x}' for x in ci['errors'][:6])
                                body.extend('    # ERROR '+x for x in ci['errors'])
                        except Exception as exc:
                            totals['methods_with_disassembly_errors']+=1
                            errors.append(f'{m} code_off=0x{codeoff:x}: {exc}')
                            body.append(f'    # ERROR decoding method: {exc}')
                    else:
                        totals['methods_without_code']+=1
                    body.append('.end method')
                dest.write_text('\n'.join(body)+'\n',encoding='utf-8')
            totals['method_ids']+=len(d.methods)
            totals['field_ids']+=len(d.fields)
            totals['string_ids']+=len(d.strings)
            totals['type_ids']+=len(d.types)
    report={'source_apk':apk.name,'dex_files':len(dexes),**totals,'most_common_opcodes':opcounts.most_common(100),'disassembly_error_sample':errors[:200]}
    (out/'disassembly_summary.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk',type=Path);parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    r=export_apk(args.apk,args.out)
    print(json.dumps({k:v for k,v in r.items() if not isinstance(v,list)},indent=2))
if __name__=='__main__':main()