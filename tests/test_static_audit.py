"""Dependency-free unit tests with synthetic non-proprietary byte fixtures."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import apk_static_audit as audit
import recover_dex_symbols as symbols

def fake_empty_dex() -> bytes:
    data=bytearray(112)
    data[:8]=b'dex\n035\0'
    struct.pack_into('<I',data,32,len(data))
    struct.pack_into('<I',data,36,112)
    struct.pack_into('<I',data,40,0x12345678)
    return bytes(data)

def fake_axml() -> bytes:
    words=['manifest','package','example.package']
    encoded=[]
    for value in words:
        b=value.encode()
        encoded.append(bytes([len(value),len(b)])+b+b'\0')
    offsets=[]
    length=0
    for value in encoded:
        offsets.append(length)
        length+=len(value)
    start=28+4*len(words)
    strings=struct.pack('<HHI',1,28,start+length)
    strings+=struct.pack('<IIIII',len(words),0,0x100,start,0)
    strings+=b''.join(struct.pack('<I',o) for o in offsets)+b''.join(encoded)
    attr=struct.pack('<IIIHBBI',0xffffffff,1,2,8,0,3,2)
    start_node=struct.pack('<HHIII',0x0102,16,56,1,0xffffffff)
    start_node+=struct.pack('<IIHHHHHH',0xffffffff,0,20,20,1,0,0,0)+attr
    end_node=struct.pack('<HHIIII',0x0103,16,24,1,0xffffffff,0xffffffff)+struct.pack('<I',0)
    whole=8+len(strings)+len(start_node)+len(end_node)
    return struct.pack('<HHI',3,8,whole)+strings+start_node+end_node

class StaticAuditTests(unittest.TestCase):
    def test_uleb128(self):
        self.assertEqual(audit.uleb128(b'\xe5\x8e\x26',0),(624485,3))
        with self.assertRaises((IndexError,ValueError)):
            audit.uleb128(b'\xff\xff\xff\xff\xff',0)

    def test_pool_lengths(self):
        self.assertEqual(audit.pool_length8(b'\x80\x81',0),(129,2))
        self.assertEqual(audit.pool_length16(b'\x01\x80\x02\x00',0),(65538,4))

    def test_axml_minimal(self):
        manifest=audit.parse_axml(fake_axml())
        self.assertEqual(manifest['manifest']['package'],'example.package')
        self.assertEqual(manifest['permissions'],[])

    def test_empty_dex_headers(self):
        d=fake_empty_dex()
        self.assertEqual(audit.parse_dex(d)['header_counts']['classes'],0)
        self.assertEqual(symbols.decode_symbols(d)['methods'],[])

    def test_invalid_headers(self):
        with self.assertRaises(ValueError):
            audit.parse_dex(b'wrong')
        with self.assertRaises(ValueError):
            audit.parse_axml(b'wrong')

if __name__=='__main__':
    unittest.main()
