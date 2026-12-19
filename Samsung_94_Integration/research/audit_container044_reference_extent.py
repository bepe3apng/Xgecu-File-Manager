"""SHA-bound reference checksum and overlay extents; no exact-tail identity claim."""
from pathlib import Path
import hashlib,json,struct
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
b=(ROOT/'originals/044_KMDD60018M-B320_REV0.bin').read_bytes()
p=Path(r'C:\Program Files\Z3X\EASYJTAG\eMMC Firmware\KMDH6001DA-B42264+32LPDDR4@FBGA254.bin')
d=p.read_bytes()
assert hashlib.sha256(b).hexdigest()=='3f26400334cc36361ba51cdc31b8e1f3f57a5caa709f4e5133bce7166d65e39f'
assert hashlib.sha256(d).hexdigest()=='f0e9e8ade0dca5f132081340e7ab6f84a3ebcf504af21ce7d43406e9fbbb0134'
assert b[:0x3f800]==d[:0x3f800]
checks=[]
for name,x in [('original',b),('reference',d)]:
 n=len(x)//512*512;y=x[:n]
 calculated=(sum(struct.unpack('<%dI'%((n-4)//4),y[:-4]))&0xffffffff)^struct.unpack_from('<I',y,24)[0]
 stored=struct.unpack_from('<I',y,n-4)[0]
 checks.append(dict(source=name,native_bytes=n,calculated=hex(calculated),stored=hex(stored),matches=calculated==stored))
assert not checks[0]['matches'] and checks[1]['matches']
parts=[]
for idx in range(3,22):
 block,count,unused,pages,last,flags=struct.unpack_from('<6I',b,0xe0+24*idx)
 # Physical file mapping anchored independently at OV03 file0x26000/block0x16.
 start=0x26000+(block-0x16)*0x3000
 size=(pages-1)*0x1000+last
 assert d[start:start+4]==('OV%02d'%idx).encode(),(idx,hex(start))
 assert start+size<=0x7f000
 parts.append(dict(index=idx,source_block=block,block_count=count,file_start=hex(start),decoded_bytes=size,file_end_exclusive=hex(start+size),available_original_bytes=max(0,min(size,0x3f800-start)),complete_in_original=start+size<=0x3f800,complete_in_reference=True))
assert next(x for x in parts if x['index']==9)['file_end_exclusive']=='0x45bcc'
assert next(x for x in parts if x['index']==17)['file_start']=='0x5c000'
report=dict(source_sha256=hashlib.sha256(b).hexdigest(),reference_path=str(p),reference_sha256=hashlib.sha256(d).hexdigest(),checksums=checks,overlay_extents=parts,limitations=['Extent file mapping is anchored to observed OV03 and independently checks every OV03..OV21 signature; boot mapping is excluded.','Decoded byte lengths follow loader pages/last-byte arithmetic; this is not execution of storage reads.','Reference checksum is additive/XOR, not a cryptographic binding to the truncated original. A matching prefix and reference checksum do not prove exact missing-tail identity.','Original lacks complete OV09 and all OV10..OV21. No bytes were appended to original or enabled for hardware use.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
