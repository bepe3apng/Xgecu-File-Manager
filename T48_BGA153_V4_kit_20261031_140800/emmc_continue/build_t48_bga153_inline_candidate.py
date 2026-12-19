"""BGA153-only E0 replacement inside original handler; no USB access."""
import hashlib
import json
import struct
from pathlib import Path
from decode_t48_firmware import decode
from build_t48_falling_candidate import encode_update, i_type
from build_t48_bga153_compat_candidate import RESPONSE, store, li, require
from build_t48_emmc_gate_candidate import EXPECTED_SOURCE_SHA, EXPECTED_IMAGE_SHA, BEFORE, AFTER
ROOT=Path(__file__).resolve().parent
BASE=0x5000
ENTRY=0x2BBDA
GATE=0x1EE8E
# Keep generated 32-bit instructions aligned. Original dispatcher tail-call is retained.
words=[i_type(0,11,2,15,0x03), (0xE5000<<12)|(14<<7)|0x37,
       (14<<20)|(15<<15)|(6<<8)|0x63, # beq a5,a4,+12
       i_type(0xD0,0,0,10),0x00008067]
for offset in range(0,32,4):
 value=struct.unpack_from('<I',RESPONSE,offset)[0]
 if value:words.extend(li(15,value));words.append(store(15,10,offset))
 else:words.append(store(0,10,offset))
words.extend([i_type(1,0,0,14),store(14,3,-0x7AF,0),i_type(0,0,0,10),0x00008067])
stub=b'\x01\x00'+struct.pack('<'+'I'*len(words),*words)

def check(selector):
 regs=[0]*32;regs[1]=0x100000;regs[3]=0x20000898;regs[10]=0x20001000;regs[11]=0x20002000
 mem={0x20001000+i:0xA5 for i in range(32)}
 request=struct.pack('<I',selector)
 mem.update({0x20002000+i:v for i,v in enumerate(request)});mem[0x200000E9]=0
 pc=ENTRY+2
 for _ in range(80):
  if pc==regs[1]:break
  w=words[(pc-ENTRY-2)//4];op=w&127;rd=(w>>7)&31;f=(w>>12)&7;r1=(w>>15)&31;r2=(w>>20)&31;npc=pc+4
  imm=w>>20;imm=imm-4096 if imm&2048 else imm
  if op==0x37:regs[rd]=w&0xfffff000
  elif op==0x13:regs[rd]=(regs[r1]+imm)&0xffffffff
  elif op==3:regs[rd]=sum(mem[regs[r1]+imm+j]<<(8*j) for j in range(4))
  elif op==0x63:
   if regs[r1]==regs[r2]:npc=pc+12
  elif op==0x23:
   im=((w>>25)<<5)|((w>>7)&31);im=im-4096 if im&2048 else im
   for j in range(1 if f==0 else 4):mem[regs[r1]+im+j]=(regs[r2]>>(8*j))&255
  elif w==0x8067:npc=regs[1]
  else:raise ValueError(hex(w))
  regs[0]=0;pc=npc
 else:raise ValueError('No return')
 require(bytes(mem[0x20002000+j] for j in range(4))==request,'Request altered')
 require(regs[10]==(0 if selector==0xE5000000 else 0xD0),'Wrong status')
 require(bytes(mem[0x20001000+j] for j in range(32))==(RESPONSE if selector==0xE5000000 else b'\xa5'*32),'Wrong response')

def main():
 source=(ROOT.parent/'OR/UpdateT48.dat').read_bytes();key=(ROOT/'t48_key.dat').read_bytes()
 require(hashlib.sha256(source).hexdigest()==EXPECTED_SOURCE_SHA,'Source changed')
 image,meta=decode(source,key);require(hashlib.sha256(image).hexdigest()==EXPECTED_IMAGE_SHA,'Image changed')
 require(image[ENTRY-BASE:ENTRY-BASE+4]==bytes.fromhex('757126c3'),'Handler changed')
 require(image[GATE-BASE:GATE-BASE+4]==BEFORE,'Gate changed')
 for s in (0xE5000000,0,1,0xE1000000,0xffffffff):check(s)
 patched=bytearray(image);patched[ENTRY-BASE:ENTRY-BASE+len(stub)]=stub;patched[GATE-BASE:GATE-BASE+4]=AFTER
 update=encode_update(source,key,patched);restored,meta=decode(update,key);require(restored==patched,'Roundtrip failed')
 out=ROOT/'firmware_candidates';name='t48_bga153_inline_V3_UNTESTED'
 (out/(name+'.bin')).write_bytes(patched);(out/'UpdateT48_bga153_inline_V3_UNTESTED.dat').write_bytes(update)
 report={'status':'OFFLINE VERIFIED; NOT INSTALLED','entry':hex(ENTRY),'stub_bytes':len(stub),'update_sha256':hashlib.sha256(update).hexdigest(),'image_sha256':hashlib.sha256(patched).hexdigest(),'candidate':meta,'scope':'E5000000 returns synthetic ADA00009; ALL other selectors return D0. Original dispatcher retained; no cave execution. Init gate patch retained.','checks':'Separate request/response buffers; supported + four unsupported selectors; encode/decode equality and CRC'}
 (out/(name+'.json')).write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps(report,indent=2))
if __name__=='__main__':main()
