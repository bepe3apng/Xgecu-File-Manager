"""V4: bypass only crypto SCL contact in eMMC pin-detection scan."""
import hashlib,json,struct
from pathlib import Path
from decode_t48_firmware import decode
from build_t48_falling_candidate import encode_update,i_type,jal_zero,signed
ROOT=Path(__file__).resolve().parent
BASE=0x5000
HOOK=0x2E936
STUB=0x2BC60
READ=0x2F3D4
def jump(delta,rd=0):
 return jal_zero(delta)|(rd<<7)
def main():
 source=(ROOT.parent/'OR/UpdateT48.dat').read_bytes()
 key=(ROOT/'t48_key.dat').read_bytes()
 original,_=decode(source,key)
 image=bytearray((ROOT/'firmware_candidates/t48_bga153_inline_V3_UNTESTED.bin').read_bytes())
 assert hashlib.sha256(image).hexdigest()=='fc28135dc619ea06d8d58bb0971e12413dda46cd5a5d37caf77400a6d987d7fd'
 assert image[HOOK-BASE:HOOK-BASE+4]==bytes.fromhex('ef00f029')
 # a0 = contact index. Preserve ra from scan's JAL; fallback tail-calls original GPIO reader.
 words=[i_type(40,0,0,15), (15<<20)|(10<<15)|(1<<12)|(6<<8)|0x63,
        i_type(1,0,0,10),0x8067,jump(READ-(STUB+16))]
 code=struct.pack('<5I',*words)
 # Execute encoded instructions for every scanned contact and both physical levels.
 checks=0
 for index in range(56):
  for physical in (0,1):
   regs=[0]*32;regs[10]=index;regs[1]=0x100000;pc=STUB
   for _ in range(8):
    if pc==READ:
     assert regs[10]==index
     regs[10]=physical;pc=regs[1]
    if pc==regs[1]:break
    w=words[(pc-STUB)//4];op=w&127;rd=(w>>7)&31;rs1=(w>>15)&31;rs2=(w>>20)&31
    nxt=pc+4
    if op==0x13:regs[rd]=(regs[rs1]+signed(w>>20,12))&0xffffffff
    elif op==0x63:
     delta=signed(((w>>31)<<12)|(((w>>7)&1)<<11)|(((w>>25)&63)<<5)|(((w>>8)&15)<<1),13)
     if regs[rs1]!=regs[rs2]:nxt=pc+delta
    elif op==0x6f:
     delta=signed(((w>>31)<<20)|(((w>>12)&255)<<12)|(((w>>20)&1)<<11)|(((w>>21)&1023)<<1),21)
     nxt=pc+delta
    elif w==0x8067:nxt=regs[1]
    else:raise AssertionError(hex(w))
    pc=nxt
   assert pc==regs[1] and regs[10]==(1 if index==40 else physical)
   checks+=1
 # Stub occupies unreachable remainder of the E0 function replaced by V3, not flash padding.
 assert STUB>=0x2BBDA+110 and STUB+len(code)<0x2BD1E
 image[HOOK-BASE:HOOK-BASE+4]=struct.pack('<I',jump(STUB-HOOK,1))
 image[STUB-BASE:STUB-BASE+len(code)]=code
 update=encode_update(source,key,image);restored,meta=decode(update,key)
 assert restored==image
 out=ROOT/'firmware_candidates'
 name='t48_bga153_ISP1_V4'
 (out/(name+'.bin')).write_bytes(image)
 (out/('UpdateT48_'+name+'.dat')).write_bytes(update)
 report=dict(status='OFFLINE VERIFIED; NOT INSTALLED',hook=hex(HOOK),stub=hex(STUB),checks=checks,
 update_sha256=hashlib.sha256(update).hexdigest(),image_sha256=hashlib.sha256(image).hexdigest(),
 candidate=meta,scope='Only index 40 (ISP1/SCL) returns 1 in eMMC 3E01 scan; other indices use original GPIO reader. V3 E0 behavior retained.')
 (out/(name+'.json')).write_text(json.dumps(report,indent=2),encoding='utf-8')
 print(json.dumps(report,indent=2))
if __name__=='__main__':main()
