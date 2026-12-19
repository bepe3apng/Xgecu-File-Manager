"""SHA-bound native DMA setup suffix; stop before status read, no completion."""
from pathlib import Path
import hashlib,json,struct
from capstone import *
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
sha=lambda b:hashlib.sha256(b).hexdigest()
row=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='050')
raw=(ROOT/row['file']).read_bytes();assert sha(raw)==row['sha256']
meta=next(x for x in json.loads((ROOT/'research/container_parts94.json').read_text())['images'] if x['id']=='050');assert meta['source_sha256']==row['sha256']
parts=[]
for p in meta['parts']:
 off=int(p['file_offset'],16);b=raw[off:off+p['bytes']];assert sha(b)==p['sha256'];parts.append(b)
base=0x414c8;main=parts[1];payload=parts[3]
assert struct.unpack_from('<I',main,0x51bcc-base)[0]==0x40006000
assert struct.unpack_from('<I',main,0x51bd0-base)[0]==0x20010000
assert struct.unpack_from('<I',main,0x51bd4-base)[0]==0xa0070000
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
words=struct.unpack('<%dI'%(len(payload)//4),payload)
assert len(payload)==0x609c and max(words)<=0x3ffff
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
u.mem_map(0x40000,0x20000);u.mem_write(base,main)
u.mem_map(0x40006000,0x1000,UC_PROT_WRITE)
u.reg_write(UC_ARM_REG_R5,0x40006000);u.reg_write(UC_ARM_REG_R6,1)
trace=[];writes=[]
store_regs={0x519a0:(UC_ARM_REG_R6,0x60),0x519ac:(UC_ARM_REG_R1,8),0x519b0:(UC_ARM_REG_R1,12),0x519b6:(UC_ARM_REG_R1,20),0x519b8:(UC_ARM_REG_R0,16),0x519ba:(UC_ARM_REG_R6,4)}
def hook(uc,pc,size,_):
 assert bytes(uc.mem_read(pc,size))==main[pc-base:pc-base+size]
 trace.append(hex(pc))
 if pc==0x519c0:uc.emu_stop();return
 if pc in store_regs:
  reg,offset=store_regs[pc];writes.append(dict(pc=hex(pc),address=hex(0x40006000+offset),value=hex(uc.reg_read(reg))))
u.hook_add(UC_HOOK_CODE,hook);u.ctl_remove_cache(0x40000,0x60000)
u.emu_start(0x519a1,0x60000,count=40)
assert u.reg_read(UC_ARM_REG_PC)==0x519c0
assert [(int(x['address'],16),int(x['value'],16)) for x in writes]==[(0x40006060,1),(0x40006008,0xa0010000),(0x4000600c,0xa0070000),(0x40006014,len(payload)),(0x40006010,0x103),(0x40006004,1)]
windows=[]
for lo,hi in [(0x51968,0x51a1c)]:
 windows.append(dict(start=hex(lo),instructions=[dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in cs.disasm(main[lo-base:hi-base],lo)]))
callers=[]
for off in range(0,len(main)-4,2):
 i=next(cs.disasm(main[off:off+4],base+off,count=1),None)
 if i and i.mnemonic in ('bl','b.w') and i.op_str=='#0x51968':callers.append(hex(i.address))
r=dict(id='050',source_sha256=row['sha256'],script_sha256=sha(Path(__file__).read_bytes()),main_sha256=sha(main),part3_sha256=sha(payload),payload=dict(bytes=len(payload),words=len(words),maximum_word=hex(max(words)),words_above_18_bits=sum(x>0x3ffff for x in words)),diagnostic_entry='0x519a0',supplied_registers=dict(r5='0x40006000',r6=1),stop_pc='0x519c0',trace=trace,writes=writes,static_windows=windows,caller_candidates=callers,findings=['Native setup uses source address 0x20010000 with bit31 set, destination 0xa0070000, length 0x609c, command 0x103 and start value 1.','Length exactly matches source-bound part3; all 6183 payload words fit in 18 bits. This links part3 to the native controller transfer setup.','Setup then polls bit0 of 0x40006058. No status value or transfer completion was supplied.'],limitations=['Diagnostic suffix with explicit r5/r6; enclosing helper calls and startup reachability are not executed.','MMIO writes recorded without device side effects; source/destination bus interpretation and controller ISA remain unverified.','Caller candidates come from halfword scans and require CFG validation.','Part3 is not thereby established as startup configuration; RAM lifetime/overwrite remains unresolved.','No persistent storage write or independent cold-read.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:v for k,v in r.items() if k not in ('static_windows','trace')},indent=2))
