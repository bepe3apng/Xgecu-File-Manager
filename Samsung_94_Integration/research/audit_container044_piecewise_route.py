"""044 piecewise mapping constraints and staged original-code route. Offline only."""
from pathlib import Path
import json, hashlib, struct
from capstone import *
from capstone.arm import *
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
out=Path(__file__).with_suffix('.json')
assert not out.exists(), 'Preserve historical evidence'
r=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='044')
b=(ROOT/r['file']).read_bytes()
assert hashlib.sha256(b).hexdigest()==r['sha256']
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True
main_delta=0x4e78
ov_delta=0x35000-0x1ec48
def ins(file,n,delta):
 return list(cs.disasm(b[file:file+n],file-delta))
checks=[]
for f in (0x8384,0x848e):
 # Explicit instruction offsets from the independently observed name lookups.
 pass
for f in (0x8384,0x848e):
 i=ins(f,4,main_delta)[0]
 assert i.mnemonic=='ldr' and i.operands[1].type==ARM_OP_MEM
 a=((i.address+4)&~3)+i.operands[1].mem.disp
 v=struct.unpack_from('<I',b,a+main_delta)[0]
 assert v==0x1b41c-main_delta==0x165a4
 checks.append({'file':hex(f),'runtime':hex(i.address),'names_pointer':hex(v),'names_file':hex(v+main_delta)})
i=ins(0x35a96,4,ov_delta)[0]
assert i.mnemonic=='bl' and i.operands[0].imm==0x1485c-main_delta==0xf9e4
checks.append({'handler_call':hex(i.address),'save':hex(i.operands[0].imm),'save_file':'0x1485c'})
# These destinations are literal values actually used by the boot loader's switch.
assert struct.unpack_from('<I',b,0x7048)[0]==0x3188
assert struct.unpack_from('<I',b,0x7064)[0]==0x1ec48
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
u.mem_map(0,0x40000);u.mem_write(0x3188,b[0x8000:0x1b600]);u.mem_write(0x1ec48,b[0x35000:0x37000])
u.mem_map(0x20000000,0x80000);u.mem_map(0x41210000,0x1000)
ctx=0x20030000
u.mem_write(0x20013bc0,struct.pack('<I',ctx))
u.mem_write(ctx,bytes([0xa5])*48)
u.mem_write(ctx+0xd8,struct.pack('<H',0x80))
u.mem_write(ctx+0xe4,struct.pack('<H',0))
request=bytes(range(32))
u.mem_write(0x412100c4,request)
u.reg_write(UC_ARM_REG_SP,0x2007f000)
hits=[]
def hook(uc,a,size,data):
 if a==0xf9e4:
  hits.append(hex(a));uc.emu_stop()
u.hook_add(UC_HOOK_CODE,hook)
u.emu_start(0x1f6a5,0,count=10000)
assert hits==['0xf9e4']
expected=b''.join(struct.pack('<I',struct.unpack_from('<I',request,k)[0]^0x20130424) for k in range(0,32,4))
actual=bytes(u.mem_read(ctx,36))
assert actual==struct.pack('<I',1)+expected
# Execute the actual veneer separately, stopping before its unresolved external body.
v=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
v.mem_map(0,0x20000);v.mem_write(0x15b02,b[0x1a97a:0x1a984]);v.mem_map(0x2001c000,0x1000)
veneer=[]
def vh(uc,a,size,data):
 if a==0x2001cecc:veneer.append(hex(a));uc.emu_stop()
v.hook_add(UC_HOOK_CODE,vh);v.emu_start(0x15b03,0,count=10)
assert veneer==['0x2001cecc']
report={'id':'044','source_sha256':r['sha256'],'mapping_constraints':checks,
 'loader_literals':{'main_file_0x8000_destination':'0x3188','candidate_OV06_file_0x35000_destination':'0x1ec48'},
 'staged_original_handler':{'entry':'0x1f6a4','stopped_at_save':hits,'request_hex':request.hex(),'context_result_hex':actual.hex(),'xor':'0x20130424','instructions_limit':10000},
 'original_veneer':{'entry':'0x15b02','stopped_before_external_body':veneer},
 'limitations':['Main map supported independently by two absolute name-table lookups and boot destination literal.',
 'OV06 map supported by relative-call agreement and boot destination literal; selection of that destination for this container record still needs tracing.',
 'Main and overlay bytes explicitly staged; no loader completion or storage response simulated.',
 'Context pointer, request, zero slot index and request flag 0x80 explicitly prepared.',
 'No full save execution, NAND write, CID route, persistence or cold reload established.'],
 'hardware_enabled':False,'persistence_verified':False}
out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
