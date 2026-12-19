"""Verify ARM doorbell encoding; keep controller ISA/dispatch interpretation hypothetical."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller019_dispatch.json'
assert not output.exists(),'Preserve previous evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for node in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(node,ast.For) and ast.unparse(node.target)=='edit':break
 nodes.append(node)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
u=ns['u'];raw=ns['b'];ns['invalid'].clear()
n=int.from_bytes(u.mem_read(0x6aa84,4),'little')
parameter=int.from_bytes(u.mem_read(0x6aa80,4),'little')
assert n==4067 and parameter==0x37
packed=raw[0x1e000:0x20200]
words=[struct.unpack_from('<H',packed,2*i)[0]|(((packed[2*n+i//8]>>(i%8))&1)<<16) for i in range(n)]
u.mem_map(0x4001a000,0x1000)
writes=[]
def hook(uc,pc,size,user):
 if pc in (0x5535e,0x5536c):
  writes.append(dict(pc=hex(pc),address=hex(uc.reg_read(UC_ARM_REG_R4)+0x148),value=hex(uc.reg_read(UC_ARM_REG_R3 if pc==0x5535e else UC_ARM_REG_R1))))
u.hook_add(UC_HOOK_CODE,hook)
request=0x30010000
u.mem_write(request,struct.pack('<I',0))
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1)
u.reg_write(UC_ARM_REG_R0,request);u.reg_write(UC_ARM_REG_R1,0)
u.emu_start(0x55343,0x5537c,count=1000)
assert u.reg_read(UC_ARM_REG_PC)==0x5537c and not ns['invalid']
assert [int(r['value'],16) for r in writes]==[0,0x59+2*parameter],writes
assert int.from_bytes(u.mem_read(0x20070f14,4),'little')==0
slots=[]
for kind in range(44):
 at=parameter+kind;word=words[at];target=word&0xfff
 slots.append(dict(internal_type=kind,word_index=hex(at),word=hex(word),upper5=hex(word>>12),low12=hex(target),candidate_target_prefix=[hex(v) for v in words[target:target+6]]))
assert all(r['upper5'] in ('0xd','0x1e') for r in slots)
assert slots[6]['word']=='0xd7da'
report=dict(id='019',source_sha256=ns['row']['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status='PARTIAL_ARM_DOORBELL_VERIFIED_CONTROLLER_DISPATCH_HYPOTHESIS',candidate_packed_sha256=hashlib.sha256(packed).hexdigest(),parameter=hex(parameter),arm_doorbell_writes=writes,handshake=0,candidate_slots=slots,upper_d_count=sum(w>>12==0xd for w in words),upper_d_distinct_low12=len({w&0xfff for w in words if w>>12==0xd}),hardware_operations=False,persistence_verified=False,confirmed=['Original ARM 0x55342..0x55378 writes zero then 0xc7 to 0x4001a148 with original parameter 0x37.','Execution stops before handshake polling, without completion input.','Candidate words 0x37..0x62 form 44 slots, each upper5 equal to 0xd or 0x1e.'],hypotheses=['0x37 may be the base of a table indexed by internal descriptor type. No controller execution proves this indexing.','Class 0xd may encode a control transfer with low12 as word target; repeated prefixes support but do not establish the ISA.','A type6 slot under this hypothesis points to word 0x7da; types3/4 point to 0x462/0x1f1.','0xc7 could encode a controller entry or operation. Dividing or shifting it into a program address is unverified.'],limits=['Partial reset and explicit real queue setup, not continuous startup.','Candidate source placement remains inferred; no native transfer established.','No opcode semantics, controller emulation, response, physical transfer, persistence or cold reload established.','Numerical low12 matches to shared-RAM offsets are not proof of memory access.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(output),doorbell=writes,slots=len(slots),type6=slots[6],handshake=0)))
