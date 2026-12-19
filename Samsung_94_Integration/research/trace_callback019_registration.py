"""Recover original callback registrations and invoke real dispatch with passive input."""
from pathlib import Path
import ast,hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from capstone.arm import ARM_OP_MEM,ARM_REG_PC
from unicorn import UcError,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/callback019_registration.json'
assert not output.exists(),'Preserve prior evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.For) and ast.unparse(n.target)=='edit':break
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True
registrations=[0x587d0,0x587dc,0x587e8,0x587f4,0x58800,0x5882a,0x5886c,0x58878,0x5888a]
cases=[]
for at in registrations:
 ns={'__file__':str(source)}
 exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
 u=ns['u'];raw=ns['b'];invalid=ns['invalid'];invalid.clear()
 ins=next(cs.disasm(raw[at-0x40000:at-0x40000+4],at,count=1))
 op=ins.operands[1];assert op.type==ARM_OP_MEM and op.mem.base==ARM_REG_PC
 literal=((at+4)&~3)+op.mem.disp;target=struct.unpack_from('<I',raw,literal-0x40000)[0]
 assert target&1 and 0x40000<=target<0x40000+len(raw)
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1);u.reg_write(UC_ARM_REG_R0,target)
 u.emu_start(0x591a9,ns['STOP'],count=100)
 assert u.reg_read(UC_ARM_REG_PC)==ns['STOP']
 assert int.from_bytes(u.mem_read(0x6aae8,4),'little')==target
 u.mem_map(0x40000000,0x1000)
 request=0x3001e000;u.mem_write(request,bytes(32))
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1);u.reg_write(UC_ARM_REG_R0,request)
 seen=[];tail=[]
 def observe(uc,pc,size,user):
  if pc in (0x59188,0x591a4,target&~1):seen.append(hex(pc))
  tail.append(hex(pc))
  if len(tail)>8:tail.pop(0)
 u.hook_add(UC_HOOK_CODE,observe)
 error=None
 try:u.emu_start(0x59189,ns['STOP'],count=10000)
 except UcError as exc:error=str(exc)
 assert hex(target&~1) in seen,(hex(at),hex(target),seen,error)
 handshake=int.from_bytes(u.mem_read(0x20070f14,4),'little')
 cases.append(dict(registration_literal_load=hex(at),literal=hex(literal),callback=hex(target),registration_executed=True,callback_entered=True,end_pc=hex(u.reg_read(UC_ARM_REG_PC)),returned=u.reg_read(UC_ARM_REG_PC)==ns['STOP'],invalid=list(invalid),error=error,handshake=handshake,milestones=seen,tail=tail))
table=struct.unpack_from('<6I',raw,0x5baf4-0x40000)
report=dict(id='019',source_sha256=ns['row']['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status='PARTIAL_REAL_CALLBACK_REGISTRATION_AND_ENTRY',case_count=len(cases),cases=cases,state_table=dict(address='0x5baf4',first_five_odd_entries=[hex(v) for v in table[:5]],following_word=hex(table[5]),index_bounds_verified=False),hardware_operations=False,persistence_verified=False,limits=['Only partial real reset and explicit context/queue initialization; original callback registration and dispatch wrappers execute without patches or helper stubs.','Nine callback values come from actual PC-relative loads before direct calls to registration helper 0x591a8; surrounding request-selection branches are not executed.','Every case has independent memory, zero synthetic request and one passive zero MMIO page. No ready bits, controller success, handshake or completion are supplied.','At most 10000 instructions per callback dispatch. Entry or return does not establish validity of the synthetic request or persistence.','Candidate state table extent is inferred from five odd pointers followed by zero; accepted state-index bounds are unverified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(cases=len(cases),callbacks=[dict(target=c['callback'],end=c['end_pc'],handshake=c['handshake'],invalid=c['invalid']) for c in cases])))
