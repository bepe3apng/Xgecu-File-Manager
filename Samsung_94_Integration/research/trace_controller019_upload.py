"""Candidate packed controller program: original upload loop, no readback success."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn import UC_HOOK_CODE,UcError
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller019_upload.json'
assert not output.exists(),'Preserve prior evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.For) and ast.unparse(n.target)=='edit':break
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
u=ns['u'];raw=ns['b'];invalid=ns['invalid'];invalid.clear()
count=int.from_bytes(u.mem_read(0x6aa84,4),'little')
entry=int.from_bytes(u.mem_read(0x6aa80,4),'little')
assert count==4067 and entry==0x37
halfwords=count+(count+15)//16
rounded=((halfwords+255)//256)*512
assert rounded==0x2200 and raw[0x1e000+rounded:0x1e004+rounded]==b'OVLY'
packed=raw[0x1e000:0x20200]
low=struct.unpack_from('<'+'H'*count,packed)
high=struct.unpack_from('<'+'H'*((count+15)//16),packed,count*2)
decoded=[v|(((high[i//16]>>(i%16))&1)<<16) for i,v in enumerate(low)]
# Explicit candidate staging, not a proven native source transfer.
u.mem_write(0x20030400,packed)
controller=int.from_bytes(u.mem_read(0x6a990,4),'little')
assert controller==0x4001a000,hex(controller)
u.mem_map(controller,0x1000)
written=[];indices=[]
def observe(uc,pc,size,user):
 if pc==0x54924:written.append(uc.reg_read(UC_ARM_REG_R2))
 if pc==0x54932:indices.append(uc.reg_read(UC_ARM_REG_R2))
u.hook_add(UC_HOOK_CODE,observe)
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1);u.reg_write(UC_ARM_REG_R0,1)
u.emu_start(0x548f1,0x54942,count=500000)
assert u.reg_read(UC_ARM_REG_PC)==0x54942 and not invalid
assert written==decoded and indices==[i|0x1000 for i in range(count)]
# Original default-source calculation independently reaches the known OVLY.
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1)
u.reg_write(UC_ARM_REG_R0,0x5c000);u.reg_write(UC_ARM_REG_R1,0)
u.emu_start(0x4db43,0x4db60,count=100)
assert u.reg_read(UC_ARM_REG_PC)==0x4db60 and u.reg_read(UC_ARM_REG_R4)==0x20032600
report=dict(id='019',source_sha256=ns['row']['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),status='PASS_CANDIDATE_PACKED_CONTROLLER_UPLOAD_LOOP',word_count=count,entry_parameter=hex(entry),candidate_file_offset='0x1e000',candidate_bytes=len(packed),packed_sha256=hashlib.sha256(packed).hexdigest(),decoded_u32le_sha256=hashlib.sha256(struct.pack('<'+'I'*count,*decoded)).hexdigest(),first_words=[hex(v) for v in decoded[:32]],last_words=[hex(v) for v in decoded[-16:]],distinct_words=len(set(decoded)),high_bit_set=sum(v>>16 for v in decoded),upload_words_verified=len(written),upload_index_writes_verified=len(indices),mmio_data=hex(controller+0x140),mmio_index=hex(controller+0x13c),stopped_before_readback='0x54942',default_overlay_source='0x20032600',candidate_next_file_magic='OVLY',hardware_operations=False,persistence_verified=False,limits=['Partial reset/context/queue setup; no continuous startup.','File offset 0x1e000 is a candidate inferred from packed length and adjacency to known OVLY, not a proven native transfer into 0x20030400.','Original upload loop executes every data/index store against passive MMIO; independent unpacking verifies each register value.','Stops before original readback verification; no readback, start, response, IRQ, handshake or completion supplied.','17-bit words are not decoded as instructions; ISA and queue/handshake semantics remain unknown.','Matching default overlay displacement does not prove placement of the source firmware in RAM.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
