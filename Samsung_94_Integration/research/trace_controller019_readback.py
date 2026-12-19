"""Original upload/readback with an explicit indexed program-RAM model, no ISA execution."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller019_readback.json'
assert not output.exists(),'Preserve prior evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for node in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(node,ast.For) and ast.unparse(node.target)=='edit':break
 nodes.append(node)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
setup=compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec')
results=[]
for corrupt in (None,0,4066):
 ns={'__file__':str(source)}
 exec(setup,ns)
 u=ns['u'];ns['invalid'].clear()
 raw=ns['b'];packed=raw[0x1e000:0x20200];count=4067
 assert int.from_bytes(u.mem_read(0x6aa84,4),'little')==count
 expected=[struct.unpack_from('<H',packed,2*i)[0]|(((packed[2*count+i//8]>>(i%8))&1)<<16) for i in range(count)]
 u.mem_write(0x20030400,packed)
 u.mem_map(0x4001a000,0x1000)
 assert int.from_bytes(u.mem_read(0x6a984,4),'little')==0x40002000
 u.mem_map(0x40002000,0x1000) # Passive register page used by original post-readback store.
 # A nonzero initial register checks preservation outside the low twelve bits.
 initial=0xa5a5c000
 u.mem_write(0x4001a128,struct.pack('<I',initial))
 program={};reads=[];starts=[];state={'selected':None,'latch':None,'fault':False}
 def hook(uc,pc,size,user):
  if pc==0x54924:
   state['latch']=uc.reg_read(UC_ARM_REG_R2)
  elif pc==0x54932:
   index=uc.reg_read(UC_ARM_REG_R2)
   assert index&0x1000
   program[index&0xfff]=state['latch']
  elif pc==0x54942:
   assert [program[i] for i in range(count)]==expected
   if corrupt is not None:
    program[corrupt]^=1
    state['fault']=True
  elif pc==0x54946:
   state['selected']=uc.reg_read(UC_ARM_REG_R0)
  elif pc==0x5496a:
   index=state['selected'];value=program[index]
   # Read port is derived only from stored upload words and selected index.
   uc.mem_write(0x4001a138,struct.pack('<I',value))
   reads.append(index)
  elif pc in (0x54990,0x54998):
   starts.append({'pc':hex(pc),'address':hex(uc.reg_read(UC_ARM_REG_R1)+0x7c),'value':hex(uc.reg_read(UC_ARM_REG_R0))})
  elif pc==0x54972:
   uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook)
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1);u.reg_write(UC_ARM_REG_R0,1)
 u.emu_start(0x548f1,ns['STOP'],count=1000000)
 pc=u.reg_read(UC_ARM_REG_PC)
 assert not ns['invalid'],ns['invalid']
 if corrupt is None:
  assert pc==ns['STOP'],hex(pc)
  assert reads==list(range(count))
  assert [int(x['value'],16) for x in starts]==[initial|0x37,initial|0x1037],starts
  assert int.from_bytes(u.mem_read(0x4001a000,4),'little')&0x40==0
 else:
  assert pc==0x54972 and reads==list(range(corrupt+1)) and not starts
  assert state['fault']
 assert int.from_bytes(u.mem_read(0x20070f14,4),'little')==0
 results.append(dict(corrupt_word=corrupt,uploaded_words=len(program),read_words=len(reads),stop_pc=hex(pc),start_register_writes=starts,handshake=0))
report=dict(id='019',status='PASS_ORIGINAL_READBACK_WITH_EXPLICIT_PROGRAM_RAM_MODEL',source_sha256=ns['row']['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),candidate_packed_sha256=hashlib.sha256(packed).hexdigest(),scenarios=results,hardware_operations=False,persistence_verified=False,model=['17-bit data latch at controller+0x140; index|0x1000 at +0x13c stores the latch into program RAM.','Index without write bit selects a stored word; +0x138 returns that word.','Model is inferred from ARM protocol; actual hardware timing and register semantics are unverified.','No expected-value comparison is bypassed; corrupt stored words are returned unchanged.'],limits=['Explicit candidate staging at 0x20030400; native firmware placement remains unproven.','Partial reset/context setup, not continuous startup.','Register writes after readback do not execute the controller ISA.','No response, completion, handshake, NAND persistence or cold reload supplied or verified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(output),scenarios=results)))
