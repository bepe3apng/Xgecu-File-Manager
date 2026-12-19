"""Conditional control-register readback diagnostic, never hardware semantics/completion proof."""
from pathlib import Path
import json,hashlib,struct
from unicorn import UcError,UC_HOOK_CODE,UC_PROT_READ,UC_PROT_WRITE
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
setup=Path(__file__).with_name('trace_container050_startup_dependencies.py')
source=setup.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0]
old='if 0x20000000<=address<0x50000000 or 0xe0000000<=address:'
assert source.count(old)==1
source=source.replace(old,'if (0x20000000<=address<0x50000000 or 0xe0000000<=address) and not (address==0x4000a028 and 0x51416<=pc<0x51460):')
cases=[]
for mode in (0,4):
 ns={'__file__':str(Path(__file__))}
 exec(compile(source,str(setup)+'[conditional_control_readback]', 'exec'),ns)
 u=ns['u'];parts=ns['ns']['parts']
 ns['active'][0]=(0x40000,parts[0][:0x14c8])
 for base,b in ((0x414c8,parts[1]),(0x5a480,parts[2])):
  u.mem_write(base,b);ns['active'].append((base,b))
 ns['phase'][0]='conditional_diagnostic'
 config=bytearray(16);config[0]=mode
 struct.pack_into('<II',config,4,1,1);config[12:16]=bytes((7,7,1,1))
 u.mem_write(0x80000,bytes(config))
 # Readback memory is explicitly an assumption, restricted by guarded code loads.
 u.mem_map(0x4000a000,0x1000,UC_PROT_READ|UC_PROT_WRITE)
 for reg,value in ((UC_ARM_REG_R0,0x80000),(UC_ARM_REG_SP,0x7f000),(UC_ARM_REG_LR,0x90001)):
  u.reg_write(reg,value)
 ns['events'].clear();ns['tail'].clear();before=ns['count'][0]
 stores=[];loads=[];reached=[];shadow=[None]
 def record(uc,pc,size,_):
  if pc in (0x52792,0x51968,0x5de24,0x52d06):reached.append(hex(pc))
  if not 0x51416<=pc<0x51460:return
  i=next(ns['cs'].disasm(bytes(uc.mem_read(pc,size)),pc,count=1))
  if i.mnemonic not in ('str','ldr') or '[r0, #0x28]' not in i.op_str:return
  assert uc.reg_read(UC_ARM_REG_R0)==0x4000a000
  if i.mnemonic=='str':
   value=uc.reg_read(UC_ARM_REG_R1 if i.op_str.startswith('r1,') else UC_ARM_REG_R2)
   stores.append(dict(pc=hex(pc),value=hex(value)));shadow[0]=value
  else:
   assert shadow[0] is not None
   assert int.from_bytes(uc.mem_read(0x4000a028,4),'little')==shadow[0]
   loads.append(dict(pc=hex(pc),assumed_readback=hex(shadow[0])))
 u.hook_add(UC_HOOK_CODE,record);u.ctl_remove_cache(0x40000,0x90000)
 error=None
 try:u.emu_start(0x5decf,0x90000,count=200000)
 except UcError as exc:error=str(exc)
 assert error is None,error
 assert u.reg_read(UC_ARM_REG_PC)==0x51460
 assert len(ns['events'])==1 and ns['events'][0]['address']=='0x4000a02c',ns['events']
 assert len(stores)==58 and len(loads)==48,(len(stores),len(loads))
 assert stores[0]['value']=='0x100' and stores[-1]['value']=='0x0'
 assert not reached
 assert bytes(u.mem_read(0x6efc4,12))==bytes(12)
 cases.append(dict(mode=mode,diagnostic_input=bytes(config).hex(),instructions=ns['count'][0]-before,stop_pc=hex(u.reg_read(UC_ARM_REG_PC)),events=list(ns['events']),control_stores=stores,conditional_control_reads=loads,reached=reached,tail=list(ns['tail'])))
main=parts[1];cs=ns['cs']
def decode(lo,hi):
 b=main[lo-0x414c8:hi-0x414c8]
 return [dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in cs.disasm(b,lo)]
capture=decode(0x51460,0x51470)
assert [i['operands'] for i in capture]==['r2, [r0, #0x2c]','r1, [pc, #0x2ec]','r2, [r1, #0x50]','r2, [r0, #0x30]','r2, [r1, #0x54]','r0, [r0, #0x34]','r0, [r1, #0x58]','lr']
reset=decode(0x524a0,0x524ca)
assert any(i['operands']=='r2, [r1, #0x1c]' and i['mnemonic']=='ldr' for i in reset)
assert any(i['operands']=='#0x524c2' and i['mnemonic']=='bne' for i in reset)
r=dict(id='050',source_sha256=ns['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(setup.read_bytes()).hexdigest(),cases=cases,capture_instructions=capture,reset_poll_instructions=reset,external_capture=[dict(register=hex(0x4000a000+off),destination=hex(0x6ef74+dst)) for off,dst in ((0x2c,0x50),(0x30,0x54),(0x34,0x58))],limitations=['Synthetic input and explicitly staged main/part2 after native scatter; no continuous reset claim.','Control register 0x4000a028 alone uses assumed last-written-value readback. Its actual hardware semantics are NOT established.','All other external reads retain the strict guard; first capture read 0x4000a02c stops before execution.','58 control stores and 48 conditional reads describe a diagnostic sequence, not observed device behavior.','Reset polling requires device semantics: passive last-write memory cannot establish self-clearing command bits.','NAND ID, production geometry, DMA completion, persistent writes and independent cold read remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),cases=[dict(mode=c['mode'],instructions=c['instructions'],stop_pc=c['stop_pc'],events=c['events'],stores=len(c['control_stores']),conditional_reads=len(c['conditional_control_reads'])) for c in cases],external_capture=r['external_capture'],hardware_enabled=False,persistence_verified=False),indent=2))
