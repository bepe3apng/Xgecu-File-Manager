"""Diagnostic native geometry producer entries; strict peripheral boundary, no ready injection."""
from pathlib import Path
import json,hashlib,struct
from unicorn import UcError
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
setup=Path(__file__).with_name('trace_container050_startup_dependencies.py')
cases=[]
for mode in (0,4):
 ns={'__file__':str(Path(__file__))}
 exec(compile(setup.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0],str(setup),'exec'),ns)
 u=ns['u'];parts=ns['ns']['parts']
 for base,b in ((0x414c8,parts[1]),(0x5a480,parts[2])):
  u.mem_write(base,b);ns['active'].append((base,b))
 ns['active'][0]=(0x40000,parts[0][:0x14c8])
 ns['phase'][0]='diagnostic_geometry_producer'
 # Explicit diagnostic caller input, never evidence of production configuration.
 config=bytearray(16);config[0]=mode
 struct.pack_into('<II',config,4,1,1);config[12:16]=bytes((7,7,1,1))
 u.mem_write(0x80000,bytes(config))
 for reg,value in ((UC_ARM_REG_R0,0x80000),(UC_ARM_REG_SP,0x7f000),(UC_ARM_REG_LR,0x90001)):
  u.reg_write(reg,value)
 ns['events'].clear();ns['tail'].clear();before=ns['count'][0]
 reached=[]
 def mark(uc,pc,size,_):
  if pc in (0x52792,0x51968,0x5de24,0x52d06,0x5df4c,0x5df90):reached.append(hex(pc))
 u.hook_add(ns['UC_HOOK_CODE'],mark);u.ctl_remove_cache(0x40000,0x90000)
 error=None
 try:u.emu_start(0x5decf,0x90000,count=200000)
 except UcError as exc:error=str(exc)
 assert ns['events'],'Instruction bound reached without classified boundary'
 assert ns['events'][0]['kind']=='unsupplied_read_stopped_before_instruction',ns['events']
 assert not reached, reached
 source=bytes(u.mem_read(0x6ef74,0xfc))
 assert struct.unpack_from('<II',source)==(1,1)
 cases.append(dict(mode=mode,diagnostic_input=bytes(config).hex(),instructions=ns['count'][0]-before,stop_pc=hex(u.reg_read(UC_ARM_REG_PC)),events=list(ns['events']),reached=reached,geometry_source=source.hex(),tail=list(ns['tail']),error=error))
main=parts[1];table=main[0x59d04-0x414c8:0x59d04-0x414c8+208]
assert len(table)==208
assert table[46:52]==bytes.fromhex('ecde94f3a4c6')
assert table[52:]==bytes(156)
# Bind the two enabling callsites to executable bytes and decoded BL destinations.
cs=ns['cs'];calls=[]
for address in (0x5df4a,0x5df8e):
 b=parts[2][address-0x5a480:address-0x5a480+6]
 ins=list(cs.disasm(b,address));assert len(ins)==2
 assert ins[0].mnemonic=='movs' and ins[0].op_str=='r0, #1'
 assert ins[1].mnemonic=='bl' and ins[1].op_str=='#0x51968'
 calls.append(dict(address=hex(address),bytes=b.hex(),instructions=[i.mnemonic+' '+i.op_str for i in ins]))
r=dict(id='050',source_sha256=ns['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(setup.read_bytes()).hexdigest(),nand_table=dict(address='0x59d04',stride=52,entries=[dict(index=i,bytes=table[i*52:(i+1)*52].hex(),id=table[i*52+46:(i+1)*52].hex()) for i in range(4)]),enabling_calls=calls,cases=cases,limitations=['Diagnostic direct entry at 0x5dece after native scatter; main and part2 explicitly staged.','Inputs including count=1 are synthetic and are not recovered production configuration.','Strict stop before peripheral read; no readiness, ID, completion, helper return or IRQ supplied.','Table bytes and enabling callsites do not prove that NAND matches or a transfer completes.','Continuous startup, persistent write and independent cold read remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),cases=[{k:c[k] for k in ('mode','instructions','stop_pc','events','reached')} for c in cases],nand_id=table[46:52].hex(),enabling_calls=calls,hardware_enabled=False,persistence_verified=False),indent=2))
