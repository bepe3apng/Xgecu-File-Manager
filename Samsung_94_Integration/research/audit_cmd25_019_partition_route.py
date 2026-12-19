"""Classify CMD25 partition3 route using original instructions and bounded getter execution."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_R0,UC_ARM_REG_PC
BASE=Path(__file__).resolve().parents[1]
out=BASE/'research/cmd25_019_partition_route.json'
assert not out.exists(),'Preserve evidence'
c=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'));row=next(x for x in c['images'] if x['id']=='019');b=(BASE/row['file']).read_bytes()
assert hashlib.sha256(b).hexdigest()==row['sha256']
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
def code(lo,hi):return [dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in cs.disasm(b[lo-0x40000:hi-0x40000],lo)]
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0x40000,b)
ctx=0x80000;stop=0x90000;u.mem_write(0x6a920,struct.pack('<I',ctx));u.reg_write(UC_ARM_REG_SP,0x8f000)
scenarios=[]
for value in range(256):
 u.mem_write(ctx+0xd3,bytes([value]));u.reg_write(UC_ARM_REG_LR,stop|1)
 u.emu_start(0x5b949,stop,count=20)
 actual=u.reg_read(UC_ARM_REG_R0);assert actual==value&7 and u.reg_read(UC_ARM_REG_PC)==stop
 scenarios.append(dict(input=value,partition_access=actual))
route=code(0x40c40,0x40c74)
assert any(x['mnemonic']=='bl' and x['operands']=='#0x5b948' for x in route)
assert any(x['mnemonic']=='cmp' and x['operands']=='r0, #3' for x in route)
assert any(x['mnemonic']=='bl' and x['operands']=='#0x4389c' for x in route)
frames=code(0x438d6,0x43928);response=code(0x43224,0x43270)
report=dict(id='019',status='PASS_CMD25_PARTITION3_RPMB_ROUTE_CLASSIFICATION',source_sha256=row['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),getter_scenarios=scenarios,getter=code(0x5b948,0x5b956),dispatch=route,request_frame_code=frames,response_frame_code=response,frame_layout=dict(data='0xc4',nonce='0x1e4',write_counter='0x1f4',address='0x1f8',block_count='0x1fa',result='0x1fc',request_response='0x1fe'),interpretation=['Getter reads context byte+0xd3 masked with7, consistent with EXT_CSD PARTITION_CONFIG[211] PARTITION_ACCESS.','CMD25 partition_access3 branches to0x4389c.','Request and response fields match standard512-byte RPMB frame layout.','The previous proposed CMD25(mode3)->0x4389c FFU path is reclassified as RPMB processing, not evidence of firmware download.'],hardware_operations=False,persistence_verified=False,limits=['Only the getter is dynamically executed; request/response handler classification uses original static instructions.','No MMIO completion, controller reply, source staging, key programming, reset or cold reload is supplied.','Does not exclude firmware update through a different CMD25 state or handler.','Does not establish physical command semantics for internal controller descriptors.'])
out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print(json.dumps(dict(output=str(out),getter_cases=len(scenarios),classification=report['status'])))
