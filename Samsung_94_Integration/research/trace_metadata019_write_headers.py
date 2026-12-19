"""Actual backend header preparation, bounded at first storage MMIO; no completion."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn import UcError
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/metadata019_write_headers.json'
assert not output.exists(),'Preserve earlier evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.For) and ast.unparse(n.target)=='edit':break
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
cases=[]
for initial_generation in (5,0):
 ns={'__file__':str(source)}
 exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
 u=ns['u'];invalid=ns['invalid'];invalid.clear()
 # Explicit synthetic metadata input, never a claimed NAND read.
 u.mem_write(0x60000,bytes(0x4000))
 u.mem_write(0x60008,struct.pack('<I',initial_generation))
 u.mem_write(0x60014,struct.pack('<BBH',0,0,1))
 u.mem_write(0x60018,struct.pack('<HHHH',0x12,0,0x34,0))
 u.mem_write(0x6aa88,struct.pack('<I',255))
 u.mem_write(0x6af52,bytes(2))
 sentinel=bytes(range(16));u.mem_write(0x60d3c,sentinel)
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1)
 error=None
 try:u.emu_start(0x4b66d,ns['STOP'],count=30000)
 except UcError as exc:error=str(exc)
 assert invalid and invalid[0]['address']=='0x400021b0',(invalid,error,hex(u.reg_read(UC_ARM_REG_PC)))
 desc=u.reg_read(UC_ARM_REG_R4)
 words=struct.unpack('<16I',u.mem_read(desc,64))
 assert words[1]==4 and words[6:8]==(0x60000,0x62000),words
 generation=int.from_bytes(u.mem_read(0x60008,4),'little')
 assert generation==(initial_generation-1)&0xffffffff
 records=[]
 for index in range(2):
  for duplicate in range(2):
   at=desc+0x70+index*0x3c+duplicate*12
   fields=struct.unpack('<III',u.mem_read(at,12))
   assert fields[1]==generation and fields[2]&0xffff==0x4f42,(hex(at),fields)
   records.append(dict(address=hex(at),words=[hex(v) for v in fields],descriptor_index=index,duplicate=duplicate))
 assert bytes(u.mem_read(0x60d3c,16))==sentinel
 cases.append(dict(initial_generation=initial_generation,next_generation=generation,descriptor=hex(desc),descriptor_words=[hex(v) for v in words],header_records=records,boundary=list(invalid),error=error,cid_unchanged=True))
report=dict(id='019',source_sha256=ns['row']['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),status='PASS_ACTUAL_BACKEND_HEADER_PREPARATION_TO_MMIO',cases=cases,hardware_operations=False,persistence_verified=False,storage_read_executed=False,storage_write_completed=False,limits=['Partial reset and explicit real context/queue initialization; no continuous startup.','Metadata page, candidate blocks 0x12/0x34, allocator free mask, generation and CID sentinel are synthetic inputs.','Original save wrapper/backend/allocator/builder/queue execute without firmware patches or helper stubs.','Four header records are observed in RAM before first storage MMIO. Their physical NAND/OOB encoding and transfer are unverified.','No controller response, handshake or completion is supplied; generation rollover alone does not establish recovery correctness.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
