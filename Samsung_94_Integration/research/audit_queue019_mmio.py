"""Bounded search for shared-queue addresses passed to peripheral registers."""
from pathlib import Path
import ast,hashlib
BASE=Path(__file__).resolve().parents[1]
source=BASE/'research/audit_handshake019_cfg.py'
indexed=BASE/'research/audit_handshake019_indexed.py'
tree=ast.parse(indexed.read_text(encoding='utf-8'))
override=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='override' for t in n.targets))
engine=source.read_text(encoding='utf-8')
changes=[
 ('handshake019_cfg_audit.json','queue019_mmio_audit.json'),
 ('cache={};hits={};seed_count=0;bounded=0',"from capstone import CS_MODE_MCLASS\ncs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True\n"+override+'\ncache={};hits={};seed_count=0;bounded=0'),
 ('if dest is not None and target-0xa0<=dest<=target+8:',"value=known.get(ops[0].reg) if ops[0].type==ARM_OP_REG else None\n   if dest is not None and 0x40000000<=dest<0x60000000 and (dest==0x4001a148 or (value is not None and 0x20070a00<=value<0x20071000)):"),
 ('exact_handshake=dest==target','queue_pointer_value=value is not None and 0x20070a00<=value<0x20071000'),
 ("exact=[r for r in rows if r['exact_handshake']]","exact=[r for r in rows if r['queue_pointer_value']]"),
 ("assert any(r['pc']=='0x55384' and r['value']=='0x0' for r in exact),exact","assert any(r['pc']=='0x5535e' and r['address']=='0x4001a148' and r['value']=='0x0' for r in rows),rows"),
 ('PARTIAL_BOUNDED_CFG_ALIAS_AUDIT','PARTIAL_QUEUE_POINTER_MMIO_AUDIT'),
 ("positive_control=dict(pc='0x55384',value=0,found=True)","positive_control=dict(pc='0x5535e',address='0x4001a148',value=0,found=True)"),
 ("target=hex(target),candidates=rows,exact_candidates=exact","queue_window=['0x20070a00','0x20071000'],candidates=rows,queue_pointer_candidates=exact"),
 ("scenario_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),","scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),engine_sha256="+repr(hashlib.sha256(source.read_bytes()).hexdigest())+","),
 ("Register-indexed addresses, external code and DMA remain unresolved.","Constant register indexes are resolved; unknown indexes, external code and DMA remain unresolved."),
 ("Positive control verifies detection of the known handshake clear only.","Positive control verifies the known zero store to doorbell 0x4001a148. Queue-pointer candidates are possible configuration writes, not proof of DMA or a controller memory map."),
]
for old,new in changes:
 assert engine.count(old)==1,(old,engine.count(old))
 engine=engine.replace(old,new)
import argparse
parser=argparse.ArgumentParser()
parser.add_argument('--shared-window',action='store_true')
args=parser.parse_args()
if args.shared_window:
 engine=engine.replace('queue019_mmio_audit.json','shared019_mmio_audit.json').replace('0x20070a00','0x20070000').replace('0x20071000','0x20080000')
 engine=engine.replace('assert readword(0x6a98c)==0x20070000','assert readword(0x6a98c)==0x20070a00')
exec(compile(engine,str(source)+'[queue-mmio]','exec'),globals())
