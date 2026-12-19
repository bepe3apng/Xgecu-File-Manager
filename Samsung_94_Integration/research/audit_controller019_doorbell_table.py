"""Check table/doorbell arithmetic; do not assign controller PC semantics."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
out=BASE/'research/controller019_doorbell_table.json'
assert not out.exists(),'Preserve evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for node in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(node,ast.For) and ast.unparse(node.target)=='edit':break
 nodes.append(node)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
u=ns['u'];stop=ns['STOP'];raw=ns['b']
u.mem_map(0x4001a000,0x1000)
parameter=int.from_bytes(u.mem_read(0x6aa80,4),'little')
assert parameter==0x37
cases=[]
for request in (3,4,6):
 ptr=0x73000
 u.mem_write(ptr,struct.pack('<I',request))
 u.mem_write(0x4001a000,bytes(0x1000))
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,stop|1)
 u.reg_write(UC_ARM_REG_R0,ptr);u.reg_write(UC_ARM_REG_R1,0x71cf4)
 u.emu_start(0x55343,0x5537c,count=1000)
 assert u.reg_read(UC_ARM_REG_PC)==0x5537c
 actual=int.from_bytes(u.mem_read(0x4001a148,4),'little')
 assert actual==0x59+2*parameter==0xc7
 assert int.from_bytes(u.mem_read(0x20070e80,4),'little')==request
 assert int.from_bytes(u.mem_read(0x20070e7c,4),'little')==0x71cf4
 assert int.from_bytes(u.mem_read(0x20070f14,4),'little')==0
 cases.append(dict(request=request,argument='0x71cf4',doorbell=hex(actual),stop_pc='0x5537c',handshake=0))
catalog=json.loads((BASE/'catalog.json').read_text())
layout_path=BASE/'research/controller_family_layout.json'
layout=json.loads(layout_path.read_text())
variants=[];decoded=[]
for members in layout['candidate_groups'].values():
 ident=members[0];info=next(r for r in layout['images'] if r['id']==ident);row=next(r for r in catalog['images'] if r['id']==ident)
 b=(BASE/row['file']).read_bytes();assert hashlib.sha256(b).hexdigest()==row['sha256']
 p=b[int(info['candidate_start'],16):int(info['candidate_end'],16)]
 assert hashlib.sha256(p).hexdigest()==info['candidate_sha256']
 n=info['word_count'];w=[struct.unpack_from('<H',p,2*i)[0]|(((p[2*n+i//8]>>(i%8))&1)<<16) for i in range(n)]
 table=w[0x37:0x63]
 assert len(table)==44 and sum(x>>12==0xd for x in table)==20 and table.count(0x1e0db)==24
 assert all(x>>12==0xd or x==0x1e0db for x in table)
 assert w[0x63:0x68]==[0x13000,0x13100,0x13200,0xa4c0,0x13000]
 variants.append(dict(id=ident,identical_ids=members,source_sha256=row['sha256'],table_start='0x37',table_end_exclusive='0x63',table_words=[hex(x) for x in table],following_words=[hex(x) for x in w[0x63:0x80]],last16_words=[hex(x) for x in w[-16:]]))
 decoded.append(w)
suffix=0
while suffix<min(map(len,decoded)) and all(w[-1-suffix]==decoded[0][-1-suffix] for w in decoded):suffix+=1
assert suffix==70
report=dict(id='019',source_sha256=hashlib.sha256(raw).hexdigest(),script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),layout_sha256=hashlib.sha256(layout_path.read_bytes()).hexdigest(),status='PARTIAL_DOORBELL_TABLE_ARITHMETIC_VERIFIED',case_count=len(cases),scenarios=cases,variants=variants,common_suffix_words=suffix,confirmed=['Original ARM submit code sets doorbell0xc7 for explicit request indices3/4/6 and stops before reading handshake.','0xc7 = 0x59 + 2*0x37 = 2*(0x37+44)+1.','All five decoded variants have44 words at[0x37,0x63), comprising20 class0xd words and24 identical0x1e0db words.','Words immediately after this block are identical across all five variants.'],hypotheses=['The44-word block may be a dispatch table.','Doorbell may encode the position0x63 immediately after the block.','Configuration low12 parameter0x37 may specify a table base rather than initial PC.'],limits=['Request indices and argument are explicit isolated inputs, not real device requests.','Passive MMIO; no controller execution, positive handshake or successful storage operation supplied.','Arithmetic alone does not establish doorbell encoding, table semantics or initial PC.','No controller/NAND model, persistent RPMB reset or cold reload demonstrated.'],hardware_operations=False,persistence_verified=False)
out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(out),cases=len(cases),variants=len(variants),suffix_words=suffix,status=report['status'])))
