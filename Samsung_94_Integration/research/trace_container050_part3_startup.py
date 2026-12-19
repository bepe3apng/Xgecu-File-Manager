"""Startup050 with source-bound part3 staged at selector destination; no storage completion."""
from pathlib import Path
p=Path(__file__).with_name("trace_container050_startup_dependencies.py")
source=p.read_text(encoding="utf-8")
old="u.mem_write(0x414c8,main);active.append((0x414c8,main));phase[0]="
new="""part3=ns['parts'][3]
selector=json.loads((ns['ROOT']/'research/container_selectors_runtime.json').read_text())
selection=next(x for x in selector['images'] if x['id']=='050')
assert selection['source_sha256']==ns['row']['sha256']
selected=next(x for x in selection['selections'] if x['index']==3)
assert selected['selected_destination']=='0x20010000' and selected['sha256']==hashlib.sha256(part3).hexdigest()
u.mem_map(0x20010000,0x10000);u.mem_write(0x20010000,part3)
u.mem_write(0x414c8,main);active.append((0x414c8,main));phase[0]="""
assert source.count(old)==1;source=source.replace(old,new)
old="if 0x20000000<=address<0x50000000 or 0xe0000000<=address:"
new="if (0x20000000<=address<0x50000000 or 0xe0000000<=address) and not (0x20010000<=address and address+8<=0x20010000+len(ns['parts'][3])):"
assert source.count(old)==1;source=source.replace(old,new)
source=source.replace("scatter_instructions=scatter_instructions,","staged_part3=dict(destination=selected['selected_destination'],bytes=len(part3),sha256=selected['sha256']),scatter_instructions=scatter_instructions,")
source=source.replace("'No overlay is staged, no external RAM content, read response, geometry or readiness is supplied.'","'Part3 is explicitly staged at SHA-bound selector destination; transfer itself is not executed. Other external RAM, MMIO reads and completion remain unsupplied.'")
exec(compile(source,str(Path(__file__)),"exec"))
