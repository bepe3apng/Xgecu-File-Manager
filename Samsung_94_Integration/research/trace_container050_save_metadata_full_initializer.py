"""Diagnostic full metadata initializer after native scatter; strict device-read boundaries."""
from pathlib import Path
import json,hashlib
from unicorn import UcError
from unicorn.arm_const import *
p=Path(__file__).with_name('trace_container050_startup_dependencies.py')
ns={'__file__':str(Path(__file__))}
source=p.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0]
exec(compile(source,str(p)+'[scatter setup]','exec'),ns)
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
u=ns['u'];parts=ns['ns']['parts'];before=ns['count'][0]
for index,base in [(1,0x414c8),(2,0x5a480)]:
 b=parts[index];u.mem_write(base,b);ns['active'].append((base,b))
ns['phase'][0]='diagnostic_save_metadata_initializer';ns['events'].clear();ns['tail'].clear()
u.reg_write(UC_ARM_REG_SP,0x80000);u.reg_write(UC_ARM_REG_LR,0x90001);u.reg_write(UC_ARM_REG_R0,0)
u.ctl_remove_cache(0x40000,0x90000)
error=None
try:u.emu_start(0x5aa4f,0x90000,count=100000)
except UcError as e:error=str(e)
pc=u.reg_read(UC_ARM_REG_PC)
fields={hex(off):hex(int.from_bytes(u.mem_read(0x67568+off,4),'little')) for off in range(0,0x20,4)}
assert fields['0xc']=='0x60000' and fields['0x10']=='0x62400' and fields['0x14']=='0x63800'
r=dict(id='050',source_sha256=ns['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),entry='0x5aa4e',scatter_instructions=before,initializer_instructions=ns['count'][0]-before,stop_pc=hex(pc),returned_to_sentinel=pc==0x90000,fields=fields,events=ns['events'],write_only_pages=ns['writes'],tail=list(ns['tail']),error=error,limitations=['Explicit diagnostic entry into part2 after original050 scatter; main and part2 are staged, reset-to-entry continuity not proved.','No external RAM content, MMIO read values, IRQ or completion supplied. Existing strict startup read guards retained.','RAM-only initialization does not establish production geometry, BOOT loading, persistent write or cold-read.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8');print(json.dumps(r,indent=2))
