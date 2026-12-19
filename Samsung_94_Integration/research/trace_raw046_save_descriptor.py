"""Continue separate046 native save to first descriptor/controller dependency."""
from pathlib import Path
source=Path(__file__).with_name('audit_raw046_reset_save_payload.py').read_text(encoding='utf-8').split('before_events=len(events)')[0]
exec(compile(source,str(Path(__file__)),'exec'))
u.hook_del(h)
start_count=count[0];events.clear();tail.clear();error=None
try:u.emu_start(0x44f73,0x100000,count=50000)
except UcError as e:error=str(e)
report=dict(id='046',source_sha256=row['sha256'],entry='0x44f72',pc=hex(u.reg_read(UC_ARM_REG_PC)),code_hook_hits=count[0]-start_count,events=events,tail=list(tail),error=error,payload_matches_current_glob=bytes(u.mem_read(buffer+0x2000,0x1400))==bytes(u.mem_read(glob,0x1400)),limitations=['Native original reset/scatter ran to application initializer boundary; firmware was explicitly staged.','Reset suffix and save are separate diagnostic entries; prerequisite read and full application initialization were not completed.','Original BOOT/GLOB bytes used; geometry/runtime state comes only from native scatter, not a proven initialized controller.','Prepared destination buffer0x20010000 is an explicit diagnostic save input.','No NVIC model, fabricated peripheral reads, successful callback, controller completion or persistent backing store.','No full CID route, permanent RPMB reset or independent cold reload established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
