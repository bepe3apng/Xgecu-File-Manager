"""046 submit write-only diagnostic: no controller reads, IRQ or completion."""
from pathlib import Path
source=Path(__file__).with_name('trace_raw046_save_initialized_queue.py').read_text(encoding='utf-8')
needle="try:u.emu_start(0x44f73,0x100000,count=50000)"
assert source.count(needle)==1
source=source.replace(needle,"u.mem_map(0x4001a000,0x1000,UC_PROT_WRITE)\n"+needle)
source=source.replace("descriptor_prefix=bytes(","submit_register_prefix=bytes(u.mem_read(0x4001a000,32)).hex(),descriptor_bitmap=hex(struct.unpack('<I',bytes(u.mem_read(0x6e2f8,4)))[0]),descriptor_prefix=bytes(")
source=source.replace("'No persistent write, full CID route, authenticated RPMB reset or independent cold reload established.'","'Submit-register page0x4001a000 accepts CPU writes only; CPU reads forbidden, side effects unmodeled. Host-side inspection is not peripheral readback.','No persistent write, full CID route, authenticated RPMB reset or independent cold reload established.'")
exec(compile(source,str(Path(__file__)),'exec'))
