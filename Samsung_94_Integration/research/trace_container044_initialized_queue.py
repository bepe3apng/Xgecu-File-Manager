"""Original queue initializer before staged handler; preserves prior reports."""
from pathlib import Path
source=Path(__file__).with_name("audit_container044_full_reference.py").read_text()
old="ctx=0x20030000"
assert source.count(old)==1
source=source.replace(old, """# Stage boot helper bytes used by the real initializer.
u.mem_write(0,b[0x2000:0x5188])
u.reg_write(UC_ARM_REG_SP,0x2007f000)
u.reg_write(UC_ARM_REG_LR,0x30001)
u.emu_start(0x5d81,0x30000,count=100000)
assert u.reg_read(UC_ARM_REG_PC)==0x30000, "Initializer did not return"
slot_words=[struct.unpack("<I",bytes(u.mem_read(0x20017d08+0x1c+168*i,4)))[0] for i in range(8)]
assert slot_words==[1]*8
queue_initializer={"entry":"0x5d80","returned":True,"slot_words":slot_words,"geometry_input":"zero-filled RAM at 0x20007f40; not real geometry"}
ctx=0x20030000""")
old="ranges=[(0x3188,0x167bc),"
assert source.count(old)==1
source=source.replace(old,"ranges=[(0,0x167bc),")
old="report={'id':'044','source_sha256':r['sha256'],"
assert source.count(old)==1
source=source.replace(old,old+"\n 'queue_initializer':queue_initializer,")
old="'Main, OV06 and reference OV09 explicitly staged; context/request prepared, other RAM zero; no completion or storage stubs.',"
assert source.count(old)==1
source=source.replace(old,"'Main, boot, OV06 and reference OV09 explicitly staged; original queue initializer executed with zero geometry inputs; context/request prepared; no completion or storage stubs.',")
exec(compile(source,str(Path(__file__)),"exec"))
