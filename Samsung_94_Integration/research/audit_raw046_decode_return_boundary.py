"""Check independent decoder against native memory before subsequent scatter clear."""
from pathlib import Path
source=Path(__file__).with_name('audit_raw046_scatter_independent_decode.py').read_text(encoding='utf-8')
needle="exec(compile(source,str(Path(__file__)),'exec'))"
assert source.count(needle)==1
source=source.replace(needle,"source=source.replace('if a==0x41432:', 'if a==0x40214:')\n"+needle)
source=source.replace("assert u.reg_read(UC_ARM_REG_PC)==0x41432","assert u.reg_read(UC_ARM_REG_PC)==0x40214")
needle="produced_bytes=len(out);overrun=bytes(out[0x364:]);out=out[:0x364]"
replacement="""produced_bytes=len(out)
assert bytes(out)==bytes(u.mem_read(0x66c00,len(out)))
assert u.reg_read(UC_ARM_REG_R1)==0x66c00+len(out)
assert u.reg_read(UC_ARM_REG_R0)==src+0x40000
overrun=bytes(out[0x364:]);out=out[:0x364]"""
assert source.count(needle)==1
source=source.replace(needle,replacement)
source=source.replace("overrun_native_execution_checked=False","overrun_native_execution_checked=True,native_return_pc='0x40214',native_destination_end=hex(u.reg_read(UC_ARM_REG_R1)),native_source_end=hex(u.reg_read(UC_ARM_REG_R0))")
source=source.replace("Native reset executes only to0x41432.","Native reset stops at decompressor return0x40214 before subsequent scatter clear; all891 output bytes and source/destination cursors match independent decoder.")
exec(compile(source,str(Path(__file__)),'exec'))
