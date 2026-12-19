"""Stop before native046 submit-page loads, independent of memory protection caching."""
from pathlib import Path
wrapper=Path(__file__).with_name('trace_raw046_save_submit.py').read_text(encoding='utf-8')
marker="exec(compile(source,str(Path(__file__)),'exec'))"
prefix,sep,suffix=wrapper.rpartition(marker);assert sep and not suffix.strip()
exec(compile(prefix,str(Path(__file__)),'exec'))
needle="u.mem_map(0x4001a000,0x1000,UC_PROT_WRITE)"
addition="""
# Architectural instruction check supplements UC_PROT_WRITE: do not let backing zeros answer a read.
strict_reads=[]
def strict_submit_read(uc,a,size,data):
 ins=next(nd.disasm(bytes(uc.mem_read(a,size)),a),None)
 if ins is None or not ins.mnemonic.startswith('ldr'):return
 for operand in ins.operands:
  if operand.type!=ARM_OP_MEM:continue
  op=operand.mem
  if op.index:
   raise AssertionError('Review indexed load before trusting strict diagnostic')
  address=(nr(uc,op.base)+op.disp)&0xffffffff
  if 0x4001a000<=address<0x4001b000:
   item=dict(kind='peripheral_read_stopped_before_execution',pc=hex(a),address=hex(address),instruction=ins.mnemonic,operands=ins.op_str)
   strict_reads.append(item);events.append(item);uc.emu_stop()
u.hook_add(UC_HOOK_CODE,strict_submit_read)
u.ctl_remove_cache(0x40000,0x80010)
"""
# Indexed ordinary loads exist; only register-page loads at issue use an immediate base.
addition=addition.replace("if op.index:\n   raise AssertionError('Review indexed load before trusting strict diagnostic')","if op.index:continue")
assert source.count(needle)==1
source=source.replace(needle,needle+'\n'+addition)
source=source.replace("submit_register_prefix=","strict_read_boundaries=strict_reads,supersedes_boundary_claim='trace_raw046_save_submit.json relied only on page protection and reached a read-modify-write; its no-peripheral-read interpretation is invalid',submit_register_prefix=")
source=source.replace("'Submit-register page0x4001a000 accepts CPU writes only; CPU reads forbidden, side effects unmodeled. Host-side inspection is not peripheral readback.'","'Submit page is write-only backing, supplemented by instruction guard stopping immediate-base LDR loads before execution; indexed-load completeness is not claimed. Host inspection is not peripheral readback.','Previous non-strict submit diagnostic missed a native read-modify-write and must not serve as no-MMIO-read evidence.'")
exec(compile(source,str(Path(__file__)),'exec'))
