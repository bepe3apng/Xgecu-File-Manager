"""Bounded callee audit of runtime bytes after the real, explicitly staged OVLY copy."""
from pathlib import Path
import hashlib
BASE=Path(__file__).resolve().parents[1]
source=BASE/'research/audit_handshake019_calls.py'
wrapper=source.read_text(encoding='utf-8')
wrapper=wrapper.replace('handshake019_calls_audit.json','handshake019_overlay_audit.json')
old='exec(compile(engine,str(source)+"[callees]", "exec"),globals())'
injection="""
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1
original_raw=raw
overlay=raw[0x20200:0x22200]
assert len(overlay)==8192 and overlay[:4]==b'OVLY'
u.mem_write(0x20020000,overlay)
u.reg_write(UC_ARM_REG_SP,0x3001f000)
u.reg_write(UC_ARM_REG_LR,0xf0001)
u.reg_write(UC_ARM_REG_R0,0x5c000)
u.reg_write(UC_ARM_REG_R1,0x20020000)
u.emu_start(0x4db43,0xf0000,count=30000)
assert u.reg_read(UC_ARM_REG_PC)==0xf0000
assert bytes(u.mem_read(0x5c000,8192))==overlay
# Scan the original image extent using the actual partial-reset runtime bytes.
raw=bytes(u.mem_read(0x40000,len(original_raw)))
"""
replacement="engine=engine.replace('cache={};hits={};seed_count=0;bounded=0;followed_calls=0;unresolved_calls=0;depth_limited=0',"+repr(injection)+"+'\\ncache={};hits={};seed_count=0;bounded=0;followed_calls=0;unresolved_calls=0;depth_limited=0')\n"
replacement+="engine=engine.replace(\"report=dict(id='019',\",\"report=dict(runtime_sha256=hashlib.sha256(raw).hexdigest(),overlay_sha256=hashlib.sha256(overlay).hexdigest(),overlay_source_staged=True,overlay_copy_executed=True,id='019',\")\n"
replacement+='exec(compile(engine,str(source)+"[overlay-callees]", "exec"),globals())'
assert wrapper.count(old)==1
wrapper=wrapper.replace(old,replacement)
exec(compile(wrapper,str(source)+'[overlay-wrapper]','exec'),globals())
