"""Diagnostic native suffixes with table-derived NAND ID; no device response claim."""
from pathlib import Path
import json,struct,hashlib,collections
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
out=Path(__file__).with_suffix(".json");assert not out.exists()
r=next(x for x in json.loads((ROOT/"catalog.json").read_text())["images"] if x["id"]=="044")
b=(ROOT/r["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==r["sha256"]
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
u.mem_map(0,0x40000);u.mem_write(0,b[0x2000:0x7800]);u.mem_write(0x3188,b[0x8000:0x1b634]);u.mem_write(0x18fe8,b[0x2c000:0x31b74]);u.mem_map(0x20000000,0x80000)
u.mem_protect(0,0x40000,UC_PROT_READ|UC_PROT_EXEC)
table=b[0x50b0:0x50e4];sp=0x2007ef00
u.mem_write(sp,table[46:52]);u.mem_write(sp+28,struct.pack("<I",0x30001));u.reg_write(UC_ARM_REG_SP,sp)
trace=[];tail=collections.deque(maxlen=12);boundaries=[]
def hook(uc,a,size,data):
 tail.append(hex(a))
 if not any(lo<=a and a+size<=hi for lo,hi in [(0,0x3188),(0x3188,0x167bc),(0x18fe8,0x1eb5c)]):
  boundaries.append({"kind":"outside_staged_code","pc":hex(a)});uc.emu_stop()
def invalid(uc,access,address,size,value,data):
 boundaries.append({"pc":hex(uc.reg_read(UC_ARM_REG_PC)),"address":hex(address),"access":access});return False
u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
def run(entry):
 tail.clear();boundaries.clear();error=None
 try:u.emu_start(entry|1,0x30000,count=10000)
 except UcError as e:error=str(e)
 result={"entry":hex(entry),"pc":hex(u.reg_read(UC_ARM_REG_PC)),"r0":hex(u.reg_read(UC_ARM_REG_R0)),"boundaries":list(boundaries),"tail":list(tail),"error":error};trace.append(result);return result
first=run(0x1e834)
assert first["pc"]=="0x30000" and first["r0"]=="0x0" and first["error"] is None
context=bytes(u.mem_read(0x20014790,96));assert context[8:54]==table[:46]
# Prepared stack frame for suffix after native setup; 0x26e still copies actual context.
u.mem_write(sp,bytes(0x80));u.mem_write(sp+0x6c,struct.pack("<I",0x30001));u.reg_write(UC_ARM_REG_SP,sp);u.reg_write(UC_ARM_REG_R4,0x20007978);u.reg_write(UC_ARM_REG_R5,0)
second=run(0x194aa)
report={"id":"044","source_sha256":r["sha256"],"table":{"runtime":"0x30b0","file":"0x50b0","record_bytes":52,"parameter_bytes":46,"sha256":hashlib.sha256(table).hexdigest()},"scenarios":trace,"selected_context":context.hex(),"geometry":bytes(u.mem_read(0x20007978,32)).hex(),"limitations":["Diagnostic suffix execution only: NAND ID taken from firmware table and staged in the post-read stack frame; 0x8fa hardware ID read was not executed.","Second suffix starts after hardware setup with r5=0 diagnostic assumption; native 0x26e copies selected context. No full initializer or startup established.","Code execution is bounded to explicitly staged bytes; separate input parameters at context+0/+4 remain zero. Earlier unbounded suffix result is not execution evidence.","No synthetic MMIO, completion or IRQ; no persistent write, cold reload, CID route or RPMB reset established."],"hardware_enabled":False,"persistence_verified":False}
out.write_text(json.dumps(report,indent=2)+"\n");print(json.dumps(report,indent=2))
