"""Bounded CID handler execution using frozen functions, no USB imports."""
from pathlib import Path
from types import SimpleNamespace
import ast,json,hashlib,struct,re
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def instructions(b,a,z):return list(cs.disasm(b[a:z],a))
def lit(b,i):
 m=re.search(r"\[pc, #(0x[0-9a-f]+|\d+)\]",i.op_str)
 if not m:return None
 return struct.unpack_from("<I",b,((i.address+4)&~3)+int(m[1],0))[0]
a=SimpleNamespace(instructions=instructions,lit=lit)
scope=dict(globals());snapshots=[]
for filename,names in [("analyze_legacy_cmd26.py",["recognize"]),("execute_legacy_cid_helpers.py",["crc7","run"])]:
 source=BASE.parent/"reverse/samsung_fw_research"/filename
 frozen=BASE/"evidence/scripts"/filename
 data=source.read_bytes()
 if frozen.exists():assert frozen.read_bytes()==data
 else:frozen.write_bytes(data)
 snapshots.append(dict(file=filename,sha256=hashlib.sha256(data).hexdigest()))
 source_text=data.decode("utf-8")
 if filename=="analyze_legacy_cmd26.py":
  # Recognize the separately observed CID pointer in the second slot (+4).
  # All other checks and all five original helper implementations remain required.
  source_text=source_text.replace('8:("ldr","r6, [r0]")','8:("ldr",None)')
  source_text=source_text.replace('ptr=a.lit(b,by[start+4]);assert ptr is not None','assert by[start+8].op_str in ("r6, [r0]", "r6, [r0, #4]")\n    ptr=a.lit(b,by[start+4]);assert ptr is not None\n    if by[start+8].op_str=="r6, [r0, #4]":ptr+=4')
 if filename=="execute_legacy_cid_helpers.py":
  old='''    assert [(i.mnemonic,i.op_str) for i in g[1:]]==[
        ("ldr","r1, [r1, #0x50]"),("str","r1, [r0]"),("bx","lr")]
    assert [(i.mnemonic,i.op_str) for i in s[1:]]==[
        ("str","r0, [r1, #0x50]"),("bx","lr")]
    state_base=a.lit(b,g[0])
    assert state_base==a.lit(b,s[0])==0x60000'''
  new='''    assert len(g)==4 and len(s)==3
    state_offset=next((off for off in (0x50,0x60,0x68,0x70) if g[1].op_str==f"r1, [r1, #{off:#x}]"),None)
    assert g[1].mnemonic=="ldr" and state_offset is not None
    assert [(i.mnemonic,i.op_str) for i in g[2:]]==[("str","r1, [r0]"),("bx","lr")]
    assert [(i.mnemonic,i.op_str) for i in s[1:]]==[
        ("str",f"r0, [r1, #{state_offset:#x}]"),("bx","lr")]
    state_base=a.lit(b,g[0])
    assert state_base==a.lit(b,s[0])
    assert state_base is not None and 0x60000<=state_base<0x100000-state_offset-4'''
  assert source_text.count(old)==1
  source_text=source_text.replace(old,new).replace("state_base+0x50","state_base+state_offset")
  source_text=source_text.replace('            u.emu_start(start|1,0xfffff,count=6000)', '            try:u.emu_start(start|1,0xfffff,count=6000)\n            except Exception as exc:\n                raise RuntimeError(f"{exc}; pc={u.reg_read(UC_ARM_REG_PC):#x}; entered={entered}; copies={len(copies)}") from exc')
 tree=ast.parse(source_text)
 funcs=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
 assert len(funcs)==len(names)
 exec(compile(ast.Module(body=funcs,type_ignores=[]),str(frozen),"exec"),scope)
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"));rows=[]
previous_path=BASE/"research/cid_real_helpers94.json"
previous=json.loads(previous_path.read_text(encoding="utf-8"))["images"] if previous_path.exists() else []
for r in cat["images"]:
 b=(BASE/r["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==r["sha256"]
 normalized=BASE/"research/normalized_pages"/(r["id"]+".data512.bin")
 if normalized.exists():b=normalized.read_bytes()
 prior=next((x for x in previous if x["id"]==r["id"] and x["source_sha256"]==r["sha256"] and x["executed_image_sha256"]==hashlib.sha256(b).hexdigest()),None)
 if prior and prior["handlers"] and all(h["status"]=="PASS" for h in prior["handlers"]):
  rows.append(prior);continue
 hits=[m.start() for m in re.finditer(re.escape(bytes.fromhex("61f34700")),b)]
 handlers=[]
 for at in hits:
  try:scope["recognize"](b,at)
  except (AssertionError,IndexError,KeyError,struct.error):continue
  try:
   start,ptr,calls,branch,ins=scope["recognize"](b,at)
   dependencies=[]
   for name,call in zip(("getter","setter","CRC7","copy16","register_writer"),calls):
    target=int(call.op_str[1:],0)
    window=b[target:target+16] if 0<=target<len(b) else b""
    if len(window)<16 or not any(window):
     dependencies.append(dict(helper=name,target=hex(target),state="outside_image" if not window else "zero_window"))
   if dependencies:
    handlers.append(dict(status="BLOCKED",crc_offset=hex(at),reason="Unresolved executable helper placement",context_pointer=hex(ptr),unresolved_dependencies=dependencies,execution_attempted=False,helper_windows=[dict(call=hex(i.address),target=i.op_str,bytes=b[int(i.op_str[1:],0):int(i.op_str[1:],0)+48].hex()) for i in calls]))
    continue
   result=scope["run"](b,at,execute_copy=True)
   handlers.append(dict(status="PASS",**result))
  except Exception as exc:
   start,ptr,calls,branch,ins=scope["recognize"](b,at)
   frames=__import__("traceback").extract_tb(exc.__traceback__)
   handlers.append(dict(status="BLOCKED",crc_offset=hex(at),reason=type(exc).__name__+": "+str(exc),failure_location=str(frames[-1]),context_pointer=hex(ptr),helper_windows=[dict(call=hex(i.address),target=i.op_str,bytes=b[int(i.op_str[1:],0):int(i.op_str[1:],0)+48].hex()) for i in calls]))
 rows.append(dict(id=r["id"],source_sha256=r["sha256"],executed_image_sha256=hashlib.sha256(b).hexdigest(),
  coordinate_space="normalized_data512" if normalized.exists() else "original_file",handlers=handlers))
summary=dict(images_scanned=94,images_with_pass=sum(any(h["status"]=="PASS" for h in r["handlers"]) for r in rows),
 cases=sum(len(h.get("cases",[])) for r in rows for h in r["handlers"]),hardware_operations=False,
 full_command_route_verified=False,persistence_verified=False)
report=dict(summary=summary,source_functions=snapshots,images=rows,
 limits=["Synthetic handler entry, RAM and passive register MMIO. Dispatcher, loader, hardware storage and cold start are not executed.",
 "Unrecognized handlers are unresolved, not proof of absent CID support."])
(BASE/"research/cid_real_helpers94.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
print(json.dumps(summary))
for r in rows:
 if r["handlers"]:print(r["id"],[(h["status"],h.get("reason","")) for h in r["handlers"]])
