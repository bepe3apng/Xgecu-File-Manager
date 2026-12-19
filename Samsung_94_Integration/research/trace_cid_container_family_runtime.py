"""Container-family selector execution and CID helpers with staged main parts."""
from pathlib import Path
import ast,hashlib,json,re,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
part_rows=json.loads((BASE/"research/container_parts94.json").read_text())["images"]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
reference=(BASE/"research/trace_cid038_runtime.py").read_bytes()
node=next(n for n in ast.parse(reference.decode()).body if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=="state")
case_source=ast.unparse(node).replace("state_base + 104","state_base + state_offset")
frozen=(BASE/"evidence/scripts/execute_legacy_cid_helpers.py").read_bytes()
exec(compile(ast.Module(body=[n for n in ast.parse(frozen.decode()).body if isinstance(n,ast.FunctionDef) and n.name=="crc7"],type_ignores=[]),"crc_reference","exec"))
refrow=next(r for r in cat["images"] if r["id"]=="005")
ref=(BASE/refrow["file"]).read_bytes();signature=ref[0x6f82:0x6f92]
rows=[]
for ident in ["020","043","050","072","073","077","078"]:
 row=next(r for r in cat["images"] if r["id"]==ident);b=(BASE/row["file"]).read_bytes()
 assert hashlib.sha256(b).hexdigest()==row["sha256"]
 parts=next(r for r in part_rows if r["id"]==ident)["parts"]
 boot=parts[0];boff=int(boot["file_offset"],16);bootbytes=b[boff:boff+boot["bytes"]]
 matches=[m.start() for m in re.finditer(re.escape(signature),bootbytes)];assert len(matches)==1
 select=0x40000+matches[0];stop=select+0x98
 selections=[]
 for index in [1,2]:
  u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0x40000,bootbytes)
  u.mem_map(0x30000000,0x20000);u.mem_write(0x30001000,b[:0x100])
  u.reg_write(UC_ARM_REG_R0,0x30001000);u.reg_write(UC_ARM_REG_R1,index)
  u.reg_write(UC_ARM_REG_R2,0);u.reg_write(UC_ARM_REG_R3,0);u.reg_write(UC_ARM_REG_SP,0x3001f000)
  u.emu_start(select|1,stop,count=1000);assert u.reg_read(UC_ARM_REG_PC)==stop
  part=parts[index]
  assert u.reg_read(UC_ARM_REG_R4)==part["first_slot_number"]
  assert u.reg_read(UC_ARM_REG_R7)==part["first_slot_number"]+part["slots"]
  assert u.reg_read(UC_ARM_REG_SB)==part["last_slot_used"]
  selections.append(dict(index=index,destination=hex(u.reg_read(UC_ARM_REG_R5)),file_offset=part["file_offset"],bytes=part["bytes"]))
 dest=int(selections[0]["destination"],16)
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0x40000,bootbytes)
 reset=struct.unpack_from("<I",bootbytes,4)[0]&~1
 startup=list(cs.disasm(bootbytes[reset-0x40000:reset-0x40000+8],reset))
 assert len(startup)==2 and all(i.mnemonic=="bl" for i in startup)
 scatter=int(startup[0].op_str[1:],0);startup_stop=int(startup[1].op_str[1:],0)
 u.reg_write(UC_ARM_REG_SP,0x75000);u.emu_start(scatter|1,startup_stop,count=200000)
 assert u.reg_read(UC_ARM_REG_PC)==startup_stop
 part=parts[1];off=int(part["file_offset"],16);payload=b[off:off+part["bytes"]]
 assert hashlib.sha256(payload).hexdigest()==part["sha256"]
 u.mem_write(dest,payload);runtime=bytes(u.mem_read(0,0x100000))
 hits=[m.start() for m in re.finditer(re.escape(bytes.fromhex("7cb50446"))+b".{2}"+re.escape(bytes.fromhex("0025"))+b"(?:\\x06|\\x46)\\x68",payload,re.DOTALL)]
 assert len(hits)==1,(ident,hits)
 entry=dest+hits[0];ins=list(cs.disasm(runtime[entry:entry+0x50],entry))
 targets=[int(i.op_str[1:],0) for i in ins if i.mnemonic=="bl"][:5];assert len(targets)==5
 def literal(at):
  h=struct.unpack_from("<H",runtime,at)[0];assert h&0xf800==0x4800
  return struct.unpack_from("<I",runtime,((at+4)&~3)+(h&255)*4)[0]
 ptr=literal(entry+4)+(4 if runtime[entry+8:entry+10]==bytes.fromhex("4668") else 0)
 state_base=literal(targets[0]);assert state_base==literal(targets[1])
 getter=list(cs.disasm(runtime[targets[0]:targets[0]+8],targets[0]))
 state_offset=int(re.search(r"#(0x[0-9a-f]+)",getter[1].op_str)[1],0)
 assert literal(targets[4])==0x40000000
 copyoff=targets[3]-0x40000+boff
 assert boff<=copyoff<boff+boot["bytes"]
 assert runtime[targets[3]:targets[3]+16]==b[copyoff:copyoff+16]
 cases=[];exec(compile(case_source,"shared_cid_cases","exec"),globals())
 result=dict(id=ident,source_sha256=row["sha256"],status="PASS_STAGED_PART_CID",selector_entry=hex(select),selections=selections,entry=hex(entry),context_pointer=hex(ptr),state_base=hex(state_base),state_offset=hex(state_offset),helpers=[hex(t) for t in targets],case_count=len(cases),cases=cases,helper_stubs=False,storage_read_executed=False,persistence_verified=False)
 rows.append(result);print(json.dumps(dict(id=ident,status=result["status"],cases=len(cases),selections=selections)),flush=True)
report=dict(images=rows,shared_cases_sha256=hashlib.sha256(reference).hexdigest(),crc_reference_sha256=hashlib.sha256(frozen).hexdigest(),hardware_operations=False,limits=["Header descriptor is synthetic input to the real selector; reader and ROM copy are not executed.","Main part is staged at selected destination after real boot scatter.","Synthetic CID request/state and passive MMIO; no dispatcher, unlock, completion or cold reload."])
output=BASE/"research/cid_container_family_runtime.json"
assert not output.exists(),"Preserve prior report"
output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
