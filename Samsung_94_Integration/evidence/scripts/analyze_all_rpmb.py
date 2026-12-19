"""Offline analysis of all catalog images; never accesses USB or changes firmware."""
from pathlib import Path
import hashlib, json, re, struct, sys
from collections import Counter
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(Path(__file__).resolve().parent/"toolchain"))
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import *
FOLDER=ROOT/"emmc_continue/assets/firmware"
OUT=Path(__file__).resolve().parent/"rpmb_all44"
CS=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
REF="79adf81e384993b55b0f4df03bac91b6a90a91ace40f3221cc59c442ee741396"
def instructions(b,a,z): return list(CS.disasm(b[a:z],a))
def listing(ins): return [f"0x{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in ins]
def hits(b,s): return [m.start() for m in re.finditer(re.escape(bytes.fromhex(s)),b)]
def lit(b,i):
 m=re.search(r"\[pc, #(0x[0-9a-f]+|\d+)\]",i.op_str)
 if not m:return None
 at=((i.address+4)&~3)+int(m[1],0)
 return struct.unpack_from("<I",b,at)[0]
def normalized(ins):
 return [(i.mnemonic,re.sub(r"#(?:0x[0-9a-f]+|\d+)","#target",i.op_str) if i.mnemonic.startswith("b") or i.mnemonic in ("cbz","cbnz") or "[pc," in i.op_str else i.op_str) for i in ins]
def ram_reset_candidate(b,a,family,gate):
 # In-memory experiment only. Retain the original save BL and counter=0 validation.
 data=bytearray(b)
 xor_at=a-8 if family=="D" else a-6
 edits=[(gate,bytes.fromhex("00bf")),
  (xor_at,bytes.fromhex("0027" if family=="D" else "0026")),
  (a-4,bytes.fromhex("00205062" if family=="D" else "00225a62" if family=="C" else "00215162")),
  (a+12,bytes.fromhex("0020"))]
 plan=[]
 for at,new in edits:
  old=b[at:at+len(new)]
  plan.append(dict(offset=hex(at),old=old.hex(),new=new.hex(),
   before=listing(instructions(b,at,at+len(new))),
   after=listing(instructions(new,0,len(new)))))
  data[at:at+len(new)]=new
 assert data[a+16:a+20]==b[a+16:a+20]
 return bytes(data),plan

def loop_emulation(b,a,family,save,reset=False):
 # Execute ORIGINAL key loop and flag store only. Save backend is never executed.
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0,b)
 u.mem_map(0x20000000,0x10000)
 ctx=0x20001000;src=0x20002000
 words=[0x10203040+i for i in range(8)];xor=0x5a5a5a5a
 u.mem_write(src,struct.pack("<8I",*words));u.mem_write(ctx,bytes([0xa5])*0x100)
 u.mem_write(ctx,struct.pack("<I",1))
 u.mem_write(ctx+0x24,struct.pack("<I",37))
 regs=({UC_ARM_REG_R0:0,UC_ARM_REG_R1:0,UC_ARM_REG_R2:ctx,UC_ARM_REG_R3:src,UC_ARM_REG_R4:ctx+4,UC_ARM_REG_R6:xor} if family in ("A","B") else
 {UC_ARM_REG_R0:0,UC_ARM_REG_R1:ctx+4,UC_ARM_REG_R3:ctx,UC_ARM_REG_R5:src,UC_ARM_REG_R6:xor} if family=="C" else
 {UC_ARM_REG_R1:0,UC_ARM_REG_R2:ctx,UC_ARM_REG_R3:src,UC_ARM_REG_R5:ctx+4,UC_ARM_REG_R7:xor})
 for r,v in regs.items():u.reg_write(r,v)
 seen=[]
 def hook(uc,address,size,data):
  if address==save:seen.append(address);uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook)
 start=(a-8 if family=="D" else a-6) if reset else a-4
 u.emu_start(start|1,save+4,count=100)
 assert seen and struct.unpack("<I",u.mem_read(ctx,4))[0]==(0 if reset else 1)
 assert list(struct.unpack("<8I",u.mem_read(ctx+4,32)))==([0]*8 if reset else [v^xor for v in words])
 assert struct.unpack("<I",u.mem_read(ctx+0x24,4))[0]==(0 if reset else 37)
 assert bytes(u.mem_read(ctx+0x28,0xd8))==bytes([0xa5])*0xd8
 return ("PASS: key-present=0, all 32 key bytes=0, RAM counter=0; stopped BEFORE original save; validation bypassed for loop test" if reset else
 "PASS: 8 words XOR copied; key-present=1; counter unchanged; stopped BEFORE save")
def validation_emulation(b,gate,tail,family,reset=False):
 # Isolate validation suffix. Called helpers return success; they are not verified here.
 results=[]
 for name,flag,counter,badfield in [("clean",0,0,None),("key_set",1,0,None),("counter_nonzero",0,1,None)]+[(f"field_{off:x}",0,0,off) for off in (0x1f4,0x1f8,0x1fa,0x1fc)]:
  u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0,b);u.mem_map(0x20000000,0x10000)
  ctx,frame,meta=0x20001000,0x20002000,0x20003000
  u.mem_write(ctx,struct.pack("<I",flag));u.mem_write(ctx+0x24,struct.pack("<I",counter))
  u.mem_write(meta+0x58,struct.pack("<I",0x80000001))
  if badfield:u.mem_write(frame+badfield,b"\x01")
  prev=instructions(b,gate-2,gate)[0]
  cmd_in_r1=prev.op_str.startswith("r1,")
  regs={UC_ARM_REG_R0:meta if cmd_in_r1 else 1,UC_ARM_REG_R1:0x80000001 if cmd_in_r1 else meta,
   UC_ARM_REG_R4:frame,UC_ARM_REG_R5:0 if family=="D" else ctx,UC_ARM_REG_R6:0,UC_ARM_REG_R7:ctx,UC_ARM_REG_SP:0x2000f000}
  for r,v in regs.items():u.reg_write(r,v)
  done=[]
  def hook(uc,address,size,data):
   if address==tail+8:
    done.append(uc.reg_read(UC_ARM_REG_R0));uc.emu_stop();return
   ins=instructions(b,address,address+size)
   if ins and ins[0].mnemonic=="bl":
    uc.reg_write(UC_ARM_REG_R0,1);uc.reg_write(UC_ARM_REG_PC,(address+size)|1)
  u.hook_add(UC_HOOK_CODE,hook)
  u.emu_start((gate-4)|1,tail+12,count=100)
  expected=0 if name=="clean" or (reset and name=="key_set") else 1
  assert done==[expected],(name,family,hex(gate),done)
  results.append(dict(case=name,result=done[0]))
 return results

def main():
 cat=json.loads((FOLDER/"catalog.json").read_text(encoding="utf-8"));assert len(cat)==44
 OUT.mkdir(exist_ok=True);rows=[]
 sigs=[("single","714044f82010401c0828"),("multi","724041f82020401c0828"),("VNC0","784045f82100491c0829")]
 for x in cat:
  b=(FOLDER/x["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==x["sha256"]
  found=[(kind,a) for kind,sig in sigs for a in hits(b,sig)];assert len(found)==1,(x["label"],found)
  kind,a=found[0]
  family=("B" if b[a-30:a-28]==bytes.fromhex("70b5") else "A") if kind=="single" else "C" if kind=="multi" else "D"
  start=a-30 if family=="A" else a-32 if family=="B" else a-42 if family=="C" else a-28
  handler=instructions(b,start,a+28)
  save=next(i for i in handler if i.address==a+16 and i.mnemonic=="bl")
  target=int(save.op_str[1:],0);tr=instructions(b,target,target+10)
  runtime=None
  if len(tr)==3 and [i.mnemonic for i in tr]==["movw","movt","bx"]:
   runtime=int(tr[0].op_str.split("#")[1],0)|(int(tr[1].op_str.split("#")[1],0)<<16)
  # Recover context pointer from literal load, including SUB #8 family.
  entry=instructions(b,start-100,start+10) if family=="D" else instructions(b,start,start+10)
  if family=="D":
   opts=[i for i in entry if i.mnemonic=="ldr" and i.op_str.startswith("r2, [pc,")]
   ptr=lit(b,opts[-1]) if opts else None
  else:ptr=lit(b,entry[0])
  if ptr is not None and family in ("B","C"):ptr-=8
  tail_sig="786a00b101252846" if family=="D" else "686a00b10126304670bd"
  tails=hits(b,tail_sig);assert len(tails)==1,(x["label"],tails)
  tail=tails[0]
  vstart=tail-62 if family=="D" else tail-70
  if family=="C":
   # Include bank selection and bounds checks, which precede common validation suffix.
   vstart=tail-108
   # Align to nearest push/ldr prologue before known suffix.
  validation=instructions(b,vstart,tail+(10 if family!="D" else 10))
  # A/B share full instruction form. C and D have distinct prologues.
  # Decode candidate branch at every halfword; function lengths differ across builds.
  core=[i for at in range(tail-100,tail,2) for i in instructions(b,at,at+4)[:1]]
  gates=[i for i in core if i.mnemonic=="cbnz" and (i.op_str.startswith("r2,") or i.op_str.startswith("r1,"))]
  assert gates,(x["label"],listing(core))
  gate=gates[-1]
  vstart=min(vstart,gate.address-20)
  # Evidence includes decoding from an earlier boundary as well as reliable core.
  window=instructions(b,gate.address-4,tail+10)
  direct_reliable=any(i.mnemonic=="lsrs" and "#0x1f" in i.op_str for i in window)
  helper_calls=[dict(offset=hex(i.address),target=i.op_str) for i in window if i.mnemonic=="bl"]
  validation=instructions(b,vstart,tail+10)
  bank_bound=(any(i.mnemonic=="cmp" and i.op_str.endswith("#3") for at in range(gate.address-100,gate.address,2) for i in instructions(b,at,at+4)[:1]) if family=="C" else None)
  if family=="C":assert bank_bound,x["label"]
  frame_fields=[off for off in (0x1f4,0x1f8,0x1fa,0x1fc) if any(f"#0x{off:x}" in i.op_str for i in window)]
  assert len(frame_fields)==4,(x["label"],frame_fields)
  req=0xc0 if family=="C" else 0x28
  candidate,plan=ram_reset_candidate(b,a,family,gate.address)
  row=dict(x,family=family,handler_start=hex(start),key_loop=hex(a),
   context_pointer=hex(ptr) if ptr is not None else None,request_offset=hex(req),
   direct_cmd23_bit31_test=direct_reliable,validation_helpers=helper_calls,bank_bound_le3_observed=bank_bound,
   context_stride="0x30; bank index from request +0x24; observed bound <=3" if family=="C" else "single context",
   key_present_offset="0x0",key_offset="0x4",key_bytes=32,counter_offset="0x24",
   key_reject_branch=hex(gate.address),counter_check=hex(tail),validation_window_start=hex(vstart),
   save_call=hex(save.address),save_bl_numeric=hex(target),save_runtime_thumb=hex(runtime) if runtime else None,
   save_mapping="decoded MOVW/MOVT/BX veneer; backend implementation not established" if runtime else "file-coordinate BL only; runtime/section mapping unresolved",
   ram_reset_plan=plan,ram_reset_loop_emulation=loop_emulation(candidate,a,family,save.address,True),
   ram_reset_validation_emulation=validation_emulation(candidate,gate.address,tail,family,True),
   validation_emulation=validation_emulation(b,gate.address,tail,family),
   original_loop_emulation=loop_emulation(b,a,family,save.address),
   hardware_observed=x["sha256"]==REF,handler_instructions=listing(handler),
   validation_core=listing(window),validation_extended=listing(validation),save_numeric_listing=listing(tr))
  rows.append(row)
 counts=dict(Counter(r["family"] for r in rows))
 assert counts==dict(A=10,D=12,C=13,B=9),counts
 result=dict(total=44,families=counts,files=rows,hardware_new_operations=False,
  scope="Static handler/validation/literals plus original-loop Unicorn execution on synthetic data. RAM-only candidate edits tested; no candidate BIN written, no backend execution.",
  limits=["Runtime section mapping unresolved for non-veneer targets.","No new hardware persistence/cold power test.","Only prior KLMCG4JETD observation at counter=0.","Loop emulation does not validate an adapted reset patch or storage backend."])
 (OUT/"evidence.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
 make_report(rows,counts)
 print(json.dumps(dict(total=44,families=counts,loop_emulations_pass=44,ram_reset_loops_pass=44,validation_cases_pass=616),ensure_ascii=False))
 for r in rows:print(r["family"],r["label"],"entry",r["handler_start"],"context",r["context_pointer"],"gate",r["key_reject_branch"],"save",r["save_runtime_thumb"] or "mapping unresolved")
def make_report(rows,counts):
 lines=["# RPMB: индивидуальный разбор всех 44 оригиналов","",
 "## Что установлено","",
 "SHA-256 каждого файла сверён с каталогом. Во всех 44 найден обработчик установки ключа и проверка запроса. Для каждого оригинальный цикл исполнен в Unicorn с синтетическими данными: восемь слов преобразуются XOR, флаг становится 1, счётчик не меняется. Эмуляция остановлена перед сохранением. Ключи пользователя не читались.",
 "",
 "Штатная операция типа 1 устанавливает ключ, а не сбрасывает RPMB. Во всех образах найден запрет при уже установленном ключе и проверка нулевого текущего счётчика. Для сброса требуется отдельное изменение кода: разрешить этот путь, очистить флаг, ключ и счётчик, затем вызвать правильный механизм сохранения. Возможность постоянного сброса этим не доказана.",
 "",
 "Ранее на KLMCG4JETD-B041 после экспериментального патча, возврата обычной firmware и повторных init наблюдался result=7. Опыт был при counter=0; физическое снятие питания не проверялось. Для остальных 43 аппаратного подтверждения нет.",
 "",
 "## Варианты реализации","",
 "| Семейство | Количество | Устройство и перенос сброса |","|---|---:|---|",
 "| A | 10 | Один контекст: flag +0, key +4..+0x23, counter +0x24, request +0x28. Вызов сохранения через MOVW/MOVT/BX. Ближе всего к проверенному варианту; адреса и backend различаются. |",
 "| B | 9 | Те же поля и цикл, но вход получает указатель через литерал минус 8. Числовая цель BL не установлена как файловое положение сохранения. Нужна карта исполнения. |",
 "| C | 13 | Выбирается контекст с шагом 0x30; запрос +0xc0, индекс в request +0x24. Разобранная проверка ограничивает индекс 0..3. Нельзя очищать только первый контекст и объявлять сброс всего RPMB. |",
 "| D | 12 | VNC0: операция встроена в диспетчер; индекс цикла r1, данные r0, XOR r7. Поля как у A, но нужен отдельный патч встроенного пути и его возвратов. |",
 "",
 "Смещения ниже файловые. Адрес context — RAM-ячейка указателя; фактическая структура получается разыменованием. save BL — числовая цель при дизассемблировании в координатах файла, не гарантия адреса функции. Thumb runtime указан только при распознанном veneer.",
 "",
 "## Все образы","",
 "| № | Образ | Тип | Вход | Контекст RAM | Запрет ключа | Проверка counter | save BL / runtime |","|---:|---|---|---|---|---|---|---|"]
 for n,r in enumerate(rows,1):
  lines.append(f'| {n} | {r["label"]} | {r["family"]} | {r["handler_start"]} | {r["context_pointer"]} | {r["key_reject_branch"]} | {r["counter_check"]} | {r["save_bl_numeric"]} / {r["save_runtime_thumb"] or "не установлен"} |')
 lines+=["","## Как интерпретировать сброс","",
 "Нулевой ключ сам по себе остаётся установленным ключом, если flag=1. Нулевой счётчик не доказывает отсутствие ключа. Проверка результата должна выполняться штатной прошивкой: READ_COUNTER response=0x0200/result=7, затем после реального отключения питания. Проверка свежим init подтверждает только этот цикл запуска.",
 "",
 "Текущий патч намеренно сохраняет ограничение counter=0. Запрет ненулевого счётчика в оригиналах не снят; поведение постоянного backend для уже использованного RPMB неизвестно.",
 "",
 "## По каждой прошивке",""]
 for n,r in enumerate(rows,1):
  f=r["family"]
  mechanics={"A":"Один контекст. Тип 1 переносит восемь XOR-преобразованных слов в key +4, устанавливает flag=1 и вызывает veneer сохранения.",
   "B":"Один контекст; адрес ячейки указателя вычисляется как литерал минус 8. Цикл и проверка совпадают по структуре с эталоном. Карта исполнения вызова сохранения не восстановлена.",
   "C":"Контекст выбирается по индексу с шагом 0x30; общий запрос лежит по +0xc0. Ключ и счётчик относятся к выбранному контексту. Область действия сброса должна быть определена отдельно.",
   "D":"Ключ программируется внутри диспетчера VNC0. Цикл использует r1 как индекс и r7 как XOR; по завершении flag=1. Возврат идёт в общий путь ответа."}[f]
  verdict=("Ранее аппаратно наблюдался сброс на одной МС при counter=0; холодное питание не проверено." if r["hardware_observed"] else
   "Ближайший кандидат: обработчик и validation ранее побайтно совпали с эталоном; совпадает цель veneer 0x6599. Постоянный сброс не подтверждён." if r["label"].startswith("KMFE60012M") else
   "Кандидат на отдельную адаптацию; постоянный сброс не подтверждён. Применять эталонные смещения без адаптации нельзя.")
  lines += [f'### {n}. {r["label"]}',"",f'- SHA-256: `{r["sha256"]}`.',
   f'- Механизм: {mechanics}',
   f'- Контекст: {r["context_pointer"]}; flag +0, key +4 (32 байта), counter +0x24; request {r["request_offset"]}.',
   f'- Запрет повторного ключа: {r["key_reject_branch"]}; проверка counter=0: {r["counter_check"]}. Требуются один кадр и нулевые поля counter/address/block_count/result кадра.',
   f'- Reliable-write: {"в коде есть прямой тест CMD23 bit31" if r["direct_cmd23_bit31_test"] else "прямого теста bit31 в этом участке нет; есть дополнительный вызов helper, его реализация не установлена"}.',
   '- Проверка validation в Unicorn: 7/7 — чистый запрос принят; установленный ключ, counter=1 и каждое из четырёх ненулевых полей отклонены. Вспомогательные функции подменены результатом 1; индекс банка и весь диспетчер в этот тест не входят.',

   f'- Сохранение: BL в {r["save_call"]}, числовая цель {r["save_bl_numeric"]}; runtime {r["save_runtime_thumb"] or "не установлен"}. Реализация постоянного backend не доказана.',
   f'- Проверка исполнения: {r["original_loop_emulation"]}.',
   f'- Что нужно для сброса: {"выбрать и проверить нужные контексты, затем " if f=="C" else ""}адаптировать обход запрета, очистку flag/key/counter и вызов сохранения; проверить штатную firmware и холодный старт.',
   f'- Вердикт: {verdict}',""]
 lines+=["## Доказательства и границы","",
 "[Машинный отчёт с инструкциями](evidence.json). Скрипт: [analyze_all_rpmb.py](../analyze_all_rpmb.py).",
 "Эмуляция проверяет исходное программирование ключа, а не патч сброса. Совпадение veneer не доказывает одинаковую реализацию backend. Нельзя объявлять все 44 сбрасываемыми по одному статическому совпадению. Для B/C/D карта секций и постоянный backend остаются необходимым следующим этапом; этот отчёт их не подменяет.",
 "Оригиналы BIN, GUI и оборудование не изменялись."]
 (OUT/"REPORT_RU.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
if __name__=="__main__":main()
