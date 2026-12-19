"""Separate SHA-bound processing CFG; does not overwrite Repair evidence."""
from pathlib import Path
p=Path(__file__).with_name("audit_easyjtag044_host_cfg.py")
s=p.read_text(encoding="utf-8")
s=s.replace("lo,hi=0x885f32,0x88c0a0","lo,hi=0x870e40,0x878000")
s=s.replace("0x887350<=a<0x8874ba or 0x887560<=a<0x887760","0x876130<=a<0x876350 or 0x874180<=a<0x874285")
s=s.replace('("0x26c6f4d","0xbabebabe","0x30544356","0x41180000","0x41181000")','("0x26c6f4d","0x26c7034","0x26c7064","0xbabebabe","0x30544356","0x41180000","0x41181000")')
s=s.replace('print(json.dumps({"instructions":len(seen),"decode_failures":bad,"outside_jumps":outside,"listing":interesting},indent=2))','print(json.dumps({"instructions":len(seen),"decode_failures":bad,"outside_jumps":outside}));\nfor i in interesting: print(i["address"],i["mnemonic"],i["operands"])')
exec(compile(s,str(Path(__file__)),"exec"))
