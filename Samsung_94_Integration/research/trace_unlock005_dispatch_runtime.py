"""Reuse bounded request scenarios, entering actual dispatcher with command 62."""
from pathlib import Path
import hashlib,json
BASE=Path(__file__).resolve().parents[1]
source=BASE/'research/trace_unlock005_request_runtime.py'
original=source.read_text(encoding='utf-8')
changes=[("research/unlock005_request_runtime.json","research/unlock005_dispatch_runtime.json"),("struct.pack('<II',0,token)","struct.pack('<II',62,token)"),("(0x70bfe,0x40dc8,","(0x42270,0x42272,0x42274,0x42278,0x70bfe,0x40dc8,"),("u.emu_start(0x70bff,0x41956,count=5000)","assert int.from_bytes(u.mem_read(0x66cfc,4),'little')==0x70bff\n  u.emu_start(0x42271,0x41956,count=5000)"),("PASS_STAGED_REQUEST_TO_GATE_BOUNDARY","PASS_STAGED_DISPATCH62_TO_GATE_BOUNDARY"),("entry='0x70bfe'","entry='0x42270',command=62"),("Caller dispatch, response, CID route and persistence remain unverified.","Command 62 dispatch executes; response completion, CID command route, continuous loading and persistence remain unverified.")]
for old,new in changes:
 assert original.count(old)==1,(old,original.count(old))
 original=original.replace(old,new)
# Do not import or execute the source script separately: that would overwrite its report.
exec(compile(original,str(source)+'[dispatch62]', 'exec'),globals())
report=json.loads(output.read_text())
for case in report['cases']:
 assert case['trace'][:5]==['0x42270','0x42272','0x42274','0x42278','0x70bfe']
report['scenario_source_sha256']=hashlib.sha256(source.read_bytes()).hexdigest()
report['limits'].append('Armed RAM flag is supplied; its setup request is not executed. Internal command 62 is not claimed to be physical eMMC CMD62.')
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
