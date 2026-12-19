"""Extend the direct-backend probe with the concrete missing low boot segment."""
from pathlib import Path
source=Path(__file__).with_name('trace_container044_reference_backend.py').read_text()
old="u.mem_write(0x3188,b[0x8000:0x1b634]);"
assert source.count(old)==1
source=source.replace(old,"u.mem_write(0,b[0x2000:0x5188]);"+old)
assert source.count("0x3188<=a<0x167bc")==1
source=source.replace("0x3188<=a<0x167bc","0<=a<0x167bc")
source=source.replace("'Direct backend entry; preceding handler/save-prefix wait not bypassed in any continuous proof.',","'Direct backend entry; preceding handler/save-prefix wait not bypassed in any continuous proof.','Original low boot bytes file 0x2000..0x5188 explicitly staged at 0..0x3188 to cover observed call to 0xacc.',")
exec(compile(source,str(Path(__file__)), 'exec'))
