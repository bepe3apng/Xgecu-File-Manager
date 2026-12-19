"""Expand the prior bounded CFG audit without overwriting its result."""
from pathlib import Path
source=Path(__file__).with_name('z3x_rpmb_function_cfg.py').read_text(encoding='utf-8')
old='(0x7e114e,0x7e16cc,0x7e1ae4)'
assert source.count(old)==1
source=source.replace(old,'(0x7e114e,0x7e11e4,0x7e12d2,0x7e14de,0x7e159a,0x7e16cc,0x7e1ae4,0x15cb938,0x15cb940,0x15cb968,0x15cb970)')
exec(compile(source,str(Path(__file__)),'exec'))
