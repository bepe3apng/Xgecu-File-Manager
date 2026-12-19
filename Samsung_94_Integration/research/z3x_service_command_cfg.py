"""Audit service-command and post-write polling helpers; preserve prior results."""
from pathlib import Path
source=Path(__file__).with_name('z3x_rpmb_function_cfg.py').read_text(encoding='utf-8')
old='(0x7e114e,0x7e16cc,0x7e1ae4)'
assert source.count(old)==1
source=source.replace(old,'(0x7e0b2e,0x7db542)')
exec(compile(source,str(Path(__file__)),'exec'))
