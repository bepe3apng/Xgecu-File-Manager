"""Concrete RTTI-linked command transport implementations, no device execution."""
from pathlib import Path
source=Path(__file__).with_name('z3x_rpmb_function_cfg.py').read_text(encoding='utf-8')
old='(0x7e114e,0x7e16cc,0x7e1ae4)'
assert source.count(old)==1
source=source.replace(old,'(0x7db418,0x7e87f8,0x7ec3f0,0x7e385a,0x7e3e42,0x7e8518,0x7ec682)')
exec(compile(source,str(Path(__file__)),'exec'))
