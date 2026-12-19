"""Native046 save with bounded architectural NVIC enable semantics; no IRQ."""
from pathlib import Path
source=Path(__file__).with_name('trace_raw046_save_descriptor.py').read_text(encoding='utf-8')
nv=Path(__file__).with_name('trace_container044_queue_nvic.py').read_text(encoding='utf-8')
start=nv.index('addition="""')+len('addition="""');end=nv.index('"""',start)
addition=nv[start:end].replace('boundaries.append','events.append')
needle='start_count=count[0];events.clear();tail.clear();error=None'
assert source.count(needle)==1
source=source.replace(needle,addition+'\n'+needle)
source=source.replace("entry='0x44f72',pc=","entry='0x44f72',nvic_model=dict(initial_enabled='zero; diagnostic assumption',semantics='ISER set, ICER clear; both read enabled state; no IRQ delivery',events=nvic_events),pc=")
source=source.replace("'No NVIC model, fabricated peripheral reads, successful callback, controller completion or persistent backing store.'","'Only NVIC enable banks modeled, initial enabled zero is diagnostic; no IRQ, storage response, successful callback or persistent backing store.'")
exec(compile(source,str(Path(__file__)),'exec'))
