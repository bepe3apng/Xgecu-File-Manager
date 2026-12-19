"""Continue native046 reset through first application dependency; separate evidence."""
from pathlib import Path
source=Path(__file__).with_name('trace_raw046_native_startup.py').read_text(encoding='utf-8')
old="events.append(dict(kind='native_application_initializer_boundary',pc=hex(a)));uc.emu_stop()"
assert source.count(old)==1
source=source.replace(old,"events.append(dict(kind='native_application_initializer_entered',pc=hex(a)));phase[0]='application_initializer'")
source=source.replace("'Bounded execution stops before application initializer0x41432 or at first absent dependency.'","'Continuous reset/scatter/application execution, stopping at first absent dependency or instruction bound.'")
exec(compile(source,str(Path(__file__)),'exec'))
