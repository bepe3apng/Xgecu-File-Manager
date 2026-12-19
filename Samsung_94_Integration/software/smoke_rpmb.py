"""RPMB service regression without USB; protocol failures, recovery and GUI wiring."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import ExitStack
import copy, io, json, uuid
from modes.emmc import rpmb as R, service as S
FIRMWARE = Path(__file__).parent/"assets/firmware"
SOURCE = FIRMWARE / next(r["file"] for r in json.loads((FIRMWARE/"catalog.json").read_text(encoding="utf-8")) if r["label"] == "KLMCG4JETD-B041_D7353DCE.bin")
ext = bytearray(512)
ext[192]=8;ext[168]=32;ext[212:216]=(122142720).to_bytes(4,"little")
BASE=dict(cid="0353445355363447801013d98600d6d2",firmware="0300000000000000",csd_response="test-csd",ext_csd=ext.hex(),ffu_status=0)
def expect_error(fn, text):
    try: fn()
    except Exception as e:
        assert text in str(e),repr(e)
    else: raise AssertionError("Expected failure: "+text)

image, stock=R.prepare_reset_images(SOURCE,BASE)
assert len(image)==len(stock)==307200
assert image != stock
assert image[0x3382c:0x3382e] == bytes.fromhex("00bf")
assert image[0x33546:0x3354a] == bytes.fromhex("00215162")
assert image[0x3355a:0x3355e] == stock[0x3355a:0x3355e]
# Geometry and FW are no longer pinned to the previously observed chip.
changed=copy.deepcopy(BASE);changed_ext=bytearray(ext)
changed_ext[168]=1;changed_ext[192]=7;changed_ext[212:216]=(8388608).to_bytes(4,"little")
changed["ext_csd"]=changed_ext.hex()
assert R.prepare_reset_images(SOURCE,changed) == (image,stock)
bad=copy.deepcopy(BASE);bad_ext=bytearray(ext);bad_ext[168]=0;bad["ext_csd"]=bad_ext.hex()
expect_error(lambda:R.prepare_reset_images(SOURCE,bad),"RPMB")
with TemporaryDirectory() as tmp:
    wrong=Path(tmp)/"wrong.bin";wrong.write_bytes(b"invalid")
    expect_error(lambda:R.prepare_reset_images(wrong,BASE),"SHA-256")
    damaged=bytearray(SOURCE.read_bytes());damaged[0x33546]^=1
    wrong.write_bytes(damaged)
    expect_error(lambda:R.prepare_reset_images(wrong,BASE),"SHA-256")

class Fake:
    initial_result=0; initial_counter=0; capability=True; trigger_failure=False
    stream_failure=False; restore_failure=False; stale=False; key_returns=False
    native_failure=False; native_nonzero=False
    instance=None
    def __init__(self, log, folder, abort):
        Fake.instance=self;self.path=Path(folder)/("report_"+uuid.uuid4().hex+".json");self.result={"ok":False}
        self.journal=io.StringIO();self.critical=False;self.abort=abort or (lambda:False)
        self.commands=[];self.session=self;self.downloads=[];self.cycles=0;self.partition="USER";self.finished=False
    def open(self):
        b=dict(BASE)
        if self.stale:b["cid"]="other"
        return b
    def read(self):
        raise AssertionError("Repeated wake_registers on selected card; use fresh cycle snapshot")
    def save(self):pass
    def ready(self):pass
    def begin(self):
        if self.abort():raise RuntimeError("STOP")
        self.critical=True
    def cycle(self):self.cycles+=1;return dict(BASE)
    def select_partition(self,name):self.partition=name
    def cmd(self,n,argument=0,count=0,data=None):
        self.commands.append((n,argument))
        if n==62 and argument==R.NATIVE_COUNTER_COMMAND and self.native_failure:
            raise RuntimeError("native command failed")
        if n==61:
            if self.stream_failure:raise RuntimeError("stream failed")
            return argument+16
        return 0
    def finish(self,error=None):self.finished=True;self.error=error

def capability(s):
    if not s.capability:raise RuntimeError("RPM4 missing")
def counter(s,label):
    if label=="baseline":return dict(result=s.initial_result,counter=s.initial_counter)
    if label.startswith("native_counter_"):
        return dict(result=s.initial_result,counter=2 if s.native_nonzero else 0)
    return dict(result=0 if s.key_returns and label.startswith("stock_") else 7,counter=0)
def exchange(s,kind,label):
    if s.trigger_failure:raise RuntimeError("trigger failed")
    return dict(result=0)
def download(s,payload,phase,*args):
    s.downloads.append(payload)
    if payload==stock and s.restore_failure:raise RuntimeError("restore failed")
def run(folder,**options):
    with ExitStack() as stack:
        for name,value in options.items():stack.enter_context(patch.object(Fake,name,value))
        stack.enter_context(patch.object(S,"ServiceSession",Fake))
        stack.enter_context(patch.object(S,"_check_firmware_access",lambda *a:None))
        stack.enter_context(patch.object(S,"_download_firmware",download))
        stack.enter_context(patch.object(R,"require_transport",capability))
        stack.enter_context(patch.object(R,"counter",counter))
        stack.enter_context(patch.object(R,"exchange",exchange))
        return S.run_service(print,"rpmb",folder,BASE,str(SOURCE))

with TemporaryDirectory() as tmp:
    result=run(tmp)
    f=Fake.instance
    assert result["rpmb_reset_verified"] and result["stock_restore_verified"]
    assert f.downloads==[image,stock] and f.cycles==6 and f.finished and f.partition=="USER"
    assert result["native_counter_reset_completed"] and result["native_counter_zero_readback_verified"]
    assert f.commands.index((62,R.NATIVE_COUNTER_COMMAND)) < f.commands.index((25,0))
    for value in (1, 37, 0x7fffffff, 0xffffffff):
        result=run(tmp,initial_counter=value)
        assert result["rpmb_reset_verified"] and result["stock_restore_verified"]
        assert Fake.instance.downloads==[image,stock] and Fake.instance.cycles==6
        assert Fake.instance.result["initial_rpmb_counter"]==value
        assert Fake.instance.result["nonzero_counter_reset"]
    for options,text in ((dict(initial_result=1),"чтение исходного счётчика"),(dict(capability=False),"RPM4"),(dict(stale=True),"изменились")):
        expect_error(lambda:run(tmp,**options),text)
        assert not Fake.instance.downloads and Fake.instance.finished
    result=run(tmp,initial_result=7)
    assert result["rpmb_reset_verified"] and result["native_counter_reset_completed"]
    assert not result["native_counter_zero_readback_verified"]
    assert Fake.instance.downloads==[image,stock]
    for options,text in ((dict(native_failure=True),"native command failed"),(dict(native_nonzero=True),"native counter reset failed")):
        expect_error(lambda:run(tmp,**options),text)
        assert Fake.instance.downloads==[image,stock]
        assert not any(n==25 for n,arg in Fake.instance.commands)
    with patch.object(R,"supports_native_counter_reset",return_value=False):
        result=run(tmp,initial_result=7)
        assert result["rpmb_already_absent"] and not Fake.instance.downloads
        result=run(tmp,initial_counter=2)
        assert result["rpmb_reset_verified"] and not result["native_counter_reset_completed"]
        assert not any(n==62 for n,arg in Fake.instance.commands)
    expect_error(lambda:run(tmp,trigger_failure=True),"trigger failed")
    assert Fake.instance.downloads==[image,stock] and Fake.instance.finished
    expect_error(lambda:run(tmp,stream_failure=True),"stream failed")
    assert Fake.instance.downloads==[image] and Fake.instance.result["experimental_firmware_may_remain"]
    expect_error(lambda:run(tmp,restore_failure=True),"не подтверждён")
    expect_error(lambda:run(tmp,key_returns=True),"отсутствие ключа")
    with patch.object(S,"ServiceSession",Fake),patch.object(S,"_check_firmware_access",lambda *a:None),patch.object(R,"require_transport",lambda *a:None),patch.object(R,"counter",counter):
        expect_error(lambda:S.run_service(print,"rpmb",tmp,BASE,str(SOURCE),abort_check=lambda:True),"STOP")
        assert not Fake.instance.downloads

# Every catalog original must enable its own vendor gate and counter sequence.
from modes.emmc.firmware import inspect_firmware, checksum
from contextlib import redirect_stdout
saved_source, saved_image, saved_stock = SOURCE, image, stock
catalog = json.loads((FIRMWARE/"catalog.json").read_text(encoding="utf-8"))
assert len(catalog) == 44
with TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
    for row in catalog:
        SOURCE = FIRMWARE/row["file"]
        image, stock = R.prepare_reset_images(SOURCE, BASE)
        _, profile = inspect_firmware(SOURCE)
        gate = profile["gate_offset"]
        assert R.supports_native_counter_reset(SOURCE)
        assert image[gate:gate+2] == bytes.fromhex(profile["patched_instruction"])
        assert stock[gate:gate+2] == bytes.fromhex(profile["original_instruction"])
        assert checksum(image, profile["checksum_key_offset"]) == int.from_bytes(image[-4:], "little")
        for initial_result in (0, 7):
            result = run(tmp, initial_counter=37, initial_result=initial_result)
            f = Fake.instance
            assert result["native_counter_reset_completed"] and f.downloads == [image, stock]
            assert f.commands.index((62, R.NATIVE_COUNTER_COMMAND)) < f.commands.index((25, 0))
            assert result["native_counter_zero_readback_verified"] == (initial_result == 0)
        expect_error(lambda:run(tmp, native_nonzero=True), "native counter reset failed")
        assert not any(n == 25 for n, arg in Fake.instance.commands)
        assert Fake.instance.result["stock_restore_verified"]
SOURCE, image, stock = saved_source, saved_image, saved_stock
print("PASS: all 44 vendor images/checksums; 88 reset sequences; 44 nonzero-counter failures block key clearing")

# Exercise actual USB framing and capability parsing, including short replies and nonce mismatch.
class Device:
    def __init__(self,short=False,nonce_bad=False):self.short=short;self.nonce_bad=nonce_bad;self.request=None
    def write_pipe(self,ep,data):
        if ep==2:self.request=data
        return len(data)
    def read_pipe(self,ep,count):
        if ep==0x81:return bytes.fromhex("27000000524d5034")
        f=bytearray(512);f[510:512]=b"\x02\x00"
        f[484:500]=bytes(16) if self.nonce_bad else self.request[484:500]
        if self.short:return b""
        return bytes(16)+bytes(f[:496]) if count==512 else bytes(f[496:])
for short,nonce_bad,text in ((False,False,None),(True,False,"неполный ответ"),(False,True,"nonce")):
    s=Fake(None,".",None);s.dev=Device(short,nonce_bad)
    R.require_transport(s)
    if text:expect_error(lambda:R.exchange(s,2,"test"),text)
    else:assert R.exchange(s,2,"test")["nonce_matches"]

# Reuse existing GUI setup; no operation is launched.
from kivy.lang import Builder
from kivy.uix.screenmanager import Screen
from kivy.properties import BooleanProperty
from ui_emmc_service import EmmcServicePopup
class ScreenStub(Screen):
    operation_running=BooleanProperty(False)
Builder.load_file(str(Path(__file__).with_name("gui.kv")))
popup=EmmcServicePopup(screen=ScreenStub())
popup.snapshot=BASE;popup.firmware_path=str(SOURCE)
popup._prepare_images(rpmb=True)
assert popup.prepared_images["patched"]==image and "service_rpmb" in popup.ids
popup._result(dict(BASE,report="test.json",rpmb_reset_verified=True,stock_restore_verified=True))
assert "три init" in popup.status and "новый CID" not in popup.status
from unittest.mock import MagicMock
from types import SimpleNamespace
popup.screen.orchestrator=MagicMock()
with TemporaryDirectory() as tmp, patch("ui_emmc_service.tk.Tk"), patch("ui_emmc_service.messagebox.askyesno",return_value=False) as confirm:
    popup.start("rpmb")
    assert "44 исследованных" in confirm.call_args.args[1]
    assert not popup.screen.orchestrator.run_emmc_service.called
    with patch("ui_emmc_service.messagebox.askyesno",return_value=True), patch("ui_emmc_service.App.get_running_app",return_value=SimpleNamespace(user_data_dir=tmp)):
        popup.start("rpmb")
        call=popup.screen.orchestrator.run_emmc_service.call_args
        assert call.args[0]=="rpmb" and call.kwargs["firmware_path"]==str(SOURCE)
        assert popup.screen.operation_running and popup.snapshot is None
bad_fw=dict(BASE,firmware="0400000000000000")
assert R.prepare_reset_images(SOURCE,bad_fw) != (image,stock)
print("PASS: RPMB image, preflight, reset, restore, failures, STOP, USB framing and GUI dispatch")
