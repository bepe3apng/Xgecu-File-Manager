"""Conservative Realtek TAR builder for explicit byte offsets in configuration.xml."""
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath
import dump_tools as d
from image_workbench import _copy


def build(archive, target_bytes, destination, cancel=None, progress=None):
    if type(target_bytes) is not int or target_bytes <= 0 or target_bytes % 512:
        raise ValueError("Точный размер USER должен быть положительным и кратным 512")
    created = False
    output = Path(destination)
    with tarfile.open(archive, "r:") as tar:
        members = {}
        for number, member in enumerate(tar):
            d.checkpoint(cancel)
            if number >= 10000:
                raise ValueError("Слишком много записей TAR")
            name = member.name
            parts = PurePosixPath(name).parts
            if name.startswith("/") or ".." in parts or "\\" in name or ":" in name:
                raise ValueError("Небезопасное имя TAR")
            if member.isdir():
                continue
            if not member.isfile() or member.issparse():
                raise ValueError("Ссылки, специальные и sparse-записи TAR не поддерживаются")
            normalized = str(PurePosixPath(name))
            if normalized in members:
                raise ValueError("Повторяющееся имя в TAR")
            members[normalized] = member
        configs = [m for n,m in members.items() if PurePosixPath(n).name.lower() == "configuration.xml"]
        if len(configs) != 1 or configs[0].size > 2*1024*1024:
            raise ValueError("Нужен единственный configuration.xml до 2 МиБ")
        with tar.extractfile(configs[0]) as stream:
            xml = stream.read()
        if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
            raise ValueError("DTD/entities не поддерживаются")
        root = ET.fromstring(xml)
        plan = []
        for partition in root.iter("partition"):
            d.checkpoint(cancel)
            names = partition.findall("imageName")
            if len(names) != 1 or not names[0].text or "offset" not in partition.attrib:
                raise ValueError("Каждый partition должен содержать offset и один imageName")
            name = names[0].text.strip()
            candidates = [m for n,m in members.items() if n == name]
            if not candidates:
                candidates = [m for n,m in members.items() if PurePosixPath(n).name == name]
            if len(candidates) != 1:
                raise ValueError("Отсутствующий/неоднозначный образ: " + name)
            member = candidates[0]
            value = partition.attrib["offset"].strip()
            offset = int(value, 16 if value.lower().startswith("0x") else 10)
            if offset < 0 or offset % 512 or member.size <= 0 or offset+member.size > target_bytes:
                raise ValueError("Диапазон вне USER или смещение не кратно 512: " + name)
            with tar.extractfile(member) as stream:
                if stream.read(4) == b"\x3a\xff\x26\xed":
                    raise ValueError("Sparse-образ необходимо предварительно преобразовать: " + name)
            plan.append((offset, member))
        plan.sort(key=lambda item: item[0])
        if not plan or any(a[0]+a[1].size > b[0] for a,b in zip(plan, plan[1:])):
            raise ValueError("Нет разделов или пересекающиеся диапазоны")
        records = []
        try:
            with output.open("xb") as target:
                created = True
                target.truncate(target_bytes)
                for index, (offset, member) in enumerate(plan):
                    d.checkpoint(cancel)
                    target.seek(offset)
                    with tar.extractfile(member) as source:
                        sha = _copy(source, target, member.size, cancel,
                                    (lambda value, speed, i=index: progress(100*(i+value/100)/len(plan), 0))
                                    if progress else None)
                    records.append(dict(member=member.name, offset=offset, size=member.size, sha256=sha))
        except BaseException:
            if created:
                output.unlink()
            raise
    return dict(path=str(Path(archive).resolve()), output=str(output.resolve()), size=target_bytes,
                parts=records, warnings=[
                    "Поддерживается TAR с partition offset в байтах и imageName; другие схемы XML не поддерживаются",
                    "Скопированы только указанные образы; промежутки заполнены нулями",
                    "BOOT1/BOOT2/EXT_CSD и GPT автоматически не создаются",
                    "Это реконструкция USER по XML, не подтверждённый полный дамп и не разрешение на запись"])
