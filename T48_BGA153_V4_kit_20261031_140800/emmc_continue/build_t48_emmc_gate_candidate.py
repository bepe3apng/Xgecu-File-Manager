"""Build and verify an offline T48 eMMC init-gate patch; never accesses USB."""
import hashlib
import json
from pathlib import Path

from decode_t48_firmware import decode
from build_t48_falling_candidate import encode_update

ROOT = Path(__file__).resolve().parent
EXPECTED_SOURCE_SHA = "8e18ea5d769bb7375620a84f8c2a8269cd7ef485550cee0325819832e45ff437"
EXPECTED_IMAGE_SHA = "5526a49e799b27bf7ee0bb258b7fdd3268d667379c3df5a57e4a119e6885b329"
PATCH_ADDRESS = 0x0801EE8E
BEFORE = bytes.fromhex("83c71185")  # lbu a5,-0x7af(gp)
AFTER = bytes.fromhex("93071000")   # addi a5,zero,1


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    source_path = ROOT.parent / "OR" / "UpdateT48.dat"
    source = source_path.read_bytes()
    key = (ROOT / "t48_key.dat").read_bytes()
    require(hashlib.sha256(source).hexdigest() == EXPECTED_SOURCE_SHA, "Unsupported update")
    original, metadata = decode(source, key)
    require(hashlib.sha256(original).hexdigest() == EXPECTED_IMAGE_SHA, "Unsupported decoded image")
    require(metadata["base"] == "0x8005000", "Unexpected image base")
    require(encode_update(source, key, original) == source, "Unmodified encode is not byte-exact")
    offset = PATCH_ADDRESS - int(metadata["base"], 16)
    require(original[offset:offset + 4] == BEFORE, "Unexpected instruction at patch address")
    require(original[offset + 4:offset + 14] == bytes.fromhex("1305a00293f7f70fc1c7"),
            "Unexpected following status/mask/branch instructions")
    patched = bytearray(original)
    patched[offset:offset + 4] = AFTER
    image = bytes(patched)
    update = encode_update(source, key, image)
    restored, candidate_metadata = decode(update, key)
    require(restored == image, "Candidate encode/decode round-trip differs")
    require(len(image) == len(original) and len(update) == len(source), "Image/container length changed")
    changed_image = [i for i, (a, b) in enumerate(zip(original, image)) if a != b]
    require(changed_image and all(offset <= i < offset + 4 for i in changed_image), "Changes outside instruction")
    count = metadata["blocks"]
    changed_records = [i for i in range(count)
                       if source[16+i*276:16+(i+1)*276] != update[16+i*276:16+(i+1)*276]]
    require(len(changed_records) == 1, "More than one update record changed")
    require(source[:4] == update[:4] and source[8:16] == update[8:16], "Unexpected header changes")
    require(source_path.read_bytes() == source, "Original source changed")
    output = ROOT / "firmware_candidates"
    output.mkdir(exist_ok=True)
    stem = "t48_emmc_gate_UNTESTED"
    image_path = output / (stem + ".bin")
    update_path = output / "UpdateT48_emmc_gate_UNTESTED.dat"
    report = {
        "status": "OFFLINE VERIFIED; NOT INSTALLED; HARDWARE BEHAVIOR UNKNOWN",
        "original": metadata,
        "candidate": candidate_metadata,
        "patch_address": hex(PATCH_ADDRESS),
        "file_offset": hex(offset),
        "before_hex": BEFORE.hex(),
        "after_hex": AFTER.hex(),
        "before_instruction": "lbu a5,-0x7af(gp)",
        "after_instruction": "addi a5,zero,1",
        "changed_image_bytes": len(changed_image),
        "changed_update_records": changed_records,
        "unmodified_encode_byte_exact": True,
        "candidate_decode_roundtrip": True,
        "all_record_crcs_valid": candidate_metadata["all_block_crcs_valid"],
        "candidate_image_sha256": hashlib.sha256(image).hexdigest(),
        "candidate_update_sha256": hashlib.sha256(update).hexdigest(),
        "behavior": "eMMC init ignores the adapter authorization byte at 0x200000e9. E0 authentication and its status remain unchanged.",
        "limitations": [
            "Does not make Xgpro accept a failed E0 adapter check.",
            "Does not demonstrate operation without the crypto chip or remove any other checks.",
            "Bootloader acceptance, compatibility with installed firmware, and recovery are unverified.",
            "Only the init-gate instruction is patched; no clock patch is included."
        ]
    }
    image_path.write_bytes(image)
    update_path.write_bytes(update)
    (output / (stem + ".json")).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print("Saved:", update_path)


if __name__ == "__main__":
    main()
