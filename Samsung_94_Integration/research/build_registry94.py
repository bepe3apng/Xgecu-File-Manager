"""Package source-checked research evidence without enabling hardware routes."""
from pathlib import Path
import hashlib
import json
import shutil

BASE = Path(__file__).resolve().parents[1]
DEST = BASE / "software/assets/samsung94"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def build():
    catalog = json.loads((BASE / "catalog.json").read_text(encoding="utf-8"))
    images = catalog["images"]
    assert len(images) == 94 and len({r["id"] for r in images}) == 94
    reports = [
        ("cid_helpers", "research/cid_real_helpers94.json"),
        ("cid_runtime", "research/cid038_runtime.json"),
        ("cid_runtime", "research/cid037_081_runtime.json"),
        ("cid_runtime", "research/cid005_parts_runtime.json"),
        ("cid_runtime", "research/cid_container_family_runtime.json"),
        ("container_selector", "research/container_selectors_runtime.json"),
        ("dispatch_audit", "research/dispatch005_cmd26_audit.json"),
        ("dispatch_audit", "research/cmd26_after_unlock005.json"),
        ("container_map", "research/container005_map_audit.json"),
        ("boot_boundary", "research/boot005_prerequisites.json"),
        ("boot_boundary", "research/boot005_passive_mmio.json"),
        ("boot_boundary", "research/boot005_passive_nvic.json"),
        ("unlock_gate", "research/unlock005_overlay_runtime.json"),
        ("unlock_request", "research/unlock005_request_runtime.json"),
        ("unlock_dispatch", "research/unlock005_dispatch_runtime.json"),
        ("unlock_sequence", "research/unlock005_sequence_runtime.json"),
        ("unlock_sequence", "research/unlock_container_family_runtime.json"),
        ("rpmb_validator", "research/family_e_full_validation.json"),
        ("overlay", "research/family_e_overlay.json"),
        ("overlay", "research/family_e_overlay038.json"),
        ("backend", "research/family_e_save019_runtime.json"),
        ("boot_boundary", "research/reset019_passive.json"),
        ("metadata_read", "research/metadata019_read.json"),
        ("metadata_read", "research/metadata019_read_passive.json"),
        ("irq_diagnostic", "research/family_e_irq019.json"),
        ("irq_diagnostic", "research/irq019_matrix.json"),
        ("irq_diagnostic", "research/irq019_matrix_passive_mmio.json"),
        ("handshake_audit", "research/handshake019_cfg_audit.json"),
        ("handshake_audit", "research/handshake019_indexed_audit.json"),
        ("handshake_audit", "research/handshake019_calls_audit.json"),
        ("queue_mmio_audit", "research/queue019_mmio_audit.json"),
        ("queue_mmio_audit", "research/shared019_mmio_audit.json"),
        ("dispatch_audit", "research/cmd26_019_overlay.json"),
        ("dispatch_audit", "research/cmd26_019_initialized.json"),
        ("dispatch_audit", "research/cmd26_019_gate_matrix.json"),
        ("dispatch_audit", "research/cmd26_019_submission.json"),
        ("handshake_audit", "research/handshake019_overlay_audit.json"),
        ("queue_mmio_audit", "research/shared019_overlay_mmio_audit.json"),
        ("handshake_audit", "research/handshake019_bulk_audit.json"),
        ("metadata_write", "research/metadata019_write_headers.json"),
        ("metadata_selection", "research/metadata019_header_selection.json"),
        ("handshake_audit", "research/handshake019_call_targets.json"),
        ("callback_diagnostic", "research/callback019_registration.json"),
        ("handshake_audit", "research/handshake019_returns.json"),
        ("dispatch_audit", "research/cmd26_019_metadata_init.json"),
        ("metadata_init", "research/metadata019_initializer_boundary.json"),
        ("metadata_init", "research/metadata019_map_submission.json"),
        ("geometry_query", "research/geometry019_query.json"),
        ("controller_upload", "research/controller019_upload.json"),
        ("controller_dispatch", "research/controller019_dispatch.json"),
        ("controller_readback", "research/controller019_readback.json"),
        ("controller_layout", "research/controller_family_layout.json"),
        ("controller_relocations", "research/controller_relocations.json"),
        ("controller_queue_operands", "research/controller019_queue_operands.json"),
        ("controller_relative_operands", "research/controller_relative_operands.json"),
        ("controller_reset_provenance", "research/controller019_reset_provenance.json"),
        ("controller_source_overlap", "research/controller019_source_overlap.json"),
        ("dispatch_audit", "research/cmd25_019_partition_route.json"),
        ("controller_preupload_buffer", "research/controller019_preupload_buffer.json"),
        ("controller_preupload_status", "research/controller019_preupload_status.json"),
        ("controller_doorbell_table", "research/controller019_doorbell_table.json"),
        ("container_piecewise_route", "research/audit_container044_piecewise_route.json"),
        ("container_reference_loader", "research/audit_container044_full_reference.json"),
        ("reference_backend_boundary", "research/trace_container044_reference_backend_boot.json"),
        ("reference_queue_initializer", "research/trace_container044_initialized_queue.json"),
        ("reference_descriptor_boundary", "research/trace_container044_descriptor_setup.json"),
        ("reference_descriptor_fields", "research/audit_container044_descriptor_fields.json"),
        ("native_boot_metadata", "research/trace_container044_boot_metadata.json"),
        ("reference_metadata_dependency", "research/trace_container044_metadata_descriptor.json"),
        ("native_geometry_table_suffix", "research/audit_container044_geometry_table_bounded.json"),
        ("native_startup_context_boundary", "research/trace_container044_startup_context_provenance.json"),
        ("native_startup_ram_relocation", "research/trace_container044_startup_relocated.json"),
        ("reference_secondary_overlays", "research/audit_container044_secondary_overlays.json"),
        ("reference_overlay_read_boundary", "research/trace_container044_overlay_read_descriptor.json"),
        ("reference_overlay_read_nvic", "research/trace_container044_overlay_read_nvic.json"),
        ("reference_table_consumers", "research/audit_container044_table_consumers.json"),
        ("native_startup_scatter", "research/trace_raw046_native_startup.json"),
        ("diagnostic_reset_save_payload", "research/audit_raw046_reset_save_payload.json"),
        ("strict_submit_boundary", "research/trace_raw046_save_submit_strict.json"),
        ("diagnostic_cid_context", "research/audit_raw046_cid_native_context.json"),
        ("overlay_load_provenance", "research/audit_raw046_overlay_load_provenance.json"),
        ("startup_input_provenance", "research/audit_raw046_startup_input_provenance.json"),
        ("diagnostic_tail_unlock_cid", "research/audit_raw046_tail_unlock_cid.json"),
        ("diagnostic_vendor_unlock_suffix", "research/audit_raw046_vendor_unlock_call_suffix.json"),
        ("independent_scatter_decode", "research/audit_raw046_scatter_independent_decode.json"),
        ("decode_return_boundary", "research/audit_raw046_decode_return_boundary.json"),
        ("related_container_origin", "research/audit_raw046_container050_origin.json"),
        ("static_cid_rpmb_route", "research/audit_raw046_static_cid_rpmb_route_corrected.json"),
        ("diagnostic_rpmb_enclosing_dispatch", "research/audit_raw046_rpmb_enclosing_dispatch.json"),
        ("diagnostic_native_vendor_reset", "research/audit_raw046_native_vendor_reset.json"),
        ("rpmb_slot_provenance", "research/audit_raw046_rpmb_slot_provenance.json"),
        ("diagnostic_native_rpmb_initializer", "research/audit_container050_rpmb_initializer.json"),
        ("diagnostic_native_context_chain", "research/audit_container050_context_chain.json"),
        ("diagnostic_boot_read_request", "research/audit_container050_boot_read_request.json"),
        ("native_startup_dependency", "research/trace_container050_startup_dependencies.json"),
        ("diagnostic_part3_startup", "research/trace_container050_part3_startup.json"),
        ("diagnostic_part3_dma_setup", "research/audit_container050_part3_dma.json"),
        ("diagnostic_part3_dma_gate", "research/audit_container050_part3_dma_gate.json"),
        ("diagnostic_save_metadata_initializer", "research/audit_container050_save_metadata_initializer.json"),
        ("diagnostic_full_save_metadata_initializer", "research/trace_container050_save_metadata_full_initializer.json"),
        ("container050_runtime_layout", "research/audit_container050_boot_runtime_layout.json"),
        ("diagnostic_runtime_controller_boundary", "research/trace_container050_runtime_controller_boundary.json"),
        ("diagnostic_geometry_producer_boundary", "research/trace_container050_geometry_producer_boundary.json"),
        ("conditional_geometry_control_diagnostic", "research/trace_container050_geometry_control_diagnostic.json"),
        ("diagnostic_capture_command_dependency", "research/audit_container050_capture_command_dependency.json"),
        ("diagnostic_vendor_reset_save_boundary", "research/trace_container050_vendor_reset_save_boundary.json"),
        ("diagnostic_vendor_reset_workbuffer", "research/trace_container050_vendor_reset_workbuffer.json"),
        ("diagnostic_vendor_reset_owned_buffer", "research/trace_container050_vendor_reset_owned_buffer.json"),
        ("diagnostic_vendor_reset_geometry_boundary", "research/trace_container050_vendor_reset_geometry_boundary.json"),
        ("diagnostic_vendor_reset_boot_input", "research/trace_container050_vendor_reset_boot_input.json"),
        ("bootstrap_dependency_chain", "research/audit_container050_bootstrap_dependency_chain.json"),
        ("diagnostic_fallback_overwritten_scratch", "research/trace_container050_fallback_overwritten_scratch.json"),
        ("diagnostic_fallback_geometry_count_gate", "research/audit_container050_fallback_geometry_count_gate.json"),
        ("bootstrap_fallback_scratch", "research/trace_container050_fallback_overwritten_scratch.json"),
    ]
    evidence = {r["id"]: [] for r in images}
    sources = {r["id"]: r for r in images}
    files = {}
    for kind, name in reports:
        raw = (BASE / name).read_bytes()
        report = json.loads(raw)
        for related_id, related_sha256 in report.get("related_sources", {}).items():
            assert related_sha256 == sources[related_id]["sha256"], (name, related_id)
        packaged = "evidence/" + Path(name).name
        files[packaged] = raw
        report_rows = report.get("images", [report])
        if kind == "controller_preupload_buffer":
            # Original evidence omits id; bind it through the verified source digest.
            assert report["source_sha256"] == sources["019"]["sha256"], name
            report_rows = [dict(report, id="019", case_count=len(report["scenarios"]))]
        if kind == "controller_relocations":
            # Comparative report inherits source identities from its SHA-bound layout.
            layout_raw = (BASE / "research/controller_family_layout.json").read_bytes()
            assert digest(layout_raw) == report["layout_sha256"], name
            report_rows = json.loads(layout_raw)["images"]
        for row in report_rows:
            ident = row["id"]
            assert row["source_sha256"] == sources[ident]["sha256"], (name, ident)
            if kind == "cid_helpers":
                passed = [h for h in row["handlers"] if h.get("status") == "PASS"]
                status = "PASS" if passed else "UNRESOLVED"
                cases = sum(len(h["cases"]) for h in passed)
            else:
                status = row.get("status", "PARTIAL")
                cases = len(row["selections"]) if kind == "container_selector" else row.get("case_count", row.get("cases", 0))
                if not isinstance(cases, int):
                    cases = len(cases)
            evidence[ident].append(dict(kind=kind, file=packaged, sha256=digest(raw),
                status=status, cases=cases, coordinate_space=row.get("coordinate_space"),
                limits=report.get("limits", report.get("limitations", []))))
    rows = []
    for source in images:
        raw = (BASE / source["file"]).read_bytes()
        assert len(raw) == source["bytes"] and digest(raw) == source["sha256"]
        n = source["comparison_payload_bytes"]
        assert digest(raw[:n]) == source["payload_sha256"]
        profile_path = BASE / "profiles" / (source["id"] + ".json")
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        assert profile["sha256"] == source["sha256"]
        target = "originals/" + Path(source["file"]).name
        files[target] = raw
        rows.append(dict(id=source["id"], label=source["label"], file=target,
            bytes=len(raw), sha256=digest(raw), payload_sha256=source["payload_sha256"],
            comparison_payload_bytes=n, format_marker=source["format_marker"],
            aliases=[a["name"] for a in source["aliases"]],
            historical_blockers=source["blockers"], evidence=evidence[source["id"]],
            hardware_enabled=False, persistence_verified=False,
            blockers=["Полный маршрут загрузки/unlock/CID не подтверждён.",
                      "Постоянный RPMB reset и чтение после холодного старта не подтверждены."]))
    output = dict(schema_version=1, images=rows,
        limits=["Офлайн-исследования; аппаратные маршруты для этих 94 записей отключены.",
                "PASS отдельного обработчика не подтверждает полный маршрут и постоянную запись.",
                "Runtime overlay проверки используют подготовленные байты вместо чтения хранилища."])
    DEST.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        path = DEST / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.read_bytes() == data:
            continue
        path.write_bytes(data)
    (DEST / "registry.json").write_text(json.dumps(output, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(dict(images=len(rows), evidence_files=len(reports), hardware_enabled=0)))

if __name__ == "__main__":
    build()
