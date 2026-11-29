"""M1 Offline Host Test Suite for a9clut core layer:
  - Cross-compilation check (Host DLL + AArch64 AP PIC + ARMv7-A Thumb-2 CP)
  - Byte-for-byte cross-check of p4_json.c against sony-a7m4 look_v2.py
  - Adversarial malformed JSON & boundary tests (output-unchanged guarantee)
  - p4_library.c + lut_cache.c dual-index persistence, C00..C63 cache hit/fallback,
    torn-index power-loss recovery, pending staging, and 257-entry scan limit
  - p6_blend.c strength (10..100%) + A9M3 Gamma +0x23C=2 materialization
  - cache_core.c 63-bank atomic refcount & multi-threaded stress verification
"""
import ctypes
import hashlib
import json
import zlib
import os
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMMON = ROOT / "native" / "a9clut" / "common"
A7M4_TRAIN = ROOT.parent / "sony-a7m4-custom-firmware" / "training" / "source"

sys.path.insert(0, str(A7M4_TRAIN))
import look_v2  # noqa: E402
import native_codec  # noqa: E402

# ---------- Ctypes Struct Mirrors ----------
P4_JSON_MAX_BYTES = 131072
P4_JSON_WORKSPACE_BYTES = 12288
P4_JSON_ENVELOPE_MAX = 8398
P4L_SLOTS = 16
P4L_PINS = 2
P4L_CANDIDATES = 256
P4L_OFF_SLOT = 16
P4L_AUTO_SLOT = 0xFFFFFFFF

class P4JsonResult(ctypes.Structure):
    _fields_ = [
        ("uuid", ctypes.c_uint8 * 16),
        ("revision", ctypes.c_uint32),
        ("content_sha256", ctypes.c_uint8 * 32),
        ("file_sha256", ctypes.c_uint8 * 32),
        ("name", ctypes.c_char * 64),
        ("name_bytes", ctypes.c_uint32),
        ("grid_mode", ctypes.c_uint32),
        ("envelope_bytes", ctypes.c_uint32),
        ("diagonal_domains", ctypes.c_uint8 * 24),
        ("envelope", ctypes.c_uint8 * P4_JSON_ENVELOPE_MAX),
    ]

class P6Settings(ctypes.Structure):
    _fields_ = [
        ("delta", ctypes.c_int16 * 8),
        ("strength", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
    ]

class P4lIdentity(ctypes.Structure):
    _fields_ = [
        ("uuid", ctypes.c_uint8 * 16),
        ("revision", ctypes.c_uint32),
        ("content_sha256", ctypes.c_uint8 * 32),
        ("file_sha256", ctypes.c_uint8 * 32),
        ("name", ctypes.c_char * 64),
    ]

class P4lEntry(ctypes.Structure):
    _fields_ = [
        ("id", P4lIdentity),
        ("record", ctypes.c_uint32),
        ("bytes", ctypes.c_uint32),
    ]

class P4lCandidate(ctypes.Structure):
    _fields_ = [
        ("filename", ctypes.c_char * 64),
        ("id", P4lIdentity),
        ("bytes", ctypes.c_uint32),
    ]

class P4lSnapshot(ctypes.Structure):
    _fields_ = [
        ("generation", ctypes.c_uint32),
        ("mask", ctypes.c_uint32),
        ("slot", P4lEntry * P4L_SLOTS),
        ("pending_mask", ctypes.c_uint32),
        ("pending", P4lEntry * P4L_SLOTS),
        ("pin_mask", ctypes.c_uint32),
        ("pin", P4lEntry * P4L_PINS),
        ("committed_slot", ctypes.c_uint32),
        ("committed", P4lIdentity),
        ("settings", P6Settings * P4L_SLOTS),
    ]

SNAPSHOT_CB = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8))
LIST_CB     = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32))
OPEN_CB     = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint64))
READ_CB     = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
WRITE_CB    = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
SYNC_CB     = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint64)
CLOSE_CB    = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_uint64)
REMOVE_CB   = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_char_p)
PREPARE_CB  = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)
DIRSYNC_CB  = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)
CANCELED_CB = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)

class P4lPorts(ctypes.Structure):
    _fields_ = [
        ("opaque", ctypes.c_void_p),
        ("snapshot", SNAPSHOT_CB),
        ("list", LIST_CB),
        ("open", OPEN_CB),
        ("read", READ_CB),
        ("write", WRITE_CB),
        ("sync", SYNC_CB),
        ("close", CLOSE_CB),
        ("remove", REMOVE_CB),
        ("prepare", PREPARE_CB),
        ("dirsync", DIRSYNC_CB),
        ("canceled", CANCELED_CB),
    ]

class BankPayload(ctypes.Structure):
    _fields_ = [
        ("photo_cc1", ctypes.c_int16 * 24),
        ("live_cc1", ctypes.c_int16 * 24),
        ("photo_blk13", ctypes.c_int16 * 288),
        ("live_blk13", ctypes.c_int16 * 288),
        ("photo_gamma", (ctypes.c_uint8 * 576) * 7),
        ("live_gamma", ctypes.c_uint8 * 576),
        ("photo_grid", ctypes.c_int8 * 1215),
        ("live_grid", ctypes.c_int8 * 1215),
        ("strength", ctypes.c_uint16),
        ("has_grid", ctypes.c_uint8),
        ("pad", ctypes.c_uint8),
        ("matrix_domain", ((ctypes.c_uint16 * 2) * 3) * 2),
    ]

class StBaseline(ctypes.Structure):
    _fields_ = [
        ("photo_cc1", ctypes.c_int16 * 24),
        ("live_cc1", ctypes.c_int16 * 24),
        ("photo_blk13", ctypes.c_int16 * 288),
        ("live_blk13", ctypes.c_int16 * 288),
        ("photo_gamma_y", (ctypes.c_uint32 * 129) * 7),
        ("live_gamma_y", ctypes.c_uint32 * 129),
        ("photo_divisions", (ctypes.c_uint8 * 12) * 7),
        ("live_divisions", ctypes.c_uint8 * 12),
        ("gamma_input_bounds", (ctypes.c_uint32 * 2) * 8),
    ]

class P6cBank(ctypes.Structure):
    _fields_ = [("generation", ctypes.c_uint64), ("state", ctypes.c_uint32), ("reserved", ctypes.c_uint32)]

class P6cCache(ctypes.Structure):
    _fields_ = [("bank", P6cBank * 63), ("cursor", ctypes.c_uint32)]

class P6cLease(ctypes.Structure):
    _fields_ = [("generation", ctypes.c_uint64), ("slot", ctypes.c_uint32), ("held", ctypes.c_uint32)]


def zig_cc(args):
    cmd = [sys.executable, "-m", "ziglang", "cc"] + args
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"zig cc failed:\nCMD: {' '.join(cmd)}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def build_and_verify_cross_compile(tmpdir: Path) -> Path:
    srcs = [
        str(COMMON / "p4_json.c"),
        str(COMMON / "p4_library.c"),
        str(COMMON / "lut_cache.c"),
        str(COMMON / "cache_core.c"),
        str(COMMON / "p6_blend.c"),
    ]
    inc = [f"-I{COMMON}"]
    warn = ["-Wall", "-Wextra", "-Werror", "-std=c11", "-O2"]

    # 1. Host Windows DLL (export all symbols via def or dllexport wrapper)
    exports_c = tmpdir / "host_exports.c"
    exports_c.write_text(
        '#include "p4_json.h"\n#include "p4_library.h"\n#include "cache_core.h"\n#include "p6_blend.h"\n',
        encoding="utf-8",
    )
    def_file = tmpdir / "a9clut_host.def"
    exported = [
        "p4_json_compile", "p4_json_sha256",
        "p6_settings_valid", "p6_settings_reset",
        "p4_library_context_bytes", "p4_library_init", "p4_library_recover",
        "p4_library_scan", "p4_library_import", "p4_library_publish_pending",
        "p4_library_snapshot", "p4_library_candidates", "p4_library_commit_selection",
        "p6_library_commit", "p6_library_delete", "p4_library_set_preview",
        "p4_library_protect", "p4_library_load", "p4_library_cancel", "p4_library_resume",
        "p6c_init", "p6c_reserve", "p6c_publish", "p6c_abort",
        "p6c_acquire", "p6c_acquire_current", "p6c_drop_owned", "p6c_clone", "p6c_release", "p6c_refs",
        "a9clut_p3_validate", "a9clut_compute_effective_adj", "a9clut_materialize_bank",
    ]
    def_file.write_text("EXPORTS\n" + "\n".join(f"  {s}" for s in exported) + "\n", encoding="utf-8")
    dll_path = tmpdir / "a9clut_host.dll"
    zig_cc(warn + inc + ["-shared", "-o", str(dll_path), str(def_file)] + srcs)

    # 2. AArch64 AP freestanding PIC compilation check
    for s in srcs:
        obj = tmpdir / (Path(s).stem + "_aarch64.o")
        zig_cc(["-target", "aarch64-linux-musl", "-fPIC", "-fvisibility=hidden",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c"] + warn + inc + [s, "-o", str(obj)])

    # 3. ARMv7-A Thumb-2 CP freestanding compilation check (cache_core.c + p6_blend.c)
    for s in [str(COMMON / "cache_core.c"), str(COMMON / "p6_blend.c")]:
        obj = tmpdir / (Path(s).stem + "_thumb2.o")
        zig_cc(["-target", "thumb-freestanding-eabi", "-mcpu=cortex_r5",
                "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c"] + warn + inc + [s, "-o", str(obj)])

    print("[PASS] Cross-compiled M1 cores cleanly for Host DLL, AArch64 AP PIC, and ARMv7-A Thumb-2 CP (-Wall -Wextra -Werror)")
    return dll_path


def make_gamma_record(profile, curve_power=1.0):
    divs = [0, 0, 1, 2, 3, 4, 5, 4, 3, 4, 4, 3]
    xs = native_codec.gamma_x(divs)
    y_last = profile["y_last"]
    ys = []
    for i, x in enumerate(xs):
        if i == 0:
            ys.append(0)
        elif i == 128:
            ys.append(y_last)
        else:
            v = int(round(((x / 65535.0) ** curve_power) * y_last))
            if ys and v < ys[-1]:
                v = ys[-1]
            ys.append(min(y_last, v))
    raw = struct.pack("<129I", *ys) + bytes(divs) + bytes.fromhex(profile["metadata_hex"])
    assert len(raw) == 572
    return list(raw)


def make_valid_look(uid="12345678-1234-4234-8234-123456789abc", revision=1, name="Film FL2 复古",
                    with_grid=False, draft=False, curve_power=1.05):
    profs = native_codec.photo_profiles()
    p_ctx0 = profs[0]  # FL2 photo ctx0..5
    p_ctx6 = profs[1]  # FL2 photo ctx6
    l_ctx6 = look_v2.LIVE_PROFILE

    photo_gamma = [make_gamma_record(p_ctx0, curve_power) for _ in range(6)] + [make_gamma_record(p_ctx6, curve_power)]
    live_gamma = [make_gamma_record(l_ctx6, curve_power)]

    photo_coeff = [
        [100, -50, 25, -10, 40, 20, 10, 5],
        [10, -20, 30, -40, 5, -5, 15, -15],
        [-12, 18, -6, 9, -3, 7, -8, 11],
    ]
    live_coeff = [
        [80, -30, 15, -5, 30, 15, 8, 4],
        [8, -12, 20, -25, 4, -4, 10, -10],
        [-8, 12, -4, 6, -2, 5, -6, 8],
    ]
    photo_mat = [[[(e * 17 + g * 3 + k * 5 - 30) for k in range(6)] for g in range(16)] for e in range(3)]
    live_mat = [[[(e * 11 + g * 2 + k * 4 - 20) for k in range(6)] for g in range(16)] for e in range(3)]

    if with_grid:
        p_grid = [[[[((d0 * 7 + d1 * 5 + d2 * 3 + d3) % 90) - 45 for d3 in range(9)]
                    for d2 in range(9)] for d1 in range(5)] for d0 in range(3)]
        l_grid = [[[[((d0 * 5 + d1 * 3 + d2 * 2 + d3) % 70) - 35 for d3 in range(9)]
                    for d2 in range(9)] for d1 in range(5)] for d0 in range(3)]
        grid_obj = {"mode": "custom", "encoding": look_v2.GRID_ENCODING, "photo": p_grid, "live": l_grid}
        caps = sorted((*look_v2.BASE_CAPS, look_v2.GRID_CAP))
    else:
        grid_obj = {"mode": "disabled"}
        caps = sorted(look_v2.BASE_CAPS)

    doc = {
        "format": "camera-look",
        "version": 2,
        "model": "ILCE-7M4",
        "engine_abi": 0x00020000,
        "required_capabilities": caps,
        "id": uid,
        "revision": revision,
        "draft": draft,
        "mode": "photo",
        "name": name,
        "author": "A9M3 Test",
        "description": "Line 1\nLine 2\tTab",
        "defaults": {
            "contrast": 2, "highlights": -3, "shadows": 4, "fade": 1,
            "saturation": -2, "sharpness": 5, "sharpness_range": 3, "clarity": 2,
        },
        "parameters": {
            "photo": {
                "coefficients": {"encoding": "a7m4-b-delta-int16-v1", "values": photo_coeff},
                "matrices": {"encoding": "a7m4-3x16x6-int16-v1", "values": photo_mat},
                "gamma": {"encoding": "a7m4-native-record-572-v1", "records": photo_gamma},
            },
            "live": {
                "coefficients": {"encoding": "a7m4-b-delta-int16-v1", "values": live_coeff},
                "matrices": {"encoding": "a7m4-3x16x6-int16-v1", "values": live_mat},
                "gamma": {"encoding": "a7m4-native-record-572-v1", "records": live_gamma},
            },
            "grid": grid_obj,
        },
        "provenance": {"source": "unit-test", "nested": [1, 2.5, True, None, "ok"]},
        "payload_sha256": "0" * 64,
    }
    return look_v2.seal(doc)


def test_p4_json(lib):
    lib.p4_json_compile.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(P4JsonResult)]
    lib.p4_json_compile.restype = ctypes.c_int32

    ws = (ctypes.c_uint8 * P4_JSON_WORKSPACE_BYTES)()

    # 1. Disabled-grid + UTF-8 BOM + pretty-printed + non-ASCII + \u escape
    doc0 = make_valid_look(with_grid=False, name='Film "FL2" \\ 胶片')
    py0 = look_v2.compile_native(doc0)
    raw0 = b"\xef\xbb\xbf" + json.dumps(doc0, indent=2, ensure_ascii=True).encode("utf-8")
    out0 = P4JsonResult()
    rc = lib.p4_json_compile(raw0, len(raw0), ws, P4_JSON_WORKSPACE_BYTES, ctypes.byref(out0))
    assert rc == 0, f"Disabled-grid compile failed: rc={rc}"
    assert out0.grid_mode == 0 and out0.envelope_bytes == 5968
    assert bytes(out0.content_sha256).hex() == py0["content_sha256"]
    assert bytes(out0.file_sha256) == hashlib.sha256(raw0).digest()
    env0 = bytes(out0.envelope[:out0.envelope_bytes])
    assert env0[128:4772] == py0["photo"], "Photo branch mismatch vs look_v2.py!"
    assert env0[4772:5968] == py0["live"], "Live branch mismatch vs look_v2.py!"
    assert out0.name[:out0.name_bytes].decode("utf-8") == doc0["name"]

    # 2. Custom 405-grid look (compact UTF-8)
    doc1 = make_valid_look(uid="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", revision=7, with_grid=True, name="CustomGrid405")
    py1 = look_v2.compile_native(doc1)
    raw1 = look_v2.encode(doc1, pretty=False)
    out1 = P4JsonResult()
    rc = lib.p4_json_compile(raw1, len(raw1), ws, P4_JSON_WORKSPACE_BYTES, ctypes.byref(out1))
    assert rc == 0, f"Custom-grid compile failed: rc={rc}"
    assert out1.grid_mode == 1 and out1.envelope_bytes == 8398
    assert bytes(out1.content_sha256).hex() == py1["content_sha256"]
    env1 = bytes(out1.envelope[:out1.envelope_bytes])
    assert env1[128:4772] == py1["photo"]
    assert env1[4772:5968] == py1["live"]
    assert env1[5968:8398] == py1["grids"]["photo"] + py1["grids"]["live"]

    # Check diagonal_domains match look_v2
    doms = struct.unpack("<12H", bytes(out1.diagonal_domains))
    py_photo_d = py1["semantics"]["photo"]["diagonal_domain"]
    py_live_d = py1["semantics"]["live"]["diagonal_domain"]
    assert list(doms[:6]) == [x for pair in py_photo_d for x in pair]
    assert list(doms[6:]) == [x for pair in py_live_d for x in pair]

    # 3. Adversarial negative vectors + output-unchanged guarantee
    sentinel = bytes([0xA5] * ctypes.sizeof(P4JsonResult))

    def expect_err(raw_bytes, expected_rc, label):
        out_bad = P4JsonResult()
        ctypes.memmove(ctypes.byref(out_bad), sentinel, len(sentinel))
        r = lib.p4_json_compile(raw_bytes, len(raw_bytes), ws, P4_JSON_WORKSPACE_BYTES, ctypes.byref(out_bad))
        assert r == expected_rc, f"{label}: expected {expected_rc}, got {r}"
        assert ctypes.string_at(ctypes.byref(out_bad), len(sentinel)) == sentinel, f"{label}: mutated output on error!"

    # Draft look
    raw_draft = look_v2.encode(make_valid_look(draft=True))
    expect_err(raw_draft, -10, "draft=true")  # P4J_DRAFT

    # Hash mismatch
    doc_h = make_valid_look()
    doc_h["payload_sha256"] = "f" * 64
    expect_err(json.dumps(doc_h).encode(), -9, "bad payload_sha256")  # P4J_HASH

    # Duplicate key & unknown key
    expect_err(b'{"version":2,"version":2}', -3, "duplicate key")  # P4J_SYNTAX
    expect_err(b'{"unknown":1}', -6, "unknown key")  # P4J_FIELDS

    # Depth 17
    expect_err(b'{"a":' + b'[' * 16 + b'1' + b']' * 16 + b'}', -4, "depth 17")  # P4J_DEPTH

    # Invalid UTF-8
    expect_err(b'{"name":"\xff"}', -5, "invalid UTF-8")  # P4J_UTF8

    # Oversized > 128 KiB
    expect_err(b" " * (P4_JSON_MAX_BYTES + 1), -2, "oversize")  # P4J_SIZE

    # Bad gamma endpoint (last sample disagrees with the control word)
    doc_g = make_valid_look()
    doc_g["parameters"]["photo"]["gamma"]["records"][0][512] ^= 1
    expect_err(json.dumps(doc_g).encode(), -11, "bad gamma endpoint")  # P4J_NATIVE

    # Matrix diagonal domain excluding 2048
    doc_m = make_valid_look()
    doc_m["parameters"]["photo"]["matrices"]["values"][0][0] = [16000, 16000, 0, 0, 0, 0]
    expect_err(json.dumps(doc_m).encode(), -7, "diagonal domain excludes 2048")  # P4J_RANGE

    # Oversized provenance > 8192 bytes
    doc_p = make_valid_look()
    doc_p["provenance"] = {"big": "x" * 9000}
    expect_err(json.dumps(doc_p).encode(), -7, "provenance > 8192")  # P4J_RANGE

    print("[PASS] p4_json.c verified byte-for-byte against look_v2.py (disabled + custom 405-grid + 9 adversarial cases)")
    return raw0, raw1, env0, env1


class VirtualFS:
    def __init__(self):
        self.sd_files = {}       # filename -> bytes
        self.sd_extra_dirs = []  # non-regular entries
        self.internal = {}       # path -> bytes
        self.open_fds = {}       # fd -> dict
        self.next_fd = 1
        self.open_log = []
        self.fail_next_write_path = None
        self.partial_corrupt_path = None
        self.fail_read_paths = set()
        self.cancel_io = False

    def make_ports(self):
        def cb_snapshot(_op, row_ptr):
            row = bytearray(112)
            row[0x19] = ord("E")
            struct.pack_into("<I", row, 0x1C, 3)  # card ready
            ctypes.memmove(row_ptr, bytes(row), 112)
            return 0

        def cb_list(_op, _dir, ordinal, name_buf, reg_ptr):
            entries = [(k, 1) for k in sorted(self.sd_files.keys())] + [(d, 0) for d in self.sd_extra_dirs]
            if ordinal >= len(entries):
                return 0
            nm, is_reg = entries[ordinal]
            nb = nm.encode("utf-8")[:63]
            ctypes.memmove(name_buf, nb + b"\x00", len(nb) + 1)
            reg_ptr[0] = is_reg
            return 1

        def cb_open(_op, path_b, mode, fd_out):
            path = path_b.decode("utf-8")
            self.open_log.append((path, mode))
            if path.startswith("E:/PRIVATE/M4ROOT/GENERAL/LUT/"):
                if mode != 0:
                    return -1
                fname = path.split("/")[-1]
                if fname not in self.sd_files:
                    return -1
                fd = self.next_fd; self.next_fd += 1
                self.open_fds[fd] = {"path": path, "mode": mode, "buf": bytearray(self.sd_files[fname]), "pos": 0, "sd": True}
                fd_out[0] = fd
                return 0
            # Internal storage
            if mode == 0:  # READ
                if path not in self.internal:
                    return -1411
                fd = self.next_fd; self.next_fd += 1
                self.open_fds[fd] = {"path": path, "mode": mode, "buf": bytearray(self.internal[path]), "pos": 0, "sd": False}
                fd_out[0] = fd
                return 0
            elif mode == 1:  # EXCLUSIVE
                if path in self.internal:
                    return -1
                fd = self.next_fd; self.next_fd += 1
                self.open_fds[fd] = {"path": path, "mode": mode, "buf": bytearray(), "pos": 0, "sd": False}
                fd_out[0] = fd
                return 0
            elif mode == 2:  # REPLACE
                fd = self.next_fd; self.next_fd += 1
                self.open_fds[fd] = {"path": path, "mode": mode, "buf": bytearray(), "pos": 0, "sd": False}
                fd_out[0] = fd
                return 0
            return -1

        def cb_read(_op, fd, dst, n, got_out):
            st = self.open_fds.get(fd)
            if not st:
                return -1
            if st["path"] in self.fail_read_paths:
                return -1
            rem = len(st["buf"]) - st["pos"]
            take = min(n, rem)
            if take:
                ctypes.memmove(dst, bytes(st["buf"][st["pos"]:st["pos"] + take]), take)
                st["pos"] += take
            got_out[0] = take
            return 0

        def cb_write(_op, fd, src, n, wrote_out):
            st = self.open_fds.get(fd)
            if not st or st["sd"]:
                return -1
            if self.fail_next_write_path and st["path"] == self.fail_next_write_path:
                # Simulate torn write: write partial garbage then fail!
                self.internal[st["path"]] = b"\xDE\xAD\xBE\xEF" * 16
                self.fail_next_write_path = None
                return -1
            data = ctypes.string_at(src, n)
            st["buf"].extend(data)
            wrote_out[0] = n
            return 0

        def cb_sync(_op, fd):
            st = self.open_fds.get(fd)
            if not st:
                return -1
            if not st["sd"] and st["mode"] in (1, 2):
                self.internal[st["path"]] = bytes(st["buf"])
            return 0

        def cb_close(_op, fd):
            st = self.open_fds.pop(fd, None)
            if not st:
                return -1
            if not st["sd"] and st["mode"] in (1, 2) and st["path"] not in self.internal:
                self.internal[st["path"]] = bytes(st["buf"])
            return 0

        def cb_remove(_op, path_b):
            self.internal.pop(path_b.decode("utf-8"), None)
            return 0

        def cb_prepare(_op): return 0
        def cb_dirsync(_op): return 0
        def cb_canceled(_op): return int(self.cancel_io)

        self._refs = (
            SNAPSHOT_CB(cb_snapshot), LIST_CB(cb_list), OPEN_CB(cb_open),
            READ_CB(cb_read), WRITE_CB(cb_write), SYNC_CB(cb_sync),
            CLOSE_CB(cb_close), REMOVE_CB(cb_remove), PREPARE_CB(cb_prepare),
            DIRSYNC_CB(cb_dirsync), CANCELED_CB(cb_canceled),
        )
        return P4lPorts(None, *self._refs)


def test_p4_library_and_cache(lib, raw0, raw1):
    lib.p4_library_context_bytes.restype = ctypes.c_uint32
    ctx_size = lib.p4_library_context_bytes()
    ctx = (ctypes.c_uint8 * ctx_size)()

    vfs = VirtualFS()
    ports = vfs.make_ports()

    lib.p4_library_init.argtypes = [ctypes.c_void_p, ctypes.POINTER(P4lPorts)]
    lib.p4_library_init.restype = ctypes.c_int32
    lib.p4_library_recover.argtypes = [ctypes.c_void_p]
    lib.p4_library_recover.restype = ctypes.c_int32
    lib.p4_library_scan.argtypes = [ctypes.c_void_p]
    lib.p4_library_scan.restype = ctypes.c_int32
    lib.p4_library_candidates.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(P4lCandidate), ctypes.POINTER(ctypes.c_uint32)]
    lib.p4_library_candidates.restype = ctypes.c_int32
    lib.p4_library_import.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
    lib.p4_library_import.restype = ctypes.c_int32
    lib.p4_library_snapshot.argtypes = [ctypes.c_void_p, ctypes.POINTER(P4lSnapshot)]
    lib.p4_library_snapshot.restype = ctypes.c_int32
    lib.p4_library_load.argtypes = [ctypes.c_void_p, ctypes.POINTER(P4lIdentity), ctypes.POINTER(P4JsonResult)]
    lib.p4_library_load.restype = ctypes.c_int32
    lib.p6_library_commit.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(P4lIdentity), ctypes.POINTER(P6Settings)]
    lib.p6_library_commit.restype = ctypes.c_int32
    lib.p4_library_publish_pending.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.p4_library_publish_pending.restype = ctypes.c_int32
    lib.p6_library_delete.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.p6_library_delete.restype = ctypes.c_int32

    assert lib.p4_library_init(ctx, ctypes.byref(ports)) == 0
    assert lib.p4_library_recover(ctx) == 0

    # Populate SD: 2 valid JSONs, 1 bad JSON, 1 non-JSON, 1 dotfile
    vfs.sd_files["01_fl2.json"] = raw0
    vfs.sd_files["02_grid.JSON"] = raw1
    vfs.sd_files["03_broken.json"] = b"{bad"
    vfs.sd_files["readme.txt"] = b"ignore"
    vfs.sd_files[".hidden.json"] = raw0
    assert lib.p4_library_scan(ctx) == 0

    cands = (P4lCandidate * 16)()
    total = ctypes.c_uint32(0)
    assert lib.p4_library_candidates(ctx, 0, 16, cands, ctypes.byref(total)) == 0
    assert total.value == 2, f"Expected 2 valid candidates, got {total.value}"

    # Import candidate 0 (slot 0) and candidate 1 (slot 1)
    assert lib.p4_library_import(ctx, 0, P4L_AUTO_SLOT) == 0
    assert lib.p4_library_import(ctx, 1, P4L_AUTO_SLOT) == 0
    # Verify C00.BIN and C01.BIN persistent caches were written!
    assert "/setting/clut/looks/C00.BIN" in vfs.internal
    assert "/setting/clut/looks/C01.BIN" in vfs.internal
    assert vfs.internal["/setting/clut/looks/C00.BIN"][:8] == b"M4LCCH01"

    # Re-importing identical look returns P4L_NOOP (1)
    assert lib.p4_library_import(ctx, 0, P4L_AUTO_SLOT) == 1

    # SD file changed between scan and import -> P4L_CHANGED (-1405)
    vfs.sd_files["01_fl2.json"] = raw0 + b" "
    assert lib.p4_library_import(ctx, 0, P4L_AUTO_SLOT) == -1405
    vfs.sd_files["01_fl2.json"] = raw0

    # Commit slot 0 with strength=70 and delta[0]=+3
    snap = P4lSnapshot()
    assert lib.p4_library_snapshot(ctx, ctypes.byref(snap)) == 0
    assert snap.mask == 0x3
    st0 = P6Settings()
    st0.strength = 70
    st0.delta[0] = 3
    assert lib.p6_library_commit(ctx, 0, ctypes.byref(snap.slot[0].id), ctypes.byref(st0)) == 0

    # Test persistent cache HIT on fresh context recovery (without opening L00.JSON!)
    ctx2 = (ctypes.c_uint8 * ctx_size)()
    assert lib.p4_library_init(ctx2, ctypes.byref(ports)) == 0
    vfs.open_log.clear()
    assert lib.p4_library_recover(ctx2) == 0
    loaded = P4JsonResult()
    assert lib.p4_library_load(ctx2, ctypes.byref(snap.slot[0].id), ctypes.byref(loaded)) == 0
    assert loaded.envelope_bytes == 5968
    opened_paths = [p for p, m in vfs.open_log if m == 0]
    assert "/setting/clut/looks/C00.BIN" in opened_paths
    assert "/setting/clut/looks/L00.JSON" not in opened_paths, "Cache hit should NOT re-read L00.JSON!"

    # A temporary failure cannot select an older generation or erase records.
    base = dict(vfs.internal)
    prefix = '/setting/clut/looks/'
    idx_files = [prefix+'IDX0.BIN', prefix+'IDX1.BIN']
    for fault, want in [('index', -1403), ('record', -1403), ('canceled', -1410),
                        ('bad CRCs', -1412), ('lost indices', -1412), ('cold missing indices', -1412)]:
        test_ctx = (ctypes.c_uint8 * ctx_size)()
        assert lib.p4_library_init(test_ctx, ctypes.byref(ports)) == 0
        if fault == 'index': vfs.fail_read_paths = {idx_files[1]}
        elif fault == 'record': vfs.fail_read_paths = {prefix+'C00.BIN', prefix+'L00.JSON'}
        elif fault == 'canceled': vfs.cancel_io = True
        elif fault == 'bad CRCs':
            for path in idx_files: vfs.internal[path] = base[path][:-1] + bytes([base[path][-1] ^ 1])
        elif fault in ('lost indices', 'cold missing indices'):
            if fault == 'lost indices': assert lib.p4_library_recover(test_ctx) == 0
            for path in idx_files: del vfs.internal[path]
        # An unreferenced real file makes accidental GC visible even if every
        # indexed record remains accessible in the VFS dictionary.
        vfs.internal[prefix+'L63.JSON'] = raw1
        before = dict(vfs.internal)
        assert lib.p4_library_recover(test_ctx) == want, fault
        assert vfs.internal == before, fault
        vfs.fail_read_paths.clear(); vfs.cancel_io = False
        vfs.internal = dict(base)
        assert lib.p4_library_recover(test_ctx) == 0
        restored = P4lSnapshot()
        assert lib.p4_library_snapshot(test_ctx, ctypes.byref(restored)) == 0
        assert (restored.mask, restored.committed_slot, restored.settings[0].strength) == (3, 0, 70)
    print('[PASS] Recovery preserved JSON and indices under six read, cancellation and corruption faults')

    # Corrupt C00.BIN -> must fall back to L00.JSON transparently and repair C00.BIN!
    corrupted = bytearray(vfs.internal["/setting/clut/looks/C00.BIN"])
    corrupted[200] ^= 0xFF
    vfs.internal["/setting/clut/looks/C00.BIN"] = bytes(corrupted)
    ctx3 = (ctypes.c_uint8 * ctx_size)()
    assert lib.p4_library_init(ctx3, ctypes.byref(ports)) == 0
    vfs.open_log.clear()
    assert lib.p4_library_recover(ctx3) == 0
    assert any(p == "/setting/clut/looks/L00.JSON" for p, m in vfs.open_log if m == 0)
    assert vfs.internal["/setting/clut/looks/C00.BIN"] != bytes(corrupted), "Corrupt C00.BIN should be auto-repaired!"

    # Protected-slot update: import rev 2 of slot 0 UUID while slot 0 is committed -> stages into pending[0]
    raw0_v2 = look_v2.encode(make_valid_look(revision=2, with_grid=False, name="Film FL2 Rev2"))
    vfs.sd_files["01_fl2.json"] = raw0_v2
    assert lib.p4_library_scan(ctx3) == 0
    assert lib.p4_library_import(ctx3, 0, P4L_AUTO_SLOT) == 0
    assert lib.p4_library_snapshot(ctx3, ctypes.byref(snap)) == 0
    assert snap.pending_mask == 1 and snap.slot[0].id.revision == 1 and snap.pending[0].id.revision == 2
    # A newer SD import can be staged while the original is still in use.
    # A later import must compare against the staged revision, even after restart.
    def rescan_import(raw, slot=P4L_AUTO_SLOT):
        vfs.sd_files["01_fl2.json"] = raw
        assert lib.p4_library_scan(ctx3) == 0
        return lib.p4_library_import(ctx3, 0, slot)

    raw0_v3 = look_v2.encode(make_valid_look(revision=3))
    assert rescan_import(raw0_v3) == 0
    ctx3 = (ctypes.c_uint8 * ctx_size)()
    assert lib.p4_library_init(ctx3, ctypes.byref(ports)) == 0
    assert lib.p4_library_recover(ctx3) == 0
    before = dict(vfs.internal)
    for raw, rc in [(raw0_v2, -1408), (raw0_v3, 1),
                    (look_v2.encode(make_valid_look(revision=3, curve_power=1.1)), -1407)]:
        assert rescan_import(raw) == rc, f"staged revision check: expected {rc}"
        assert vfs.internal == before
    # When a different UUID replaces an active slot, its only copy is pending.
    # AUTO must update that slot rather than making a second published copy.
    new_uuid = "f2345678-1234-4234-8234-123456789abc"
    replacement = look_v2.encode(make_valid_look(uid=new_uuid, revision=1))
    replacement_v3 = look_v2.encode(make_valid_look(uid=new_uuid, revision=3))
    assert rescan_import(replacement, 0) == 0
    assert rescan_import(replacement_v3, 2) == -1407
    assert rescan_import(replacement_v3) == 0
    assert lib.p4_library_snapshot(ctx3, ctypes.byref(snap)) == 0
    assert (snap.mask, snap.pending_mask, snap.slot[0].id.revision) == (3, 1, 1)
    # Publishing while committed MUST return P4L_BUSY (-1402)
    assert lib.p4_library_publish_pending(ctx3, 0) == -1402
    # Deleting committed slot 0 MUST return P4L_BUSY (-1402)
    assert lib.p6_library_delete(ctx3, 1) == -1402

    # Switch to OFF -> publish pending succeeds, then delete slot 1 succeeds
    assert lib.p6_library_commit(ctx3, P4L_OFF_SLOT, None, None) == 0
    assert lib.p4_library_publish_pending(ctx3, 0) == 0
    assert lib.p4_library_snapshot(ctx3, ctypes.byref(snap)) == 0
    assert snap.slot[0].id.revision == 3 and snap.pending_mask == 0
    assert bytes(snap.slot[0].id.uuid) == bytes.fromhex(new_uuid.replace("-", ""))
    assert lib.p6_library_delete(ctx3, 1 << 1) == 0
    assert lib.p4_library_snapshot(ctx3, ctypes.byref(snap)) == 0
    assert snap.mask == 1

    # Power-loss torn-index recovery: fail next index write with partial garbage -> recover intact previous generation!
    snap_before = P4lSnapshot()
    assert lib.p4_library_snapshot(ctx3, ctypes.byref(snap_before)) == 0
    next_idx_path = "/setting/clut/looks/IDX0.BIN" if (snap_before.generation % 2 == 0) else "/setting/clut/looks/IDX1.BIN"
    # Determine actual next target by watching whichever is not the newest: try corrupting both possibilities via hook
    vfs.fail_next_write_path = "/setting/clut/looks/IDX0.BIN"
    rc_torn = lib.p6_library_commit(ctx3, 0, ctypes.byref(snap_before.slot[0].id), None)
    if rc_torn == 0:
        # Target was IDX1, try once more to hit IDX0
        vfs.fail_next_write_path = "/setting/clut/looks/IDX0.BIN"
        assert lib.p4_library_snapshot(ctx3, ctypes.byref(snap_before)) == 0
        rc_torn = lib.p6_library_commit(ctx3, P4L_OFF_SLOT, None, None)
    assert rc_torn == -1412, f"Expected P4L_UNCERTAIN (-1412) on torn index write, got {rc_torn}"
    ctx4 = (ctypes.c_uint8 * ctx_size)()
    assert lib.p4_library_init(ctx4, ctypes.byref(ports)) == 0
    assert lib.p4_library_recover(ctx4) == 0
    snap_after = P4lSnapshot()
    assert lib.p4_library_snapshot(ctx4, ctypes.byref(snap_after)) == 0
    assert snap_after.generation == snap_before.generation and snap_after.mask == snap_before.mask

    # 257 directory entries on SD MUST fail scan with P4L_LIMIT (-1406)
    vfs.sd_extra_dirs = [f"dir_{i:03d}" for i in range(256)]
    assert lib.p4_library_scan(ctx4) == -1406

    print("[PASS] p4_library.c + lut_cache.c passed dual-index, cache hit/fallback, torn-write recovery, pending & 257-limit tests")


def variable_gamma_look(doc, photo_ends, live_end):
    # Same camera-look wire format; the local A7M4 training exporter still
    # enforces its older fixed endpoint. Use upstream's runtime identity.
    for branch, ends in [('photo', photo_ends), ('live', [live_end])]:
        for i, end in enumerate(ends):
            row = bytearray(doc['parameters'][branch]['gamma']['records'][i])
            old = struct.unpack_from('<129I', row)
            struct.pack_into('<129I', row, 0, *((v*end+old[-1]//2)//old[-1] for v in old))
            struct.pack_into('<I', row, 0x220, end)
            doc['parameters'][branch]['gamma']['records'][i] = list(row)
    doc['payload_sha256'] = look_v2.runtime_hash(doc)
    return json.dumps(doc, ensure_ascii=False, separators=(',', ':')).encode()


def test_p6_blend(lib, env1):
    lib.a9clut_materialize_bank.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(StBaseline),
        ctypes.c_uint16, ctypes.POINTER(BankPayload)
    ]
    lib.a9clut_materialize_bank.restype = ctypes.c_int32

    # Synthetic, deliberately different photo/live endpoints. This exercises
    # interpolation; it is not a source of A9M3 calibration for the firmware.
    base = StBaseline()
    for i in range(129):
        for c in range(7):
            base.photo_gamma_y[c][i] = i * (910 + c)
        base.live_gamma_y[i] = i * 870
    for c, y in enumerate([*base.photo_gamma_y, base.live_gamma_y]):
        base.gamma_input_bounds[c][:] = (y[-1], 0)
    for key in ("cc1", "blk13"):
        for branch, value in (("photo", 113), ("live", -73)):
            a = getattr(base, f"{branch}_{key}")
            a[:] = [value] * len(a)

    deltas = (ctypes.c_int16 * 8)(10, -20, 0, 9, 0, 0, 5, 0)  # test clamping!
    bank100 = BankPayload()
    before = bytes(bank100)
    assert lib.a9clut_materialize_bank(env1, len(env1), None, 50, ctypes.byref(bank100)) == -8
    assert bytes(bank100) == before
    assert lib.a9clut_materialize_bank(env1, len(env1), None, 100, ctypes.byref(bank100)) == 0
    assert bank100.has_grid == 1 and bank100.strength == 100
    # Verify A9M3 mandatory tail word +0x23C == 2 on ALL 7 photo + 1 live Gamma records
    for c in range(7):
        tail = struct.unpack_from("<I", bytes(bank100.photo_gamma[c]), 0x23C)[0]
        assert tail == 2, f"Photo gamma ctx{c} tail expected 2, got {tail}"
    assert struct.unpack_from("<I", bytes(bank100.live_gamma), 0x23C)[0] == 2
    # Verify clamping of effective_adj: defaults=[2,-3,4,1,-2,5,3,2] + deltas=[10,-20,0,9,0,0,5,0] -> [9,-9,4,9,-2,5,5,2]
    out = (ctypes.c_int16 * 8)()
    lib.a9clut_compute_effective_adj.argtypes = [ctypes.POINTER(ctypes.c_int16)] * 3
    lib.a9clut_compute_effective_adj.restype = None
    lib.a9clut_compute_effective_adj((ctypes.c_int16 * 8)(2,-3,4,1,-2,5,3,2), deltas, out)
    assert list(out) == [9, -9, 4, 9, -2, 5, 5, 2]

    # Use valid Gamma records from the upstream variable-endpoint extension.
    doc = make_valid_look(with_grid=True)
    raw = variable_gamma_look(doc, [1,4096,130944,131071,262143,4123,130946], 4097)
    res = P4JsonResult(); ws = ctypes.create_string_buffer(P4_JSON_WORKSPACE_BYTES)
    assert lib.p4_json_compile(raw, len(raw), ws, len(ws), ctypes.byref(res)) == 0
    env = bytes(res.envelope[:res.envelope_bytes])
    assert lib.a9clut_materialize_bank(env, len(env), None, 100, ctypes.byref(bank100)) == 0
    for rec, want in zip([*bank100.photo_gamma, bank100.live_gamma],
                         doc['parameters']['photo']['gamma']['records'] + doc['parameters']['live']['gamma']['records']):
        assert bytes(rec) == bytes(want) + struct.pack('<I', 2)
    # A valid transport CRC must not permit a damaged Gamma record. In
    # particular a failure in the last record must leave the whole bank intact.
    sentinel = bytes(bank100)
    for rel, value, count in [(512, 0x40000, 4),(0x220, 2, 4),(0, 1, 4),
                              (0x210, 1, 1),(0x204, 16, 1),(0x21b, 0x30, 1),(0x224, 1, 1),(508, 0, 4)]:
        corrupted = bytearray(env); pos = 4772+624+rel
        corrupted[pos:pos+count] = value.to_bytes(count, 'little')
        struct.pack_into('<I', corrupted, 104, zlib.crc32(corrupted[128:]))
        struct.pack_into('<I', corrupted, 108, zlib.crc32(corrupted[:108]))
        assert lib.a9clut_materialize_bank(bytes(corrupted), len(env), None, 100, ctypes.byref(bank100)) == -6
        assert bytes(bank100) == sentinel
    for target, curve in zip([*base.photo_divisions, base.live_divisions],
                             [*bank100.photo_gamma, bank100.live_gamma]):
        target[:] = curve[516:528]
    # The 405-point hardware values are signed seven-bit corrections, even
    # though a compiled cache uses a full byte for each. Do not fold +64
    # into -64, or accept an invalid source only because its strength is low.
    for pos, bad in ((5968, 64), (5968+1214, 191), (len(env)-1, 127)):
        corrupted = bytearray(env)
        corrupted[pos] = bad
        struct.pack_into('<I', corrupted, 104, zlib.crc32(corrupted[128:]))
        struct.pack_into('<I', corrupted, 108, zlib.crc32(corrupted[:108]))
        for s, ref in ((100, None), (10, ctypes.byref(base))):
            assert lib.a9clut_materialize_bank(bytes(corrupted), len(env), ref, s, ctypes.byref(bank100)) == -6
            assert bytes(bank100) == sentinel
    # Invalid spans/counts in the last reference curve must fail before any
    # write. Valid different grids are exercised in the dual-processor test.
    for index, bad in ((5,16), (0,6), (5,0)):
        prior = base.live_divisions[index]
        base.live_divisions[index] = bad
        assert lib.a9clut_materialize_bank(env, len(env), ctypes.byref(base), 50, ctypes.byref(bank100)) == -1
        assert bytes(bank100) == sentinel
        base.live_divisions[index] = prior
    base.live_divisions[:] = bank100.live_gamma[516:528]
    last = base.live_gamma_y[128]; base.live_gamma_y[128] = 0x40000
    assert lib.a9clut_materialize_bank(env, len(env), ctypes.byref(base), 50, ctypes.byref(bank100)) == -1
    assert bytes(bank100) == sentinel
    base.live_gamma_y[128] = last
    for c in range(8):
        for index in (0, 1):
            base.gamma_input_bounds[c][index] += 1
            for strength in (10, 90):
                assert lib.a9clut_materialize_bank(env, len(env), ctypes.byref(base), strength, ctypes.byref(bank100)) == -8
                assert bytes(bank100) == sentinel
            assert lib.a9clut_materialize_bank(env, len(env), ctypes.byref(base), 100, ctypes.byref(bank100)) == 0
            assert bytes(bank100) == sentinel
            base.gamma_input_bounds[c][index] -= 1
    # Separate native numeric domains: an unchanged legal -32768 CC1 base
    # must remain -32768 at every strength; matrix terms may not use it.
    extreme = make_valid_look(with_grid=True)
    for branch in ('photo', 'live'):
        rows = extreme['parameters'][branch]['coefficients']['values']
        for row, v in zip(rows, [-32768, 0, 0]): row[0] = v
    extreme['payload_sha256'] = look_v2.runtime_hash(extreme)
    extreme_raw = look_v2.encode(extreme)  # independent A7M4 validator
    extreme_res = P4JsonResult()
    assert lib.p4_json_compile(extreme_raw, len(extreme_raw), ws, len(ws), ctypes.byref(extreme_res)) == 0
    extreme_env = bytes(extreme_res.envelope[:extreme_res.envelope_bytes])
    extreme_st = StBaseline.from_buffer_copy(base)
    for field in (extreme_st.photo_cc1, extreme_st.live_cc1): field[0] = -32768; field[8] = field[16] = 0
    edge_bank = BankPayload()
    for strength in range(10, 101, 10):
        assert lib.a9clut_materialize_bank(extreme_env, len(extreme_env), ctypes.byref(extreme_st), strength, ctypes.byref(edge_bank)) == 0
        assert edge_bank.photo_cc1[0] == edge_bank.live_cc1[0] == -32768, ('CC1', strength)
    # Both endpoints of these pairs have the same sum; opposite half-step
    # moves in their two terms must not cost a representable row at 50%.
    tied = make_valid_look()
    tied_st = StBaseline.from_buffer_copy(base)
    for branch in ('photo', 'live'):
        tied['parameters'][branch]['matrices']['values'][2][15][:4] = [15001,15718,-16901,-16891]
        getattr(tied_st, branch + '_blk13')[-6:-2] = [15000,15719,-16900,-16892]
    tied['payload_sha256'] = look_v2.runtime_hash(tied)
    raw_tied = look_v2.encode(tied)
    assert lib.p4_json_compile(raw_tied, len(raw_tied), ws, len(ws), ctypes.byref(res)) == 0
    env_tied = bytes(res.envelope[:res.envelope_bytes])
    for strength in range(10, 101, 10):
        assert lib.a9clut_materialize_bank(env_tied, len(env_tied), ctypes.byref(tied_st),
                                          strength, ctypes.byref(edge_bank)) == 0
        for bi, branch in enumerate(('photo', 'live')):
            t = list(getattr(edge_bank, branch + '_blk13')[-6:])
            assert t[0]+t[1]+2048 == 32767 and t[2]+t[3]+1024 == -32768, (branch, strength, t)
            matrix = native_codec.expand_matrix(t, [2048,1024,1536])
            assert matrix[0] == 32767 and matrix[4] == -32768
            values = list(getattr(edge_bank, branch + '_blk13'))
            family = [[values[i:i+6] for i in range(e,e+96,6)] for e in (0,96,192)]
            assert list(map(list, edge_bank.matrix_domain[bi])) == look_v2.matrix_domain(family)
            if strength == 100:
                assert values == list(look_v2.flatten(tied['parameters'][branch]['matrices']['values']))
    saved = bytes(edge_bank)
    for pair in ((-32768, 0), (17000,13720), (-17000,-16793)):
        tied_st.live_blk13[-2:] = pair
        assert lib.a9clut_materialize_bank(env_tied, len(env_tied), ctypes.byref(tied_st),
                                          50, ctypes.byref(edge_bank)) == -1
        assert bytes(edge_bank) == saved
    before = bytes(edge_bank)
    for invalid in (0, 9, 11, 55, 99, 101):
        assert lib.a9clut_materialize_bank(env, len(env), ctypes.byref(base), invalid, ctypes.byref(edge_bank)) == -1
        assert bytes(edge_bank) == before
    banks = []
    for strength in range(10, 100, 10):
        b = BankPayload(); banks.append(b)
        assert lib.a9clut_materialize_bank(env, len(env), ctypes.byref(base), strength, ctypes.byref(b)) == 0
        for key in ("photo_cc1", "live_cc1", "photo_blk13", "live_blk13"):
            for st, full, actual in zip(getattr(base, key), getattr(bank100, key), getattr(b, key)):
                num = st * (100-b.strength) + full * b.strength
                assert actual == ((abs(num) + 50)//100) * (1 if num >= 0 else -1)
        for c, (curve, full, low) in enumerate(zip(
            [*b.photo_gamma, b.live_gamma], [*bank100.photo_gamma, bank100.live_gamma],
            [*base.photo_gamma_y, base.live_gamma_y])):
            full = bytes(full)
            want = [(x*(100-b.strength) + y*b.strength + 50)//100
                    for x, y in zip(low, struct.unpack_from('<129I', full))]
            actual = struct.unpack_from('<129I', bytes(curve))
            assert actual[-1] == want[-1], (c, b.strength, actual[-1], want[-1])
            assert list(actual) == want
            reference = bytearray(full)
            struct.pack_into('<129I', reference, 0, *want)
            struct.pack_into('<I', reference, 0x220, want[-1])
            assert bytes(curve) == reference
    for field in ('photo_grid', 'live_grid'):
        for i, full in enumerate(getattr(bank100, field)):
            for b in banks:
                expected = ((abs(full)*b.strength+50)//100) * (-1 if full < 0 else 1)
                assert getattr(b, field)[i] == expected
    print('[PASS] Eight variable-endpoint Gamma records at all ten strengths; validation before publication')


def test_cache_core_multithreaded(lib):
    lib.p6c_init.argtypes = [ctypes.POINTER(P6cCache)]
    lib.p6c_reserve.argtypes = [ctypes.POINTER(P6cCache), ctypes.POINTER(P6cLease)]
    lib.p6c_publish.argtypes = [ctypes.POINTER(P6cCache), ctypes.POINTER(P6cLease)]
    lib.p6c_abort.argtypes = [ctypes.POINTER(P6cCache), ctypes.POINTER(P6cLease)]
    lib.p6c_acquire.argtypes = [ctypes.POINTER(P6cCache), ctypes.c_uint32, ctypes.c_uint64, ctypes.POINTER(P6cLease)]
    lib.p6c_clone.argtypes = [ctypes.POINTER(P6cCache), ctypes.POINTER(P6cLease), ctypes.POINTER(P6cLease)]
    lib.p6c_release.argtypes = [ctypes.POINTER(P6cCache), ctypes.POINTER(P6cLease)]
    lib.p6c_refs.argtypes = [ctypes.POINTER(P6cCache), ctypes.c_uint32]
    lib.p6c_refs.restype = ctypes.c_uint32

    cache = P6cCache()
    lib.p6c_init(ctypes.byref(cache))

    # Reserve & publish all 63 banks; 64th MUST return P6C_BUSY (-1)
    leases = [P6cLease() for _ in range(63)]
    for i in range(63):
        assert lib.p6c_reserve(ctypes.byref(cache), ctypes.byref(leases[i])) == 0
        assert lib.p6c_publish(ctypes.byref(cache), ctypes.byref(leases[i])) == 0
        assert lib.p6c_refs(ctypes.byref(cache), leases[i].slot) == 1
    extra = P6cLease()
    assert lib.p6c_reserve(ctypes.byref(cache), ctypes.byref(extra)) == -1  # P6C_BUSY

    # Release bank 0 -> re-reserve gets bank 0 with generation 2; stale gen 1 MUST fail with P6C_STALE (-2)
    old_slot, old_gen = leases[0].slot, leases[0].generation
    assert lib.p6c_release(ctypes.byref(cache), ctypes.byref(leases[0])) == 0
    assert lib.p6c_reserve(ctypes.byref(cache), ctypes.byref(extra)) == 0
    assert extra.slot == old_slot and extra.generation == old_gen + 1
    assert lib.p6c_publish(ctypes.byref(cache), ctypes.byref(extra)) == 0
    stale = P6cLease()
    assert lib.p6c_acquire(ctypes.byref(cache), old_slot, old_gen, ctypes.byref(stale)) == -2  # P6C_STALE
    leases[0] = extra

    # Multi-threaded clone/release stress across 8 threads on shared banks
    errors = []
    def worker(tid):
        try:
            for k in range(500):
                idx = (tid + k) % 63
                child = P6cLease()
                if lib.p6c_clone(ctypes.byref(cache), ctypes.byref(leases[idx]), ctypes.byref(child)) != 0:
                    errors.append(f"clone failed tid={tid} k={k}")
                    return
                if lib.p6c_release(ctypes.byref(cache), ctypes.byref(child)) != 0:
                    errors.append(f"release failed tid={tid} k={k}")
                    return
        except Exception as exc:
            errors.append(str(exc))

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
    for t in threads: t.start()
    for t in threads: t.join()
    assert not errors, f"MT stress errors: {errors}"
    for i in range(63):
        assert lib.p6c_refs(ctypes.byref(cache), leases[i].slot) == 1
        assert lib.p6c_release(ctypes.byref(cache), ctypes.byref(leases[i])) == 0
        assert lib.p6c_refs(ctypes.byref(cache), i) == 0

    print("[PASS] cache_core.c 63-bank BUSY, stale-gen rejection & 8-thread 4,000-op stress test passed")


def main():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        dll = build_and_verify_cross_compile(Path(td))
        lib = ctypes.CDLL(str(dll))
        raw0, raw1, _env0, env1 = test_p4_json(lib)
        test_p4_library_and_cache(lib, raw0, raw1)
        test_p6_blend(lib, env1)
        test_cache_core_multithreaded(lib)
        print("\n=== ALL M1 HOST TESTS PASSED 100% ===")


if __name__ == "__main__":
    main()
