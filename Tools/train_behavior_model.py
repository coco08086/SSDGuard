"""
Reproducible trainer & ONNX exporter for SSDGuard's built-in 5-class SSD write behavior MLP.
Requires only Python 3 + NumPy (no heavy PyTorch/TensorFlow install required).

Classes:
  0 = NormalInstall        (正常安裝 / 更新)
  1 = GameRequired         (遊戲必要寫入)
  2 = NormalSystemOrCache  (正常系統 / 日常快取)
  3 = AbnormalWear         (異常過量寫入 / 傷 SSD)
  4 = SuspiciousMalicious  (疑似惡意寫入)

Input:  "features"       float32[batch, 24]
Output: "probabilities"  float32[batch, 5]
"""

import os
import struct
import numpy as np


# --- Minimal ONNX Protobuf Encoder (IR v7, Opset 13) ---
def _varint(value: int) -> bytes:
    if value < 0:
        value += 1 << 64
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _tag(field_no: int, wire_type: int) -> bytes:
    return _varint((field_no << 3) | wire_type)


def _field_varint(field_no: int, value: int) -> bytes:
    return _tag(field_no, 0) + _varint(value)


def _field_bytes(field_no: int, data: bytes) -> bytes:
    return _tag(field_no, 2) + _varint(len(data)) + data


def _field_str(field_no: int, text: str) -> bytes:
    return _field_bytes(field_no, text.encode("utf-8"))


def _tensor_proto(name: str, arr: np.ndarray) -> bytes:
    arr = np.ascontiguousarray(arr, dtype=np.float32)
    buf = bytearray()
    for d in arr.shape:
        buf += _field_varint(1, int(d))  # dims
    buf += _field_varint(2, 1)  # FLOAT
    buf += _field_str(8, name)
    buf += _field_bytes(9, arr.tobytes())  # raw_data
    return bytes(buf)


def _value_info_proto(name: str, dims) -> bytes:
    shape = bytearray()
    for d in dims:
        if isinstance(d, int):
            dim_msg = _field_varint(1, d)
        else:
            dim_msg = _field_str(2, str(d))
        shape += _field_bytes(1, dim_msg)
    tensor_type = _field_varint(1, 1) + _field_bytes(2, bytes(shape))
    type_proto = _field_bytes(1, tensor_type)
    return _field_str(1, name) + _field_bytes(2, type_proto)


def _attr_int(name: str, value: int) -> bytes:
    return _field_str(1, name) + _field_varint(3, value) + _field_varint(20, 2)  # type=INT


def _node_proto(op_type: str, inputs, outputs, name: str, attrs=None) -> bytes:
    buf = bytearray()
    for inp in inputs:
        buf += _field_str(1, inp)
    for out in outputs:
        buf += _field_str(2, out)
    buf += _field_str(3, name)
    buf += _field_str(4, op_type)
    if attrs:
        for a in attrs:
            buf += _field_bytes(5, a)
    return bytes(buf)


def export_mlp_onnx(out_path: str, w1, b1, w2, b2, w3, b3):
    nodes = [
        _node_proto("MatMul", ["features", "W1"], ["h1_mm"], "matmul1"),
        _node_proto("Add", ["h1_mm", "B1"], ["h1_add"], "add1"),
        _node_proto("Relu", ["h1_add"], ["h1"], "relu1"),
        _node_proto("MatMul", ["h1", "W2"], ["h2_mm"], "matmul2"),
        _node_proto("Add", ["h2_mm", "B2"], ["h2_add"], "add2"),
        _node_proto("Relu", ["h2_add"], ["h2"], "relu2"),
        _node_proto("MatMul", ["h2", "W3"], ["logits_mm"], "matmul3"),
        _node_proto("Add", ["logits_mm", "B3"], ["logits"], "add3"),
        _node_proto("Softmax", ["logits"], ["probabilities"], "softmax", [_attr_int("axis", 1)]),
    ]
    inits = [
        _tensor_proto("W1", w1),
        _tensor_proto("B1", b1),
        _tensor_proto("W2", w2),
        _tensor_proto("B2", b2),
        _tensor_proto("W3", w3),
        _tensor_proto("B3", b3),
    ]

    graph = bytearray()
    for n in nodes:
        graph += _field_bytes(1, n)
    graph += _field_str(2, "ssdguard_behavior_mlp")
    for t in inits:
        graph += _field_bytes(5, t)
    graph += _field_bytes(11, _value_info_proto("features", ["batch", w1.shape[0]]))
    graph += _field_bytes(12, _value_info_proto("probabilities", ["batch", w3.shape[1]]))

    opset = _field_str(1, "") + _field_varint(2, 13)
    model = (
        _field_varint(1, 7)  # ir_version = 7
        + _field_str(2, "SSDGuard-Trainer")
        + _field_bytes(7, bytes(graph))
        + _field_bytes(8, opset)
    )

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(model)


# --- Domain-Grounded Behavioral Dataset Generator ---
def generate_dataset(samples_per_class: int = 2400, seed: int = 2026):
    rng = np.random.default_rng(seed)
    X_list = []
    y_list = []

    def clip01(arr):
        return np.clip(arr, 0.0, 1.0)

    # Feature indices (24):
    #  0: log_speed_mbps        1: log_1min_mb         2: log_1hour_mb       3: log_today_gb
    #  4: log_iops              5: trickle_ratio       6: is_ms_signed       7: is_trusted_signed
    #  8: is_unsigned           9: distinct_files     10: sh_installer      11: sh_game
    # 12: sh_sys_cache         13: sh_log_telemetry   14: sh_crash_dump     15: sh_db_wal
    # 16: sh_replay_buf        17: sh_memory_swap     18: sh_user_docs      19: sh_temp_suspicious
    # 20: is_installer_proc    21: is_game_proc       22: is_system_proc    23: baseline_z

    # Class 0: NormalInstall (setup, updater, msiexec, winget, steam install, signed package extraction)
    X0 = np.zeros((samples_per_class, 24), dtype=np.float32)
    X0[:, 0] = rng.uniform(0.25, 0.90, samples_per_class)
    X0[:, 1] = rng.uniform(0.30, 0.90, samples_per_class)
    X0[:, 2] = rng.uniform(0.25, 0.85, samples_per_class)
    X0[:, 3] = rng.uniform(0.10, 0.75, samples_per_class)
    X0[:, 4] = rng.uniform(0.20, 0.80, samples_per_class)
    X0[:, 5] = rng.uniform(0.00, 0.30, samples_per_class)
    sig = rng.random(samples_per_class)
    X0[:, 6] = (sig < 0.45).astype(np.float32)
    X0[:, 7] = ((sig >= 0.45) & (sig < 0.92)).astype(np.float32)
    X0[:, 8] = (sig >= 0.92).astype(np.float32)  # occasional signed-other/unsigned dev installer
    X0[:, 9] = rng.uniform(0.15, 0.95, samples_per_class)
    X0[:, 10] = rng.uniform(0.55, 1.00, samples_per_class)
    X0[:, 12] = rng.uniform(0.00, 0.20, samples_per_class)
    X0[:, 13] = rng.uniform(0.00, 0.08, samples_per_class)
    X0[:, 20] = (rng.random(samples_per_class) < 0.82).astype(np.float32)
    X0[:, 23] = rng.uniform(0.10, 0.60, samples_per_class)
    X_list.append(X0)
    y_list.append(np.full(samples_per_class, 0, dtype=np.int64))

    # Class 1: GameRequired (r5apex, VRChat, Steam/Epic game cache, ShaderCache)
    X1 = np.zeros((samples_per_class, 24), dtype=np.float32)
    X1[:, 0] = rng.uniform(0.10, 0.85, samples_per_class)
    X1[:, 1] = rng.uniform(0.15, 0.85, samples_per_class)
    X1[:, 2] = rng.uniform(0.20, 0.80, samples_per_class)
    X1[:, 3] = rng.uniform(0.10, 0.75, samples_per_class)
    X1[:, 4] = rng.uniform(0.15, 0.75, samples_per_class)
    X1[:, 5] = rng.uniform(0.00, 0.45, samples_per_class)
    sig = rng.random(samples_per_class)
    X1[:, 6] = (sig < 0.10).astype(np.float32)
    X1[:, 7] = ((sig >= 0.10) & (sig < 0.88)).astype(np.float32)
    X1[:, 8] = (sig >= 0.88).astype(np.float32)  # indie games occasionally unsigned
    X1[:, 9] = rng.uniform(0.10, 0.90, samples_per_class)
    X1[:, 11] = rng.uniform(0.55, 1.00, samples_per_class)
    X1[:, 12] = rng.uniform(0.00, 0.25, samples_per_class)
    X1[:, 13] = rng.uniform(0.00, 0.08, samples_per_class)
    X1[:, 21] = (rng.random(samples_per_class) < 0.85).astype(np.float32)
    X1[:, 23] = rng.uniform(0.00, 0.50, samples_per_class)
    X_list.append(X1)
    y_list.append(np.full(samples_per_class, 1, dtype=np.int64))

    # Class 2: NormalSystemOrCache (System NTFS flush, Defender cache, Chrome/Discord routine cache, SearchIndexer)
    X2 = np.zeros((samples_per_class, 24), dtype=np.float32)
    X2[:, 0] = rng.uniform(0.00, 0.50, samples_per_class)
    X2[:, 1] = rng.uniform(0.00, 0.55, samples_per_class)
    X2[:, 2] = rng.uniform(0.05, 0.65, samples_per_class)
    X2[:, 3] = rng.uniform(0.00, 0.60, samples_per_class)
    X2[:, 4] = rng.uniform(0.05, 0.65, samples_per_class)
    X2[:, 5] = rng.uniform(0.00, 0.35, samples_per_class)
    sig = rng.random(samples_per_class)
    X2[:, 6] = (sig < 0.55).astype(np.float32)
    X2[:, 7] = ((sig >= 0.55) & (sig < 0.96)).astype(np.float32)
    X2[:, 8] = (sig >= 0.96).astype(np.float32)
    X2[:, 9] = rng.uniform(0.05, 0.70, samples_per_class)
    X2[:, 12] = rng.uniform(0.55, 1.00, samples_per_class)
    X2[:, 13] = rng.uniform(0.00, 0.08, samples_per_class)
    X2[:, 15] = rng.uniform(0.00, 0.18, samples_per_class)
    X2[:, 22] = (rng.random(samples_per_class) < 0.55).astype(np.float32)
    X2[:, 23] = rng.uniform(0.00, 0.35, samples_per_class)
    X_list.append(X2)
    y_list.append(np.full(samples_per_class, 2, dtype=np.int64))

    # Class 3: AbnormalWear (Log flood, Crash dumps, DB/WAL churn, GPU Replay Buffer, Heavy Pagefile Swap, Persistent Temp churn)
    X3 = np.zeros((samples_per_class, 24), dtype=np.float32)
    X3[:, 0] = rng.uniform(0.20, 0.95, samples_per_class)
    X3[:, 1] = rng.uniform(0.35, 0.98, samples_per_class)
    X3[:, 2] = rng.uniform(0.35, 0.98, samples_per_class)
    X3[:, 3] = rng.uniform(0.20, 1.00, samples_per_class)
    X3[:, 4] = rng.uniform(0.25, 0.95, samples_per_class)
    X3[:, 5] = rng.uniform(0.25, 1.00, samples_per_class)
    sig = rng.random(samples_per_class)
    X3[:, 6] = (sig < 0.18).astype(np.float32)
    X3[:, 7] = ((sig >= 0.18) & (sig < 0.72)).astype(np.float32)
    X3[:, 8] = (sig >= 0.72).astype(np.float32)
    X3[:, 9] = rng.uniform(0.02, 0.50, samples_per_class)
    # 5 sub-archetypes of AbnormalWear
    sub = rng.integers(0, 5, samples_per_class)
    X3[sub == 0, 13] = rng.uniform(0.45, 1.00, np.sum(sub == 0))  # log/telemetry flood (NordVPN/node/driver)
    X3[sub == 1, 14] = rng.uniform(0.45, 1.00, np.sum(sub == 1))  # crash dumps (.dmp)
    X3[sub == 2, 15] = rng.uniform(0.55, 1.00, np.sum(sub == 2))  # DB/WAL thrashing
    X3[sub == 3, 16] = rng.uniform(0.50, 1.00, np.sum(sub == 3))  # Replay buffer (ShadowPlay/AMDDVR)
    X3[sub == 4, 17] = rng.uniform(0.55, 1.00, np.sum(sub == 4))  # Heavy pagefile swap
    X3[sub == 4, 22] = 1.0
    X3[:, 23] = rng.uniform(0.45, 1.00, samples_per_class)
    X_list.append(X3)
    y_list.append(np.full(samples_per_class, 3, dtype=np.int64))

    # Class 4: SuspiciousMalicious (Unsigned/unknown process overwriting personal documents OR dropping executables in Temp with high IOPS & high baseline anomaly)
    X4 = np.zeros((samples_per_class, 24), dtype=np.float32)
    X4[:, 0] = rng.uniform(0.25, 0.98, samples_per_class)
    X4[:, 1] = rng.uniform(0.30, 0.98, samples_per_class)
    X4[:, 2] = rng.uniform(0.25, 0.95, samples_per_class)
    X4[:, 3] = rng.uniform(0.15, 0.95, samples_per_class)
    X4[:, 4] = rng.uniform(0.40, 1.00, samples_per_class)
    X4[:, 5] = rng.uniform(0.10, 0.90, samples_per_class)
    X4[:, 6] = 0.0
    X4[:, 7] = (rng.random(samples_per_class) < 0.04).astype(np.float32)
    X4[:, 8] = (1.0 - X4[:, 7]).astype(np.float32)  # overwhelmingly unsigned!
    X4[:, 9] = rng.uniform(0.30, 1.00, samples_per_class)
    sub4 = rng.integers(0, 2, samples_per_class)
    # Archetype A: Ransomware-like mass overwrite of user personal documents/desktop/pictures
    X4[sub4 == 0, 18] = rng.uniform(0.45, 1.00, np.sum(sub4 == 0))
    # Archetype B: Unsigned dropper/wiper writing executables/scripts/temp payloads rapidly
    X4[sub4 == 1, 19] = rng.uniform(0.50, 1.00, np.sum(sub4 == 1))
    X4[sub4 == 1, 18] = rng.uniform(0.05, 0.45, np.sum(sub4 == 1))
    X4[:, 23] = rng.uniform(0.55, 1.00, samples_per_class)
    X_list.append(X4)
    y_list.append(np.full(samples_per_class, 4, dtype=np.int64))

    X = np.vstack(X_list)
    y = np.concatenate(y_list)
    # Add realistic feature jitter
    X = clip01(X + rng.normal(0.0, 0.025, X.shape).astype(np.float32))

    perm = rng.permutation(len(y))
    return X[perm], y[perm]


def softmax(z):
    z = z - np.max(z, axis=1, keepdims=True)
    e = np.exp(z)
    return e / np.sum(e, axis=1, keepdims=True)


def train_and_export(out_path: str):
    X, y = generate_dataset(samples_per_class=2600, seed=2026)
    split = int(len(y) * 0.85)
    X_tr, y_tr = X[:split], y[:split]
    X_va, y_va = X[split:], y[split:]

    rng = np.random.default_rng(42)
    d_in, h1, h2, d_out = 24, 64, 32, 5
    w1 = (rng.standard_normal((d_in, h1)) * np.sqrt(2.0 / d_in)).astype(np.float32)
    b1 = np.zeros((h1,), dtype=np.float32)
    w2 = (rng.standard_normal((h1, h2)) * np.sqrt(2.0 / h1)).astype(np.float32)
    b2 = np.zeros((h2,), dtype=np.float32)
    w3 = (rng.standard_normal((h2, d_out)) * np.sqrt(2.0 / h2)).astype(np.float32)
    b3 = np.zeros((d_out,), dtype=np.float32)

    params = [w1, b1, w2, b2, w3, b3]
    m = [np.zeros_like(p) for p in params]
    v = [np.zeros_like(p) for p in params]
    lr = 0.004
    wd = 1e-4
    batch_size = 128
    epochs = 28
    step = 0

    for epoch in range(epochs):
        perm = rng.permutation(len(y_tr))
        for start in range(0, len(y_tr), batch_size):
            idx = perm[start:start + batch_size]
            xb = X_tr[idx]
            yb = y_tr[idx]
            bs = len(yb)

            z1 = xb @ w1 + b1
            a1 = np.maximum(0.0, z1)
            z2 = a1 @ w2 + b2
            a2 = np.maximum(0.0, z2)
            logits = a2 @ w3 + b3
            probs = softmax(logits)

            dlogits = probs.copy()
            dlogits[np.arange(bs), yb] -= 1.0
            dlogits /= bs

            gw3 = a2.T @ dlogits + wd * w3
            gb3 = np.sum(dlogits, axis=0)
            da2 = dlogits @ w3.T
            dz2 = da2 * (z2 > 0)
            gw2 = a1.T @ dz2 + wd * w2
            gb2 = np.sum(dz2, axis=0)
            da1 = dz2 @ w2.T
            dz1 = da1 * (z1 > 0)
            gw1 = xb.T @ dz1 + wd * w1
            gb1 = np.sum(dz1, axis=0)

            step += 1
            grads = [gw1, gb1, gw2, gb2, gw3, gb3]
            for i, (p, g) in enumerate(zip(params, grads)):
                m[i] = 0.9 * m[i] + 0.1 * g
                v[i] = 0.999 * v[i] + 0.001 * (g * g)
                mh = m[i] / (1.0 - 0.9 ** step)
                vh = v[i] / (1.0 - 0.999 ** step)
                p -= lr * mh / (np.sqrt(vh) + 1e-8)

    # Validation accuracy
    a1 = np.maximum(0.0, X_va @ w1 + b1)
    a2 = np.maximum(0.0, a1 @ w2 + b2)
    va_preds = np.argmax(softmax(a2 @ w3 + b3), axis=1)
    acc = float(np.mean(va_preds == y_va))
    print(f"Validation Accuracy: {acc * 100:.2f}% ({len(y_va)} samples)")
    for c in range(5):
        mask = y_va == c
        print(f"  Class {c} acc: {np.mean(va_preds[mask] == c) * 100:.2f}%")

    export_mlp_onnx(out_path, w1, b1, w2, b2, w3, b3)
    print(f"Exported ONNX model to: {out_path} ({os.path.getsize(out_path)} bytes)")


if __name__ == "__main__":
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    train_and_export(os.path.join(base, "Assets", "ssdguard_classifier.onnx"))
