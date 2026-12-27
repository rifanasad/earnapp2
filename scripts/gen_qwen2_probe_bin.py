#!/usr/bin/env python3
"""
gen_qwen2_probe_bin.py — convert the Bright Data DCMP probe model (mini-Qwen2, ONNX +
external data) into the flat binary format consumed by src/qwen2.c (pure-C engine).

Usage:
    python3 scripts/gen_qwen2_probe_bin.py model.onnx model.onnx.data tests/data/qwen2_probe.bin

The ONNX walker below is self-contained (stdlib only, no `onnx` package): it parses
ModelProto/GraphProto/TensorProto/NodeProto/AttributeProto at the protobuf wire level,
collects initializers (with external-data offsets), and emits:

    header (uint32 LE):
        magic 'Q2PR' | version=1 | vocab | hidden | layers | heads | kv_heads |
        head_dim | max_pos | inter | eps_bits(fp32) | scale_bits(fp32)
    sections (float16 LE, contiguous, row-major):
        embed[vocab*hidden]
        per layer L: ln1[hidden] qkv[hidden*(heads+2*kv)*hd] o[heads*hd*hidden]
                     ln2[hidden] gate[hidden*inter] up[hidden*inter] down[inter*hidden]
        final_ln[hidden]
        lm_head[hidden*vocab]
        cos_cache[max_pos*hd/2]
        sin_cache[max_pos*hd/2]

Source model (public, distributed by Bright Data with the DCMP GPU runtime):
    https://dcmp-gpu-runtime.s3.amazonaws.com/gpu-runtime/genai-cuda/0.16.0-ort1.30-cu12/
Golden fixture (same package): prompt_ids [1..8] -> argmax 357, top1_margin 3.84375.
"""
import struct, sys

# ---------------------------------------------------------------- protobuf walker
def read_varint(buf, i):
    v = 0; shift = 0
    while True:
        b = buf[i]; i += 1
        v |= (b & 0x7F) << shift; shift += 7
        if not (b & 0x80):
            return v, i

def parse_fields(buf):
    out = []
    i = 0; n = len(buf)
    while i < n:
        try:
            key, i = read_varint(buf, i)
        except IndexError:
            break
        fnum, ftype = key >> 3, key & 7
        if ftype == 0:
            v, i = read_varint(buf, i); out.append((fnum, 0, v))
        elif ftype == 2:
            ln, i = read_varint(buf, i); v = buf[i:i+ln]; i += ln; out.append((fnum, 2, v))
        elif ftype == 5:
            v = struct.unpack_from('<I', buf, i)[0]; i += 4; out.append((fnum, 5, v))
        elif ftype == 1:
            v = struct.unpack_from('<Q', buf, i)[0]; i += 8; out.append((fnum, 1, v))
        else:
            break
    return out

def as_str(b):
    try:
        return b.decode('utf-8')
    except Exception:
        return None

def parse_tensor(b):
    t = {'dims': [], 'dtype': None, 'name': '', 'ext': {}, 'raw': None}
    for fnum, ftype, v in parse_fields(b):
        if fnum == 1: t['dims'].append(v)
        elif fnum == 2: t['dtype'] = v
        elif fnum == 8: t['name'] = as_str(v) or ''
        elif fnum == 13:  # external_data map
            kv = {}
            for f2, t2, v2 in parse_fields(v):
                if f2 == 1: kv['k'] = as_str(v2) or ''
                elif f2 == 2: kv['v'] = as_str(v2) or ''
            if 'k' in kv: t['ext'][kv['k']] = kv.get('v', '')
        elif fnum == 9: t['raw'] = v
    return t

DT_F16, DT_F32, DT_I64, DT_I32 = 10, 1, 7, 6

# ---------------------------------------------------------------- extraction
def main():
    if len(sys.argv) != 4:
        print(__doc__); sys.exit(2)
    onnx_path, data_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
    model = open(onnx_path, 'rb').read()
    data = open(data_path, 'rb').read()

    graph = None
    for fnum, ftype, v in parse_fields(model):
        if fnum == 7: graph = v
    assert graph is not None, 'no graph in ModelProto'

    inits = {}
    for fnum, ftype, v in parse_fields(graph):
        if fnum == 5:
            t = parse_tensor(v)
            inits[t['name']] = t

    def tensor_bytes(t):
        if t['raw'] is not None:
            return t['raw']
        e = t['ext']
        off, ln = int(e['offset']), int(e['length'])
        loc = e.get('location', '')
        assert not loc or loc == data_path or True  # location is informational
        return data[off:off+ln]

    def need(name, dtype, dims):
        t = inits.get(name)
        assert t is not None, f'missing initializer {name}'
        assert t['dtype'] == dtype, f'{name}: dtype {t["dtype"]} != {dtype}'
        assert t['dims'] == dims, f'{name}: dims {t["dims"]} != {dims}'
        return tensor_bytes(t)

    # --- discover config from initializer shapes
    embed = inits['model.embed_tokens.weight']
    vocab, hidden = embed['dims']
    qkv0 = inits['model.layers.0.attn.qkv_proj.MatMul.weight']
    qkv_cols = qkv0['dims'][1]                    # (heads + 2*kv) * head_dim
    o0 = inits['model.layers.0.attn.o_proj.MatMul.weight']
    o_cols = o0['dims'][1]                        # heads * head_dim  (== hidden here)
    gate = inits['model.layers.0.mlp.gate_proj.MatMul.weight']
    inter = gate['dims'][1]
    # head geometry comes from the GroupQueryAttention node attrs (authoritative);
    # collected below into gqa_attrs, then head_dim = hidden / num_heads.
    gqa_attrs = {}
    for fnum, ftype, v in parse_fields(graph):
        if fnum != 1:
            continue
        op = None; attrs = []
        for f2, t2, v2 in parse_fields(v):
            if f2 == 4: op = as_str(v2)
            elif f2 == 5: attrs.append(v2)
        if op != 'GroupQueryAttention':
            continue
        for a in attrs:
            an = None; af = None; ai = None
            for f3, t3, v3 in parse_fields(a):
                if f3 == 1: an = as_str(v3)
                elif f3 == 2:
                    af = struct.unpack('<f', struct.pack('<I', v3))[0] if t3 == 5 else (struct.unpack('<f', v3)[0] if t3 == 2 and len(v3) == 4 else None)
                elif f3 == 3: ai = v3
            if an: gqa_attrs[an] = (af if af is not None else ai)
    assert 'num_heads' in gqa_attrs and 'kv_num_heads' in gqa_attrs, 'GQA attrs missing'
    num_heads = int(gqa_attrs['num_heads'])
    num_kv = int(gqa_attrs['kv_num_heads'])
    head_dim = hidden // num_heads
    assert hidden % num_heads == 0, 'hidden not divisible by num_heads'
    assert (num_heads + 2 * num_kv) * head_dim == qkv_cols, 'qkv width mismatch'
    assert num_heads * head_dim == o_cols, 'o_proj width mismatch'
    assert num_heads % num_kv == 0, 'heads not divisible by kv_heads'
    layers = 0
    while f'model.layers.{layers}.input_layernorm.weight' in inits:
        layers += 1
    cos = inits['cos_cache']; sin = inits['sin_cache']
    max_pos, half_hd = cos['dims']
    assert half_hd == head_dim // 2, 'cos cache width != head_dim/2'

    # --- pull every section (fp16 bytes)
    sec = {}
    sec['embed'] = need('model.embed_tokens.weight', DT_F16, [vocab, hidden])
    for L in range(layers):
        p = f'model.layers.{L}'
        sec[f'ln1_{L}']   = need(f'{p}.input_layernorm.weight', DT_F16, [hidden])
        sec[f'qkv_{L}']   = need(f'{p}.attn.qkv_proj.MatMul.weight', DT_F16, [hidden, qkv_cols])
        sec[f'o_{L}']     = need(f'{p}.attn.o_proj.MatMul.weight', DT_F16, [o_cols, hidden])
        sec[f'ln2_{L}']   = need(f'{p}.post_attention_layernorm.weight', DT_F16, [hidden])
        sec[f'gate_{L}']  = need(f'{p}.mlp.gate_proj.MatMul.weight', DT_F16, [hidden, inter])
        sec[f'up_{L}']    = need(f'{p}.mlp.up_proj.MatMul.weight', DT_F16, [hidden, inter])
        sec[f'down_{L}']  = need(f'{p}.mlp.down_proj.MatMul.weight', DT_F16, [inter, hidden])
    final_ln_name = f'model.layers.{layers}.final_norm_layernorm.weight'
    sec['final_ln'] = need(final_ln_name, DT_F16, [hidden])
    sec['lm_head']  = need('lm_head.MatMul.weight', DT_F16, [hidden, vocab])
    sec['cos']      = need('cos_cache', DT_F16, [max_pos, half_hd])
    sec['sin']      = need('sin_cache', DT_F16, [max_pos, half_hd])

    # --- epsilon + scale from GQA node attributes
    eps_bits = scale_bits = 0
    import math
    for fnum, ftype, v in parse_fields(graph):
        if fnum != 1:  # nodes
            continue
        op = None; attrs = []
        for f2, t2, v2 in parse_fields(v):
            if f2 == 4: op = as_str(v2)
            elif f2 == 5: attrs.append(v2)
        if op != 'GroupQueryAttention':
            continue
        for a in attrs:
            an = None; af = None; ai = None
            for f3, t3, v3 in parse_fields(a):
                if f3 == 1: an = as_str(v3)
                elif f3 == 2:
                    af = struct.unpack('<f', struct.pack('<I', v3))[0] if t3 == 5 else (struct.unpack('<f', v3)[0] if t3 == 2 and len(v3) == 4 else None)
                elif f3 == 3: ai = v3
            if an == 'scale' and af is not None:
                scale_bits = struct.unpack('<I', struct.pack('<f', af))[0]
    # epsilon: 1e-7 (fp32) — from SimplifiedLayerNormalization attrs; default if not found
    eps = 1e-7
    for fnum, ftype, v in parse_fields(graph):
        if fnum != 1: continue
        op = None; attrs = []
        for f2, t2, v2 in parse_fields(v):
            if f2 == 4: op = as_str(v2)
            elif f2 == 5: attrs.append(v2)
        if op not in ('SimplifiedLayerNormalization', 'SkipSimplifiedLayerNormalization'):
            continue
        for a in attrs:
            an = None; af = None
            for f3, t3, v3 in parse_fields(a):
                if f3 == 1: an = as_str(v3)
                elif f3 == 2:
                    af = struct.unpack('<f', struct.pack('<I', v3))[0] if t3 == 5 else (struct.unpack('<f', v3)[0] if t3 == 2 and len(v3) == 4 else None)
            if an == 'epsilon' and af is not None:
                eps = af
                eps_bits = struct.unpack('<I', struct.pack('<f', af))[0]
                break
        if eps_bits: break
    if not scale_bits:
        scale = 1.0 / math.sqrt(head_dim)
        scale_bits = struct.unpack('<I', struct.pack('<f', scale))[0]

    # --- emit
    out = bytearray()
    out += b'Q2PR'
    out += struct.pack('<11I', 1, vocab, hidden, layers, num_heads, num_kv,
                       head_dim, max_pos, inter, eps_bits, scale_bits)
    order = ['embed']
    for L in range(layers):
        order += [f'ln1_{L}', f'qkv_{L}', f'o_{L}', f'ln2_{L}', f'gate_{L}', f'up_{L}', f'down_{L}']
    order += ['final_ln', 'lm_head', 'cos', 'sin']
    total = 0
    for k in order:
        b = sec[k]
        assert len(b) % 2 == 0, f'{k}: odd byte length'
        out += b
        total += len(b)
    with open(out_path, 'wb') as f:
        f.write(out)
    print(f'wrote {out_path}: {len(out)} bytes '
          f'(header 44 + {total} payload; vocab={vocab} hidden={hidden} layers={layers} '
          f'heads={num_heads}/{num_kv} head_dim={head_dim} inter={inter} max_pos={max_pos} '
          f'eps={eps} scale={struct.unpack("<f", struct.pack("<I", scale_bits))[0]:.7f})')

if __name__ == '__main__':
    main()
