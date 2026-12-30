#!/usr/bin/env python3
"""
gen_bert_bin.py — convert a DistilBERT/BERT-class safetensors checkpoint into the
flat binary format consumed by src/bert.c (pure-C engine).

Usage:
    python3 scripts/gen_bert_bin.py model.safetensors config.json out.bin

Weights come from HuggingFace *safetensors* (descriptive names like
`...attention.q_lin.weight`), NOT the ONNX export (whose big matmul weights carry
generic `onnx::MatMul_N` names that would require graph-connectivity tracing).
The ONNX file is kept only as the runtime oracle (onnxruntime) for verification.

Flat layout (all little-endian):
    header (48 bytes):
        magic 'BERT' | u32 version=1 | u32 vocab | u32 hidden | u32 layers |
        u32 heads | u32 head_dim | u32 ffn | u32 max_pos | u32 num_labels |
        u32 eps_bits (fp32 bits of layer_norm_eps) | u32 reserved=0
    sections (fp32, contiguous, row-major; Linear weights stored [out,in]):
        word_emb[vocab*hidden]
        pos_emb[max_pos*hidden]
        emb_ln_w[hidden] emb_ln_b[hidden]
        per layer L:
            q_w[hidden*hidden] q_b[hidden]
            k_w[hidden*hidden] k_b[hidden]
            v_w[hidden*hidden] v_b[hidden]
            out_w[hidden*hidden] out_b[hidden]
            sa_ln_w[hidden] sa_ln_b[hidden]
            ol_ln_w[hidden] ol_ln_b[hidden]
            lin1_w[ffn*hidden] lin1_b[ffn]
            lin2_w[hidden*ffn] lin2_b[hidden]
        pre_cls_w[hidden*hidden] pre_cls_b[hidden]
        clf_w[num_labels*hidden] clf_b[num_labels]

Source models (public, HuggingFace):
    distilbert-base-uncased-finetuned-sst-2-english   (SST-2 text classification, 2 labels)
    sentence-transformers/all-MiniLM-L6-v2            (embeddings; pooling head — see bert.c)
"""
import json
import struct
import sys


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(2)
    st_path, cfg_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

    with open(st_path, 'rb') as f:
        blob = f.read()
    n = struct.unpack_from('<Q', blob, 0)[0]
    hdr = json.loads(blob[8:8 + n].decode('utf-8'))
    data_start = 8 + n
    tensors = {k: v for k, v in hdr.items() if k != '__metadata__'}

    def raw(name):
        t = tensors[name]
        a, b = t['data_offsets']
        return blob[data_start + a: data_start + b]

    def shape(name):
        return tensors[name]['shape']

    with open(cfg_path) as f:
        cfg = json.load(f)
    heads = int(cfg.get('n_heads', 12))
    eps = float(cfg.get('layer_norm_eps', 1e-12))

    E = 'distilbert.embeddings'
    P = 'distilbert.transformer.layer.{}'
    vocab, hidden = shape(f'{E}.word_embeddings.weight')
    max_pos = shape(f'{E}.position_embeddings.weight')[0]
    ffn = shape(f'{P.format(0)}.ffn.lin1.weight')[0]
    num_labels = shape('classifier.weight')[0]
    layers = 0
    while f'{P.format(layers)}.attention.q_lin.weight' in tensors:
        layers += 1
    assert hidden % heads == 0, 'hidden not divisible by heads'
    head_dim = hidden // heads

    order = [
        (f'{E}.word_embeddings.weight', [vocab, hidden]),
        (f'{E}.position_embeddings.weight', [max_pos, hidden]),
        (f'{E}.LayerNorm.weight', [hidden]),
        (f'{E}.LayerNorm.bias', [hidden]),
    ]
    for L in range(layers):
        p = P.format(L)
        order += [
            (f'{p}.attention.q_lin.weight', [hidden, hidden]),
            (f'{p}.attention.q_lin.bias', [hidden]),
            (f'{p}.attention.k_lin.weight', [hidden, hidden]),
            (f'{p}.attention.k_lin.bias', [hidden]),
            (f'{p}.attention.v_lin.weight', [hidden, hidden]),
            (f'{p}.attention.v_lin.bias', [hidden]),
            (f'{p}.attention.out_lin.weight', [hidden, hidden]),
            (f'{p}.attention.out_lin.bias', [hidden]),
            (f'{p}.sa_layer_norm.weight', [hidden]),
            (f'{p}.sa_layer_norm.bias', [hidden]),
            (f'{p}.output_layer_norm.weight', [hidden]),
            (f'{p}.output_layer_norm.bias', [hidden]),
            (f'{p}.ffn.lin1.weight', [ffn, hidden]),
            (f'{p}.ffn.lin1.bias', [ffn]),
            (f'{p}.ffn.lin2.weight', [hidden, ffn]),
            (f'{p}.ffn.lin2.bias', [hidden]),
        ]
    order += [
        ('pre_classifier.weight', [hidden, hidden]),
        ('pre_classifier.bias', [hidden]),
        ('classifier.weight', [num_labels, hidden]),
        ('classifier.bias', [num_labels]),
    ]

    out = bytearray()
    out += b'BERT'
    eps_bits = struct.unpack('<I', struct.pack('<f', eps))[0]
    out += struct.pack('<11I', 1, vocab, hidden, layers, heads, head_dim, ffn,
                       max_pos, num_labels, eps_bits, 0)
    total = 0
    for name, shp in order:
        b = raw(name)
        got = shape(name)
        assert got == shp, f'{name}: shape {got} != {shp}'
        exp = 1
        for d in shp:
            exp *= d
        assert len(b) == 4 * exp, f'{name}: {len(b)} bytes != {4 * exp} (fp32)'
        out += b
        total += len(b)

    with open(out_path, 'wb') as f:
        f.write(out)
    print(f'wrote {out_path}: {len(out)} bytes (header 48 + {total} payload; '
          f'vocab={vocab} hidden={hidden} layers={layers} heads={heads} '
          f'head_dim={head_dim} ffn={ffn} max_pos={max_pos} labels={num_labels} '
          f'eps={eps})')


if __name__ == '__main__':
    main()