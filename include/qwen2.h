/*
 * qwen2.h — pure-C mini-Qwen2 inference engine (probe-model class).
 *
 * Part of earnapp2: the lightweight custom inference path for DCMP-style compute
 * tasks. No external dependencies (libc + libm only). Model weights are loaded
 * from a flat Q2PR binary produced by scripts/gen_qwen2_probe_bin.py from the
 * official ONNX export (external-data fp16 weights preserved byte-for-byte).
 *
 * Numerics (verified bit-for-bit against onnxruntime 1.30.0 CPU EP on the
 * Bright Data probe model, golden: prompt [1..8] -> argmax 357, margin 3.84375):
 *   - weights stored fp16; internal math fp32; every tensor output rounded to
 *     fp16 (ORT CPU-EP fp16-model discipline)
 *   - SimplifiedLayerNormalization == RMSNorm: x / sqrt(mean(x^2) + eps) * gamma
 *     (NO mean subtraction — Qwen2 architecture)
 *   - SkipSimplifiedLayerNormalization: Y = RMSNorm(X + skip) * gamma,
 *     residual out = X + skip
 *   - packed QKV per token: [Q(nh*hd) | K(nkv*hd) | V(nkv*hd)], row-major
 *   - RoPE non-interleaved (NeoX rotate-half), cos/sin cache [max_pos, hd/2],
 *     applied to Q and K at absolute positions
 *   - GQA: q head h -> kv head h / (nh/nkv)
 *   - causal attention: query t attends keys 0..t (softmax over visible keys)
 *   - SwiGLU: act = g*sigmoid(g); m = act*u; down
 *   - greedy decode (argmax, ties -> lowest index)
 */
#ifndef QWEN2_H
#define QWEN2_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct qwen2_model qwen2_model;
typedef struct qwen2_ctx qwen2_ctx;

/* Load a Q2PR model file. Returns NULL on any error (bad magic, truncation,
 * inconsistent sizes). The file is read fully into memory and owned by the model. */
qwen2_model *qwen2_model_load(const char *path);
void qwen2_model_free(qwen2_model *m);

/* Model geometry (0 if m == NULL). */
int qwen2_vocab_size(const qwen2_model *m);
int qwen2_hidden_size(const qwen2_model *m);
int qwen2_num_layers(const qwen2_model *m);
int qwen2_num_heads(const qwen2_model *m);
int qwen2_num_kv_heads(const qwen2_model *m);
int qwen2_head_dim(const qwen2_model *m);
int qwen2_max_pos(const qwen2_model *m);

/* Generation context with KV cache sized for the model's max_pos.
 * Returns NULL on allocation failure. */
qwen2_ctx *qwen2_ctx_new(const qwen2_model *m);
void qwen2_ctx_free(qwen2_ctx *c);

/* Tokens currently resident in the KV cache. */
int qwen2_ctx_len(const qwen2_ctx *c);

/* Forward n tokens starting at the current cache position; appends their K/V
 * to the cache; writes the logits of the LAST position to out_logits
 * (float[qwen2_vocab_size], fp16-valued). ids must be in [0, vocab),
 * n >= 1, n + ctx_len <= max_pos. Returns 0 on success, -1 on error. */
int qwen2_forward(qwen2_ctx *c, const int *ids, int n, float *out_logits);

/* Index of the largest logit; ties resolve to the lowest index.
 * Returns -1 for NULL/empty input. */
int qwen2_argmax(const float *logits, int vocab);

/* Convenience: prefill `prompt` (n_prompt >= 1 tokens), then greedily generate
 * up to max_new tokens, stopping early at max_pos. Generated tokens (first one
 * = argmax after the prompt) are written to out_ids (capacity >= max_new).
 * Returns the number of tokens written, or -1 on error. */
int qwen2_generate(const qwen2_model *m, const int *prompt, int n_prompt,
                   int *out_ids, int max_new);

/* "qwen2-c 1.0" */
const char *qwen2_version_string(void);

#ifdef __cplusplus
}
#endif

#endif /* QWEN2_H */
