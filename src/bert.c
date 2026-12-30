/*
 * bert.c — pure-C DistilBERT/BERT-class encoder + sequence-classification head.
 *
 * Reads the flat binary produced by scripts/gen_bert_bin.py (magic 'BERT'):
 * fp32 weights, Linear row-major [out,in], fp32 compute. The encoder is a
 * standard BERT-style stack: word+position embeddings -> LayerNorm -> L x
 * (bidirectional masked self-attention + pre-norm FFN with exact GELU) ->
 * final hidden states. The classification head (per the SST-2 ONNX export,
 * which has NO Tanh node) is CLS -> pre_classifier (Linear) -> classifier.
 *
 * Verified against onnxruntime CPUExecutionProvider on
 * distilbert-base-uncased-finetuned-sst-2-english (see tests/test_bert.c).
 *
 * DCMP "Lightweight tier" compute engine: text classification / embeddings on
 * CPU peer devices, with no external inference runtime.
 */
#define _GNU_SOURCE
#include "bert.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* ------------------------------------------------------------------ helpers */

static void berr(char *err, size_t n, const char *fmt, ...)
{
    if (!err || n == 0)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* Standard LayerNorm (mean + variance), then affine scale/shift. */
static void layernorm(float *x, const float *w, const float *b, int n, float eps)
{
    float mean = 0.0f;
    for (int i = 0; i < n; i++)
        mean += x[i];
    mean /= (float)n;
    float var = 0.0f;
    for (int i = 0; i < n; i++) {
        float d = x[i] - mean;
        var += d * d;
    }
    var /= (float)n;
    float inv = 1.0f / sqrtf(var + eps);
    for (int i = 0; i < n; i++)
        x[i] = (x[i] - mean) * inv * w[i] + b[i];
}

/* Exact GELU (erf-based), matching the ONNX ffn/activation/{Erf,...} subgraph. */
static float gelu(float x)
{
    /* 0.5 * x * (1 + erf(x / sqrt(2))) */
    return 0.5f * x * (1.0f + erff(x * 0.70710678118654752440f));
}

/* Linear: out[o] = bias[o] + sum_i in[i] * W[o*in_dim + i],  W row-major [out,in]. */
static void linear(const float *W, const float *bias, const float *in,
                   float *out, int out_dim, int in_dim)
{
    for (int o = 0; o < out_dim; o++) {
        const float *wr = W + (size_t)o * in_dim;
        float s = bias ? bias[o] : 0.0f;
        for (int i = 0; i < in_dim; i++)
            s += in[i] * wr[i];
        out[o] = s;
    }
}

/* ------------------------------------------------------------------- loader */

bert_model_t *bert_load(const char *path, char *err, size_t errlen)
{
    if (err && errlen)
        err[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        berr(err, errlen, "open %s: %s", path, strerror(errno));
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        berr(err, errlen, "fstat %s: %s", path, strerror(errno));
        close(fd);
        return NULL;
    }
    void *map = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        berr(err, errlen, "mmap %s: %s", path, strerror(errno));
        return NULL;
    }
    bert_model_t *m = calloc(1, sizeof(*m));
    if (!m) {
        munmap(map, st.st_size);
        berr(err, errlen, "oom");
        return NULL;
    }
    m->map = map;
    m->map_len = (size_t)st.st_size;

    const unsigned char *h = (const unsigned char *)map;
    if (st.st_size < 48 || memcmp(map, "BERT", 4) != 0) {
        berr(err, errlen, "bad magic (expected 'BERT')");
        goto fail;
    }
    uint32_t ver = rd32(h + 4);
    if (ver != 1) {
        berr(err, errlen, "unsupported version %u", ver);
        goto fail;
    }
    m->vocab      = (int)rd32(h + 8);
    m->hidden     = (int)rd32(h + 12);
    m->n_layers   = (int)rd32(h + 16);
    m->heads      = (int)rd32(h + 20);
    m->head_dim   = (int)rd32(h + 24);
    m->ffn        = (int)rd32(h + 28);
    m->max_pos    = (int)rd32(h + 32);
    m->num_labels = (int)rd32(h + 36);
    uint32_t eps_bits = rd32(h + 40);
    memcpy(&m->eps, &eps_bits, 4);
    if (m->n_layers <= 0 || m->n_layers > BERT_MAX_LAYERS || m->heads <= 0 ||
        m->hidden <= 0 || m->head_dim * m->heads != m->hidden) {
        berr(err, errlen, "bad config (layers=%d heads=%d hidden=%d hd=%d)",
             m->n_layers, m->heads, m->hidden, m->head_dim);
        goto fail;
    }

    /* Walk sections in exactly the order emitted by gen_bert_bin.py. */
    size_t off = 48;
#define TAKE(field, cnt)                                                        \
    do {                                                                        \
        m->field = (const float *)((const char *)map + off);                     \
        off += (size_t)(cnt) * sizeof(float);                                   \
    } while (0)
#define TAKEL(field, cnt)                                                       \
    do {                                                                        \
        ly->field = (const float *)((const char *)map + off);                    \
        off += (size_t)(cnt) * sizeof(float);                                   \
    } while (0)
    TAKE(word_emb, (size_t)m->vocab * m->hidden);
    TAKE(pos_emb, (size_t)m->max_pos * m->hidden);
    TAKE(emb_ln_w, m->hidden);
    TAKE(emb_ln_b, m->hidden);
    for (int l = 0; l < m->n_layers; l++) {
        bert_layer_t *ly = &m->layers[l];
        TAKEL(q_w, (size_t)m->hidden * m->hidden);
        TAKEL(q_b, m->hidden);
        TAKEL(k_w, (size_t)m->hidden * m->hidden);
        TAKEL(k_b, m->hidden);
        TAKEL(v_w, (size_t)m->hidden * m->hidden);
        TAKEL(v_b, m->hidden);
        TAKEL(out_w, (size_t)m->hidden * m->hidden);
        TAKEL(out_b, m->hidden);
        TAKEL(sa_ln_w, m->hidden);
        TAKEL(sa_ln_b, m->hidden);
        TAKEL(ol_ln_w, m->hidden);
        TAKEL(ol_ln_b, m->hidden);
        TAKEL(lin1_w, (size_t)m->ffn * m->hidden);
        TAKEL(lin1_b, m->ffn);
        TAKEL(lin2_w, (size_t)m->hidden * m->ffn);
        TAKEL(lin2_b, m->hidden);
    }
    TAKE(pre_cls_w, (size_t)m->hidden * m->hidden);
    TAKE(pre_cls_b, m->hidden);
    TAKE(clf_w, (size_t)m->num_labels * m->hidden);
    TAKE(clf_b, m->num_labels);
#undef TAKE
#undef TAKEL
    if (off != (size_t)st.st_size) {
        berr(err, errlen, "section size mismatch: walked %zu, file %lld",
             off, (long long)st.st_size);
        goto fail;
    }

    /* Workspace (sized for max_pos). */
    size_t M = (size_t)m->max_pos;
    m->wx  = calloc(M * m->hidden, sizeof(float));
    m->wq  = calloc(M * m->hidden, sizeof(float));
    m->wk  = calloc(M * m->hidden, sizeof(float));
    m->wv  = calloc(M * m->hidden, sizeof(float));
    m->wao = calloc(M * m->hidden, sizeof(float));
    m->wsc = calloc(M * M, sizeof(float));
    m->wot = calloc(m->hidden, sizeof(float));
    m->wot2 = calloc(m->hidden, sizeof(float));
    m->wff = calloc(m->ffn, sizeof(float));
    m->wav = calloc(m->head_dim, sizeof(float));
    if (!m->wx || !m->wq || !m->wk || !m->wv || !m->wao || !m->wsc ||
        !m->wot || !m->wot2 || !m->wff || !m->wav) {
        berr(err, errlen, "workspace oom");
        goto fail;
    }
    m->loaded = 1;
    return m;

fail:
    bert_free(m);
    return NULL;
}

void bert_free(bert_model_t *m)
{
    if (!m)
        return;
    free(m->wx);
    free(m->wq);
    free(m->wk);
    free(m->wv);
    free(m->wao);
    free(m->wsc);
    free(m->wot);
    free(m->wot2);
    free(m->wff);
    free(m->wav);
    if (m->map && m->map != MAP_FAILED)
        munmap(m->map, m->map_len);
    free(m);
}

/* ----------------------------------------------------------------- encoder */

int bert_forward(bert_model_t *m, const int64_t *ids, const int64_t *mask,
                 int seq, float *hidden)
{
    if (!m || !m->loaded || !ids || !hidden)
        return -1;
    if (seq <= 0 || seq > m->max_pos)
        return -2;
    const int H = m->hidden, hd = m->head_dim, nh = m->heads,
              F = m->ffn, L = m->n_layers;
    float *x = m->wx, *q = m->wq, *k = m->wk, *v = m->wv, *ao = m->wao,
          *sc = m->wsc, *ot = m->wot, *ot2 = m->wot2, *ff = m->wff,
          *av = m->wav;
    const float scale = 1.0f / sqrtf((float)hd);

    /* 1. embeddings (word + position) then LayerNorm. */
    for (int t = 0; t < seq; t++) {
        int64_t id = ids[t];
        if (id < 0 || id >= m->vocab)
            return -3;
        const float *we = m->word_emb + (size_t)id * H;
        const float *pe = m->pos_emb + (size_t)t * H;
        float *xt = x + (size_t)t * H;
        for (int d = 0; d < H; d++)
            xt[d] = we[d] + pe[d];
        layernorm(xt, m->emb_ln_w, m->emb_ln_b, H, m->eps);
    }

    /* 2. transformer layers. */
    for (int l = 0; l < L; l++) {
        const bert_layer_t *ly = &m->layers[l];
        /* q/k/v projections for every token. */
        for (int t = 0; t < seq; t++) {
            const float *xt = x + (size_t)t * H;
            linear(ly->q_w, ly->q_b, xt, q + (size_t)t * H, H, H);
            linear(ly->k_w, ly->k_b, xt, k + (size_t)t * H, H, H);
            linear(ly->v_w, ly->v_b, xt, v + (size_t)t * H, H, H);
        }
        /* bidirectional masked self-attention, per head. */
        for (int h = 0; h < nh; h++) {
            const int hoff = h * hd;
            for (int t1 = 0; t1 < seq; t1++) {
                const float *q1 = q + (size_t)t1 * H + hoff;
                float *row = sc + (size_t)t1 * seq;
                float mx = -INFINITY;
                for (int t2 = 0; t2 < seq; t2++) {
                    if (mask && !mask[t2]) {
                        row[t2] = -INFINITY;
                        continue;
                    }
                    const float *k2 = k + (size_t)t2 * H + hoff;
                    float s = 0.0f;
                    for (int d = 0; d < hd; d++)
                        s += q1[d] * k2[d];
                    s *= scale;
                    row[t2] = s;
                    if (s > mx)
                        mx = s;
                }
                float sum = 0.0f;
                for (int t2 = 0; t2 < seq; t2++) {
                    float e = expf(row[t2] - mx);
                    row[t2] = e;
                    sum += e;
                }
                float inv = 1.0f / sum;
                for (int d = 0; d < hd; d++)
                    av[d] = 0.0f;
                for (int t2 = 0; t2 < seq; t2++) {
                    float w = row[t2] * inv;
                    const float *v2 = v + (size_t)t2 * H + hoff;
                    for (int d = 0; d < hd; d++)
                        av[d] += w * v2[d];
                }
                float *ao_t = ao + (size_t)t1 * H + hoff;
                for (int d = 0; d < hd; d++)
                    ao_t[d] = av[d];
            }
        }
        /* out projection + residual + self-attention LayerNorm. */
        for (int t = 0; t < seq; t++) {
            linear(ly->out_w, ly->out_b, ao + (size_t)t * H, ot, H, H);
            float *xt = x + (size_t)t * H;
            for (int d = 0; d < H; d++)
                xt[d] += ot[d];
            layernorm(xt, ly->sa_ln_w, ly->sa_ln_b, H, m->eps);
        }
        /* pre-norm FFN: lin1 -> GELU -> lin2, residual + LayerNorm. */
        for (int t = 0; t < seq; t++) {
            float *xt = x + (size_t)t * H;
            linear(ly->lin1_w, ly->lin1_b, xt, ff, F, H);
            for (int o = 0; o < F; o++)
                ff[o] = gelu(ff[o]);
            linear(ly->lin2_w, ly->lin2_b, ff, ot2, H, F);
            for (int d = 0; d < H; d++)
                xt[d] += ot2[d];
            layernorm(xt, ly->ol_ln_w, ly->ol_ln_b, H, m->eps);
        }
    }

    if (hidden != x)
        memcpy(hidden, x, (size_t)seq * H * sizeof(float));
    return 0;
}

/* -------------------------------------------------------------------- head */

int bert_classify(bert_model_t *m, const int64_t *ids, const int64_t *mask,
                  int seq, float *logits)
{
    if (!m || !m->loaded || !logits)
        return -1;
    int rc = bert_forward(m, ids, mask, seq, m->wx); /* reuse wx as hidden out */
    if (rc != 0)
        return rc;
    const int H = m->hidden;
    /* CLS token (position 0) -> pre_classifier -> ReLU -> classifier
     * (per ONNX graph: /Gather -> /pre_classifier/Gemm -> Relu -> /classifier/Gemm). */
    linear(m->pre_cls_w, m->pre_cls_b, m->wx, m->wot, H, H);
    for (int d = 0; d < H; d++)
        if (m->wot[d] < 0.0f)
            m->wot[d] = 0.0f;
    linear(m->clf_w, m->clf_b, m->wot, logits, m->num_labels, H);
    return 0;
}

int bert_argmax(const float *logits, int n)
{
    if (!logits || n <= 0)
        return -1;
    int best = 0;
    for (int i = 1; i < n; i++)
        if (logits[i] > logits[best])
            best = i;
    return best;
}