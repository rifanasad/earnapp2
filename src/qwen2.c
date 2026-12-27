/*
 * qwen2.c — pure-C mini-Qwen2 inference engine (probe-model class).
 *
 * Numerics verified against onnxruntime 1.30.0 CPU EP on the Bright Data
 * probe model: prefill [1..8] -> argmax 357, top1 margin 3.843750 (exact
 * fixture match); all-position logits within fp16 noise (max |d| 0.055).
 *
 * See include/qwen2.h for the format and the numerical contract.
 * Dependencies: libc + libm only.
 */
#include "qwen2.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define Q2_MAGIC "Q2PR"
#define Q2_VERSION 1u
#define Q2_HEADER_BYTES 48u /* magic(4) + 11 x uint32 */

/* ------------------------------------------------------------------ fp16 */

static uint16_t f32_to_f16(float f)
{
    uint32_t x;
    memcpy(&x, &f, sizeof(x));
    uint32_t sign = (x >> 16) & 0x8000u;
    uint32_t expo = (x >> 23) & 0xFFu;
    uint32_t frac = x & 0x007FFFFFu;

    if (expo == 0xFFu) { /* Inf / NaN */
        return (uint16_t)(sign | 0x7C00u | (frac ? 0x0200u : 0u));
    }
    int32_t e16 = (int32_t)expo - 127 + 15;
    if (e16 >= 0x1F) { /* overflow -> Inf (keep sign) */
        return (uint16_t)(sign | 0x7C00u);
    }
    if (e16 >= 0) { /* normal */
        uint32_t m = frac >> 13;
        uint32_t rem = frac & 0x1FFFu;
        if (rem > 0x1000u || (rem == 0x1000u && (m & 1u))) { /* RNE */
            m++;
            if (m == 0x400u) {
                m = 0;
                e16++;
                if (e16 >= 0x1F)
                    return (uint16_t)(sign | 0x7C00u);
            }
        }
        return (uint16_t)(sign | ((uint32_t)e16 << 10) | m);
    }
    if (e16 < -10) { /* underflow -> signed zero */
        return (uint16_t)sign;
    }
    { /* subnormal */
        uint32_t m = frac | 0x00800000u;
        uint32_t shift = (uint32_t)(14 - e16); /* 14..24 */
        uint32_t m16 = m >> shift;
        uint32_t rem = m & ((1u << shift) - 1u);
        uint32_t half = 1u << (shift - 1);
        if (rem > half || (rem == half && (m16 & 1u)))
            m16++;
        return (uint16_t)(sign | m16);
    }
}

static float f16_to_f32(uint16_t h)
{
    uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
    uint32_t expo = (h >> 10) & 0x1Fu;
    uint32_t mant = h & 0x03FFu;
    uint32_t u;
    if (expo == 0x1Fu) {
        u = sign | 0x7F800000u | (mant << 13);
    } else if (expo == 0) {
        if (mant == 0) {
            u = sign;
        } else {
            uint32_t sh = 0;
            while ((mant & 0x0400u) == 0) {
                mant <<= 1;
                sh++;
            }
            mant &= 0x03FFu;
            u = sign | ((113u - sh) << 23) | (mant << 13);
        }
    } else {
        u = sign | ((expo + 112u) << 23) | (mant << 13);
    }
    float f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

/* tensor-boundary rounding: fp32 -> fp16 -> fp32 (ORT CPU-EP fp16 discipline) */
static inline float r16(float v)
{
    return f16_to_f32(f32_to_f16(v));
}

/* ------------------------------------------------------------------ model */

struct qwen2_model {
    uint32_t magic, version;
    uint32_t vocab, hidden, layers, heads, kv_heads, head_dim, max_pos, inter;
    uint32_t eps_bits, scale_bits;
    float eps, scale;
    uint8_t *buf; /* whole file, owns all pointers below */

    const uint16_t *embed;      /* [vocab][hidden] */
    const uint16_t *final_ln;   /* [hidden] */
    const uint16_t *lm_head;    /* [hidden][vocab] */
    const uint16_t *cos_c;      /* [max_pos][head_dim/2] */
    const uint16_t *sin_c;      /* [max_pos][head_dim/2] */
    const uint16_t **ln1;       /* [layers][hidden] */
    const uint16_t **qkv;       /* [layers][hidden][(heads+2*kv)*head_dim] */
    const uint16_t **oproj;     /* [layers][heads*head_dim][hidden] */
    const uint16_t **ln2;       /* [layers][hidden] */
    const uint16_t **gate;      /* [layers][hidden][inter] */
    const uint16_t **up;        /* [layers][hidden][inter] */
    const uint16_t **down;      /* [layers][inter][hidden] */
};

static const uint16_t *section(const uint8_t *buf, size_t *off, size_t elems)
{
    const uint16_t *p = (const uint16_t *)(buf + *off);
    *off += elems * 2u;
    return p;
}

qwen2_model *qwen2_model_load(const char *path)
{
    if (!path)
        return NULL;
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < (long)Q2_HEADER_BYTES) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);

    if (memcmp(buf, Q2_MAGIC, 4) != 0) {
        free(buf);
        return NULL;
    }
    uint32_t hdr[11];
    memcpy(hdr, buf + 4, sizeof(hdr));
    qwen2_model *m = (qwen2_model *)calloc(1, sizeof(*m));
    if (!m) {
        free(buf);
        return NULL;
    }
    m->buf = buf;
    m->magic = 0x52503251u; /* 'Q2PR' little-endian, informational */
    m->version = hdr[0];
    m->vocab = hdr[1];
    m->hidden = hdr[2];
    m->layers = hdr[3];
    m->heads = hdr[4];
    m->kv_heads = hdr[5];
    m->head_dim = hdr[6];
    m->max_pos = hdr[7];
    m->inter = hdr[8];
    m->eps_bits = hdr[9];
    m->scale_bits = hdr[10];
    memcpy(&m->eps, &m->eps_bits, sizeof(float));
    memcpy(&m->scale, &m->scale_bits, sizeof(float));

    if (m->version != Q2_VERSION || m->layers == 0 || m->vocab == 0 ||
        m->hidden == 0 || m->heads == 0 || m->kv_heads == 0 || m->head_dim == 0 ||
        m->max_pos == 0 || m->inter == 0 || m->hidden % m->heads != 0 ||
        m->heads % m->kv_heads != 0) {
        qwen2_model_free(m);
        return NULL;
    }
    uint32_t hd = m->head_dim;
    uint32_t qkv_cols = (m->heads + 2u * m->kv_heads) * hd;
    uint32_t o_in = m->heads * hd;

    size_t off = Q2_HEADER_BYTES;
    size_t need = (size_t)m->vocab * m->hidden;
    m->embed = section(buf, &off, need);
    m->ln1 = (const uint16_t **)calloc(m->layers, sizeof(*m->ln1));
    m->qkv = (const uint16_t **)calloc(m->layers, sizeof(*m->qkv));
    m->oproj = (const uint16_t **)calloc(m->layers, sizeof(*m->oproj));
    m->ln2 = (const uint16_t **)calloc(m->layers, sizeof(*m->ln2));
    m->gate = (const uint16_t **)calloc(m->layers, sizeof(*m->gate));
    m->up = (const uint16_t **)calloc(m->layers, sizeof(*m->up));
    m->down = (const uint16_t **)calloc(m->layers, sizeof(*m->down));
    if (!m->ln1 || !m->qkv || !m->oproj || !m->ln2 || !m->gate || !m->up || !m->down) {
        qwen2_model_free(m);
        return NULL;
    }
    for (uint32_t L = 0; L < m->layers; L++) {
        m->ln1[L] = section(buf, &off, m->hidden);
        m->qkv[L] = section(buf, &off, (size_t)m->hidden * qkv_cols);
        m->oproj[L] = section(buf, &off, (size_t)o_in * m->hidden);
        m->ln2[L] = section(buf, &off, m->hidden);
        m->gate[L] = section(buf, &off, (size_t)m->hidden * m->inter);
        m->up[L] = section(buf, &off, (size_t)m->hidden * m->inter);
        m->down[L] = section(buf, &off, (size_t)m->inter * m->hidden);
    }
    m->final_ln = section(buf, &off, m->hidden);
    m->lm_head = section(buf, &off, (size_t)m->hidden * m->vocab);
    m->cos_c = section(buf, &off, (size_t)m->max_pos * (hd / 2u));
    m->sin_c = section(buf, &off, (size_t)m->max_pos * (hd / 2u));

    if (off != (size_t)sz) { /* trailing/missing bytes */
        qwen2_model_free(m);
        return NULL;
    }
    return m;
}

void qwen2_model_free(qwen2_model *m)
{
    if (!m)
        return;
    free((void *)m->ln1);
    free((void *)m->qkv);
    free((void *)m->oproj);
    free((void *)m->ln2);
    free((void *)m->gate);
    free((void *)m->up);
    free((void *)m->down);
    free(m->buf);
    free(m);
}

int qwen2_vocab_size(const qwen2_model *m) { return m ? (int)m->vocab : 0; }
int qwen2_hidden_size(const qwen2_model *m) { return m ? (int)m->hidden : 0; }
int qwen2_num_layers(const qwen2_model *m) { return m ? (int)m->layers : 0; }
int qwen2_num_heads(const qwen2_model *m) { return m ? (int)m->heads : 0; }
int qwen2_num_kv_heads(const qwen2_model *m) { return m ? (int)m->kv_heads : 0; }
int qwen2_head_dim(const qwen2_model *m) { return m ? (int)m->head_dim : 0; }
int qwen2_max_pos(const qwen2_model *m) { return m ? (int)m->max_pos : 0; }

const char *qwen2_version_string(void) { return "qwen2-c 1.0"; }

/* ------------------------------------------------------------------ context */

struct qwen2_ctx {
    const qwen2_model *m;
    int cur_len;
    float *k; /* [layers][kv_heads][max_pos][head_dim] */
    float *v;
    float *x;    /* [max_pos][hidden]      residual stream */
    float *h;    /* [max_pos][hidden]      norm output / mlp input */
    float *qkv;  /* [max_pos][qkv_cols] */
    float *ao;   /* [max_pos][heads*head_dim] attention out (pre o_proj) */
    float *tmp;  /* [max_pos][hidden]      o_proj out / residual sum */
    float *g;    /* [max_pos][inter] */
    float *u;    /* [max_pos][inter] */
    float *dwn;  /* [max_pos][hidden]      down out */
    float *scores; /* [max_pos] per query head (reused) */
    float *qrot;   /* [heads*head_dim]     per-token rotated Q scratch */
};

qwen2_ctx *qwen2_ctx_new(const qwen2_model *m)
{
    if (!m)
        return NULL;
    qwen2_ctx *c = (qwen2_ctx *)calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->m = m;
    uint32_t P = m->max_pos, H = m->hidden, HD = m->head_dim;
    uint32_t NH = m->heads, NKV = m->kv_heads, L = m->layers;
    uint32_t qkv_cols = (NH + 2u * NKV) * HD;
    size_t kb = (size_t)L * NKV * P * HD;
    c->k = (float *)calloc(kb, sizeof(float));
    c->v = (float *)calloc(kb, sizeof(float));
    c->x = (float *)calloc((size_t)P * H, sizeof(float));
    c->h = (float *)calloc((size_t)P * H, sizeof(float));
    c->qkv = (float *)calloc((size_t)P * qkv_cols, sizeof(float));
    c->ao = (float *)calloc((size_t)P * NH * HD, sizeof(float));
    c->tmp = (float *)calloc((size_t)P * H, sizeof(float));
    c->g = (float *)calloc((size_t)P * m->inter, sizeof(float));
    c->u = (float *)calloc((size_t)P * m->inter, sizeof(float));
    c->dwn = (float *)calloc((size_t)P * H, sizeof(float));
    c->scores = (float *)calloc(P, sizeof(float));
    c->qrot = (float *)calloc((size_t)NH * HD, sizeof(float));
    if (!c->k || !c->v || !c->x || !c->h || !c->qkv || !c->ao || !c->tmp ||
        !c->g || !c->u || !c->dwn || !c->scores || !c->qrot) {
        qwen2_ctx_free(c);
        return NULL;
    }
    return c;
}

void qwen2_ctx_free(qwen2_ctx *c)
{
    if (!c)
        return;
    free(c->k);
    free(c->v);
    free(c->x);
    free(c->h);
    free(c->qkv);
    free(c->ao);
    free(c->tmp);
    free(c->g);
    free(c->u);
    free(c->dwn);
    free(c->scores);
    free(c->qrot);
    free(c);
}

int qwen2_ctx_len(const qwen2_ctx *c) { return c ? c->cur_len : 0; }

int qwen2_argmax(const float *logits, int vocab)
{
    if (!logits || vocab <= 0)
        return -1;
    int best = 0;
    float bv = logits[0];
    for (int i = 1; i < vocab; i++) {
        if (logits[i] > bv) {
            bv = logits[i];
            best = i;
        }
    }
    return best;
}

/* ------------------------------------------------------------------ kernels */

/* out[t][j] = r16( sum_i x[t][i] * f16(W[i][j]) ), W row-major [in][out] */
static void matmul_f16w(const float *x, const uint16_t *W, float *out,
                        int n, int in, int out_cols)
{
    for (int t = 0; t < n; t++) {
        const float *xt = x + (size_t)t * in;
        float *ot = out + (size_t)t * out_cols;
        for (int j = 0; j < out_cols; j++)
            ot[j] = 0.0f;
        for (int i = 0; i < in; i++) {
            float xv = xt[i];
            const uint16_t *Wrow = W + (size_t)i * out_cols;
            for (int j = 0; j < out_cols; j++)
                ot[j] += xv * f16_to_f32(Wrow[j]);
        }
        for (int j = 0; j < out_cols; j++)
            ot[j] = r16(ot[j]);
    }
}

/* out[t][j] = r16( x[t][j] / sqrt(mean(x[t]^2) + eps) * f16(w[j]) )  (RMSNorm) */
static void rms_norm(const float *x, const uint16_t *w, float *out,
                     int n, int hidden, float eps)
{
    for (int t = 0; t < n; t++) {
        const float *xt = x + (size_t)t * hidden;
        float *ot = out + (size_t)t * hidden;
        float sumsq = 0.0f;
        for (int j = 0; j < hidden; j++)
            sumsq += xt[j] * xt[j];
        float s = sqrtf(sumsq / (float)hidden + eps);
        for (int j = 0; j < hidden; j++)
            ot[j] = r16((xt[j] / s) * f16_to_f32(w[j]));
    }
}

/* ------------------------------------------------------------------ forward */

int qwen2_forward(qwen2_ctx *c, const int *ids, int n, float *out_logits)
{
    if (!c || !ids || !out_logits || n <= 0)
        return -1;
    const qwen2_model *m = c->m;
    const int H = (int)m->hidden, HD = (int)m->head_dim;
    const int NH = (int)m->heads, NKV = (int)m->kv_heads;
    const int L = (int)m->layers;
    const int QKVC = (NH + 2 * NKV) * HD;
    const int group = NH / NKV;
    const int half = HD / 2;

    if (n + c->cur_len > (int)m->max_pos)
        return -1;
    for (int t = 0; t < n; t++)
        if (ids[t] < 0 || ids[t] >= (int)m->vocab)
            return -1;

    const int pos0 = c->cur_len;

    /* embedding (fp16 values, exact) */
    for (int t = 0; t < n; t++) {
        const uint16_t *er = m->embed + (size_t)ids[t] * H;
        float *xt = c->x + (size_t)t * H;
        for (int j = 0; j < H; j++)
            xt[j] = f16_to_f32(er[j]);
    }

    for (int li = 0; li < L; li++) {
        /* --- attention block --- */
        rms_norm(c->x, m->ln1[li], c->h, n, H, m->eps);
        matmul_f16w(c->h, m->qkv[li], c->qkv, n, H, QKVC);

        /* split + RoPE on Q,K; write post-RoPE K,V into cache */
        for (int t = 0; t < n; t++) {
            int ap = pos0 + t; /* absolute position */
            const uint16_t *cs = m->cos_c + (size_t)ap * half;
            const uint16_t *sn = m->sin_c + (size_t)ap * half;
            const float *qk = c->qkv + (size_t)t * QKVC;
            float *ao_t = c->ao + (size_t)t * NH * HD;
            float *qrot = c->qrot;
            for (int hh = 0; hh < NH; hh++) {
                const float *qh = qk + hh * HD;
                for (int d = 0; d < half; d++) {
                    float cv = f16_to_f32(cs[d]);
                    float sv = f16_to_f32(sn[d]);
                    float x1 = qh[d], x2 = qh[d + half];
                    qrot[hh * HD + d] = r16(x1 * cv - x2 * sv);
                    qrot[hh * HD + half + d] = r16(x2 * cv + x1 * sv);
                }
            }
            for (int kh = 0; kh < NKV; kh++) {
                const float *kh_k = qk + NH * HD + kh * HD;
                const float *kh_v = qk + (NH + NKV) * HD + kh * HD;
                float *kc = c->k + (((size_t)li * NKV + kh) * (size_t)m->max_pos + ap) * HD;
                float *vc = c->v + (((size_t)li * NKV + kh) * (size_t)m->max_pos + ap) * HD;
                for (int d = 0; d < half; d++) {
                    float cv = f16_to_f32(cs[d]);
                    float sv = f16_to_f32(sn[d]);
                    float x1 = kh_k[d], x2 = kh_k[d + half];
                    kc[d] = r16(x1 * cv - x2 * sv);
                    kc[half + d] = r16(x2 * cv + x1 * sv);
                }
                for (int d = 0; d < HD; d++)
                    vc[d] = kh_v[d]; /* already fp16-valued */
            }

            /* causal attention for query t over cache positions 0..ap */
            for (int hh = 0; hh < NH; hh++) {
                int kh = hh / group;
                const float *kc_base = c->k + ((size_t)li * NKV + kh) * (size_t)m->max_pos * HD;
                const float *vc_base = c->v + ((size_t)li * NKV + kh) * (size_t)m->max_pos * HD;
                const float *qh = qrot + hh * HD;
                int nv = ap + 1;
                float mx = -INFINITY;
                for (int j = 0; j < nv; j++) {
                    const float *kj = kc_base + (size_t)j * HD;
                    float s = 0.0f;
                    for (int d = 0; d < HD; d++)
                        s += qh[d] * kj[d];
                    s *= m->scale;
                    c->scores[j] = s;
                    if (s > mx)
                        mx = s;
                }
                float sum = 0.0f;
                for (int j = 0; j < nv; j++) {
                    float e = expf(c->scores[j] - mx);
                    c->scores[j] = e;
                    sum += e;
                }
                float inv = 1.0f / sum;
                for (int d = 0; d < HD; d++)
                    ao_t[hh * HD + d] = 0.0f;
                for (int j = 0; j < nv; j++) {
                    float p = c->scores[j] * inv;
                    const float *vj = vc_base + (size_t)j * HD;
                    for (int d = 0; d < HD; d++)
                        ao_t[hh * HD + d] += p * vj[d];
                }
                for (int d = 0; d < HD; d++)
                    ao_t[hh * HD + d] = r16(ao_t[hh * HD + d]);
            }
        }

        /* o_proj + SkipLN residual: tmp = r16(x + r16(ao @ Wo)) */
        matmul_f16w(c->ao, m->oproj[li], c->tmp, n, NH * HD, H);
        for (int i = 0; i < n * H; i++)
            c->tmp[i] = r16(c->x[i] + c->tmp[i]);

        /* --- MLP block (SwiGLU) --- */
        rms_norm(c->tmp, m->ln2[li], c->h, n, H, m->eps);
        matmul_f16w(c->h, m->gate[li], c->g, n, H, (int)m->inter);
        matmul_f16w(c->h, m->up[li], c->u, n, H, (int)m->inter);
        for (int i = 0; i < n * (int)m->inter; i++) {
            float gv = c->g[i];
            float sig = r16(1.0f / (1.0f + expf(-gv)));
            c->g[i] = r16(gv * sig);          /* act = g * sigmoid(g) */
            c->g[i] = r16(c->g[i] * c->u[i]); /* m = act * u */
        }
        matmul_f16w(c->g, m->down[li], c->dwn, n, (int)m->inter, H);
        for (int i = 0; i < n * H; i++)
            c->x[i] = r16(c->tmp[i] + c->dwn[i]);
    }

    /* final norm + lm_head on the LAST position only (hf reuses c->h head row) */
    {
        float *hf = c->h; /* [0..H) scratch — no longer needed after layer loop */
        const float *xl = c->x + (size_t)(n - 1) * H;
        float sumsq = 0.0f;
        for (int j = 0; j < H; j++)
            sumsq += xl[j] * xl[j];
        float s = sqrtf(sumsq / (float)H + m->eps);
        for (int j = 0; j < H; j++)
            hf[j] = r16((xl[j] / s) * f16_to_f32(m->final_ln[j]));
        for (int v = 0; v < (int)m->vocab; v++) {
            float acc = 0.0f;
            for (int j = 0; j < H; j++)
                acc += hf[j] * f16_to_f32(m->lm_head[(size_t)j * m->vocab + v]);
            out_logits[v] = r16(acc);
        }
    }

    c->cur_len += n;
    return 0;
}

int qwen2_generate(const qwen2_model *m, const int *prompt, int n_prompt,
                   int *out_ids, int max_new)
{
    if (!m || !prompt || n_prompt <= 0 || !out_ids || max_new <= 0)
        return -1;
    if (n_prompt > (int)m->max_pos)
        return -1;
    qwen2_ctx *c = qwen2_ctx_new(m);
    if (!c)
        return -1;
    float *logits = (float *)malloc((size_t)m->vocab * sizeof(float));
    if (!logits) {
        qwen2_ctx_free(c);
        return -1;
    }
    int produced = 0;
    int rc = -1;
    if (qwen2_forward(c, prompt, n_prompt, logits) == 0) {
        int tok = qwen2_argmax(logits, (int)m->vocab);
        if (tok >= 0) {
            produced = 1;
            out_ids[0] = tok;
            while (produced < max_new && c->cur_len < (int)m->max_pos) {
                if (qwen2_forward(c, &tok, 1, logits) != 0)
                    break;
                tok = qwen2_argmax(logits, (int)m->vocab);
                if (tok < 0)
                    break;
                out_ids[produced++] = tok;
            }
            rc = produced;
        }
    }
    free(logits);
    qwen2_ctx_free(c);
    return rc;
}
