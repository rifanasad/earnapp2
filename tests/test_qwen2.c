/*
 * test_qwen2.c — golden tests for the pure-C mini-Qwen2 engine.
 *
 * Golden contract (Bright Data DCMP probe fixture, verified against
 * onnxruntime 1.30.0 CPU EP):
 *   prompt_ids [1,2,3,4,5,6,7,8] -> argmax 357, top1 margin 3.84375
 *   top-5 at final position: 357 (41.75), 145 (37.906), 390, 441, 352
 *   argmax == 357 at EVERY position 0..7 (oracle-verified)
 *
 * Run from repo root:  ./tests/run_qwen2_tests [tests/data/qwen2_probe.bin]
 */
#include "qwen2.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
static int g_pass = 0;

#define CHECK(cond, ...)                                                        \
    do {                                                                        \
        if (cond) {                                                             \
            g_pass++;                                                           \
            printf("  ok  : ");                                                 \
            printf(__VA_ARGS__);                                                \
            printf("\n");                                                       \
        } else {                                                                \
            g_fail++;                                                           \
            printf("  FAIL: ");                                                 \
            printf(__VA_ARGS__);                                                \
            printf("   (%s:%d)\n", __FILE__, __LINE__);                         \
        }                                                                       \
    } while (0)

static void test_load_bad(qwen2_model *good)
{
    (void)good;
    CHECK(qwen2_model_load("/nonexistent/path.bin") == NULL, "missing file -> NULL");

    /* truncated / garbage file */
    const char *tmp = "/tmp/qwen2_test_garbage.bin";
    FILE *f = fopen(tmp, "wb");
    if (f) {
        fwrite("XXXX", 1, 4, f);
        fclose(f);
    }
    CHECK(qwen2_model_load(tmp) == NULL, "bad magic -> NULL");
    remove(tmp);

    f = fopen(tmp, "wb");
    if (f) {
        /* valid magic + header, truncated payload */
        unsigned char hdr[48];
        memcpy(hdr, "Q2PR", 4);
        memset(hdr + 4, 0, 44);
        hdr[4 + 4] = 1; /* version at offset 8..11: set version=1 */
        /* build proper tiny header: version=1, vocab=8, hidden=4, layers=1,
         * heads=2, kv=1, hd=2, max_pos=4, inter=4, eps/scale bits */
        unsigned int v = 1;      memcpy(hdr + 4, &v, 4);
        v = 8;                   memcpy(hdr + 8, &v, 4);
        v = 4;                   memcpy(hdr + 12, &v, 4);
        v = 1;                   memcpy(hdr + 16, &v, 4);
        v = 2;                   memcpy(hdr + 20, &v, 4);
        v = 1;                   memcpy(hdr + 24, &v, 4);
        v = 2;                   memcpy(hdr + 28, &v, 4);
        v = 4;                   memcpy(hdr + 32, &v, 4);
        v = 4;                   memcpy(hdr + 36, &v, 4);
        float eps = 1e-7f;       memcpy(hdr + 40, &eps, 4);
        float sc = 0.7071f;      memcpy(hdr + 44, &sc, 4);
        fwrite(hdr, 1, 48, f); /* no payload -> size mismatch */
        fclose(f);
    }
    CHECK(qwen2_model_load(tmp) == NULL, "size mismatch -> NULL");
    remove(tmp);
}

static void test_golden(qwen2_model *m)
{
    const int vocab = qwen2_vocab_size(m);
    CHECK(vocab == 512, "vocab == 512 (got %d)", vocab);
    CHECK(qwen2_max_pos(m) == 64, "max_pos == 64");
    CHECK(qwen2_num_heads(m) == 4 && qwen2_num_kv_heads(m) == 2,
          "GQA geometry 4/2");
    CHECK(qwen2_head_dim(m) == 32 && qwen2_hidden_size(m) == 128,
          "head_dim 32, hidden 128");

    qwen2_ctx *c = qwen2_ctx_new(m);
    CHECK(c != NULL, "ctx alloc");
    if (!c)
        return;

    const int prompt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    float *logits = malloc((size_t)vocab * sizeof(float));
    CHECK(logits != NULL, "logits alloc");
    if (!logits) {
        qwen2_ctx_free(c);
        return;
    }

    CHECK(qwen2_forward(c, prompt, 8, logits) == 0, "prefill [1..8] rc==0");
    CHECK(qwen2_ctx_len(c) == 8, "ctx len == 8");

    int am = qwen2_argmax(logits, vocab);
    CHECK(am == 357, "GOLDEN argmax == 357 (got %d)", am);

    /* margin + top-5 */
    float topv[5];
    int topi[5];
    for (int k = 0; k < 5; k++) {
        topv[k] = -INFINITY;
        topi[k] = -1;
    }
    for (int i = 0; i < vocab; i++) {
        if (logits[i] > topv[4] || topi[4] < 0) {
            /* insert into sorted top-5 */
            int pos = 4;
            while (pos > 0 && topv[pos - 1] < logits[i]) {
                topv[pos] = topv[pos - 1];
                topi[pos] = topi[pos - 1];
                pos--;
            }
            topv[pos] = logits[i];
            topi[pos] = i;
        }
    }
    float margin = topv[0] - topv[1];
    CHECK(fabsf(margin - 3.84375f) < 0.02f,
          "GOLDEN margin == 3.84375 (got %.6f)", margin);
    CHECK(fabsf(topv[0] - 41.75f) < 0.08f,
          "GOLDEN logit[357] ~= 41.75 (got %.4f)", topv[0]);
    int exp_top5[5] = {357, 145, 390, 441, 352};
    int top5_ok = 1;
    for (int k = 0; k < 5; k++)
        if (topi[k] != exp_top5[k])
            top5_ok = 0;
    CHECK(top5_ok, "GOLDEN top-5 == {357,145,390,441,352} (got {%d,%d,%d,%d,%d})",
          topi[0], topi[1], topi[2], topi[3], topi[4]);

    /* determinism: second run identical */
    float *logits2 = malloc((size_t)vocab * sizeof(float));
    qwen2_ctx *c2 = qwen2_ctx_new(m);
    qwen2_forward(c2, prompt, 8, logits2);
    int same = 1;
    for (int i = 0; i < vocab; i++)
        if (logits[i] != logits2[i])
            same = 0;
    CHECK(same, "determinism: repeat prefill bit-identical");
    free(logits2);
    qwen2_ctx_free(c2);

    /* incremental decode must equal batch prefill at final position */
    qwen2_ctx *c3 = qwen2_ctx_new(m);
    float *step = (float *)malloc((size_t)vocab * sizeof(float));
    int inc_ok = (step != NULL);
    for (int t = 0; inc_ok && t < 8; t++) {
        int id = prompt[t];
        if (qwen2_forward(c3, &id, 1, step) != 0) {
            inc_ok = 0;
            break;
        }
    }
    if (inc_ok) {
        float maxd = 0.0f;
        for (int i = 0; i < vocab; i++) {
            float d = fabsf(step[i] - logits[i]);
            if (d > maxd)
                maxd = d;
        }
        CHECK(maxd < 0.01f,
              "incremental decode == batch prefill (max|d| %.6f)", maxd);
    } else {
        CHECK(0, "incremental decode forward failed");
    }
    free(step);
    qwen2_ctx_free(c3);

    /* over-length guard: 64 fits exactly; one more must be rejected */
    {
        int ids2[65];
        for (int i = 0; i < 65; i++)
            ids2[i] = 1;
        qwen2_ctx *c4 = qwen2_ctx_new(m);
        CHECK(qwen2_forward(c4, ids2, 64, logits) == 0,
              "n == max_pos on fresh ctx accepted");
        CHECK(qwen2_forward(c4, ids2 + 64, 1, logits) == -1,
              "n + ctx_len > max_pos rejected");
        qwen2_ctx_free(c4);
    }
    /* bad id guard */
    {
        int bad[1] = {9999};
        CHECK(qwen2_forward(c, bad, 1, logits) == -1, "out-of-range id rejected");
        int neg[1] = {-1};
        CHECK(qwen2_forward(c, neg, 1, logits) == -1, "negative id rejected");
    }

    free(logits);
    qwen2_ctx_free(c);
}

static void test_generate(qwen2_model *m)
{
    const int prompt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    int out1[8], out2[8];
    memset(out1, 0, sizeof(out1));
    memset(out2, 0, sizeof(out2));
    int n1 = qwen2_generate(m, prompt, 8, out1, 6);
    int n2 = qwen2_generate(m, prompt, 8, out2, 6);
    CHECK(n1 == 6 && n2 == 6, "generate produced 6 tokens (%d,%d)", n1, n2);
    if (n1 == 6) {
        CHECK(out1[0] == 357, "generate first token == 357 (got %d)", out1[0]);
        int same = 1;
        for (int i = 0; i < 6; i++)
            if (out1[i] != out2[i])
                same = 0;
        CHECK(same, "generate deterministic: {%d,%d,%d,%d,%d,%d}",
              out1[0], out1[1], out1[2], out1[3], out1[4], out1[5]);
        int range_ok = 1;
        for (int i = 0; i < 6; i++)
            if (out1[i] < 0 || out1[i] >= qwen2_vocab_size(m))
                range_ok = 0;
        CHECK(range_ok, "all tokens in vocab range");
    }
    /* prompt longer than max_pos -> error */
    {
        int big[65];
        memset(big, 1, sizeof(big));
        CHECK(qwen2_generate(m, big, 65, out1, 1) == -1,
              "prompt > max_pos rejected");
    }
}

int main(int argc, char **argv)
{
    const char *path = (argc > 1) ? argv[1] : "tests/data/qwen2_probe.bin";
    printf("qwen2 golden tests — model: %s\n", path);
    printf("%s\n\n", qwen2_version_string());

    qwen2_model *m = qwen2_model_load(path);
    if (!m) {
        printf("FATAL: cannot load %s (run scripts/gen_qwen2_probe_bin.py first)\n",
               path);
        return 2;
    }

    test_load_bad(m);
    test_golden(m);
    test_generate(m);
    qwen2_model_free(m);

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
