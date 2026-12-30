#ifndef EAPP_BERT_H
#define EAPP_BERT_H
/*
 * bert.h — pure-C DistilBERT/BERT-class encoder + classification head.
 *
 * Reads the flat binary produced by scripts/gen_bert_bin.py (magic 'BERT'):
 * fp32 weights, Linear stored row-major [out,in], fp32 compute. Verified
 * against onnxruntime (CPUExecutionProvider) on
 * distilbert-base-uncased-finetuned-sst-2-english (SST-2, 2 labels).
 *
 * This is the DCMP "Lightweight tier" compute engine (text classification /
 * embeddings on CPU peer devices) — the pure-C counterpart of the ONNX models
 * Bright Data's DCMP control plane dispatches. No external runtime required.
 */
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BERT_MAX_LAYERS 64

typedef struct {
    const float *q_w, *q_b, *k_w, *k_b, *v_w, *v_b, *out_w, *out_b;
    const float *sa_ln_w, *sa_ln_b, *ol_ln_w, *ol_ln_b;
    const float *lin1_w, *lin1_b, *lin2_w, *lin2_b;
} bert_layer_t;

typedef struct {
    void  *map;
    size_t map_len;
    int vocab, hidden, n_layers, heads, head_dim, ffn, max_pos, num_labels;
    float eps;
    const float *word_emb, *pos_emb, *emb_ln_w, *emb_ln_b;
    bert_layer_t layers[BERT_MAX_LAYERS];
    const float *pre_cls_w, *pre_cls_b, *clf_w, *clf_b;
    /* workspace (sized for max_pos) */
    float *wx, *wq, *wk, *wv, *wao, *wsc, *wot, *wot2, *wff, *wav;
    int loaded;
} bert_model_t;

/* Load a BERT-class flat-bin model. Returns NULL on error (msg in err). */
bert_model_t *bert_load(const char *path, char *err, size_t errlen);
void bert_free(bert_model_t *m);

/*
 * Encoder forward: runs embeddings + all transformer layers, writes final
 * hidden states [seq * hidden] (row-major) to `hidden`. No head applied.
 * `mask` may be NULL (treated as all-ones). Returns 0 on success, <0 on error.
 */
int bert_forward(bert_model_t *m, const int64_t *ids, const int64_t *mask,
                 int seq, float *hidden);

/*
 * Sequence-classification head (DistilBERT ForSequenceClassification):
 *   CLS (hidden[0]) -> pre_classifier (Linear) -> ReLU -> classifier (Linear)
 * writes `num_labels` logits. Returns 0 on success, <0 on error.
 */
int bert_classify(bert_model_t *m, const int64_t *ids, const int64_t *mask,
                  int seq, float *logits);

/* Index of the maximum logit. */
int bert_argmax(const float *logits, int n);

#ifdef __cplusplus
}
#endif
#endif /* EAPP_BERT_H */