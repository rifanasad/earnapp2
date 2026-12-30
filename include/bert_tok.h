#ifndef EAPP_BERT_TOK_H
#define EAPP_BERT_TOK_H
/*
 * bert_tok.h — pure-C BERT WordPiece tokenizer (uncased), for the DCMP
 * Lightweight-tier text models (DistilBERT SST-2, MiniLM).
 *
 * Mirrors HuggingFace's distilbert-base-uncased tokenizer:
 *   BertNormalizer (lowercase, clean text) -> BertPreTokenizer (whitespace +
 *   punctuation split) -> WordPiece (greedy longest-match, "##" continuations,
 *   [UNK] fallback) -> [CLS] ... [SEP].
 *
 * Vocab is loaded from a BERT vocab.txt (one token per line; line index = id).
 * Byte-oriented: ASCII is handled per-character; non-ASCII (UTF-8 lead/continuation
 * bytes >= 0x80) is accumulated into words so multi-byte characters stay intact
 * and are matched against the UTF-8 vocab (or fall back to [UNK]).
 */
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Standard BERT special-token ids. */
#define BERT_PAD_ID 0
#define BERT_UNK_ID 100
#define BERT_CLS_ID 101
#define BERT_SEP_ID 102
#define BERT_MASK_ID 103

typedef struct bert_vocab bert_vocab_t;

/* Load a BERT vocab.txt. Returns NULL on error (msg in err). */
bert_vocab_t *bert_vocab_load(const char *vocab_path, char *err, size_t errlen);
void bert_vocab_free(bert_vocab_t *v);

/*
 * Encode UTF-8 `text` into BERT WordPiece ids: [CLS] token_1 ... [SEP].
 * Writes token count to `*out_n`; fills out_ids/out_mask (mask = 1 for every
 * real token). Truncates so that CLS + tokens + SEP <= max_len.
 * out_ids/out_mask must be sized >= max_len. Returns 0 on success, <0 on error.
 */
int bert_tok_encode(bert_vocab_t *v, const char *text, int max_len,
                    int64_t *out_ids, int64_t *out_mask, int *out_n);

#ifdef __cplusplus
}
#endif
#endif /* EAPP_BERT_TOK_H */