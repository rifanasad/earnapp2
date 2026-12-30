/*
 * bert_tok.c — pure-C BERT WordPiece tokenizer (uncased).
 *
 * Implements the HuggingFace distilbert-base-uncased tokenization pipeline:
 *   lowercase + clean text -> BertPreTokenizer (split on whitespace; ASCII
 *   punctuation becomes single-char tokens; everything else accumulates into
 *   words) -> WordPiece (greedy longest-match against the vocab, "##" prefix for
 *   continuation pieces, [UNK] when a word cannot be split) -> [CLS] ... [SEP].
 *
 * Vocab lookup uses an FNV-1a chained hash table over vocab.txt (line index = id).
 * Byte-oriented by design: ASCII is per-character; UTF-8 bytes >= 0x80 accumulate
 * into words so multi-byte characters stay whole and match the UTF-8 vocab.
 */
#define _GNU_SOURCE
#include "bert_tok.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VOCAB_BUCKETS 65536u /* power of two; vocab is 30522 -> load ~0.46 */
#define BERT_MAX_WORD 100    /* max_input_chars_per_word; longer -> [UNK] */
#define WORD_BUF 1024        /* scratch for one word (generous) */
#define WP_MAXPIECES 64         /* max WordPiece pieces for one word */

typedef struct vnode {
    struct vnode *next;
    int id;
    char key[]; /* flexible array: the token string */
} vnode_t;

struct bert_vocab {
    vnode_t *buckets[VOCAB_BUCKETS];
    int size;
};

static void berr(char *err, size_t n, const char *fmt, ...)
{
    if (!err || n == 0)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, n, fmt, ap);
    va_end(ap);
}

static uint32_t hash_buf(const char *s, size_t len)
{
    uint32_t h = 2166136261u; /* FNV offset basis */
    for (size_t i = 0; i < len; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619u; /* FNV prime */
    }
    return h;
}

static int vocab_lookup(bert_vocab_t *v, const char *s, size_t len)
{
    uint32_t h = hash_buf(s, len) & (VOCAB_BUCKETS - 1);
    for (vnode_t *n = v->buckets[h]; n; n = n->next)
        if ((int)strlen(n->key) == (int)len && memcmp(n->key, s, len) == 0)
            return n->id;
    return -1;
}

static void vocab_insert(bert_vocab_t *v, const char *s, size_t len, int id)
{
    uint32_t h = hash_buf(s, len) & (VOCAB_BUCKETS - 1);
    vnode_t *n = malloc(sizeof(vnode_t) + len + 1);
    if (!n)
        return;
    n->id = id;
    memcpy(n->key, s, len);
    n->key[len] = '\0';
    n->next = v->buckets[h];
    v->buckets[h] = n;
}

bert_vocab_t *bert_vocab_load(const char *path, char *err, size_t errlen)
{
    if (err && errlen)
        err[0] = '\0';
    FILE *f = fopen(path, "rb");
    if (!f) {
        berr(err, errlen, "open %s: failed", path);
        return NULL;
    }
    bert_vocab_t *v = calloc(1, sizeof(*v));
    if (!v) {
        fclose(f);
        berr(err, errlen, "oom");
        return NULL;
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int idx = 0;
    while ((len = getline(&line, &cap, f)) != -1) {
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            len--;
        if (len > 0)
            vocab_insert(v, line, (size_t)len, idx);
        idx++;
    }
    free(line);
    fclose(f);
    v->size = idx;
    return v;
}

void bert_vocab_free(bert_vocab_t *v)
{
    if (!v)
        return;
    for (uint32_t i = 0; i < VOCAB_BUCKETS; i++) {
        vnode_t *n = v->buckets[i];
        while (n) {
            vnode_t *next = n->next;
            free(n);
            n = next;
        }
    }
    free(v);
}

/*
 * WordPiece-split `word` (wlen bytes) greedily. Writes piece ids to `out`
 * (up to max_out). Returns the number of pieces, or -1 if the word cannot be
 * fully split (caller then emits a single [UNK]).
 */
static int wordpiece(bert_vocab_t *v, const char *word, int wlen,
                     int64_t *out, int max_out)
{
    if (wlen > BERT_MAX_WORD)
        return -1;
    int n = 0;
    int start = 0;
    while (start < wlen) {
        int end = wlen;
        int matched = 0;
        while (start < end) {
            int id;
            if (start > 0) {
                char buf[2 + BERT_MAX_WORD];
                buf[0] = '#';
                buf[1] = '#';
                memcpy(buf + 2, word + start, (size_t)(end - start));
                id = vocab_lookup(v, buf, (size_t)(end - start) + 2);
            } else {
                id = vocab_lookup(v, word + start, (size_t)(end - start));
            }
            if (id >= 0) {
                if (n < max_out)
                    out[n] = id;
                n++;
                matched = 1;
                break;
            }
            end--;
        }
        if (!matched)
            return -1;
        start = end;
    }
    return n;
}

static int is_ascii_ws(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static int is_ascii_punct(unsigned char c)
{
    return (c >= 33 && c <= 47) || (c >= 58 && c <= 64) ||
           (c >= 91 && c <= 96) || (c >= 123 && c <= 126);
}

int bert_tok_encode(bert_vocab_t *v, const char *text, int max_len,
                    int64_t *out_ids, int64_t *out_mask, int *out_n)
{
    if (!v || !text || !out_ids || !out_mask || !out_n || max_len <= 0)
        return -1;
    int n = 0;
    /* [CLS] */
    out_ids[n] = BERT_CLS_ID;
    out_mask[n] = 1;
    n++;

    char word[WORD_BUF];
    int wlen = 0;
    int64_t wp[WP_MAXPIECES];
    const unsigned char *p = (const unsigned char *)text;

    /* Append one token id if it fits (reserve the final slot for [SEP]). */
#define APPEND(id)                                   \
    do {                                             \
        if (n < max_len - 1) {                       \
            out_ids[n] = (id);                       \
            out_mask[n] = 1;                         \
            n++;                                     \
        }                                            \
    } while (0)

    /* Flush the accumulated word through WordPiece (or [UNK]). */
#define FLUSH_WORD()                                                     \
    do {                                                                 \
        if (wlen > 0) {                                                  \
            int cnt = wordpiece(v, word, wlen, wp, WP_MAXPIECES);           \
            if (cnt < 0) {                                               \
                APPEND(BERT_UNK_ID);                                     \
            } else {                                                     \
                for (int _i = 0; _i < cnt; _i++) APPEND(wp[_i]);         \
            }                                                            \
            wlen = 0;                                                    \
        }                                                                \
    } while (0)

    while (*p) {
        unsigned char c = *p;
        if (c >= 'A' && c <= 'Z')
            c = (unsigned char)(c + 32); /* BertNormalizer: lowercase */
        if (is_ascii_ws(c)) {
            FLUSH_WORD();
            p++;
        } else if (is_ascii_punct(c)) {
            FLUSH_WORD();
            int pid = vocab_lookup(v, (char *)&c, 1);
            APPEND(pid >= 0 ? pid : BERT_UNK_ID);
            p++;
        } else {
            if (wlen < WORD_BUF - 1)
                word[wlen++] = (char)c;
            p++;
        }
        if (n >= max_len - 1)
            break; /* room reserved for [SEP] */
    }
    FLUSH_WORD();

    /* [SEP] */
    if (n < max_len) {
        out_ids[n] = BERT_SEP_ID;
        out_mask[n] = 1;
        n++;
    }
#undef APPEND
#undef FLUSH_WORD
    *out_n = n;
    return 0;
}