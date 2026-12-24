#define _GNU_SOURCE
#include "eapp.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/epoll.h>

/* ===== Single-threaded epoll event loop =====
 * Owns:
 *   - fd readiness (level-triggered epoll; callbacks re-arm via loop_mod_fd)
 *   - a min-heap of one-shot / repeating timers
 *   - a FIFO deferred-callback queue
 *   - a self-pipe to wake epoll_wait() from other threads or signal handlers
 * All mutable state shared across threads is guarded by loop->mu. Callbacks
 * are always invoked with mu released so they can schedule timers / defer /
 * quit freely. */

#define LOOP_FD_BUCKETS 64
#define LOOP_MAX_WAIT_MS 60000

typedef struct loop_fd {
    int fd;
    uint32_t gen;
    int events;        /* LOOP_READ | LOOP_WRITE */
    loop_io_cb cb;
    void *arg;
} loop_fd_t;

typedef struct loop_timer {
    uint64_t id;
    uint64_t deadline;
    uint64_t period;   /* 0 = one-shot */
    loop_cb cb;
    void *arg;
    int heap_idx;      /* -1 while not in heap (firing or cancelled) */
    int cancelled;
    struct loop_timer *hnext;
} loop_timer_t;

typedef struct loop_defer {
    loop_cb cb;
    void *arg;
    struct loop_defer *next;
} loop_defer_t;

typedef struct loop_work {
    loop_work_fn fn;
    loop_cb done;
    void *arg;
    struct loop_work *next;
} loop_work_t;

#define LOOP_WORK_THREADS 8

struct eapp_loop {
    int epfd;
    int wake_rd;
    int wake_wr;
    uint32_t fd_gen;

    loop_fd_t **fds;   /* indexed by fd */
    size_t fds_cap;

    pthread_mutex_t mu;
    loop_timer_t **heap;
    size_t heap_len;
    size_t heap_cap;
    loop_timer_t *timer_buckets[LOOP_FD_BUCKETS];
    uint64_t next_timer_id;

    loop_defer_t *defer_head;
    loop_defer_t *defer_tail;

    pthread_mutex_t work_mu;
    pthread_cond_t work_cv;
    loop_work_t *work_head;
    loop_work_t *work_tail;
    pthread_t work_threads[LOOP_WORK_THREADS];
    int work_thread_count;
    int work_started;
    int work_stop;

    atomic_int quit;
};

uint64_t loop_now_ms(void) { return time_ms(); }

/* ===== Wake pipe ===== */

static void loop_wake(eapp_loop_t *loop) {
    if (!loop || loop->wake_wr < 0) return;
    char b = 1;
    ssize_t r = write(loop->wake_wr, &b, 1);
    (void)r; /* EAGAIN means a wakeup is already pending */
}

static void on_wake(int fd, int events, void *arg) {
    (void)events;
    (void)arg;
    char buf[256];
    while (read(fd, buf, sizeof(buf)) > 0) {}
}

void loop_quit(eapp_loop_t *loop) {
    if (!loop) return;
    atomic_store_explicit(&loop->quit, 1, memory_order_release);
    loop_wake(loop);
}

int loop_quitting(const eapp_loop_t *loop) {
    if (!loop) return 1;
    return atomic_load_explicit((atomic_int *)&loop->quit, memory_order_acquire);
}

/* ===== Timers (all under loop->mu unless noted) ===== */

static int timer_before(const loop_timer_t *a, const loop_timer_t *b) {
    if (a->deadline != b->deadline) return a->deadline < b->deadline;
    return a->id < b->id;
}

static void heap_set(loop_timer_t **h, size_t i, loop_timer_t *t) {
    h[i] = t;
    if (t) t->heap_idx = (int)i;
}

static void heap_up(loop_timer_t **h, size_t i) {
    while (i > 0) {
        size_t p = (i - 1) / 2;
        if (!timer_before(h[i], h[p])) break;
        loop_timer_t *tmp = h[i];
        heap_set(h, i, h[p]);
        heap_set(h, p, tmp);
        i = p;
    }
}

static void heap_down(loop_timer_t **h, size_t n, size_t i) {
    for (;;) {
        size_t l = i * 2 + 1, r = l + 1, m = i;
        if (l < n && timer_before(h[l], h[m])) m = l;
        if (r < n && timer_before(h[r], h[m])) m = r;
        if (m == i) break;
        loop_timer_t *tmp = h[i];
        heap_set(h, i, h[m]);
        heap_set(h, m, tmp);
        i = m;
    }
}

static int heap_push(eapp_loop_t *loop, loop_timer_t *t) {
    if (loop->heap_len >= loop->heap_cap) {
        size_t ncap = loop->heap_cap ? loop->heap_cap * 2 : 32;
        loop_timer_t **grown = realloc(loop->heap, ncap * sizeof(*grown));
        if (!grown) return -1;
        loop->heap = grown;
        loop->heap_cap = ncap;
    }
    size_t i = loop->heap_len++;
    heap_set(loop->heap, i, t);
    heap_up(loop->heap, i);
    return 0;
}

static loop_timer_t *heap_pop(eapp_loop_t *loop) {
    if (loop->heap_len == 0) return NULL;
    loop_timer_t *top = loop->heap[0];
    top->heap_idx = -1;
    size_t n = --loop->heap_len;
    if (n > 0) {
        heap_set(loop->heap, 0, loop->heap[n]);
        loop->heap[n] = NULL;
        heap_down(loop->heap, n, 0);
    }
    return top;
}

static void heap_remove(eapp_loop_t *loop, loop_timer_t *t) {
    size_t i = (size_t)t->heap_idx;
    size_t n = --loop->heap_len;
    t->heap_idx = -1;
    if (i < n) {
        loop_timer_t *moved = loop->heap[n];
        heap_set(loop->heap, i, moved);
        loop->heap[n] = NULL;
        heap_up(loop->heap, i);
        heap_down(loop->heap, n, (size_t)moved->heap_idx);
    } else {
        loop->heap[n] = NULL;
    }
}

static void timer_hash_add(eapp_loop_t *loop, loop_timer_t *t) {
    size_t b = (size_t)(t->id % LOOP_FD_BUCKETS);
    t->hnext = loop->timer_buckets[b];
    loop->timer_buckets[b] = t;
}

static void timer_hash_del(eapp_loop_t *loop, loop_timer_t *t) {
    size_t b = (size_t)(t->id % LOOP_FD_BUCKETS);
    loop_timer_t **pp = &loop->timer_buckets[b];
    while (*pp) {
        if (*pp == t) {
            *pp = t->hnext;
            t->hnext = NULL;
            return;
        }
        pp = &(*pp)->hnext;
    }
}

static loop_timer_t *timer_find(eapp_loop_t *loop, uint64_t id) {
    if (id == 0) return NULL;
    loop_timer_t *t = loop->timer_buckets[id % LOOP_FD_BUCKETS];
    while (t) {
        if (t->id == id) return t;
        t = t->hnext;
    }
    return NULL;
}

static uint64_t timer_schedule(eapp_loop_t *loop, uint64_t delay_ms,
                               uint64_t period_ms, loop_cb cb, void *arg) {
    if (!loop || !cb) return 0;
    loop_timer_t *t = calloc(1, sizeof(*t));
    if (!t) return 0;
    pthread_mutex_lock(&loop->mu);
    t->id = loop->next_timer_id++;
    if (t->id == 0) t->id = loop->next_timer_id++;
    t->period = period_ms;
    t->cb = cb;
    t->arg = arg;
    t->deadline = loop_now_ms() + delay_ms;
    t->heap_idx = -1;
    timer_hash_add(loop, t);
    if (heap_push(loop, t) != 0) {
        timer_hash_del(loop, t);
        pthread_mutex_unlock(&loop->mu);
        free(t);
        return 0;
    }
    uint64_t id = t->id;
    pthread_mutex_unlock(&loop->mu);
    loop_wake(loop);
    return id;
}

uint64_t loop_timer_once(eapp_loop_t *loop, uint64_t delay_ms, loop_cb cb, void *arg) {
    return timer_schedule(loop, delay_ms, 0, cb, arg);
}

uint64_t loop_timer_every(eapp_loop_t *loop, uint64_t period_ms, loop_cb cb, void *arg) {
    if (period_ms == 0) return 0;
    return timer_schedule(loop, period_ms, period_ms, cb, arg);
}

void loop_timer_cancel(eapp_loop_t *loop, uint64_t id) {
    if (!loop || id == 0) return;
    pthread_mutex_lock(&loop->mu);
    loop_timer_t *t = timer_find(loop, id);
    if (t) {
        if (t->heap_idx >= 0) {
            heap_remove(loop, t);
            timer_hash_del(loop, t);
            pthread_mutex_unlock(&loop->mu);
            free(t);
            return;
        }
        /* Currently firing on the loop thread: flag so it is not requeued. */
        t->cancelled = 1;
    }
    pthread_mutex_unlock(&loop->mu);
}

static void fire_due_timers(eapp_loop_t *loop) {
    uint64_t now = loop_now_ms();
    for (;;) {
        pthread_mutex_lock(&loop->mu);
        if (loop->heap_len == 0 || loop->heap[0]->deadline > now) {
            pthread_mutex_unlock(&loop->mu);
            break;
        }
        loop_timer_t *t = heap_pop(loop);
        int repeating = t->period > 0 && !t->cancelled;
        if (!repeating) timer_hash_del(loop, t);
        pthread_mutex_unlock(&loop->mu);

        loop_cb cb = t->cb;
        void *arg = t->arg;
        int cancelled = 0;

        if (repeating) {
            cb(arg);
            pthread_mutex_lock(&loop->mu);
            cancelled = t->cancelled || atomic_load(&loop->quit);
            if (!cancelled) {
                t->deadline = loop_now_ms() + t->period;
                if (heap_push(loop, t) != 0) {
                    timer_hash_del(loop, t);
                    cancelled = 1;
                }
            } else {
                timer_hash_del(loop, t);
            }
            pthread_mutex_unlock(&loop->mu);
            if (cancelled) free(t);
        } else {
            free(t);
            cb(arg);
        }

        if (atomic_load_explicit(&loop->quit, memory_order_acquire)) break;
        now = loop_now_ms();
    }
}

/* ===== Deferred callbacks ===== */

int loop_defer(eapp_loop_t *loop, loop_cb cb, void *arg) {
    if (!loop || !cb) return -1;
    loop_defer_t *d = malloc(sizeof(*d));
    if (!d) return -1;
    d->cb = cb;
    d->arg = arg;
    d->next = NULL;
    pthread_mutex_lock(&loop->mu);
    if (loop->defer_tail) loop->defer_tail->next = d;
    else loop->defer_head = d;
    loop->defer_tail = d;
    pthread_mutex_unlock(&loop->mu);
    loop_wake(loop);
    return 0;
}

static void drain_deferred(eapp_loop_t *loop) {
    for (;;) {
        if (atomic_load_explicit(&loop->quit, memory_order_acquire)) return;
        pthread_mutex_lock(&loop->mu);
        loop_defer_t *d = loop->defer_head;
        if (d) {
            loop->defer_head = d->next;
            if (!loop->defer_head) loop->defer_tail = NULL;
        }
        pthread_mutex_unlock(&loop->mu);
        if (!d) return;
        loop_cb cb = d->cb;
        void *arg = d->arg;
        free(d);
        cb(arg);
    }
}

/* Run every deferred callback after the loop stopped, including completions
 * posted by background work while shutting down. Callers rely on these
 * callbacks to release work-job state; skipping them would leak it. */
static void drain_deferred_all(eapp_loop_t *loop) {
    for (;;) {
        pthread_mutex_lock(&loop->mu);
        loop_defer_t *d = loop->defer_head;
        if (d) {
            loop->defer_head = d->next;
            if (!loop->defer_head) loop->defer_tail = NULL;
        }
        pthread_mutex_unlock(&loop->mu);
        if (!d) return;
        loop_cb cb = d->cb;
        void *arg = d->arg;
        free(d);
        cb(arg);
    }
}

/* ===== fd readiness ===== */

static uint32_t to_epoll(int events) {
    uint32_t ev = EPOLLRDHUP;
    if (events & LOOP_READ) ev |= EPOLLIN;
    if (events & LOOP_WRITE) ev |= EPOLLOUT;
    return ev;
}

static int from_epoll(uint32_t ev) {
    int out = 0;
    if (ev & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) out |= LOOP_READ;
    if (ev & EPOLLOUT) out |= LOOP_WRITE;
    if (ev & (EPOLLERR | EPOLLHUP)) out |= LOOP_ERR;
    return out;
}

static int ensure_fds_cap(eapp_loop_t *loop, int fd) {
    size_t need = (size_t)fd + 1;
    if (need <= loop->fds_cap) return 0;
    size_t ncap = loop->fds_cap ? loop->fds_cap : 64;
    while (ncap < need) ncap *= 2;
    loop_fd_t **grown = realloc(loop->fds, ncap * sizeof(*grown));
    if (!grown) return -1;
    memset(grown + loop->fds_cap, 0, (ncap - loop->fds_cap) * sizeof(*grown));
    loop->fds = grown;
    loop->fds_cap = ncap;
    return 0;
}

int loop_add_fd(eapp_loop_t *loop, int fd, int events, loop_io_cb cb, void *arg) {
    if (!loop || fd < 0 || !cb) return -1;
    if (ensure_fds_cap(loop, fd) != 0) return -1;
    if (loop->fds[fd]) return -1;
    loop_fd_t *f = calloc(1, sizeof(*f));
    if (!f) return -1;
    f->fd = fd;
    f->events = events;
    f->cb = cb;
    f->arg = arg;
    f->gen = ++loop->fd_gen;
    if (f->gen == 0) f->gen = ++loop->fd_gen;

    struct epoll_event ee;
    memset(&ee, 0, sizeof(ee));
    ee.events = to_epoll(events);
    ee.data.u64 = ((uint64_t)f->gen << 32) | (uint32_t)fd;
    if (epoll_ctl(loop->epfd, EPOLL_CTL_ADD, fd, &ee) != 0) {
        free(f);
        return -1;
    }
    loop->fds[fd] = f;
    return 0;
}

int loop_mod_fd(eapp_loop_t *loop, int fd, int events) {
    if (!loop || fd < 0 || (size_t)fd >= loop->fds_cap) return -1;
    loop_fd_t *f = loop->fds[fd];
    if (!f) return -1;
    struct epoll_event ee;
    memset(&ee, 0, sizeof(ee));
    ee.events = to_epoll(events);
    ee.data.u64 = ((uint64_t)f->gen << 32) | (uint32_t)fd;
    if (epoll_ctl(loop->epfd, EPOLL_CTL_MOD, fd, &ee) != 0) return -1;
    f->events = events;
    return 0;
}

int loop_del_fd(eapp_loop_t *loop, int fd) {
    if (!loop || fd < 0 || (size_t)fd >= loop->fds_cap) return -1;
    loop_fd_t *f = loop->fds[fd];
    if (!f) return -1;
    epoll_ctl(loop->epfd, EPOLL_CTL_DEL, fd, NULL);
    loop->fds[fd] = NULL;
    free(f);
    return 0;
}

static int next_wait_ms(eapp_loop_t *loop, uint64_t now) {
    int wait = LOOP_MAX_WAIT_MS;
    pthread_mutex_lock(&loop->mu);
    if (loop->heap_len > 0) {
        uint64_t d = loop->heap[0]->deadline;
        if (d <= now) wait = 0;
        else if (d - now < (uint64_t)wait) wait = (int)(d - now);
    }
    pthread_mutex_unlock(&loop->mu);
    return wait;
}

/* ===== Bounded background work pool ===== */

static void *work_worker(void *arg) {
    eapp_loop_t *loop = (eapp_loop_t *)arg;
    for (;;) {
        pthread_mutex_lock(&loop->work_mu);
        while (!loop->work_head && !loop->work_stop)
            pthread_cond_wait(&loop->work_cv, &loop->work_mu);
        if (!loop->work_head && loop->work_stop) {
            pthread_mutex_unlock(&loop->work_mu);
            break;
        }
        loop_work_t *job = loop->work_head;
        loop->work_head = job->next;
        if (!loop->work_head) loop->work_tail = NULL;
        pthread_mutex_unlock(&loop->work_mu);

        job->fn(job->arg);
        loop_cb done = job->done;
        void *jarg = job->arg;
        free(job);
        if (done) loop_defer(loop, done, jarg);
    }
    return NULL;
}

int loop_submit(eapp_loop_t *loop, loop_work_fn fn, loop_cb done, void *arg) {
    if (!loop || !fn) return -1;
    loop_work_t *job = malloc(sizeof(*job));
    if (!job) return -1;
    job->fn = fn;
    job->done = done;
    job->arg = arg;
    job->next = NULL;

    pthread_mutex_lock(&loop->work_mu);
    if (loop->work_stop) {
        pthread_mutex_unlock(&loop->work_mu);
        free(job);
        return -1;
    }
    if (!loop->work_started) {
        loop->work_started = 1;
        for (int i = 0; i < LOOP_WORK_THREADS; i++) {
            if (pthread_create(&loop->work_threads[i], NULL, work_worker, loop) != 0)
                break;
            loop->work_thread_count++;
        }
        if (loop->work_thread_count == 0) {
            loop->work_started = 0;
            pthread_mutex_unlock(&loop->work_mu);
            free(job);
            return -1;
        }
    }
    if (loop->work_tail) loop->work_tail->next = job;
    else loop->work_head = job;
    loop->work_tail = job;
    pthread_cond_signal(&loop->work_cv);
    pthread_mutex_unlock(&loop->work_mu);
    return 0;
}

/* ===== Lifecycle ===== */

eapp_loop_t *loop_create(void) {
    eapp_loop_t *loop = calloc(1, sizeof(*loop));
    if (!loop) return NULL;
    loop->epfd = -1;
    loop->wake_rd = -1;
    loop->wake_wr = -1;
    loop->next_timer_id = 1;
    pthread_mutex_init(&loop->mu, NULL);
    pthread_mutex_init(&loop->work_mu, NULL);
    pthread_cond_init(&loop->work_cv, NULL);

    loop->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (loop->epfd < 0) goto fail;

    int pfd[2];
    if (pipe(pfd) != 0) goto fail;
    for (int i = 0; i < 2; i++) {
        int fl = fcntl(pfd[i], F_GETFL, 0);
        if (fl < 0 || fcntl(pfd[i], F_SETFL, fl | O_NONBLOCK) < 0 ||
            fcntl(pfd[i], F_SETFD, FD_CLOEXEC) < 0) {
            close(pfd[0]);
            close(pfd[1]);
            goto fail;
        }
    }
    loop->wake_rd = pfd[0];
    loop->wake_wr = pfd[1];
    if (loop_add_fd(loop, loop->wake_rd, LOOP_READ, on_wake, loop) != 0) goto fail;
    return loop;

fail:
    if (loop->wake_rd >= 0) close(loop->wake_rd);
    if (loop->wake_wr >= 0) close(loop->wake_wr);
    if (loop->epfd >= 0) close(loop->epfd);
    pthread_mutex_destroy(&loop->mu);
    free(loop);
    return NULL;
}

int loop_run(eapp_loop_t *loop) {
    if (!loop) return -1;
    struct epoll_event evs[64];
    while (!atomic_load_explicit(&loop->quit, memory_order_acquire)) {
        drain_deferred(loop);
        if (atomic_load_explicit(&loop->quit, memory_order_acquire)) break;
        fire_due_timers(loop);
        if (atomic_load_explicit(&loop->quit, memory_order_acquire)) break;

        int wait = next_wait_ms(loop, loop_now_ms());
        int n = epoll_wait(loop->epfd, evs, (int)(sizeof(evs) / sizeof(evs[0])), wait);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        for (int i = 0; i < n; i++) {
            int fd = (int)(evs[i].data.u64 & 0xffffffffu);
            uint32_t gen = (uint32_t)(evs[i].data.u64 >> 32);
            if (fd < 0 || (size_t)fd >= loop->fds_cap) continue;
            loop_fd_t *f = loop->fds[fd];
            if (!f || f->gen != gen) continue;
            loop_io_cb cb = f->cb;
            void *arg = f->arg;
            cb(fd, from_epoll(evs[i].events), arg);
            if (atomic_load_explicit(&loop->quit, memory_order_acquire)) break;
        }
    }
    return 0;
}

void loop_destroy(eapp_loop_t *loop) {
    if (!loop) return;
    pthread_mutex_lock(&loop->work_mu);
    loop->work_stop = 1;
    pthread_cond_broadcast(&loop->work_cv);
    pthread_mutex_unlock(&loop->work_mu);
    for (int i = 0; i < loop->work_thread_count; i++)
        pthread_join(loop->work_threads[i], NULL);
    pthread_mutex_lock(&loop->work_mu);
    loop_work_t *wj = loop->work_head;
    while (wj) {
        loop_work_t *next = wj->next;
        free(wj);
        wj = next;
    }
    loop->work_head = loop->work_tail = NULL;
    pthread_mutex_unlock(&loop->work_mu);
    /* Background jobs queued their completion callbacks via loop_defer()
     * while shutting down; run them now so job-owned state is released. The
     * loop structures are still alive so callbacks may reference the loop. */
    drain_deferred_all(loop);
    pthread_cond_destroy(&loop->work_cv);
    pthread_mutex_destroy(&loop->work_mu);

    if (loop->epfd >= 0) close(loop->epfd);
    if (loop->fds) {
        for (size_t i = 0; i < loop->fds_cap; i++) free(loop->fds[i]);
        free(loop->fds);
    }
    for (int b = 0; b < LOOP_FD_BUCKETS; b++) {
        loop_timer_t *t = loop->timer_buckets[b];
        while (t) {
            loop_timer_t *next = t->hnext;
            free(t);
            t = next;
        }
    }
    free(loop->heap);
    loop_defer_t *d = loop->defer_head;
    while (d) {
        loop_defer_t *next = d->next;
        free(d);
        d = next;
    }
    if (loop->wake_rd >= 0) close(loop->wake_rd);
    if (loop->wake_wr >= 0) close(loop->wake_wr);
    pthread_mutex_destroy(&loop->mu);
    free(loop);
}
