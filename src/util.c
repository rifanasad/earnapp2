#define _GNU_SOURCE
#include "eapp.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>

/* ===== Logging ===== */
static atomic_int g_log_level = LOG_INFO;
static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;

static const char *const k_level_names[] = {"DEBUG", "INFO", "WARN", "ERROR"};

void log_init(log_level_t level) {
    int lv = (int)level;
    if (lv < LOG_DEBUG) lv = LOG_DEBUG;
    if (lv > LOG_ERROR) lv = LOG_ERROR;
    atomic_store(&g_log_level, lv);
}

void log_msg(log_level_t level, const char *fmt, ...) {
    int lv = (int)level;
    if (lv < atomic_load(&g_log_level)) return;
    if (lv < LOG_DEBUG || lv > LOG_ERROR) lv = LOG_ERROR;

    char timestamp[32];
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(timestamp, sizeof(timestamp), "%H:%M:%S", &tm);

    pthread_mutex_lock(&g_log_mutex);
    fprintf(stderr, "[%s] [%s] ", timestamp, k_level_names[lv]);

    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);

    fprintf(stderr, "\n");
    fflush(stderr);
    pthread_mutex_unlock(&g_log_mutex);
}

uint64_t time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

void sleep_ms(long ms) {
    if (ms <= 0) return;
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}
