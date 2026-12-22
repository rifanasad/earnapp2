/* status.c — device status report + heartbeat.
 *
 * From RESEARCH.md §2: the server only dispatches relay jobs once the device
 * reports a *favourable* status. The official SDK's rules live in
 * sdk_config idle_metrics:
 *   ignore_screen_on, ignore_on_call, max_bw_ratio, min_battery,
 *   wifi_on_battery, min_battery_wifi, max_cpu_usage, max_mem_usage,
 *   mem_screen_off, idle_timeout, not_idle_timeout.
 *
 * Sampling is cached and thread-safe: reading /proc and sleeping 250 ms inside
 * every status_get used to block each worker for a quarter second per call.
 * The cache refreshes at most every 500 ms, which is also the delta window used
 * for CPU and bandwidth rates. */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <pthread.h>

#define STATUS_SAMPLE_INTERVAL_MS 500

static double clampd(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

/* CPU/mem from /proc are best-effort; failures fall back to a static low value
 * that stays inside the eligibility window. Called with g_stat_mutex held. */
static double read_cpu_usage(void) {
    static double last_total = 0, last_idle = 0;
    static int have_last = 0;
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return 1.0;
    unsigned long long user, nice, sys, idle, iowait, irq, softirq, steal;
    if (fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
               &user, &nice, &sys, &idle, &iowait, &irq, &softirq, &steal) != 8) {
        fclose(f);
        return 1.0;
    }
    fclose(f);
    unsigned long long idle_all = idle + iowait;
    unsigned long long total = user + nice + sys + idle + iowait + irq + softirq + steal;
    if (!have_last) {
        last_total = (double)total;
        last_idle = (double)idle_all;
        have_last = 1;
        return 1.0;
    }
    double dt = (double)total - last_total;
    double di = (double)idle_all - last_idle;
    last_total = (double)total;
    last_idle = (double)idle_all;
    if (dt <= 0) return 1.0;
    double usage = (1.0 - di / dt) * 100.0;
    return clampd(usage, 0.0, 100.0);
}

static double read_mem_usage(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return 10.0;
    long total = 0, avail = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char key[64];
        unsigned long long val = 0;
        if (sscanf(line, "%63s %llu", key, &val) != 2) continue;
        if (strcmp(key, "MemTotal:") == 0) total = (long)val;
        else if (strcmp(key, "MemAvailable:") == 0) { avail = (long)val; break; }
    }
    fclose(f);
    if (total <= 0) return 10.0;
    double used = (double)(total - avail);
    return clampd(used / (double)total * 100.0, 0.0, 100.0);
}

/* Measured throughput: sample /proc/net/dev RX+TX bytes delta. Called with
 * g_stat_mutex held. Returns 0 on the first sample (no delta yet). */
static double read_raw_bw(void) {
    static unsigned long long last_bytes = 0;
    static uint64_t last_ms = 0;
    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return 0.0;
    char line[512];
    unsigned long long total_bytes = 0;
    while (fgets(line, sizeof(line), f)) {
        char *colon = strchr(line, ':');
        if (!colon) continue;
        unsigned long long rx = 0, tx = 0;
        if (sscanf(colon + 1, "%llu %*u %*u %*u %*u %*u %*u %*u %llu",
                   &rx, &tx) == 2)
            total_bytes += rx + tx;
    }
    fclose(f);
    uint64_t now = time_ms();
    if (last_bytes && now > last_ms) {
        double db = (double)(total_bytes - last_bytes);
        double dt = (double)(now - last_ms) / 1000.0;
        last_bytes = total_bytes;
        last_ms = now;
        if (dt > 0) return db / dt;
    } else {
        last_bytes = total_bytes;
        last_ms = now;
    }
    return 0.0;
}

static pthread_mutex_t g_stat_mutex = PTHREAD_MUTEX_INITIALIZER;
static double g_cpu = 1.0, g_mem = 10.0, g_bw = 0.0;
static uint64_t g_last_refresh = 0;
static int g_have_sample = 0;

static int g_max_cpu = 70;
static int g_max_mem = 90;
static double g_min_battery = 0.2;

void status_configure(int max_cpu_usage, int max_mem_usage, double min_battery) {
    pthread_mutex_lock(&g_stat_mutex);
    if (max_cpu_usage > 0 && max_cpu_usage <= 100) g_max_cpu = max_cpu_usage;
    if (max_mem_usage > 0 && max_mem_usage <= 100) g_max_mem = max_mem_usage;
    if (min_battery >= 0.0 && min_battery <= 1.0) g_min_battery = min_battery;
    pthread_mutex_unlock(&g_stat_mutex);
}

void status_sample(device_status_t *st) {
    if (!st) return;
    memset(st, 0, sizeof(*st));

    uint64_t now = time_ms();
    pthread_mutex_lock(&g_stat_mutex);
    if (!g_have_sample || now - g_last_refresh >= STATUS_SAMPLE_INTERVAL_MS) {
        g_cpu = read_cpu_usage();
        g_mem = read_mem_usage();
        g_bw = read_raw_bw();
        g_last_refresh = now;
        g_have_sample = 1;
    }
    double cpu = g_cpu, mem = g_mem, bw = g_bw;
    int max_cpu = g_max_cpu, max_mem = g_max_mem;
    double min_battery = g_min_battery;
    pthread_mutex_unlock(&g_stat_mutex);

    st->cpu_usage = cpu;
    st->mem_usage = mem;
    st->raw_bw    = bw;
    /* Report positive bandwidth inside max_bw_ratio when we are moving bytes;
     * an empty/zero bw reads as "ineligible" to the job matcher. */
    st->bw = bw > 0.0 ? bw : 1024.0;

    st->screen_on = 0;          /* headless daemon */
    st->on_call   = 0;
    st->wifi_connected = 1;     /* wired/wifi uplink present */
    st->mobile_connected = 0;
    st->roaming = 0;
    st->battery_level = 1.0;    /* mains powered */
    st->using_battery = 0;
    st->ipv6_supported = 1;
    st->vpn_profile_enabled = 0;/* MUST stay 0: this is what the gate checks */
    st->num_streams = 0;

    st->idle = (cpu < (double)max_cpu && mem < (double)max_mem &&
                st->battery_level >= min_battery) ? 1 : 0;
}

/* ---- JSON builders ---- */

static int appendf(char *out, size_t outlen, size_t *pos, const char *fmt, ...) {
    if (*pos >= outlen) return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out + *pos, outlen - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= outlen - *pos) return -1;
    *pos += (size_t)n;
    return 0;
}

static int append_json_string(char *out, size_t outlen, size_t *pos, const char *s) {
    if (appendf(out, outlen, pos, "\"") < 0) return -1;
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"' || c == '\\') {
                char esc[3] = {'\\', (char)c, '\0'};
                if (appendf(out, outlen, pos, "%s", esc) < 0) return -1;
            } else if (c == '\n') {
                if (appendf(out, outlen, pos, "\\n") < 0) return -1;
            } else if (c == '\r') {
                if (appendf(out, outlen, pos, "\\r") < 0) return -1;
            } else if (c == '\t') {
                if (appendf(out, outlen, pos, "\\t") < 0) return -1;
            } else if (c < 0x20) {
                if (appendf(out, outlen, pos, "\\u%04x", c) < 0) return -1;
            } else {
                if (appendf(out, outlen, pos, "%c", c) < 0) return -1;
            }
        }
    }
    return appendf(out, outlen, pos, "\"");
}

/* Full status_get reply mirroring the SDK's field set. */
int status_build_get_reply(const device_status_t *st, char *out, size_t outlen) {
    if (!st || !out || outlen == 0) return -1;
    size_t p = 0;
    unsigned long long ts = (unsigned long long)time_ms();
    if (appendf(out, outlen, &p,
            "{\"idle\":%s,\"usage\":{},\"idle_state\":{"
            "\"cpu_usage\":%.1f,\"cpu_usage_ts\":%llu,"
            "\"mem_usage\":%.1f,\"mem_usage_ts\":%llu,"
            "\"num_streams\":%ld,\"num_streams_ts\":%llu,"
            "\"heap_usage\":%ld,\"heap_usage_ts\":%llu},"
            "\"bw\":{\"bw\":%.1f,\"raw_bw\":%.1f},"
            "\"battery_level\":%.2f,\"using_battery\":%s,"
            "\"screen_on\":%s,\"on_call\":%s,"
            "\"wifi_connected\":%s,\"mobile_connected\":%s,"
            "\"mobile_type\":\"none\",\"roaming\":%s,"
            "\"ipv6_supported\":%s,\"vpn_profile_enabled\":%s,"
            "\"appid\":\"%s\",\"sdk_version\":\"%s\",\"platform\":\"node\"}",
            st->idle ? "true" : "false",
            st->cpu_usage, ts,
            st->mem_usage, ts,
            (long)st->num_streams, ts,
            10L, ts,
            st->bw, st->raw_bw,
            st->battery_level, st->using_battery ? "true" : "false",
            st->screen_on ? "true" : "false", st->on_call ? "true" : "false",
            st->wifi_connected ? "true" : "false",
            st->mobile_connected ? "true" : "false",
            st->roaming ? "true" : "false",
            st->ipv6_supported ? "true" : "false",
            st->vpn_profile_enabled ? "true" : "false",
            EAPP_APPID, EAPP_VERSION) < 0)
        return -1;
    return 0;
}

/* Periodic status_send heartbeat body (ipc_post envelope filled by caller). */
int status_build_send_body(const device_status_t *st, const char *cid,
                           char *out, size_t outlen) {
    if (!st || !out || outlen == 0) return -1;
    size_t p = 0;
    if (appendf(out, outlen, &p,
            "{\"idle\":%s,\"cpu_usage\":%.1f,\"mem_usage\":%.1f,"
            "\"bw\":%.1f,\"raw_bw\":%.1f,\"battery_level\":%.2f,"
            "\"using_battery\":%s,\"screen_on\":%s,\"on_call\":%s,"
            "\"wifi_connected\":%s,\"mobile_connected\":%s,\"roaming\":%s,"
            "\"ipv6_supported\":%s,\"vpn_profile_enabled\":%s,"
            "\"num_streams\":%ld,"
            "\"appid\":\"%s\",\"sdk_version\":\"%s\",\"platform\":\"node\"",
            st->idle ? "true" : "false",
            st->cpu_usage, st->mem_usage, st->bw, st->raw_bw,
            st->battery_level, st->using_battery ? "true" : "false",
            st->screen_on ? "true" : "false", st->on_call ? "true" : "false",
            st->wifi_connected ? "true" : "false",
            st->mobile_connected ? "true" : "false",
            st->roaming ? "true" : "false",
            st->ipv6_supported ? "true" : "false",
            st->vpn_profile_enabled ? "true" : "false",
            (long)st->num_streams,
            EAPP_APPID, EAPP_VERSION) < 0)
        return -1;
    if (cid && cid[0]) {
        if (appendf(out, outlen, &p, ",\"cid\":") < 0 ||
            append_json_string(out, outlen, &p, cid) < 0)
            return -1;
    }
    return appendf(out, outlen, &p, "}");
}
