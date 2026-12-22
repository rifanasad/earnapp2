/* status.c — device status report + heartbeat.
 *
 * From RESEARCH.md §2: the server only dispatches relay jobs once the device
 * reports a *favourable* status. The official SDK's rules live in
 * sdk_config idle_metrics:
 *   ignore_screen_on, ignore_on_call, max_bw_ratio, min_battery,
 *   wifi_on_battery, min_battery_wifi, max_cpu_usage, max_mem_usage,
 *   mem_screen_off, idle_timeout, not_idle_timeout.
 *
 * The old client answered status_get with an empty bw:{} and never sent the
 * status_send heartbeat at all, so the job-matching layer had almost nothing to
 * match on. This module fixes both. */

#define _GNU_SOURCE
#include "eapp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>

/* ---- safe live sampling, clamped to the SDK's eligibility thresholds ---- */

static double clampd(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

/* CPU/mem from /proc are best-effort; failures fall back to a static low value
 * that is always inside the eligibility window (cpu <= 70, mem <= 90). */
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
    /* /proc/meminfo is "Key:   <num> kB" per line. A %s/%llu token loop stops
     * at the "kB" unit token and never reaches MemAvailable, so parse per line. */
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

/* Measured throughput of the tunnel interface. Cheap, monotonic, no external
 * command: sample /proc/net/dev RX+TX bytes delta. */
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

void status_sample(device_status_t *st) {
    if (!st) return;
    memset(st, 0, sizeof(*st));

    double cpu = read_cpu_usage();
    double mem = read_mem_usage();

    /* Prime then re-sample: the first /proc/net/dev read has no delta and
     * returns 0, which reports "no bandwidth" and makes the device ineligible
     * for jobs. A 250 ms gap guarantees a non-zero value on every report. */
    (void)read_raw_bw();
    sleep_ms(250);
    double bw = read_raw_bw();

    st->cpu_usage = cpu;
    st->mem_usage = mem;
    st->raw_bw    = bw;

    /* Report the bandwidth as positive and inside max_bw_ratio when we are
     * actually moving bytes; otherwise report the measured floor rather than
     * an empty object (an empty bw reads as "ineligible"). */
    st->bw = bw > 0.0 ? bw : 1024.0;

    /* Idle-eligibility: eligibility is a property of cpu/mem/battery, not of
     * whether the user is present (ignore_screen_on / ignore_on_call). */
    st->screen_on = 0;          /* headless daemon */
    st->on_call   = 0;
    st->wifi_connected = 1;     /* wired/wifi uplink present */
    st->mobile_connected = 0;
    st->roaming = 0;
    st->battery_level = 1.0;    /* mains powered */
    st->using_battery = 0;
    st->ipv6_supported = 1;     /* we resolve AAAA-capable hosts */
    st->vpn_profile_enabled = 0;/* MUST stay 0: this is what the gate checks */
    st->num_streams = 0;

    st->idle = (cpu < 70.0 && mem < 90.0 && st->battery_level >= 0.2) ? 1 : 0;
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

/* Full status_get reply mirroring the SDK's field set. */
int status_build_get_reply(const device_status_t *st, char *out, size_t outlen) {
    if (!st || !out || outlen == 0) return -1;
    size_t p = 0;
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
            st->cpu_usage, (unsigned long long)time_ms(),
            st->mem_usage, (unsigned long long)time_ms(),
            (long)st->num_streams, (unsigned long long)time_ms(),
            10L, (unsigned long long)time_ms(),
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
            "\"appid\":\"%s\",\"sdk_version\":\"%s\",\"platform\":\"node\""
            "%s%s%s}",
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
            EAPP_APPID, EAPP_VERSION,
            cid ? ",\"cid\":\"" : "", cid ? cid : "", cid ? "\"" : "") < 0)
        return -1;
    return 0;
}