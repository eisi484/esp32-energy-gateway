/*
 * hichi_sml.c
 *
 * FreeRTOS task that reads SML (Smart Message Language) binary frames from a
 * Hichi IR Lesekopf (RX/TX UART variant, 9600 baud 8N1) connected to UART2
 * (default WT32-ETH01 pins: RX=GPIO5 / RXD2, TX=GPIO17 / TXD2).
 *
 * Tested against German smart meters such as Landis+Gyr E320 (Zweirichtungszähler).
 * Extracts OBIS codes:
 *   1.8.0  (01 00 01 08 00 FF) - Total import energy (Wh)
 *   2.8.0  (01 00 02 08 00 FF) - Total export energy (Wh)
 *   16.7.0 (01 00 10 07 00 FF) - Total active power (W, signed)
 *   36.7.0 (01 00 24 07 00 FF) - L1 active power (W)
 *   56.7.0 (01 00 38 07 00 FF) - L2 active power (W)
 *   76.7.0 (01 00 4C 07 00 FF) - L3 active power (W)
 *   32.7.0 (01 00 20 07 00 FF) - L1 voltage (V)
 *   52.7.0 (01 00 34 07 00 FF) - L2 voltage (V)
 *   72.7.0 (01 00 48 07 00 FF) - L3 voltage (V)
 *   31.7.0 (01 00 1F 07 00 FF) - L1 current (A)
 *   51.7.0 (01 00 33 07 00 FF) - L2 current (A)
 *   71.7.0 (01 00 47 07 00 FF) - L3 current (A)
 *   14.7.0 (01 00 0E 07 00 FF) - Grid frequency (Hz)
 *
 * If the meter does not output per-phase values (e.g. PIN/INFO not unlocked),
 * total_act_power and total energy are split evenly across phases A/B/C.
 */

#include <string.h>
#include <math.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/uart.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"

#include "data_store.h"
#include "nvs_config.h"
#include "hichi_sml.h"

#define TAG               "hichi_sml"
#define HICHI_UART_NUM    UART_NUM_2
#define HICHI_BAUD_RATE   9600
#define UART_RX_BUF_SIZE  2048
#define SML_FRAME_MAX     2048
#define TASK_STACK_SIZE   (6 * 1024)
#define TASK_PRIORITY     5
#define DEFAULT_VOLT_V    230.0f
#define DEFAULT_FREQ_HZ   50.0f
#define POWER_TIMEOUT_MS  10000LL   /* no power value for this long -> meter data invalid */

/* ── OBIS Codes (6-byte standard) ─────────────────────────────────────────── */

static const uint8_t OBIS_1_8_0[6]  = { 0x01, 0x00, 0x01, 0x08, 0x00, 0xFF };
static const uint8_t OBIS_2_8_0[6]  = { 0x01, 0x00, 0x02, 0x08, 0x00, 0xFF };
static const uint8_t OBIS_16_7_0[6] = { 0x01, 0x00, 0x10, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_36_7_0[6] = { 0x01, 0x00, 0x24, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_56_7_0[6] = { 0x01, 0x00, 0x38, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_76_7_0[6] = { 0x01, 0x00, 0x4C, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_32_7_0[6] = { 0x01, 0x00, 0x20, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_52_7_0[6] = { 0x01, 0x00, 0x34, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_72_7_0[6] = { 0x01, 0x00, 0x48, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_31_7_0[6] = { 0x01, 0x00, 0x1F, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_51_7_0[6] = { 0x01, 0x00, 0x33, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_71_7_0[6] = { 0x01, 0x00, 0x47, 0x07, 0x00, 0xFF };
static const uint8_t OBIS_14_7_0[6] = { 0x01, 0x00, 0x0E, 0x07, 0x00, 0xFF };

/* ── Parsed Frame Accumulator ─────────────────────────────────────────────── */

typedef struct {
    double total_act_wh;
    double total_act_ret_wh;
    float  total_act_power;
    float  p_power[3];
    float  p_volt[3];
    float  p_curr[3];
    float  freq;

    bool   has_import_wh;
    bool   has_export_wh;
    bool   has_total_power;
    bool   has_p_power[3];
    bool   has_p_volt[3];
    bool   has_p_curr[3];
    bool   has_freq;
} hichi_parsed_t;

/* ── CRC-16/X25 (SML v1.04) ──────────────────────────────────────────────── */

static uint16_t sml_crc16(const uint8_t *data, size_t len)
{
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            if (crc & 1) crc = (crc >> 1) ^ 0x8408;
            else         crc >>= 1;
        }
    }
    return crc ^ 0xFFFF;
}

/* ── SML TLV Helpers ──────────────────────────────────────────────────────── */

typedef struct {
    uint8_t type;       /* 0=octet, 4=bool, 5=int, 6=uint, 7=list, 0xFF=end */
    size_t  tl_bytes;   /* number of TL header bytes */
    size_t  len;        /* for list: element count; for primitive: payload len */
} sml_tl_t;

static bool sml_read_tl(const uint8_t *buf, size_t end, size_t *pos, sml_tl_t *out)
{
    if (*pos >= end) return false;

    uint8_t b0 = buf[*pos];
    if (b0 == 0x00) {
        out->type = 0xFF; /* EndOfSmlMsg */
        out->tl_bytes = 1;
        out->len = 0;
        (*pos)++;
        return true;
    }

    uint8_t type = (b0 >> 4) & 0x07;
    size_t total_len = b0 & 0x0F;
    size_t tl_bytes = 1;
    (*pos)++;

    uint8_t cur = b0;
    while (cur & 0x80) {
        if (*pos >= end || tl_bytes >= 4) return false;
        cur = buf[*pos];
        total_len = (total_len << 4) | (cur & 0x0F);
        tl_bytes++;
        (*pos)++;
    }

    out->type = type;
    out->tl_bytes = tl_bytes;

    if (type == 7) {
        out->len = total_len; /* element count */
    } else {
        if (total_len < tl_bytes) return false;
        out->len = total_len - tl_bytes;
        if (*pos + out->len > end) return false;
    }
    return true;
}

static bool sml_read_int64(const uint8_t *buf, size_t len, uint8_t type, int64_t *out)
{
    if (len == 0 || len > 8) return false;

    if (type == 5) {
        /* Signed big-endian integer with sign extension */
        int64_t val = (buf[0] & 0x80) ? -1 : 0;
        for (size_t i = 0; i < len; i++) {
            val = (val << 8) | buf[i];
        }
        *out = val;
        return true;
    } else if (type == 6) {
        /* Unsigned big-endian integer */
        uint64_t val = 0;
        for (size_t i = 0; i < len; i++) {
            val = (val << 8) | buf[i];
        }
        *out = (int64_t)val;
        return true;
    }
    return false;
}

static double apply_scaler(int64_t raw, int8_t scaler)
{
    double d = (double)raw;
    if (scaler > 0) {
        for (int i = 0; i < scaler && i < 12; i++) d *= 10.0;
    } else if (scaler < 0) {
        for (int i = 0; i < -scaler && i < 12; i++) d /= 10.0;
    }
    return d;
}

static void record_obis(hichi_parsed_t *p, const uint8_t *obis, double val)
{
    if (memcmp(obis, OBIS_1_8_0, 6) == 0) {
        p->total_act_wh = val;
        p->has_import_wh = true;
    } else if (memcmp(obis, OBIS_2_8_0, 6) == 0) {
        p->total_act_ret_wh = val;
        p->has_export_wh = true;
    } else if (memcmp(obis, OBIS_16_7_0, 6) == 0) {
        p->total_act_power = (float)val;
        p->has_total_power = true;
    } else if (memcmp(obis, OBIS_36_7_0, 6) == 0) {
        p->p_power[0] = (float)val;
        p->has_p_power[0] = true;
    } else if (memcmp(obis, OBIS_56_7_0, 6) == 0) {
        p->p_power[1] = (float)val;
        p->has_p_power[1] = true;
    } else if (memcmp(obis, OBIS_76_7_0, 6) == 0) {
        p->p_power[2] = (float)val;
        p->has_p_power[2] = true;
    } else if (memcmp(obis, OBIS_32_7_0, 6) == 0) {
        p->p_volt[0] = (float)val;
        p->has_p_volt[0] = true;
    } else if (memcmp(obis, OBIS_52_7_0, 6) == 0) {
        p->p_volt[1] = (float)val;
        p->has_p_volt[1] = true;
    } else if (memcmp(obis, OBIS_72_7_0, 6) == 0) {
        p->p_volt[2] = (float)val;
        p->has_p_volt[2] = true;
    } else if (memcmp(obis, OBIS_31_7_0, 6) == 0) {
        p->p_curr[0] = (float)val;
        p->has_p_curr[0] = true;
    } else if (memcmp(obis, OBIS_51_7_0, 6) == 0) {
        p->p_curr[1] = (float)val;
        p->has_p_curr[1] = true;
    } else if (memcmp(obis, OBIS_71_7_0, 6) == 0) {
        p->p_curr[2] = (float)val;
        p->has_p_curr[2] = true;
    } else if (memcmp(obis, OBIS_14_7_0, 6) == 0) {
        p->freq = (float)val;
        p->has_freq = true;
    }
}

static bool sml_skip_element(const uint8_t *buf, size_t end, size_t *pos, int depth);

/* Try to parse an SML_ListEntry (7 elements starting at *pos after list TL) */
static bool try_parse_list_entry(const uint8_t *buf, size_t end, size_t *pos,
                                 size_t count, hichi_parsed_t *parsed)
{
    if (count < 6) return false;

    size_t p = *pos;
    sml_tl_t tl0;
    if (!sml_read_tl(buf, end, &p, &tl0)) return false;
    if (tl0.type != 0 || tl0.len != 6) return false;

    const uint8_t *obis = buf + p;
    p += 6;

    /* Elem 1: status (skip) */
    if (!sml_skip_element(buf, end, &p, 1)) return false;
    /* Elem 2: valTime (skip) */
    if (!sml_skip_element(buf, end, &p, 1)) return false;
    /* Elem 3: unit (skip) */
    if (!sml_skip_element(buf, end, &p, 1)) return false;

    /* Elem 4: scaler (int8 or optional 0-len octet string) */
    sml_tl_t tl_sc;
    if (!sml_read_tl(buf, end, &p, &tl_sc)) return false;
    int8_t scaler = 0;
    if (tl_sc.type == 5 || tl_sc.type == 6) {
        int64_t sc_val = 0;
        if (!sml_read_int64(buf + p, tl_sc.len, tl_sc.type, &sc_val)) return false;
        scaler = (int8_t)sc_val;
    } else if (tl_sc.type != 0 || tl_sc.len != 0) {
        return false;
    }
    p += tl_sc.len;

    /* Elem 5: value */
    sml_tl_t tl_val;
    if (!sml_read_tl(buf, end, &p, &tl_val)) return false;
    if (tl_val.type == 5 || tl_val.type == 6) {
        int64_t raw = 0;
        if (sml_read_int64(buf + p, tl_val.len, tl_val.type, &raw)) {
            record_obis(parsed, obis, apply_scaler(raw, scaler));
        }
        p += tl_val.len;
    } else if (tl_val.type == 7) {
        return false;
    } else {
        p += tl_val.len;
    }

    /* Elem 6..count-1: valueSignature etc. (skip) */
    for (size_t i = 6; i < count; i++) {
        if (!sml_skip_element(buf, end, &p, 1)) return false;
    }

    *pos = p;
    return true;
}

static bool sml_skip_element(const uint8_t *buf, size_t end, size_t *pos, int depth)
{
    if (depth > 12) return false;
    sml_tl_t tl;
    if (!sml_read_tl(buf, end, pos, &tl)) return false;
    if (tl.type == 0xFF) return true;
    if (tl.type == 7) {
        for (size_t i = 0; i < tl.len; i++) {
            if (!sml_skip_element(buf, end, pos, depth + 1)) return false;
        }
        return true;
    }
    *pos += tl.len;
    return true;
}

static bool sml_walk_element(const uint8_t *buf, size_t end, size_t *pos,
                             int depth, hichi_parsed_t *parsed)
{
    if (depth > 12) return false;
    sml_tl_t tl;
    if (!sml_read_tl(buf, end, pos, &tl)) return false;
    if (tl.type == 0xFF) return true;

    if (tl.type == 7) {
        size_t save_pos = *pos;
        if (try_parse_list_entry(buf, end, pos, tl.len, parsed)) {
            return true;
        }
        *pos = save_pos;
        for (size_t i = 0; i < tl.len; i++) {
            if (!sml_walk_element(buf, end, pos, depth + 1, parsed)) return false;
        }
        return true;
    }

    *pos += tl.len;
    return true;
}

/* ── Store Parsed SML Data into g_data ────────────────────────────────────── */

/* Uptime of the last valid frame that carried energy but no power (meter PIN/InF not set) */
static int64_t s_last_no_power_ms = -1;

static void store_hichi_data(const hichi_parsed_t *p)
{
    if (!p->has_total_power &&
        !(p->has_p_power[0] && p->has_p_power[1] && p->has_p_power[2])) {
        if (p->has_import_wh && DATA_LOCK()) {
            /* Reader works, but there is no power value: never report this as 0 W */
            s_last_no_power_ms = esp_timer_get_time() / 1000LL;
            g_data.hichi_last_rx_ms = s_last_no_power_ms;
            g_data.hichi_rx_frames++;
            DATA_UNLOCK();
        }
        return;
    }

    float p_act[3];
    float total_act_power;
    if (p->has_p_power[0] && p->has_p_power[1] && p->has_p_power[2]) {
        p_act[0] = p->p_power[0];
        p_act[1] = p->p_power[1];
        p_act[2] = p->p_power[2];
        total_act_power = p->has_total_power ? p->total_act_power
                                             : (p_act[0] + p_act[1] + p_act[2]);
    } else {
        total_act_power = p->total_act_power;
        float third = total_act_power / 3.0f;
        p_act[0] = third;
        p_act[1] = third;
        p_act[2] = third;
    }

    float p_volt[3], p_curr[3], p_aprt[3], p_pf[3];
    float total_aprt = 0.0f, total_curr = 0.0f;
    for (int i = 0; i < 3; i++) {
        p_volt[i] = (p->has_p_volt[i] && p->p_volt[i] > 10.0f) ? p->p_volt[i] : DEFAULT_VOLT_V;
        p_curr[i] = p->has_p_curr[i] ? fabsf(p->p_curr[i]) : (fabsf(p_act[i]) / p_volt[i]);
        p_aprt[i] = p_volt[i] * p_curr[i];
        if (p_aprt[i] < fabsf(p_act[i])) p_aprt[i] = fabsf(p_act[i]);
        p_pf[i] = (p_aprt[i] > 1.0f) ? (p_act[i] / p_aprt[i]) : 1.0f;
        if (p_pf[i] > 1.0f)  p_pf[i] = 1.0f;
        if (p_pf[i] < -1.0f) p_pf[i] = -1.0f;
        total_aprt += p_aprt[i];
        total_curr += p_curr[i];
    }

    float freq = (p->has_freq && p->freq > 10.0f) ? p->freq : DEFAULT_FREQ_HZ;
    int64_t now_ms = esp_timer_get_time() / 1000LL;

    if (!DATA_LOCK()) return;
    g_data.a_voltage    = p_volt[0];
    g_data.a_current    = p_curr[0];
    g_data.a_act_power  = p_act[0];
    g_data.a_aprt_power = p_aprt[0];
    g_data.a_pf         = p_pf[0];
    g_data.a_freq       = freq;

    g_data.b_voltage    = p_volt[1];
    g_data.b_current    = p_curr[1];
    g_data.b_act_power  = p_act[1];
    g_data.b_aprt_power = p_aprt[1];
    g_data.b_pf         = p_pf[1];
    g_data.b_freq       = freq;

    g_data.c_voltage    = p_volt[2];
    g_data.c_current    = p_curr[2];
    g_data.c_act_power  = p_act[2];
    g_data.c_aprt_power = p_aprt[2];
    g_data.c_pf         = p_pf[2];
    g_data.c_freq       = freq;

    g_data.total_act_power  = total_act_power;
    g_data.total_aprt_power = total_aprt;
    g_data.total_current    = total_curr;

    if (p->has_import_wh) {
        g_data.total_act_wh = p->total_act_wh;
        g_data.a_total_wh   = p->total_act_wh / 3.0;
        g_data.b_total_wh   = p->total_act_wh / 3.0;
        g_data.c_total_wh   = p->total_act_wh / 3.0;
    }
    if (p->has_export_wh) {
        g_data.total_act_ret_wh = p->total_act_ret_wh;
        g_data.a_total_ret_wh   = p->total_act_ret_wh / 3.0;
        g_data.b_total_ret_wh   = p->total_act_ret_wh / 3.0;
        g_data.c_total_ret_wh   = p->total_act_ret_wh / 3.0;
    }

    g_data.shelly_valid          = true;
    g_data.active_meter_source   = METER_SRC_HICHI;
    g_data.shelly_last_update_ms = now_ms;
    g_data.hichi_last_rx_ms      = now_ms;
    g_data.hichi_rx_frames++;
    g_data.sh_err[0]             = '\0';
    DATA_UNLOCK();
}

/* Invalidate the meter data when no power value arrived within POWER_TIMEOUT_MS */
static void check_power_timeout(void)
{
    int64_t now_ms = esp_timer_get_time() / 1000LL;
    if (!DATA_LOCK()) return;
    if ((now_ms - g_data.shelly_last_update_ms) > POWER_TIMEOUT_MS) {
        bool no_power = s_last_no_power_ms >= 0 &&
                        (now_ms - s_last_no_power_ms) <= POWER_TIMEOUT_MS;
        g_data.shelly_valid        = false;
        g_data.active_meter_source = METER_SRC_NONE;
        strlcpy(g_data.sh_err,
                no_power ? "Zähler sendet keine Leistung, PIN/InF prüfen"
                         : "Keine Daten vom Lesekopf",
                sizeof(g_data.sh_err));
    }
    DATA_UNLOCK();
}

static void process_sml_frame(const uint8_t *frame, size_t len)
{
    if (len < 16) return;

    /* Verify CRC-16/X25 over bytes [0 .. len-3] */
    uint16_t calc_crc = sml_crc16(frame, len - 2);
    uint16_t rx_be = ((uint16_t)frame[len - 2] << 8) | frame[len - 1];
    uint16_t rx_le = ((uint16_t)frame[len - 1] << 8) | frame[len - 2];
    if (calc_crc != rx_be && calc_crc != rx_le) {
        ESP_LOGW(TAG, "SML CRC mismatch: calc=0x%04X rx=0x%04X (len=%u)",
                 calc_crc, rx_be, (unsigned)len);
        if (DATA_LOCK()) {
            g_data.hichi_crc_errors++;
            DATA_UNLOCK();
        }
        return;
    }

    uint8_t pad_bytes = frame[len - 3];
    size_t body_end = len - 8; /* strip 8-byte end escape + pad + crc */
    if (pad_bytes < body_end) {
        body_end -= pad_bytes;
    }

    hichi_parsed_t parsed;
    memset(&parsed, 0, sizeof(parsed));

    size_t pos = 8; /* skip 8-byte start escape */
    while (pos < body_end) {
        if (!sml_walk_element(frame, body_end, &pos, 0, &parsed)) {
            break;
        }
    }

    store_hichi_data(&parsed);
}

/* ── FreeRTOS Task ────────────────────────────────────────────────────────── */

typedef enum {
    ST_SYNC = 0,
    ST_BODY,
    ST_END_PAD,
    ST_END_CRC1,
    ST_END_CRC2,
} sml_rx_state_t;

static const uint8_t SML_START_SEQ[8] = { 0x1B, 0x1B, 0x1B, 0x1B, 0x01, 0x01, 0x01, 0x01 };

static void hichi_sml_task(void *arg)
{
    (void)arg;
    static uint8_t frame[SML_FRAME_MAX];
    static uint8_t rx_chunk[128];

    sml_rx_state_t state = ST_SYNC;
    uint8_t sync_pos = 0;
    size_t  frame_len = 0;
    uint8_t esc_cnt = 0;

    ESP_LOGI(TAG, "Hichi SML task started (UART%d, 9600 8N1, RX=GPIO%d, TX=GPIO%d)",
             HICHI_UART_NUM, g_cfg.hichi_rx_gpio, g_cfg.hichi_tx_gpio);

    while (1) {
        int n = uart_read_bytes(HICHI_UART_NUM, rx_chunk, sizeof(rx_chunk), pdMS_TO_TICKS(100));
        check_power_timeout();
        if (n <= 0) continue;

        for (int i = 0; i < n; i++) {
            uint8_t b = rx_chunk[i];

            switch (state) {
            case ST_SYNC:
                if (b == SML_START_SEQ[sync_pos]) {
                    sync_pos++;
                    if (sync_pos == 8) {
                        memcpy(frame, SML_START_SEQ, 8);
                        frame_len = 8;
                        esc_cnt = 0;
                        sync_pos = 0;
                        state = ST_BODY;
                    }
                } else {
                    sync_pos = (b == 0x1B) ? 1 : 0;
                }
                break;

            case ST_BODY:
                if (frame_len >= SML_FRAME_MAX - 4) {
                    ESP_LOGW(TAG, "SML frame overflow, resyncing");
                    state = ST_SYNC;
                    sync_pos = 0;
                    break;
                }
                frame[frame_len++] = b;

                if (esc_cnt == 4) {
                    if (b == 0x1A) {
                        state = ST_END_PAD;
                    } else if (b == 0x1B) {
                        esc_cnt = 5;
                    } else {
                        esc_cnt = 0;
                    }
                } else if (esc_cnt >= 5) {
                    if (b == 0x1B) {
                        esc_cnt++;
                        if (esc_cnt == 8) {
                            /* Escaped literal 1B 1B 1B 1B in payload */
                            frame_len -= 4;
                            esc_cnt = 0;
                        }
                    } else {
                        esc_cnt = 0;
                    }
                } else {
                    esc_cnt = (b == 0x1B) ? (esc_cnt + 1) : 0;
                }
                break;

            case ST_END_PAD:
                frame[frame_len++] = b;
                state = ST_END_CRC1;
                break;

            case ST_END_CRC1:
                frame[frame_len++] = b;
                state = ST_END_CRC2;
                break;

            case ST_END_CRC2:
                frame[frame_len++] = b;
                process_sml_frame(frame, frame_len);
                state = ST_SYNC;
                sync_pos = 0;
                break;
            }
        }
    }
}

void hichi_sml_start(void)
{
    if (!GPIO_IS_VALID_GPIO(g_cfg.hichi_rx_gpio)) {
        ESP_LOGE(TAG, "Invalid Hichi RX GPIO %d — cannot start", g_cfg.hichi_rx_gpio);
        return;
    }

    int tx_pin = GPIO_IS_VALID_OUTPUT_GPIO(g_cfg.hichi_tx_gpio)
                 ? g_cfg.hichi_tx_gpio : UART_PIN_NO_CHANGE;

    uart_config_t uart_cfg = {
        .baud_rate  = HICHI_BAUD_RATE,
        .data_bits  = UART_DATA_8_BITS,
        .parity     = UART_PARITY_DISABLE,
        .stop_bits  = UART_STOP_BITS_1,
        .flow_ctrl  = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };

    ESP_ERROR_CHECK(uart_driver_install(HICHI_UART_NUM, UART_RX_BUF_SIZE, 0, 0, NULL, 0));
    ESP_ERROR_CHECK(uart_param_config(HICHI_UART_NUM, &uart_cfg));
    ESP_ERROR_CHECK(uart_set_pin(HICHI_UART_NUM, tx_pin, g_cfg.hichi_rx_gpio,
                                 UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));

    TaskHandle_t h = NULL;
    BaseType_t rc = xTaskCreate(hichi_sml_task, "hichi_sml",
                                TASK_STACK_SIZE, NULL, TASK_PRIORITY, &h);
    if (rc != pdPASS) {
        ESP_LOGE(TAG, "Failed to create hichi_sml task");
    } else {
        data_store_register_task("hichi_sml", h);
    }
}
