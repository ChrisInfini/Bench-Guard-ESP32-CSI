#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_event.h"
#include "esp_http_client.h"
#include "esp_crt_bundle.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_now.h"
#include "esp_timer.h"
#include "esp_sntp.h"
#include "nvs_flash.h"
#include "model.h"
#include "model.h"

static const char *TAG = "bench_guard";
static const uint8_t sender_mac[6] = {0x1a,0,0,0,0,0};
#define RAW_BYTES (BG_DIM / 2 * 2)
#define BINS (BG_DIM / 2)
#define BUCKET_US 5000000LL
typedef struct { int8_t raw[RAW_BYTES]; } packet_t;
typedef struct { int count; double sum[BINS], square[BINS]; } bucket_t;
static QueueHandle_t packets, events;
static volatile bool connected;
static volatile bool clock_ready;
static const char *safe_label = "safe";
static const char *candidate_label, *active_label;
static int candidate_count, safe_count;
static bool armed;

static void time_sync(struct timeval *tv) { (void)tv; clock_ready = true; }

static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) esp_wifi_connect();
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        connected = false;
        ESP_LOGW(TAG, "Wi-Fi disconnected, reconnecting");
        esp_wifi_connect();
    }
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        wifi_ap_record_t ap;
        if (esp_wifi_sta_get_ap_info(&ap) != ESP_OK || ap.primary != 11) {
            connected = false;
            ESP_LOGE(TAG, "Router must be on channel 11; detection disabled");
            return;
        }
        connected = true;
        ESP_LOGI(TAG, "Wi-Fi connected on channel 11");
    }
}

static void csi_cb(void *ctx, wifi_csi_info_t *info)
{
    (void)ctx;
    if (!connected || !info || !info->buf || info->len != RAW_BYTES ||
        memcmp(info->mac, sender_mac, sizeof(sender_mac))) return;
    packet_t p;
    memcpy(p.raw, info->buf, sizeof(p.raw));
    xQueueSend(packets, &p, 0);  // Never block the Wi-Fi task.
}

static void add_packet(bucket_t *b, const packet_t *p)
{
    float amps[BINS], total = 0;
    int active = 0;
    for (int i=0; i<BINS; i++) {
        float a = p->raw[2*i], c = p->raw[2*i+1];
        amps[i] = sqrtf(a*a+c*c);
        if (amps[i] > 0) { total += amps[i]; active++; }
    }
    if (!active || !total) return;
    float norm = total / active;
    for (int i=0; i<BINS; i++) {
        double v = amps[i] / norm;
        b->sum[i] += v;
        b->square[i] += v*v;
    }
    b->count++;
}

static const char *classify(bucket_t *b, int *counts)
{
    float x[BG_DIM];
    double sums[BINS] = {0}, squares[BINS] = {0};
    int n=0;
    for (int j=0; j<4; j++) {
        n += b[j].count;
        for (int i=0; i<BINS; i++) {
            sums[i] += b[j].sum[i];
            squares[i] += b[j].square[i];
        }
    }
    if (n < 100) return NULL;
    for (int i=0; i<BINS; i++) {
        double mean = sums[i]/n, var = squares[i]/n - mean*mean;
        x[i] = ((float)mean - bg_mean[i])/bg_std[i];
        x[BINS+i] = (sqrtf((float)(var > 0 ? var : 0)) - bg_mean[BINS+i])/bg_std[BINS+i];
    }
    float best[BG_K];
    int ids[BG_K];
    for (int k=0; k<BG_K; k++) { best[k]=INFINITY; ids[k]=-1; }
    for (int s=0; s<BG_SAMPLES; s++) {
        float d=0;
        for (int i=0; i<BG_DIM; i++) {
            float v=x[i]-bg_samples[s][i]; d += v*v;
        }
        for (int k=0; k<BG_K; k++) if (d < best[k]) {
            for (int z=BG_K-1; z>k; z--) { best[z]=best[z-1]; ids[z]=ids[z-1]; }
            best[k]=d; ids[k]=bg_label_id[s]; break;
        }
    }
    float distances[BG_CLASSES] = {0};
    memset(counts, 0, BG_CLASSES*sizeof(int));
    for (int k=0; k<BG_K; k++) if (ids[k]>=0) {
        counts[ids[k]]++; distances[ids[k]] += best[k];
    }
    int winner=0;
    for (int i=1; i<BG_CLASSES; i++)
        if (counts[i]>counts[winner] || (counts[i]==counts[winner] &&
            distances[i]<distances[winner])) winner=i;
    return bg_labels[winner];
}

static void notify_task(void *arg)
{
    (void)arg;
    const char *label;
    while (xQueueReceive(events, &label, portMAX_DELAY)) {
        if (!CONFIG_BG_BLYNK_TOKEN[0]) { ESP_LOGW(TAG, "Blynk token missing"); continue; }
        for (int i=0; i<30 && (!connected || !clock_ready); i++) vTaskDelay(pdMS_TO_TICKS(1000));
        char url[512];
        // Labels and event code are fixed configuration values. Never print the token.
        int len=snprintf(url, sizeof(url),
            "https://%s/external/api/logEvent?token=%s&code=%s&description=Possible%%20bench%%20tamper%%20%s",
            CONFIG_BG_BLYNK_HOST, CONFIG_BG_BLYNK_TOKEN, CONFIG_BG_EVENT, label);
        if (len < 0 || len >= sizeof(url) || !connected || !clock_ready) {
            ESP_LOGW(TAG, "Cannot send event, check Wi-Fi and time"); continue;
        }
        esp_http_client_config_t cfg = {.url=url, .crt_bundle_attach=esp_crt_bundle_attach,
                                        .timeout_ms=12000, .disable_auto_redirect=true};
        esp_http_client_handle_t client=esp_http_client_init(&cfg);
        if (!client) continue;
        esp_err_t err=esp_http_client_perform(client);
        int status=esp_http_client_get_status_code(client);
        ESP_LOGI(TAG, "Blynk request result %s HTTP %d", esp_err_to_name(err), status);
        esp_http_client_cleanup(client);
    }
    vTaskDelete(NULL);
}

static void detect_task(void *arg)
{
    (void)arg;
    static bucket_t buckets[4];
    packet_t p;
    int slot=0, complete=0;
    int64_t start=esp_timer_get_time(), last_packet=0;
    while (true) {
        bool got=xQueueReceive(packets, &p, pdMS_TO_TICKS(100));
        int64_t now=esp_timer_get_time();
        if (got) last_packet=now;
        if (!connected || (last_packet && now-last_packet>25000000LL)) {
            memset(buckets, 0, sizeof(buckets)); complete=0; armed=false;
            candidate_count=safe_count=0; candidate_label=active_label=NULL;
            start=now; last_packet=0;
        }
        while (now-start >= BUCKET_US) {
            start += BUCKET_US;
            if (complete<4) complete++;
            if (complete==4) {
                int counts[BG_CLASSES];
                const char *label=classify(buckets, counts);
                if (label) {
                    bool safe=!strcmp(label, safe_label);
                    ESP_LOGI(TAG, "20s prediction %s, armed=%d", label, armed);
                    if (safe) {
                        candidate_count=0; candidate_label=NULL;
                        if (++safe_count >= 2) { armed=true; active_label=NULL; safe_count=0; }
                    } else {
                        safe_count=0;
                        if (armed && !active_label) {
                            if (candidate_label==label) candidate_count++;
                            else { candidate_label=label; candidate_count=1; }
                            if (candidate_count>=2) {
                                active_label=label;
                                if (xQueueSend(events, &label, 0)!=pdTRUE)
                                    ESP_LOGW(TAG, "Event queue full");
                            }
                        }
                    }
                }
            }
            slot=(slot+1)%4;
            memset(&buckets[slot], 0, sizeof(buckets[slot]));
            // Four complete buckets are needed before the next classification.
            if (complete==4) complete=3;
        }
        if (got && connected) add_packet(&buckets[slot], &p);
    }
}

void app_main(void)
{
    esp_err_t err=nvs_flash_init();
    if (err==ESP_ERR_NVS_NO_FREE_PAGES || err==ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase()); err=nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init=WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    packets=xQueueCreate(32, sizeof(packet_t));
    events=xQueueCreate(4, sizeof(const char *));
    if (!packets || !events) { ESP_LOGE(TAG, "Queue allocation failed"); return; }
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event, NULL));
    wifi_config_t cfg={0};
    snprintf((char *)cfg.sta.ssid, sizeof(cfg.sta.ssid), "%s", CONFIG_BG_WIFI_SSID);
    snprintf((char *)cfg.sta.password, sizeof(cfg.sta.password), "%s", CONFIG_BG_WIFI_PASSWORD);
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &cfg));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    ESP_ERROR_CHECK(esp_now_init());
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));
    wifi_csi_config_t csi={.lltf_en=true, .htltf_en=true, .stbc_htltf2_en=true,
        .ltf_merge_en=true, .channel_filter_en=true, .manu_scale=false, .shift=false};
    ESP_ERROR_CHECK(esp_wifi_set_csi_config(&csi));
    ESP_ERROR_CHECK(esp_wifi_set_csi_rx_cb(csi_cb, NULL));
    ESP_ERROR_CHECK(esp_wifi_set_csi(true));
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
    sntp_set_time_sync_notification_cb(time_sync);
    esp_sntp_init();
    xTaskCreate(detect_task, "detect", 12288, NULL, 5, NULL);
    xTaskCreate(notify_task, "notify", 8192, NULL, 4, NULL);
}
