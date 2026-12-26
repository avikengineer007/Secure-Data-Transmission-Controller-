#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "esp_log.h"
#include "sdtc_crypto.h"

static const char *TAG = "SDTC_NODE";

extern "C" void app_main(void) {
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    sdtc_identity_t ident;
    if (!sdtc_nvs_init_identity(&ident)) {
        ESP_LOGE(TAG, "Failed to initialize NVS identity; failing closed.");
        return;
    }

    // Never log private keys! Only log non-secret boot counter.
    ESP_LOGI(TAG, "SDTC ESP32 Node booted. boot_counter=%lu", (unsigned long)ident.boot_counter);

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
