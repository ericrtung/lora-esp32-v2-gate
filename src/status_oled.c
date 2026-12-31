#include "status_oled.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "esp_adc/adc_cali.h"
#include "esp_adc/adc_cali_scheme.h"
#include "esp_adc/adc_oneshot.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_lcd_io_i2c.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_ssd1306.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

enum { WIDTH = 128, HEIGHT = 64, CELL = 6, COLS = WIDTH / CELL };
enum {
    BATTERY_CHANNEL = ADC_CHANNEL_1,
    BATTERY_DIVIDER_HIGH_KOHM = 220,
    BATTERY_DIVIDER_LOW_KOHM = 100,
    BATTERY_MIN_MV = 3000,
    BATTERY_MAX_MV = 4200,
};
static const char *TAG = "status_oled";
static i2c_master_bus_handle_t bus;
static esp_lcd_panel_io_handle_t io;
static esp_lcd_panel_handle_t panel;
static bool panel_needs_init;
static adc_oneshot_unit_handle_t battery_adc;
static adc_cali_handle_t battery_calibration;
static uint8_t pixels[WIDTH * HEIGHT / 8];

static const uint8_t font[95][5] = {
    ['!'-32]={0,0,95}, ['"'-32]={3,0,3}, ['#'-32]={20,127,20,127,20},
    ['$'-32]={36,42,127,42,18}, ['%'-32]={35,19,8,100,98}, ['&'-32]={54,73,85,34,80},
    ['\''-32]={0,3}, ['('-32]={0,28,34,65}, [')'-32]={0,65,34,28},
    ['*'-32]={20,8,62,8,20}, ['+'-32]={8,8,62,8,8}, [','-32]={0,64,32},
    ['-'-32]={8,8,8,8,8}, ['.'-32]={0,64,64}, ['/'-32]={32,16,8,4,2},
    ['0'-32]={62,81,73,69,62}, ['1'-32]={0,66,127,64}, ['2'-32]={98,81,73,73,70},
    ['3'-32]={34,65,73,73,54}, ['4'-32]={24,20,18,127,16}, ['5'-32]={39,69,69,69,57},
    ['6'-32]={62,73,73,73,50}, ['7'-32]={1,113,9,5,3}, ['8'-32]={54,73,73,73,54},
    ['9'-32]={38,73,73,73,62}, [':'-32]={0,36,36}, [';'-32]={0,68,36},
    ['<'-32]={8,20,34,65}, ['='-32]={20,20,20,20,20}, ['>'-32]={65,34,20,8},
    ['?'-32]={2,1,81,9,6}, ['@'-32]={62,65,93,85,30},
    ['A'-32]={126,9,9,9,126}, ['B'-32]={127,73,73,73,54}, ['C'-32]={62,65,65,65,34},
    ['D'-32]={127,65,65,34,28}, ['E'-32]={127,73,73,73,65}, ['F'-32]={127,9,9,9,1},
    ['G'-32]={62,65,73,73,122}, ['H'-32]={127,8,8,8,127}, ['I'-32]={0,65,127,65},
    ['J'-32]={32,64,65,63,1}, ['K'-32]={127,8,20,34,65}, ['L'-32]={127,64,64,64,64},
    ['M'-32]={127,2,12,2,127}, ['N'-32]={127,4,8,16,127}, ['O'-32]={62,65,65,65,62},
    ['P'-32]={127,9,9,9,6}, ['Q'-32]={62,65,81,33,94}, ['R'-32]={127,9,25,41,70},
    ['S'-32]={38,73,73,73,50}, ['T'-32]={1,1,127,1,1}, ['U'-32]={63,64,64,64,63},
    ['V'-32]={31,32,64,32,31}, ['W'-32]={127,32,24,32,127}, ['X'-32]={99,20,8,20,99},
    ['Y'-32]={3,4,120,4,3}, ['Z'-32]={97,81,73,69,67}, ['['-32]={0,127,65,65},
    ['\\'-32]={2,4,8,16,32}, [']'-32]={0,65,65,127}, ['^'-32]={4,2,1,2,4},
    ['_'-32]={64,64,64,64,64}, ['`'-32]={0,1,2},
    ['a'-32]={32,84,84,84,120}, ['b'-32]={127,72,68,68,56}, ['c'-32]={56,68,68,68,40},
    ['d'-32]={56,68,68,72,127}, ['e'-32]={56,84,84,84,24}, ['f'-32]={8,126,9,1,2},
    ['g'-32]={24,164,164,164,124}, ['h'-32]={127,8,4,4,120}, ['i'-32]={0,68,125,64},
    ['j'-32]={64,128,132,125}, ['k'-32]={127,16,40,68}, ['l'-32]={0,65,127,64},
    ['m'-32]={124,4,120,4,120}, ['n'-32]={124,8,4,4,120}, ['o'-32]={56,68,68,68,56},
    ['p'-32]={252,36,36,36,24}, ['q'-32]={24,36,36,36,252}, ['r'-32]={124,8,4,4,8},
    ['s'-32]={72,84,84,84,36}, ['t'-32]={4,63,68,64,32}, ['u'-32]={60,64,64,32,124},
    ['v'-32]={28,32,64,32,28}, ['w'-32]={60,64,48,64,60}, ['x'-32]={68,40,16,40,68},
    ['y'-32]={28,160,160,160,124}, ['z'-32]={68,100,84,76,68},
    ['{'-32]={0,8,54,65}, ['|'-32]={0,0,127}, ['}'-32]={0,65,54,8}, ['~'-32]={8,4,8,16,8},
};

static void draw_text(unsigned page, unsigned column, const char *text, size_t limit)
{
    for (size_t i = 0; i < limit && column + i < COLS && text[i]; ++i) {
        unsigned char c = text[i];
        if (c < 32 || c > 126) {
            c = '?';
        }
        memcpy(&pixels[WIDTH * page + CELL * (column + i)], font[c - 32], sizeof(font[0]));
    }
}

static void draw_line(unsigned page, const char *text)
{
    draw_text(page, 0, text, COLS);
}

static esp_err_t init_panel(void)
{
    ESP_RETURN_ON_ERROR(esp_lcd_panel_reset(panel), TAG, "panel reset");
    return esp_lcd_panel_init(panel);
}

static esp_err_t write_frame(void)
{
    if (panel_needs_init) {
        ESP_RETURN_ON_ERROR(init_panel(), TAG, "panel init");
    }
    ESP_RETURN_ON_ERROR(esp_lcd_panel_draw_bitmap(panel, 0, 0, WIDTH, HEIGHT, pixels),
                        TAG, "frame transfer");
    if (panel_needs_init) {
        ESP_RETURN_ON_ERROR(esp_lcd_panel_disp_on_off(panel, true), TAG, "panel display on");
        panel_needs_init = false;
    }
    return ESP_OK;
}

static esp_err_t draw_frame(void)
{
    esp_err_t err = write_frame();
    if (err != ESP_OK) {
        panel_needs_init = true;
        if (err == ESP_ERR_TIMEOUT || err == ESP_ERR_INVALID_RESPONSE) {
            ESP_RETURN_ON_ERROR(i2c_master_bus_reset(bus), TAG, "I2C bus reset");
            err = write_frame();
        }
    }
    return err;
}

static void init_battery(void)
{
    const adc_oneshot_unit_init_cfg_t unit_config = {
        .unit_id = ADC_UNIT_1,
        .ulp_mode = ADC_ULP_MODE_DISABLE,
    };
    esp_err_t err = adc_oneshot_new_unit(&unit_config, &battery_adc);
    if (err == ESP_OK) {
        const adc_oneshot_chan_cfg_t channel_config = {
            .atten = ADC_ATTEN_DB_12,
            .bitwidth = ADC_BITWIDTH_DEFAULT,
        };
        err = adc_oneshot_config_channel(battery_adc, BATTERY_CHANNEL, &channel_config);
    }
    if (err == ESP_OK) {
        const adc_cali_line_fitting_config_t calibration_config = {
            .unit_id = ADC_UNIT_1,
            .atten = ADC_ATTEN_DB_12,
            .bitwidth = ADC_BITWIDTH_DEFAULT,
            .default_vref = 1100,
        };
        err = adc_cali_create_scheme_line_fitting(&calibration_config,
                                                   &battery_calibration);
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Battery monitor unavailable: %s", esp_err_to_name(err));
    }
}

static int battery_mv_from_adc(int measured_mv)
{
    return (measured_mv * (BATTERY_DIVIDER_HIGH_KOHM + BATTERY_DIVIDER_LOW_KOHM) +
            BATTERY_DIVIDER_LOW_KOHM / 2) / BATTERY_DIVIDER_LOW_KOHM;
}

static int battery_percent_from_mv(int battery_mv)
{
    if (battery_mv <= BATTERY_MIN_MV) {
        return 0;
    }
    if (battery_mv >= BATTERY_MAX_MV) {
        return 100;
    }
    const int range = BATTERY_MAX_MV - BATTERY_MIN_MV;
    return ((battery_mv - BATTERY_MIN_MV) * 100 + range / 2) / range;
}

static int battery_percent(void)
{
    static int last_debug_mv = -1;
    if (!battery_adc || !battery_calibration) {
        return -1;
    }
    int64_t raw_total = 0;
    for (unsigned i = 0; i < 16; ++i) {
        int raw;
        esp_err_t err = adc_oneshot_read(battery_adc, BATTERY_CHANNEL, &raw);
        if (err != ESP_OK) {
            return -1;
        }
        raw_total += raw;
    }
    int measured_mv;
    if (adc_cali_raw_to_voltage(battery_calibration, (int)(raw_total / 16),
                                &measured_mv) != ESP_OK) {
        return -1;
    }
    int battery_mv = battery_mv_from_adc(measured_mv);
    int difference = last_debug_mv < 0 ? battery_mv : battery_mv - last_debug_mv;
    if (difference < 0) {
        difference = -difference;
    }
    if (last_debug_mv < 0 || difference >= 50) {
        ESP_LOGI(TAG, "Battery ADC: raw=%d, sensed=%d mV, battery=%d mV",
                 (int)(raw_total / 16), measured_mv, battery_mv);
        last_debug_mv = battery_mv;
    }
    return battery_percent_from_mv(battery_mv);
}

static esp_err_t create_panel(void)
{
    const i2c_master_bus_config_t bus_config = {
        .i2c_port = 0, .sda_io_num = 4, .scl_io_num = 15,
        .clk_source = I2C_CLK_SRC_DEFAULT, .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    ESP_RETURN_ON_ERROR(i2c_new_master_bus(&bus_config, &bus), TAG, "I2C bus");

    const esp_lcd_panel_io_i2c_config_t io_config = {
        .dev_addr = 0x3c, .scl_speed_hz = 100000, .transaction_timeout_ms = 100,
        .control_phase_bytes = 1, .dc_bit_offset = 6, .lcd_cmd_bits = 8, .lcd_param_bits = 8,
    };
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_io_i2c(bus, &io_config, &io), TAG, "panel I/O");

    esp_lcd_panel_ssd1306_config_t ssd1306_config = { .height = HEIGHT };
    const esp_lcd_panel_dev_config_t panel_config = {
        .reset_gpio_num = 16, .bits_per_pixel = 1, .vendor_config = &ssd1306_config,
    };
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_ssd1306(io, &panel_config, &panel), TAG, "panel");
    ESP_RETURN_ON_ERROR(init_panel(), TAG, "panel init");
    return esp_lcd_panel_disp_on_off(panel, true);
}

esp_err_t status_oled_init(void)
{
    const gpio_config_t power_config = {
        .pin_bit_mask = 1ULL << GPIO_NUM_21,
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&power_config), TAG, "Vext GPIO");
    ESP_RETURN_ON_ERROR(gpio_set_level(GPIO_NUM_21, 0), TAG, "enable active-low Vext");
    ESP_RETURN_ON_ERROR(create_panel(), TAG, "panel setup");
    init_battery();
    return ESP_OK;
}

esp_err_t status_oled_set_awake(bool awake)
{
    if (awake) {
        // Reset the controller's addressing and scan alignment with the next frame.
        panel_needs_init = true;
        return ESP_OK;
    }
    memset(pixels, 0, sizeof(pixels));
    return draw_frame();
}

esp_err_t status_oled_show(const char *ssid, const char *ipv4, const char *radio,
                          const char *short_key, const char *name, uint32_t heard)
{
    char line[96];
    int battery = battery_percent();
    memset(pixels, 0, sizeof(pixels));

    snprintf(line, sizeof(line), battery >= 0 ? "%d%%" : "--%%", battery);
    unsigned battery_column = COLS - strlen(line);
    draw_text(0, battery_column, line, strlen(line));

    const char *wifi_status = ssid;
    if (strcmp(ssid, "Connecting") == 0) {
        wifi_status = "Init";
    } else if (strcmp(ssid, "Reconnecting") == 0) {
        wifi_status = "Retry";
    }
    snprintf(line, sizeof(line), "WiFi: %s", wifi_status);
    draw_text(0, 0, line, battery_column);
    if (strlen(line) > battery_column) {
        draw_line(1, line + battery_column);
    }
    snprintf(line, sizeof(line), "IP: %s", ipv4);
    draw_line(2, line);
    draw_line(3, radio);
    snprintf(line, sizeof(line), "KeyID: %s", short_key);
    draw_line(4, line);
    snprintf(line, sizeof(line), "Name: %s", name);
    draw_line(5, line);
    snprintf(line, sizeof(line), "Messages: %" PRIu32, heard);
    draw_line(6, line);
    return draw_frame();
}
