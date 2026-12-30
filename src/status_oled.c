#include "status_oled.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "esp_check.h"
#include "esp_lcd_io_i2c.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_ssd1306.h"

enum { WIDTH = 128, HEIGHT = 64, CELL = 6, COLS = WIDTH / CELL };
static const char *TAG = "status_oled";
static esp_lcd_panel_handle_t panel;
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

static void draw_line(unsigned page, const char *text)
{
    for (size_t i = 0; i < COLS && text[i]; ++i) {
        unsigned char c = text[i];
        if (c < 32 || c > 126) {
            c = '?';
        }
        memcpy(&pixels[WIDTH * page + CELL * i], font[c - 32], sizeof(font[0]));
    }
}

esp_err_t status_oled_init(void)
{
    const gpio_config_t power_config = {
        .pin_bit_mask = 1ULL << GPIO_NUM_21,
        .mode = GPIO_MODE_OUTPUT,
    };
    ESP_RETURN_ON_ERROR(gpio_config(&power_config), TAG, "Vext GPIO");
    ESP_RETURN_ON_ERROR(gpio_set_level(GPIO_NUM_21, 0), TAG, "enable active-low Vext");

    i2c_master_bus_handle_t bus;
    const i2c_master_bus_config_t bus_config = {
        .i2c_port = 0, .sda_io_num = 4, .scl_io_num = 15,
        .clk_source = I2C_CLK_SRC_DEFAULT, .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    ESP_RETURN_ON_ERROR(i2c_new_master_bus(&bus_config, &bus), TAG, "I2C bus");

    esp_lcd_panel_io_handle_t io;
    const esp_lcd_panel_io_i2c_config_t io_config = {
        .dev_addr = 0x3c, .scl_speed_hz = 400000, .transaction_timeout_ms = 100,
        .control_phase_bytes = 1, .dc_bit_offset = 6, .lcd_cmd_bits = 8, .lcd_param_bits = 8,
    };
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_io_i2c(bus, &io_config, &io), TAG, "panel I/O");

    esp_lcd_panel_ssd1306_config_t ssd1306_config = { .height = HEIGHT };
    const esp_lcd_panel_dev_config_t panel_config = {
        .reset_gpio_num = 16, .bits_per_pixel = 1, .vendor_config = &ssd1306_config,
    };
    ESP_RETURN_ON_ERROR(esp_lcd_new_panel_ssd1306(io, &panel_config, &panel), TAG, "panel");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_reset(panel), TAG, "panel reset");
    ESP_RETURN_ON_ERROR(esp_lcd_panel_init(panel), TAG, "panel init");
    return esp_lcd_panel_disp_on_off(panel, true);
}

esp_err_t status_oled_show(const char *ssid, const char *ipv4, const char *radio,
                          const char *short_key, uint32_t heard)
{
    char line[COLS + 1];
    memset(pixels, 0, sizeof(pixels));
    draw_line(0, "Wi-Fi:");
    draw_line(1, ssid);
    if (strlen(ssid) > COLS) {
        draw_line(2, ssid + COLS);
    }
    snprintf(line, sizeof(line), "IP: %s", ipv4);
    draw_line(3, line);
    draw_line(4, radio);
    snprintf(line, sizeof(line), "Key ID: %s", short_key);
    draw_line(5, line);
    draw_line(6, "Messages heard:");
    snprintf(line, sizeof(line), "%" PRIu32, heard);
    draw_line(7, line);
    return esp_lcd_panel_draw_bitmap(panel, 0, 0, WIDTH, HEIGHT, pixels);
}
