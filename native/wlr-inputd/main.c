#define _GNU_SOURCE

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>
#include <xkbcommon/xkbcommon-keysyms.h>

#include "wlr-virtual-pointer-unstable-v1-client-protocol.h"
#include "virtual-keyboard-unstable-v1-client-protocol.h"

/* Linux input-event-codes for mouse buttons */
#define LINUX_BTN_LEFT    272
#define LINUX_BTN_RIGHT   273
#define LINUX_BTN_MIDDLE  274
#define LINUX_BTN_SIDE    275
#define LINUX_BTN_EXTRA   276

/* XKB modifier bitmasks in standard pc105 "us" keymap */
#define MOD_BIT_SHIFT  1u
#define MOD_BIT_CAPS   2u
#define MOD_BIT_CTRL   4u
#define MOD_BIT_ALT    8u
#define MOD_BIT_SUPER  64u

#define MAX_CLIENTS       64
#define MAX_LINE_BYTES    (2 * 1024 * 1024)
#define UNICODE_BATCH_MAX 36
static const int SAFE_UNICODE_EVDEV[UNICODE_BATCH_MAX] = {
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, /* Q..P */
    30, 31, 32, 33, 34, 35, 36, 37, 38,     /* A..L */
    44, 45, 46, 47, 48, 49, 50,             /* Z..M */
    2,  3,  4,  5,  6,  7,  8,  9,  10, 11  /* 1..0 */
};

struct client_conn {
    int fd;
    char *buf;
    size_t len;
    size_t cap;
};

struct inputd_state {
    struct wl_display *display;
    struct wl_registry *registry;
    struct wl_seat *seat;
    struct wl_output *output;
    struct zwlr_virtual_pointer_manager_v1 *ptr_mgr;
    uint32_t ptr_mgr_version;
    struct zwlr_virtual_pointer_v1 *vptr;
    struct zwp_virtual_keyboard_manager_v1 *kbd_mgr;
    struct zwp_virtual_keyboard_v1 *vkbd;

    struct xkb_context *xkb_ctx;
    struct xkb_keymap *us_keymap;
    char *us_keymap_str;
    size_t us_keymap_size; /* includes trailing '\0' */

    int width;
    int height;
    bool output_detected;
    bool extent_overridden;
    double cur_x;
    double cur_y;

    uint32_t mods_depressed;
    uint32_t mods_locked;
    bool temp_shift_active;
    uint32_t temp_shift_evdev_kc;
};

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint32_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ms = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    return (uint32_t)ms;
}

static void sleep_ms(double ms) {
    if (ms <= 0.0) {
        return;
    }
    struct timespec req, rem;
    time_t sec = (time_t)(ms / 1000.0);
    double rem_ms = ms - (double)sec * 1000.0;
    long nsec = (long)(rem_ms * 1000000.0);
    if (nsec < 0) nsec = 0;
    if (nsec >= 1000000000L) {
        sec += 1;
        nsec -= 1000000000L;
    }
    req.tv_sec = sec;
    req.tv_nsec = nsec;
    while (clock_nanosleep(CLOCK_MONOTONIC, 0, &req, &rem) == EINTR) {
        if (g_stop) break;
        req = rem;
    }
}

static double clamp_d(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static int create_anon_fd(const char *name, const char *data, size_t size) {
    int fd = -1;
#ifdef MFD_CLOEXEC
    fd = memfd_create(name, MFD_CLOEXEC);
#endif
    if (fd < 0) {
        char tmpl[] = "/tmp/wlr-inputd-keymap-XXXXXX";
        fd = mkostemp(tmpl, O_CLOEXEC);
        if (fd >= 0) {
            unlink(tmpl);
        }
    }
    if (fd < 0) {
        return -1;
    }
    size_t off = 0;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    lseek(fd, 0, SEEK_SET);
    return fd;
}

static bool install_keymap_str(struct inputd_state *st, const char *km_str, size_t km_size_with_nul,
                               uint32_t depressed, uint32_t locked) {
    int fd = create_anon_fd("wlr-inputd-xkb", km_str, km_size_with_nul);
    if (fd < 0) {
        return false;
    }
    zwp_virtual_keyboard_v1_keymap(
        st->vkbd,
        WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1,
        fd,
        (uint32_t)km_size_with_nul
    );
    zwp_virtual_keyboard_v1_modifiers(st->vkbd, depressed, 0, locked, 0);
    wl_display_roundtrip(st->display);
    close(fd);
    return true;
}

/* ---------------- Wayland Listeners ---------------- */

static void output_handle_geometry(void *data, struct wl_output *wl_output,
                                   int32_t x, int32_t y, int32_t phys_w, int32_t phys_h,
                                   int32_t subpixel, const char *make, const char *model,
                                   int32_t transform) {
    (void)data; (void)wl_output; (void)x; (void)y; (void)phys_w; (void)phys_h;
    (void)subpixel; (void)make; (void)model; (void)transform;
}

static void output_handle_mode(void *data, struct wl_output *wl_output,
                               uint32_t flags, int32_t width, int32_t height,
                               int32_t refresh) {
    (void)wl_output; (void)refresh;
    struct inputd_state *st = (struct inputd_state *)data;
    if ((flags & WL_OUTPUT_MODE_CURRENT) && width > 0 && height > 0) {
        if (!st->extent_overridden) {
            bool first = !st->output_detected;
            st->width = width;
            st->height = height;
            st->output_detected = true;
            if (first) {
                st->cur_x = (double)width / 2.0;
                st->cur_y = (double)height / 2.0;
            } else {
                st->cur_x = clamp_d(st->cur_x, 0.0, (double)(st->width - 1));
                st->cur_y = clamp_d(st->cur_y, 0.0, (double)(st->height - 1));
            }
        }
    }
}

static void output_handle_done(void *data, struct wl_output *wl_output) {
    (void)data; (void)wl_output;
}

static void output_handle_scale(void *data, struct wl_output *wl_output, int32_t factor) {
    (void)data; (void)wl_output; (void)factor;
}

static void output_handle_name(void *data, struct wl_output *wl_output, const char *name) {
    (void)data; (void)wl_output; (void)name;
}

static void output_handle_description(void *data, struct wl_output *wl_output, const char *desc) {
    (void)data; (void)wl_output; (void)desc;
}

static const struct wl_output_listener output_listener = {
    .geometry = output_handle_geometry,
    .mode = output_handle_mode,
    .done = output_handle_done,
    .scale = output_handle_scale,
    .name = output_handle_name,
    .description = output_handle_description,
};

static void registry_handle_global(void *data, struct wl_registry *registry,
                                   uint32_t name, const char *interface, uint32_t version) {
    struct inputd_state *st = (struct inputd_state *)data;
    if (strcmp(interface, wl_seat_interface.name) == 0) {
        if (!st->seat) {
            uint32_t v = version < 5 ? version : 5;
            st->seat = wl_registry_bind(registry, name, &wl_seat_interface, v);
        }
    } else if (strcmp(interface, wl_output_interface.name) == 0) {
        if (!st->output) {
            uint32_t v = version < 4 ? version : 4;
            st->output = wl_registry_bind(registry, name, &wl_output_interface, v);
            wl_output_add_listener(st->output, &output_listener, st);
        }
    } else if (strcmp(interface, zwlr_virtual_pointer_manager_v1_interface.name) == 0) {
        uint32_t v = version < 2 ? version : 2;
        st->ptr_mgr_version = v;
        st->ptr_mgr = wl_registry_bind(registry, name, &zwlr_virtual_pointer_manager_v1_interface, v);
    } else if (strcmp(interface, zwp_virtual_keyboard_manager_v1_interface.name) == 0) {
        st->kbd_mgr = wl_registry_bind(registry, name, &zwp_virtual_keyboard_manager_v1_interface, 1);
    }
}

static void registry_handle_global_remove(void *data, struct wl_registry *registry, uint32_t name) {
    (void)data; (void)registry; (void)name;
}

static const struct wl_registry_listener registry_listener = {
    .global = registry_handle_global,
    .global_remove = registry_handle_global_remove,
};

/* ---------------- Dependency-Free JSON Helpers ---------------- */

static const char *json_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    return p;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t encode_utf8_cp(uint32_t cp, char *out) {
    if (cp <= 0x7F) {
        out[0] = (char)cp;
        return 1;
    } else if (cp <= 0x7FF) {
        out[0] = (char)(0xC0 | ((cp >> 6) & 0x1F));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    } else if (cp <= 0xFFFF) {
        out[0] = (char)(0xE0 | ((cp >> 12) & 0x0F));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    } else if (cp <= 0x10FFFF) {
        out[0] = (char)(0xF0 | ((cp >> 18) & 0x07));
        out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[3] = (char)(0x80 | (cp & 0x3F));
        return 4;
    }
    return 0;
}

static bool parse_u16_hex(const char *p, uint16_t *out) {
    int h0 = hex_val(p[0]);
    int h1 = hex_val(p[1]);
    int h2 = hex_val(p[2]);
    int h3 = hex_val(p[3]);
    if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return false;
    *out = (uint16_t)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
    return true;
}

/* Parses a JSON string literal starting at *pp == '"', returns malloc'd UTF-8 string. */
static char *json_parse_string_alloc(const char **pp) {
    const char *p = json_skip_ws(*pp);
    if (*p != '"') return NULL;
    p++;

    size_t cap = 64;
    size_t len = 0;
    char *buf = malloc(cap);
    if (!buf) return NULL;

    while (*p && *p != '"') {
        if (len + 8 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        if (*p == '\\') {
            p++;
            if (!*p) {
                free(buf);
                return NULL;
            }
            switch (*p) {
                case '"':  buf[len++] = '"';  p++; break;
                case '\\': buf[len++] = '\\'; p++; break;
                case '/':  buf[len++] = '/';  p++; break;
                case 'b':  buf[len++] = '\b'; p++; break;
                case 'f':  buf[len++] = '\f'; p++; break;
                case 'n':  buf[len++] = '\n'; p++; break;
                case 'r':  buf[len++] = '\r'; p++; break;
                case 't':  buf[len++] = '\t'; p++; break;
                case 'u': {
                    p++;
                    uint16_t u1 = 0;
                    if (!p[0] || !p[1] || !p[2] || !p[3] || !parse_u16_hex(p, &u1)) {
                        free(buf);
                        return NULL;
                    }
                    p += 4;
                    uint32_t cp = u1;
                    if (u1 >= 0xD800 && u1 <= 0xDBFF && p[0] == '\\' && p[1] == 'u') {
                        uint16_t u2 = 0;
                        if (p[2] && p[3] && p[4] && p[5] && parse_u16_hex(p + 2, &u2) &&
                            u2 >= 0xDC00 && u2 <= 0xDFFF) {
                            cp = 0x10000u + (((uint32_t)(u1 - 0xD800) << 10) | (uint32_t)(u2 - 0xDC00));
                            p += 6;
                        }
                    }
                    len += encode_utf8_cp(cp, buf + len);
                    break;
                }
                default:
                    buf[len++] = *p++;
                    break;
            }
        } else {
            buf[len++] = *p++;
        }
    }

    if (*p != '"') {
        free(buf);
        return NULL;
    }
    p++;
    buf[len] = '\0';
    *pp = p;
    return buf;
}

static bool json_skip_value(const char **pp) {
    const char *p = json_skip_ws(*pp);
    if (*p == '"') {
        char *s = json_parse_string_alloc(&p);
        if (!s) return false;
        free(s);
        *pp = p;
        return true;
    } else if (*p == '{') {
        p++;
        p = json_skip_ws(p);
        if (*p == '}') {
            *pp = p + 1;
            return true;
        }
        while (*p) {
            char *k = json_parse_string_alloc(&p);
            if (!k) return false;
            free(k);
            p = json_skip_ws(p);
            if (*p != ':') return false;
            p++;
            if (!json_skip_value(&p)) return false;
            p = json_skip_ws(p);
            if (*p == ',') {
                p++;
                continue;
            } else if (*p == '}') {
                *pp = p + 1;
                return true;
            } else {
                return false;
            }
        }
        return false;
    } else if (*p == '[') {
        p++;
        p = json_skip_ws(p);
        if (*p == ']') {
            *pp = p + 1;
            return true;
        }
        while (*p) {
            if (!json_skip_value(&p)) return false;
            p = json_skip_ws(p);
            if (*p == ',') {
                p++;
                continue;
            } else if (*p == ']') {
                *pp = p + 1;
                return true;
            } else {
                return false;
            }
        }
        return false;
    } else if (strncmp(p, "true", 4) == 0) {
        *pp = p + 4;
        return true;
    } else if (strncmp(p, "false", 5) == 0) {
        *pp = p + 5;
        return true;
    } else if (strncmp(p, "null", 4) == 0) {
        *pp = p + 4;
        return true;
    } else if (*p == '-' || (*p >= '0' && *p <= '9')) {
        char *end = NULL;
        errno = 0;
        (void)strtod(p, &end);
        if (end == p) return false;
        *pp = end;
        return true;
    }
    return false;
}

static const char *json_find_field(const char *json, const char *target_key) {
    const char *p = json_skip_ws(json);
    if (*p != '{') return NULL;
    p++;
    p = json_skip_ws(p);
    if (*p == '}') return NULL;

    while (*p) {
        char *key = json_parse_string_alloc(&p);
        if (!key) return NULL;
        p = json_skip_ws(p);
        if (*p != ':') {
            free(key);
            return NULL;
        }
        p++;
        p = json_skip_ws(p);
        if (strcmp(key, target_key) == 0) {
            free(key);
            return p;
        }
        free(key);
        if (!json_skip_value(&p)) return NULL;
        p = json_skip_ws(p);
        if (*p == ',') {
            p++;
            continue;
        } else if (*p == '}') {
            return NULL;
        } else {
            return NULL;
        }
    }
    return NULL;
}

static char *json_get_string_alloc(const char *json, const char *key) {
    const char *v = json_find_field(json, key);
    if (!v || *v != '"') return NULL;
    return json_parse_string_alloc(&v);
}

static bool json_get_string_buf(const char *json, const char *key, char *out, size_t out_cap) {
    char *s = json_get_string_alloc(json, key);
    if (!s) return false;
    snprintf(out, out_cap, "%s", s);
    free(s);
    return true;
}

static bool json_get_double(const char *json, const char *key, double *out) {
    const char *v = json_find_field(json, key);
    if (!v) return false;
    char *end = NULL;
    errno = 0;
    double val = strtod(v, &end);
    if (end == v || errno == ERANGE || !isfinite(val)) return false;
    *out = val;
    return true;
}

static bool json_get_int(const char *json, const char *key, int *out) {
    double d = 0.0;
    if (!json_get_double(json, key, &d)) return false;
    *out = (int)llround(d);
    return true;
}

struct vec3 {
    double a;
    double b;
    double c;
};

/* Parses a 2D number array [[a, b, c], ...] for field `key`. */
static int json_get_2d_array(const char *json, const char *key, struct vec3 **out_items) {
    const char *p = json_find_field(json, key);
    if (!p || *p != '[') return -1;
    p++;
    p = json_skip_ws(p);
    if (*p == ']') {
        *out_items = NULL;
        return 0;
    }

    size_t cap = 64;
    size_t count = 0;
    struct vec3 *arr = malloc(cap * sizeof(*arr));
    if (!arr) return -1;

    while (*p) {
        p = json_skip_ws(p);
        if (*p != '[') {
            free(arr);
            return -1;
        }
        p++;
        double vals[3] = {0.0, 0.0, 0.0};
        int cols = 0;
        p = json_skip_ws(p);
        while (*p && *p != ']') {
            char *end = NULL;
            errno = 0;
            double v = strtod(p, &end);
            if (end == p || errno == ERANGE || !isfinite(v)) {
                free(arr);
                return -1;
            }
            if (cols < 3) {
                vals[cols] = v;
            }
            cols++;
            p = json_skip_ws(end);
            if (*p == ',') {
                p++;
                p = json_skip_ws(p);
            } else if (*p == ']') {
                break;
            } else {
                free(arr);
                return -1;
            }
        }
        if (*p != ']' || cols < 2) {
            free(arr);
            return -1;
        }
        p++;

        if (count >= cap) {
            cap *= 2;
            struct vec3 *na = realloc(arr, cap * sizeof(*na));
            if (!na) {
                free(arr);
                return -1;
            }
            arr = na;
        }
        arr[count].a = vals[0];
        arr[count].b = vals[1];
        arr[count].c = vals[2];
        count++;

        p = json_skip_ws(p);
        if (*p == ',') {
            p++;
            continue;
        } else if (*p == ']') {
            *out_items = arr;
            return (int)count;
        } else {
            free(arr);
            return -1;
        }
    }

    free(arr);
    return -1;
}

/* ---------------- UTF-8 Decoder ---------------- */

static int decode_utf8_codepoints(const char *s, uint32_t **out_cps) {
    size_t slen = strlen(s);
    uint32_t *cps = malloc((slen + 1) * sizeof(uint32_t));
    if (!cps) return -1;
    size_t n = 0;
    const unsigned char *p = (const unsigned char *)s;

    while (*p) {
        uint32_t cp = 0;
        if (p[0] < 0x80) {
            cp = p[0];
            p += 1;
        } else if ((p[0] & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) {
            cp = ((uint32_t)(p[0] & 0x1F) << 6) | (uint32_t)(p[1] & 0x3F);
            p += 2;
        } else if ((p[0] & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
            cp = ((uint32_t)(p[0] & 0x0F) << 12) |
                 ((uint32_t)(p[1] & 0x3F) << 6) |
                 (uint32_t)(p[2] & 0x3F);
            p += 3;
        } else if ((p[0] & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 &&
                   (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
            cp = ((uint32_t)(p[0] & 0x07) << 18) |
                 ((uint32_t)(p[1] & 0x3F) << 12) |
                 ((uint32_t)(p[2] & 0x3F) << 6) |
                 (uint32_t)(p[3] & 0x3F);
            p += 4;
        } else {
            /* Skip malformed byte */
            p += 1;
            continue;
        }
        cps[n++] = cp;
    }

    *out_cps = cps;
    return (int)n;
}

/* ---------------- Pointer & Keyboard Actions ---------------- */

static void send_motion_abs(struct inputd_state *st, double x, double y) {
    double cx = clamp_d(x, 0.0, (double)(st->width > 1 ? st->width - 1 : 0));
    double cy = clamp_d(y, 0.0, (double)(st->height > 1 ? st->height - 1 : 0));
    uint32_t ux = (uint32_t)(cx * 100.0);
    uint32_t uy = (uint32_t)(cy * 100.0);
    uint32_t uw = (uint32_t)(st->width * 100);
    uint32_t uh = (uint32_t)(st->height * 100);

    zwlr_virtual_pointer_v1_motion_absolute(st->vptr, now_ms(), ux, uy, uw, uh);
    zwlr_virtual_pointer_v1_frame(st->vptr);
    wl_display_flush(st->display);

    st->cur_x = cx;
    st->cur_y = cy;
}

static void send_scroll_step(struct inputd_state *st, double dx, double dy,
                             int discrete_x, int discrete_y) {
    uint32_t t = now_ms();
    bool has_x = (fabs(dx) > 1e-9) || (discrete_x != 0);
    bool has_y = (fabs(dy) > 1e-9) || (discrete_y != 0);
    if (!has_x && !has_y) {
        return;
    }

    zwlr_virtual_pointer_v1_axis_source(st->vptr, WL_POINTER_AXIS_SOURCE_WHEEL);

    if (has_y) {
        if (discrete_y != 0 && st->ptr_mgr_version >= 2) {
            zwlr_virtual_pointer_v1_axis_discrete(
                st->vptr, t, WL_POINTER_AXIS_VERTICAL_SCROLL,
                wl_fixed_from_double(dy), discrete_y
            );
        } else {
            zwlr_virtual_pointer_v1_axis(
                st->vptr, t, WL_POINTER_AXIS_VERTICAL_SCROLL,
                wl_fixed_from_double(dy)
            );
        }
    }

    if (has_x) {
        if (discrete_x != 0 && st->ptr_mgr_version >= 2) {
            zwlr_virtual_pointer_v1_axis_discrete(
                st->vptr, t, WL_POINTER_AXIS_HORIZONTAL_SCROLL,
                wl_fixed_from_double(dx), discrete_x
            );
        } else {
            zwlr_virtual_pointer_v1_axis(
                st->vptr, t, WL_POINTER_AXIS_HORIZONTAL_SCROLL,
                wl_fixed_from_double(dx)
            );
        }
    }

    zwlr_virtual_pointer_v1_frame(st->vptr);
    wl_display_flush(st->display);
}

static xkb_keysym_t resolve_key_name(const char *name) {
    if (!name || !*name) return XKB_KEY_NoSymbol;

    /* Common cross-platform aliases */
    if (strcasecmp(name, "Enter") == 0 || strcasecmp(name, "Return") == 0) return XKB_KEY_Return;
    if (strcasecmp(name, "Esc") == 0 || strcasecmp(name, "Escape") == 0) return XKB_KEY_Escape;
    if (strcasecmp(name, "BackSpace") == 0 || strcasecmp(name, "Backspace") == 0) return XKB_KEY_BackSpace;
    if (strcasecmp(name, "Tab") == 0) return XKB_KEY_Tab;
    if (strcasecmp(name, "Space") == 0 || strcmp(name, " ") == 0) return XKB_KEY_space;
    if (strcasecmp(name, "Up") == 0 || strcasecmp(name, "ArrowUp") == 0) return XKB_KEY_Up;
    if (strcasecmp(name, "Down") == 0 || strcasecmp(name, "ArrowDown") == 0) return XKB_KEY_Down;
    if (strcasecmp(name, "Left") == 0 || strcasecmp(name, "ArrowLeft") == 0) return XKB_KEY_Left;
    if (strcasecmp(name, "Right") == 0 || strcasecmp(name, "ArrowRight") == 0) return XKB_KEY_Right;
    if (strcasecmp(name, "Home") == 0) return XKB_KEY_Home;
    if (strcasecmp(name, "End") == 0) return XKB_KEY_End;
    if (strcasecmp(name, "Page_Up") == 0 || strcasecmp(name, "PageUp") == 0 || strcasecmp(name, "PgUp") == 0)
        return XKB_KEY_Page_Up;
    if (strcasecmp(name, "Page_Down") == 0 || strcasecmp(name, "PageDown") == 0 || strcasecmp(name, "PgDn") == 0)
        return XKB_KEY_Page_Down;
    if (strcasecmp(name, "Delete") == 0 || strcasecmp(name, "Del") == 0) return XKB_KEY_Delete;
    if (strcasecmp(name, "Insert") == 0 || strcasecmp(name, "Ins") == 0) return XKB_KEY_Insert;

    if (strcasecmp(name, "Control_L") == 0 || strcasecmp(name, "Ctrl") == 0 ||
        strcasecmp(name, "Control") == 0 || strcasecmp(name, "ControlLeft") == 0)
        return XKB_KEY_Control_L;
    if (strcasecmp(name, "Control_R") == 0 || strcasecmp(name, "ControlRight") == 0)
        return XKB_KEY_Control_R;
    if (strcasecmp(name, "Shift_L") == 0 || strcasecmp(name, "Shift") == 0 ||
        strcasecmp(name, "ShiftLeft") == 0)
        return XKB_KEY_Shift_L;
    if (strcasecmp(name, "Shift_R") == 0 || strcasecmp(name, "ShiftRight") == 0)
        return XKB_KEY_Shift_R;
    if (strcasecmp(name, "Alt_L") == 0 || strcasecmp(name, "Alt") == 0 ||
        strcasecmp(name, "AltLeft") == 0)
        return XKB_KEY_Alt_L;
    if (strcasecmp(name, "Alt_R") == 0 || strcasecmp(name, "AltRight") == 0 ||
        strcasecmp(name, "AltGr") == 0)
        return XKB_KEY_Alt_R;
    if (strcasecmp(name, "Super_L") == 0 || strcasecmp(name, "Super") == 0 ||
        strcasecmp(name, "Meta") == 0 || strcasecmp(name, "Meta_L") == 0 ||
        strcasecmp(name, "Win") == 0 || strcasecmp(name, "Command") == 0)
        return XKB_KEY_Super_L;
    if (strcasecmp(name, "Super_R") == 0 || strcasecmp(name, "Meta_R") == 0 ||
        strcasecmp(name, "SuperRight") == 0)
        return XKB_KEY_Super_R;
    if (strcasecmp(name, "Caps_Lock") == 0 || strcasecmp(name, "CapsLock") == 0)
        return XKB_KEY_Caps_Lock;

    /* Exact XKB keysym lookup first (preserves case sensitivity for "a" vs "A") */
    xkb_keysym_t sym = xkb_keysym_from_name(name, XKB_KEYSYM_NO_FLAGS);
    if (sym != XKB_KEY_NoSymbol) return sym;

    /* Single character literal (e.g. "!", "/", "@", "\n") */
    uint32_t *cps = NULL;
    int ncp = decode_utf8_codepoints(name, &cps);
    if (ncp == 1) {
        uint32_t cp = cps[0];
        free(cps);
        if (cp == '\n' || cp == '\r') return XKB_KEY_Return;
        if (cp == '\t') return XKB_KEY_Tab;
        return xkb_utf32_to_keysym(cp);
    }
    free(cps);

    /* Case-insensitive fallback for multi-char names like "f1", "menu" */
    return xkb_keysym_from_name(name, XKB_KEYSYM_CASE_INSENSITIVE);
}

static bool lookup_modifier_sym(xkb_keysym_t sym, uint32_t *out_evdev_kc, uint32_t *out_mod_bit, bool *is_lock) {
    *is_lock = false;
    switch (sym) {
        case XKB_KEY_Shift_L:   *out_evdev_kc = 42;  *out_mod_bit = MOD_BIT_SHIFT; return true;
        case XKB_KEY_Shift_R:   *out_evdev_kc = 54;  *out_mod_bit = MOD_BIT_SHIFT; return true;
        case XKB_KEY_Caps_Lock: *out_evdev_kc = 58;  *out_mod_bit = MOD_BIT_CAPS;  *is_lock = true; return true;
        case XKB_KEY_Control_L: *out_evdev_kc = 29;  *out_mod_bit = MOD_BIT_CTRL;  return true;
        case XKB_KEY_Control_R: *out_evdev_kc = 97;  *out_mod_bit = MOD_BIT_CTRL;  return true;
        case XKB_KEY_Alt_L:     *out_evdev_kc = 56;  *out_mod_bit = MOD_BIT_ALT;   return true;
        case XKB_KEY_Alt_R:     *out_evdev_kc = 100; *out_mod_bit = MOD_BIT_ALT;   return true;
        case XKB_KEY_Super_L:
        case XKB_KEY_Meta_L:    *out_evdev_kc = 125; *out_mod_bit = MOD_BIT_SUPER; return true;
        case XKB_KEY_Super_R:
        case XKB_KEY_Meta_R:    *out_evdev_kc = 126; *out_mod_bit = MOD_BIT_SUPER; return true;
        default:                return false;
    }
}

static bool find_keycode_in_us_keymap(struct xkb_keymap *km, xkb_keysym_t target,
                                      uint32_t *out_evdev_kc, bool *out_needs_shift) {
    xkb_keycode_t min_kc = xkb_keymap_min_keycode(km);
    xkb_keycode_t max_kc = xkb_keymap_max_keycode(km);

    /* Level 0 scan first (unshifted) */
    for (xkb_keycode_t kc = min_kc; kc <= max_kc; kc++) {
        if (kc < 8) continue;
        const xkb_keysym_t *syms = NULL;
        int n = xkb_keymap_key_get_syms_by_level(km, kc, 0, 0, &syms);
        for (int i = 0; i < n; i++) {
            if (syms[i] == target) {
                *out_evdev_kc = (uint32_t)(kc - 8);
                *out_needs_shift = false;
                return true;
            }
        }
    }

    /* Level 1 scan (Shift level) */
    for (xkb_keycode_t kc = min_kc; kc <= max_kc; kc++) {
        if (kc < 8) continue;
        const xkb_keysym_t *syms = NULL;
        int n = xkb_keymap_key_get_syms_by_level(km, kc, 0, 1, &syms);
        for (int i = 0; i < n; i++) {
            if (syms[i] == target) {
                *out_evdev_kc = (uint32_t)(kc - 8);
                *out_needs_shift = true;
                return true;
            }
        }
    }

    return false;
}

static bool handle_key_event(struct inputd_state *st, const char *key_name, bool is_down) {
    xkb_keysym_t sym = resolve_key_name(key_name);
    if (sym == XKB_KEY_NoSymbol) {
        return false;
    }

    uint32_t evdev_kc = 0;
    uint32_t mod_bit = 0;
    bool is_lock = false;
    uint32_t wl_state = is_down ? WL_KEYBOARD_KEY_STATE_PRESSED : WL_KEYBOARD_KEY_STATE_RELEASED;

    if (lookup_modifier_sym(sym, &evdev_kc, &mod_bit, &is_lock)) {
        zwp_virtual_keyboard_v1_key(st->vkbd, now_ms(), evdev_kc, wl_state);
        if (is_down) {
            st->mods_depressed |= mod_bit;
            if (is_lock) {
                st->mods_locked ^= mod_bit;
            }
        } else {
            st->mods_depressed &= ~mod_bit;
        }
        zwp_virtual_keyboard_v1_modifiers(st->vkbd, st->mods_depressed, 0, st->mods_locked, 0);
        wl_display_flush(st->display);
        return true;
    }

    bool needs_shift = false;
    if (!find_keycode_in_us_keymap(st->us_keymap, sym, &evdev_kc, &needs_shift)) {
        return false;
    }

    if (is_down) {
        if (needs_shift && (st->mods_depressed & MOD_BIT_SHIFT) == 0) {
            st->temp_shift_active = true;
            st->temp_shift_evdev_kc = evdev_kc;
            zwp_virtual_keyboard_v1_modifiers(
                st->vkbd, st->mods_depressed | MOD_BIT_SHIFT, 0, st->mods_locked, 0
            );
        }
        zwp_virtual_keyboard_v1_key(st->vkbd, now_ms(), evdev_kc, WL_KEYBOARD_KEY_STATE_PRESSED);
    } else {
        zwp_virtual_keyboard_v1_key(st->vkbd, now_ms(), evdev_kc, WL_KEYBOARD_KEY_STATE_RELEASED);
        if (st->temp_shift_active &&
            (st->temp_shift_evdev_kc == evdev_kc || needs_shift)) {
            st->temp_shift_active = false;
            st->temp_shift_evdev_kc = 0;
            zwp_virtual_keyboard_v1_modifiers(
                st->vkbd, st->mods_depressed, 0, st->mods_locked, 0
            );
        }
    }
    wl_display_flush(st->display);
    return true;
}

static void codepoint_to_xkb_sym_name(uint32_t cp, char *buf, size_t cap) {
    if (cp == '\n' || cp == '\r') {
        snprintf(buf, cap, "Return");
        return;
    }
    if (cp == '\t') {
        snprintf(buf, cap, "Tab");
        return;
    }
    if (cp == ' ') {
        snprintf(buf, cap, "space");
        return;
    }
    xkb_keysym_t sym = xkb_utf32_to_keysym(cp);
    if (sym != XKB_KEY_NoSymbol && xkb_keysym_get_name(sym, buf, cap) > 0) {
        return;
    }
    snprintf(buf, cap, "U%04X", cp);
}

static bool type_unicode_batch(struct inputd_state *st, const uint32_t *cps, int count,
                               double delay_ms, double hold_ms, bool is_last_batch) {
    uint32_t uniq[UNICODE_BATCH_MAX];
    int uniq_cnt = 0;

    for (int i = 0; i < count; i++) {
        bool found = false;
        for (int j = 0; j < uniq_cnt; j++) {
            if (uniq[j] == cps[i]) {
                found = true;
                break;
            }
        }
        if (!found && uniq_cnt < UNICODE_BATCH_MAX) {
            uniq[uniq_cnt++] = cps[i];
        }
    }

    char *km_buf = NULL;
    size_t km_len = 0;
    FILE *mem = open_memstream(&km_buf, &km_len);
    if (!mem) return false;

    fprintf(mem, "xkb_keymap {\n");
    fprintf(mem, "xkb_keycodes \"(unnamed)\" {\n");
    fprintf(mem, "    minimum = 8;\n");
    fprintf(mem, "    maximum = 255;\n");
    for (int j = 0; j < uniq_cnt; j++) {
        fprintf(mem, "    <K%d> = %d;\n", j + 1, 8 + SAFE_UNICODE_EVDEV[j]);
    }
    fprintf(mem, "};\n");
    fprintf(mem, "xkb_types \"(unnamed)\" { include \"complete\" };\n");
    fprintf(mem, "xkb_compatibility \"(unnamed)\" { include \"complete\" };\n");
    fprintf(mem, "xkb_symbols \"(unnamed)\" {\n");
    for (int j = 0; j < uniq_cnt; j++) {
        char sym_name[64];
        codepoint_to_xkb_sym_name(uniq[j], sym_name, sizeof(sym_name));
        fprintf(mem, "    key <K%d> {[%s]};\n", j + 1, sym_name);
    }
    fprintf(mem, "};\n");
    fprintf(mem, "};\n");
    fclose(mem);

    if (!km_buf) return false;
    bool ok = install_keymap_str(st, km_buf, km_len + 1, 0, 0);
    free(km_buf);
    if (!ok) return false;

    for (int i = 0; i < count; i++) {
        int evdev_kc = SAFE_UNICODE_EVDEV[0];
        for (int j = 0; j < uniq_cnt; j++) {
            if (uniq[j] == cps[i]) {
                evdev_kc = SAFE_UNICODE_EVDEV[j];
                break;
            }
        }
        zwp_virtual_keyboard_v1_key(st->vkbd, now_ms(), (uint32_t)evdev_kc, WL_KEYBOARD_KEY_STATE_PRESSED);
        wl_display_flush(st->display);
        sleep_ms(hold_ms);

        zwp_virtual_keyboard_v1_key(st->vkbd, now_ms(), (uint32_t)evdev_kc, WL_KEYBOARD_KEY_STATE_RELEASED);
        wl_display_roundtrip(st->display);

        bool has_more = (i + 1 < count) || !is_last_batch;
        if (has_more && delay_ms > 0.0) {
            sleep_ms(delay_ms);
        }
    }

    return true;
}

static bool handle_unicode_text(struct inputd_state *st, const char *text,
                                double delay_ms, double hold_ms, int *out_chars) {
    uint32_t *cps = NULL;
    int total = decode_utf8_codepoints(text, &cps);
    if (total < 0) return false;
    *out_chars = total;
    if (total == 0) {
        free(cps);
        return true;
    }

    int pos = 0;
    bool ok = true;
    while (pos < total) {
        uint32_t uniq[UNICODE_BATCH_MAX];
        int uniq_cnt = 0;
        int end = pos;
        while (end < total) {
            bool seen = false;
            for (int j = 0; j < uniq_cnt; j++) {
                if (uniq[j] == cps[end]) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                if (uniq_cnt >= UNICODE_BATCH_MAX) break;
                uniq[uniq_cnt++] = cps[end];
            }
            end++;
        }
        if (!type_unicode_batch(st, cps + pos, end - pos, delay_ms, hold_ms, end >= total)) {
            ok = false;
            break;
        }
        pos = end;
    }

    /* Always restore standard "us" keymap afterwards */
    if (!install_keymap_str(st, st->us_keymap_str, st->us_keymap_size,
                            st->mods_depressed, st->mods_locked)) {
        ok = false;
    }

    free(cps);
    return ok;
}

/* ---------------- Request Dispatcher ---------------- */

static void send_reply(int fd, const char *msg) {
    size_t len = strlen(msg);
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, msg + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd = {.fd = fd, .events = POLLOUT};
                if (poll(&pfd, 1, 1000) <= 0) break;
                continue;
            }
            break;
        }
        off += (size_t)n;
    }
}

static void handle_json_line(struct inputd_state *st, int client_fd, const char *line) {
    char op[64];
    char reply[512];

    const char *trimmed = json_skip_ws(line);
    if (*trimmed == '\0') {
        return;
    }

    if (!json_get_string_buf(trimmed, "op", op, sizeof(op))) {
        send_reply(client_fd, "{\"ok\":false,\"error\":\"missing or invalid op\"}\n");
        return;
    }

    if (strcmp(op, "ping") == 0 || strcmp(op, "get_pos") == 0) {
        snprintf(reply, sizeof(reply),
                 "{\"ok\":true,\"x\":%.2f,\"y\":%.2f,\"width\":%d,\"height\":%d}\n",
                 st->cur_x, st->cur_y, st->width, st->height);
        send_reply(client_fd, reply);
        return;
    }

    if (strcmp(op, "set_extent") == 0) {
        int w = 0, h = 0;
        if (!json_get_int(trimmed, "width", &w) || !json_get_int(trimmed, "height", &h) ||
            w <= 0 || h <= 0) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"invalid width or height\"}\n");
            return;
        }
        st->width = w;
        st->height = h;
        st->extent_overridden = true;
        st->cur_x = clamp_d(st->cur_x, 0.0, (double)(w - 1));
        st->cur_y = clamp_d(st->cur_y, 0.0, (double)(h - 1));
        snprintf(reply, sizeof(reply),
                 "{\"ok\":true,\"x\":%.2f,\"y\":%.2f,\"width\":%d,\"height\":%d}\n",
                 st->cur_x, st->cur_y, st->width, st->height);
        send_reply(client_fd, reply);
        return;
    }

    if (strcmp(op, "move_abs") == 0) {
        double x = 0.0, y = 0.0;
        if (!json_get_double(trimmed, "x", &x) || !json_get_double(trimmed, "y", &y)) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"missing x or y\"}\n");
            return;
        }
        send_motion_abs(st, x, y);
        snprintf(reply, sizeof(reply),
                 "{\"ok\":true,\"x\":%.2f,\"y\":%.2f}\n", st->cur_x, st->cur_y);
        send_reply(client_fd, reply);
        return;
    }

    if (strcmp(op, "path") == 0) {
        struct vec3 *pts = NULL;
        int n = json_get_2d_array(trimmed, "points", &pts);
        if (n < 0) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"invalid points array\"}\n");
            return;
        }
        for (int i = 0; i < n; i++) {
            sleep_ms(pts[i].c);
            send_motion_abs(st, pts[i].a, pts[i].b);
            if (g_stop) break;
        }
        free(pts);
        snprintf(reply, sizeof(reply),
                 "{\"ok\":true,\"x\":%.2f,\"y\":%.2f,\"steps\":%d}\n",
                 st->cur_x, st->cur_y, n);
        send_reply(client_fd, reply);
        return;
    }

    if (strcmp(op, "button") == 0) {
        uint32_t btn_code = 0;
        char btn_str[32];
        int btn_num = 0;
        if (json_get_string_buf(trimmed, "button", btn_str, sizeof(btn_str))) {
            if (strcasecmp(btn_str, "left") == 0) btn_code = LINUX_BTN_LEFT;
            else if (strcasecmp(btn_str, "right") == 0) btn_code = LINUX_BTN_RIGHT;
            else if (strcasecmp(btn_str, "middle") == 0) btn_code = LINUX_BTN_MIDDLE;
            else if (strcasecmp(btn_str, "side") == 0 || strcasecmp(btn_str, "back") == 0)
                btn_code = LINUX_BTN_SIDE;
            else if (strcasecmp(btn_str, "extra") == 0 || strcasecmp(btn_str, "forward") == 0)
                btn_code = LINUX_BTN_EXTRA;
            else {
                int parsed = atoi(btn_str);
                if (parsed >= 256) btn_code = (uint32_t)parsed;
            }
        } else if (json_get_int(trimmed, "button", &btn_num) && btn_num >= 256) {
            btn_code = (uint32_t)btn_num;
        }

        char state_str[32];
        if (btn_code == 0 || !json_get_string_buf(trimmed, "state", state_str, sizeof(state_str))) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"invalid button or state\"}\n");
            return;
        }

        uint32_t wl_state = 0;
        if (strcasecmp(state_str, "down") == 0 || strcasecmp(state_str, "press") == 0 ||
            strcasecmp(state_str, "pressed") == 0) {
            wl_state = WL_POINTER_BUTTON_STATE_PRESSED;
        } else if (strcasecmp(state_str, "up") == 0 || strcasecmp(state_str, "release") == 0 ||
                   strcasecmp(state_str, "released") == 0) {
            wl_state = WL_POINTER_BUTTON_STATE_RELEASED;
        } else {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"state must be down or up\"}\n");
            return;
        }

        zwlr_virtual_pointer_v1_button(st->vptr, now_ms(), btn_code, wl_state);
        zwlr_virtual_pointer_v1_frame(st->vptr);
        wl_display_flush(st->display);

        snprintf(reply, sizeof(reply),
                 "{\"ok\":true,\"x\":%.2f,\"y\":%.2f}\n", st->cur_x, st->cur_y);
        send_reply(client_fd, reply);
        return;
    }

    if (strcmp(op, "scroll") == 0) {
        double dx = 0.0, dy = 0.0;
        int disc_x = 0, disc_y = 0;
        (void)json_get_double(trimmed, "dx", &dx);
        (void)json_get_double(trimmed, "dy", &dy);
        (void)json_get_int(trimmed, "discrete_x", &disc_x);
        (void)json_get_int(trimmed, "discrete_y", &disc_y);

        send_scroll_step(st, dx, dy, disc_x, disc_y);
        snprintf(reply, sizeof(reply),
                 "{\"ok\":true,\"x\":%.2f,\"y\":%.2f}\n", st->cur_x, st->cur_y);
        send_reply(client_fd, reply);
        return;
    }

    if (strcmp(op, "scroll_steps") == 0) {
        struct vec3 *steps = NULL;
        int n = json_get_2d_array(trimmed, "steps", &steps);
        if (n < 0) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"invalid steps array\"}\n");
            return;
        }
        for (int i = 0; i < n; i++) {
            sleep_ms(steps[i].c);
            send_scroll_step(st, steps[i].a, steps[i].b, 0, 0);
            if (g_stop) break;
        }
        free(steps);
        snprintf(reply, sizeof(reply), "{\"ok\":true,\"steps\":%d}\n", n);
        send_reply(client_fd, reply);
        return;
    }

    if (strcmp(op, "key") == 0) {
        char key_str[128];
        char state_str[32];
        if (!json_get_string_buf(trimmed, "key", key_str, sizeof(key_str)) ||
            !json_get_string_buf(trimmed, "state", state_str, sizeof(state_str))) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"missing key or state\"}\n");
            return;
        }
        bool is_down = false;
        bool is_tap = false;
        if (strcasecmp(state_str, "down") == 0 || strcasecmp(state_str, "press") == 0 ||
            strcasecmp(state_str, "pressed") == 0) {
            is_down = true;
        } else if (strcasecmp(state_str, "up") == 0 || strcasecmp(state_str, "release") == 0 ||
                   strcasecmp(state_str, "released") == 0) {
            is_down = false;
        } else if (strcasecmp(state_str, "tap") == 0 || strcasecmp(state_str, "click") == 0) {
            is_tap = true;
        } else {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"state must be down or up\"}\n");
            return;
        }

        bool ok = false;
        if (is_tap) {
            ok = handle_key_event(st, key_str, true);
            if (ok) {
                sleep_ms(25.0);
                ok = handle_key_event(st, key_str, false);
            }
        } else {
            ok = handle_key_event(st, key_str, is_down);
        }

        if (!ok) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"unknown key\"}\n");
            return;
        }
        send_reply(client_fd, "{\"ok\":true}\n");
        return;
    }

    if (strcmp(op, "unicode") == 0) {
        char *text = json_get_string_alloc(trimmed, "text");
        if (!text) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"missing text\"}\n");
            return;
        }
        double delay_ms = 35.0;
        double hold_ms = 25.0;
        (void)json_get_double(trimmed, "delay_ms", &delay_ms);
        (void)json_get_double(trimmed, "hold_ms", &hold_ms);

        int chars = 0;
        bool ok = handle_unicode_text(st, text, delay_ms, hold_ms, &chars);
        free(text);
        if (!ok) {
            send_reply(client_fd, "{\"ok\":false,\"error\":\"unicode keymap injection failed\"}\n");
            return;
        }
        snprintf(reply, sizeof(reply), "{\"ok\":true,\"chars\":%d}\n", chars);
        send_reply(client_fd, reply);
        return;
    }

    send_reply(client_fd, "{\"ok\":false,\"error\":\"unknown op\"}\n");
}

/* ---------------- Client Buffer Management ---------------- */

static void close_client(struct client_conn *c) {
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    free(c->buf);
    c->buf = NULL;
    c->len = 0;
    c->cap = 0;
}

static void process_client_read(struct inputd_state *st, struct client_conn *c) {
    char tmp[8192];
    for (;;) {
        ssize_t n = recv(c->fd, tmp, sizeof(tmp), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_client(c);
            return;
        }
        if (n == 0) {
            close_client(c);
            return;
        }
        if (c->len + (size_t)n + 1 > MAX_LINE_BYTES) {
            send_reply(c->fd, "{\"ok\":false,\"error\":\"request line too large\"}\n");
            close_client(c);
            return;
        }
        if (c->len + (size_t)n + 1 > c->cap) {
            size_t new_cap = c->cap ? c->cap * 2 : 4096;
            while (new_cap < c->len + (size_t)n + 1) {
                new_cap *= 2;
            }
            char *nb = realloc(c->buf, new_cap);
            if (!nb) {
                close_client(c);
                return;
            }
            c->buf = nb;
            c->cap = new_cap;
        }
        memcpy(c->buf + c->len, tmp, (size_t)n);
        c->len += (size_t)n;
        c->buf[c->len] = '\0';

        /* Process all complete '\n'-delimited lines */
        size_t start = 0;
        for (;;) {
            char *nl = memchr(c->buf + start, '\n', c->len - start);
            if (!nl) break;
            *nl = '\0';
            handle_json_line(st, c->fd, c->buf + start);
            start = (size_t)(nl - c->buf) + 1;
        }
        if (start > 0) {
            size_t rem = c->len - start;
            if (rem > 0) {
                memmove(c->buf, c->buf + start, rem);
            }
            c->len = rem;
            c->buf[c->len] = '\0';
        }
    }
}

/* ---------------- Initialization & Main Loop ---------------- */

int main(int argc, char **argv) {
    const char *sock_arg = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_arg = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [--socket <path>]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 1;
        }
    }

    char default_sock[PATH_MAX];
    if (!sock_arg) {
        const char *xdg = getenv("XDG_RUNTIME_DIR");
        if (xdg && *xdg) {
            snprintf(default_sock, sizeof(default_sock), "%s/wlr-inputd.sock", xdg);
        } else {
            snprintf(default_sock, sizeof(default_sock), "/tmp/wlr-inputd.sock");
        }
        sock_arg = default_sock;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    struct inputd_state st;
    memset(&st, 0, sizeof(st));
    st.width = 1280;
    st.height = 720;
    st.cur_x = 640.0;
    st.cur_y = 360.0;

    st.display = wl_display_connect(NULL);
    if (!st.display) {
        fprintf(stderr, "wlr-inputd: failed to connect to Wayland display\n");
        return 1;
    }

    st.registry = wl_display_get_registry(st.display);
    wl_registry_add_listener(st.registry, &registry_listener, &st);
    wl_display_roundtrip(st.display);
    /* Second roundtrip receives wl_output.mode events */
    wl_display_roundtrip(st.display);

    if (!st.seat) {
        fprintf(stderr, "wlr-inputd: compositor exposed no wl_seat\n");
        return 1;
    }
    if (!st.ptr_mgr) {
        fprintf(stderr, "wlr-inputd: compositor missing zwlr_virtual_pointer_manager_v1\n");
        return 1;
    }
    if (!st.kbd_mgr) {
        fprintf(stderr, "wlr-inputd: compositor missing zwp_virtual_keyboard_manager_v1\n");
        return 1;
    }

    if (st.ptr_mgr_version >= 2 && st.output) {
        st.vptr = zwlr_virtual_pointer_manager_v1_create_virtual_pointer_with_output(
            st.ptr_mgr, st.seat, st.output
        );
    } else {
        st.vptr = zwlr_virtual_pointer_manager_v1_create_virtual_pointer(
            st.ptr_mgr, st.seat
        );
    }
    st.vkbd = zwp_virtual_keyboard_manager_v1_create_virtual_keyboard(st.kbd_mgr, st.seat);

    st.xkb_ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    if (!st.xkb_ctx) {
        fprintf(stderr, "wlr-inputd: failed to create xkb_context\n");
        return 1;
    }

    struct xkb_rule_names names = {
        .rules = "evdev",
        .model = "pc105",
        .layout = "us",
        .variant = "",
        .options = "",
    };
    st.us_keymap = xkb_keymap_new_from_names(st.xkb_ctx, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
    if (!st.us_keymap) {
        fprintf(stderr, "wlr-inputd: failed to compile standard 'us' xkb_keymap\n");
        return 1;
    }
    st.us_keymap_str = xkb_keymap_get_as_string(st.us_keymap, XKB_KEYMAP_FORMAT_TEXT_V1);
    if (!st.us_keymap_str) {
        fprintf(stderr, "wlr-inputd: failed to serialize 'us' xkb_keymap\n");
        return 1;
    }
    st.us_keymap_size = strlen(st.us_keymap_str) + 1;

    if (!install_keymap_str(&st, st.us_keymap_str, st.us_keymap_size, 0, 0)) {
        fprintf(stderr, "wlr-inputd: failed to install initial 'us' keymap\n");
        return 1;
    }

    /* Setup Unix domain listening socket */
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_arg) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "wlr-inputd: socket path too long: %s\n", sock_arg);
        return 1;
    }
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_arg);

    unlink(sock_arg);
    int listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        perror("wlr-inputd: socket");
        return 1;
    }
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("wlr-inputd: bind");
        close(listen_fd);
        return 1;
    }
    chmod(sock_arg, 0600);
    if (listen(listen_fd, 32) < 0) {
        perror("wlr-inputd: listen");
        close(listen_fd);
        unlink(sock_arg);
        return 1;
    }

    struct client_conn clients[MAX_CLIENTS];
    for (int i = 0; i < MAX_CLIENTS; i++) {
        clients[i].fd = -1;
        clients[i].buf = NULL;
        clients[i].len = 0;
        clients[i].cap = 0;
    }

    int wl_fd = wl_display_get_fd(st.display);
    fprintf(stderr, "wlr-inputd: ready on %s (extent=%dx%d, pos=%.1f,%.1f)\n",
            sock_arg, st.width, st.height, st.cur_x, st.cur_y);

    while (!g_stop) {
        while (wl_display_prepare_read(st.display) != 0) {
            if (wl_display_dispatch_pending(st.display) < 0) {
                g_stop = 1;
                break;
            }
        }
        if (g_stop) break;

        if (wl_display_flush(st.display) < 0 && errno != EAGAIN) {
            wl_display_cancel_read(st.display);
            break;
        }

        struct pollfd pfds[2 + MAX_CLIENTS];
        int client_map[MAX_CLIENTS];
        nfds_t nfds = 0;

        pfds[nfds].fd = wl_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        pfds[nfds].fd = listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (clients[i].fd >= 0) {
                client_map[nfds - 2] = i;
                pfds[nfds].fd = clients[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        int ret = poll(pfds, nfds, -1);
        if (ret < 0) {
            wl_display_cancel_read(st.display);
            if (errno == EINTR) continue;
            perror("wlr-inputd: poll");
            break;
        }

        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            wl_display_cancel_read(st.display);
            fprintf(stderr, "wlr-inputd: Wayland display disconnected\n");
            break;
        }
        if (pfds[0].revents & POLLIN) {
            if (wl_display_read_events(st.display) < 0 ||
                wl_display_dispatch_pending(st.display) < 0) {
                fprintf(stderr, "wlr-inputd: Wayland dispatch error\n");
                break;
            }
        } else {
            wl_display_cancel_read(st.display);
        }

        if (pfds[1].revents & POLLIN) {
            for (;;) {
                int cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (cfd < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                int slot = -1;
                for (int i = 0; i < MAX_CLIENTS; i++) {
                    if (clients[i].fd < 0) {
                        slot = i;
                        break;
                    }
                }
                if (slot < 0) {
                    send_reply(cfd, "{\"ok\":false,\"error\":\"too many connections\"}\n");
                    close(cfd);
                } else {
                    clients[slot].fd = cfd;
                    clients[slot].len = 0;
                }
            }
        }

        for (nfds_t k = 2; k < nfds; k++) {
            int idx = client_map[k - 2];
            if (pfds[k].revents & (POLLIN | POLLHUP | POLLERR)) {
                process_client_read(&st, &clients[idx]);
            }
        }
    }

    for (int i = 0; i < MAX_CLIENTS; i++) {
        close_client(&clients[i]);
    }
    close(listen_fd);
    unlink(sock_arg);

    if (st.vptr) zwlr_virtual_pointer_v1_destroy(st.vptr);
    if (st.vkbd) zwp_virtual_keyboard_v1_destroy(st.vkbd);
    if (st.ptr_mgr) zwlr_virtual_pointer_manager_v1_destroy(st.ptr_mgr);
    if (st.kbd_mgr) zwp_virtual_keyboard_manager_v1_destroy(st.kbd_mgr);
    if (st.output) wl_output_destroy(st.output);
    if (st.seat) wl_seat_destroy(st.seat);
    if (st.registry) wl_registry_destroy(st.registry);
    free(st.us_keymap_str);
    if (st.us_keymap) xkb_keymap_unref(st.us_keymap);
    if (st.xkb_ctx) xkb_context_unref(st.xkb_ctx);
    if (st.display) wl_display_disconnect(st.display);

    return 0;
}
