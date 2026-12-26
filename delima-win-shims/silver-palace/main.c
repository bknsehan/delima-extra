/* Silver Palace shared-memory handoff. Keep the mapping and view alive
 * for the entire lifetime of the client. See README.md for protocol notes. */

#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define SHMEM_SIZE             2048u

/* AES-192-CBC key/IV matching the launcher handoff envelope (exact byte lengths, no NUL). */
static const uint8_t HANDOFF_AES_KEY[24] = {
    'v','s','0','U','9','J','o','1','I','z','3','T',
    'p','E','f','n','T','O','R','H','m','7','E','h'
};
static const uint8_t HANDOFF_AES_IV[16] = {
    '1','a','O','R','F','g','5','t','C','2','A','T','5','M','B','M'
};
static int g_verbose = 1;
static FILE *g_log_file = NULL;

static void open_log_file(void) {
    char log_path[MAX_PATH * 2] = "";
    if (GetEnvironmentVariableA("SP_SHIM_LOG", log_path, (DWORD)sizeof(log_path)) > 0 && log_path[0] != '\0') {
        g_log_file = fopen(log_path, "a");
        return;
    }
    wchar_t mod_path[MAX_PATH];
    if (GetModuleFileNameW(NULL, mod_path, MAX_PATH) > 0) {
        size_t len = wcslen(mod_path);
        while (len > 0 && mod_path[len - 1] != L'\\' && mod_path[len - 1] != L'/') {
            len--;
        }
        if (len + 16 < MAX_PATH) {
            wcscpy(mod_path + len, L"sp-handoff.log");
            g_log_file = _wfopen(mod_path, L"a");
        }
    }
}

static void log_msg(const char *fmt, ...) {
    if (!g_verbose) {
        return;
    }
    unsigned long long ms = (unsigned long long)GetTickCount64();
    va_list ap;
    fprintf(stderr, "[sp-handoff %llu] ", ms);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    fflush(stderr);

    if (g_log_file) {
        fprintf(g_log_file, "[sp-handoff %llu] ", ms);
        va_start(ap, fmt);
        vfprintf(g_log_file, fmt, ap);
        va_end(ap);
        fprintf(g_log_file, "\n");
        fflush(g_log_file);
    }
}

static void log_win32(const char *what, DWORD err) {
    log_msg("%s (win32=%lu)", what, (unsigned long)err);
}

static int gen_random_bytes(uint8_t *buf, ULONG len) {
    NTSTATUS st = BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st == 0) {
        return 1;
    }
    /* Fallback for minimal Wine environments if system RNG flags fail */
    LARGE_INTEGER pc;
    QueryPerformanceCounter(&pc);
    uint64_t seed = (uint64_t)pc.QuadPart ^
                    ((uint64_t)GetCurrentProcessId() << 32) ^
                    (uint64_t)GetTickCount64();
    for (ULONG i = 0; i < len; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)(seed >> 56);
    }
    return 1;
}

static void bytes_to_hex_w(const uint8_t *in, size_t n, wchar_t *out) {
    static const wchar_t HEX[] = L"0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = HEX[(in[i] >> 4) & 0xfu];
        out[i * 2 + 1] = HEX[in[i] & 0xfu];
    }
    out[n * 2] = L'\0';
}

static size_t base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap) {
    static const char B64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t pos = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        int rem = (int)(len - i);
        if (rem > 1) v |= ((uint32_t)in[i + 1]) << 8;
        if (rem > 2) v |= (uint32_t)in[i + 2];
        if (pos + 5 > out_cap) {
            return 0;
        }
        out[pos++] = B64[(v >> 18) & 0x3fu];
        out[pos++] = B64[(v >> 12) & 0x3fu];
        out[pos++] = (rem > 1) ? B64[(v >> 6) & 0x3fu] : '=';
        out[pos++] = (rem > 2) ? B64[v & 0x3fu] : '=';
    }
    out[pos] = '\0';
    return pos;
}

static int aes192_cbc_encrypt_b64(const char *plaintext, char *out_b64, size_t out_cap) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    PUCHAR key_obj = NULL;
    PUCHAR cipher = NULL;
    int ok = 0;

    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (st != 0) {
        log_msg("BCryptOpenAlgorithmProvider(AES) failed: 0x%08lx", (unsigned long)st);
        goto done;
    }

    st = BCryptSetProperty(
        alg,
        BCRYPT_CHAINING_MODE,
        (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_CBC),
        0
    );
    if (st != 0) {
        log_msg("BCryptSetProperty(CBC) failed: 0x%08lx", (unsigned long)st);
        goto done;
    }

    ULONG obj_len = 0, cb = 0;
    st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb, 0);
    if (st != 0 || obj_len == 0) {
        log_msg("BCryptGetProperty(OBJECT_LENGTH) failed: 0x%08lx", (unsigned long)st);
        goto done;
    }

    key_obj = (PUCHAR)calloc(1, obj_len);
    if (!key_obj) {
        goto done;
    }

    st = BCryptGenerateSymmetricKey(
        alg, &key, key_obj, obj_len,
        (PUCHAR)HANDOFF_AES_KEY, (ULONG)sizeof(HANDOFF_AES_KEY), 0
    );
    if (st != 0) {
        log_msg("BCryptGenerateSymmetricKey failed: 0x%08lx", (unsigned long)st);
        goto done;
    }

    ULONG plain_len = (ULONG)strlen(plaintext);
    ULONG cipher_len = 0;
    uint8_t iv[16];
    memcpy(iv, HANDOFF_AES_IV, sizeof(iv));

    st = BCryptEncrypt(
        key, (PUCHAR)plaintext, plain_len, NULL,
        iv, sizeof(iv), NULL, 0, &cipher_len, BCRYPT_BLOCK_PADDING
    );
    if (st != 0 || cipher_len == 0) {
        log_msg("BCryptEncrypt(size) failed: 0x%08lx", (unsigned long)st);
        goto done;
    }

    cipher = (PUCHAR)calloc(1, cipher_len);
    if (!cipher) {
        goto done;
    }

    memcpy(iv, HANDOFF_AES_IV, sizeof(iv));
    ULONG written = 0;
    st = BCryptEncrypt(
        key, (PUCHAR)plaintext, plain_len, NULL,
        iv, sizeof(iv), cipher, cipher_len, &written, BCRYPT_BLOCK_PADDING
    );
    if (st != 0) {
        log_msg("BCryptEncrypt failed: 0x%08lx", (unsigned long)st);
        goto done;
    }

    if (base64_encode(cipher, written, out_b64, out_cap) == 0) {
        log_msg("Base64 output buffer too small");
        goto done;
    }
    ok = 1;

done:
    if (cipher) free(cipher);
    if (key) BCryptDestroyKey(key);
    if (key_obj) free(key_obj);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

// The caller reserves twice the input size for JSON quoting.
static void json_escape(const char *src, char *dst) {
    while (*src) {
        if (*src == '\\' || *src == '"') *dst++ = '\\';
        if ((unsigned char)*src >= 0x20) *dst++ = *src;
        src++;
    }
    *dst = 0;
}

static int read_field(const char *name, char *value, DWORD size) {
    if (GetEnvironmentVariableA(name, value, size) >= size) {
        log_msg("%s exceeds the field limit", name);
        return 0;
    }
    return 1;
}

static int wide_to_utf8(const wchar_t *src, char *dst, int cap) {
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, cap, NULL, NULL);
    return n > 0;
}

static int device_id(char *id, DWORD size) {
    const char *path = "Software\\Delima\\SilverPalace";
    DWORD bytes = size;
    if (RegGetValueA(HKEY_CURRENT_USER, path, "DeviceUDID", RRF_RT_REG_SZ,
                     NULL, id, &bytes) == ERROR_SUCCESS &&
        strlen(id) == 36 && strspn(id, "0123456789abcdefABCDEF") == 36) return 1;

    uint8_t random[18];
    wchar_t hex[37];
    gen_random_bytes(random, sizeof(random));
    bytes_to_hex_w(random, sizeof(random), hex);
    if (!wide_to_utf8(hex, id, size)) return 0;
    return RegSetKeyValueA(HKEY_CURRENT_USER, path, "DeviceUDID",
                           REG_SZ, id, 37) == ERROR_SUCCESS;
}

static int build_handoff_payload(
    const wchar_t *install_dir_w,
    const wchar_t *pipe_name_w,
    char *out_b64,
    size_t out_cap
) {
    char install_utf8[MAX_PATH * 3];
    char pipe_utf8[256];
    char ticket_utf8[512] = "";
    char env_utf8[128] = "";
    char udid_utf8[128] = "";
    char account_utf8[256] = "";
    char track_utf8[128] = "";
    char subplat_utf8[64] = "";

    if (!wide_to_utf8(install_dir_w, install_utf8, (int)sizeof(install_utf8)) ||
        !wide_to_utf8(pipe_name_w, pipe_utf8, (int)sizeof(pipe_utf8))) {
        return 0;
    }

    if (!read_field("SP_SHIM_ACCOUNT", account_utf8, sizeof(account_utf8)) ||
        !read_field("SP_SHIM_TICKET", ticket_utf8, sizeof(ticket_utf8)) ||
        !read_field("SP_SHIM_ENV", env_utf8, sizeof(env_utf8)) ||
        !read_field("SP_SHIM_UDID", udid_utf8, sizeof(udid_utf8)) ||
        !read_field("SP_SHIM_TRACK_ID", track_utf8, sizeof(track_utf8)) ||
        !read_field("SP_SHIM_SUBPLATFORM", subplat_utf8, sizeof(subplat_utf8))) return 0;
    if (!env_utf8[0]) strcpy(env_utf8, "official_global_release");
    if (!udid_utf8[0] && !device_id(udid_utf8, sizeof(udid_utf8))) {
        log_msg("Failed to initialize DeviceUDID");
        return 0;
    }

    FILETIME utc, local;
    SYSTEMTIME t;
    GetSystemTimeAsFileTime(&utc);
    ULARGE_INTEGER ticks;
    ticks.LowPart = utc.dwLowDateTime;
    ticks.HighPart = utc.dwHighDateTime;
    unsigned long long timestamp = ticks.QuadPart / 10000000ULL - 11644473600ULL;
    if (!ticket_utf8[0]) {
        char mac[18] = "", field[33];
        if (GetEnvironmentVariableA("SP_SHIM_MAC", mac, sizeof(mac)) >= sizeof(mac) ||
            !FileTimeToLocalFileTime(&utc, &local) || !FileTimeToSystemTime(&local, &t) ||
            !base64_encode(HANDOFF_AES_KEY, sizeof(HANDOFF_AES_KEY), field, sizeof(field)))
            return 0;
        snprintf(ticket_utf8, sizeof(ticket_utf8),
                 "||%s|%04u-%02u-%02u %02u:%02u:%02u.%03u|%s",
                 mac, t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond,
                 t.wMilliseconds, field);
    }

    char account_esc[2 * sizeof(account_utf8)];
    json_escape(account_utf8, account_esc);
    char install_esc[2 * sizeof(install_utf8)];
    json_escape(install_utf8, install_esc);
    char pipe_esc[2 * sizeof(pipe_utf8)];
    json_escape(pipe_utf8, pipe_esc);
    char ticket_esc[2 * sizeof(ticket_utf8)];
    json_escape(ticket_utf8, ticket_esc);
    char udid_esc[2 * sizeof(udid_utf8)];
    json_escape(udid_utf8, udid_esc);
    char subplat_esc[2 * sizeof(subplat_utf8)];
    json_escape(subplat_utf8, subplat_esc);
    char track_esc[2 * sizeof(track_utf8)];
    json_escape(track_utf8, track_esc);
    char env_esc[2 * sizeof(env_utf8)];
    json_escape(env_utf8, env_esc);

    char json[1536];
    int n = snprintf(json, sizeof(json),
        "{\"account\":\"%s\",\"env\":\"%s\",\"Ticket\":\"%s\",\"InstallDir\":\"%s\","
        "\"Timestamp\":%llu,\"SubPlatform\":\"%s\",\"TrackId\":\"%s\","
        "\"DeviceUDID\":\"%s\",\"IpcPipeName\":\"%s\"}",
        account_esc, env_esc, ticket_esc, install_esc, timestamp,
        subplat_esc, track_esc, udid_esc, pipe_esc);
    if (n <= 0 || (size_t)n >= sizeof(json)) {
        log_msg("Handoff JSON too large");
        return 0;
    }

    log_msg("Handoff JSON prepared (%d bytes)", n);
    return aes192_cbc_encrypt_b64(json, out_b64, out_cap);
}

static void dir_from_exe(const wchar_t *exe_path, wchar_t *dir_out, size_t cap) {
    wcsncpy(dir_out, exe_path, cap - 1);
    dir_out[cap - 1] = L'\0';
    size_t len = wcslen(dir_out);
    while (len > 0 && dir_out[len - 1] != L'\\' && dir_out[len - 1] != L'/') {
        len--;
    }
    if (len > 0) {
        if (len == 3 && dir_out[1] == L':') {
            dir_out[len] = L'\0';
        } else {
            dir_out[len - 1] = L'\0';
        }
    }
}

// Escape backslash runs before a quote or the closing delimiter (MSVCRT).
static void append_quoted_arg(wchar_t *dst, size_t cap, const wchar_t *arg) {
    size_t len = wcslen(dst);
    if (len + 2 * wcslen(arg) + 4 > cap) {
        log_msg("Command line too long");
        exit(2);
    }
    if (len) dst[len++] = L' ';
    int quote = !*arg || wcspbrk(arg, L" \t\"") != NULL;
    if (quote) dst[len++] = L'"';
    while (*arg) {
        size_t count = wcsspn(arg, L"\\");
        arg += count;
        if (quote && (!*arg || *arg == L'"')) count *= 2;
        if (*arg == L'"') count++;
        wmemset(dst + len, L'\\', count);
        len += count;
        if (*arg) dst[len++] = *arg++;
    }
    if (quote) dst[len++] = L'"';
    dst[len] = 0;
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 2) {
        fprintf(stderr,
                "Usage: sp-handoff.exe <SilverPalaceClient.exe> [extra args...]\n"
                "Env overrides (optional):\n"
                "  SP_SHIM_QUIET=1        suppress stderr diagnostics\n"
                "  SP_SHIM_TICKET=...     pass launcher Ticket into handoff payload\n"
                "  SP_SHIM_ENV=...        override payload env (default official_global_release)\n"
                "  SP_SHIM_UDID=...       override generated DeviceUDID\n"
                "  SP_SHIM_CLICK_ID=...   pass -ClickId=<id>\n");
        return 2;
    }

    char quiet[8] = "";
    if (GetEnvironmentVariableA("SP_SHIM_QUIET", quiet, sizeof(quiet)) > 0 && quiet[0] == '1') {
        g_verbose = 0;
    } else {
        open_log_file();
    }

    wchar_t exe_path[MAX_PATH];
    DWORD full_len = GetFullPathNameW(argv[1], MAX_PATH, exe_path, NULL);
    if (full_len == 0 || full_len >= MAX_PATH) {
        log_win32("GetFullPathNameW failed", GetLastError());
        return 1;
    }

    DWORD attrs = GetFileAttributesW(exe_path);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        log_msg("Target executable not found: %ls", exe_path);
        return 1;
    }

    wchar_t install_dir[MAX_PATH];
    dir_from_exe(exe_path, install_dir, MAX_PATH);

    uint8_t rand_id[16];
    gen_random_bytes(rand_id, sizeof(rand_id));
    wchar_t hex_id[33];
    bytes_to_hex_w(rand_id, sizeof(rand_id), hex_id);

    wchar_t pipe_name[128];
    swprintf(pipe_name, 128, L"\\\\.\\pipe\\SPLauncher_%ls", hex_id);

    uint8_t key_rand[16];
    gen_random_bytes(key_rand, sizeof(key_rand));
    wchar_t mem_key[64];
    wchar_t key_hex[33];
    bytes_to_hex_w(key_rand, sizeof(key_rand), key_hex);
    swprintf(mem_key, 64, L"SilverPalace_%ls", key_hex);

    char b64_payload[SHMEM_SIZE];
    memset(b64_payload, 0, sizeof(b64_payload));
    if (!build_handoff_payload(install_dir, pipe_name, b64_payload, sizeof(b64_payload))) {
        log_msg("Failed to build encrypted handoff payload");
        return 1;
    }

    size_t b64_len = strlen(b64_payload);
    if (b64_len >= SHMEM_SIZE) {
        log_msg("Encrypted handoff payload exceeds %u bytes (%zu)", SHMEM_SIZE, b64_len);
        return 1;
    }

    HANDLE hmap = CreateFileMappingW(
        INVALID_HANDLE_VALUE,
        NULL,
        PAGE_READWRITE,
        0,
        SHMEM_SIZE,
        mem_key
    );
    if (!hmap) {
        log_win32("CreateFileMappingW failed", GetLastError());
        return 1;
    }

    void *view = MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, SHMEM_SIZE);
    if (!view) {
        log_win32("MapViewOfFile failed", GetLastError());
        CloseHandle(hmap);
        return 1;
    }
    memset(view, 0, SHMEM_SIZE);
    memcpy(view, b64_payload, b64_len);
    wchar_t cmdline[32767];
    cmdline[0] = L'\0';
    append_quoted_arg(cmdline, 32767, exe_path);

    char mem_key_utf8[128];
    char mem_key_enc_b64[256];
    if (!wide_to_utf8(mem_key, mem_key_utf8, (int)sizeof(mem_key_utf8)) ||
        !aes192_cbc_encrypt_b64(mem_key_utf8, mem_key_enc_b64, sizeof(mem_key_enc_b64))) {
        log_msg("Failed to encrypt shared memory key");
        UnmapViewOfFile(view);
        CloseHandle(hmap);
        return 1;
    }
    wchar_t mem_key_enc_w[256];
    MultiByteToWideChar(CP_UTF8, 0, mem_key_enc_b64, -1, mem_key_enc_w, 256);

    wchar_t key_arg[320];
    swprintf(key_arg, 320, L"-Key=%ls", mem_key_enc_w);
    append_quoted_arg(cmdline, 32767, key_arg);

    wchar_t click_id[128] = L"";
    if (GetEnvironmentVariableW(L"SP_SHIM_CLICK_ID", click_id, 128) >= 128) return 1;
    wchar_t click_arg[160];
    swprintf(click_arg, 160, L"-ClickId=%ls", click_id);
    append_quoted_arg(cmdline, 32767, click_arg);

    for (int i = 2; i < argc; i++) {
        append_quoted_arg(cmdline, 32767, argv[i]);
    }

    SetEnvironmentVariableW(L"HESDK_LAUNCHER_DIR", install_dir);
    log_msg("Launching %ls (%zu bytes in mapping)", exe_path, b64_len);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);

    if (!CreateProcessW(exe_path, cmdline, NULL, NULL, FALSE, 0, NULL, install_dir, &si, &pi)) {
        log_win32("CreateProcessW failed", GetLastError());
        UnmapViewOfFile(view);
        CloseHandle(hmap);
        return 1;
    }

    log_msg("Game started (pid=%lu); waiting for exit...", (unsigned long)pi.dwProcessId);
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    log_msg("Game exited (code=%lu)", (unsigned long)exit_code);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    UnmapViewOfFile(view);
    CloseHandle(hmap);
    return (int)exit_code;
}
