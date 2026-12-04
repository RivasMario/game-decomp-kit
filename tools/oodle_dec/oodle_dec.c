/* Decompress Oodle pages dumped by `dkit.engines.telltale.ttarch2 dump-job`.
 *
 *   oodle_dec <oo2core_5_win64.dll> <sections dir> <out file> [page size]
 *
 * Why a separate program: OodleLZ_Decompress lives in a 64-bit Windows DLL, and a DLL can only be loaded by a
 * process of its own architecture. On win-arm64 the ARM64 Python cannot load it (WinError 193), but an x64 build
 * of this runs fine under the OS's x64 emulation. Build it with the x64 cross compiler that ships with MSVC:
 *
 *   "<VS>\VC\Auxiliary\Build\vcvarsall.bat" arm64_x64 && cl /nologo /O2 /MT oodle_dec.c /Fe:oodle_dec.exe
 *
 * The DLL is read from the game's own install at run time and is never copied into this repo.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

/* Oodle's public decode entry point. fuzzSafe/checkCRC/verbosity then five unused buffers and the thread phase. */
typedef intptr_t(*OodleLZ_Decompress_t)(const void *src, intptr_t srcLen, void *dst, intptr_t dstLen,
                                        int fuzzSafe, int checkCRC, int verbosity,
                                        void *decBufBase, intptr_t decBufSize,
                                        void *fpCallback, void *callbackUserData,
                                        void *decoderMemory, intptr_t decoderMemorySize, int threadPhase);

#define FUZZ_SAFE 1
#define UNTHREADED 3

static unsigned char *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    *len = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *buf = malloc(*len ? *len : 1);
    if (buf && fread(buf, 1, *len, f) != *len) {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    return buf;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: oodle_dec <oo2core dll> <sections dir> <out file> [page size]\n");
        return 2;
    }
    size_t page = argc > 4 ? (size_t)strtoul(argv[4], NULL, 0) : 0x10000;

    HMODULE dll = LoadLibraryA(argv[1]);
    if (!dll) {
        fprintf(stderr, "LoadLibrary(%s) failed: %lu\n", argv[1], GetLastError());
        return 1;
    }
    OodleLZ_Decompress_t decompress = (OodleLZ_Decompress_t)GetProcAddress(dll, "OodleLZ_Decompress");
    if (!decompress) {
        fprintf(stderr, "OodleLZ_Decompress not exported by %s\n", argv[1]);
        return 1;
    }

    FILE *out = fopen(argv[3], "wb");
    if (!out) {
        fprintf(stderr, "cannot write %s\n", argv[3]);
        return 1;
    }
    unsigned char *dst = malloc(page);
    long long total = 0;
    int i = 0;
    for (;; i++) {
        char path[MAX_PATH];
        snprintf(path, sizeof path, "%s\\sec_%06d.oz", argv[2], i);
        size_t len = 0;
        unsigned char *src = slurp(path, &len);
        if (!src)
            break;  /* ran out of sections */
        intptr_t n = decompress(src, (intptr_t)len, dst, (intptr_t)page,
                                FUZZ_SAFE, 0, 0, NULL, 0, NULL, NULL, NULL, 0, UNTHREADED);
        free(src);
        if (n <= 0) {
            fprintf(stderr, "section %d (%zu bytes) failed to decompress: returned %lld\n", i, len, (long long)n);
            fclose(out);
            return 1;
        }
        fwrite(dst, 1, (size_t)n, out);
        total += n;
    }
    fclose(out);
    if (!i) {
        fprintf(stderr, "no sec_000000.oz in %s\n", argv[2]);
        return 1;
    }
    printf("%d sections -> %lld bytes in %s\n", i, total, argv[3]);
    return 0;
}
