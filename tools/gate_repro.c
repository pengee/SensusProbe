/* gate_repro.c - verify ls_id_hit against an arbitrary file (host tool).
 * Usage: gate_repro.exe <path> [path...]
 * Field QO: captured SER_MSG.LOG files contained "RcvInfo" (case-insensitive
 * 'vin') and "SetVINOriginal" - this tool proves the gate WOULD have blocked
 * them, isolating a bypass to cfg state rather than the sieve. */
#include <stdio.h>
#include <string.h>
#include "../src/logsieve.h"

int main(int argc, char **argv)
{
    static unsigned char big[2000000];
    int a;
    const char *frag = "dwCamRcvInfo=0][CameraInstalled=6]";
    /* 'vin' of "RcvInfo" sits at offset 7 (d0 w1 C2 a3 m4 R5 c6 v7) */
    printf("fragment hit = %d (expect %d)\n",
           ls_id_hit(frag, (int)strlen(frag)), 7);
    for (a = 1; a < argc; a++) {
        FILE *f = fopen(argv[a], "rb");
        size_t n;
        if (!f) { printf("%s: cannot open\n", argv[a]); continue; }
        n = fread(big, 1, sizeof(big), f);
        fclose(f);
        printf("%s: len=%d hit=%d\n", argv[a], (int)n,
               ls_id_hit((const char *)big, (int)n));
    }
    return 0;
}
