/* logsieve.h - pure helpers for the system-log harvest (QL rev3).
 * Ground rules from community research on a type-225 unit's own log export
 * (aoihu research-ihu-log-export.md): event ring <vol>\ScreenShots_log with
 * slots "<seq3>_<YYYYMMDDHHMMSS>_<trigger>", CYCLICLOG/HLversion300/E001 file
 * magics, crash-adjacent HL.TXT + Exception.log. Pure C: host-testable. */
#ifndef LOGSIEVE_H
#define LOGSIEVE_H

/* case-insensitive "vin" scan -> first offset, or -1. Covers ASCII and
 * UTF-16 (LE and BE) so a UTF-16 log cannot bypass the gate. Gate for
 * copying vendor log content out of the unit (fail-closed on PII). */
int  ls_id_hit(const char *blob, int len);

/* first printable ASCII run of head (max 12 chars) -> magic tag, "none" if
 * the file starts binary; mirrors the census' magic recognition */
void ls_magic(const unsigned char *head, int n, char *out, int m);

/* slot dirs: names like "040_20261103080507_R". QO: reset-trigger slots
 * ("_R") are picked FIRST (crash-adjacent, keep them while they exist),
 * then newest by the embedded 14-digit timestamp (NOT by seq prefix - it
 * wraps). Names without a usable stamp never win against stamped names.
 * Writes up to max indices into out_idx (best first); returns count. */
int  ls_slot_pick(char names[64][40], int n, int out_idx[4], int max);

/* ---- MBR / geometry decode (pure; input = head sectors buffer) ---- */
typedef struct {
    int  sig;                  /* 0xAA55 -> 0x55AA word at 510 as read        */
    int  n_parts;              /* usable MBR entries (0-4)                    */
    unsigned part_start[4], part_sectors[4];
    int  part_type[4], part_boot[4];
    int  chs_fallback;         /* 1: LBA fields zero but CHS nonzero for some entry */
    int  gpt_lba1;             /* 1: "EFI PART" at sector 1 (buffer needs >=1024B) */
    int  n_holes;              /* unclaimed [start,sectors) runs within total */
    unsigned hole_start[6], hole_sectors[6];
} LSMAP;
void ls_map(const unsigned char *head16, unsigned total_sectors, LSMAP *out);

#endif
