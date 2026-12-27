# Field findings - QW run (capture sensusprobe-20261227-001113-QW)

Run: vQW confirmed, 53/53 files, 15,688,528 B, `deaths=0`, tailscan
byte-identical to QV (7 runs, every field) - second full NOR determinism
control. All three QW fixes proven in the field:
`bk_san` fix (40/40 `blob_written=ok`, clean `nor_bak_aNN_<KEY>.bin` names,
trio a00/a02/a04 recovered), `ce_nor_bk_lib_path` echo, `SetLastError(0)`
(kept `ce_nor_fmd1_open_error = 0x00000000` - the driver genuinely sets no
LastError, honest zero confirmed).

## 1. NStorageLib resolution mystery - answered, and it deepens

`ce_nor_bk_lib_path = \Windows\NStorageLib.dll` - the loader DID resolve the
bare name to the \Windows path, yet direct `CreateFileW` of that same path
answers `0x02` with `0x2047` (DEVICE-bit) attributes. Same stub class as
DRF/FMD/FTD. Conclusion for all four: **these driver images are readable only
as process mappings; no app-side file path reaches the bytes.** M2 consequence:
offline RE of NStorageLib relies on the sasdallas def files + our live
key-walk results (which describe its behavior completely from outside);
DRF/FMD/FTD images would require cross-process reads of device.exe
(separate consent gate class - backlog, not M2-blocking).

## 2. flashlite4_arm.dll - PII gate escalation (the interesting kind)

With the raised 4 MiB cap the sieve could finally see the whole file:
`g3_action = blocked_pii@3665919`, magic redacted, blob withheld. A VIN-like
pattern lives ~87% deep inside an OEM flash utility (test vectors? real VIN
template? unknown - and deliberately NOT guessed). The gate did its job, but
this file is THE SWDL-protocol RE target for M2.
Response (QX): per-file consent marker `!` in the cfg `grab=` spec ->
`try_grab(consent=1)`: blob exported stick-private, action echoes
`copied_forced@<offset>` (offset is the ONLY content fact), magic stays
redacted. Global `grab_ids=1` semantics untouched (rejected here: it would
also unblock SER_MSG logs = real user messages).

## 3. NOR determinism map (QV -> QW, single session apart)

Key CRC comparison via clean `ce_nor_k*` records (QV disk names garbled,
records clean): **27 stable / 13 live.**
Live: VCPUEventLog_000, RadioSirius, UI_BT_SECURE, UI_Radio, RadioDB1,
RadioDB2, ADB_SYS, UI_NAVI_SECURE, LOC_DAT, LOC_DAT2, UI_DTS_PARAM,
RadioUDCtrl, UI_HMI_UDATA - i.e. event log, radio installs, location data
(the car moved between sessions), usage state.
Stable: ALL `*_SECURE_*` config envelopes, TEL_CALLLIST, TEL_MSG_SET,
UI_HMI(+SECURE/LOCAL_CONFIG), TEL params, TDM_MEM/RTP_RWI & the static
area-22 members, TV/DB sets, AVP_ResumeInfo, MAPUPDATE_DAT.

`nor_drf1.bin` byte diff (12 MiB, 4 KiB blocks): **30 of 3,072 blocks moved
(~1%), 23 ranges**, and the changed blocks self-identify by head:
`BKUP03...` (journal/table copies - 9 blocks, e.g. 0x130000, 0x1C0000,
0x200000, 0x230000, 0x240000, 0x270000, 0x3A0000, 0x3B0000, 0x3D0000),
`UI_BACKUP_DATA` envelope pages (0x1D2000, 0x292000, 0x4E2000, 0x679000),
`VCPUEventV10` log page (0x001000), plus small zero/other deltas
(0x033000, 0x304000 = largest run, 16 KiB).
=> The backup area is snapshot-mostly with small live regions; the two-session
diff IS the region map that BKUPTBL parsing must reproduce offline.

## 4. Carry into the final capture trip (QX cfg)

`probe=10747904,10846208,10944512,11337728,11804672,11829248,11927552`
(the 7 tailscan run starts; each -> 4 KiB `DSK0_<i>_prb.bin` + decode).
Built-in cross-check: `ce_prb<i>_fsize` must reproduce the matching
`ce_scan<i>_fsize` (e.g. 0x3ff4f9) - same sectors, same read primitive.
`grab=!\SD2\APL\flashlite4_arm.dll` (forced). `nor=1` (session #3 control).
If `ce_prb*_hdr` come back plausible and consistent with scan, no further
field work is needed for M2: frame constants, region table, backup keys,
CID/CSD and the read primitive are all field-proven at that point.
