SensusProbe static import surface (measured on the SHIPPED binary, not source intent)
=====================================================================================

Tool: WEC7 SDK dumpbin /IMPORTS. Re-verify after any rebuild:
  dumpbin /IMPORTS build\SensusProbe.exe | Select-String "Ordinal|dll"

DLLs (exactly 5, all proven loadable on the 3.2 by M0's SampleQt):
  Qt5Core.dll, Qt5Gui.dll, QtVictoriaIF.dll, libGLESv2.dll  (def-generated thunks)
  COREDLL.dll  (66 entries, ordinal-only: the SDK's trimmed coredll.lib emits ordinals)

Notable ordinals
  87  = __C_specific_handler  KEPT ON PURPOSE: required by the per-step SEH
      containment (spec 1.3). Field-proven: CaptureWorker.exe, emmc-reader.dll and
      nor-reader.dll all import it and loaded+executed on this 3.2.
  2528 = __GetUserKData       REMOVED as of QD. History:
      - QB imported it via an explicit extern (fixed in QC source).
      - QC still imported it because WEC7 kfuncs.h:370-380 implements
        GetCurrentProcessId() as an __inline calling __GetUserKData - any call site
        silently re-adds the import (probe.c make_run_id + modules.c own-snapshot
        were the culprits). TRAP: header inlines defeat import-surface discipline;
        always verify the BINARY after claiming a rule-#1 fix.
      - QD: make_run_id uses tick/RTC/stack-address entropy; modules.c resolves
        "GetCurrentProcessId" via apisurface (0 = calling process is the fallback,
        so correctness never depends on the export).
      - Even while present, it was never a load risk on THIS unit (SF trio imports
        2528 and loaded), but rule #1 keeps the surface unit-agnostic.

Everything else in the 66-entry table is ordinary CE7 coredll API (file, registry,
volume, time, sync, heap, CRT helpers) - all present in M0 SampleQt's proven set or
the SF trio's proven set. Anything exotic is runtime-resolved and reported in the
"apisurface" report section (absence = data, never load-death).

Census of the runtime-resolved set (from the 3.2 report) is itself 3.0-vs-3.2
API-surface delta evidence for M2.

--- raw dumpbin /IMPORTS of the QD binary follows ---
Microsoft (R) COFF/PE Dumper Version 9.00.30729.4998
Copyright (C) Microsoft Corporation.  All rights reserved.


Dump of file pkg\SensusProbe.exe

File Type: EXECUTABLE IMAGE

  Section contains the following imports:

    Qt5Core.dll
                 23110 Import Address Table
                 21924 Import Name Table
                     0 time date stamp
                     0 Index of first forwarder reference

                 1411 ?sharedNull@QArrayData@@SAPAU1@XZ
                  8DD ?deallocate@QArrayData@@SAXPAU1@II@Z
                  5F3 ?allocate@QArrayData@@SAPAU1@IIIV?$QFlags@W4AllocationOption@QArrayData@@@@@Z
                  944 ?dispose@QListData@@SAXPAUData@1@@Z
                  8B5 ?data@QArrayData@@QAAPAXXZ
                  286 ??1QString@@QAA@XZ
                 1659 ?top@QRect@@QBAHXZ
                 17A0 ?width@QRect@@QBAHXZ
                  B4A ?height@QRect@@QBAHXZ
                 17DE ?y@QRect@@QBAHXZ
                 17D6 ?x@QRect@@QBAHXZ
                  132 ??0QRect@@QAA@HHHH@Z
                  ADB ?fromUtf8@QString@@SA?AV1@PBDH@Z
                  124 ??0QPoint@@QAA@HH@Z
                  A1E ?exit@QCoreApplication@@SAXH@Z
                  FEA ?qWinMain@@YAXPAUHINSTANCE__@@0PADHAAHAAV?$QVector@PAD@@@Z
                  5C2 ?addLibraryPath@QCoreApplication@@SAXABVQString@@@Z
                  AE2 ?fromWCharArray@QString@@SA?AV1@PBGH@Z

    Qt5Gui.dll
                 2315C Import Address Table
                 21970 Import Name Table
                     0 time date stamp
                     0 Index of first forwarder reference

                 15B5 ?setPen@QPainter@@QAAXABVQColor@@@Z
                  297 ??1QGuiApplication@@UAA@XZ
                  5CF ?addApplicationFont@QFontDatabase@@SAHABVQString@@@Z
                   6E ??0QGuiApplication@@QAA@AAHPAPADH@Z
                  350 ??1QWindow@@UAA@XZ
                  2B9 ??1QOpenGLContext@@UAA@XZ
                  789 ?close@QWindow@@QAA_NXZ
                  A99 ?exec@QGuiApplication@@SAHXZ
                 173C ?show@QWindow@@QAAXXZ
                 1349 ?resize@QWindow@@QAAXHH@Z
                  968 ?doneCurrent@QOpenGLContext@@QAAXXZ
                  F78 ?makeCurrent@QOpenGLContext@@QAA_NPAVQSurface@@@Z
                  7F9 ?create@QOpenGLContext@@QAA_NXZ
                 14FA ?setFormat@QOpenGLContext@@QAAXABVQSurfaceFormat@@@Z
                 1431 ?setBrush@QPainter@@QAAXW4BrushStyle@Qt@@@Z
                  9FD ?drawRect@QPainter@@QAAXABVQRect@@@Z
                   22 ??0QBrush@@QAA@ABVQColor@@W4BrushStyle@Qt@@@Z
                 1430 ?setBrush@QPainter@@QAAXABVQBrush@@@Z
                  27D ??1QBrush@@QAA@XZ
                  9FF ?drawRect@QPainter@@QAAXHHHH@Z
                   EE ??0QOpenGLPaintDevice@@QAA@HH@Z
                  10F ??0QPainter@@QAA@PAVQPaintDevice@@@Z
                  E0A ?isActive@QPainter@@QBA_NXZ
                   53 ??0QFont@@QAA@ABVQString@@HH_N@Z
                 15BD ?setPixelSize@QFont@@QAAXH@Z
                   2E ??0QColor@@QAA@HHHH@Z
                  ADE ?fillRect@QPainter@@QAAXABVQRect@@ABVQColor@@@Z
                 14DB ?setFont@QPainter@@QAAXABVQFont@@@Z
                   CE ??0QOpenGLContext@@QAA@PAVQObject@@@Z
                  A1B ?drawText@QPainter@@QAAXABVQPoint@@ABVQString@@@Z
                  A1E ?drawText@QPainter@@QAAXABVQRect@@HABVQString@@PAV2@@Z
                  28A ??1QFont@@QAA@XZ
                  2DB ??1QPainter@@QAA@XZ
                  2C9 ??1QOpenGLPaintDevice@@UAA@XZ
                 1849 ?swapBuffers@QOpenGLContext@@QAAXPAVQSurface@@@Z
                  E3F ?isExposed@QWindow@@QBA_NXZ
                  1BE ??0QSurfaceFormat@@QAA@XZ
                 15F3 ?setRenderableType@QSurfaceFormat@@QAAXW4RenderableType@1@@Z
                 16DE ?setVersion@QSurfaceFormat@@QAAXHH@Z
                  24D ??0QWindow@@QAA@PAVQScreen@@@Z
                 1640 ?setSurfaceType@QWindow@@QAAXW4SurfaceType@QSurface@@@Z
                 1504 ?setFormat@QWindow@@QAAXABVQSurfaceFormat@@@Z
                  327 ??1QSurfaceFormat@@QAA@XZ

    QtVictoriaIF.dll
                 2320C Import Address Table
                 21A20 Import Name Table
                     0 time date stamp
                     0 Index of first forwarder reference

                  1B4 ?GetQexecId@QVICIFQexecIdManager@@QBAIXZ
                  1A2 ?GetInstance@QVICIFQexecIdManager@@SAPAV1@XZ
                  165 ?DeleteEventCallback@QVICIFBuiltInSystemUI@@QAA_NPBVAbstractQVICIFBuiltInSystemUICallBack@@@Z
                  126 ?AddEventCallback@QVICIFBuiltInSystemUI@@QAA_NPBVAbstractQVICIFBuiltInSystemUICallBack@@@Z
                  1D3 ?Initialize@QVICIFBuiltInSystemUI@@QAAXXZ
                  195 ?GetInstance@QVICIFBuiltInSystemUI@@SAPAV1@XZ
                  1FE ?ReportWillSetWidgetStateCompleted@QVICIFBuiltInSystemUI@@QBA_NW4QVICIF_PAUSING_RESULT@1@@Z
                  1FC ?ReportDidSetWidgetStateCompleted@QVICIFBuiltInSystemUI@@QBA_NW4QVICIF_DRAWING_RESULT@1@@Z
                  1CA ?GetWidgetState@QVICIFUserInterface@@QBA?AW4QVICIF_WIDGET_STATE@QtVictoriaIF_Common@@XZ
                  1A8 ?GetInstance@QVICIFUserInterface@@SAPAV1@XZ

    libGLESv2.dll
                 23238 Import Address Table
                 21A4C Import Name Table
                     0 time date stamp
                     0 Index of first forwarder reference

                   1E glClearColor
                  11A glViewport
                   19 glClear

    COREDLL.dll
                 23000 Import Address Table
                 21814 Import Name Table
                     0 time date stamp
                     0 Index of first forwarder reference

                      Ordinal  1231
                      Ordinal  1018
                      Ordinal    87
                      Ordinal  1047
                      Ordinal  1064
                      Ordinal  2005
                      Ordinal  1068
                      Ordinal  1044
                      Ordinal    63
                      Ordinal  2008
                      Ordinal  2002
                      Ordinal  2003
                      Ordinal  1043
                      Ordinal  1041
                      Ordinal   497
                      Ordinal    12
                      Ordinal     2
                      Ordinal   228
                      Ordinal   544
                      Ordinal   163
                      Ordinal   172
                      Ordinal   459
                      Ordinal   461
                      Ordinal   460
                      Ordinal   455
                      Ordinal   165
                      Ordinal   161
                      Ordinal   184
                      Ordinal   181
                      Ordinal   527
                      Ordinal   167
                      Ordinal   180
                      Ordinal  1241
                      Ordinal   529
                      Ordinal   170
                      Ordinal   179
                      Ordinal   517
                      Ordinal   717
                      Ordinal   516
                      Ordinal   542
                      Ordinal    88
                      Ordinal   528
                      Ordinal   196
                      Ordinal   553
                      Ordinal   171
                      Ordinal   175
                      Ordinal   168
                      Ordinal   173
                      Ordinal    21
                      Ordinal    20
                      Ordinal    25
                      Ordinal  1492
                      Ordinal   160
                      Ordinal     4
                      Ordinal     5
                      Ordinal    11
                      Ordinal   535
                      Ordinal   492
                      Ordinal  1177
                      Ordinal   530
                      Ordinal    10
                      Ordinal   875
                      Ordinal   876
                      Ordinal   197
                      Ordinal   166
                      Ordinal   537
                      Ordinal  1054

  Summary

       11000 .data
        1000 .pdata
        2000 .rdata
       10000 .text
