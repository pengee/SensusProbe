# make_manifest.py — write pkg/ManifestFile.ini (UTF-16LE BOM + CRLF, FORMAT.md)
# Usage: python tools/make_manifest.py --view SampleQt.exe --name "Sensus M0" --appver 1
import argparse
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent

ap = argparse.ArgumentParser()
ap.add_argument("--view", required=True, help="ViewProcessName exe")
ap.add_argument("--name", required=True, help="ApplicationName")
ap.add_argument("--appver", type=int, default=1)
a = ap.parse_args()

ini = f"""[Common]
FormatVersion = 4
PackageID = 0x00000082
PartNumber = "00000082AA"
QtVersionRequirement = 511
ApplicationCategory = 3
AudioOutputPriority = 1
ApplicationVersion = {a.appver}
UseApplicationMemory = 10240
IconPath = "icon.png"
IconPathOTA = "otaicon.png"
IconPathMinimized = "miniicon.png"
EnableMaximizedTile = 1
ViewProcessName = "{a.view}"
ApplicationName = "{a.name}"

[ApplicationNameENG_US]
ApplicationName = "{a.name}"

[ApplicationNameENG_UK]
ApplicationName = "{a.name}"

[TTSNameENG_US]
ApplicationNameTTS = "{a.name}"

[TTSNameENG_UK]
ApplicationNameTTS = "{a.name}"

[Framework]
AppStatus = "Debug"
AppIcon = "tile.png"
EnableAnalytics = false
JenkinsBuildNumber = "0"
AppGitHash = "local"
FrameworkGitHash = "unknown"
QtBaseGitHash = "unknown"
BuildToolsGitHash = "unknown"
JenkinsBuildLauncherGitHash = "unknown"
ProjectApplicationName = "{a.name}"
ProjectName = "SensusProbe"
"""
out = REPO / "pkg" / "ManifestFile.ini"
out.parent.mkdir(parents=True, exist_ok=True)
# normalize: collapse any existing CRLF/CR to LF first, then to CRLF (source file
# line endings must not leak in — that produced \r\r\n on a Windows checkout)
normalized = ini.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
out.write_bytes(b"\xff\xfe" + normalized.encode("utf-16-le"))
print(f"wrote {out} ({out.stat().st_size} bytes, UTF-16LE+BOM, CRLF)")
