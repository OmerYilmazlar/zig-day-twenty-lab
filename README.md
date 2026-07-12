# Day Twenty: Embedded PE/Blob Carver

A Zig-based carver that scans large files/memory dumps for embedded PE executables and extracts each candidate blob.

## Features

- Scans for `MZ` signatures and validates `PE\0\0` headers
- Supports PE32 and PE32+
- Estimates carve boundaries using PE headers + section raw ranges
- Writes each carved blob to output directory with offset/size in filename

## Build

```bash
# Standard build
zig build-exe pecarve.zig -O ReleaseSmall

# Optimized Windows build
zig build-exe pecarve.zig -target x86_64-windows-gnu -O ReleaseSmall -fstrip -femit-bin="pecarve.exe"
```

## Usage

```bash
# Basic carve
pecarve suspicious.bin

# Custom output directory
pecarve suspicious.bin --out extracted

# Lower minimum carve size
pecarve suspicious.bin --min-size 2048
```

## Options

| Option | Description |
|--------|-------------|
| `--out <dir>` | Output directory (default: `carved_pe`) |
| `--min-size <n>` | Minimum carved size in bytes (default: 4096) |
| `-h`, `--help` | Show help |

## Example Output

```text
=== Embedded PE Carver ===
Input:      memory_dump.bin
Input size: 7340032 bytes
Candidates: 4

[+] Carved #1: off=0x0001A200 size=225280 -> carved_pe/pe_001_off_0001a200_size_225280.bin
[+] Carved #2: off=0x003FA000 size=98304 -> carved_pe/pe_002_off_003fa000_size_98304.bin

Summary: carved 2 PE blob(s) to carved_pe
```

## Why It Matters

Payloads are often embedded inside installers, packed droppers, memory captures, or container files. Carving isolates suspicious binaries for separate analysis.

## Related Tools

- Day Four: PE Parser (`peparse`)
- Day Eight: Imports Lister (`implist`)
- Day Thirteen: Packer Detector (`packcheck`)

## License

MIT License - See LICENSE file
