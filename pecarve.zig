const std = @import("std");

const Candidate = struct {
    offset: usize,
    pe_off: usize,
    section_count: u16,
    size_opt: u16,
    is_pe32_plus: bool,
};

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    if (args.len < 2) {
        printUsage();
        return;
    }

    var input_path: ?[]const u8 = null;
    var out_dir: []const u8 = "carved_pe";
    var min_size: usize = 4096;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printUsage();
            return;
        } else if (std.mem.eql(u8, arg, "--out") and i + 1 < args.len) {
            i += 1;
            out_dir = args[i];
        } else if (std.mem.eql(u8, arg, "--min-size") and i + 1 < args.len) {
            i += 1;
            min_size = std.fmt.parseInt(usize, args[i], 10) catch 4096;
            if (min_size < 512) min_size = 512;
        } else if (input_path == null) {
            input_path = arg;
        }
    }

    if (input_path == null) {
        printUsage();
        return;
    }

    try run(input_path.?, out_dir, min_size, allocator);
}

fn printUsage() void {
    const usage =
        \\pecarve - Embedded PE/Blob Carver
        \\
        \\Usage: pecarve <input_file> [options]
        \\
        \\Options:
        \\  --out <dir>       Output directory (default: carved_pe)
        \\  --min-size <n>    Minimum carved size in bytes (default: 4096)
        \\  -h, --help        Show help
        \\
        \\Examples:
        \\  pecarve suspicious.bin
        \\  pecarve memory_dump.bin --out extracted --min-size 2048
        \\
    ;
    std.debug.print("{s}", .{usage});
}

fn run(input_path: []const u8, out_dir: []const u8, min_size: usize, allocator: std.mem.Allocator) !void {
    const file = std.fs.cwd().openFile(input_path, .{}) catch |err| {
        std.debug.print("Error opening input file: {}\n", .{err});
        return;
    };
    defer file.close();

    const file_size = (try file.stat()).size;
    const data = try file.readToEndAlloc(allocator, file_size);
    defer allocator.free(data);

    var candidates: std.ArrayList(Candidate) = .empty;
    defer candidates.deinit(allocator);

    try findCandidates(data, &candidates, allocator);

    std.debug.print("\n=== Embedded PE Carver ===\n", .{});
    std.debug.print("Input:      {s}\n", .{input_path});
    std.debug.print("Input size: {d} bytes\n", .{data.len});
    std.debug.print("Candidates: {d}\n\n", .{candidates.items.len});

    if (candidates.items.len == 0) {
        std.debug.print("No valid embedded PE candidates found.\n", .{});
        return;
    }

    try std.fs.cwd().makePath(out_dir);

    var carved: usize = 0;
    for (candidates.items, 0..) |cand, idx| {
        const next_offset = if (idx + 1 < candidates.items.len) candidates.items[idx + 1].offset else data.len;

        const end_off = estimateCarveEnd(data, cand, next_offset);
        if (end_off <= cand.offset) continue;

        const carve_size = end_off - cand.offset;
        if (carve_size < min_size) continue;

        const blob = data[cand.offset..end_off];

        const fname = try std.fmt.allocPrint(allocator, "pe_{d:0>3}_off_{x:0>8}_size_{d}.bin", .{ carved + 1, cand.offset, carve_size });
        defer allocator.free(fname);

        const out_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ out_dir, fname });
        defer allocator.free(out_path);

        const out_file = std.fs.cwd().createFile(out_path, .{ .truncate = true }) catch continue;
        defer out_file.close();
        try out_file.writeAll(blob);

        carved += 1;

        std.debug.print("[+] Carved #{d}: off=0x{x} size={d} -> {s}\n", .{ carved, cand.offset, carve_size, out_path });
    }

    std.debug.print("\nSummary: carved {d} PE blob(s) to {s}\n", .{ carved, out_dir });
}

fn findCandidates(data: []const u8, out: *std.ArrayList(Candidate), allocator: std.mem.Allocator) !void {
    var i: usize = 0;
    while (i + 0x40 < data.len) : (i += 1) {
        if (data[i] != 'M' or data[i + 1] != 'Z') continue;

        const e_lfanew = readU32(data, i + 0x3C) catch continue;
        if (e_lfanew > 0x100000) continue;

        const pe_off = i + @as(usize, @intCast(e_lfanew));
        if (pe_off + 0x18 >= data.len) continue;
        if (!std.mem.eql(u8, data[pe_off .. pe_off + 4], "PE\x00\x00")) continue;

        const sec_count = readU16(data, pe_off + 6) catch continue;
        const size_opt = readU16(data, pe_off + 20) catch continue;
        if (sec_count == 0 or sec_count > 128) continue;

        const opt_off = pe_off + 24;
        if (opt_off + size_opt > data.len) continue;

        const magic = readU16(data, opt_off) catch continue;
        const is_pe32_plus = magic == 0x20B;
        if (magic != 0x10B and magic != 0x20B) continue;

        try out.append(allocator, .{
            .offset = i,
            .pe_off = pe_off,
            .section_count = sec_count,
            .size_opt = size_opt,
            .is_pe32_plus = is_pe32_plus,
        });
    }
}

fn estimateCarveEnd(data: []const u8, cand: Candidate, next_offset: usize) usize {
    const base = cand.offset;
    const opt_off = cand.pe_off + 24;

    const size_headers = readU32(data, opt_off + 60) catch 0;
    var best_end = base + @as(usize, @intCast(size_headers));

    const sec_table_off = opt_off + cand.size_opt;
    var s: usize = 0;
    while (s < cand.section_count) : (s += 1) {
        const off = sec_table_off + s * 40;
        if (off + 40 > data.len) break;

        const ptr_raw = readU32(data, off + 20) catch continue;
        const size_raw = readU32(data, off + 16) catch continue;

        const sec_end = base + @as(usize, @intCast(ptr_raw)) + @as(usize, @intCast(size_raw));
        if (sec_end > best_end) best_end = sec_end;
    }

    if (best_end > data.len) best_end = data.len;
    if (best_end > next_offset) best_end = next_offset;

    // Guard: avoid tiny weird candidates.
    if (best_end < base + 512) {
        const fallback = @min(next_offset, base + 64 * 1024);
        return fallback;
    }

    return best_end;
}

fn readU16(data: []const u8, off: usize) !u16 {
    if (off + 2 > data.len) return error.OutOfBounds;
    return @as(u16, data[off]) | (@as(u16, data[off + 1]) << 8);
}

fn readU32(data: []const u8, off: usize) !u32 {
    if (off + 4 > data.len) return error.OutOfBounds;
    return @as(u32, data[off]) |
        (@as(u32, data[off + 1]) << 8) |
        (@as(u32, data[off + 2]) << 16) |
        (@as(u32, data[off + 3]) << 24);
}
