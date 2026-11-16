const std = @import("std");
const builtin = @import("builtin");

const required_zig_version = "0.16.0";

pub fn build(b: *std.Build) void {
    comptime {
        if (!std.mem.eql(u8, builtin.zig_version_string, required_zig_version)) {
            @compileError("webpkiz requires Zig " ++ required_zig_version ++ "; found " ++ builtin.zig_version_string);
        }
    }

    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const webpkiz = b.addModule("webpkiz", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const library = b.addLibrary(.{
        .name = "webpkiz",
        .root_module = webpkiz,
    });
    b.installArtifact(library);

    const tests = b.addTest(.{ .root_module = webpkiz });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run webpkiz tests");
    test_step.dependOn(&run_tests.step);
}
