const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSmall });

    for ([_][]const u8{ "probe", "node" }) |variant| {
        const options = b.addOptions();
        options.addOption([]const u8, "variant", variant);
        options.addOption(bool, "proxy_capable", std.mem.eql(u8, variant, "node"));

        const exe = b.addExecutable(.{
            .name = variant,
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/main.zig"),
                .target = target,
                .optimize = optimize,
                .single_threaded = false,
                .strip = true,
                .link_libc = true,
            }),
        });
        exe.root_module.addOptions("build_options", options);
        b.installArtifact(exe);

        const tests = b.addTest(.{ .root_module = exe.root_module });
        const run_tests = b.addRunArtifact(tests);
        const test_step = b.step(b.fmt("test-{s}", .{variant}), b.fmt("Run {s} tests", .{variant}));
        test_step.dependOn(&run_tests.step);
    }
}
