//! Test-only driver for `hub_http.Client`. Prints one line per request, then the elapsed time.
//! usage: sfs-https-probe <endpoint url> <path> [name=value ...]

const std = @import("std");
const hub_http = @import("sfs").hub_http;

const Plan = struct {
    client: *hub_http.Client,
    request: hub_http.Client.Request,
    count: usize,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.next();
    const url = args.next() orelse return error.Usage;
    var request: hub_http.Client.Request = .{ .path = args.next() orelse return error.Usage, .idempotent = true };
    var options: hub_http.Client.Options = .{ .endpoint_url = url };
    var threads: usize = 1;
    var count: usize = 1;
    var body: []u8 = &.{};
    defer gpa.free(body);
    while (args.next()) |arg| {
        const name, const value = std.mem.cutScalar(u8, arg, '=') orelse return error.Usage;
        const is = struct {
            fn is(a: []const u8, b: []const u8) bool {
                return std.mem.eql(u8, a, b);
            }
        }.is;
        if (is(name, "ca")) {
            options.ca_file = value;
        } else if (is(name, "token")) {
            request.auth = .{ .bearer = value };
        } else if (is(name, "actor")) {
            request.auth = .{ .actor = value };
        } else if (is(name, "method")) {
            request.method = value;
        } else {
            const number = try std.fmt.parseInt(u32, value, 10);
            if (is(name, "io")) {
                options.io_timeout_ms = number;
            } else if (is(name, "connect")) {
                options.connect_timeout_ms = number;
            } else if (is(name, "total")) {
                options.total_timeout_ms = number;
            } else if (is(name, "max")) {
                request.max_response_bytes = number;
            } else if (is(name, "threads")) {
                threads = number;
            } else if (is(name, "count")) {
                count = number;
            } else if (is(name, "idempotent")) {
                request.idempotent = number != 0;
            } else if (is(name, "body")) {
                body = try gpa.alloc(u8, number);
                for (body, 0..) |*byte, i| byte.* = @truncate(i *% 31);
                request.body = body;
            } else return error.Usage;
        }
    }

    var client = hub_http.Client.init(gpa, options) catch |err| {
        std.debug.print("init {s}\n", .{@errorName(err)});
        return;
    };
    defer client.deinit();
    const plan: Plan = .{ .client = &client, .request = request, .count = count };
    const workers = try gpa.alloc(std.Thread, threads);
    defer gpa.free(workers);
    const start = std.Io.Clock.awake.now(init.io);
    for (workers) |*worker| worker.* = try std.Thread.spawn(.{}, run, .{ gpa, plan });
    for (workers) |worker| worker.join();
    std.debug.print("ms {d}\n", .{start.durationTo(std.Io.Clock.awake.now(init.io)).toMilliseconds()});
}

fn run(gpa: std.mem.Allocator, plan: Plan) void {
    for (0..plan.count) |_| {
        const response = plan.client.request(gpa, plan.request) catch |err| {
            std.debug.print("error {s}\n", .{@errorName(err)});
            continue;
        };
        defer gpa.free(response.body);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(response.body, &digest, .{});
        std.debug.print("ok {d} {d} {x}\n", .{ response.status, response.body.len, &digest });
    }
}
