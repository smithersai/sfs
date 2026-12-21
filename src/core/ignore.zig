//! `.gitignore` matching with git's exact semantics (checked against git 2.50.1 by
//! `scripts/test-ignore-against-git.mjs`). OS-free: callers read the files.
//!
//! A wrong "ignored" silently drops a person's work, so every limit fails towards "not ignored":
//! see `max_file_bytes`, `max_steps`, `max_nested_files` and `Set.put`.
//!
//! Not covered, because they are the caller's job:
//! - Tracked files are never ignored by git, whatever the rules say. Check the index first.
//! - `.git/info/exclude`, `core.excludesFile` and `core.ignoreCase` are not consulted.
//! - git does not follow a `.gitignore` that is a symbolic link. Do not `put` one.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// A larger ignore file is not parsed (git's own limit is 100 MiB). Its rules are unknown, so
/// nothing below its directory is ignored, unless a deeper ignore file says so or an ignored
/// parent directory already hides that directory.
pub const max_file_bytes: usize = 1 << 20;

/// Work allowed in one `isIgnored` call, roughly one step per rule tried and per byte compared.
/// Spending it all answers "not ignored". Ordinary queries use well under a thousand steps.
pub const max_steps: u32 = 1 << 24;

/// Non-empty ignore files that may apply to one path. A path below more is "not ignored".
pub const max_nested_files: usize = 256;

const Rule = struct {
    /// Pattern text in `Rules.text`, without `!`, a trailing `/` or a leading `/`.
    start: u32,
    len: u32,
    /// Bytes before the first of `* ? [ \`; compared literally before any glob matching.
    literal: u32,
    flags: packed struct(u8) {
        negated: bool,
        dir_only: bool,
        /// Has a leading or middle `/`: matched against the path, not the last component.
        anchored: bool,
        /// `*` followed by plain text, such as `*.o`.
        suffix: bool,
        _: u4 = 0,
    },
};

const Verdict = enum { undecided, ignored, included };
const Budget = error{BudgetExhausted};

/// The parsed rules of one ignore file. Owns a copy of the text.
pub const Rules = struct {
    allocator: Allocator,
    text: []const u8 = &.{},
    rules: []const Rule = &.{},
    /// The file exceeded `max_file_bytes`; its rules are unknown.
    too_large: bool = false,

    pub fn parse(allocator: Allocator, bytes: []const u8) Allocator.Error!Rules {
        if (bytes.len > max_file_bytes) return .{ .allocator = allocator, .too_large = true };

        const text = try allocator.dupe(u8, bytes);
        errdefer allocator.free(text);
        var rules: std.ArrayListUnmanaged(Rule) = .empty;
        errdefer rules.deinit(allocator);

        var pos: usize = if (std.mem.startsWith(u8, text, "\xef\xbb\xbf")) 3 else 0;
        while (pos < text.len) {
            const newline = std.mem.findScalarPos(u8, text, pos, '\n');
            const end = newline orelse text.len;
            if (parseLine(text, pos, end)) |rule| try rules.append(allocator, rule);
            pos = end + 1;
        }
        const owned = try rules.toOwnedSlice(allocator);
        return .{ .allocator = allocator, .text = text, .rules = owned };
    }

    pub fn deinit(self: *Rules) void {
        self.allocator.free(self.text);
        self.allocator.free(self.rules);
        self.* = undefined;
    }

    fn isEmpty(self: *const Rules) bool {
        return self.rules.len == 0 and !self.too_large;
    }

    /// The last matching rule decides. `path` is relative to this file's directory.
    fn verdict(self: *const Rules, path: []const u8, name: []const u8, is_dir: bool, steps: *u32) Budget!Verdict {
        if (self.too_large) return .included;
        var i = self.rules.len;
        while (i > 0) {
            i -= 1;
            const rule = self.rules[i];
            try spend(steps, 1);
            if (rule.flags.dir_only and !is_dir) continue;
            const pattern = self.text[rule.start..][0..rule.len];
            if (try ruleMatches(rule, pattern, if (rule.flags.anchored) path else name, steps))
                return if (rule.flags.negated) .included else .ignored;
        }
        return .undecided;
    }
};

/// Null for blank lines, comments and patterns that can never match.
fn parseLine(text: []const u8, line_start: usize, line_end: usize) ?Rule {
    if (line_start == line_end or text[line_start] == '#') return null;
    var start = line_start;
    var end = line_end;
    // git drops one CR before the newline (it appends a newline to an unterminated last line),
    // and its C strings end at the first NUL.
    if (text[end - 1] == '\r') end -= 1;
    if (std.mem.findScalar(u8, text[start..end], 0)) |nul| end = start + nul;
    end = start + trimmedLen(text[start..end]);

    var rule: Rule = .{ .start = 0, .len = 0, .literal = 0, .flags = .{
        .negated = false,
        .dir_only = false,
        .anchored = false,
        .suffix = false,
    } };
    if (start < end and text[start] == '!') {
        rule.flags.negated = true;
        start += 1;
    }
    // An escaped trailing slash also counts here, leaving a lone `\` that matches nothing.
    if (start < end and text[end - 1] == '/') {
        rule.flags.dir_only = true;
        end -= 1;
    }
    if (std.mem.findScalar(u8, text[start..end], '/') != null) {
        rule.flags.anchored = true;
        if (text[start] == '/') start += 1;
    }
    if (start == end) return null;

    const pattern = text[start..end];
    rule.start = @intCast(start);
    rule.len = @intCast(pattern.len);
    rule.literal = @intCast(literalLen(pattern));
    rule.flags.suffix = !rule.flags.anchored and pattern[0] == '*' and literalLen(pattern[1..]) == pattern.len - 1;
    return rule;
}

/// Length without trailing spaces. A backslash protects the byte after it.
fn trimmedLen(line: []const u8) usize {
    var keep: usize = 0;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        if (line[i] == '\\') {
            if (i + 1 == line.len) return line.len;
            i += 1;
            keep = i + 1;
        } else if (line[i] != ' ') {
            keep = i + 1;
        }
    }
    return keep;
}

fn literalLen(pattern: []const u8) usize {
    return std.mem.findAny(u8, pattern, "*?[\\") orelse pattern.len;
}

fn spend(steps: *u32, cost: usize) Budget!void {
    if (cost > steps.*) return error.BudgetExhausted;
    steps.* -= @intCast(cost);
}

fn ruleMatches(rule: Rule, pattern: []const u8, text: []const u8, steps: *u32) Budget!bool {
    if (rule.flags.suffix) {
        const suffix = pattern[1..];
        if (suffix.len > text.len) return false;
        try spend(steps, suffix.len);
        return std.mem.endsWith(u8, text, suffix);
    }
    const literal = pattern[0..rule.literal];
    if (literal.len > text.len) return false;
    if (literal.len > 0) {
        if (literal[0] != text[0]) return false;
        try spend(steps, literal.len);
        if (!std.mem.eql(u8, literal, text[0..literal.len])) return false;
    }
    if (literal.len == pattern.len) return literal.len == text.len;
    // git matches what follows the literal as a pattern of its own, so in `a/foo**/bar` the `**`
    // is leading and crosses directories.
    return globMatches(pattern[literal.len..], text[literal.len..], steps);
}

/// Matches all of `text`. `*`, `?` and `[...]` never match `/`; `**` does when it is a whole
/// component.
///
/// Only the most recent `*` and the most recent `**` are ever retried, which is enough: a `*`
/// cannot leave its component, so an earlier `*` that took more bytes could only reach states the
/// later one also reaches; and the text before a `**` ends in `/`, so matching it as early as
/// possible leaves the `**` the most choices. That makes the work polynomial; `steps` bounds it.
fn globMatches(pattern: []const u8, text: []const u8, steps: *u32) Budget!bool {
    const Retry = struct { p: usize, t: usize };
    var star: ?Retry = null;
    var double_star: ?Retry = null;
    var p: usize = 0;
    var t: usize = 0;

    while (true) {
        try spend(steps, 1);
        const matched = advance: {
            if (p == pattern.len) {
                if (t == text.len) return true;
                break :advance false;
            }
            if (pattern[p] == '*') {
                var after = p + 1;
                while (after < pattern.len and pattern[after] == '*') after += 1;
                try spend(steps, after - p);
                const rest = pattern[after..];
                const whole_component = after - p >= 2 and (p == 0 or pattern[p - 1] == '/') and
                    (rest.len == 0 or rest[0] == '/' or std.mem.startsWith(u8, rest, "\\/"));
                if (whole_component) {
                    if (rest.len == 0) return true;
                    star = null;
                    // `**/` also matches no directory at all; `**\/` needs its slash.
                    const slash_len: usize = if (rest[0] == '/') 1 else 2;
                    p = after + slash_len;
                    double_star = .{ .p = p, .t = t };
                    break :advance slash_len == 1;
                }
                if (rest.len == 0) {
                    try spend(steps, text.len - t);
                    if (std.mem.findScalarPos(u8, text, t, '/') == null) return true;
                    star = null;
                    break :advance false;
                }
                star = .{ .p = after, .t = t };
                p = after;
                break :advance true;
            }
            if (t == text.len) {
                // More text is needed and a longer `*` would leave less.
                star = null;
                break :advance false;
            }
            switch (pattern[p]) {
                '?' => {
                    if (text[t] == '/') break :advance false;
                    p += 1;
                },
                '[' => {
                    const class = matchClass(pattern, p + 1, text[t]) orelse return false;
                    try spend(steps, class.end - p);
                    if (!class.matched or text[t] == '/') break :advance false;
                    p = class.end;
                },
                '\\' => {
                    // A trailing backslash matches nothing.
                    if (p + 1 == pattern.len) return false;
                    if (pattern[p + 1] != text[t]) break :advance false;
                    p += 2;
                },
                else => |byte| {
                    if (byte != text[t]) break :advance false;
                    p += 1;
                },
            }
            t += 1;
            break :advance true;
        };
        if (matched) continue;

        if (star) |*retry| {
            if (retry.t < text.len and text[retry.t] != '/') {
                retry.t += 1;
                p = retry.p;
                t = retry.t;
                continue;
            }
            star = null;
        }
        if (double_star) |*retry| {
            const slash = std.mem.findScalarPos(u8, text, retry.t, '/') orelse return false;
            try spend(steps, slash - retry.t);
            retry.t = slash + 1;
            p = retry.p;
            t = retry.t;
            continue;
        }
        return false;
    }
}

const ClassMatch = struct { matched: bool, end: usize };

/// Matches `byte` against the bracket expression whose first byte after `[` is at `start`.
/// `end` is the index after the closing `]`. Null when malformed: the pattern matches nothing.
fn matchClass(pattern: []const u8, start: usize, byte: u8) ?ClassMatch {
    var i = start;
    if (i == pattern.len) return null;
    const negated = pattern[i] == '!' or pattern[i] == '^';
    if (negated) i += 1;

    var matched = false;
    var range_low: ?u8 = null; // previous plain byte, which a `-` can extend
    var first = true; // a leading `]` is an ordinary member
    while (true) {
        if (i == pattern.len) return null;
        const c = pattern[i];
        if (c == ']' and !first) return .{ .matched = matched != negated, .end = i + 1 };
        first = false;

        if (c == '-' and range_low != null and i + 1 < pattern.len and pattern[i + 1] != ']') {
            i += 1;
            if (pattern[i] == '\\') i += 1;
            if (i == pattern.len) return null;
            if (byte >= range_low.? and byte <= pattern[i]) matched = true;
            range_low = null;
            i += 1;
            continue;
        }
        if (c == '[' and i + 1 < pattern.len and pattern[i + 1] == ':') {
            const name_start = i + 2;
            const close = std.mem.findScalarPos(u8, pattern, name_start, ']') orelse return null;
            // Without `:]` the `[` is an ordinary member.
            if (close > name_start and pattern[close - 1] == ':') {
                const class = std.meta.stringToEnum(PosixClass, pattern[name_start .. close - 1]) orelse return null;
                if (class.contains(byte)) matched = true;
                range_low = null;
                i = close + 1;
                continue;
            }
        }
        if (c == '\\') i += 1;
        if (i == pattern.len) return null;
        if (pattern[i] == byte) matched = true;
        range_low = pattern[i];
        i += 1;
    }
}

const PosixClass = enum {
    alnum,
    alpha,
    blank,
    cntrl,
    digit,
    graph,
    lower,
    print,
    punct,
    space,
    upper,
    xdigit,

    /// git's own ASCII tables, not the C locale's: vertical tab and form feed are not `space`.
    fn contains(class: PosixClass, c: u8) bool {
        const ascii = std.ascii;
        return switch (class) {
            .alnum => ascii.isAlphanumeric(c),
            .alpha => ascii.isAlphabetic(c),
            .blank => c == ' ' or c == '\t',
            .cntrl => c < 0x20 or c == 0x7f,
            .digit => ascii.isDigit(c),
            .graph => c > 0x20 and c < 0x7f,
            .lower => ascii.isLower(c),
            .print => c >= 0x20 and c < 0x7f,
            .punct => c > 0x20 and c < 0x7f and !ascii.isAlphanumeric(c),
            .space => c == ' ' or c == '\t' or c == '\n' or c == '\r',
            .upper => ascii.isUpper(c),
            .xdigit => ascii.isHex(c),
        };
    }
};

/// Every ignore file of one repository. `isIgnored` only reads, so calls may run in parallel
/// while nothing calls `put` or `remove`.
pub const Set = struct {
    allocator: Allocator,
    /// Keyed by directory path. Files without rules are not stored.
    files: std.StringHashMapUnmanaged(Rules) = .empty,
    /// A `put` ran out of memory, so a rule may be missing and nothing is reported ignored.
    incomplete: bool = false,

    pub fn init(allocator: Allocator) Set {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Set) void {
        var it = self.files.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.deinit();
        }
        self.files.deinit(self.allocator);
        self.* = undefined;
    }

    /// Adds or replaces the `.gitignore` of directory `dir_path` ("" for the repository root),
    /// a normalised path like `isIgnored`'s. Copies both arguments. After `error.OutOfMemory`
    /// the set answers "not ignored" for every path until it is rebuilt.
    pub fn put(self: *Set, dir_path: []const u8, bytes: []const u8) Allocator.Error!void {
        errdefer self.incomplete = true;
        var rules = try Rules.parse(self.allocator, bytes);
        errdefer rules.deinit();
        if (rules.isEmpty()) {
            rules.deinit();
            self.remove(dir_path);
            return;
        }
        if (self.files.getPtr(dir_path)) |existing| {
            existing.deinit();
            existing.* = rules;
            return;
        }
        const key = try self.allocator.dupe(u8, dir_path);
        errdefer self.allocator.free(key);
        try self.files.put(self.allocator, key, rules);
    }

    /// Forgets the `.gitignore` of `dir_path`, if there is one.
    pub fn remove(self: *Set, dir_path: []const u8) void {
        var entry = self.files.fetchRemove(dir_path) orelse return;
        self.allocator.free(entry.key);
        entry.value.deinit();
    }

    /// Whether git's rules ignore `path`: repository-relative, `/`-separated, no leading, trailing
    /// or doubled slash. A path under an ignored directory is ignored. Never allocates.
    ///
    /// Tracked files are never ignored in git. This function cannot know what is tracked: the
    /// caller must check that first.
    pub fn isIgnored(self: *const Set, path: []const u8, is_dir: bool) bool {
        if (self.files.count() == 0 or self.incomplete) return false;
        var steps: u32 = max_steps;
        return self.check(path, is_dir, &steps) catch false;
    }

    fn check(self: *const Set, path: []const u8, is_dir: bool, steps: *u32) Budget!bool {
        const Applicable = struct { rules: *const Rules, base: usize };
        var applicable: [max_nested_files]Applicable = undefined;
        var count: usize = 0;

        // Walk down from the root as git does: each directory is judged by the files above it, and
        // the first ignored one settles everything below.
        var name_start: usize = 0;
        while (true) {
            const dir = path[0..name_start -| 1];
            try spend(steps, 1 + dir.len / 16);
            if (self.files.getPtr(dir)) |rules| {
                if (count == max_nested_files) return false;
                applicable[count] = .{ .rules = rules, .base = name_start };
                count += 1;
            }

            const slash = std.mem.findScalarPos(u8, path, name_start, '/');
            const end = slash orelse path.len;
            if (end == name_start) return false; // not a normalised path
            var i = count;
            while (i > 0) {
                i -= 1;
                const file = applicable[i];
                const verdict = try file.rules.verdict(
                    path[file.base..end],
                    path[name_start..end],
                    slash != null or is_dir,
                    steps,
                );
                switch (verdict) {
                    .undecided => continue,
                    .ignored => return true,
                    .included => break,
                }
            }
            if (slash == null) return false;
            name_start = end + 1;
        }
    }
};

const testing = std.testing;

const Case = struct { rules: []const u8, path: []const u8, dir: bool = false, ignored: bool };

fn expectCases(cases: []const Case) !void {
    for (cases) |case| {
        var set = Set.init(testing.allocator);
        defer set.deinit();
        try set.put("", case.rules);
        if (set.isIgnored(case.path, case.dir) != case.ignored) {
            std.debug.print("rules {f} path {f} dir {}: expected ignored={}\n", .{
                std.ascii.hexEscape(case.rules, .lower), std.ascii.hexEscape(case.path, .lower), case.dir, case.ignored,
            });
            return error.WrongVerdict;
        }
    }
}

test "names, anchors and directory-only rules" {
    try expectCases(&.{
        .{ .rules = "foo", .path = "foo", .ignored = true },
        .{ .rules = "foo", .path = "a/b/foo", .ignored = true },
        .{ .rules = "foo", .path = "foo/a/b", .ignored = true },
        .{ .rules = "foo", .path = "food", .ignored = false },
        .{ .rules = "foo", .path = "Foo", .ignored = false },
        .{ .rules = "/foo", .path = "foo", .ignored = true },
        .{ .rules = "/foo", .path = "a/foo", .ignored = false },
        .{ .rules = "a/foo", .path = "a/foo", .ignored = true },
        .{ .rules = "a/foo", .path = "b/a/foo", .ignored = false },
        .{ .rules = "foo/", .path = "foo", .ignored = false },
        .{ .rules = "foo/", .path = "foo", .dir = true, .ignored = true },
        .{ .rules = "foo/", .path = "a/foo/b", .ignored = true },
        .{ .rules = "a/foo/", .path = "a/foo", .dir = true, .ignored = true },
        .{ .rules = "a/foo/", .path = "x/a/foo", .dir = true, .ignored = false },
        .{ .rules = "/", .path = "a", .dir = true, .ignored = false },
        .{ .rules = "//", .path = "a", .dir = true, .ignored = false },
        .{ .rules = "//a", .path = "a", .ignored = false },
        .{ .rules = "a//", .path = "a", .dir = true, .ignored = false },
    });
}

test "order, negation and ignored parents" {
    try expectCases(&.{
        .{ .rules = "*.o\n!keep.o", .path = "keep.o", .ignored = false },
        .{ .rules = "!keep.o\n*.o", .path = "keep.o", .ignored = true },
        .{ .rules = "*.o\n!keep.o\nkeep.o", .path = "keep.o", .ignored = true },
        .{ .rules = "dir\n!dir/keep", .path = "dir/keep", .ignored = true },
        .{ .rules = "dir/*\n!dir/keep", .path = "dir/keep", .ignored = false },
        .{ .rules = "dir/*\n!dir/keep", .path = "dir/other", .ignored = true },
        .{ .rules = "/*\n!/foo\n/foo/*\n!/foo/bar", .path = "foo/bar/x", .ignored = false },
        .{ .rules = "/*\n!/foo\n/foo/*\n!/foo/bar", .path = "foo/baz", .ignored = true },
        .{ .rules = "*\n!*/\n!*.c", .path = "a/b/x.c", .ignored = false },
        .{ .rules = "*\n!*/\n!*.c", .path = "a/b/x.h", .ignored = true },
        .{ .rules = "*\n!", .path = "a", .ignored = true },
        .{ .rules = "*\n!/", .path = "a", .dir = true, .ignored = true },
        .{ .rules = "\\!a", .path = "!a", .ignored = true },
        .{ .rules = "!!a", .path = "!a", .ignored = false },
    });
}

test "stars stay in a component and double stars cross them" {
    try expectCases(&.{
        .{ .rules = "a/*", .path = "a/b", .ignored = true },
        .{ .rules = "a/*/c", .path = "a/b/c", .ignored = true },
        .{ .rules = "a/*/c", .path = "a/b/b/c", .ignored = false },
        .{ .rules = "a*c", .path = "ac", .ignored = true },
        .{ .rules = "a?c", .path = "ac", .ignored = false },
        .{ .rules = "a?c", .path = "abc", .ignored = true },
        .{ .rules = "x/a?c", .path = "x/a/c", .ignored = false },
        .{ .rules = "**/foo", .path = "foo", .ignored = true },
        .{ .rules = "**/foo", .path = "a/b/foo", .ignored = true },
        .{ .rules = "**/foo/bar", .path = "a/foo/bar", .ignored = true },
        .{ .rules = "**/foo/bar", .path = "a/foo/x/bar", .ignored = false },
        .{ .rules = "abc/**", .path = "abc", .dir = true, .ignored = false },
        .{ .rules = "abc/**", .path = "abc/x/y", .ignored = true },
        .{ .rules = "a/**/b", .path = "a/b", .ignored = true },
        .{ .rules = "a/**/b", .path = "a/x/y/b", .ignored = true },
        .{ .rules = "a/**/b", .path = "a/xb", .ignored = false },
        .{ .rules = "a/**/**/b", .path = "a/b", .ignored = true },
        .{ .rules = "a/***/b", .path = "a/x/y/b", .ignored = true },
        .{ .rules = "/a/x**b", .path = "a/xyb", .ignored = true },
        .{ .rules = "/a/x**b", .path = "a/x/b", .ignored = false },
        .{ .rules = "a/**/*b*/c*d", .path = "a/b/xbx/cd/xbx/cyd", .ignored = true },
        .{ .rules = "*a/**/b", .path = "xa/b/c/b", .dir = false, .ignored = true },
        .{ .rules = "a/*b*c", .path = "a/bbxcbc", .ignored = true },
        .{ .rules = "**", .path = "a", .ignored = true },
        .{ .rules = "**/", .path = "a", .ignored = false },
        .{ .rules = "**/", .path = "a/b", .ignored = true },
    });
}

test "git quirk: a double star after the literal prefix counts as leading" {
    try expectCases(&.{
        .{ .rules = "/foo**/bar", .path = "foobar", .ignored = true },
        .{ .rules = "/foo**/bar", .path = "foox/y/bar", .ignored = true },
        .{ .rules = "/foo**/bar", .path = "foo/bar", .ignored = true },
        .{ .rules = "/fo?**/bar", .path = "foox/y/bar", .ignored = false },
        .{ .rules = "/fo?**/bar", .path = "foox/bar", .ignored = true },
        .{ .rules = "/a/foo**", .path = "a/foo", .ignored = true },
        .{ .rules = "a/**\\/b", .path = "a/b", .ignored = false },
        .{ .rules = "a/**\\/b", .path = "a/x/y/b", .ignored = true },
        .{ .rules = "a*\\/b", .path = "ax/b", .ignored = true },
    });
}

test "bracket expressions" {
    try expectCases(&.{
        .{ .rules = "[ab]", .path = "b", .ignored = true },
        .{ .rules = "[a-c]x", .path = "bx", .ignored = true },
        .{ .rules = "[!a-c]x", .path = "bx", .ignored = false },
        .{ .rules = "[^a-c]x", .path = "dx", .ignored = true },
        .{ .rules = "[]a]", .path = "]", .ignored = true },
        .{ .rules = "[!]a]", .path = "]", .ignored = false },
        .{ .rules = "[]-a]", .path = "^", .ignored = true },
        .{ .rules = "[a-]", .path = "-", .ignored = true },
        .{ .rules = "[-a]", .path = "-", .ignored = true },
        .{ .rules = "[a-c-e]", .path = "d", .ignored = false },
        .{ .rules = "[a-c-e]", .path = "-", .ignored = true },
        .{ .rules = "[c-a]", .path = "b", .ignored = false },
        .{ .rules = "[\\]]", .path = "]", .ignored = true },
        .{ .rules = "[a-\\c]", .path = "b", .ignored = true },
        .{ .rules = "[\\a-c]", .path = "b", .ignored = true },
        .{ .rules = "[", .path = "[", .ignored = false },
        .{ .rules = "[a", .path = "[a", .ignored = false },
        .{ .rules = "\\[a", .path = "[a", .ignored = true },
        .{ .rules = "a\n[", .path = "a", .ignored = true },
        .{ .rules = "x/a[!b]c", .path = "x/a/c", .ignored = false },
        .{ .rules = "x/a[/]c", .path = "x/a/c", .ignored = false },
        .{ .rules = "[[:digit:]]", .path = "7", .ignored = true },
        .{ .rules = "[![:digit:]]", .path = "7", .ignored = false },
        .{ .rules = "[[:upper:][:digit:]_]", .path = "_", .ignored = true },
        .{ .rules = "[[:space:]]", .path = "\t", .ignored = true },
        .{ .rules = "[[:space:]]", .path = "\x0b", .ignored = false },
        .{ .rules = "[[:nope:]]", .path = "n", .ignored = false },
        .{ .rules = "[[::]]", .path = ":", .ignored = false },
        .{ .rules = "[[:]", .path = ":", .ignored = true },
        .{ .rules = "[[:a]", .path = "[", .ignored = true },
        .{ .rules = "[[:alpha:]-z]", .path = "-", .ignored = true },
        .{ .rules = "[[:alpha:", .path = "a", .ignored = false },
    });
}

test "escapes, spaces, comments and line endings" {
    try expectCases(&.{
        .{ .rules = "#a", .path = "#a", .ignored = false },
        .{ .rules = "\\#a", .path = "#a", .ignored = true },
        .{ .rules = " #a", .path = " #a", .ignored = true },
        .{ .rules = "\\*", .path = "a", .ignored = false },
        .{ .rules = "\\*", .path = "*", .ignored = true },
        .{ .rules = "\\a", .path = "a", .ignored = true },
        .{ .rules = "a\\", .path = "a", .ignored = false },
        .{ .rules = "a\\", .path = "a\\", .ignored = false },
        .{ .rules = "a\\/", .path = "a", .dir = true, .ignored = false },
        .{ .rules = "a  ", .path = "a", .ignored = true },
        .{ .rules = "a\\ ", .path = "a ", .ignored = true },
        .{ .rules = "a\\  ", .path = "a ", .ignored = true },
        .{ .rules = "a \\", .path = "a", .ignored = false },
        .{ .rules = "a\\\\ ", .path = "a\\", .ignored = true },
        .{ .rules = "a\t", .path = "a", .ignored = false },
        .{ .rules = "a/ ", .path = "a", .dir = true, .ignored = true },
        .{ .rules = "a b", .path = "a b", .ignored = true },
        .{ .rules = "a\r\nb\r\n", .path = "a", .ignored = true },
        .{ .rules = "a\r", .path = "a", .ignored = true },
        .{ .rules = "a \r\n", .path = "a", .ignored = true },
        .{ .rules = "a\r\r\n", .path = "a\r", .ignored = true },
        .{ .rules = "a\r \n", .path = "a\r", .ignored = true },
        .{ .rules = "a\rb", .path = "a\rb", .ignored = true },
        .{ .rules = "\r\n\n  \n", .path = " ", .ignored = false },
        .{ .rules = "\xef\xbb\xbfa", .path = "a", .ignored = true },
        .{ .rules = "\xef\xbb\xbf#a", .path = "#a", .ignored = false },
        .{ .rules = "a\n\xef\xbb\xbfb", .path = "b", .ignored = false },
        .{ .rules = "a\x00b\nc", .path = "a", .ignored = true },
        .{ .rules = "a\x00b\nc", .path = "c", .ignored = true },
        .{ .rules = "\xc3?", .path = "\xc3\xa9", .ignored = true },
        .{ .rules = "?", .path = "\xc3\xa9", .ignored = false },
    });
}

test "deeper files win, replace and remove" {
    var set = Set.init(testing.allocator);
    defer set.deinit();
    try testing.expect(!set.isIgnored("a/x.o", false));

    try set.put("", "*.o\nhidden\n");
    try set.put("a", "!x.o\n/y\nb/z\n");
    try set.put("hidden", "!*\n");
    try testing.expect(!set.isIgnored("a/x.o", false));
    try testing.expect(!set.isIgnored("a/b/x.o", false));
    try testing.expect(set.isIgnored("x.o", false));
    try testing.expect(set.isIgnored("ab/x.o", false));
    try testing.expect(set.isIgnored("a/y", false));
    try testing.expect(!set.isIgnored("a/b/y", false));
    try testing.expect(set.isIgnored("a/b/z", false));
    try testing.expect(set.isIgnored("hidden/f", false));

    // A directory is not judged by its own file.
    try set.put("d", "d\n*\n");
    try testing.expect(!set.isIgnored("d", true));
    try testing.expect(set.isIgnored("d/d", true));

    try set.put("a", "# nothing\n");
    try testing.expect(set.isIgnored("a/x.o", false));
    try testing.expect(!set.isIgnored("a/y", false));
    set.remove("");
    set.remove("absent");
    try testing.expect(!set.isIgnored("a/x.o", false));
}

test "over-limit input is never ignored" {
    const allocator = testing.allocator;
    const big = try allocator.alloc(u8, max_file_bytes + 1);
    defer allocator.free(big);
    @memset(big, '\n');
    @memcpy(big[0..2], "*\n");

    var set = Set.init(allocator);
    defer set.deinit();
    try set.put("", "*.o\nhidden\n");
    try set.put("a", big);
    try set.put("a/b", "x\n");
    try set.put("hidden", big);
    try testing.expect(set.isIgnored("f.o", false));
    // The large file may have re-included this one.
    try testing.expect(!set.isIgnored("a/f.o", false));
    try testing.expect(!set.isIgnored("a/f", false));
    try testing.expect(set.isIgnored("a/b/x", false));
    try testing.expect(set.isIgnored("hidden/f", false));

    try set.put("a", big[0..max_file_bytes]);
    try testing.expect(set.isIgnored("a/f", false));

    // One file more than can apply to one path.
    var deep: [2 * (max_nested_files + 2)]u8 = undefined;
    for (&deep, 0..) |*c, i| c.* = if (i % 2 == 0) 'd' else '/';
    for (0..max_nested_files + 1) |i| try set.put(deep[0..(2 * i) -| 1], "x\n");
    try testing.expect(set.isIgnored(deep[0 .. 2 * (max_nested_files - 1)] ++ "x", false));
    var path: [deep.len + 1]u8 = undefined;
    @memcpy(path[0..deep.len], &deep);
    path[2 * max_nested_files] = 'x';
    try testing.expect(!set.isIgnored(path[0 .. 2 * max_nested_files + 1], false));
}

test "paths that are not normalised are not ignored" {
    try expectCases(&.{
        .{ .rules = "*", .path = "", .ignored = false },
        .{ .rules = "b", .path = "/b", .ignored = false },
        .{ .rules = "b", .path = "a//b", .ignored = false },
        .{ .rules = "b", .path = "a/", .ignored = false },
    });
}

fn repeat(comptime unit: []const u8, comptime n: usize) *const [unit.len * n]u8 {
    comptime {
        var out: [unit.len * n]u8 = undefined;
        for (0..n) |i| @memcpy(out[i * unit.len ..][0..unit.len], unit);
        const done = out;
        return &done;
    }
}

test "backtracking patterns take polynomial work and a spent budget answers not ignored" {
    const allocator = testing.allocator;
    const text = comptime repeat("a", 255);
    var steps: u32 = max_steps;
    try testing.expect(!try globMatches(comptime repeat("a*", 100) ++ "b", text, &steps));
    try testing.expect(max_steps - steps < 100_000);

    steps = max_steps;
    try testing.expect(!try globMatches(comptime repeat("**/*a*a*a/", 8) ++ "b", comptime repeat("aaaaaaaa/", 60) ++ "c", &steps));
    try testing.expect(max_steps - steps < 1_000_000);

    // Many expensive rules against a deep path run out of budget; the last rule would match.
    var rules: std.ArrayListUnmanaged(u8) = .empty;
    defer rules.deinit(allocator);
    try rules.appendSlice(allocator, "zz\n");
    for (0..20_000) |_| try rules.appendSlice(allocator, "**/*a*a*a*a*a*b\n");
    var set = Set.init(allocator);
    defer set.deinit();
    try set.put("", rules.items);
    try testing.expect(!set.isIgnored(text ++ "/" ++ text ++ "/zz", false));
    try set.put("", "zz\n");
    try testing.expect(set.isIgnored(text ++ "/" ++ text ++ "/zz", false));
}

test "allocation failure leaks nothing and never reports ignored" {
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        var set = Set.init(failing.allocator());
        defer set.deinit();
        const result = blk: {
            set.put("", "*.o\n") catch |err| break :blk err;
            set.put("a", "!x.o\nb\n") catch |err| break :blk err;
            set.put("a", "!x.o\nc\n") catch |err| break :blk err;
        };
        if (result) |_| {
            try testing.expect(fail_index > 0);
            try testing.expect(!set.isIgnored("a/x.o", false));
            try testing.expect(set.isIgnored("a/c", false));
            return;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expect(!set.isIgnored("a/x.o", false));
            try testing.expect(!set.isIgnored("y.o", false));
        }
    }
}

/// Exponential reference for `globMatches`: tries every split.
fn globMatchesNaive(pattern: []const u8, whole: []const u8, p: usize, t: usize) bool {
    if (p == pattern.len) return t == whole.len;
    if (pattern[p] == '*') {
        var after = p;
        while (after < pattern.len and pattern[after] == '*') after += 1;
        const rest = pattern[after..];
        const crosses = after - p >= 2 and (p == 0 or pattern[p - 1] == '/') and
            (rest.len == 0 or rest[0] == '/' or std.mem.startsWith(u8, rest, "\\/"));
        if (crosses and rest.len > 0 and rest[0] == '/' and globMatchesNaive(pattern, whole, after + 1, t)) return true;
        var i = t;
        while (true) : (i += 1) {
            if (globMatchesNaive(pattern, whole, after, i)) return true;
            if (i == whole.len or (whole[i] == '/' and !crosses)) return false;
        }
    }
    if (t == whole.len) return false;
    switch (pattern[p]) {
        '?' => return whole[t] != '/' and globMatchesNaive(pattern, whole, p + 1, t + 1),
        '[' => {
            const class = matchClass(pattern, p + 1, whole[t]) orelse return false;
            return class.matched and whole[t] != '/' and globMatchesNaive(pattern, whole, class.end, t + 1);
        },
        '\\' => return p + 1 < pattern.len and pattern[p + 1] == whole[t] and globMatchesNaive(pattern, whole, p + 2, t + 1),
        else => |byte| return byte == whole[t] and globMatchesNaive(pattern, whole, p + 1, t + 1),
    }
}

test "fuzz: two retry points agree with trying every split" {
    var prng = std.Random.DefaultPrng.init(0x1960_7e57);
    const random = prng.random();
    const tokens = [_][]const u8{ "*", "*", "**", "**/", "/**/", "/", "a", "a", "b", "?", "[ab]", "[!a]", "\\/", "\\" };
    var hits: usize = 0;
    for (0..200_000) |_| {
        var pattern_buf: [40]u8 = undefined;
        var pattern_len: usize = 0;
        for (0..random.uintLessThan(usize, 9)) |_| {
            const token = tokens[random.uintLessThan(usize, tokens.len)];
            @memcpy(pattern_buf[pattern_len..][0..token.len], token);
            pattern_len += token.len;
        }
        var text_buf: [10]u8 = undefined;
        const text = text_buf[0..random.uintLessThan(usize, text_buf.len + 1)];
        for (text) |*c| c.* = "aaab//"[random.uintLessThan(usize, 6)];
        const pattern = pattern_buf[0..pattern_len];
        var steps: u32 = max_steps;
        const got = try globMatches(pattern, text, &steps);
        if (got) hits += 1;
        if (got != globMatchesNaive(pattern, text, 0, 0)) {
            std.debug.print("pattern {s} text {s} got {}\n", .{ pattern, text, got });
            return error.Disagreement;
        }
    }
    try testing.expect(hits > 5_000);
}

test "fuzz: arbitrary bytes never crash and stay within the budget" {
    var prng = std.Random.DefaultPrng.init(0x5f5_1960);
    const random = prng.random();
    const tricky = "**??[]!^-\\//:ab#! \r\n\n\x00\xef\xbb\xbf\xff";
    var rules_buf: [512]u8 = undefined;
    var path_buf: [200]u8 = undefined;
    for (0..5_000) |round| {
        const rules = rules_buf[0..random.uintLessThan(usize, rules_buf.len + 1)];
        const path = path_buf[0..random.uintLessThan(usize, path_buf.len + 1)];
        random.bytes(rules);
        random.bytes(path);
        if (round % 4 != 0) {
            for (rules) |*c| c.* = tricky[c.* % tricky.len];
            for (path) |*c| c.* = "ab/*[\\"[c.* % 6];
        }
        var set = Set.init(testing.allocator);
        defer set.deinit();
        try set.put("", rules);
        try set.put("a", rules[rules.len / 2 ..]);
        var steps: u32 = max_steps;
        const answer = try set.check(path, round % 2 == 0, &steps);
        try testing.expect(max_steps - steps < 4_000_000);
        try testing.expectEqual(answer, set.isIgnored(path, round % 2 == 0));
    }
}
