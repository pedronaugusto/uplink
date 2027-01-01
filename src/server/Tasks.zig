//! Tasks of which each can be canceled alone: a server's connections, and the
//! requests on one that carries several. An `Io.Group` cancels all that is in it,
//! so each has one of its own. Who cancels a task waits until it has ended, which
//! nobody that it waits for may do: a cancel is a task's own work here.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const aegis = @import("aegis");

const Tasks = @This();

gpa: Allocator,
/// Taken last, after any lock of a connection's.
shared: aegis.BlockingGuarded(Shared) = .init(.{}),
/// Signaled once none is at work.
changed: aegis.Condition = .initLimit(std.math.maxInt(usize)),
/// The cancels on their way.
cancels: Io.Group = .init,

const Shared = struct {
    /// Those that were reserved and have not ended.
    at_work: std.DoublyLinkedList = .{},
    /// Those whose function has ended, for the next.
    spare: std.DoublyLinkedList = .{},
};

/// One task, or the place for one.
pub const Task = struct {
    node: std.DoublyLinkedList.Node = .{},
    /// It is alone in it.
    group: Io.Group = .init,
    stands: Stands = .reserved,

    const Stands = enum {
        /// It is not started yet.
        reserved,
        /// Nor is this one, which is canceled as soon as it is.
        doomed,
        running,
        /// A cancel waits for its end, and has it from there on.
        canceling,
    };

    fn of(node: *std.DoublyLinkedList.Node) *Task {
        return @alignCast(@fieldParentPtr("node", node)); // safe: the lists hold Tasks' nodes alone
    }
};

/// A task by which whoever has it can cancel it.
pub const Handle = struct {
    tasks: *Tasks,
    task: *Task,

    /// `Tasks.cancel` of it.
    pub fn cancel(h: Handle, io: Io) bool {
        return h.tasks.cancel(io, h.task);
    }
};

pub fn init(gpa: Allocator) Tasks {
    return .{ .gpa = gpa };
}

/// Free what the tasks were kept in. None is at work any more.
pub fn deinit(t: *Tasks, io: Io) void {
    // Each has said that it ends, and may not have returned yet.
    t.cancels.cancel(io);
    const shared = t.shared.teardown();
    aegis.assert.invariant(shared.at_work.first == null, "every task has ended");
    while (shared.spare.popFirst()) |node| {
        const task = Task.of(node);
        task.group.cancel(io);
        t.gpa.destroy(task);
    }
    t.* = undefined;
}

/// A place for a task, which `launch` starts or `release` gives back.
pub fn reserve(t: *Tasks, io: Io) error{OutOfMemory}!*Task {
    const kept: ?*Task = kept: {
        var held = t.shared.acquireUncancelable(io);
        defer held.deinit(io);
        const shared = held.value();
        const task = Task.of(shared.spare.popFirst() orelse break :kept null);
        task.stands = .reserved;
        shared.at_work.append(&task.node);
        break :kept task;
    };
    if (kept) |task| {
        // It has said that it ends, and returns now if it has not.
        task.group.cancel(io);
        return task;
    }
    const task = try t.gpa.create(Task);
    task.* = .{};
    var held = t.shared.acquireUncancelable(io);
    defer held.deinit(io);
    held.value().at_work.append(&task.node);
    return task;
}

/// Give back a place no task was started in.
pub fn release(t: *Tasks, io: Io, task: *Task) void {
    var held = t.shared.acquireUncancelable(io);
    defer held.deinit(io);
    t.over(io, held.value(), task);
}

/// Start `function` with `args` in `task`, which is given back where there is no task
/// to spare.
pub fn launch(t: *Tasks, io: Io, task: *Task, comptime function: anytype, args: anytype) Io.ConcurrentError!void {
    const Started = struct {
        fn run(tasks: *Tasks, its_io: Io, its_task: *Task, its_args: @TypeOf(args)) void {
            defer tasks.ends(its_io, its_task);
            @call(.auto, function, its_args);
        }
    };
    var held = t.shared.acquireUncancelable(io);
    defer held.deinit(io);
    // Under the lock, so that nobody cancels what is not there yet.
    task.group.concurrent(io, Started.run, .{ t, io, task, args }) catch |err| {
        t.over(io, held.value(), task);
        return err;
    };
    const is_doomed = task.stands == .doomed;
    task.stands = .running;
    if (is_doomed) _ = t.cancelHeld(io, task);
}

/// Ask `task` to end, and wait for nothing: one not started yet hears it once it is.
/// False where there is no task to spare for that, and it goes on. The caller knows
/// that `task` has not ended, as by a lock without which it does not.
pub fn cancel(t: *Tasks, io: Io, task: *Task) bool {
    var held = t.shared.acquireUncancelable(io);
    defer held.deinit(io);
    return t.cancelHeld(io, task);
}

/// Wait for every task to end. A cancel of the caller is every task's, and stays asked
/// for. None is started meanwhile.
pub fn finish(t: *Tasks, io: Io) void {
    t.awaitAll(io) catch {
        t.cancelAll(io);
        io.recancel();
    };
}

/// Cancel every task, and wait for all to end. None is started meanwhile.
pub fn cancelAll(t: *Tasks, io: Io) void {
    var held = t.shared.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    var it = shared.at_work.first;
    while (it) |node| {
        // Kept in the list by the cancel, which needs the lock to take it off.
        const task = Task.of(node);
        if (!t.cancelHeld(io, task)) {
            // No task to spare: it is waited for here, before the next is asked. What
            // ended meanwhile is off the list, so it is read from its start.
            task.stands = .canceling;
            held.deinit(io);
            task.group.cancel(io);
            held = t.shared.acquireUncancelable(io);
            t.over(io, shared, task);
            it = shared.at_work.first;
            continue;
        }
        it = node.next;
    }
    while (shared.at_work.first != null) held.waitUncancelable(&t.changed, io, .none) catch |err| switch (err) {
        error.Timeout, error.WaiterLimit => aegis.assert.never("no deadline, and no limit on the waiters"),
    };
}

fn awaitAll(t: *Tasks, io: Io) Io.Cancelable!void {
    var held = try t.shared.acquire(io);
    defer held.deinit(io);
    while (held.value().at_work.first != null) held.wait(&t.changed, io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout, error.WaiterLimit => aegis.assert.never("no deadline, and no limit on the waiters"),
    };
}

/// `cancel`, under the lock.
fn cancelHeld(t: *Tasks, io: Io, task: *Task) bool {
    switch (task.stands) {
        .reserved => task.stands = .doomed,
        .doomed, .canceling => {},
        .running => {
            t.cancels.concurrent(io, cancelNow, .{ t, io, task }) catch return false;
            task.stands = .canceling;
        },
    }
    return true;
}

fn cancelNow(t: *Tasks, io: Io, task: *Task) void {
    task.group.cancel(io);
    var held = t.shared.acquireUncancelable(io);
    defer held.deinit(io);
    t.over(io, held.value(), task);
}

/// The function of `task` has ended.
fn ends(t: *Tasks, io: Io, task: *Task) void {
    var held = t.shared.acquireUncancelable(io);
    defer held.deinit(io);
    // One that is canceled is its cancel's to put away.
    if (task.stands != .canceling) t.over(io, held.value(), task);
}

/// `task` is kept for the next, under the lock.
fn over(t: *Tasks, io: Io, shared: *Shared, task: *Task) void {
    shared.at_work.remove(&task.node);
    shared.spare.append(&task.node);
    if (shared.at_work.first == null) t.changed.broadcast(io);
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const sync = @import("../sync.zig");

/// What a test's task does and was told.
const Trial = struct {
    started: aegis.Signal(void) = .init(),
    may_end: aegis.Signal(void) = .init(),
    is_canceled: sync.Latch = .init(.clear),
    ended: sync.Latch = .init(.clear),

    fn work(trial: *Trial, io: Io) void {
        defer trial.ended.store(.set, .release);
        _ = trial.started.set(io, {});
        _ = trial.may_end.wait(io) catch return trial.is_canceled.store(.set, .release);
    }

    fn launch(trial: *Trial, tasks: *Tasks, io: Io) !*Task {
        const task = try tasks.reserve(io);
        try tasks.launch(io, task, work, .{ trial, io });
        return task;
    }
};

test "one task is canceled alone, and its place is the next one's" {
    const io = testing.io;
    var tasks: Tasks = .init(testing.allocator);
    defer tasks.deinit(io);
    var left: Trial = .{};
    var stays: Trial = .{};
    const task = try left.launch(&tasks, io);
    _ = try stays.launch(&tasks, io);
    _ = try left.started.wait(io);
    try expect.equal(true, tasks.cancel(io, task));
    while (left.ended.load(.acquire) == .clear) try io.sleep(.fromMilliseconds(1), .awake);
    try expect.equal(.set, left.is_canceled.load(.acquire));
    try expect.equal(.clear, stays.ended.load(.acquire));
    _ = stays.may_end.set(io, {});
    tasks.finish(io);
    try expect.equal(.clear, stays.is_canceled.load(.acquire));
    // Two places are enough from here on, however many tasks come.
    for (0..20) |_| {
        var quick: Trial = .{};
        _ = quick.may_end.set(io, {});
        _ = try quick.launch(&tasks, io);
        tasks.finish(io);
        try expect.equal(.clear, quick.is_canceled.load(.acquire));
    }
    var places: usize = 0;
    var held = tasks.shared.acquireUncancelable(io);
    defer held.deinit(io);
    var it = held.value().spare.first;
    while (it) |node| : (it = node.next) places += 1;
    try expect.equal(@as(usize, 2), places);
}

test "a task canceled before it starts hears it, and one that gets no task gives its place back" {
    const io = testing.io;
    var tasks: Tasks = .init(testing.allocator);
    defer tasks.deinit(io);
    var trial: Trial = .{};
    const task = try tasks.reserve(io);
    try expect.equal(true, tasks.cancel(io, task));
    try tasks.launch(io, task, Trial.work, .{ &trial, io });
    tasks.finish(io);
    try expect.equal(.set, trial.is_canceled.load(.acquire));

    var none: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer none.deinit();
    const refused = try tasks.reserve(io);
    try expect.failure(error.ConcurrencyUnavailable, tasks.launch(none.io(), refused, Trial.work, .{ &trial, io }));
    tasks.release(io, try tasks.reserve(io));
    tasks.finish(io);
}

test "all are canceled and waited for, also with no task to spare for a cancel, and by a cancel of who waits" {
    const gpa = testing.allocator;
    const Waits = struct {
        fn finish(tasks: *Tasks, io: Io, heard: *bool) void {
            tasks.finish(io);
            io.checkCancel() catch {
                heard.* = true;
            };
        }
    };
    for ([_]usize{ 3, 4, 64 }) |most| {
        for ([_]bool{ false, true }) |by_waiter| {
            // Who waits has a task of its own.
            if (by_waiter and most == 3) continue;
            // One `Io` each: a task's place is free a moment after its end is told.
            var threaded: Io.Threaded = .init(gpa, .{ .concurrent_limit = .limited(most) });
            defer threaded.deinit();
            const io = threaded.io();
            var tasks: Tasks = .init(gpa);
            defer tasks.deinit(io);
            var trials: [3]Trial = @splat(.{});
            for (&trials) |*trial| _ = try trial.launch(&tasks, io);
            for (&trials) |*trial| {
                _ = try trial.started.wait(io);
            }
            if (by_waiter) {
                var heard = false;
                var waits = try io.concurrent(Waits.finish, .{ &tasks, io, &heard });
                waits.cancel(io);
                try expect.equal(true, heard);
            } else tasks.cancelAll(io);
            for (&trials) |*trial| {
                try expect.equal(.set, trial.is_canceled.load(.acquire));
                try expect.equal(.set, trial.ended.load(.acquire));
            }
        }
    }
}
