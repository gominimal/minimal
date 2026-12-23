//! The init's image: the program a box's first process becomes, by an exec,
//! once it has made the process that will run the box's program.
//!
//! It is given the program's pid, the signal mask to take once it knows the
//! program, and the descriptor of its report when it has one. It passes on
//! the signals a stop or a timeout sends, reaps every child that ends, and
//! exits with the program's status once the program ends: its exit code, or
//! 128 + n when signal n ended it, which it also writes to its report.
//!
//! It links no library: the system calls are made here.
#![no_std]
#![no_main]
#![no_builtins]

use core::arch::{asm, global_asm};
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

#[path = "../src/logic.rs"]
#[allow(dead_code)]
mod logic;

#[cfg(target_arch = "x86_64")]
mod nr {
    pub const WRITE: usize = 1;
    pub const RT_SIGACTION: usize = 13;
    pub const RT_SIGPROCMASK: usize = 14;
    pub const WAIT4: usize = 61;
    pub const KILL: usize = 62;
    pub const EXIT_GROUP: usize = 231;
}
#[cfg(target_arch = "aarch64")]
mod nr {
    pub const WRITE: usize = 64;
    pub const EXIT_GROUP: usize = 94;
    pub const KILL: usize = 129;
    pub const RT_SIGACTION: usize = 134;
    pub const RT_SIGPROCMASK: usize = 135;
    pub const WAIT4: usize = 260;
}

const SA_SIGINFO: usize = 4;
const SA_RESTART: usize = 0x1000_0000;
#[cfg(target_arch = "x86_64")]
const SA_RESTORER: usize = 0x0400_0000;
const SIG_SETMASK: usize = 2;
const SIGCHLD: usize = 17;
const EINTR: isize = 4;

// The kernel starts a program with its argument count at the top of the
// stack. On x86-64 a handler returns through a restorer the program gives.
#[cfg(target_arch = "x86_64")]
global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {main}",
    "ud2",
    ".globl box_init_restorer",
    "box_init_restorer:",
    "mov rax, 15",
    "syscall",
    main = sym main,
);
#[cfg(target_arch = "aarch64")]
global_asm!(
    ".globl _start",
    "_start:",
    "mov x0, sp",
    "bl {main}",
    "brk 1",
    main = sym main,
);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    fn box_init_restorer();
}

/// One system call. Returns the kernel's value: a negated errno on failure.
#[cfg(target_arch = "x86_64")]
unsafe fn sys(number: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
    let value: isize;
    // SAFETY: the caller gives arguments valid for the call.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number as isize => value,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            in("r10") d,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    value
}
#[cfg(target_arch = "aarch64")]
unsafe fn sys(number: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
    let value: isize;
    // SAFETY: the caller gives arguments valid for the call.
    unsafe {
        asm!(
            "svc 0",
            in("x8") number,
            inlateout("x0") a as isize => value,
            in("x1") b,
            in("x2") c,
            in("x3") d,
            options(nostack),
        );
    }
    value
}

fn exit(code: i32) -> ! {
    loop {
        // SAFETY: exit_group takes a number.
        unsafe { sys(nr::EXIT_GROUP, code as usize, 0, 0, 0) };
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(125)
}

// The library's code names this for unwinding, which a program that aborts
// never does.
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}

// What the compiler may call for a copy, a fill or a comparison.
#[unsafe(no_mangle)]
unsafe extern "C" fn memcpy(to: *mut c_void, from: *const c_void, len: usize) -> *mut c_void {
    let (to, from) = (to.cast::<u8>(), from.cast::<u8>());
    let mut at = 0;
    while at < len {
        // SAFETY: the caller gives `len` bytes at each.
        unsafe { *to.add(at) = *from.add(at) };
        at += 1;
    }
    to.cast()
}
#[unsafe(no_mangle)]
unsafe extern "C" fn memmove(to: *mut c_void, from: *const c_void, len: usize) -> *mut c_void {
    if (to as usize) <= (from as usize) {
        // SAFETY: as memcpy; forward is right when the target is lower.
        return unsafe { memcpy(to, from, len) };
    }
    let (to, from) = (to.cast::<u8>(), from.cast::<u8>());
    let mut at = len;
    while at > 0 {
        at -= 1;
        // SAFETY: the caller gives `len` bytes at each.
        unsafe { *to.add(at) = *from.add(at) };
    }
    to.cast()
}
#[unsafe(no_mangle)]
unsafe extern "C" fn memset(to: *mut c_void, byte: i32, len: usize) -> *mut c_void {
    let to = to.cast::<u8>();
    let mut at = 0;
    while at < len {
        // SAFETY: the caller gives `len` bytes.
        unsafe { *to.add(at) = byte as u8 };
        at += 1;
    }
    to.cast()
}
#[unsafe(no_mangle)]
unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, len: usize) -> i32 {
    let (a, b) = (a.cast::<u8>(), b.cast::<u8>());
    let mut at = 0;
    while at < len {
        // SAFETY: the caller gives `len` bytes at each.
        let (x, y) = unsafe { (*a.add(at), *b.add(at)) };
        if x != y {
            return x as i32 - y as i32;
        }
        at += 1;
    }
    0
}
#[unsafe(no_mangle)]
unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, len: usize) -> i32 {
    // SAFETY: as memcmp.
    unsafe { memcmp(a, b, len) }
}

/// The program's pid, for the handler.
static PROGRAM: AtomicI32 = AtomicI32::new(0);

/// Set while the init takes the mask it was given, which lets through the
/// signals that waited from before it knew the program.
static PASS_ALL: AtomicBool = AtomicBool::new(false);

/// The kernel's `siginfo` as far as the sender's pid, which follows three
/// numbers and their padding.
#[repr(C)]
struct SigInfo {
    signo: i32,
    errno: i32,
    code: i32,
    pad: i32,
    pid: i32,
}

extern "C" fn forward(signal: i32, info: *const SigInfo, _: *const u8) {
    // SAFETY: the kernel hands an SA_SIGINFO handler a valid info.
    let sender = if info.is_null() {
        0
    } else {
        unsafe { (*info).pid }
    };
    let program = PROGRAM.load(Ordering::SeqCst);
    if logic::signals_program(program, sender, PASS_ALL.load(Ordering::SeqCst)) {
        // SAFETY: kill takes two numbers.
        unsafe { sys(nr::KILL, program as usize, signal as usize, 0, 0) };
    }
}

/// The kernel's `sigaction`. It has the restorer on both architectures:
/// arm64 defines `SA_RESTORER` for its 32-bit tasks, and the field comes
/// with the flag.
#[repr(C)]
struct Action {
    handler: usize,
    flags: usize,
    restorer: usize,
    mask: u64,
}

const _: () = assert!(core::mem::size_of::<Action>() == 32);

/// The bytes of the argument at `at`, up to its end.
///
/// # Safety
///
/// `at` points at a string the kernel ended with a zero byte.
unsafe fn argument<'a>(at: *const u8) -> &'a [u8] {
    let mut len = 0;
    // SAFETY: the string ends with a zero byte.
    while unsafe { *at.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` bytes before the zero byte.
    unsafe { core::slice::from_raw_parts(at, len) }
}

unsafe extern "C" fn main(stack: *const usize) -> ! {
    // SAFETY: the kernel puts the count, then that many pointers.
    let (count, arguments) = unsafe { (*stack, stack.add(1).cast::<*const u8>()) };
    // SAFETY: `at` is below the count.
    let word = |at: usize| unsafe { argument(*arguments.add(at)) };
    // Asked only whether it runs: the daemon asks once, before any box.
    if count == 2 && word(1) == b"check" {
        exit(0);
    }
    if count != 3 && count != 4 {
        exit(125);
    }
    let (Some(program), Some(mask)) = (logic::decimal(word(1)), logic::hex(word(2))) else {
        exit(125);
    };
    let Ok(program) = i32::try_from(program) else {
        exit(125);
    };
    let report = if count == 4 {
        match logic::decimal(word(3)) {
            Some(report) => Some(report as usize),
            None => exit(125),
        }
    } else {
        None
    };
    PROGRAM.store(program, Ordering::SeqCst);
    // An ignored SIGCHLD stays ignored across an exec, and the kernel then
    // keeps no status for the wait below.
    let default = Action {
        handler: 0,
        flags: 0,
        restorer: 0,
        mask: 0,
    };
    // SAFETY: a valid action, and the size of the kernel's mask.
    unsafe {
        sys(
            nr::RT_SIGACTION,
            SIGCHLD,
            &raw const default as usize,
            0,
            8,
        )
    };
    // The signals passed on are blocked since before the program was made,
    // so none is lost: one that came waits, and is passed on when the mask
    // below lets it through, whoever sent it.
    for signal in logic::FORWARDED {
        let action = Action {
            handler: forward as *const () as usize,
            #[cfg(target_arch = "x86_64")]
            flags: SA_SIGINFO | SA_RESTART | SA_RESTORER,
            #[cfg(target_arch = "aarch64")]
            flags: SA_SIGINFO | SA_RESTART,
            #[cfg(target_arch = "x86_64")]
            restorer: box_init_restorer as *const () as usize,
            #[cfg(target_arch = "aarch64")]
            restorer: 0,
            mask: 0,
        };
        // SAFETY: a valid action, and the size of the kernel's mask.
        unsafe {
            sys(
                nr::RT_SIGACTION,
                signal as usize,
                &raw const action as usize,
                0,
                8,
            )
        };
    }
    PASS_ALL.store(true, Ordering::SeqCst);
    // SAFETY: a valid mask, and its size.
    unsafe {
        sys(
            nr::RT_SIGPROCMASK,
            SIG_SETMASK,
            &raw const mask as usize,
            0,
            8,
        )
    };
    PASS_ALL.store(false, Ordering::SeqCst);
    loop {
        let mut status: i32 = 0;
        // SAFETY: wait4 writes the status into a variable that outlives it.
        let reaped = unsafe { sys(nr::WAIT4, usize::MAX, &raw mut status as usize, 0, 0) };
        if reaped == program as isize {
            // A signal's end goes to the host through the report, since the
            // exit code alone reads the same as a program that exited
            // 128 + n itself.
            if let (Some(signal), Some(report)) = (logic::ending_signal(status), report) {
                let mut text = [0u8; logic::REPORT];
                let len = logic::signal_report(signal, &mut text);
                // SAFETY: `len` bytes of `text`.
                unsafe { sys(nr::WRITE, report, text.as_ptr() as usize, len, 0) };
            }
            exit(logic::exit_code(status));
        }
        if reaped < 0 && reaped != -EINTR {
            // No child left to wait for, which cannot happen while the
            // program runs: end as a program that failed.
            exit(1);
        }
    }
}
