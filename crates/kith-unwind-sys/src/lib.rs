//! The unwinder, for a static release binary that has nothing to unwind.
//!
//! kithd and kith abort on a panic and ship without `.eh_frame` (`kith-cli/no-unwind.ld`), so
//! LLVM's libunwind finds no table for any address in them: `_Unwind_Backtrace` ends before its
//! first frame, whatever `RUST_BACKTRACE` says. The standard library links it all the same, and
//! with it the reader of DWARF line tables that would name those frames (gimli, addr2line, the
//! demangler): code that never has anything to read.
//!
//! These are the same calls with that one answer. The linker takes them before the archive's,
//! and link-time optimization then sees that no frame is ever handed on and drops the rest.
//! A panic still prints its message and its place, which come from the panic itself.
//!
//! Nothing here is built for a test or a debug build, which unwind.
#![no_std]

#[cfg(all(target_env = "musl", panic = "abort", not(debug_assertions)))]
mod none {
    use core::ffi::{c_int, c_void};

    /// `_URC_END_OF_STACK`: what a walk gives once there is no further frame, and what raising
    /// gives when nobody catches.
    const END_OF_STACK: c_int = 5;

    unsafe extern "C" {
        fn abort() -> !;
    }

    /// `callback` is called for each frame: for none.
    #[unsafe(no_mangle)]
    extern "C-unwind" fn _Unwind_Backtrace(_callback: *const c_void, _data: *mut c_void) -> c_int {
        END_OF_STACK
    }

    #[unsafe(no_mangle)]
    extern "C-unwind" fn _Unwind_RaiseException(_exception: *mut c_void) -> c_int {
        END_OF_STACK
    }

    /// Goes on with an unwind that ran a destructor: none ever began.
    #[unsafe(no_mangle)]
    extern "C-unwind" fn _Unwind_Resume(_exception: *mut c_void) -> ! {
        // SAFETY: the C library's abort takes nothing and does not come back.
        unsafe { abort() }
    }

    #[unsafe(no_mangle)]
    extern "C" fn _Unwind_DeleteException(_exception: *mut c_void) {}

    /// What a frame is asked for: nobody has one to ask.
    macro_rules! of_a_frame {
        ($($name:ident($($arg:ident: $ty:ty),*))*) => {$(
            #[unsafe(no_mangle)]
            extern "C" fn $name(_frame: *mut c_void $(, $arg: $ty)*) -> usize {
                0
            }
        )*};
    }
    of_a_frame! {
        _Unwind_GetIP()
        _Unwind_GetIPInfo(_before: *mut c_int)
        _Unwind_GetCFA()
        _Unwind_GetRegionStart()
        _Unwind_GetTextRelBase()
        _Unwind_GetDataRelBase()
        _Unwind_GetLanguageSpecificData()
        _Unwind_FindEnclosingFunction()
    }

    #[unsafe(no_mangle)]
    extern "C" fn _Unwind_SetGR(_frame: *mut c_void, _register: c_int, _value: usize) {}

    #[unsafe(no_mangle)]
    extern "C" fn _Unwind_SetIP(_frame: *mut c_void, _value: usize) {}
}
