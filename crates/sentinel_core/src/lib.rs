#![allow(clippy::not_unsafe_ptr_arg_deref)]

pub mod hashing;
pub mod pe_check;
pub mod walker;

use hashing::{hash_file_dual, hash_file_sha256, shannon_entropy};
use pe_check::{inspect_pe, PeInfo};
use std::ffi::CStr;
use std::os::raw::c_char;
use std::ptr;
use std::slice;

static VERSION: &[u8] = b"0.5.0\0";

// return codes for c side
// 0 ok
// -1 io error
// -2 null ptr bad utf8 or buffer too small

#[no_mangle]
pub extern "C" fn sentinel_version() -> *const c_char {
    VERSION.as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn sentinel_sha256(
    path: *const c_char,
    out_buf: *mut c_char,
    out_len: usize,
) -> i32 {
    if path.is_null() || out_buf.is_null() || out_len < 65 {
        return -2;
    }
    let path_str = match unsafe { CStr::from_ptr(path) }.to_str() {
        Ok(s) => s,
        Err(_) => return -2,
    };

    match hash_file_sha256(path_str) {
        Ok(hex) => {
            let bytes = hex.as_bytes();
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, out_buf, 64);
                *out_buf.add(64) = 0;
            }
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn sentinel_dual_hash(
    path: *const c_char,
    out_sha256: *mut c_char,
    sha_len: usize,
    out_md5: *mut c_char,
    md5_len: usize,
) -> i32 {
    if path.is_null() || out_sha256.is_null() || out_md5.is_null() || sha_len < 65 || md5_len < 33 {
        return -2;
    }
    let path_str = match unsafe { CStr::from_ptr(path) }.to_str() {
        Ok(s) => s,
        Err(_) => return -2,
    };

    match hash_file_dual(path_str) {
        Ok((sha_hex, md5_hex)) => {
            let sha_b = sha_hex.as_bytes();
            let md5_b = md5_hex.as_bytes();
            unsafe {
                ptr::copy_nonoverlapping(sha_b.as_ptr() as *const c_char, out_sha256, 64);
                *out_sha256.add(64) = 0;
                ptr::copy_nonoverlapping(md5_b.as_ptr() as *const c_char, out_md5, 32);
                *out_md5.add(32) = 0;
            }
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn sentinel_entropy(data: *const u8, len: usize) -> f64 {
    if data.is_null() || len == 0 {
        return 0.0;
    }
    let buf = unsafe { slice::from_raw_parts(data, len) };
    shannon_entropy(buf)
}

#[no_mangle]
pub extern "C" fn sentinel_check_pe(data: *const u8, len: usize, out: *mut PeInfo) -> i32 {
    if data.is_null() || out.is_null() || len == 0 {
        return -2;
    }
    let buf = unsafe { slice::from_raw_parts(data, len) };
    let info = inspect_pe(buf);
    unsafe {
        *out = info;
    }
    0
}

// todo export sentinel_scan_dir_parallel once walker rs is finished
