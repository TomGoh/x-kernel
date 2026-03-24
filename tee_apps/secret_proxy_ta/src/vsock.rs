//! Lightweight userspace wrappers for vsock communication.
//!
//! Uses libc syscalls that route to x-kernel's existing vsock implementation:
//! - Kernel driver: drivers/vsock/ + drivers/virtio/src/socket.rs
//! - Network stack: net/knet/src/vsock/ (VsockSocket, VsockStreamTransport)
//! - Syscall mapping: api/kapi/src/syscall/net/socket.rs (AF_VSOCK + SOCK_STREAM)
//! - Address type: api/kapi/src/socket.rs (sockaddr_vm)

use std::io::{self, Read, Write};
use std::os::unix::io::RawFd;

const AF_VSOCK: i32 = 40;
const SOCK_STREAM: i32 = 1;
pub const VMADDR_CID_ANY: u32 = u32::MAX;
pub const VMADDR_CID_HOST: u32 = 2;

/// Matches x-kernel's sockaddr_vm at api/kapi/src/socket.rs:218-228
#[repr(C)]
struct SockaddrVm {
    svm_family: u16,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_zero: [u8; 4],
}

impl SockaddrVm {
    fn new(cid: u32, port: u32) -> Self {
        Self {
            svm_family: AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_zero: [0; 4],
        }
    }

    fn as_ptr(&self) -> *const libc::sockaddr {
        self as *const _ as *const libc::sockaddr
    }

    fn len() -> libc::socklen_t {
        std::mem::size_of::<Self>() as libc::socklen_t
    }
}

fn last_os_error() -> io::Error {
    io::Error::last_os_error()
}

fn vsock_socket() -> io::Result<RawFd> {
    let fd = unsafe { libc::socket(AF_VSOCK, SOCK_STREAM, 0) };
    if fd < 0 {
        Err(last_os_error())
    } else {
        Ok(fd)
    }
}

// --- VsockListener ---

pub struct VsockListener {
    fd: RawFd,
}

impl VsockListener {
    pub fn bind(port: u32) -> io::Result<Self> {
        let fd = vsock_socket()?;
        let addr = SockaddrVm::new(VMADDR_CID_ANY, port);

        let ret = unsafe { libc::bind(fd, addr.as_ptr(), SockaddrVm::len()) };
        if ret < 0 {
            unsafe { libc::close(fd) };
            return Err(last_os_error());
        }

        let ret = unsafe { libc::listen(fd, 128) };
        if ret < 0 {
            unsafe { libc::close(fd) };
            return Err(last_os_error());
        }

        Ok(Self { fd })
    }

    pub fn accept(&self) -> io::Result<VsockStream> {
        let fd = unsafe { libc::accept(self.fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if fd < 0 {
            Err(last_os_error())
        } else {
            Ok(VsockStream { fd })
        }
    }
}

impl Drop for VsockListener {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

// --- VsockStream ---

pub struct VsockStream {
    fd: RawFd,
}

impl VsockStream {
    pub fn connect(cid: u32, port: u32) -> io::Result<Self> {
        let fd = vsock_socket()?;
        let addr = SockaddrVm::new(cid, port);

        let ret = unsafe { libc::connect(fd, addr.as_ptr(), SockaddrVm::len()) };
        if ret < 0 {
            unsafe { libc::close(fd) };
            return Err(last_os_error());
        }

        Ok(Self { fd })
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            Err(last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { libc::write(self.fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n < 0 {
            Err(last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(()) // vsock is not buffered at userspace level
    }
}

impl Drop for VsockStream {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}
