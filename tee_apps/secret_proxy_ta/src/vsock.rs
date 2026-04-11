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
pub const VMADDR_CID_HOST: u32 = 2;

/// AF_VSOCK socket address structure.
///
/// Matches x-kernel's `sockaddr_vm` at `api/kapi/src/socket.rs:218-228`.
/// Must be `#[repr(C)]` to match the kernel ABI exactly (16 bytes total).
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

/// Convenience wrapper for `io::Error::last_os_error()`.
fn last_os_error() -> io::Error {
    io::Error::last_os_error()
}

/// Create a raw AF_VSOCK SOCK_STREAM socket file descriptor.
///
/// Calls `libc::socket(AF_VSOCK, SOCK_STREAM, 0)`.  In x-kernel, this
/// syscall routes through the kernel's vsock driver which uses xtransport
/// (pKVM-safe, no shared memory).
///
/// # Returns
/// The raw file descriptor on success, or `io::Error` on failure.
fn vsock_socket() -> io::Result<RawFd> {
    let fd = unsafe { libc::socket(AF_VSOCK, SOCK_STREAM, 0) };
    if fd < 0 {
        Err(last_os_error())
    } else {
        Ok(fd)
    }
}

/// A connected AF_VSOCK stream socket.
///
/// Provides a `Read + Write + Drop` interface over a raw vsock file descriptor.
/// Used by the legacy `tls_proxy.rs` path to connect outbound to the
/// `tls_forwarder` on the Linux host (CID=2, port 5001).
///
/// In the default relay mode (`relay.rs`), this struct is not used — all
/// communication goes through the TEEC bridge instead.
pub struct VsockStream {
    fd: RawFd,
}

impl VsockStream {
    /// Connect to a vsock endpoint identified by CID and port.
    ///
    /// # Arguments
    /// * `cid` - Context ID of the target (2 = VMADDR_CID_HOST for Linux host)
    /// * `port` - vsock port number (e.g. 5001 for tls_forwarder)
    ///
    /// # Returns
    /// A connected `VsockStream` on success.  The underlying socket is closed
    /// automatically when the stream is dropped.
    ///
    /// # Errors
    /// Returns `io::Error` if `socket()` or `connect()` fails (e.g. vsock
    /// not available, host not listening on the port).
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
