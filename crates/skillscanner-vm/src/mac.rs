use std::{
    cell::Cell,
    ffi::{CStr, CString, c_char, c_int},
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd as _, BorrowedFd},
    path::{Path, PathBuf},
    process::exit,
    ptr,
    rc::Rc,
    thread,
    time::Duration,
};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchTime, dispatch_main};
use objc2::{AnyThread as _, rc::Retained};
use objc2_foundation::{NSArray, NSError, NSFileHandle, NSString, NSURL};
use objc2_virtualization::{
    VZEntropyDeviceConfiguration, VZFileHandleSerialPortAttachment, VZGenericPlatformConfiguration, VZLinuxBootLoader,
    VZSerialPortConfiguration, VZSocketDeviceConfiguration, VZVirtioConsoleDeviceSerialPortConfiguration,
    VZVirtioEntropyDeviceConfiguration, VZVirtioSocketConnection, VZVirtioSocketDevice,
    VZVirtioSocketDeviceConfiguration, VZVirtualMachine, VZVirtualMachineConfiguration, VZVirtualMachineState,
};

const PROCESSORS: usize = 2;
const MEMORY: u64 = 2 << 30;
/// Only root can listen on such a port in the machine.
const PORT: u32 = 700;
/// How much of the serial port is passed on.
const MAX_LOG: usize = 64 << 10;
/// Until the machine answers.
const RETRY: Duration = Duration::from_millis(50);

/// For the exit code: the arguments or the Mac do not allow it.
const REFUSED: i32 = 2;
const TIME_IS_UP: i32 = 3;
const MACHINE_FAILED: i32 = 4;

unsafe extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> c_int;
}

pub fn run() -> ! {
    let mut arguments = std::env::args_os().skip(1);
    let (kernel, system, seconds) = (arguments.next(), arguments.next(), arguments.next());
    let seconds = seconds.and_then(|seconds| seconds.to_str()?.parse().ok());
    let (Some(kernel), Some(system), Some(seconds)) = (kernel, system, seconds) else {
        fail(REFUSED, "usage: skillscanner-vm KERNEL SYSTEM SECONDS");
    };
    let real = |path: std::ffi::OsString| {
        PathBuf::from(path).canonicalize().unwrap_or_else(|error| fail(REFUSED, &format!("no file: {error}")))
    };
    let (kernel, system) = (real(kernel), real(system));
    give_up_rights(&[&kernel, &system]);
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(seconds));
        fail(TIME_IS_UP, "the time is up");
    });
    let machine = machine(&kernel, &system).unwrap_or_else(|error| fail(REFUSED, &error));
    let connecting = machine.clone();
    let started = RcBlock::new(move |error: *mut NSError| {
        // SAFETY: the framework passes null or a valid error.
        match unsafe { error.as_ref() } {
            Some(error) => fail(MACHINE_FAILED, &error.localizedDescription().to_string()),
            None => connect(connecting.clone()),
        }
    });
    // SAFETY: this is the main thread, and its queue is the one of the machine.
    unsafe { machine.startWithCompletionHandler(&started) };
    dispatch_main()
}

fn fail(code: i32, reason: &str) -> ! {
    eprintln!("skillscanner-vm: {reason}");
    exit(code)
}

/// No network, no writing, no other programs, and no files of the user but these.
fn give_up_rights(files: &[&Path]) {
    let mut profile = String::from(
        "(version 1)(allow default)(deny network*)(deny file-write*)(deny process-exec*)(deny process-fork)\
         (deny file-read* (subpath \"/Users\") (subpath \"/Volumes\") (subpath \"/private/tmp\")\
         (subpath \"/private/var/folders\"))",
    );
    for file in files {
        let Some(path) = file.to_str() else { fail(REFUSED, "the path is not text") };
        let path = path.replace('\\', "\\\\").replace('"', "\\\"");
        profile += &format!("(allow file-read* (literal \"{path}\"))");
    }
    let Ok(profile) = CString::new(profile) else { fail(REFUSED, "the path is not text") };
    let mut error = ptr::null_mut();
    // SAFETY: both pointers are valid, and the profile ends with a zero.
    let result = unsafe { sandbox_init(profile.as_ptr(), 0, &raw mut error) };
    if result != 0 {
        // SAFETY: after an error, it is null or points to text.
        let reason = (!error.is_null()).then(|| unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned());
        fail(REFUSED, &format!("the sandbox is not available: {}", reason.unwrap_or_default()));
    }
}

fn machine(kernel: &Path, system: &Path) -> Result<Retained<VZVirtualMachine>, String> {
    // SAFETY: plain settings with valid objects. The machine is made and used on the main thread.
    unsafe {
        if !VZVirtualMachine::isSupported() {
            return Err("this Mac cannot start virtual machines".into());
        }
        let boot = VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &url(kernel));
        boot.setInitialRamdiskURL(Some(&url(system)));
        boot.setCommandLine(&NSString::from_str("console=hvc0 quiet panic=-1 rdinit=/init"));

        let serial = VZVirtioConsoleDeviceSerialPortConfiguration::new();
        let log = NSFileHandle::initWithFileDescriptor(NSFileHandle::alloc(), log()?.as_raw_fd());
        let port = VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
            VZFileHandleSerialPortAttachment::alloc(),
            None,
            Some(&log),
        );
        serial.setAttachment(Some(&port));

        let settings = VZVirtualMachineConfiguration::new();
        settings.setPlatform(&VZGenericPlatformConfiguration::new());
        settings.setBootLoader(Some(&boot));
        settings.setCPUCount(PROCESSORS);
        settings.setMemorySize(MEMORY);
        settings.setSerialPorts(&NSArray::<VZSerialPortConfiguration>::from_retained_slice(&[serial.into_super()]));
        settings.setEntropyDevices(&NSArray::<VZEntropyDeviceConfiguration>::from_retained_slice(&[
            VZVirtioEntropyDeviceConfiguration::new().into_super(),
        ]));
        settings.setSocketDevices(&NSArray::<VZSocketDeviceConfiguration>::from_retained_slice(&[
            VZVirtioSocketDeviceConfiguration::new().into_super(),
        ]));
        settings.validateWithError().map_err(|error| error.localizedFailureReason().unwrap_or_default().to_string())?;
        Ok(VZVirtualMachine::initWithConfiguration(VZVirtualMachine::alloc(), &settings))
    }
}

fn url(path: &Path) -> Retained<NSURL> {
    NSURL::fileURLWithPath(&NSString::from_str(&path.to_string_lossy()))
}

/// The machine writes here. Only the start is passed on, but all of it is read, or it would wait.
fn log() -> Result<&'static io::PipeWriter, String> {
    let (mut from, to) = io::pipe().map_err(|error| error.to_string())?;
    thread::spawn(move || {
        let _ = io::copy(&mut (&mut from).take(MAX_LOG as u64), &mut io::stderr());
        let _ = io::copy(&mut from, &mut io::sink());
    });
    Ok(Box::leak(Box::new(to)))
}

/// Tries until the machine answers. Runs on the main thread.
fn connect(machine: Retained<VZVirtualMachine>) {
    // SAFETY: on the main thread, whose queue is the one of the machine.
    let (state, devices) = unsafe { (machine.state(), machine.socketDevices()) };
    if state != VZVirtualMachineState::Running {
        fail(MACHINE_FAILED, "the machine stopped before it was ready");
    }
    let device = devices.firstObject().and_then(|device| device.downcast::<VZVirtioSocketDevice>().ok());
    let Some(device) = device else { fail(MACHINE_FAILED, "the machine has no connection") };
    let is_done = Rc::new(Cell::new(false));
    let connected = RcBlock::new(move |connection: *mut VZVirtioSocketConnection, _: *mut NSError| {
        // SAFETY: the framework passes null or a valid connection, which is kept from here on.
        match unsafe { Retained::retain(connection) } {
            Some(connection) if !is_done.replace(true) => copy(connection),
            Some(_) => {}
            None => {
                let machine = Main(machine.clone());
                let when = DispatchTime::try_from(RETRY).unwrap_or(DispatchTime::NOW);
                let again = DispatchQueue::main().after(when, move || connect(machine.unwrap()));
                if again.is_err() {
                    fail(MACHINE_FAILED, "it cannot wait for the machine");
                }
            }
        }
    });
    // SAFETY: as above.
    unsafe { device.connectToPort_completionHandler(PORT, &connected) };
}

/// Something that only the main thread uses, on its way through the queue of the main thread.
struct Main<T>(T);

// SAFETY: it is made and unpacked on the main thread.
unsafe impl<T> Send for Main<T> {}

impl<T> Main<T> {
    fn unwrap(self) -> T {
        self.0
    }
}

fn copy(connection: Retained<VZVirtioSocketConnection>) {
    // SAFETY: the connection is never dropped, so its descriptor stays open.
    let own = unsafe { BorrowedFd::borrow_raw(connection.fileDescriptor()) }.try_clone_to_owned();
    std::mem::forget(connection);
    let both = own.and_then(|fd| Ok((File::from(fd.try_clone()?), File::from(fd))));
    let Ok((mut from, mut to)) = both else { fail(MACHINE_FAILED, "the connection cannot be used") };
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin(), &mut to);
        // Whoever started this is gone or has enough.
        exit(0);
    });
    thread::spawn(move || {
        // Not `io::copy`, which could wait for more before it writes.
        let mut buffer = vec![0; 64 << 10];
        while let Ok(size @ 1..) = from.read(&mut buffer) {
            let mut out = io::stdout().lock();
            if out.write_all(&buffer[..size]).and_then(|()| out.flush()).is_err() {
                break;
            }
        }
        exit(0);
    });
}
