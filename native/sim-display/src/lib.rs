//! Read a single simulator display in an isolated child. Do not link the
//! private framework at startup or load one from a user-controlled path.
//! Xcode versions without these interfaces fall back to simctl screenshots.
#![cfg(target_os = "macos")]
#![deny(unsafe_op_in_unsafe_fn)]
use objc2::{
    msg_send,
    rc::{Retained, autoreleasepool},
    runtime::{AnyClass, AnyObject},
    sel,
};
use objc2_foundation::{NSArray, NSString};
use objc2_io_surface::{IOSurface, IOSurfaceLockOptions};
use std::ptr::null_mut;

pub struct Display {
    device: Retained<AnyObject>,
    descriptor: Retained<AnyObject>,
    name: String,
    last: Option<(u32, u32)>,
}
pub struct Pixels {
    pub rgb: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

macro_rules! property {
    ($obj:expr, $selector:ident,$ty:ty) => {{
        let obj=&*$obj;
        let found:bool=msg_send![obj,respondsToSelector:sel!($selector)];
        if !found{return None;}
        let value:Option<Retained<$ty>>=msg_send![obj,$selector];
        value?
    }};
}

impl Display {
    pub fn attach(developer_dir: &str, name: &str, udid: &str, port_id: &str) -> Option<Self> {
        let id = name.strip_prefix("ios-replay-")?;
        if id.len() != 32
            || !id.bytes().all(|c| c.is_ascii_hexdigit())
            || udid.len() != 36
            || port_id.len() != 36
        {
            return None;
        }
        // SAFETY: this method is used only in the short-lived capture process.
        // Object getters return retained, nullable Objective-C objects. XPC
        // delegates implement selectors dynamically, so check each selector
        // before sending. The library stays loaded until this process exits.
        autoreleasepool(|_| unsafe {
            let library = libc::dlopen(
                c"/Library/Developer/PrivateFrameworks/CoreSimulator.framework/CoreSimulator"
                    .as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            );
            if library.is_null() {
                return None;
            }
            let service = AnyClass::get(c"SimServiceContext")?;
            service.class_method(sel!(sharedServiceContextForDeveloperDir:error:))?;
            let dir = NSString::from_str(developer_dir);
            let ctx: Option<Retained<AnyObject>> = msg_send![service,sharedServiceContextForDeveloperDir:&*dir,error:null_mut::<*mut AnyObject>()];
            let ctx = ctx?;
            ctx.class()
                .instance_method(sel!(defaultDeviceSetWithError:))?;
            let set: Option<Retained<AnyObject>> =
                msg_send![&*ctx,defaultDeviceSetWithError:null_mut::<*mut AnyObject>()];
            let devices = property!(set?, devices, NSArray<AnyObject>);
            for i in 0..devices.count() {
                let device = devices.objectAtIndex(i);
                if property!(device, name, NSString).to_string() != name {
                    continue;
                }
                let uuid = property!(device, UDID, AnyObject);
                if !property!(uuid, UUIDString, NSString)
                    .to_string()
                    .eq_ignore_ascii_case(udid)
                {
                    continue;
                }
                let io = property!(device, io, AnyObject);
                let ports = property!(io, ioPorts, NSArray<AnyObject>);
                for j in 0..ports.count() {
                    let port = ports.objectAtIndex(j);
                    let uuid = property!(port, uuid, AnyObject);
                    if !property!(uuid, UUIDString, NSString)
                        .to_string()
                        .eq_ignore_ascii_case(port_id)
                    {
                        continue;
                    }
                    let descriptor = property!(port, descriptor, AnyObject);
                    return Some(Self {
                        device,
                        descriptor,
                        name: name.into(),
                        last: None,
                    });
                }
            }
            None
        })
    }

    /// The outer Option is capability/liveness, the inner one a changed frame.
    pub fn read(&mut self) -> Option<Option<Pixels>> {
        // SAFETY: the display came from the exact booted device and verified
        // port above. Only downcast objects the runtime identifies as IOSurface.
        let surface = autoreleasepool(|_| unsafe {
            if property!(self.device, name, NSString).to_string() != self.name {
                return None;
            }
            let object = property!(self.descriptor, framebufferSurface, AnyObject);
            object.downcast::<IOSurface>().ok()
        })?;
        let key = (surface.surfaceID(), surface.seed());
        if self.last == Some(key) {
            return Some(None);
        }
        let pixels = copy(&surface)?;
        // CoreSimulator can rotate the backing surface while a client
        // downsamples it. A mixed frame is neither an image nor a heartbeat.
        // Re-read on the next tick without advancing the accepted seed.
        if surface.seed() != key.1 {
            return Some(None);
        }
        self.last = Some(key);
        Some(Some(pixels))
    }
}
struct ReadLock<'a>(&'a IOSurface);
impl Drop for ReadLock<'_> {
    fn drop(&mut self) {
        self.0
            .unlockWithOptions_seed(IOSurfaceLockOptions::ReadOnly, null_mut());
    }
}
fn copy(surface: &IOSurface) -> Option<Pixels> {
    if surface.lockWithOptions_seed(IOSurfaceLockOptions::ReadOnly, null_mut()) != 0 {
        return None;
    }
    let _locked = ReadLock(surface);
    if surface.pixelFormat() != u32::from_be_bytes(*b"BGRA") || surface.bytesPerElement() != 4 {
        return None;
    }
    let w = usize::try_from(surface.width()).ok()?;
    let h = usize::try_from(surface.height()).ok()?;
    let stride = usize::try_from(surface.bytesPerRow()).ok()?;
    let length = stride.checked_mul(h)?;
    if !(1..=8192).contains(&w)
        || !(1..=8192).contains(&h)
        || stride < w * 4
        || length > 128 << 20
        || length > usize::try_from(surface.allocationSize()).ok()?
    {
        return None;
    }
    // SAFETY: IOSurface is retained and read-locked for this scope. The slice
    // stays within the checked allocation, including row padding. No pointers
    // or borrowed bytes escape the lock.
    let bytes =
        unsafe { std::slice::from_raw_parts(surface.baseAddress().cast::<u8>().as_ptr(), length) };
    let factor = w.div_ceil(480).max(h.div_ceil(1200));
    let width = w / factor;
    let height = h / factor;
    let mut rgb = Vec::with_capacity(width * height * 3);
    for y in 0..height {
        for x in 0..width {
            let base = y * factor * stride + x * factor * 4;
            let mut sums = [0u32; 3];
            for dy in 0..factor {
                let begin = base + dy * stride;
                for bgra in bytes[begin..begin + 4 * factor].chunks_exact(4) {
                    sums[0] += u32::from(bgra[2]);
                    sums[1] += u32::from(bgra[1]);
                    sums[2] += u32::from(bgra[0]);
                }
            }
            rgb.extend(sums.map(|v| (v / (factor * factor) as u32) as u8));
        }
    }
    Some(Pixels {
        rgb,
        width: width as u32,
        height: height as u32,
    })
}
