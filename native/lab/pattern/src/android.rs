use ndk_sys::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::{
    thread,
    time::{Duration, Instant},
};

struct Display {
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}
// The activity retains the native window until our destruction callback
// returns. The renderer is joined there before ownership returns to Android.
struct Window(*mut ANativeWindow);
// SAFETY: a single rendering thread uses this window, through the NDK's
// thread-safe locking API, for the lifetime guaranteed by the callbacks.
unsafe impl Send for Window {}
impl Window {
    fn render(self, stop: Arc<AtomicBool>) {
        let mut frame = 0u16;
        // SAFETY: positive dimensions, RGBA_8888, handle from NativeActivity.
        if unsafe { ANativeWindow_setBuffersGeometry(self.0, 540, 1200, 1) } != 0 {
            return;
        }
        while !stop.load(Ordering::Acquire) {
            let start = Instant::now();
            let mut b = std::mem::MaybeUninit::uninit();
            // SAFETY: NDK fills all buffer fields on success, mapping valid
            // writable storage until unlockAndPost. No pointer escapes.
            if unsafe { ANativeWindow_lock(self.0, b.as_mut_ptr(), std::ptr::null_mut()) } != 0 {
                break;
            }
            let b = unsafe { b.assume_init() };
            if b.width == 540
                && b.height == 1200
                && (540..=8192).contains(&b.stride)
                && b.format == 1
                && !b.bits.is_null()
            {
                let stride = b.stride as usize;
                let pixels =
                    unsafe { std::slice::from_raw_parts_mut(b.bits.cast::<u32>(), stride * 1200) };
                let stamp = (super::clock_us() / 1000) as u32;
                super::draw(
                    b.width,
                    b.height,
                    frame,
                    stamp,
                    |[x, y, w, h], [r, g, b]| {
                        let color = u32::from_le_bytes([r, g, b, 255]);
                        for row in y..y + h {
                            let i = row as usize * stride + x as usize;
                            pixels[i..i + w as usize].fill(color);
                        }
                    },
                );
                frame = frame.wrapping_add(1);
            }
            // SAFETY: exactly one matching post for the successful lock above.
            if unsafe { ANativeWindow_unlockAndPost(self.0) } != 0 {
                break;
            }
            thread::sleep(Duration::from_micros(33333).saturating_sub(start.elapsed()));
        }
    }
}
// SAFETY: the main-thread callbacks for one Activity are serialized by
// Android. Only these callbacks read or replace the instance pointer.
unsafe extern "C" fn created(activity: *mut ANativeActivity, window: *mut ANativeWindow) {
    unsafe {
        finish(activity);
    }
    let w = Window(window);
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handle = thread::spawn(move || w.render(flag));
    unsafe {
        (*activity).instance = Box::into_raw(Box::new(Display { stop, handle })).cast();
    }
}
unsafe extern "C" fn destroyed(activity: *mut ANativeActivity, _: *mut ANativeWindow) {
    unsafe {
        finish(activity);
    }
}
unsafe extern "C" fn finish(activity: *mut ANativeActivity) {
    let ptr = unsafe { std::mem::replace(&mut (*activity).instance, std::ptr::null_mut()) };
    if !ptr.is_null() {
        let d = unsafe { Box::from_raw(ptr.cast::<Display>()) };
        d.stop.store(true, Ordering::Release);
        let _ = d.handle.join();
    }
}
/// # Safety
/// Called only by the platform with the live NativeActivity structure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ANativeActivity_onCreate(
    activity: *mut ANativeActivity,
    _: *mut std::ffi::c_void,
    _: usize,
) {
    let callbacks = unsafe {
        (*activity).instance = std::ptr::null_mut();
        &mut *(*activity).callbacks
    };
    callbacks.onNativeWindowCreated = Some(created);
    callbacks.onNativeWindowDestroyed = Some(destroyed);
    callbacks.onDestroy = Some(finish);
    super::sync_clock();
}
