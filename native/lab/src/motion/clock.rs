//! Four timestamps. Keep the minimum round-trip interval locally around
//! each frame, without assuming the two devices share their wall clocks.
use super::*;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex};

pub struct Clock {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    pub port: u16,
    data: Arc<Mutex<Vec<[u64; 4]>>>,
}
impl Clock {
    pub fn bind() -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let port = socket.local_addr()?.port();
        socket.set_read_timeout(Some(Duration::from_millis(300)))?;
        let data = Arc::new(Mutex::new(Vec::new()));
        let capture = data.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handle = thread::spawn(move || {
            let mut buf = [0; 64];
            while !flag.load(Ordering::Acquire) {
                let Ok((size, peer)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let receive = tapirun_pattern::clock_us();
                if !peer.ip().is_loopback() {
                    continue;
                }
                if size == 8 {
                    buf[8..16].copy_from_slice(&receive.to_be_bytes());
                    buf[16..24].copy_from_slice(&tapirun_pattern::clock_us().to_be_bytes());
                    let _ = socket.send_to(&buf[..24], peer);
                } else if size == 32 {
                    let t = std::array::from_fn(|i| {
                        u64::from_be_bytes(buf[i * 8..(i + 1) * 8].try_into().unwrap())
                    });
                    if t[0] <= t[3]
                        && t[3] - t[0] < 500000
                        && t[1] <= t[2]
                        && receive.abs_diff(t[1]) < 500000
                        && t[2] - t[1] <= t[3] - t[0]
                    {
                        capture.lock().unwrap().push(t);
                    }
                }
            }
        });
        Ok(Self {
            stop,
            handle: Some(handle),
            port,
            data,
        })
    }
    pub fn samples(&self) -> Vec<[u64; 4]> {
        self.data.lock().unwrap().clone()
    }
}
impl Drop for Clock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.handle.take().unwrap().join();
    }
}
pub fn estimate(at: u64, samples: &[[u64; 4]]) -> Option<(f64, f64)> {
    let [a, b, c, d] = *samples
        .iter()
        .filter(|t| at.abs_diff(t[1]) <= 2_500_000)
        .min_by_key(|[a, b, c, d]| (d - a) - (c - b))?;
    let high = b as f64 - a as f64;
    let low = c as f64 - d as f64;
    Some(((high + low) / 2000., (high - low) / 2000. + 1.))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_gap_in_calibration_never_reuses_a_distant_sample() {
        let samples = [
            [990_000, 1_000_000, 1_000_100, 990_200],
            [9_990_000, 10_000_000, 10_000_100, 9_990_300],
        ];
        assert!(super::estimate(3_500_000, &samples).is_some());
        assert!(super::estimate(3_500_001, &samples).is_none());
        assert!(super::estimate(7_499_999, &samples).is_none());
        assert_eq!(super::estimate(7_500_000, &samples), Some((9.9, 1.1)));
    }
}
