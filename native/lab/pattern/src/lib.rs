//! A frame number and the source-device timestamp are rendered together.
//! The colored edges let the observer recover the grid after resizing.
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "android")]
mod android;

pub fn clock_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}
fn check(raw: &[u8]) -> u8 {
    raw.iter().fold(0x93, |a, b| a.rotate_left(3) ^ b)
}
pub fn encode(n: u16, stamp: u32) -> [u8; 8] {
    let mut raw = [0xAC, 0, 0, 0, 0, 0, 0, 0];
    raw[1..3].copy_from_slice(&n.to_le_bytes());
    raw[3..7].copy_from_slice(&stamp.to_le_bytes());
    raw[7] = check(&raw[..7]);
    raw
}
pub fn decode(raw: [u8; 8]) -> Option<(u16, u32)> {
    if raw[0] != 0xAC || raw[7] != check(&raw[..7]) {
        return None;
    }
    Some((
        u16::from_le_bytes(raw[1..3].try_into().ok()?),
        u32::from_le_bytes(raw[3..7].try_into().ok()?),
    ))
}
pub type Color = [u8; 3];
pub type Rect = [i32; 4];
pub fn draw(w: i32, h: i32, n: u16, stamp: u32, mut fill: impl FnMut(Rect, Color)) {
    let unit = (w / 10).min(h / 16).max(4);
    let left = w / 2 - 4 * unit;
    let top = h / 2 - 4 * unit;
    let white = [248, 249, 250];
    let dark = [12, 19, 30];
    fill([0, 0, w, h], dark);
    fill([left, top - unit, 8 * unit, unit], [0, 240, 240]);
    fill([left, top + 8 * unit, 8 * unit, unit], [240, 0, 240]);
    for (row, bits) in encode(n, stamp).iter().enumerate() {
        for i in 0..8 {
            if bits & (1 << i) != 0 {
                fill(
                    [left + unit * i, top + unit * row as i32, unit, unit],
                    white,
                );
            }
        }
    }
    // A visible four-digit counter and a moving bar complement the binary grid.
    let segments = [0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f];
    let size = (unit / 4).max(1);
    for column in 0..4 {
        let d = (n / 10u16.pow(3 - column) % 10) as usize;
        let x = left + (column as i32 * 2) * unit + size;
        let y = top - unit * 4;
        for (i, [a, b, c, dims]) in [
            [1, 0, 3, 1],
            [4, 1, 1, 3],
            [4, 5, 1, 3],
            [1, 8, 3, 1],
            [0, 5, 1, 3],
            [0, 1, 1, 3],
            [1, 4, 3, 1],
        ]
        .iter()
        .copied()
        .enumerate()
        {
            if segments[d] & (1 << i) != 0 {
                fill([x + a * size, y + b * size, c * size, dims * size], white);
            }
        }
    }
    let track = top + unit * 10;
    fill([left, track, unit * 8, unit / 2], [49, 59, 76]);
    fill(
        [
            left + i32::from(n % 80) * 7 * unit / 80,
            track,
            unit,
            unit / 2,
        ],
        [255, 126, 60],
    );
}

#[cfg(any(test, target_os = "android", target_os = "ios"))]
fn clock_exchange(
    current: Option<std::net::UdpSocket>,
    peer: std::net::SocketAddr,
) -> std::io::Result<std::net::UdpSocket> {
    use std::{io, net::UdpSocket, time::Duration};

    let socket = match current {
        Some(socket) => socket,
        None => {
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            socket.connect(peer)?;
            socket.set_read_timeout(Some(Duration::from_millis(300)))?;
            socket
        }
    };
    let sent = clock_us().to_be_bytes();
    socket.send(&sent)?;
    let mut buf = [0; 32];
    if socket.recv(&mut buf)? != 24 || buf[..8] != sent {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    buf[24..].copy_from_slice(&clock_us().to_be_bytes());
    socket.send(&buf)?;
    Ok(socket)
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn sync_clock() {
    use std::{net::SocketAddr, thread, time::Duration};
    let Some(port) = option_env!("TAPIRUN_CLOCK_PORT")
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|p| *p > 1024)
    else {
        return;
    };
    thread::spawn(move || {
        let host = if cfg!(target_os = "android") {
            [10, 0, 2, 2]
        } else {
            [127, 0, 0, 1]
        };
        let peer = SocketAddr::from((host, port));
        let mut socket = None;
        for _ in 0..5000 {
            // Android can replace its initial route while the emulator boots.
            // Drop the stale binding and start a fresh exchange on the next tick.
            socket = clock_exchange(socket, peer).ok();
            thread::sleep(Duration::from_millis(125));
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn stale_echo_cannot_finish_an_exchange_or_block_the_next_one() {
        use std::{io::ErrorKind, net::UdpSocket, time::Duration};
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let addr = server.local_addr().unwrap();
        let reply = std::thread::spawn(move || {
            let mut packet = [0; 32];
            for attempt in 0..2 {
                let (n, src) = server.recv_from(&mut packet).unwrap();
                assert_eq!(n, 8);
                if attempt == 0 {
                    packet[0] ^= 1;
                }
                server.send_to(&packet[..24], src).unwrap();
            }
            let sent = packet;
            assert_eq!(server.recv_from(&mut packet).unwrap().0, 32);
            assert_eq!(packet[..24], sent[..24]);
            assert_ne!(packet[24..], [0; 8]);
        });
        let err = super::clock_exchange(None, addr).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        super::clock_exchange(None, addr).unwrap();
        reply.join().unwrap();
    }

    #[test]
    fn readout_rejects_a_changed_cell() {
        for seq in [0, 1, 255, 3182, 65535] {
            let code = super::encode(seq, 1234567);
            assert_eq!(super::decode(code), Some((seq, 1234567)));
            for bit in 0..64 {
                let mut data = code;
                data[bit / 8] ^= 1 << (bit % 8);
                assert!(super::decode(data).is_none());
            }
        }
    }
}
