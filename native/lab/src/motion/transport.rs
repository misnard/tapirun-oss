//! Shared progressive decode experiment. No mobile app, secrets, device
//! capture or controller. All clients see one stream of the same host pattern.
//! This is an encoder + transport + browser comparison, not the Live SLA.
use super::*;
use std::io::{BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::process::Stdio;
use std::sync::{Arc, mpsc};

#[derive(Args)]
pub struct TransportStudy {
    #[arg(long)]
    out: PathBuf,
    #[arg(long,default_value_t=8,value_parser=clap::value_parser!(u32).range(3..=30))]
    seconds: u32,
}
#[derive(Clone, Copy)]
enum Format {
    Avc,
    Jpeg,
}
impl Format {
    fn name(self) -> &'static str {
        match self {
            Self::Avc => "h264",
            Self::Jpeg => "jpeg",
        }
    }
    fn mime(self) -> &'static str {
        match self {
            Self::Avc => "video/mp4",
            Self::Jpeg => "multipart/x-mixed-replace; boundary=ffmpeg",
        }
    }
    fn page(self) -> String {
        let tag = match self {
            Self::Avc => r#"<video autoplay muted playsinline src="/sample"></video>"#,
            Self::Jpeg => r#"<img alt="pattern" src="/sample">"#,
        };
        format!(
            r#"<!doctype html><meta charset="utf-8"><link rel="icon" href="data:,"><title>Motion</title><body style="display:grid;place-items:center;margin:0;height:100vh;background:black">{tag}</body>"#
        )
    }
    fn client(self, mut peer: TcpStream) -> Result<Option<TcpStream>> {
        peer.set_nonblocking(false)?;
        peer.set_read_timeout(Some(Duration::from_secs(3)))?;
        peer.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut lines = BufReader::new((&mut peer).take(8192)).lines();
        let request = lines.next().context("missing request")??;
        for line in lines {
            if line?.is_empty() {
                break;
            }
        }
        match request.as_str() {
            "GET / HTTP/1.1" => {
                let body = self.page();
                write!(
                    peer,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )?;
            }
            "GET /sample HTTP/1.1" => {
                peer.set_nodelay(true)?;
                write!(
                    peer,
                    "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nCache-Control: no-store\r\nAccept-Ranges: none\r\nConnection: close\r\n\r\n",
                    self.mime()
                )?;
                return Ok(Some(peer));
            }
            _ => write!(
                peer,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )?,
        }
        Ok(None)
    }
    fn serve(self, socket: TcpListener, count: usize) -> Result<Vec<TcpStream>> {
        socket.set_nonblocking(true)?;
        let mut clients = Vec::new();
        let mut pending = Vec::new();
        let start = Instant::now();
        while clients.len() < count {
            ensure!(
                start.elapsed() < Duration::from_secs(15),
                "browser failed to subscribe"
            );
            match socket.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(true)?;
                    ensure!(pending.len() < 32);
                    pending.push(s);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2))
                }
                Err(e) => return Err(e.into()),
            }
            // Chrome can preconnect without sending an HTTP request. This
            // connection must not block other readers or count as a stream.
            for i in (0..pending.len()).rev() {
                match pending[i].peek(&mut [0u8; 1]) {
                    Ok(0) => {
                        pending.swap_remove(i);
                    }
                    Ok(_) => {
                        if let Some(stream) = self.client(pending.swap_remove(i))? {
                            clients.push(stream)
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(clients)
    }
    fn broadcast(self, peers: Vec<TcpStream>, start: Instant, duration: u32) -> Result<usize> {
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-nostdin",
            "-loglevel",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "-s",
            "288x624",
            "-framerate",
            "30",
            "-i",
            "pipe:0",
            "-an",
            "-threads",
            "1",
            "-filter_threads",
            "1",
        ]);
        match self {
            Self::Avc => cmd.args([
                "-pix_fmt",
                "yuv420p",
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
                "-bf",
                "0",
                "-g",
                "15",
                "-sc_threshold",
                "0",
                "-movflags",
                "empty_moov+default_base_moof+frag_every_frame",
                "-f",
                "mp4",
            ]),
            Self::Jpeg => cmd.args([
                "-c:v",
                "mjpeg",
                "-q:v",
                "5",
                "-f",
                "mpjpeg",
                "-boundary_tag",
                "ffmpeg",
            ]),
        };
        let mut ffmpeg = cmd
            .args(["-flush_packets", "1", "pipe:1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = ffmpeg.stdin.take().context("stdin")?;
        let mut output = ffmpeg.stdout.take().context("stdout")?;
        let n = thread::scope(|s| -> Result<usize> {
            let mut fanout = Vec::new();
            let writers = peers
                .into_iter()
                .map(|mut p| {
                    let (tx, rx) = mpsc::sync_channel::<Arc<[u8]>>(16);
                    fanout.push(tx);
                    s.spawn(move || -> Result<()> {
                        for b in rx {
                            p.write_all(&b)?;
                        }
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            let producer = s.spawn(move || -> Result<()> {
                let mut frame = vec![0u8; 288 * 624 * 3];
                for n in 0..duration * 30 {
                    let t = start + Duration::from_nanos(u64::from(n) * 1_000_000_000 / 30);
                    thread::sleep(t.saturating_duration_since(Instant::now()));
                    let stamp = (tapirun_pattern::clock_us() / 1000) as u32;
                    tapirun_pattern::draw(288, 624, n as u16, stamp, |[x, y, w, h], rgb| {
                        for row in y..y + h {
                            let i = ((row * 288 + x) * 3) as usize;
                            for p in frame[i..i + (w * 3) as usize].chunks_exact_mut(3) {
                                p.copy_from_slice(&rgb);
                            }
                        }
                    });
                    input.write_all(&frame)?;
                }
                Ok(())
            });
            let mut buffer = [0; 65536];
            let mut size = 0;
            let mut disconnected = false;
            loop {
                let n = output.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                size += n;
                let data = Arc::from(&buffer[..n]);
                for tx in &fanout {
                    disconnected |= tx.try_send(Arc::clone(&data)).is_err();
                }
            }
            drop(fanout);
            producer.join().unwrap()?;
            for w in writers {
                w.join().unwrap()?;
            }
            ensure!(!disconnected, "stalled reader");
            Ok(size)
        });
        ensure!(ffmpeg.wait()?.success(), "encoding failed");
        n
    }
}
impl TransportStudy {
    pub fn run(&self) -> Result<()> {
        fs::create_dir(&self.out)?;
        let mut trials = Vec::new();
        for count in [1, 3] {
            let mut browsers = (0..count)
                .map(|_| Browser::new())
                .collect::<Result<Vec<_>>>()?;
            for browser in &mut browsers {
                browser.resize(440, 760)?;
            }
            for format in [Format::Avc, Format::Jpeg] {
                let socket = TcpListener::bind("127.0.0.1:0")?;
                let url = format!("http://{}/", socket.local_addr()?);
                let listening = thread::spawn(move || format.serve(socket, count));
                for b in &mut browsers {
                    b.rpc("Page.navigate", json!({"url":url}))?;
                }
                let peers = listening.join().unwrap()?;
                let start = Instant::now() + Duration::from_millis(300);
                let clock = tapirun_pattern::clock_us();
                let duration = self.seconds + 5;
                let (size, readers) = thread::scope(|s| -> Result<_> {
                    let source = s.spawn(move || format.broadcast(peers, start, duration));
                    let handles=browsers.iter_mut().map(|b|s.spawn(move||->Result<_>{
                        let mut first=None;
                        while Instant::now()<start+Duration::from_millis(2800){
                            let shot=b.rpc("Page.captureScreenshot",json!({"format":"jpeg","quality":85,"captureBeyondViewport":false}))?;
                            let at=Instant::now();
                            use base64::{Engine as _,engine::general_purpose::STANDARD};
                            let image=STANDARD.decode(shot["data"].as_str().context("image")?)?;
                            if readout::marker(&image).is_some(){
                                first=Some(at.duration_since(start).as_millis());
                                break
                            }
                            thread::sleep(Duration::from_millis(24));
                        }
                        let samples=b.stream(start+Duration::from_secs(3),self.seconds)?;
                        Ok((first,samples))
                    })).collect::<Vec<_>>();
                    let data = handles
                        .into_iter()
                        .map(|h| h.join().unwrap())
                        .collect::<Result<Vec<_>>>()?;
                    Ok((source.join().unwrap()?, data))
                })?;
                let ticks = (0..duration + 2)
                    .map(|i| [clock + u64::from(i) * 1_000_000; 4])
                    .collect::<Vec<_>>();
                let mut results = Vec::new();
                for (n, (first, samples)) in readers.into_iter().enumerate() {
                    let name = format!("{}-{count}-reader-{n}", format.name());
                    let mut summary =
                        readout::summarize(&self.out.join(name), &samples, &ticks, self.seconds)?;
                    summary["first_ms"] = json!(first);
                    results.push(summary);
                }
                let data = json!({"format":format.name(),"clients":count,"source":"host synthetic 288x624 30 Hz","seconds":duration,
                    "payload_bytes_s":size as f64/f64::from(duration),"readers":results});
                save(
                    &self.out.join(format!("{}-{count}.json", format.name())),
                    &data,
                )?;
                eprintln!(
                    "{} clients · {} · {} ms · {} fps",
                    count,
                    format.name(),
                    results[0]["upper_p95_ms"],
                    results[0]["distinct_fps"]
                );
                trials.push(data);
            }
        }
        save(&self.out.join("comparison.json"), &json!(trials))?;
        Ok(())
    }
}
