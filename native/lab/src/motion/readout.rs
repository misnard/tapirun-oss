use super::*;
use browser::Sample;
use std::collections::BTreeSet;

fn locate(img: &image::RgbImage, match_color: fn([u8; 3]) -> bool) -> Option<(u32, u32, u32)> {
    let (w, h) = img.dimensions();
    let x = w / 2;
    let mut begin = None;
    for y in 0..h {
        if match_color(img.get_pixel(x, y).0) {
            begin.get_or_insert(y);
        } else if let Some(start) = begin.take()
            && y - start >= 4
        {
            let mid = (start + y) / 2;
            let mut l = x;
            let mut r = x;
            while l > 0 && match_color(img.get_pixel(l - 1, mid).0) {
                l -= 1
            }
            while r < w && match_color(img.get_pixel(r, mid).0) {
                r += 1
            }
            if r - l >= 64 {
                return Some((l, r, mid));
            }
        }
    }
    None
}
pub fn marker(jpeg: &[u8]) -> Option<(u16, u32)> {
    let image = image::load_from_memory(jpeg).ok()?.into_rgb8();
    let (l, r, y) = locate(&image, |[r, g, b]| r < 106 && g > 155 && b > 155)?;
    let (l2, r2, end) = locate(&image, |[r, g, b]| r > 155 && g < 106 && b > 155)?;
    if l2.abs_diff(l) > 6 || r2.abs_diff(r) > 6 || end < y + 65 {
        return None;
    }
    let mut raw = [0; 8];
    for (j, byte) in raw.iter_mut().enumerate() {
        let row = y + ((j as u32 + 1) * (end - y) + 4) / 9;
        for col in 0..8 {
            let x = l + ((2 * col + 1) * (r - l) + 8) / 16;
            let p = image.get_pixel(x, row).0;
            if p.iter().all(|c| *c > 165) {
                *byte |= 1 << col;
            } else if p.iter().any(|c| *c > 96) {
                return None;
            }
        }
    }
    tapirun_pattern::decode(raw)
}
pub fn summarize(
    dir: &Path,
    samples: &[Sample],
    clocks: &[[u64; 4]],
    seconds: u32,
) -> Result<Value> {
    fs::create_dir(dir)?;
    let mut seen = BTreeSet::new();
    let mut unmatched = 0;
    let mut duplicate = 0;
    let mut latency = Vec::new();
    let mut uncertainty = Vec::new();
    let mut compositor = Vec::new();
    let mut conservative = Vec::new();
    let mut sequence = Vec::new();
    let mut gaps = 0;
    let mut max_gap = 0;
    let mut previous = None;
    let mut bytes = 0;
    for (i, s) in samples.iter().enumerate() {
        if i == 0 || i == samples.len() / 2 || i + 1 == samples.len() {
            fs::write(dir.join(format!("paint-{i}.jpg")), &s.jpeg)?;
        }
        bytes += s.jpeg.len();
        let Some((n, stamp)) = marker(&s.jpeg) else {
            unmatched += 1;
            continue;
        };
        if !seen.insert(n) {
            duplicate += 1;
            continue;
        }
        if let Some(last) = previous {
            let count = n.wrapping_sub(last);
            ensure!(count < 32768, "stale frame or sequence reversal");
            gaps += count - 1;
            max_gap = max_gap.max(count - 1);
        }
        previous = Some(n);
        let (offset, error) =
            clock::estimate(s.received, clocks).context("No nearby clock sample")?;
        let now = s.received as f64 / 1000.;
        let expected = (now - offset).floor() as u64;
        let diff = (expected as u32).wrapping_sub(stamp) as i32;
        let src = expected as f64 - f64::from(diff) + offset;
        let age = now - src;
        latency.push(age);
        uncertainty.push(error);
        let paint = s
            .painted
            .filter(|t| (t * 1000. - now).abs() < 1000.)
            .map(|t| t * 1000. - src);
        if let Some(t) = paint {
            compositor.push(t);
        }
        // Chrome may timestamp a frame at the next presentation deadline.
        // Take the later of that time and the observed CDP receipt, plus
        // the calibration interval for the source device.
        let upper = paint.unwrap_or(age).max(age) + error;
        conservative.push(upper);
        sequence.push(json!({"n":n,"source_ms_mod32":stamp,"offset_ms":offset,"error_ms":error,"captured_s":s.painted,"received_us":s.received,"display_ms":paint,"receipt_ms":age,"upper_ms":upper}));
    }
    save(&dir.join("frames.json"), &json!(sequence))?;
    let fps = seen.len() as f64 / f64::from(seconds);
    let p95 = percentile(&latency, 95);
    let error = percentile(&uncertainty, 100);
    let upper = percentile(&conservative, 95);
    let valid = fps >= 15.
        && upper.is_some_and(|t| t <= 500.)
        && latency.iter().zip(&uncertainty).all(|(t, e)| t + e >= 0.);
    Ok(
        json!({"seconds":seconds,"screenshots":samples.len(),"distinct":seen.len(),"duplicates":duplicate,"unreadable":unmatched,"source_gaps":gaps,"longest_gap":max_gap,
        "distinct_fps":fps,"display_p95_ms":percentile(&compositor,95),"host_receipt_p50_ms":median(&latency),"host_receipt_p95_ms":p95,"error_max_ms":error,
        "upper_p95_ms":upper,"clock_samples":clocks.len(),"cdp_bytes":bytes,"pass":valid}),
    )
}
#[cfg(test)]
mod tests {
    #[test]
    fn real_resizing_and_jpeg_do_not_change_the_marker() {
        use image::{Rgb, RgbImage};
        for (w, h) in [(402, 874), (540, 1200)] {
            let mut image = RgbImage::new(w, h);
            tapirun_pattern::draw(w as i32, h as i32, 4095, 0xfedcba9a, |[x, y, w, h], c| {
                for j in y..y + h {
                    for i in x..x + w {
                        image.put_pixel(i as u32, j as u32, Rgb(c));
                    }
                }
            });
            let scaled =
                image::imageops::resize(&image, 246, 510, image::imageops::FilterType::Triangle);
            let mut page = RgbImage::new(584, 1010);
            image::imageops::overlay(&mut page, &scaled, 169, 240);
            let mut data = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut data, 65)
                .encode_image(&page)
                .unwrap();
            assert_eq!(super::marker(&data), Some((4095, 0xfedcba9a)));
        }
    }
}
