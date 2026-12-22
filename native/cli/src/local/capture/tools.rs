//! Only the autonomous mobile host needs local movie encoders. Keep these
//! checks separate from the historical doctor contract and controller role.
use super::*;

fn video_codec(text: &str, name: &str) -> bool {
    text.lines().any(|line| {
        let mut row = line.split_whitespace();
        row.next().is_some_and(|s| s.starts_with('V')) && row.next() == Some(name)
    })
}
fn inspect(encoders: &str, decoders: &str, version: &str) -> Result<Value> {
    if !video_codec(encoders, "libx264") || !video_codec(decoders, "h264") {
        return Err(Error::new(
            "missing_tool",
            "Install FFmpeg with the libx264 encoder and H.264 decoder for final recordings.",
            503,
        ));
    }
    let probe = version
        .lines()
        .next()
        .filter(|v| v.starts_with("ffprobe version "))
        .ok_or_else(|| {
            Error::new(
                "missing_tool",
                "Install ffprobe on PATH to validate every frame of the recording.",
                503,
            )
        })?;
    Ok(json!({"h264":true,"libx264":true,"mjpeg":video_codec(encoders,"mjpeg"),"ffprobe":probe}))
}
pub(in crate::local) fn preflight() -> Result<Value> {
    let probe = |program: &str, mode: &str| {
        device::text(clean(program).args(["-hide_banner", mode]), 10).map_err(|_| {
            Error::new(
                "missing_tool",
                format!("Check {program} {mode} on the mobile host's PATH."),
                503,
            )
        })
    };
    inspect(
        &probe("ffmpeg", "-encoders")?,
        &probe("ffmpeg", "-decoders")?,
        &probe("ffprobe", "-version")?,
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_recording_tools_are_required_but_a_preview_may_degrade() {
        let x = " V....D libx264 H.264";
        let d = " VFS..D h264 H.264";
        let p = "ffprobe version 8.0\nbuild";
        let ok = inspect(x, d, p).unwrap();
        assert_eq!(ok["mjpeg"], false);
        assert_eq!(ok["ffprobe"], "ffprobe version 8.0");
        assert_eq!(
            inspect(&format!("{x}\n VFS..D mjpeg Motion"), d, p).unwrap()["mjpeg"],
            true
        );
        for (enc, dec, probe) in [
            (" V....D libx264rgb H.264", d, p),
            (x, " A....D h264", p),
            (x, d, ""),
        ] {
            assert_eq!(inspect(enc, dec, probe).unwrap_err().code, "missing_tool");
        }
    }
}
