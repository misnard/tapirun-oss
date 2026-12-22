//! Read a single client key without displaying it, even on invalid input.
//! Keep canonical line editing and restore terminal settings on cancellation.
use crate::{Error, INTERRUPTED, Result, interrupted};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, read};
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP};
use std::io::{self, Write};
use std::sync::Arc;

struct Terminal {
    original: Termios,
    restored: bool,
}

fn set(mode: &Termios) -> io::Result<()> {
    loop {
        match tcsetattr(io::stdin(), OptionalActions::Flush, mode) {
            Err(Errno::INTR) => continue,
            result => return result.map_err(Into::into),
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if !self.restored {
            let _ = set(&self.original);
        }
    }
}

pub fn client_key() -> Result<String> {
    credential("Client key")
}
pub fn credential(label: &str) -> Result<String> {
    for signal in [SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP] {
        signal_hook::flag::register(signal, Arc::clone(&INTERRUPTED))?;
    }
    let input = io::stdin();
    let mut terminal = Terminal {
        original: tcgetattr(&input).map_err(io::Error::from)?,
        restored: false,
    };
    let mut hidden = terminal.original.clone();
    hidden
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ECHONL);
    hidden.local_modes.insert(LocalModes::ICANON);
    set(&hidden)?;
    let mut output = io::stderr().lock();
    // A client waiting on stderr may read immediately after the first write.
    // Send the label and its delimiter together while terminal echo is off.
    output.write_all(format!("{label}: ").as_bytes())?;
    output.flush()?;
    let result = read_key(&input);
    set(&terminal.original)?;
    terminal.restored = true;
    writeln!(output)?;
    interrupted()?;
    result
}

fn read_key(input: &io::Stdin) -> Result<String> {
    let mut events = [PollFd::new(input, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 100_000_000,
    };
    let mut bytes = [0; 1024];
    loop {
        interrupted()?;
        match poll(&mut events, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e).into()),
            Ok(_) => {}
        }
        let count = read(input, &mut bytes[..]).map_err(io::Error::from)?;
        return std::str::from_utf8(&bytes[..count])
            .map(str::to_owned)
            .map_err(|_| Error::invalid("Invalid client key."));
    }
}
