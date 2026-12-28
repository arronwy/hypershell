//! Shared Windows terminal transport.
use hypershell_core::backend::JobTerminal;
use std::{
    collections::VecDeque,
    io::{self, Write},
    os::windows::io::AsRawHandle,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub(crate) const MAX_FRAME: usize = 4099;
const CHUNK: usize = MAX_FRAME - 3;
const INPUT: u8 = 1;
const RESIZE: u8 = 2;

/// Bounds the queued bytes while allowing the terminal to stream indefinitely.
#[derive(Debug, Default)]
pub(crate) struct PendingOutput {
    bytes: Mutex<VecDeque<u8>>,
    space: Condvar,
}

impl PendingOutput {
    pub(crate) fn publish(&self, chunk: &[u8]) -> io::Result<()> {
        const CAPACITY: usize = 1024 * 1024;
        let (mut bytes, wait) = self
            .space
            .wait_timeout_while(
                self.bytes.lock().unwrap(),
                Duration::from_secs(2),
                |bytes| bytes.len() + chunk.len() > CAPACITY,
            )
            .unwrap();
        if wait.timed_out() && bytes.len() + chunk.len() > CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "terminal output consumer stalled",
            ));
        }
        bytes.extend(chunk);
        Ok(())
    }

    pub(crate) fn take(&self, limit: usize) -> Vec<u8> {
        let mut bytes = self.bytes.lock().unwrap();
        let count = bytes.len().min(limit);
        let chunk = bytes.drain(..count).collect();
        self.space.notify_one();
        chunk
    }
}

#[derive(Debug)]
pub(crate) struct Terminal {
    sender: mpsc::SyncSender<Vec<u8>>,
    output: PendingOutput,
}

impl Terminal {
    pub(crate) fn new() -> (Arc<Self>, mpsc::Receiver<Vec<u8>>) {
        let (sender, receiver) = mpsc::sync_channel(32);
        (
            Arc::new(Self {
                sender,
                output: PendingOutput::default(),
            }),
            receiver,
        )
    }

    fn send(&self, frame: Vec<u8>) -> io::Result<()> {
        self.sender.try_send(frame).map_err(|error| match error {
            mpsc::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
            mpsc::TrySendError::Disconnected(_) => io::ErrorKind::BrokenPipe.into(),
        })
    }

    pub(crate) fn publish(&self, bytes: &[u8]) -> io::Result<()> {
        self.output.publish(bytes)
    }
}

impl JobTerminal for Terminal {
    fn write_input(&self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(CHUNK);
        let mut frame = vec![INPUT];
        frame.extend_from_slice(&(count as u16).to_le_bytes());
        frame.extend_from_slice(&bytes[..count]);
        self.send(frame)?;
        Ok(count)
    }

    fn take_output(&self) -> Vec<u8> {
        self.output.take(usize::MAX)
    }

    fn resize(&self, rows: u16, cols: u16) -> io::Result<()> {
        let mut frame = vec![RESIZE];
        frame.extend_from_slice(&rows.to_le_bytes());
        frame.extend_from_slice(&cols.to_le_bytes());
        self.send(frame)
    }
}

enum TerminalInput<'a> {
    Bytes(&'a [u8]),
    Resize { rows: i16, cols: i16 },
}

fn decode_input(frame: &[u8]) -> io::Result<TerminalInput<'_>> {
    match frame {
        [INPUT, a, b, content @ ..]
            if !content.is_empty()
                && content.len() <= CHUNK
                && u16::from_le_bytes([*a, *b]) as usize == content.len() =>
        {
            Ok(TerminalInput::Bytes(content))
        }
        [RESIZE, a, b, c, d] => {
            let rows = i16::from_le_bytes([*a, *b]);
            let cols = i16::from_le_bytes([*c, *d]);
            if valid_size([cols, rows]) {
                Ok(TerminalInput::Resize { rows, cols })
            } else {
                Err(io::ErrorKind::InvalidData.into())
            }
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

pub(crate) fn validate_input(frame: &[u8]) -> io::Result<()> {
    decode_input(frame).map(|_| ())
}

pub(crate) fn write_frame(writer: &mut impl Write, console: HPCON, frame: &[u8]) -> io::Result<()> {
    match decode_input(frame)? {
        TerminalInput::Bytes(bytes) => writer.write_all(bytes),
        TerminalInput::Resize { rows, cols } => {
            let result = unsafe { ResizePseudoConsole(console, COORD { X: cols, Y: rows }) };
            if result < 0 {
                return Err(io::Error::other(format!(
                    "ResizePseudoConsole: {result:#x}"
                )));
            }
            Ok(())
        }
    }
}

pub(crate) fn valid_size([columns, rows]: [i16; 2]) -> bool {
    // Bound the screen allocation requested by an interactive client.
    columns > 0 && rows > 0 && i32::from(columns) * i32::from(rows) <= 1024 * 1024
}

/// Return the visible Windows console viewport as [columns, rows].
pub fn console_viewport() -> Option<[i16; 2]> {
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    let output = io::stdout();
    // SAFETY: the output handle stays live and info is writable.
    if unsafe { GetConsoleScreenBufferInfo(output.as_raw_handle(), &mut info) } == 0 {
        return None;
    }
    let window = info.srWindow;
    let size = [
        window.Right.checked_sub(window.Left)?.checked_add(1)?,
        window.Bottom.checked_sub(window.Top)?.checked_add(1)?,
    ];
    valid_size(size).then_some(size)
}

pub(crate) fn create_console(
    size: Option<[i16; 2]>,
) -> io::Result<(HPCON, io::PipeReader, io::PipeWriter)> {
    let [columns, rows] = size.unwrap_or([80, 24]);
    let (input, writer) = io::pipe()?;
    let (reader, output) = io::pipe()?;
    let mut console: HPCON = 0;
    let result = unsafe {
        CreatePseudoConsole(
            COORD {
                X: columns,
                Y: rows,
            },
            input.as_raw_handle(),
            output.as_raw_handle(),
            0,
            &mut console,
        )
    };
    if result < 0 {
        return Err(io::Error::other(format!(
            "CreatePseudoConsole: {result:#x}"
        )));
    }
    Ok((console, reader, writer))
}

pub(crate) type Relay = thread::JoinHandle<io::Result<()>>;

pub(crate) struct ConsoleInput {
    relay: Relay,
    stop: Arc<AtomicBool>,
    console: HPCON,
}

impl ConsoleInput {
    pub(crate) fn spawn(
        mut writer: io::PipeWriter,
        console: HPCON,
        receiver: mpsc::Receiver<Vec<u8>>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let relay = thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                match receiver.recv_timeout(Duration::from_millis(25)) {
                    Ok(frame) if !stopping.load(Ordering::Acquire) => {
                        write_frame(&mut writer, console, &frame)?;
                    }
                    Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            Ok(())
        });
        Self {
            relay,
            stop,
            console,
        }
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.relay.is_finished()
    }

    pub(crate) fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    // Never close the console while a resize can still reference it.
    pub(crate) fn stop(self) -> io::Result<HPCON> {
        self.request_stop();
        let deadline = Instant::now() + Duration::from_secs(1);
        while !self.relay.is_finished() {
            if Instant::now() >= deadline {
                return Err(io::Error::other("terminal input relay did not stop"));
            }
            unsafe {
                windows_sys::Win32::System::IO::CancelSynchronousIo(self.relay.as_raw_handle());
            }
            thread::sleep(Duration::from_millis(5));
        }
        // Cancellation and EOF are normal during teardown. Callers check for
        // unexpected relay completion while the workload is still running.
        let _ = self.relay.join();
        Ok(self.console)
    }
}

// Keep an active reader while ClosePseudoConsole runs on older Windows.
// If startup failed before the reader was launched, its owner must drop it
// before calling this function.
pub(crate) fn close_console(console: HPCON, drain: Option<Relay>) -> io::Result<()> {
    wait_for_console_close(console, drain.as_ref())?;
    if let Some(worker) = drain {
        worker
            .join()
            .map_err(|_| io::Error::other("terminal output relay panicked"))??;
    }
    Ok(())
}

pub(crate) fn wait_for_console_close<T>(
    console: HPCON,
    drain: Option<&thread::JoinHandle<T>>,
) -> io::Result<()> {
    let close = thread::spawn(move || unsafe { ClosePseudoConsole(console) });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !close.is_finished() || drain.as_ref().is_some_and(|worker| !worker.is_finished()) {
        if Instant::now() >= deadline {
            if let Some(worker) = drain.as_ref() {
                unsafe {
                    windows_sys::Win32::System::IO::CancelSynchronousIo(worker.as_raw_handle());
                }
            }
            return Err(io::Error::other(
                "terminal did not close within its cleanup budget",
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
    close
        .join()
        .map_err(|_| io::Error::other("terminal close panicked"))
}

use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, GetConsoleScreenBufferInfo, ResizePseudoConsole,
    CONSOLE_SCREEN_BUFFER_INFO, COORD, HPCON,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_terminal_messages_are_validated_before_use() {
        let (terminal, receiver) = Terminal::new();
        assert_eq!(terminal.write_input(b"hello").unwrap(), 5);
        terminal.resize(25, 95).unwrap();
        let input = receiver.recv().unwrap();
        let resize = receiver.recv().unwrap();
        assert!(matches!(
            decode_input(&input).unwrap(),
            TerminalInput::Bytes(b"hello")
        ));
        assert!(matches!(
            decode_input(&resize).unwrap(),
            TerminalInput::Resize { rows: 25, cols: 95 }
        ));

        assert!(decode_input(&[INPUT, 0, 0]).is_err());
        assert!(decode_input(&[RESIZE, 0, 0, 1, 0]).is_err());
        assert!(decode_input(&[RESIZE, 255, 127, 255, 127]).is_err());
        assert!(decode_input(&[INPUT, 2, 0, b'a']).is_err());
    }
}
