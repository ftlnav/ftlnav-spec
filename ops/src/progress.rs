//! Render real wait and transfer events without holding a terminal guard in an async future.

use crate::terminal::{locale, session, translate};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use terminal_ui_cliclack::Locale;

const OFF: u8 = 0;
const STATIC: u8 = 1;
const ANIMATED: u8 = 2;
static MODE: AtomicU8 = AtomicU8::new(OFF);

fn cancellation_label(language: Locale) -> &'static str {
    translate(
        language,
        "Cancellation requested. Waiting for DNS challenge cleanup.",
        "已请求取消，等待 DNS 挑战清理。",
    )
}

pub(crate) fn announce_cancellation() {
    if MODE.load(Ordering::Relaxed) == STATIC {
        eprintln!("{}", cancellation_label(locale()));
    }
}

pub(crate) fn notice(english: &str, chinese: &str) {
    if MODE.load(Ordering::Relaxed) == OFF {
        eprintln!("{english}");
    } else {
        crate::terminal::info(translate(locale(), english, chinese));
    }
}

pub fn configure(machine: bool, interactive: bool, no_animation: bool) {
    let mode = if machine {
        OFF
    } else if interactive && !no_animation {
        ANIMATED
    } else {
        STATIC
    };
    MODE.store(mode, Ordering::Relaxed);
}

enum Outcome {
    Complete,
    Failed,
    Interrupted,
}

pub struct Progress {
    bytes: Arc<AtomicU64>,
    worker: Option<(Sender<Outcome>, JoinHandle<()>)>,
    message: Option<String>,
    language: Locale,
    transfer: bool,
}

impl Progress {
    pub fn stage(english: &str, chinese: &str) -> Self {
        Self::new(english, chinese, None, false)
    }

    pub fn download(english: &str, chinese: &str, expected: Option<u64>) -> Self {
        Self::new(english, chinese, expected.filter(|size| *size > 0), true)
    }

    fn new(english: &str, chinese: &str, expected: Option<u64>, transfer: bool) -> Self {
        let language = locale();
        let message = translate(language, english, chinese).to_owned();
        let mode = MODE.load(Ordering::Relaxed);
        let mut progress = Self {
            bytes: Arc::new(AtomicU64::new(0)),
            worker: None,
            message: None,
            language,
            transfer,
        };
        if mode == ANIMATED {
            let (sender, receiver) = mpsc::channel();
            let bytes = Arc::clone(&progress.bytes);
            let label = message.clone();
            let thread = thread::Builder::new()
                .name("ftlnav-progress".to_owned())
                .spawn(move || {
                    let Ok(mut prompt) = session(language) else {
                        eprintln!("{label}");
                        if let Ok(result) = receiver.recv() {
                            eprintln!(
                                "{}",
                                result_label(
                                    language,
                                    &label,
                                    &result,
                                    transfer,
                                    bytes.load(Ordering::Relaxed)
                                )
                            );
                        }
                        return;
                    };
                    let indicator = match expected {
                        Some(size) => prompt.download(&label, size),
                        None => prompt.spinner(&label),
                    };
                    // The renderer updates the real byte position independently of the terminal's tick.
                    let mut previous = 0;
                    let mut cancellation_announced = false;
                    loop {
                        let finish = match receiver.recv_timeout(Duration::from_millis(100)) {
                            Ok(outcome) => Some(outcome),
                            Err(RecvTimeoutError::Timeout) => None,
                            Err(RecvTimeoutError::Disconnected) => Some(Outcome::Interrupted),
                        };
                        let received = bytes.load(Ordering::Relaxed);
                        if !cancellation_announced && crate::terminal::cancellation_pending() {
                            indicator.message(cancellation_label(language));
                            cancellation_announced = true;
                        }
                        if received != previous {
                            if expected.is_some() {
                                indicator.advance(received - previous);
                            } else if transfer {
                                indicator.message(&format!("{label} · {received} B"));
                            }
                            previous = received;
                        }
                        if let Some(outcome) = finish {
                            let result =
                                result_label(language, &label, &outcome, transfer, received);
                            match outcome {
                                Outcome::Complete => indicator.finish(&result),
                                _ => indicator.fail(&result),
                            }
                            return;
                        }
                    }
                });
            match thread {
                Ok(thread) => progress.worker = Some((sender, thread)),
                Err(_) => progress.message = Some(message),
            }
        } else if mode == STATIC {
            progress.message = Some(message);
        }
        if let Some(message) = &progress.message {
            eprintln!("{message}");
        }
        progress
    }

    pub fn advance(&self, bytes: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn finish(mut self) {
        self.end(Outcome::Complete);
    }

    pub fn fail(mut self) {
        self.end(Outcome::Failed);
    }

    pub(crate) fn cancelled(mut self) {
        self.end(Outcome::Interrupted);
    }

    fn end(&mut self, outcome: Outcome) {
        if let Some((sender, worker)) = self.worker.take() {
            let _ = sender.send(outcome);
            let _ = worker.join();
        } else if let Some(message) = self.message.take() {
            eprintln!(
                "{}",
                result_label(
                    self.language,
                    &message,
                    &outcome,
                    self.transfer,
                    self.bytes.load(Ordering::Relaxed)
                )
            );
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.end(Outcome::Interrupted);
    }
}

fn result_label(
    locale: Locale,
    message: &str,
    outcome: &Outcome,
    transfer: bool,
    bytes: u64,
) -> String {
    let result = match outcome {
        Outcome::Complete => translate(locale, "complete", "完成"),
        Outcome::Failed => translate(locale, "failed", "失败"),
        Outcome::Interrupted => translate(locale, "interrupted", "中断"),
    };
    if transfer {
        format!("{message} · {bytes} B · {result}")
    } else {
        format!("{message} · {result}")
    }
}
