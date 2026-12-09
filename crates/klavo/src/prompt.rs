//! The only way an operation asks the person anything.

use crate::Error;
use crate::key::FoundKey;
use std::collections::VecDeque;
use zeroize::Zeroizing;

/// Asks the person questions. Without a terminal there is nobody to ask, and
/// every question becomes an error naming the flag that answers it.
pub trait Prompt {
    /// Whether questions can be asked at all.
    fn interactive(&self) -> bool;
    /// Which of `keys` is yours; the index into `keys`.
    fn pick_key(&mut self, keys: &[FoundKey]) -> Result<usize, Error>;
    /// A yes/no question.
    fn confirm(&mut self, question: &str) -> Result<bool, Error>;
    /// A value typed without echo.
    fn secret(&mut self, label: &str) -> Result<Zeroizing<String>, Error>;
}

fn needs(flag: &str) -> Error {
    Error::NeedsFlag { flag: flag.into() }
}

/// No terminal: nothing can be asked.
pub struct NoPrompt;

impl Prompt for NoPrompt {
    fn interactive(&self) -> bool {
        false
    }
    fn pick_key(&mut self, _: &[FoundKey]) -> Result<usize, Error> {
        Err(needs("--key"))
    }
    fn confirm(&mut self, _: &str) -> Result<bool, Error> {
        Err(needs("--yes"))
    }
    fn secret(&mut self, _: &str) -> Result<Zeroizing<String>, Error> {
        Err(Error::NeedsValue)
    }
}

/// One prepared answer.
pub enum Answer {
    Pick(usize),
    Yes,
    No,
    Secret(String),
}

/// Answers from a list, in order. For tests and for front ends that already
/// asked. A missing or mismatched answer is an error naming the flag.
pub struct Scripted {
    pub answers: VecDeque<Answer>,
}

impl Prompt for Scripted {
    fn interactive(&self) -> bool {
        true
    }
    fn pick_key(&mut self, keys: &[FoundKey]) -> Result<usize, Error> {
        match self.answers.pop_front() {
            Some(Answer::Pick(i)) if i < keys.len() => Ok(i),
            _ => Err(needs("--key")),
        }
    }
    fn confirm(&mut self, _: &str) -> Result<bool, Error> {
        match self.answers.pop_front() {
            Some(Answer::Yes) => Ok(true),
            Some(Answer::No) => Ok(false),
            _ => Err(needs("--yes")),
        }
    }
    fn secret(&mut self, _: &str) -> Result<Zeroizing<String>, Error> {
        match self.answers.pop_front() {
            Some(Answer::Secret(s)) => Ok(Zeroizing::new(s)),
            _ => Err(Error::NeedsValue),
        }
    }
}
