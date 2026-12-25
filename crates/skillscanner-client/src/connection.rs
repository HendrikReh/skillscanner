//! One line of JSON for each message, between two programs of the same user.

use std::{
    io::{self, BufRead as _, BufReader, Read as _, Write as _},
    os::unix::net::UnixStream,
};

use nix::unistd::{Uid, geteuid};
use serde::{Serialize, de::DeserializeOwned};

pub struct Connection {
    stream: BufReader<UnixStream>,
}

impl Connection {
    /// # Errors
    /// If the program at the other end belongs to another user.
    pub fn new(stream: UnixStream) -> io::Result<Self> {
        if peer(&stream)? != geteuid() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the other program belongs to another user"));
        }
        Ok(Self { stream: BufReader::new(stream) })
    }

    pub fn send(&mut self, message: &impl Serialize) -> io::Result<()> {
        // JSON escapes line breaks, so there is exactly one.
        let mut line = serde_json::to_vec(message)?;
        line.push(b'\n');
        self.stream.get_mut().write_all(&line)
    }

    /// `None`: the other program closed the connection.
    ///
    /// # Errors
    /// [`io::ErrorKind::InvalidData`] if the message is not understood, or longer than `limit`.
    pub fn receive<T: DeserializeOwned>(&mut self, limit: u64) -> io::Result<Option<T>> {
        let mut line = Vec::new();
        self.stream.by_ref().take(limit).read_until(b'\n', &mut line)?;
        match line.pop() {
            None => Ok(None),
            // Not `?`, which would turn an empty line into the end of the connection.
            Some(b'\n') => match serde_json::from_slice(&line) {
                Ok(message) => Ok(Some(message)),
                Err(error) => Err(io::Error::new(io::ErrorKind::InvalidData, error)),
            },
            Some(_) if line.len() as u64 + 1 == limit => {
                Err(io::Error::new(io::ErrorKind::InvalidData, "the message is too long"))
            }
            // It stopped in the middle of a message.
            Some(_) => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

#[cfg(target_vendor = "apple")]
fn peer(stream: &UnixStream) -> io::Result<Uid> {
    Ok(nix::unistd::getpeereid(stream)?.0)
}

#[cfg(target_os = "linux")]
fn peer(stream: &UnixStream) -> io::Result<Uid> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    Ok(Uid::from_raw(getsockopt(stream, PeerCredentials)?.uid()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut a, mut b) = (Connection::new(a).unwrap(), Connection::new(b).unwrap());
        a.send(&"one\ntwo").unwrap();
        a.send(&3).unwrap();
        assert_eq!(b.receive::<String>(100).unwrap().unwrap(), "one\ntwo");
        assert_eq!(b.receive::<String>(100).unwrap_err().kind(), io::ErrorKind::InvalidData);
        a.stream.get_mut().write_all(b"\n").unwrap();
        assert_eq!(b.receive::<String>(100).unwrap_err().kind(), io::ErrorKind::InvalidData);
        a.send(&"x".repeat(100)).unwrap();
        assert_eq!(b.receive::<String>(100).unwrap_err().to_string(), "the message is too long");
        drop(a);
        // The rest of the message that was too long.
        assert!(b.receive::<String>(100).is_err());
        assert_eq!(b.receive::<String>(100).unwrap(), None);
    }

    #[test]
    fn half_a_message() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let mut b = Connection::new(b).unwrap();
        a.write_all(b"[1,").unwrap();
        drop(a);
        assert_eq!(b.receive::<Vec<u8>>(100).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }
}
