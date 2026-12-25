//! Feed the real framed decoder from memory. No guest or VM is started.

use proptest::prelude::*;

use super::{Limited, Message};
use crate::parser_fuzz::check;

fn frame(value: &serde_json::Value) -> Vec<u8> {
    let data = serde_json::to_vec(value).unwrap();
    [&(data.len() as u32).to_be_bytes()[..], &data].concat()
}

#[test]
fn guest_frames() {
    let input = (".{0,80}", any::<u16>(), any::<u16>());
    check("proptest-regressions/guest.txt", input, |(text, port, cut)| {
        let ready = frame(&serde_json::json!({"event":"ready"}));
        let event = frame(&serde_json::json!({
            "event":"contacted", "name": &text, "port":port, "how":"tcp",
            "bytes":0, "start":"", "found":[]
        }));
        let end = frame(&serde_json::json!({"event":"finished"}));
        let stream = [&ready[..], &event, &end].concat();
        let mut reader = Limited { from: &stream[..], bytes: 0, events: 0 };
        prop_assert!(matches!(reader.next(), Ok(Some(Message::Ready))));
        let Some(Message::Contacted { name, port: decoded, .. }) = reader.next().unwrap() else {
            return Err(TestCaseError::fail("expected a contact"));
        };
        prop_assert_eq!(&name, &text);
        prop_assert_eq!(decoded, port);
        prop_assert!(matches!(reader.next(), Ok(Some(Message::Finished))));
        prop_assert!(reader.next().unwrap().is_none());
        prop_assert_eq!(reader.events, 3);
        prop_assert_eq!(reader.bytes, stream.len() - 3 * 4);

        // A valid frame is insufficient when the declared field type is wrong.
        let wrong = frame(&serde_json::json!({"event":"asked", "name":text, "found":port}));
        let mut reader = Limited { from: &wrong[..], bytes: 0, events: 0 };
        prop_assert!(reader.next().is_err());

        // A complete header followed by only part of the promised body.
        let short = 4 + usize::from(cut) % (event.len() - 4);
        let mut reader = Limited { from: &event[..short], bytes: 0, events: 0 };
        prop_assert!(reader.next().is_err());
        Ok(())
    });
}
