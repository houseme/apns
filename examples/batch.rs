//! Exercise a batch and per-device retry decisions locally without sending real notifications.

use std::num::NonZeroUsize;

use apns_new::{Client, Environment, Error, Notification, Payload};
use bytes::Bytes;
use futures_util::StreamExt;
use http::Response;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::mock(Environment::Sandbox, |request| match request.uri().path() {
        "/3/device/02" => Response::builder()
            .status(410)
            .body(Bytes::from_static(
                br#"{"reason":"Unregistered","timestamp":2000}"#,
            ))
            .unwrap(),
        "/3/device/03" => Response::builder()
            .status(429)
            .header("retry-after", "60")
            .body(Bytes::from_static(br#"{"reason":"TooManyRequests"}"#))
            .unwrap(),
        _ => Response::new(Bytes::new()),
    });
    let registrations = [("01", 1000), ("02", 1500), ("03", 2000)];
    let update = Payload::background()
        .custom("sync", "inbox")?
        .into_shared()?;
    let pushes = registrations.iter().map(|(token, _)| {
        Notification::new(*token, "com.example.app", update.clone()).collapse_id("inbox")
    });
    let mut results = client.send_stream(pushes, NonZeroUsize::new(2).unwrap());
    let mut first_failure = None;
    while let Some((index, result)) = results.next().await {
        let (_, registered) = registrations[index];
        match result {
            Ok(_) => println!("Registration {index} accepted"),
            Err(Error::Rejected(r)) if r.should_disable(registered) => {
                println!("Recheck registration {index} before disabling")
            }
            Err(Error::Rejected(r)) if let Some(delay) = r.retry_delay(0, None) => {
                println!("Schedule registration {index} again in {delay:?}");
            }
            Err(error) => {
                // Finish the other devices even if one registration fails permanently.
                first_failure.get_or_insert(error);
            }
        }
    }
    first_failure.map_or(Ok(()), |error| Err(error.into()))
}
