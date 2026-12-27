//! Exercise a batch and per-device retry decisions locally without sending real notifications.

use std::num::NonZeroUsize;

use apns_new::{Client, Environment, Error, Notification, Payload};
use bytes::Bytes;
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
    let update = Payload::background().custom("sync", "inbox")?;
    let pushes = registrations.iter().map(|(token, _)| {
        Notification::new(*token, "com.example.app", update.clone()).collapse_id("inbox")
    });
    let results = client
        .send_batch(pushes, NonZeroUsize::new(2).unwrap())
        .await;
    for (index, (result, (_, registered))) in results.into_iter().zip(registrations).enumerate() {
        match result {
            Ok(_) => println!("Registration {index} accepted"),
            Err(Error::Rejected(r)) if r.should_disable(registered) => {
                println!("Recheck registration {index} before disabling")
            }
            Err(Error::Rejected(r)) if r.is_retryable() => {
                println!(
                    "Defer registration {index}, Retry-After = {:?}",
                    r.retry_after
                )
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
