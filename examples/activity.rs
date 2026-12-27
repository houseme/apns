//! Preview a Live Activity start and broadcast update without credentials.

use apns_new::{Alert, Broadcast, Client, Environment, LiveActivity, Notification, StoragePolicy};
use bytes::Bytes;
use http::Response;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::mock(Environment::Sandbox, |request| {
        println!(
            "{} {}",
            request.method(),
            String::from_utf8_lossy(request.body())
        );
        if request.uri().path().ends_with("/channels") {
            Response::builder()
                .status(201)
                .header("apns-channel-id", "Z2FtZQ==")
                .body(Bytes::new())
                .unwrap()
        } else {
            Response::new(Bytes::new())
        }
    });
    let app = "com.example.sports";
    let channel = client.create_channel(app, StoragePolicy::None).await?;
    let start = LiveActivity::start(
        1_800_000_000,
        json!({"score": 0}),
        "GameAttributes",
        json!({"team": "Falcons"}),
        Alert::new().title("Kickoff").body("The game has started."),
    )?
    .input_push_channel(&channel)?;
    client.send(Notification::new("00ff", app, start)).await?;
    let update = LiveActivity::update(1_800_000_300, json!({"score": 1}))?;
    client
        .broadcast(Broadcast::new(app, channel, update))
        .await?;
    Ok(())
}
