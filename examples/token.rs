//! Send a single alert to a sandbox device with a provider key.
use apns_new::{Client, Environment, Notification, Payload, TokenAuth};
use std::{env::var, fs};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = fs::read(var("APNS_KEY_PATH")?)?;
    let auth = TokenAuth::new(&var("APNS_TEAM_ID")?, &var("APNS_KEY_ID")?, &key)?;
    let client = Client::token(Environment::Sandbox, auth)?;
    let notification = Notification::new(
        var("APNS_DEVICE_TOKEN")?,
        var("APNS_TOPIC")?,
        Payload::alert("Build complete", "Ready to test."),
    );
    let response = client.send(notification).await?;
    println!("APNs ID = {:?}", response.apns_id);
    Ok(())
}
