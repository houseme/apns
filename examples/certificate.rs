//! Use an Apple PKCS#12 archive or separate PEM files to send a sandbox notification.

use std::{env, fs};

use apns_new::{Client, Environment, Identity, Notification, Payload};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let identity = match env::var_os("APNS_P12_PATH") {
        #[cfg(not(feature = "pkcs12"))]
        Some(_) => return Err("enable --features pkcs12 to load an archive".into()),
        #[cfg(feature = "pkcs12")]
        Some(path) => Identity::from_pkcs12(&fs::read(path)?, &env::var("APNS_P12_PASSWORD")?)?,
        None => Identity::from_pem(
            &fs::read(env::var("APNS_CERT_PATH")?)?,
            &fs::read(env::var("APNS_KEY_PATH")?)?,
        )?,
    };
    let client = Client::certificate(Environment::Sandbox, identity)?;
    let token = env::var("APNS_DEVICE_TOKEN")?;
    let body = Payload::body("Hello from the certificate example");
    let notification = match env::var("APNS_TOPIC") {
        Ok(topic) => Notification::new(token, topic, body),
        Err(env::VarError::NotPresent) => Notification::for_certificate(token, body),
        Err(error) => return Err(error.into()),
    };
    let response = client.send(notification).await?;
    println!("APNs ID = {:?}", response.apns_id);
    Ok(())
}
