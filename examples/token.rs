//! Send one notification using a provider key. Run with `--help` for settings.

use std::{env, fs};

use apns_new::{Alert, Client, Environment, Error, Notification, Payload, TokenAuth};
use serde_json::{Map, Value};

const USAGE: &str = "cargo run --example token -- [--title TEXT] [--body TEXT] [--data JSON]
    cargo run --example token -- --background [--data JSON]
Set APNS_TEAM_ID, APNS_KEY_ID, APNS_DEVICE_TOKEN and APNS_TOPIC.
Supply one of APNS_KEY_PATH or APNS_PRIVATE_KEY.
APNS_ENVIRONMENT defaults to sandbox. Use production for TestFlight or App Store devices.
This sends one real push. Use only test data in command-line arguments.";

fn payload(args: &[String]) -> Result<Payload, &'static str> {
    let (mut title, mut body, mut data) = (None, None, None);
    let mut background = false;
    let mut args = args.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        let mut value = || args.next().filter(|v| !v.starts_with("--")).ok_or(USAGE);
        match flag {
            "--background" if !background => background = true,
            "--title" if title.is_none() => title = Some(value()?),
            "--body" if body.is_none() => body = Some(value()?),
            "--data" if data.is_none() => data = Some(value()?),
            _ => return Err(USAGE),
        }
    }

    let mut push = match (background, title, body) {
        (true, None, None) => Payload::background(),
        (true, _, _) => return Err("background pushes cannot include --title or --body"),
        (false, None, None) => Payload::alert("Build complete", "Ready to test."),
        (false, Some(title), None) => Payload::from_alert(Alert::new().title(title)),
        (false, None, Some(body)) => Payload::body(body),
        (false, Some(title), Some(body)) => Payload::alert(title, body),
    };
    if let Some(json) = data {
        let fields: Map<String, Value> =
            serde_json::from_str(json).map_err(|_| "--data requires a JSON object")?;
        for (key, value) in fields {
            push = push
                .custom(key, value)
                .map_err(|_| "aps and mdm are reserved")?;
        }
    }
    Ok(push)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| "expected UTF-8 arguments"))
        .collect::<Result<Vec<_>, _>>()?;
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let push = payload(&args)?;
    let environment = match env::var("APNS_ENVIRONMENT") {
        Ok(value) => value.parse::<Environment>()?,
        Err(env::VarError::NotPresent) => Environment::Sandbox,
        Err(_) => return Err("expected a UTF-8 APNS_ENVIRONMENT".into()),
    };
    let required = |name| env::var(name).map_err(|_| format!("set {name}"));
    let notification = Notification::new(
        required("APNS_DEVICE_TOKEN")?,
        required("APNS_TOPIC")?,
        push,
    );
    let key = match (
        env::var_os("APNS_KEY_PATH"),
        env::var_os("APNS_PRIVATE_KEY"),
    ) {
        (Some(path), None) => fs::read(path).map_err(|_| "cannot read APNS_KEY_PATH")?,
        (None, Some(pem)) => pem
            .into_string()
            .map_err(|_| "invalid PEM text")?
            .replace("\\n", "\n")
            .into_bytes(),
        _ => return Err("set exactly one of APNS_KEY_PATH or APNS_PRIVATE_KEY".into()),
    };
    let auth = TokenAuth::new(&required("APNS_TEAM_ID")?, &required("APNS_KEY_ID")?, &key)?;
    let client = Client::token(environment, auth)?;
    let response = match client.send(notification).await {
        Ok(r) | Err(Error::Rejected(r)) => r,
        Err(Error::Transport(_) | Error::Timeout) => {
            return Err("connection failed or timed out, delivery is uncertain".into());
        }
        Err(error) => return Err(error.to_string().into()),
    };
    println!("{environment:?} {response}");
    if let Some(id) = &response.apns_id {
        println!("apns-id = {id}");
    }
    if let Some(id) = &response.apns_unique_id {
        println!("apns-unique-id = {id}");
    }
    if response.is_success() {
        return Ok(());
    }
    if let Some(explanation) = response.reason.as_ref().and_then(|r| r.description()) {
        eprintln!("{explanation}");
    }
    if let Some(delay) = response.retry_after {
        eprintln!("Retry-After = {} seconds", delay.as_secs());
    }
    if response.is_invalid_token() {
        return Err("check the device registration, topic and environment".into());
    }
    Err("APNs rejected this notification".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn supports_alerts_and_background_data() {
        assert_eq!(
            payload(&[]).unwrap(),
            Payload::alert("Build complete", "Ready to test.")
        );
        let args = ["--body", "Hello"].map(String::from);
        assert_eq!(payload(&args).unwrap(), Payload::body("Hello"));
        let args = ["--title", "News"].map(String::from);
        assert_eq!(
            payload(&args).unwrap().into_json(),
            json!({"aps":{"alert":{"title":"News"}}})
        );
        let args = ["--title", "Hi", "--body", "世界"].map(String::from);
        assert_eq!(payload(&args).unwrap(), Payload::alert("Hi", "世界"));
        let args = ["--background", "--data", r#"{"sync":{"id":42}}"#].map(String::from);
        assert_eq!(
            payload(&args).unwrap().into_json(),
            json!({"aps":{"content-available":1},"sync":{"id":42}})
        );
    }

    #[test]
    fn invalid_flags_and_reserved_keys_do_not_send() {
        for args in [
            &["--background", "--body", "oops"][..],
            &["--body", "--background"],
            &["--data", "[]"],
            &["--data", r#"{"aps":{}}"#],
            &["--data", r#"{"mdm":"secret"}"#],
            &["--background", "--background"],
            &["--unknown"],
        ] {
            assert!(payload(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>()).is_err());
        }
    }
}
