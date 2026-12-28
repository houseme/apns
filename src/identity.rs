use std::fmt;

#[cfg(feature = "pkcs12")]
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

use crate::Error;

/// A client certificate chain (leaf first) with its private key for mutual TLS.
///
/// Load credentials only from trusted configuration. The TLS builder checks that
/// the key matches the leaf certificate when constructing the client.
pub struct Identity {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("certificates", &self.chain.len())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Read a certificate chain and an unencrypted PKCS#8, PKCS#1, or SEC1 PEM key.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, Error> {
        let chain = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::Invalid("invalid PEM certificate chain"))?;
        if chain.is_empty() {
            return Err(Error::Invalid("missing PEM certificate"));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|_| Error::Invalid("missing or invalid PEM private key"))?;
        Ok(Self { chain, key })
    }

    /// Read a password-protected PKCS#12 archive containing one private identity.
    ///
    /// Multiple identities are rejected to avoid silently choosing the wrong topic.
    #[cfg(feature = "pkcs12")]
    pub fn from_pkcs12(pfx: &[u8], password: &str) -> Result<Self, Error> {
        let store = KeyStore::from_pkcs12(pfx, password, Pkcs12ImportPolicy::Strict)
            .map_err(|_| Error::Invalid("invalid PKCS#12 archive or password"))?;
        let mut entries = store.entries().filter_map(|(_, entry)| match entry {
            KeyStoreEntry::PrivateKeyChain(key) => Some(key),
            _ => None,
        });
        let identity = entries
            .next()
            .ok_or(Error::Invalid("missing PKCS#12 identity"))?;
        if entries.next().is_some() {
            return Err(Error::Invalid("multiple PKCS#12 identities"));
        }
        let chain = identity
            .certs()
            .iter()
            .map(|cert| CertificateDer::from(cert.as_der().to_vec()))
            .collect();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key().as_der().to_vec()).into();
        Ok(Self { chain, key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Client, Environment};
    #[cfg(feature = "pkcs12")]
    use p12_keystore::{Certificate, PrivateKey, PrivateKeyChain};

    #[cfg(feature = "pkcs12")]
    #[test]
    fn pfx_password_and_matching_certificate() {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = pair.signing_key.serialize_der();
        let cert = Certificate::from_der(pair.cert.der()).unwrap();
        let mut store = KeyStore::new();
        store.add_entry(
            "client",
            KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(
                "client-id",
                PrivateKey::from_der(&key).unwrap(),
                [cert],
            )),
        );
        let archive = store.writer("password").write().unwrap();
        let id = Identity::from_pkcs12(&archive, "password").unwrap();
        assert_eq!(id.chain, [pair.cert.der().clone()]);
        Client::certificate(Environment::Sandbox, id).unwrap();
        assert!(Identity::from_pkcs12(&archive, "wrong").is_err());
        assert!(Identity::from_pkcs12(b"garbage", "password").is_err());
    }

    #[cfg(feature = "pkcs12")]
    #[test]
    fn rejects_archives_with_zero_or_multiple_signing_identities() {
        let mut store = KeyStore::new();
        let empty = store.writer("").write().unwrap();
        assert!(matches!(
            Identity::from_pkcs12(&empty, ""),
            Err(Error::Invalid("missing PKCS#12 identity"))
        ));
        for name in ["one", "two"] {
            let pair = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
            let key = PrivateKey::from_der(&pair.signing_key.serialize_der()).unwrap();
            let cert = Certificate::from_der(pair.cert.der()).unwrap();
            store.add_entry(
                name,
                KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(name, key, [cert])),
            );
        }
        let archive = store.writer("password").write().unwrap();
        assert!(matches!(
            Identity::from_pkcs12(&archive, "password"),
            Err(Error::Invalid("multiple PKCS#12 identities"))
        ));
    }

    #[test]
    fn rejects_missing_or_mismatched_credentials() {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["other".into()]).unwrap();
        let cert = pair.cert.pem();
        let key = other.signing_key.serialize_pem();
        assert!(Identity::from_pem(&[], key.as_bytes()).is_err());
        assert!(Identity::from_pem(cert.as_bytes(), &[]).is_err());
        let id = Identity::from_pem(cert.as_bytes(), key.as_bytes()).unwrap();
        assert!(Client::certificate(Environment::Production, id).is_err());
    }
}
