use anyhow::{bail, ensure, Context, Result};
use ciborium::Value;
use ml_dsa::{KeyInit, MlDsa65, MlDsa87, Verifier};
use spki::{DecodePublicKey, EncodePublicKey};
use std::collections::BTreeMap;

const ML_DSA_87: i32 = -50;
const ML_DSA_65: i32 = -49;
const ES384: i32 = -35;
pub(crate) const ES256: i32 = -7;

/// Extracts the public key from WebAuthn attested credential data starting at the AAGUID.
///
/// Checks that the embedded credential ID matches `id` and that the COSE key
/// matches a supported algorithm. Returns the COSE algorithm ID and the public
/// key encoded as DER SubjectPublicKeyInfo for storage.
pub(crate) fn registered_key(data: &[u8], id: &[u8]) -> Result<(i32, Box<[u8]>)> {
    // AAGUID (16 bytes), big-endian credential ID length, ID, then COSE_Key.
    let length = u16::from_be_bytes(
        data.get(16..18)
            .context("Missing credential length")?
            .try_into()?,
    ) as usize;
    ensure!(
        length > 0 && data.get(18..18 + length) == Some(id),
        "Credential ID mismatch"
    );
    let cose: Value = ciborium::from_reader(&data[18 + length..])?;
    let mut fields = BTreeMap::new();
    for (label, value) in cose.as_map().context("Expected COSE key map")? {
        let label = i32::try_from(label.as_integer().context("Invalid COSE label")?)?;
        ensure!(
            fields.insert(label, value).is_none(),
            "Duplicate COSE key label"
        );
    }
    let integer = |label: i32| -> Result<i32> {
        Ok(fields
            .get(&label)
            .and_then(|v| v.as_integer())
            .context("Expected COSE integer")?
            .try_into()?)
    };
    let bytes = |label: i32| {
        fields
            .get(&label)
            .and_then(|v| v.as_bytes())
            .context("Expected COSE bytes")
    };
    let algorithm = integer(3)?;
    let der = match (integer(1)?, algorithm) {
        (7, ML_DSA_87 | ML_DSA_65) => {
            ensure!(!fields.contains_key(&-2), "Unexpected AKP private key");
            let raw = bytes(-1)?;
            if algorithm == ML_DSA_87 {
                ml_dsa::VerifyingKey::<MlDsa87>::new_from_slice(raw)?.to_public_key_der()?
            } else {
                ml_dsa::VerifyingKey::<MlDsa65>::new_from_slice(raw)?.to_public_key_der()?
            }
        }
        (2, ES384 | ES256) => {
            ensure!(!fields.contains_key(&-4), "Unexpected EC private key");
            let (curve, size) = if algorithm == ES384 { (2, 48) } else { (1, 32) };
            let (x, y) = (bytes(-2)?, bytes(-3)?);
            ensure!(
                integer(-1)? == curve && x.len() == size && y.len() == size,
                "Invalid EC key"
            );
            let point = [&[4u8][..], x, y].concat();
            if algorithm == ES384 {
                p384::PublicKey::from_sec1_bytes(&point)?.to_public_key_der()?
            } else {
                p256::PublicKey::from_sec1_bytes(&point)?.to_public_key_der()?
            }
        }
        _ => bail!("Unsupported passkey algorithm or key type"),
    };
    Ok((algorithm, der.as_bytes().into()))
}

/// Verifies a WebAuthn assertion signature using the algorithm ID and DER public
/// key returned by [`registered_key`]. The signed message is the authenticator
/// data followed by the SHA-256 hash of the client data JSON.
pub(crate) fn verify(algorithm: i32, der: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    match algorithm {
        ML_DSA_87 => ml_dsa::VerifyingKey::<MlDsa87>::from_public_key_der(der)?
            .verify(message, &ml_dsa::Signature::try_from(signature)?)?,
        ML_DSA_65 => ml_dsa::VerifyingKey::<MlDsa65>::from_public_key_der(der)?
            .verify(message, &ml_dsa::Signature::try_from(signature)?)?,
        ES384 => p384::ecdsa::VerifyingKey::from_public_key_der(der)?
            .verify(message, &p384::ecdsa::Signature::from_der(signature)?)?,
        ES256 => p256::ecdsa::VerifyingKey::from_public_key_der(der)?
            .verify(message, &p256::ecdsa::Signature::from_der(signature)?)?,
        _ => bail!("Unsupported passkey algorithm"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::cbor;
    use ml_dsa::{Keypair, Signer};

    const MESSAGE: &[u8] = b"authenticator data and client data hash";

    fn attested(cose: Value) -> Vec<u8> {
        let mut data = vec![0; 16];
        data.extend_from_slice(b"\x00\x02id");
        ciborium::into_writer(&cose, &mut data).unwrap();
        data
    }

    fn round_trip(cose: Value, expected: i32, signature: &[u8]) -> Result<()> {
        let data = attested(cose);
        assert!(registered_key(&data, b"no").is_err());
        let (algorithm, key) = registered_key(&data, b"id")?;
        assert_eq!(algorithm, expected);
        verify(algorithm, &key, MESSAGE, signature)?;
        assert!(verify(algorithm, &key, b"changed", signature).is_err());
        assert!(verify(algorithm, &key, MESSAGE, &signature[1..]).is_err());
        assert!(verify(ES256, &key, MESSAGE, signature).is_err());
        Ok(())
    }

    #[test]
    fn ml_dsa_passkeys() -> Result<()> {
        let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&[1; 32].into());
        let raw = Value::Bytes(key.verifying_key().encode().to_vec());
        round_trip(
            cbor!({1 => 7, 3 => -50, -1 => raw})?,
            ML_DSA_87,
            &key.sign(MESSAGE).encode(),
        )?;

        let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[2; 32].into());
        let raw = Value::Bytes(key.verifying_key().encode().to_vec());
        round_trip(
            cbor!({1 => 7, 3 => -49, -1 => raw})?,
            ML_DSA_65,
            &key.sign(MESSAGE).encode(),
        )
    }

    #[test]
    fn es384_passkey() -> Result<()> {
        let key = p384::ecdsa::SigningKey::from_slice(&[1; 48])?;
        let point = key.verifying_key().to_sec1_point(false);
        let x = Value::Bytes(point.x().unwrap().to_vec());
        let y = Value::Bytes(point.y().unwrap().to_vec());
        let signature: p384::ecdsa::Signature = key.sign(MESSAGE);
        round_trip(
            cbor!({1 => 2, 3 => -35, -1 => 2, -2 => x, -3 => y})?,
            ES384,
            signature.to_der().as_bytes(),
        )
    }

    #[test]
    fn rejects_invalid_cose_keys() -> Result<()> {
        let short = Value::Bytes(vec![0; 32]);
        for cose in [
            cbor!({1 => 7, 3 => -50, -1 => short})?,
            cbor!({1 => 7, 3 => -48})?,
            cbor!({1 => 2, 3 => -49})?,
            cbor!({1 => 2, 3 => -7, 3 => -35})?,
        ] {
            assert!(registered_key(&attested(cose), b"id").is_err());
        }
        Ok(())
    }
}
