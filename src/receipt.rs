use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

use crate::inspect;

pub const RECEIPT_SCHEMA_VERSION: &str = "runo.receipt.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub schema_version: String,
    pub payload: ReceiptPayload,
    pub signature: Option<ReceiptSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiptPayload {
    pub created_at: DateTime<Utc>,
    pub runoscope_version: String,
    pub trace_path: String,
    pub trace_schema_version: Option<String>,
    pub run_id: Option<String>,
    pub trace_mode: Option<String>,
    pub agent: String,
    pub capture_mode: String,
    pub command: Vec<String>,
    pub event_count: usize,
    pub risk_count: usize,
    pub high_risk_count: usize,
    pub critical_risk_count: usize,
    pub exit_code: Option<i64>,
    pub timed_out: bool,
    pub final_event_hash: Option<String>,
    pub trace_file_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiptSignature {
    pub algorithm: String,
    pub public_key: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub trace: PathBuf,
    pub output: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub trace: PathBuf,
    pub receipt: PathBuf,
    pub public_key: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct KeygenOptions {
    pub private_key: PathBuf,
    pub public_key: PathBuf,
    pub force: bool,
}

pub fn create(options: CreateOptions) -> Result<PathBuf> {
    let summary = inspect::summarize_trace(&options.trace)?;
    let payload = ReceiptPayload {
        created_at: Utc::now(),
        runoscope_version: env!("CARGO_PKG_VERSION").to_string(),
        trace_path: options.trace.display().to_string(),
        trace_schema_version: summary.schema_version,
        run_id: summary.run_id,
        trace_mode: summary.mode,
        agent: summary.agent.display_name,
        capture_mode: format!("{:?}", summary.capture.mode),
        command: summary.command,
        event_count: summary.event_count,
        risk_count: summary.risk_count,
        high_risk_count: summary.high_risk_count,
        critical_risk_count: summary.critical_risk_count,
        exit_code: summary.exit_code,
        timed_out: summary.timed_out,
        final_event_hash: summary.final_event_hash,
        trace_file_sha256: summary.trace_file_sha256,
    };
    let signature = match options.private_key {
        Some(path) => {
            let signing_key = read_signing_key(&path)?;
            let bytes = canonical_payload_bytes(&payload)?;
            let signature = signing_key.sign(&bytes);
            Some(ReceiptSignature {
                algorithm: "ed25519".to_string(),
                public_key: hex::encode(signing_key.verifying_key().as_bytes()),
                signature: hex::encode(signature.to_bytes()),
            })
        }
        None => None,
    };
    let receipt = Receipt {
        schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
        payload,
        signature,
    };
    let output = options
        .output
        .unwrap_or_else(|| default_receipt_path(&options.trace));
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(&output, serde_json::to_string_pretty(&receipt)?)
        .with_context(|| format!("failed to write receipt {}", output.display()))?;
    println!("receipt: {}", output.display());
    if receipt.signature.is_some() {
        println!("signature: ed25519");
    }
    Ok(output)
}

pub fn verify(options: VerifyOptions) -> Result<()> {
    let receipt = read_receipt(&options.receipt)?;
    if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
        anyhow::bail!(
            "unsupported receipt schema {}; expected {}",
            receipt.schema_version,
            RECEIPT_SCHEMA_VERSION
        );
    }
    let summary = inspect::summarize_trace(&options.trace)?;
    compare_receipt_to_summary(&receipt.payload, &options.trace, &summary)?;

    if let Some(signature) = &receipt.signature {
        if signature.algorithm != "ed25519" {
            anyhow::bail!("unsupported signature algorithm {}", signature.algorithm);
        }
        let verifying_key = match options.public_key {
            Some(path) => read_verifying_key(&path)?,
            None => verifying_key_from_hex(&signature.public_key)?,
        };
        let embedded_key = verifying_key_from_hex(&signature.public_key)?;
        if verifying_key.as_bytes() != embedded_key.as_bytes() {
            anyhow::bail!("provided public key does not match receipt public key");
        }
        let signature = signature_from_hex(&signature.signature)?;
        verifying_key
            .verify(&canonical_payload_bytes(&receipt.payload)?, &signature)
            .context("receipt signature verification failed")?;
        println!("receipt: valid");
        println!("signature: valid ed25519");
    } else if options.public_key.is_some() {
        anyhow::bail!("public key was provided, but receipt is unsigned");
    } else {
        println!("receipt: valid");
        println!("signature: unsigned");
    }
    println!(
        "receipt hash: {}",
        receipt
            .payload
            .final_event_hash
            .as_deref()
            .unwrap_or("missing-final-event")
    );
    println!("file sha256: {}", receipt.payload.trace_file_sha256);
    Ok(())
}

pub fn keygen(options: KeygenOptions) -> Result<()> {
    if !options.force {
        if options.private_key.exists() {
            anyhow::bail!(
                "{} already exists; pass --force to overwrite",
                options.private_key.display()
            );
        }
        if options.public_key.exists() {
            anyhow::bail!(
                "{} already exists; pass --force to overwrite",
                options.public_key.display()
            );
        }
    }
    let signing_key = SigningKey::generate(&mut OsRng);
    write_key_file(&options.private_key, &hex::encode(signing_key.to_bytes()))?;
    write_key_file(
        &options.public_key,
        &hex::encode(signing_key.verifying_key().as_bytes()),
    )?;
    println!("private key: {}", options.private_key.display());
    println!("public key: {}", options.public_key.display());
    Ok(())
}

fn compare_receipt_to_summary(
    payload: &ReceiptPayload,
    _trace_path: &Path,
    summary: &inspect::TraceSummary,
) -> Result<()> {
    let expected = ReceiptPayload {
        created_at: payload.created_at,
        runoscope_version: payload.runoscope_version.clone(),
        trace_path: payload.trace_path.clone(),
        trace_schema_version: summary.schema_version.clone(),
        run_id: summary.run_id.clone(),
        trace_mode: summary.mode.clone(),
        agent: summary.agent.display_name.clone(),
        capture_mode: format!("{:?}", summary.capture.mode),
        command: summary.command.clone(),
        event_count: summary.event_count,
        risk_count: summary.risk_count,
        high_risk_count: summary.high_risk_count,
        critical_risk_count: summary.critical_risk_count,
        exit_code: summary.exit_code,
        timed_out: summary.timed_out,
        final_event_hash: summary.final_event_hash.clone(),
        trace_file_sha256: summary.trace_file_sha256.clone(),
    };

    let mut mismatches = Vec::new();
    if payload.trace_schema_version != expected.trace_schema_version {
        mismatches.push("trace schema version mismatch".to_string());
    }
    if payload.run_id != expected.run_id {
        mismatches.push("run id mismatch".to_string());
    }
    if payload.trace_mode != expected.trace_mode {
        mismatches.push("trace mode mismatch".to_string());
    }
    if payload.agent != expected.agent {
        mismatches.push("agent mismatch".to_string());
    }
    if payload.capture_mode != expected.capture_mode {
        mismatches.push("capture mode mismatch".to_string());
    }
    if payload.command != expected.command {
        mismatches.push("command mismatch".to_string());
    }
    if payload.event_count != expected.event_count {
        mismatches.push("event count mismatch".to_string());
    }
    if payload.risk_count != expected.risk_count {
        mismatches.push("risk count mismatch".to_string());
    }
    if payload.high_risk_count != expected.high_risk_count {
        mismatches.push("high-risk count mismatch".to_string());
    }
    if payload.critical_risk_count != expected.critical_risk_count {
        mismatches.push("critical-risk count mismatch".to_string());
    }
    if payload.exit_code != expected.exit_code {
        mismatches.push("exit code mismatch".to_string());
    }
    if payload.timed_out != expected.timed_out {
        mismatches.push("timeout mismatch".to_string());
    }
    if payload.final_event_hash != expected.final_event_hash {
        mismatches.push("final event hash mismatch".to_string());
    }
    if payload.trace_file_sha256 != expected.trace_file_sha256 {
        mismatches.push("trace file sha256 mismatch".to_string());
    }

    if mismatches.is_empty() {
        Ok(())
    } else {
        for mismatch in &mismatches {
            eprintln!("receipt: {mismatch}");
        }
        anyhow::bail!("receipt does not match trace")
    }
}

fn read_receipt(path: &Path) -> Result<Receipt> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read receipt {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("failed to parse receipt {}", path.display()))
}

fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read private key {}", path.display()))?;
    let bytes = decode_hex_array::<32>(&text, "private key")?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn read_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read public key {}", path.display()))?;
    verifying_key_from_hex(text.trim())
}

fn verifying_key_from_hex(value: &str) -> Result<VerifyingKey> {
    let bytes = decode_hex_array::<32>(value, "public key")?;
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key")
}

fn signature_from_hex(value: &str) -> Result<Signature> {
    let bytes = decode_hex_array::<64>(value, "signature")?;
    Ok(Signature::from_bytes(&bytes))
}

fn decode_hex_array<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(value.trim()).with_context(|| format!("invalid hex {label}"))?;
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| anyhow::anyhow!("{label} must be {N} bytes, got {}", bytes.len()))
}

fn canonical_payload_bytes(payload: &ReceiptPayload) -> Result<Vec<u8>> {
    serde_json::to_vec(payload).context("failed to serialize receipt payload")
}

fn default_receipt_path(trace: &Path) -> PathBuf {
    let mut path = trace.to_path_buf();
    path.set_extension("receipt.json");
    path
}

fn write_key_file(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(path, format!("{text}\n"))
        .with_context(|| format!("failed to write key {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent::AgentInfo,
        policy::Policy,
        trace::{CaptureInfo, SCHEMA_VERSION, TraceHeader, TraceMode, TraceWriter},
    };
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn creates_and_verifies_unsigned_receipt() {
        let dir = temp_run_dir();
        let trace = dir.join("sample.runo.jsonl");
        write_sample_trace(&trace);

        let receipt = create(CreateOptions {
            trace: trace.clone(),
            output: None,
            private_key: None,
        })
        .expect("receipt is created");

        assert_eq!(receipt, dir.join("sample.runo.receipt.json"));
        verify(VerifyOptions {
            trace,
            receipt,
            public_key: None,
        })
        .expect("unsigned receipt verifies");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn creates_and_verifies_signed_receipt() {
        let dir = temp_run_dir();
        let trace = dir.join("sample.runo.jsonl");
        let receipt = dir.join("sample.signed.receipt.json");
        let private_key = dir.join("keys").join("test.ed25519");
        let public_key = dir.join("keys").join("test.ed25519.pub");
        write_sample_trace(&trace);

        keygen(KeygenOptions {
            private_key: private_key.clone(),
            public_key: public_key.clone(),
            force: false,
        })
        .expect("keypair is generated");

        create(CreateOptions {
            trace: trace.clone(),
            output: Some(receipt.clone()),
            private_key: Some(private_key),
        })
        .expect("signed receipt is created");

        verify(VerifyOptions {
            trace,
            receipt,
            public_key: Some(public_key),
        })
        .expect("signed receipt verifies");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_wrong_public_key_for_signed_receipt() {
        let dir = temp_run_dir();
        let trace = dir.join("sample.runo.jsonl");
        let receipt = dir.join("sample.signed.receipt.json");
        let private_key = dir.join("keys").join("test.ed25519");
        let public_key = dir.join("keys").join("test.ed25519.pub");
        let wrong_private_key = dir.join("keys").join("wrong.ed25519");
        let wrong_public_key = dir.join("keys").join("wrong.ed25519.pub");
        write_sample_trace(&trace);

        keygen(KeygenOptions {
            private_key: private_key.clone(),
            public_key,
            force: false,
        })
        .expect("keypair is generated");
        keygen(KeygenOptions {
            private_key: wrong_private_key,
            public_key: wrong_public_key.clone(),
            force: false,
        })
        .expect("wrong keypair is generated");
        create(CreateOptions {
            trace: trace.clone(),
            output: Some(receipt.clone()),
            private_key: Some(private_key),
        })
        .expect("signed receipt is created");

        let err = verify(VerifyOptions {
            trace,
            receipt,
            public_key: Some(wrong_public_key),
        })
        .expect_err("wrong public key is rejected");

        assert!(err.to_string().contains("does not match"));
        let _ = std::fs::remove_dir_all(dir);
    }

    fn temp_run_dir() -> PathBuf {
        std::env::temp_dir().join(format!("runoscope-receipt-{}", Uuid::new_v4()))
    }

    fn write_sample_trace(path: &Path) {
        let run_id = Uuid::new_v4();
        let header = TraceHeader {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id,
            runoscope_version: "test".to_string(),
            mode: TraceMode::Record,
            started_at: Utc::now(),
            cwd: ".".to_string(),
            repo_root: None,
            command: vec!["echo".to_string(), "receipt".to_string()],
            agent: AgentInfo::default(),
            capture: CaptureInfo::default(),
            policy: Policy::default().snapshot(),
            host_os: "test".to_string(),
        };
        let mut writer = TraceWriter::create(path, header).expect("trace writer");
        writer
            .event("process.stdout", json!({ "line": "receipt" }), Vec::new())
            .expect("stdout event");
        writer
            .event(
                "process.exit",
                json!({ "code": 0, "timed_out": false }),
                Vec::new(),
            )
            .expect("exit event");
    }
}
