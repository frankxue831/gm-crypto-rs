//! TLCP (GB/T 38636-2020) cryptographic toolkit.
//!
//! The caller handles the handshake state machine, record framing, I/O
//! and endpoint identity checks. See `docs/tlcp-decomposition.md`.
//!
//! The `tlcp` feature provides [`key_schedule`] (GB/T 38636 §6.5) and
//! CBC protection in [`record`] (§6.3). Add `sm4-aead` for GCM records
//! and `x509` for structural certificate-pair verification in `chain` (§4).
//! ECDHE suites also use the no-confirmation exchange in `sm2::key_exchange`,
//! which requires `sm2-key-exchange`.
//!
//! # Enabling
//!
//! ```toml
//! [dependencies]
//! gmcrypto-core = { version = "1.21", features = ["tlcp"] }
//! getrandom = { version = "0.4", default-features = false, features = ["sys_rng"] }
//! ```
//!
//! # Example
//!
//! ```rust
//! # #[cfg(feature = "tlcp")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use getrandom::SysRng;
//! use gmcrypto_core::tlcp::{
//!     key_schedule::{
//!         FINISHED_VERIFY_DATA_LEN, MASTER_SECRET_LEN, TlcpRole,
//!         derive_key_block, derive_master_secret, finished_verify_data,
//!     },
//!     record::{
//!         CBC_KEY_BLOCK_LEN, RecordKeysCbc, TLCP_RECORD_VERSION,
//!         deprotect_cbc, protect_cbc,
//!     },
//! };
//!
//! let pre_master = [0x11u8; 48];
//! let client_random = [0x22u8; 32];
//! let server_random = [0x33u8; 32];
//!
//! let mut master = [0u8; MASTER_SECRET_LEN];
//! derive_master_secret(&pre_master, &client_random, &server_random, &mut master);
//!
//! let mut key_block = [0u8; CBC_KEY_BLOCK_LEN];
//! derive_key_block(&master, &client_random, &server_random, &mut key_block);
//!
//! let mut verify_data = [0u8; FINISHED_VERIFY_DATA_LEN];
//! finished_verify_data(&master, TlcpRole::Client, &[0x44u8; 32], &mut verify_data);
//! assert_eq!(verify_data.len(), 12);
//!
//! let client_keys = RecordKeysCbc::from_key_block(TlcpRole::Client, &key_block);
//! let record = protect_cbc(
//!     &client_keys,
//!     0,
//!     23, // application_data
//!     TLCP_RECORD_VERSION,
//!     b"hello tlcp",
//!     &mut SysRng,
//! )
//! .ok_or("protect failed")?;
//! let pt = deprotect_cbc(&client_keys, 0, 23, TLCP_RECORD_VERSION, &record)
//!     .ok_or("deprotect failed")?;
//! assert_eq!(pt, b"hello tlcp");
//! # Ok(()) }
//! # #[cfg(not(feature = "tlcp"))]
//! # fn main() {}
//! ```

/// Certificate-pair verification — needs the `tlcp` **and** `x509` features.
#[cfg(feature = "x509")]
pub mod chain;
pub mod key_schedule;
pub mod record;
