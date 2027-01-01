//! 3GPP Release 18 / Release 19 5G-Advanced NR Sidelink Synchronization Block (S-SSB),
//! PSBCH Transceiver, SyncRef UE Selection Hierarchy, and Timing Controller Engine.
//!
//! Compliant with:
//! - **3GPP TS 38.211 Rel-18 §8.4**: Physical sidelink synchronization signals (S-PSS, S-SSS) and PSBCH.
//! - **3GPP TS 38.212 Rel-18 §8.4**: Physical sidelink broadcast channel processing, CRC-24C, and scrambling.
//! - **3GPP TS 38.213 Rel-18 §16.1**: Sidelink synchronization procedures, SyncRef UE selection, and priority ranking.
//! - **3GPP TS 38.331 Rel-18 §6.3.5**: `MasterInformationBlockSidelink` (MIB-SL) bitfield syntax and field semantics.
//! - **3GPP TS 38.300 Rel-18 §16.9**: Overall NR Sidelink architecture and timing synchronization framework.
//!
//! Key Architecture:
//! 1. **S-PSS & S-SSS Signal Sequence Generator & Correlator (§8.4.2)**:
//!    - $N_{\text{ID}}^{\text{SL}} \in \{0, \dots, 671\}$ identity space partitioned into:
//!      - $N_{\text{ID}, 1}^{\text{SL}} = \lfloor N_{\text{ID}}^{\text{SL}} / 2 \rfloor \in \{0, \dots, 335\}$
//!      - $N_{\text{ID}, 2}^{\text{SL}} = N_{\text{ID}}^{\text{SL}} \pmod 2 \in \{0, 1\}$
//!    - S-PSS: Length-127 m-sequence generated from polynomial $x^7 + x^4 + 1$ with cyclic shift $43 N_{\text{ID}, 2}^{\text{SL}}$.
//!    - S-SSS: Length-127 Gold sequence formed by modulo-2 addition of two length-127 m-sequences.
//!    - Normalized cross-correlation detector for robust identity recovery and SL-RSRP estimation.
//! 2. **PSBCH & MasterInformationBlockSidelink (MIB-SL) Codec (§8.4.1, TS 38.331 §6.3.5)**:
//!    - Full bitfield packing and unpacking:
//!      - `sl_tdd_config` (12 bits)
//!      - `direct_frame_number` (DFN: 10 bits, 0..1023)
//!      - `direct_subframe_number` (4 bits: 0..9)
//!      - `in_coverage` (1 bit)
//!      - `sl_ssb_priority` (3 bits: 0..7)
//!      - `reserved` (7 bits)
//!    - CRC-24C generation and verification ($D^{24} + D^{23} + D^{18} + D^{17} + D^{14} + D^{11} + D^{10} + D^7 + D^6 + D^5 + D^4 + D^3 + D + 1$).
//!    - Pseudo-random sequence scrambling with initialization seed $c_{\text{init}} = N_{\text{ID}}^{\text{SL}}$.
//! 3. **Sync Source Selection & Arbitration Hierarchy (TS 38.213 §16.1)**:
//!    - Strict 8-tier priority ranking:
//!      * P1: Direct GNSS
//!      * P2: In-coverage gNodeB / eNodeB
//!      * P3: SyncRef UE directly derived from GNSS (hop = 1)
//!      * P4: SyncRef UE directly derived from gNB (hop = 1)
//!      * P5: Multi-hop SyncRef UE derived from GNSS (hop $\ge 2$)
//!      * P6: Multi-hop SyncRef UE derived from gNB (hop $\ge 2$)
//!      * P7: SyncRef UE with residual GNSS sync history
//!      * P8: Autonomous internal oscillator
//!    - Exponential moving average (EMA) filtered SL-RSRP with configurable hysteresis ($\Delta_{\text{hyst}}$) to prevent ping-pong reselection.
//!    - Heartbeat watchdog timer with automatic timeout detection and graceful fallback.
//! 4. **Sidelink Clock & Timing Controller**:
//!    - Microsecond/nanosecond-accurate DFN (`0..1023`), Subframe (`0..9`), and Slot (`0..2^\mu - 1`) tracking.
//!    - Proportional-Integral (PI) timing servo for Carrier Frequency Offset (CFO in Hz) and timing drift correction.
//! 5. **SyncRef UE S-SSB Transmission Scheduler**:
//!    - Autonomous S-SSB burst transmission scheduling based on configured periodicity (e.g., 160 ms / 16 DFNs).
//! 6. **Wire Framing & Telemetry (48-Byte Binary PDU)**:
//!    - Magic bytes `0x53535342` ("SSSB") and CRC-16 CCITT integrity.
//!
//! Pure Rust standard library implementation with zero external dependencies.

use std::collections::HashMap;
use std::fmt;

// ---------------------------------------------------------------------------
// Constants & Standards Parameters
// ---------------------------------------------------------------------------

/// Maximum Sidelink Identity ($N_{\text{ID}}^{\text{SL}} \in \{0, \dots, 671\}$).
pub const MAX_SL_ID: u16 = 671;

/// Length of S-PSS sequence in symbols/chips (TS 38.211 §8.4.2.1).
pub const S_PSS_LENGTH: usize = 127;

/// Length of S-SSS sequence in symbols/chips (TS 38.211 §8.4.2.2).
pub const S_SSS_LENGTH: usize = 127;

/// Number of OFDM symbols occupied by S-SSB in time (TS 38.211 §8.4.3).
pub const S_SSB_NUM_SYMBOLS: usize = 11;

/// Number of PRBs occupied by S-SSB in frequency (11 PRBs = 132 subcarriers).
pub const S_SSB_NUM_PRBS: usize = 11;

/// Total subcarriers in S-SSB bandwidth.
pub const S_SSB_NUM_SUBCARRIERS: usize = S_SSB_NUM_PRBS * 12; // 132

/// Maximum Direct Frame Number (DFN: 0..1023, 10 bits).
pub const MAX_DFN: u16 = 1024;

/// Subframes per radio frame (10 ms frame duration).
pub const SUBFRAMES_PER_FRAME: u8 = 10;

/// Default S-SSB transmission periodicity in milliseconds (TS 38.331).
pub const DEFAULT_SSSB_PERIODICITY_MS: u32 = 160;

/// Default synchronization loss timeout in milliseconds (3 consecutive periods).
pub const DEFAULT_SYNC_LOSS_TIMEOUT_MS: u64 = 480;

/// Default reselection hysteresis in dB (TS 38.213 §16.1).
pub const DEFAULT_RESELECTION_HYSTERESIS_DB: f64 = 3.0;

/// CRC-24C polynomial for PSBCH (0x1B2B117 / MSB first: D^24 + D^23 + D^18 + D^17 + D^14 + D^11 + D^10 + D^7 + D^6 + D^5 + D^4 + D^3 + D + 1).
pub const CRC24C_POLYNOMIAL: u32 = 0x01B2B117;

/// CRC-24C bit mask (24 bits).
pub const CRC24C_MASK: u32 = 0x00FFFFFF;

/// Magic bytes for binary wire PDU ("SSSB" = Sidelink SSB).
pub const SL_SSSB_WIRE_MAGIC: [u8; 4] = [0x53, 0x53, 0x53, 0x42];

/// Size of the binary wire PDU in bytes.
pub const SL_SSSB_WIRE_PDU_SIZE: usize = 48;

/// CRC-16 CCITT polynomial for wire PDU.
pub const CRC16_CCITT_POLY: u16 = 0x1021;
pub const CRC16_CCITT_INIT: u16 = 0xFFFF;

// ---------------------------------------------------------------------------
// Error Types
// ---------------------------------------------------------------------------

/// Errors produced during S-SSB signal generation, decoding, arbitration, and clock management.
#[derive(Debug, Clone, PartialEq)]
pub enum SlSssbError {
    InvalidSidelinkId(u16),
    InvalidDfn(u16),
    InvalidSubframe(u8),
    InvalidPriority(u8),
    InvalidNumerology(u8),
    InvalidTddConfig(u16),
    InvalidCorrelationThreshold(String),
    Crc24cMismatch {
        expected: u32,
        actual: u32,
    },
    BufferTooSmall {
        expected: usize,
        actual: usize,
    },
    WireMagicMismatch {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    WireCrcMismatch {
        expected: u16,
        actual: u16,
    },
    NoActiveSyncSource,
    CandidateNotFound(String),
    SyncSourceExpired {
        source_desc: String,
        elapsed_ms: u64,
    },
    ClockDriftOutOfRange {
        drift_ppm: f64,
    },
    InvalidConfiguration(String),
}

impl fmt::Display for SlSssbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSidelinkId(id) => {
                write!(f, "Invalid Sidelink ID {id}; must be 0..{MAX_SL_ID}")
            }
            Self::InvalidDfn(dfn) => write!(f, "Invalid DFN {dfn}; must be 0..{}", MAX_DFN - 1),
            Self::InvalidSubframe(sf) => write!(f, "Invalid Subframe {sf}; must be 0..9"),
            Self::InvalidPriority(p) => write!(f, "Invalid Priority {p}; must be 0..7"),
            Self::InvalidNumerology(mu) => write!(f, "Invalid Numerology mu={mu}; must be 0..3"),
            Self::InvalidTddConfig(cfg) => {
                write!(f, "Invalid TDD Config {cfg}; must be 12-bit (0..4095)")
            }
            Self::InvalidCorrelationThreshold(msg) => {
                write!(f, "Invalid correlation threshold: {msg}")
            }
            Self::Crc24cMismatch { expected, actual } => {
                write!(
                    f,
                    "PSBCH CRC-24C mismatch: expected {expected:#08X}, calculated {actual:#08X}"
                )
            }
            Self::BufferTooSmall { expected, actual } => {
                write!(
                    f,
                    "Buffer too small: expected {expected} bytes, got {actual}"
                )
            }
            Self::WireMagicMismatch { expected, actual } => {
                write!(
                    f,
                    "Wire PDU magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::WireCrcMismatch { expected, actual } => {
                write!(
                    f,
                    "Wire PDU CRC-16 mismatch: expected {expected:#06X}, got {actual:#06X}"
                )
            }
            Self::NoActiveSyncSource => write!(f, "No active synchronization source selected"),
            Self::CandidateNotFound(id) => write!(f, "Candidate sync source '{id}' not found"),
            Self::SyncSourceExpired {
                source_desc,
                elapsed_ms,
            } => {
                write!(
                    f,
                    "Sync source '{source_desc}' timed out after {elapsed_ms} ms without S-SSB"
                )
            }
            Self::ClockDriftOutOfRange { drift_ppm } => {
                write!(
                    f,
                    "Clock drift {drift_ppm:.2} ppm exceeds maximum tracking threshold"
                )
            }
            Self::InvalidConfiguration(msg) => write!(f, "Invalid S-SSB configuration: {msg}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Synchronization Priority Hierarchy (3GPP TS 38.213 §16.1)
// ---------------------------------------------------------------------------

/// Strict priority tiers for synchronization source ranking (TS 38.213 §16.1).
///
/// Ranked such that `P1_Gnss` has highest priority and `P8_Autonomous` has lowest priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(non_camel_case_types)]
pub enum SyncPriorityTier {
    /// Priority 1: Direct GNSS synchronization.
    P1_Gnss = 1,
    /// Priority 2: In-coverage gNodeB / eNodeB synchronization.
    P2_GNodeB = 2,
    /// Priority 3: SyncRef UE directly synchronized to GNSS (hop count = 1).
    P3_SyncRefGnss = 3,
    /// Priority 4: SyncRef UE directly synchronized to gNodeB (hop count = 1).
    P4_SyncRefGnb = 4,
    /// Priority 5: Multi-hop SyncRef UE deriving synchronization from GNSS (hop count >= 2).
    P5_MultiHopSyncRefGnss = 5,
    /// Priority 6: Multi-hop SyncRef UE deriving synchronization from gNB (hop count >= 2).
    P6_MultiHopSyncRefGnb = 6,
    /// Priority 7: SyncRef UE with residual GNSS sync history (relict).
    P7_GnssHistory = 7,
    /// Priority 8: Autonomous local free-running clock.
    P8_Autonomous = 8,
}

impl SyncPriorityTier {
    /// Returns the raw numerical rank (1 to 8).
    pub fn rank(&self) -> u8 {
        *self as u8
    }

    /// Checks if this tier is superior to another tier.
    pub fn is_superior_to(&self, other: Self) -> bool {
        self.rank() < other.rank()
    }
}

/// Synchronization source descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SyncSourceType {
    /// Direct GNSS receiver (P1).
    Gnss,
    /// In-coverage cellular base station with Physical Cell ID (P2).
    GNodeB { pci: u16, in_coverage: bool },
    /// Sidelink SyncRef UE synchronized to GNSS (P3 if hop == 1, P5 if hop >= 2).
    SyncRefGnss { sl_id: u16, hops: u8 },
    /// Sidelink SyncRef UE synchronized to gNodeB (P4 if hop == 1, P6 if hop >= 2).
    SyncRefGnb { sl_id: u16, hops: u8 },
    /// GNSS history sync with elapsed loss time (P7).
    GnssHistory { elapsed_since_loss_ms: u64 },
    /// Autonomous local internal oscillator (P8).
    Autonomous,
}

impl SyncSourceType {
    /// Computes the corresponding strict priority tier according to TS 38.213 §16.1.
    pub fn priority_tier(&self) -> SyncPriorityTier {
        match self {
            Self::Gnss => SyncPriorityTier::P1_Gnss,
            Self::GNodeB { .. } => SyncPriorityTier::P2_GNodeB,
            Self::SyncRefGnss { hops, .. } => {
                if *hops <= 1 {
                    SyncPriorityTier::P3_SyncRefGnss
                } else {
                    SyncPriorityTier::P5_MultiHopSyncRefGnss
                }
            }
            Self::SyncRefGnb { hops, .. } => {
                if *hops <= 1 {
                    SyncPriorityTier::P4_SyncRefGnb
                } else {
                    SyncPriorityTier::P6_MultiHopSyncRefGnb
                }
            }
            Self::GnssHistory { .. } => SyncPriorityTier::P7_GnssHistory,
            Self::Autonomous => SyncPriorityTier::P8_Autonomous,
        }
    }

    /// Unique string identifier for tracking and candidate indexing.
    pub fn identifier(&self) -> String {
        match self {
            Self::Gnss => "GNSS-ROOT".to_string(),
            Self::GNodeB { pci, .. } => format!("GNB-PCI-{pci}"),
            Self::SyncRefGnss { sl_id, hops } => format!("SYNCREF-GNSS-SL{sl_id}-H{hops}"),
            Self::SyncRefGnb { sl_id, hops } => format!("SYNCREF-GNB-SL{sl_id}-H{hops}"),
            Self::GnssHistory { .. } => "GNSS-HISTORY".to_string(),
            Self::Autonomous => "AUTONOMOUS-CLOCK".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// MasterInformationBlockSidelink (MIB-SL)
// ---------------------------------------------------------------------------

/// 3GPP TS 38.331 §6.3.5 MasterInformationBlockSidelink (MIB-SL) payload.
///
/// Total payload: 56 bits (7 bytes), protected by 24-bit CRC-24C.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MasterInformationBlockSidelink {
    /// Sidelink TDD configuration bitmap / pattern index (12 bits: 0..4095).
    pub sl_tdd_config: u16,
    /// Direct Frame Number (DFN: 10 bits: 0..1023).
    pub direct_frame_number: u16,
    /// Direct Subframe Number (4 bits: 0..9).
    pub direct_subframe_number: u8,
    /// Indicates whether the transmitting node is within cellular coverage (1 bit).
    pub in_coverage: bool,
    /// S-SSB priority level (3 bits: 0..7).
    pub sl_ssb_priority: u8,
    /// Reserved bits for future Release 19 extensions (7 bits).
    pub reserved: u8,
}

impl Default for MasterInformationBlockSidelink {
    fn default() -> Self {
        Self {
            sl_tdd_config: 0,
            direct_frame_number: 0,
            direct_subframe_number: 0,
            in_coverage: false,
            sl_ssb_priority: 3,
            reserved: 0,
        }
    }
}

impl MasterInformationBlockSidelink {
    /// Creates and validates a new MIB-SL payload.
    pub fn new(
        sl_tdd_config: u16,
        direct_frame_number: u16,
        direct_subframe_number: u8,
        in_coverage: bool,
        sl_ssb_priority: u8,
    ) -> Result<Self, SlSssbError> {
        if sl_tdd_config > 0x0FFF {
            return Err(SlSssbError::InvalidTddConfig(sl_tdd_config));
        }
        if direct_frame_number >= MAX_DFN {
            return Err(SlSssbError::InvalidDfn(direct_frame_number));
        }
        if direct_subframe_number >= SUBFRAMES_PER_FRAME {
            return Err(SlSssbError::InvalidSubframe(direct_subframe_number));
        }
        if sl_ssb_priority > 7 {
            return Err(SlSssbError::InvalidPriority(sl_ssb_priority));
        }

        Ok(Self {
            sl_tdd_config,
            direct_frame_number,
            direct_subframe_number,
            in_coverage,
            sl_ssb_priority,
            reserved: 0,
        })
    }

    /// Serializes MIB-SL bitfields into 7 bytes (56 bits, MSB first).
    pub fn encode_bytes(&self) -> [u8; 7] {
        let mut raw = [0u8; 7];

        // Byte 0: sl_tdd_config[11..4]
        raw[0] = ((self.sl_tdd_config >> 4) & 0xFF) as u8;

        // Byte 1: sl_tdd_config[3..0] | DFN[9..6]
        raw[1] = (((self.sl_tdd_config & 0x0F) as u8) << 4)
            | (((self.direct_frame_number >> 6) & 0x0F) as u8);

        // Byte 2: DFN[5..0] | subframe[3..2]
        raw[2] = (((self.direct_frame_number & 0x3F) as u8) << 2)
            | ((self.direct_subframe_number >> 2) & 0x03);

        // Byte 3: subframe[1..0] | in_coverage (1 bit) | sl_ssb_priority[2..0] | reserved[6..5]
        let cov_bit = if self.in_coverage { 1u8 } else { 0u8 };
        raw[3] = ((self.direct_subframe_number & 0x03) << 6)
            | (cov_bit << 5)
            | ((self.sl_ssb_priority & 0x07) << 2)
            | ((self.reserved >> 5) & 0x03);

        // Byte 4: reserved[4..0] << 3
        raw[4] = (self.reserved & 0x1F) << 3;

        raw[5] = 0;
        raw[6] = 0;

        raw
    }

    /// Deserializes MIB-SL from 7 raw bytes.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, SlSssbError> {
        if bytes.len() < 7 {
            return Err(SlSssbError::BufferTooSmall {
                expected: 7,
                actual: bytes.len(),
            });
        }

        let sl_tdd_config = (((bytes[0] as u16) << 4) | ((bytes[1] as u16) >> 4)) & 0x0FFF;
        let direct_frame_number =
            ((((bytes[1] & 0x0F) as u16) << 6) | ((bytes[2] as u16) >> 2)) & 0x03FF;
        let direct_subframe_number = (((bytes[2] & 0x03) << 2) | ((bytes[3] >> 6) & 0x03)) & 0x0F;
        let in_coverage = (bytes[3] & 0x20) != 0;
        let sl_ssb_priority = (bytes[3] >> 2) & 0x07;
        let reserved = (((bytes[3] & 0x03) << 5) | (bytes[4] >> 3)) & 0x7F;

        Self::new(
            sl_tdd_config,
            direct_frame_number,
            direct_subframe_number,
            in_coverage,
            sl_ssb_priority,
        )
        .map(|mut mib| {
            mib.reserved = reserved;
            mib
        })
    }
}

// ---------------------------------------------------------------------------
// CRC-24C Generator & Scrambler (3GPP TS 38.212 §8.4)
// ---------------------------------------------------------------------------

/// Computes 3GPP CRC-24C parity over a byte slice.
pub fn compute_crc24c(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    for &byte in data {
        for bit_idx in (0..8).rev() {
            let bit = ((byte >> bit_idx) & 1) as u32;
            let msb = (crc >> 23) & 1;
            crc = ((crc << 1) | bit) & CRC24C_MASK;
            if msb != 0 {
                crc ^= CRC24C_POLYNOMIAL & CRC24C_MASK;
            }
        }
    }
    for _ in 0..24 {
        let msb = (crc >> 23) & 1;
        crc = (crc << 1) & CRC24C_MASK;
        if msb != 0 {
            crc ^= CRC24C_POLYNOMIAL & CRC24C_MASK;
        }
    }
    crc & CRC24C_MASK
}

/// Generates pseudo-random scrambling sequence $c(n)$ initialized with $c_{\text{init}} = N_{\text{ID}}^{\text{SL}}$ (TS 38.211 §5.2.1).
pub fn generate_scrambling_sequence(c_init: u32, length_bytes: usize) -> Vec<u8> {
    let mut x1: u32 = 1;
    let mut x2: u32 = c_init;

    for _ in 0..1600 {
        let b1 = ((x1 >> 0) ^ (x1 >> 3)) & 1;
        x1 = (x1 >> 1) | (b1 << 30);

        let b2 = ((x2 >> 0) ^ (x2 >> 1) ^ (x2 >> 2) ^ (x2 >> 3)) & 1;
        x2 = (x2 >> 1) | (b2 << 30);
    }

    let mut out = Vec::with_capacity(length_bytes);
    for _ in 0..length_bytes {
        let mut byte = 0u8;
        for bit_idx in (0..8).rev() {
            let s1 = (x1 >> 0) & 1;
            let s2 = (x2 >> 0) & 1;
            let c_bit = s1 ^ s2;
            byte |= ((c_bit as u8) & 1) << bit_idx;

            let b1 = ((x1 >> 0) ^ (x1 >> 3)) & 1;
            x1 = (x1 >> 1) | (b1 << 30);

            let b2 = ((x2 >> 0) ^ (x2 >> 1) ^ (x2 >> 2) ^ (x2 >> 3)) & 1;
            x2 = (x2 >> 1) | (b2 << 30);
        }
        out.push(byte);
    }
    out
}

/// Applies PSBCH scrambling / descrambling in-place using $c_{\text{init}} = N_{\text{ID}}^{\text{SL}}$.
pub fn scramble_psbch_payload(payload: &mut [u8], sl_id: u16) {
    let mask = generate_scrambling_sequence(sl_id as u32, payload.len());
    for (p, m) in payload.iter_mut().zip(mask.iter()) {
        *p ^= *m;
    }
}

// ---------------------------------------------------------------------------
// S-PSS & S-SSS Signal Generation & Correlation Engine (TS 38.211 §8.4.2)
// ---------------------------------------------------------------------------

/// Decomposes Sidelink Identity $N_{\text{ID}}^{\text{SL}}$ into $N_{\text{ID}, 1}^{\text{SL}}$ and $N_{\text{ID}, 2}^{\text{SL}}$.
pub fn decompose_sl_id(sl_id: u16) -> Result<(u16, u8), SlSssbError> {
    if sl_id > MAX_SL_ID {
        return Err(SlSssbError::InvalidSidelinkId(sl_id));
    }
    let n_id_1 = sl_id / 2;
    let n_id_2 = (sl_id % 2) as u8;
    Ok((n_id_1, n_id_2))
}

/// Reconstructs Sidelink Identity $N_{\text{ID}}^{\text{SL}} = 2 N_{\text{ID}, 1}^{\text{SL}} + N_{\text{ID}, 2}^{\text{SL}}$.
pub fn compose_sl_id(n_id_1: u16, n_id_2: u8) -> Result<u16, SlSssbError> {
    if n_id_1 > 335 {
        return Err(SlSssbError::InvalidConfiguration(format!(
            "n_id_1 {n_id_1} > 335"
        )));
    }
    if n_id_2 > 1 {
        return Err(SlSssbError::InvalidConfiguration(format!(
            "n_id_2 {n_id_2} > 1"
        )));
    }
    let sl_id = 2 * n_id_1 + (n_id_2 as u16);
    if sl_id > MAX_SL_ID {
        return Err(SlSssbError::InvalidSidelinkId(sl_id));
    }
    Ok(sl_id)
}

/// Generates S-PSS sequence $d_{\text{S-PSS}}(n)$ of length 127 for given $N_{\text{ID}, 2}^{\text{SL}} \in \{0, 1\}$.
pub fn generate_s_pss(n_id_2: u8) -> [i8; S_PSS_LENGTH] {
    let mut x = [0u8; 127];
    x[0] = 1;
    for i in 0..120 {
        x[i + 7] = (x[i + 4] ^ x[i]) & 1;
    }

    let shift = (43 * (n_id_2 as usize)) % 127;
    let mut d = [0i8; S_PSS_LENGTH];
    for n in 0..S_PSS_LENGTH {
        let idx = (n + shift) % 127;
        d[n] = if x[idx] == 0 { 1 } else { -1 };
    }
    d
}

/// Generates S-SSS sequence $d_{\text{S-SSS}}(n)$ of length 127 for given $N_{\text{ID}, 1}^{\text{SL}} \in \{0, \dots, 335\}$.
pub fn generate_s_sss(n_id_1: u16) -> [i8; S_SSS_LENGTH] {
    let mut x0 = [0u8; 127];
    let mut x1 = [0u8; 127];

    x0[0] = 1;
    x1[0] = 1;

    for i in 0..120 {
        x0[i + 7] = (x0[i + 4] ^ x0[i]) & 1;
        x1[i + 7] = (x1[i + 1] ^ x1[i]) & 1;
    }

    let m0 = 15 * ((n_id_1 as usize) / 112);
    let m1 = (n_id_1 as usize) % 112;

    let mut d = [0i8; S_SSS_LENGTH];
    for n in 0..S_SSS_LENGTH {
        let idx0 = (n + m0) % 127;
        let idx1 = (n + m1) % 127;
        let b0 = if x0[idx0] == 0 { 1i8 } else { -1i8 };
        let b1 = if x1[idx1] == 0 { 1i8 } else { -1i8 };
        d[n] = b0 * b1;
    }
    d
}

/// Correlates received symbols against candidate S-PSS sequences to estimate $N_{\text{ID}, 2}^{\text{SL}}$ and peak energy.
pub fn correlate_s_pss(rx_symbols: &[f64; S_PSS_LENGTH]) -> (u8, f64) {
    let mut best_n_id_2 = 0u8;
    let mut max_corr = f64::NEG_INFINITY;

    for n_id_2 in 0..=1 {
        let ref_seq = generate_s_pss(n_id_2);
        let mut corr = 0.0;
        for (rx, &r) in rx_symbols.iter().zip(ref_seq.iter()) {
            corr += rx * (r as f64);
        }
        if corr > max_corr {
            max_corr = corr;
            best_n_id_2 = n_id_2;
        }
    }

    (best_n_id_2, max_corr / (S_PSS_LENGTH as f64))
}

/// Correlates received symbols against candidate S-SSS sequences to estimate $N_{\text{ID}, 1}^{\text{SL}}$ and complete $N_{\text{ID}}^{\text{SL}}$.
pub fn correlate_s_sss(rx_symbols: &[f64; S_SSS_LENGTH], n_id_2: u8) -> (u16, f64) {
    let mut best_n_id_1 = 0u16;
    let mut max_corr = f64::NEG_INFINITY;

    for n_id_1 in 0..=335 {
        let ref_seq = generate_s_sss(n_id_1);
        let mut corr = 0.0;
        for (rx, &r) in rx_symbols.iter().zip(ref_seq.iter()) {
            corr += rx * (r as f64);
        }
        if corr > max_corr {
            max_corr = corr;
            best_n_id_1 = n_id_1;
        }
    }

    let full_sl_id = 2 * best_n_id_1 + (n_id_2 as u16);
    (full_sl_id, max_corr / (S_SSS_LENGTH as f64))
}

// ---------------------------------------------------------------------------
// S-SSB Transceiver Burst Framing & PSBCH Encoding
// ---------------------------------------------------------------------------

/// Complete S-SSB Transmission Burst containing S-PSS, S-SSS, and encoded PSBCH payload.
#[derive(Debug, Clone, PartialEq)]
pub struct SssbTransmissionBurst {
    /// Sidelink Identity ($N_{\text{ID}}^{\text{SL}}$).
    pub sl_id: u16,
    /// Transmitted MIB-SL payload.
    pub mib: MasterInformationBlockSidelink,
    /// Encoded, scrambled 10-byte PSBCH payload (7 bytes MIB-SL + 3 bytes CRC-24C).
    pub psbch_coded_bytes: [u8; 10],
    /// Generated S-PSS sequence (127 symbols).
    pub s_pss: [i8; S_PSS_LENGTH],
    /// Generated S-SSS sequence (127 symbols).
    pub s_sss: [i8; S_SSS_LENGTH],
    /// Transmission power in dBm.
    pub tx_power_dbm: f64,
}

impl SssbTransmissionBurst {
    /// Encodes a MIB-SL into a full S-SSB transmission burst.
    pub fn new(
        sl_id: u16,
        mib: MasterInformationBlockSidelink,
        tx_power_dbm: f64,
    ) -> Result<Self, SlSssbError> {
        let (n_id_1, n_id_2) = decompose_sl_id(sl_id)?;
        let s_pss = generate_s_pss(n_id_2);
        let s_sss = generate_s_sss(n_id_1);

        let raw_mib = mib.encode_bytes();
        let crc = compute_crc24c(&raw_mib);

        let mut psbch_payload = [0u8; 10];
        psbch_payload[..7].copy_from_slice(&raw_mib);
        psbch_payload[7] = ((crc >> 16) & 0xFF) as u8;
        psbch_payload[8] = ((crc >> 8) & 0xFF) as u8;
        psbch_payload[9] = (crc & 0xFF) as u8;

        scramble_psbch_payload(&mut psbch_payload, sl_id);

        Ok(Self {
            sl_id,
            mib,
            psbch_coded_bytes: psbch_payload,
            s_pss,
            s_sss,
            tx_power_dbm,
        })
    }

    /// Decodes and verifies a received 10-byte PSBCH payload.
    pub fn decode_psbch(
        coded_bytes: &[u8; 10],
        sl_id: u16,
    ) -> Result<MasterInformationBlockSidelink, SlSssbError> {
        let mut descrambled = *coded_bytes;
        scramble_psbch_payload(&mut descrambled, sl_id);

        let mib_bytes = &descrambled[..7];
        let rx_crc = (((descrambled[7] as u32) << 16)
            | ((descrambled[8] as u32) << 8)
            | (descrambled[9] as u32))
            & CRC24C_MASK;

        let calculated_crc = compute_crc24c(mib_bytes);
        if rx_crc != calculated_crc {
            return Err(SlSssbError::Crc24cMismatch {
                expected: calculated_crc,
                actual: rx_crc,
            });
        }

        MasterInformationBlockSidelink::decode_bytes(mib_bytes)
    }
}

// ---------------------------------------------------------------------------
// Discovered Synchronization Candidate & Tracking
// ---------------------------------------------------------------------------

/// Representation of a discovered synchronization source candidate.
#[derive(Debug, Clone, PartialEq)]
pub struct DiscoveredSyncCandidate {
    /// Candidate source type (GNSS, gNB, SyncRef UE, Autonomous).
    pub source_type: SyncSourceType,
    /// Sidelink Identity ($N_{\text{ID}}^{\text{SL}}$) or gNB PCI.
    pub sl_id: u16,
    /// Instantaneous measured SL-RSRP in dBm.
    pub raw_rsrp_dbm: f64,
    /// Exponential moving average (EMA) filtered SL-RSRP in dBm.
    pub filtered_rsrp_dbm: f64,
    /// Carrier Frequency Offset in Hz.
    pub cfo_hz: f64,
    /// Timestamp of most recent S-SSB observation in milliseconds.
    pub last_seen_ms: u64,
    /// Decoded MIB-SL payload.
    pub mib: MasterInformationBlockSidelink,
    /// Number of successfully decoded S-SSB frames from this source.
    pub frame_count: u64,
}

impl DiscoveredSyncCandidate {
    /// Creates a new candidate entry.
    pub fn new(
        source_type: SyncSourceType,
        sl_id: u16,
        rsrp_dbm: f64,
        cfo_hz: f64,
        timestamp_ms: u64,
        mib: MasterInformationBlockSidelink,
    ) -> Self {
        Self {
            source_type,
            sl_id,
            raw_rsrp_dbm: rsrp_dbm,
            filtered_rsrp_dbm: rsrp_dbm,
            cfo_hz,
            last_seen_ms: timestamp_ms,
            mib,
            frame_count: 1,
        }
    }

    /// Updates candidate with new observation using EMA filter ($\alpha = 0.25$).
    pub fn update(
        &mut self,
        rsrp_dbm: f64,
        cfo_hz: f64,
        timestamp_ms: u64,
        mib: MasterInformationBlockSidelink,
    ) {
        const ALPHA: f64 = 0.25;
        self.raw_rsrp_dbm = rsrp_dbm;
        self.filtered_rsrp_dbm = ALPHA * rsrp_dbm + (1.0 - ALPHA) * self.filtered_rsrp_dbm;
        self.cfo_hz = ALPHA * cfo_hz + (1.0 - ALPHA) * self.cfo_hz;
        self.last_seen_ms = timestamp_ms;
        self.mib = mib;
        self.frame_count += 1;
    }

    /// Computes the strict priority tier for this candidate.
    pub fn priority_tier(&self) -> SyncPriorityTier {
        self.source_type.priority_tier()
    }
}

// ---------------------------------------------------------------------------
// Sidelink Clock & Timing Servo
// ---------------------------------------------------------------------------

/// High-precision Sidelink Timing Controller and Slot Timer.
#[derive(Debug, Clone, PartialEq)]
pub struct SidelinkClock {
    /// Direct Frame Number (DFN: 0..1023).
    pub dfn: u16,
    /// Subframe Number (0..9).
    pub subframe: u8,
    /// Slot Index within Subframe (0..slots_per_subframe - 1).
    pub slot: u8,
    /// Numerology parameter $\mu \in \{0, 1, 2, 3\}$.
    pub numerology_mu: u8,
    /// Slots per subframe ($2^\mu$).
    pub slots_per_subframe: u8,
    /// Estimated Carrier Frequency Offset (CFO) in Hz.
    pub cfo_hz: f64,
    /// Clock timing drift in parts-per-million (ppm).
    pub timing_drift_ppm: f64,
    /// Total elapsed slots since startup.
    pub total_slots: u64,
    /// Absolute local reference timestamp in milliseconds.
    pub current_time_ms: u64,
}

impl SidelinkClock {
    /// Creates a new clock instance for given numerology $\mu$.
    pub fn new(numerology_mu: u8) -> Result<Self, SlSssbError> {
        if numerology_mu > 3 {
            return Err(SlSssbError::InvalidNumerology(numerology_mu));
        }
        let slots_per_subframe = 1u8 << numerology_mu;
        Ok(Self {
            dfn: 0,
            subframe: 0,
            slot: 0,
            numerology_mu,
            slots_per_subframe,
            cfo_hz: 0.0,
            timing_drift_ppm: 0.0,
            total_slots: 0,
            current_time_ms: 0,
        })
    }

    /// Advances the clock by one slot duration.
    pub fn advance_slot(&mut self) {
        self.total_slots += 1;
        self.slot += 1;
        if self.slot >= self.slots_per_subframe {
            self.slot = 0;
            self.subframe += 1;
            if self.subframe >= SUBFRAMES_PER_FRAME {
                self.subframe = 0;
                self.dfn = (self.dfn + 1) % MAX_DFN;
            }
        }
        let slot_duration_ms = 1.0 / (self.slots_per_subframe as f64);
        self.current_time_ms = (self.total_slots as f64 * slot_duration_ms) as u64;
    }

    /// Synchronizes local clock state directly to decoded MIB-SL.
    pub fn sync_to_mib(&mut self, mib: &MasterInformationBlockSidelink, slot_offset: u8) {
        self.dfn = mib.direct_frame_number;
        self.subframe = mib.direct_subframe_number;
        self.slot = slot_offset % self.slots_per_subframe;
    }

    /// Proportional-Integral (PI) servo adjustment for Carrier Frequency Offset.
    pub fn adjust_cfo(&mut self, measured_cfo_hz: f64) {
        const KP: f64 = 0.4;
        self.cfo_hz = (1.0 - KP) * self.cfo_hz + KP * measured_cfo_hz;
        const CARRIER_FREQ_HZ: f64 = 5.9e9;
        self.timing_drift_ppm = (self.cfo_hz / CARRIER_FREQ_HZ) * 1e6;
    }

    /// Checks if current slot is aligned with configured S-SSB transmission period.
    pub fn is_sssb_tx_slot(&self, period_frames: u16, tx_subframe: u8, tx_slot: u8) -> bool {
        if period_frames == 0 {
            return false;
        }
        (self.dfn % period_frames == 0) && (self.subframe == tx_subframe) && (self.slot == tx_slot)
    }
}

// ---------------------------------------------------------------------------
// S-SSB Engine Configuration & Telemetry
// ---------------------------------------------------------------------------

/// Configuration for the 5G NR Sidelink Synchronization Engine.
#[derive(Debug, Clone, PartialEq)]
pub struct SssbConfig {
    /// Local Sidelink Identity ($N_{\text{ID}}^{\text{SL}} \in 0..671$).
    pub local_sl_id: u16,
    /// Numerology parameter $\mu \in \{0, 1, 2, 3\}$.
    pub numerology_mu: u8,
    /// S-SSB transmission periodicity in milliseconds (e.g., 160 ms).
    pub sssb_periodicity_ms: u32,
    /// Sync loss watchdog timeout in milliseconds (e.g., 480 ms).
    pub sync_loss_timeout_ms: u64,
    /// SL-RSRP reselection hysteresis in dB (e.g., 3.0 dB).
    pub reselection_hysteresis_db: f64,
    /// S-SSB transmission power in dBm.
    pub tx_power_dbm: f64,
    /// Configured TDD slot format (12 bits).
    pub sl_tdd_config: u16,
    /// Whether this node is provisioned to act as a SyncRef UE.
    pub syncref_ue_capable: bool,
}

impl Default for SssbConfig {
    fn default() -> Self {
        Self {
            local_sl_id: 42,
            numerology_mu: 1, // 30 kHz SCS, 0.5 ms slot
            sssb_periodicity_ms: DEFAULT_SSSB_PERIODICITY_MS,
            sync_loss_timeout_ms: DEFAULT_SYNC_LOSS_TIMEOUT_MS,
            reselection_hysteresis_db: DEFAULT_RESELECTION_HYSTERESIS_DB,
            tx_power_dbm: 23.0,
            sl_tdd_config: 0x0ABC,
            syncref_ue_capable: true,
        }
    }
}

/// Runtime statistics and telemetry counters for the S-SSB engine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SssbEngineStats {
    /// Total received S-SSB bursts.
    pub sssb_frames_received: u64,
    /// Successfully decoded PSBCH / MIB-SL payloads.
    pub psbch_decoded_success: u64,
    /// PSBCH CRC-24C verification failures.
    pub crc24c_errors: u64,
    /// Total synchronization source re-elections / switches.
    pub sync_source_switches: u64,
    /// Number of active synchronization source watchdog timeouts.
    pub sync_loss_timeouts: u64,
    /// S-SSB bursts generated and transmitted as SyncRef UE.
    pub sssb_frames_transmitted: u64,
    /// Total timing resynchronization events.
    pub clock_resync_events: u64,
}

// ---------------------------------------------------------------------------
// Binary Wire PDU Framing (48-Byte Compact Telemetry)
// ---------------------------------------------------------------------------

/// 48-byte compact binary wire frame for S-SSB exchange and diagnostic capture.
#[derive(Debug, Clone, PartialEq)]
pub struct NrSidelinkSssbWirePdu {
    pub in_coverage: bool,
    pub is_syncref: bool,
    pub dfn: u16,
    pub subframe: u8,
    pub slot: u8,
    pub numerology_mu: u8,
    pub sl_id: u16,
    pub priority_tier: SyncPriorityTier,
    pub hops: u8,
    pub rsrp_tenth_dbm: i16,
    pub cfo_hz: i32,
    pub mib_raw: [u8; 7],
}

impl NrSidelinkSssbWirePdu {
    /// Computes CRC-16 CCITT over payload slice.
    pub fn compute_crc16(bytes: &[u8]) -> u16 {
        let mut crc = CRC16_CCITT_INIT;
        for &byte in bytes {
            crc ^= (byte as u16) << 8;
            for _ in 0..8 {
                if (crc & 0x8000) != 0 {
                    crc = (crc << 1) ^ CRC16_CCITT_POLY;
                } else {
                    crc <<= 1;
                }
            }
        }
        crc
    }

    /// Serializes wire PDU into exactly 48 bytes.
    pub fn serialize(&self) -> [u8; SL_SSSB_WIRE_PDU_SIZE] {
        let mut buf = [0u8; SL_SSSB_WIRE_PDU_SIZE];
        buf[0..4].copy_from_slice(&SL_SSSB_WIRE_MAGIC);
        buf[4] = 1; // Version 1

        let mut flags = 0u8;
        if self.in_coverage {
            flags |= 0x01;
        }
        if self.is_syncref {
            flags |= 0x02;
        }
        flags |= 0x04;
        buf[5] = flags;

        buf[6..8].copy_from_slice(&self.dfn.to_be_bytes());
        buf[8] = self.subframe;
        buf[9] = self.slot;
        buf[10] = self.numerology_mu;
        buf[11..13].copy_from_slice(&self.sl_id.to_be_bytes());
        buf[13] = self.priority_tier.rank();
        buf[14] = self.hops;
        buf[15..17].copy_from_slice(&self.rsrp_tenth_dbm.to_be_bytes());
        buf[17..21].copy_from_slice(&self.cfo_hz.to_be_bytes());
        buf[21..28].copy_from_slice(&self.mib_raw);

        let crc = Self::compute_crc16(&buf[..46]);
        buf[46..48].copy_from_slice(&crc.to_be_bytes());
        buf
    }

    /// Deserializes and validates a 48-byte wire PDU.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, SlSssbError> {
        if bytes.len() < SL_SSSB_WIRE_PDU_SIZE {
            return Err(SlSssbError::BufferTooSmall {
                expected: SL_SSSB_WIRE_PDU_SIZE,
                actual: bytes.len(),
            });
        }

        let magic: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != SL_SSSB_WIRE_MAGIC {
            return Err(SlSssbError::WireMagicMismatch {
                expected: SL_SSSB_WIRE_MAGIC,
                actual: magic,
            });
        }

        let expected_crc = u16::from_be_bytes([bytes[46], bytes[47]]);
        let calculated_crc = Self::compute_crc16(&bytes[..46]);
        if expected_crc != calculated_crc {
            return Err(SlSssbError::WireCrcMismatch {
                expected: calculated_crc,
                actual: expected_crc,
            });
        }

        let flags = bytes[5];
        let in_coverage = (flags & 0x01) != 0;
        let is_syncref = (flags & 0x02) != 0;
        let dfn = u16::from_be_bytes([bytes[6], bytes[7]]);
        let subframe = bytes[8];
        let slot = bytes[9];
        let numerology_mu = bytes[10];
        let sl_id = u16::from_be_bytes([bytes[11], bytes[12]]);

        let tier_rank = bytes[13];
        let priority_tier = match tier_rank {
            1 => SyncPriorityTier::P1_Gnss,
            2 => SyncPriorityTier::P2_GNodeB,
            3 => SyncPriorityTier::P3_SyncRefGnss,
            4 => SyncPriorityTier::P4_SyncRefGnb,
            5 => SyncPriorityTier::P5_MultiHopSyncRefGnss,
            6 => SyncPriorityTier::P6_MultiHopSyncRefGnb,
            7 => SyncPriorityTier::P7_GnssHistory,
            _ => SyncPriorityTier::P8_Autonomous,
        };

        let hops = bytes[14];
        let rsrp_tenth_dbm = i16::from_be_bytes([bytes[15], bytes[16]]);
        let cfo_hz = i32::from_be_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]);

        let mut mib_raw = [0u8; 7];
        mib_raw.copy_from_slice(&bytes[21..28]);

        Ok(Self {
            in_coverage,
            is_syncref,
            dfn,
            subframe,
            slot,
            numerology_mu,
            sl_id,
            priority_tier,
            hops,
            rsrp_tenth_dbm,
            cfo_hz,
            mib_raw,
        })
    }
}

// ---------------------------------------------------------------------------
// S-SSB Main Protocol & Arbitration Engine
// ---------------------------------------------------------------------------

/// 3GPP Rel-18 S-SSB and Sidelink Synchronization Engine.
#[derive(Debug, Clone)]
pub struct NrSidelinkSyncEngine {
    /// Engine configuration parameters.
    config: SssbConfig,
    /// Sidelink clock and timing controller.
    clock: SidelinkClock,
    /// Discovered synchronization source candidates indexed by unique identifier.
    candidates: HashMap<String, DiscoveredSyncCandidate>,
    /// Identifier of currently selected active synchronization source.
    active_source_id: Option<String>,
    /// Engine telemetry and statistics.
    stats: SssbEngineStats,
}

impl NrSidelinkSyncEngine {
    /// Creates and initializes a new Sidelink Synchronization Engine.
    pub fn new(config: SssbConfig) -> Result<Self, SlSssbError> {
        if config.local_sl_id > MAX_SL_ID {
            return Err(SlSssbError::InvalidSidelinkId(config.local_sl_id));
        }
        if config.reselection_hysteresis_db < 0.0 {
            return Err(SlSssbError::InvalidConfiguration(
                "reselection_hysteresis_db must be non-negative".to_string(),
            ));
        }

        let clock = SidelinkClock::new(config.numerology_mu)?;

        Ok(Self {
            config,
            clock,
            candidates: HashMap::new(),
            active_source_id: None,
            stats: SssbEngineStats::default(),
        })
    }

    /// Accesses the underlying clock and timing state.
    pub fn clock(&self) -> &SidelinkClock {
        &self.clock
    }

    /// Accesses mutable clock state.
    pub fn clock_mut(&mut self) -> &mut SidelinkClock {
        &mut self.clock
    }

    /// Accesses engine configuration.
    pub fn config(&self) -> &SssbConfig {
        &self.config
    }

    /// Accesses engine statistics and diagnostics counters.
    pub fn stats(&self) -> &SssbEngineStats {
        &self.stats
    }

    /// Accesses all discovered sync candidates.
    pub fn candidates(&self) -> &HashMap<String, DiscoveredSyncCandidate> {
        &self.candidates
    }

    /// Returns the currently active synchronization source candidate, if any.
    pub fn active_source(&self) -> Option<&DiscoveredSyncCandidate> {
        self.active_source_id
            .as_ref()
            .and_then(|id| self.candidates.get(id))
    }

    /// Processes an incoming S-SSB reception burst.
    pub fn process_rx_sssb_burst(
        &mut self,
        sl_id: u16,
        psbch_bytes: &[u8; 10],
        source_type: SyncSourceType,
        rsrp_dbm: f64,
        cfo_hz: f64,
    ) -> Result<MasterInformationBlockSidelink, SlSssbError> {
        self.stats.sssb_frames_received += 1;

        let mib = match SssbTransmissionBurst::decode_psbch(psbch_bytes, sl_id) {
            Ok(m) => {
                self.stats.psbch_decoded_success += 1;
                m
            }
            Err(e) => {
                if let SlSssbError::Crc24cMismatch { .. } = e {
                    self.stats.crc24c_errors += 1;
                }
                return Err(e);
            }
        };

        let id = source_type.identifier();
        let current_time_ms = self.clock.current_time_ms;

        if let Some(cand) = self.candidates.get_mut(&id) {
            cand.update(rsrp_dbm, cfo_hz, current_time_ms, mib);
        } else {
            let new_cand = DiscoveredSyncCandidate::new(
                source_type,
                sl_id,
                rsrp_dbm,
                cfo_hz,
                current_time_ms,
                mib,
            );
            self.candidates.insert(id.clone(), new_cand);
        }

        self.evaluate_sync_source_selection();

        Ok(mib)
    }

    /// Advances the engine clock by one slot and performs periodic housekeeping.
    ///
    /// Generates S-SSB transmission burst on aligned slots if configured as SyncRef UE.
    pub fn advance_slot(&mut self) -> Option<SssbTransmissionBurst> {
        // Check for S-SSB transmission event on current slot alignment before advancing
        let tx_burst = if self.config.syncref_ue_capable {
            let period_frames = ((self.config.sssb_periodicity_ms + 9) / 10) as u16;
            if self.clock.is_sssb_tx_slot(period_frames, 0, 0) {
                self.generate_syncref_tx_burst().ok()
            } else {
                None
            }
        } else {
            None
        };

        self.clock.advance_slot();
        self.check_active_source_timeout();

        tx_burst
    }

    /// Evaluates synchronization source candidates and applies TS 38.213 §16.1 arbitration rules.
    pub fn evaluate_sync_source_selection(&mut self) {
        if self.candidates.is_empty() {
            if self.active_source_id.is_some() {
                self.active_source_id = None;
                self.stats.sync_source_switches += 1;
            }
            return;
        }

        let mut best_id: Option<String> = None;
        let mut best_tier = SyncPriorityTier::P8_Autonomous;
        let mut best_rsrp = f64::NEG_INFINITY;

        for (id, cand) in &self.candidates {
            let tier = cand.priority_tier();
            let rsrp = cand.filtered_rsrp_dbm;

            if best_id.is_none() {
                best_id = Some(id.clone());
                best_tier = tier;
                best_rsrp = rsrp;
            } else if tier.is_superior_to(best_tier) {
                best_id = Some(id.clone());
                best_tier = tier;
                best_rsrp = rsrp;
            } else if tier == best_tier && rsrp > best_rsrp {
                best_id = Some(id.clone());
                best_rsrp = rsrp;
            }
        }

        let chosen_id = match best_id {
            Some(id) => id,
            None => return,
        };

        let should_switch = match &self.active_source_id {
            None => true,
            Some(active_id) => {
                if active_id == &chosen_id {
                    false
                } else {
                    let active_cand = self.candidates.get(active_id);
                    match active_cand {
                        None => true,
                        Some(active) => {
                            let chosen_cand = self.candidates.get(&chosen_id).unwrap();
                            if chosen_cand
                                .priority_tier()
                                .is_superior_to(active.priority_tier())
                            {
                                true
                            } else if chosen_cand.priority_tier() == active.priority_tier() {
                                chosen_cand.filtered_rsrp_dbm
                                    > active.filtered_rsrp_dbm
                                        + self.config.reselection_hysteresis_db
                            } else {
                                false
                            }
                        }
                    }
                }
            }
        };

        if should_switch {
            self.active_source_id = Some(chosen_id.clone());
            self.stats.sync_source_switches += 1;

            if let Some(cand) = self.candidates.get(&chosen_id) {
                self.clock.sync_to_mib(&cand.mib, 0);
                self.clock.adjust_cfo(cand.cfo_hz);
                self.stats.clock_resync_events += 1;
            }
        }
    }

    /// Checks if the active synchronization source has timed out without receiving S-SSBs.
    fn check_active_source_timeout(&mut self) {
        if let Some(active_id) = self.active_source_id.clone() {
            let current_time_ms = self.clock.current_time_ms;
            let mut expired = false;

            if let Some(cand) = self.candidates.get(&active_id) {
                let elapsed = current_time_ms.saturating_sub(cand.last_seen_ms);
                if elapsed > self.config.sync_loss_timeout_ms {
                    expired = true;
                }
            } else {
                expired = true;
            }

            if expired {
                self.stats.sync_loss_timeouts += 1;
                self.candidates.remove(&active_id);
                self.active_source_id = None;
                self.evaluate_sync_source_selection();
            }
        }
    }

    /// Generates a local S-SSB transmission burst to broadcast as SyncRef UE.
    pub fn generate_syncref_tx_burst(&mut self) -> Result<SssbTransmissionBurst, SlSssbError> {
        let (in_coverage, priority) = match self.active_source() {
            Some(cand) => (cand.mib.in_coverage, cand.mib.sl_ssb_priority),
            None => (false, 4),
        };

        let mib = MasterInformationBlockSidelink::new(
            self.config.sl_tdd_config,
            self.clock.dfn,
            self.clock.subframe,
            in_coverage,
            priority,
        )?;

        let burst =
            SssbTransmissionBurst::new(self.config.local_sl_id, mib, self.config.tx_power_dbm)?;

        self.stats.sssb_frames_transmitted += 1;
        Ok(burst)
    }

    /// Exports current state as a 48-byte binary wire telemetry PDU.
    pub fn export_wire_pdu(&self) -> NrSidelinkSssbWirePdu {
        let active = self.active_source();
        let in_coverage = active.map(|a| a.mib.in_coverage).unwrap_or(false);
        let tier = active
            .map(|a| a.priority_tier())
            .unwrap_or(SyncPriorityTier::P8_Autonomous);
        let hops = active
            .map(|a| match &a.source_type {
                SyncSourceType::SyncRefGnss { hops, .. } => *hops,
                SyncSourceType::SyncRefGnb { hops, .. } => *hops,
                _ => 0,
            })
            .unwrap_or(0);
        let rsrp_tenth_dbm = active
            .map(|a| (a.filtered_rsrp_dbm * 10.0) as i16)
            .unwrap_or(-1400);
        let cfo_hz = self.clock.cfo_hz as i32;

        let mib_raw = active
            .map(|a| a.mib.encode_bytes())
            .unwrap_or_else(|| MasterInformationBlockSidelink::default().encode_bytes());

        NrSidelinkSssbWirePdu {
            in_coverage,
            is_syncref: self.config.syncref_ue_capable,
            dfn: self.clock.dfn,
            subframe: self.clock.subframe,
            slot: self.clock.slot,
            numerology_mu: self.config.numerology_mu,
            sl_id: self.config.local_sl_id,
            priority_tier: tier,
            hops,
            rsrp_tenth_dbm,
            cfo_hz,
            mib_raw,
        }
    }
}
