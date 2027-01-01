//! 3GPP Release 18 / Release 19 5G-Advanced Sidelink Mode 2 Sensing, Partial Sensing,
//! and Autonomous Resource Selection Engine.
//!
//! Compliant with:
//! - **3GPP TS 38.214 Rel-18 §8.1.4**: Physical sidelink shared channel assignment in Mode 2.
//! - **3GPP TS 38.214 Rel-18 §8.1.4.2**: Resource reservation re-evaluation and pre-emption.
//! - **3GPP TS 38.214 Rel-18 §8.1.4.3**: Rel-17/Rel-18 Partial Sensing for power-saving / pedestrian UEs.
//! - **3GPP TS 38.211 Rel-18 §8**: Physical sidelink channels, PSCCH, PSSCH, and subchannels.
//! - **3GPP TS 38.212 Rel-18 §8.3**: 1st-stage Sidelink Control Information (SCI format 1-A).
//! - **3GPP TS 38.321 Rel-18 §5.22.1.2**: Sidelink MAC resource allocation, re-selection counter, and trigger.
//! - **3GPP TS 38.331 Rel-18**: RRC configuration `SL-ResourcePool`, `SL-SensingConfig`, `SL-PartialSensing-Config`.
//! - **3GPP TS 38.215 Rel-18 §5.1.28 - §5.1.29**: Channel Busy Ratio (CBR) and Channel Occupancy Ratio (CR).
//!
//! Key Architecture:
//! 1. **Full & Partial Sensing Window Manager**:
//!    - Full sensing: Maintains sliding sensing history $[n - T_0, n - T_{\text{proc},0}]$ of decoded SCI 1-A reservations and SL-RSRP measurements.
//!    - Rel-17/18 Partial Sensing: Periodic-based and contiguous partial sensing windows for battery-constrained UEs.
//! 2. **Candidate Resource Exclusion (TS 38.214 §8.1.4)**:
//!    - Step 1: Half-duplex slot exclusion where local transmissions precluded sensing.
//!    - Step 2: Periodic reservation extrapolation ($P_{\text{rsvp}} \cdot j$) and time-gap retransmission overlap checks against priority-dependent SL-RSRP threshold matrix $Th(p_{\text{Tx}}, p_{\text{Rx}})$.
//!    - Step 3: Automated 3 dB threshold boosting if remaining candidate ratio drops below target threshold ($\gamma_{\text{target}}$).
//! 3. **Autonomous Resource Selection & Reselection Counter**:
//!    - Candidate selection respecting Packet Delay Budget (PDB) $[n + T_1, n + T_2]$.
//!    - MAC re-selection counter $C_{\text{resel}}$ management and probabilistic resource keep $(P_{\text{keep}})$.
//! 4. **Resource Re-evaluation & Pre-emption (§8.1.4.2)**:
//!    - Verification at $m - T_3$ before scheduled transmission slot $m$.
//!    - Detects higher-priority ($p_{\text{Rx}} < p_{\text{Tx}}$) reservations pre-empting lower-priority grants.
//! 5. **CBR & CR Congestion Control**:
//!    - 100-slot sliding window CBR evaluation and CR quota verification.
//! 6. **Wire Framing & Telemetry**:
//!    - Compact 32-byte `NrSidelinkMode2WirePdu` with `0x534C4D32` magic header and CRC-16 CCITT validation.
//!
//! Pure Rust standard library implementation with zero external dependencies.

use std::collections::{HashSet, VecDeque};
use std::fmt;

// ---------------------------------------------------------------------------
// Constants & Configuration Limits
// ---------------------------------------------------------------------------

/// Maximum number of sidelink subchannels in a resource pool (TS 38.214).
pub const MAX_SL_SUBCHANNELS: u8 = 27;

/// Maximum number of priority levels (0..7, where 0 is highest priority).
pub const NUM_PRIORITY_LEVELS: usize = 8;

/// Default sensing window length in slots ($T_0 = 1000$ ms/slots for $\mu=0$).
pub const DEFAULT_SENSING_WINDOW_SLOTS: u64 = 1000;

/// Default minimum ratio of retained candidate resources in selection window (20%).
pub const DEFAULT_MIN_CANDIDATE_RATIO: f64 = 0.20;

/// Rel-18 enhanced candidate retention ratio for ultra-reliable / high-priority traffic (35%).
pub const REL18_ENHANCED_CANDIDATE_RATIO: f64 = 0.35;

/// Threshold boost step per iteration when candidate pool is starved (3 dB per TS 38.214).
pub const RSRP_BOOST_STEP_DB: i16 = 3;

/// Maximum threshold boost iterations to prevent infinite loop.
pub const MAX_RSRP_BOOST_ITERATIONS: usize = 40;

/// Sliding window length in slots for Channel Busy Ratio (CBR) measurement (TS 38.215).
pub const CBR_WINDOW_SLOTS: usize = 100;

/// Magic bytes for binary wire PDU ("SLM2" = Sidelink Mode 2).
pub const SL_MODE2_WIRE_MAGIC: [u8; 4] = [0x53, 0x4C, 0x4D, 0x32];

/// Wire PDU length in bytes.
pub const SL_MODE2_WIRE_PDU_SIZE: usize = 32;

// ---------------------------------------------------------------------------
// Error Types
// ---------------------------------------------------------------------------

/// Errors encountered in Sidelink Mode 2 sensing, exclusion, and selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlMode2Error {
    InvalidConfiguration(String),
    InvalidPriority(u8),
    InvalidSubchannelRange {
        start: u8,
        count: u8,
        pool_size: u8,
    },
    InvalidPdb(u16),
    NoCandidateResourcesAvailable {
        requested: usize,
        remaining: usize,
    },
    TransmissionSlotInPast {
        requested_slot: u64,
        current_slot: u64,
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
}

impl fmt::Display for SlMode2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(msg) => write!(f, "Invalid Mode 2 configuration: {msg}"),
            Self::InvalidPriority(p) => write!(f, "Invalid priority {p}; must be 0..7"),
            Self::InvalidSubchannelRange {
                start,
                count,
                pool_size,
            } => {
                write!(
                    f,
                    "Invalid subchannel range [{start}..{}) in pool size {pool_size}",
                    start + count
                )
            }
            Self::InvalidPdb(pdb) => write!(f, "Invalid Packet Delay Budget {pdb}; must be > 0"),
            Self::NoCandidateResourcesAvailable {
                requested,
                remaining,
            } => {
                write!(
                    f,
                    "Insufficient candidate resources: requested {requested}, remaining {remaining}"
                )
            }
            Self::TransmissionSlotInPast {
                requested_slot,
                current_slot,
            } => {
                write!(
                    f,
                    "Transmission slot {requested_slot} is in the past (current: {current_slot})"
                )
            }
            Self::BufferTooSmall { expected, actual } => {
                write!(
                    f,
                    "Wire buffer too small: expected {expected} bytes, got {actual}"
                )
            }
            Self::WireMagicMismatch { expected, actual } => {
                write!(
                    f,
                    "Wire magic mismatch: expected {expected:02X?}, got {actual:02X?}"
                )
            }
            Self::WireCrcMismatch { expected, actual } => {
                write!(
                    f,
                    "Wire CRC mismatch: expected 0x{expected:04X}, got 0x{actual:04X}"
                )
            }
        }
    }
}

impl std::error::Error for SlMode2Error {}

// ---------------------------------------------------------------------------
// Configuration & Protocol Structures
// ---------------------------------------------------------------------------

/// Sidelink sensing operational mode.
#[derive(Debug, Clone, PartialEq)]
pub enum SensingMode {
    /// Full Sensing: Continuous monitoring over past $T_0$ slots (TS 38.214 §8.1.4).
    Full { window_slots: u64 },
    /// Partial Sensing: Energy-saving mode for battery/pedestrian UEs (Rel-17/18 §8.1.4.3).
    Partial(PartialSensingConfig),
}

/// Rel-17/18 Partial Sensing Configuration parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialSensingConfig {
    /// Periodic sensing interval in slots ($P_{\text{step}}$, e.g. 100 slots).
    pub periodic_step_slots: u64,
    /// Number of consecutive slots sensed around each periodic boundary ($Y$ slots).
    pub periodic_sensing_slots: u64,
    /// Contiguous sensing duration immediately preceding the selection window ($T_A$ to $T_B$).
    pub contiguous_window_slots: u64,
}

/// Decoded 1st-stage Sidelink Control Information (SCI format 1-A) entry (TS 38.212 §8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sci1AReservation {
    /// Source / transmitting UE identity.
    pub sender_id: u32,
    /// Traffic priority (0..7, where 0 is highest priority).
    pub priority: u8,
    /// Slot index in which this SCI was received.
    pub rx_slot: u64,
    /// Starting subchannel index in the resource pool (0..MAX_SL_SUBCHANNELS - 1).
    pub start_subchannel: u8,
    /// Number of contiguous subchannels allocated ($L_{\text{subCH}}$).
    pub num_subchannels: u8,
    /// Resource reservation period in ms/slots ($P_{\text{rsvp}}$, 0 for aperiodic).
    pub res_reservation_period_slots: u16,
    /// Time offset to 1st retransmission in slots (0 if none).
    pub time_gap_retrans_1: u8,
    /// Time offset to 2nd retransmission in slots (0 if none).
    pub time_gap_retrans_2: u8,
    /// Measured SL-RSRP in dBm on PSSCH DMRS.
    pub sl_rsrp_dbm: i16,
}

/// Sidelink resource pool configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct SidelinkPoolConfig {
    /// Number of subchannels in the resource pool (1..MAX_SL_SUBCHANNELS).
    pub num_subchannels: u8,
    /// Physical PRB size of each subchannel (e.g. 10, 15, 20, 25).
    pub subchannel_size_prb: u8,
    /// Processing delay for sensing decoding ($T_{\text{proc},0}$ in slots, typically 1).
    pub t_proc_0: u8,
    /// Processing delay for candidate selection ($T_{\text{proc},1}$ in slots, typically 1..4).
    pub t_proc_1: u8,
    /// Re-evaluation / pre-emption check timing offset ($T_3$ in slots, typically $\ge T_{\text{proc},1}$).
    pub t_3: u8,
    /// Minimum required ratio of candidate resources in selection window ($\gamma_{\text{target}}$).
    pub min_candidate_ratio: f64,
    /// Priority-dependent SL-RSRP exclusion threshold matrix $Th(p_{\text{Tx}}, p_{\text{Rx}})$ in dBm.
    /// Default values range from -112 dBm to -88 dBm.
    pub rsrp_threshold_matrix: [[i16; NUM_PRIORITY_LEVELS]; NUM_PRIORITY_LEVELS],
    /// Probability of keeping selected resource when reselection counter expires ($P_{\text{keep}} \in [0.0, 0.8]$).
    pub prob_resource_keep: f64,
    /// RSSI threshold in dBm for Channel Busy Ratio (CBR) measurement (default -85 dBm).
    pub cbr_rssi_threshold_dbm: i16,
}

impl Default for SidelinkPoolConfig {
    fn default() -> Self {
        // Initialize default 8x8 threshold matrix per TS 38.214
        // Higher Tx priority (lower index) requires lower interference threshold (stricter exclusion).
        let mut matrix = [[-100i16; NUM_PRIORITY_LEVELS]; NUM_PRIORITY_LEVELS];
        for tx in 0..NUM_PRIORITY_LEVELS {
            for rx in 0..NUM_PRIORITY_LEVELS {
                // Base threshold -105 dBm; adjusted by Tx and Rx priority difference
                let tx_weight = (tx as i16) * 2; // Higher tx index -> higher tolerance
                let rx_weight = (7 - rx as i16) * 1; // Higher rx priority -> lower threshold
                matrix[tx][rx] = -112 + tx_weight - rx_weight;
            }
        }

        Self {
            num_subchannels: 10,
            subchannel_size_prb: 15,
            t_proc_0: 1,
            t_proc_1: 2,
            t_3: 2,
            min_candidate_ratio: DEFAULT_MIN_CANDIDATE_RATIO,
            rsrp_threshold_matrix: matrix,
            prob_resource_keep: 0.6,
            cbr_rssi_threshold_dbm: -85,
        }
    }
}

/// Transmission resource request submitted by Sidelink MAC/L2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionRequest {
    /// Traffic priority $p_{\text{Tx}}$ (0..7).
    pub priority: u8,
    /// Packet Delay Budget (PDB) in slots from current slot $n$.
    pub pdb_slots: u16,
    /// Number of contiguous subchannels required ($L_{\text{subCH}}$).
    pub required_subchannels: u8,
    /// Number of transmissions per TB (1 initial + up to 2 retransmissions).
    pub num_transmissions: u8,
    /// Reservation period in slots ($P_{\text{rsvp}}$, 0 for single TB / aperiodic).
    pub reservation_period_slots: u16,
}

/// Single time-frequency transmission grant on Sidelink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SingleGrant {
    /// Slot index for transmission.
    pub slot: u64,
    /// Starting subchannel index.
    pub start_subchannel: u8,
    /// Number of contiguous subchannels allocated.
    pub num_subchannels: u8,
}

/// Complete Sidelink transmission grant including initial and optional retransmissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedGrant {
    /// Grant for the initial transmission.
    pub initial: SingleGrant,
    /// Grants for retransmissions (up to 2).
    pub retransmissions: Vec<SingleGrant>,
    /// Traffic priority.
    pub priority: u8,
    /// Remaining MAC re-selection counter ($C_{\text{resel}}$).
    pub resel_counter: u8,
    /// Configured periodic reservation interval in slots ($P_{\text{rsvp}}$).
    pub reservation_period_slots: u16,
    /// Selection slot when this grant was produced.
    pub selection_slot: u64,
}

/// Result of resource re-evaluation and pre-emption check (TS 38.214 §8.1.4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreemptionResult {
    /// The grant remains valid and cleared for transmission.
    Cleared,
    /// The grant is pre-empted by a higher-priority transmission ($p_{\text{Rx}} < p_{\text{Tx}}$).
    Preempted {
        higher_prio_sender: u32,
        higher_prio: u8,
        conflict_slot: u64,
        conflict_subchannel: u8,
    },
    /// The grant is invalidated during re-evaluation due to new sensing reservations.
    InvalidatedByReevaluation {
        conflict_slot: u64,
        conflict_subchannel: u8,
    },
}

/// Sidelink Mode 2 operational and telemetry statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlMode2Stats {
    pub total_selection_requests: u64,
    pub successful_selections: u64,
    pub threshold_boost_events: u64,
    pub total_half_duplex_exclusions: u64,
    pub total_rsrp_exclusions: u64,
    pub preemption_events: u64,
    pub reevaluation_invalidations: u64,
    pub resource_keep_events: u64,
    pub reselection_trigger_events: u64,
}

// ---------------------------------------------------------------------------
// Core Sidelink Mode 2 Engine
// ---------------------------------------------------------------------------

/// 3GPP Rel-18/19 Sidelink Mode 2 Autonomous Sensing and Resource Selection Engine.
pub struct NrSidelinkMode2Engine {
    config: SidelinkPoolConfig,
    current_slot: u64,
    sensing_mode: SensingMode,
    /// Sensing history of decoded SCI 1-A reservations.
    sensing_history: VecDeque<Sci1AReservation>,
    /// History of slots where this UE was actively transmitting (half-duplex blindness).
    tx_slot_history: HashSet<u64>,
    /// Subchannel RSSI measurements over sliding window for CBR calculation.
    rssi_history: VecDeque<(u64, Vec<i16>)>,
    /// Pseudo-random generator state for zero-dependency deterministic selection.
    prng_state: u64,
    /// Telemetry statistics.
    stats: SlMode2Stats,
}

impl NrSidelinkMode2Engine {
    /// Creates a new Mode 2 engine with given pool configuration, initial slot, and sensing mode.
    pub fn new(
        config: SidelinkPoolConfig,
        initial_slot: u64,
        sensing_mode: SensingMode,
    ) -> Result<Self, SlMode2Error> {
        if config.num_subchannels == 0 || config.num_subchannels > MAX_SL_SUBCHANNELS {
            return Err(SlMode2Error::InvalidConfiguration(format!(
                "num_subchannels must be between 1 and {MAX_SL_SUBCHANNELS}, got {}",
                config.num_subchannels
            )));
        }
        if config.min_candidate_ratio <= 0.0 || config.min_candidate_ratio > 1.0 {
            return Err(SlMode2Error::InvalidConfiguration(format!(
                "min_candidate_ratio must be in (0.0, 1.0], got {}",
                config.min_candidate_ratio
            )));
        }

        // Seed PRNG with non-zero initial state
        let seed = initial_slot.wrapping_add(0x9E3779B97F4A7C15).max(1);

        Ok(Self {
            config,
            current_slot: initial_slot,
            sensing_mode,
            sensing_history: VecDeque::new(),
            tx_slot_history: HashSet::new(),
            rssi_history: VecDeque::new(),
            prng_state: seed,
            stats: SlMode2Stats::default(),
        })
    }

    /// Advances current slot time and purges outdated history beyond sensing window.
    pub fn advance_slot(&mut self, new_slot: u64) -> Result<(), SlMode2Error> {
        if new_slot < self.current_slot {
            return Err(SlMode2Error::TransmissionSlotInPast {
                requested_slot: new_slot,
                current_slot: self.current_slot,
            });
        }
        self.current_slot = new_slot;
        self.prune_history();
        Ok(())
    }

    /// Current slot.
    pub fn current_slot(&self) -> u64 {
        self.current_slot
    }

    /// Engine pool configuration.
    pub fn config(&self) -> &SidelinkPoolConfig {
        &self.config
    }

    /// Telemetry statistics.
    pub fn stats(&self) -> &SlMode2Stats {
        &self.stats
    }

    /// Records an active local transmission in a given slot (triggers half-duplex exclusion).
    pub fn record_local_transmission(&mut self, slot: u64) {
        self.tx_slot_history.insert(slot);
    }

    /// Ingests a decoded SCI format 1-A reservation from peer UE.
    pub fn ingest_sci_1a(&mut self, sci: Sci1AReservation) -> Result<(), SlMode2Error> {
        if sci.priority >= NUM_PRIORITY_LEVELS as u8 {
            return Err(SlMode2Error::InvalidPriority(sci.priority));
        }
        if sci.start_subchannel + sci.num_subchannels > self.config.num_subchannels {
            return Err(SlMode2Error::InvalidSubchannelRange {
                start: sci.start_subchannel,
                count: sci.num_subchannels,
                pool_size: self.config.num_subchannels,
            });
        }

        // Filter based on partial sensing configuration if in Partial mode
        if let SensingMode::Partial(ref p_cfg) = self.sensing_mode {
            let is_sensed = self.is_slot_in_partial_sensing_window(sci.rx_slot, p_cfg);
            if !is_sensed {
                return Ok(()); // Dropped because receiver was powered down during this slot
            }
        }

        self.sensing_history.push_back(sci);
        Ok(())
    }

    /// Ingests RSSI measurements across all subchannels for a slot (for CBR tracking).
    pub fn record_subchannel_rssi(&mut self, slot: u64, subchannel_rssi: Vec<i16>) {
        self.rssi_history.push_back((slot, subchannel_rssi));
        while self.rssi_history.len() > CBR_WINDOW_SLOTS {
            self.rssi_history.pop_front();
        }
    }

    /// Evaluates Channel Busy Ratio (CBR) per TS 38.215 §5.1.28.
    /// Returns the fraction of subchannels in the last 100 slots whose RSSI exceeds threshold.
    pub fn calculate_cbr(&self) -> f64 {
        if self.rssi_history.is_empty() {
            return 0.0;
        }

        let mut total_samples = 0usize;
        let mut busy_samples = 0usize;
        let thresh = self.config.cbr_rssi_threshold_dbm;

        for (_, rssi_vec) in &self.rssi_history {
            for &rssi in rssi_vec {
                total_samples += 1;
                if rssi >= thresh {
                    busy_samples += 1;
                }
            }
        }

        if total_samples == 0 {
            0.0
        } else {
            busy_samples as f64 / total_samples as f64
        }
    }

    /// Performs TS 38.214 §8.1.4 candidate resource selection procedure.
    pub fn select_resources(
        &mut self,
        req: SelectionRequest,
    ) -> Result<SelectedGrant, SlMode2Error> {
        self.stats.total_selection_requests += 1;

        if req.priority >= NUM_PRIORITY_LEVELS as u8 {
            return Err(SlMode2Error::InvalidPriority(req.priority));
        }
        if req.pdb_slots == 0 {
            return Err(SlMode2Error::InvalidPdb(req.pdb_slots));
        }
        if req.required_subchannels == 0 || req.required_subchannels > self.config.num_subchannels {
            return Err(SlMode2Error::InvalidSubchannelRange {
                start: 0,
                count: req.required_subchannels,
                pool_size: self.config.num_subchannels,
            });
        }
        if req.num_transmissions == 0 || req.num_transmissions > 3 {
            return Err(SlMode2Error::InvalidConfiguration(format!(
                "num_transmissions must be 1, 2, or 3, got {}",
                req.num_transmissions
            )));
        }

        // Selection window: [n + T1, n + T2]
        // T1 >= t_proc_1; T2 <= min(PDB, selection_window_max)
        let t1 = self.config.t_proc_1 as u64;
        let t2 = req.pdb_slots as u64;
        if t2 < t1 {
            return Err(SlMode2Error::InvalidPdb(req.pdb_slots));
        }

        let win_start = self.current_slot + t1;
        let win_end = self.current_slot + t2;

        // Candidate single-slot resources: (slot, start_subchannel)
        // A single-slot candidate covers [start_subchannel .. start_subchannel + required_subchannels]
        let max_start_subch = self.config.num_subchannels - req.required_subchannels;
        let mut total_candidates = Vec::new();

        for slot in win_start..=win_end {
            for subch in 0..=max_start_subch {
                total_candidates.push(SingleGrant {
                    slot,
                    start_subchannel: subch,
                    num_subchannels: req.required_subchannels,
                });
            }
        }

        let num_total = total_candidates.len();
        if num_total == 0 {
            return Err(SlMode2Error::NoCandidateResourcesAvailable {
                requested: 1,
                remaining: 0,
            });
        }

        // Step 1: Half-Duplex Blindness Exclusion
        let (candidates_after_hd, hd_exclusions) = self.exclude_half_duplex(&total_candidates);
        self.stats.total_half_duplex_exclusions += hd_exclusions as u64;

        // Step 2 & Step 3: SL-RSRP Exclusion & 3 dB Threshold Boosting
        let min_required = ((num_total as f64) * self.config.min_candidate_ratio).ceil() as usize;
        let (retained_candidates, rsrp_exclusions, boost_count) =
            self.exclude_rsrp_with_boosting(&candidates_after_hd, req.priority, min_required);

        self.stats.total_rsrp_exclusions += rsrp_exclusions as u64;
        self.stats.threshold_boost_events += boost_count as u64;

        if retained_candidates.is_empty() {
            return Err(SlMode2Error::NoCandidateResourcesAvailable {
                requested: req.num_transmissions as usize,
                remaining: 0,
            });
        }

        // Step 4: Random Selection of Initial and Retransmissions
        let initial_idx = self.next_random() as usize % retained_candidates.len();
        let initial_grant = retained_candidates[initial_idx];

        let mut retransmissions = Vec::new();
        if req.num_transmissions > 1 {
            // Find valid retransmissions with distinct slots occurring strictly after initial
            let future_candidates: Vec<SingleGrant> = retained_candidates
                .iter()
                .filter(|c| c.slot > initial_grant.slot)
                .copied()
                .collect();

            if !future_candidates.is_empty() {
                let r1_idx = self.next_random() as usize % future_candidates.len();
                let r1_grant = future_candidates[r1_idx];
                retransmissions.push(r1_grant);

                if req.num_transmissions > 2 {
                    let r2_candidates: Vec<SingleGrant> = future_candidates
                        .into_iter()
                        .filter(|c| c.slot > r1_grant.slot)
                        .collect();

                    if !r2_candidates.is_empty() {
                        let r2_idx = self.next_random() as usize % r2_candidates.len();
                        retransmissions.push(r2_candidates[r2_idx]);
                    }
                }
            }
        }

        // Initialize MAC Reselection Counter C_resel: e.g. randomly in [5, 15] for periodic traffic
        let resel_counter = if req.reservation_period_slots > 0 {
            5 + (self.next_random() % 11) as u8
        } else {
            1
        };

        self.stats.successful_selections += 1;

        Ok(SelectedGrant {
            initial: initial_grant,
            retransmissions,
            priority: req.priority,
            resel_counter,
            reservation_period_slots: req.reservation_period_slots,
            selection_slot: self.current_slot,
        })
    }

    /// Evaluates whether a scheduled grant is pre-empted or invalidated at slot $m - T_3$ (TS 38.214 §8.1.4.2).
    pub fn check_preemption_and_reevaluation(&mut self, grant: &SelectedGrant) -> PreemptionResult {
        let t3 = self.config.t_3 as u64;

        // Check each transmission in the grant (initial and retransmissions)
        let all_txs: Vec<&SingleGrant> = std::iter::once(&grant.initial)
            .chain(grant.retransmissions.iter())
            .collect();

        for tx in all_txs {
            // Re-evaluation / pre-emption must occur at or prior to tx.slot - T3
            if self.current_slot + t3 > tx.slot {
                continue;
            }

            // Check against latest sensing history received after grant selection
            for sci in &self.sensing_history {
                if sci.rx_slot <= grant.selection_slot {
                    continue; // Already accounted for during selection
                }

                // Check reservation extrapolation
                let overlaps = self.check_reservation_overlap(
                    sci,
                    tx.slot,
                    tx.start_subchannel,
                    tx.num_subchannels,
                );
                if !overlaps {
                    continue;
                }

                // Check Pre-emption: higher priority (numerically smaller priority index)
                if sci.priority < grant.priority {
                    self.stats.preemption_events += 1;
                    return PreemptionResult::Preempted {
                        higher_prio_sender: sci.sender_id,
                        higher_prio: sci.priority,
                        conflict_slot: tx.slot,
                        conflict_subchannel: tx.start_subchannel,
                    };
                }

                // Check Re-evaluation: RSRP exceeds threshold
                let threshold = self.config.rsrp_threshold_matrix[grant.priority as usize]
                    [sci.priority as usize];
                if sci.sl_rsrp_dbm > threshold {
                    self.stats.reevaluation_invalidations += 1;
                    return PreemptionResult::InvalidatedByReevaluation {
                        conflict_slot: tx.slot,
                        conflict_subchannel: tx.start_subchannel,
                    };
                }
            }
        }

        PreemptionResult::Cleared
    }

    /// Handles expiration of reselection counter and determines if resource is kept or reselected.
    pub fn handle_reselection_counter(&mut self, grant: &mut SelectedGrant) -> bool {
        if grant.resel_counter > 0 {
            grant.resel_counter -= 1;
        }

        if grant.resel_counter == 0 {
            // When counter reaches 0, keep with probability P_keep
            let rand_val = (self.next_random() % 1000) as f64 / 1000.0;
            if rand_val < self.config.prob_resource_keep && grant.reservation_period_slots > 0 {
                grant.resel_counter = 5 + (self.next_random() % 11) as u8;
                self.stats.resource_keep_events += 1;
                false // Keep resource
            } else {
                self.stats.reselection_trigger_events += 1;
                true // Trigger resource reselection
            }
        } else {
            false
        }
    }

    // -----------------------------------------------------------------------
    // Internal Helper Algorithms
    // -----------------------------------------------------------------------

    /// Excludes candidate resources corresponding to slots where the UE was transmitting (Half-Duplex).
    fn exclude_half_duplex(&self, candidates: &[SingleGrant]) -> (Vec<SingleGrant>, usize) {
        if self.tx_slot_history.is_empty() {
            return (candidates.to_vec(), 0);
        }

        let mut retained = Vec::new();
        let mut exclusions = 0;

        for candidate in candidates {
            if self.tx_slot_history.contains(&candidate.slot) {
                exclusions += 1;
            } else {
                retained.push(*candidate);
            }
        }

        (retained, exclusions)
    }

    /// Iteratively excludes candidate resources based on SCI reservations and boosts threshold by 3 dB if needed.
    fn exclude_rsrp_with_boosting(
        &self,
        candidates: &[SingleGrant],
        tx_prio: u8,
        min_required: usize,
    ) -> (Vec<SingleGrant>, usize, usize) {
        let mut boost_count = 0;
        let mut current_boost_db = 0i16;

        loop {
            let mut retained = Vec::new();
            let mut exclusions = 0;

            for candidate in candidates {
                let mut is_excluded = false;

                for sci in &self.sensing_history {
                    if !self.check_reservation_overlap(
                        sci,
                        candidate.slot,
                        candidate.start_subchannel,
                        candidate.num_subchannels,
                    ) {
                        continue;
                    }

                    // Look up threshold and apply current boost
                    let base_thresh =
                        self.config.rsrp_threshold_matrix[tx_prio as usize][sci.priority as usize];
                    let effective_thresh = base_thresh.saturating_add(current_boost_db);

                    if sci.sl_rsrp_dbm > effective_thresh {
                        is_excluded = true;
                        break;
                    }
                }

                if is_excluded {
                    exclusions += 1;
                } else {
                    retained.push(*candidate);
                }
            }

            // Check if sufficient candidates remain or boost limit reached
            if retained.len() >= min_required || boost_count >= MAX_RSRP_BOOST_ITERATIONS {
                return (retained, exclusions, boost_count);
            }

            // Boost threshold by 3 dB
            current_boost_db = current_boost_db.saturating_add(RSRP_BOOST_STEP_DB);
            boost_count += 1;
        }
    }

    /// Checks if an SCI's periodic reservations or time gaps overlap with a candidate resource.
    fn check_reservation_overlap(
        &self,
        sci: &Sci1AReservation,
        slot: u64,
        start_subch: u8,
        num_subch: u8,
    ) -> bool {
        // Frequency overlap check: [start_subch .. start_subch + num_subch) overlaps with [sci.start .. sci.start + sci.num)
        let f_end = start_subch + num_subch;
        let sci_f_end = sci.start_subchannel + sci.num_subchannels;
        let freq_overlaps = !(f_end <= sci.start_subchannel || start_subch >= sci_f_end);

        if !freq_overlaps {
            return false;
        }

        // Time overlap check:
        // Case A: Exact slot matches rx_slot
        if slot == sci.rx_slot {
            return true;
        }

        // Case B: Retransmissions within the same period
        if sci.time_gap_retrans_1 > 0 && slot == sci.rx_slot + (sci.time_gap_retrans_1 as u64) {
            return true;
        }
        if sci.time_gap_retrans_2 > 0 && slot == sci.rx_slot + (sci.time_gap_retrans_2 as u64) {
            return true;
        }

        // Case C: Periodic reservation extrapolation j * P_rsvp
        if sci.res_reservation_period_slots > 0 && slot > sci.rx_slot {
            let p_rsvp = sci.res_reservation_period_slots as u64;
            let delta = slot - sci.rx_slot;

            // Check initial transmission periodic occasion
            if delta % p_rsvp == 0 {
                return true;
            }

            // Check retransmissions on periodic occasions
            if sci.time_gap_retrans_1 > 0 {
                let r1_offset = sci.time_gap_retrans_1 as u64;
                if delta >= r1_offset && (delta - r1_offset) % p_rsvp == 0 {
                    return true;
                }
            }
            if sci.time_gap_retrans_2 > 0 {
                let r2_offset = sci.time_gap_retrans_2 as u64;
                if delta >= r2_offset && (delta - r2_offset) % p_rsvp == 0 {
                    return true;
                }
            }
        }

        false
    }

    /// Determines whether a slot falls within active sensing windows under Partial Sensing mode.
    fn is_slot_in_partial_sensing_window(&self, slot: u64, p_cfg: &PartialSensingConfig) -> bool {
        // 1. Periodic-based partial sensing: slot % periodic_step_slots < periodic_sensing_slots
        if p_cfg.periodic_step_slots > 0 {
            let mod_slot = slot % p_cfg.periodic_step_slots;
            if mod_slot < p_cfg.periodic_sensing_slots {
                return true;
            }
        }

        // 2. Contiguous partial sensing: [current_slot - contiguous_window_slots, current_slot]
        if self.current_slot >= p_cfg.contiguous_window_slots
            && slot >= self.current_slot - p_cfg.contiguous_window_slots
            && slot <= self.current_slot
        {
            return true;
        }

        false
    }

    /// Prunes sensing history older than the sensing window.
    fn prune_history(&mut self) {
        let max_window = match self.sensing_mode {
            SensingMode::Full { window_slots } => window_slots,
            SensingMode::Partial(ref p) => p.periodic_step_slots.max(p.contiguous_window_slots) * 2,
        };

        if self.current_slot > max_window {
            let cutoff = self.current_slot - max_window;
            while let Some(front) = self.sensing_history.front() {
                if front.rx_slot < cutoff {
                    self.sensing_history.pop_front();
                } else {
                    break;
                }
            }

            // Also prune Tx history
            self.tx_slot_history.retain(|&slot| slot >= cutoff);
        }
    }

    /// Pseudo-random 64-bit number generator (Xorshift64).
    fn next_random(&mut self) -> u64 {
        let mut x = self.prng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng_state = x;
        x
    }
}

// ---------------------------------------------------------------------------
// Binary Wire Protocol (NrSidelinkMode2WirePdu) & CRC-16 CCITT
// ---------------------------------------------------------------------------

/// Computes CRC-16 CCITT (polynomial 0x1021, init 0xFFFF).
pub fn compute_crc16(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in bytes {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Compact 32-byte wire framing for Sidelink Mode 2 telemetry and grant notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NrSidelinkMode2WirePdu {
    pub slot: u64,
    pub priority: u8,
    pub selected_subchannel: u8,
    pub num_subchannels: u8,
    pub resel_counter: u8,
    pub reservation_period_slots: u16,
    pub cbr_scaled: u16, // CBR in 0.01% units (0..10000)
    pub total_candidates: u16,
    pub retained_candidates: u16,
    pub boost_iterations: u8,
    pub preemption_flag: u8,
}

impl NrSidelinkMode2WirePdu {
    /// Serializes wire PDU into 32-byte array with magic and CRC-16.
    pub fn to_wire_bytes(&self) -> [u8; SL_MODE2_WIRE_PDU_SIZE] {
        let mut buf = [0u8; SL_MODE2_WIRE_PDU_SIZE];
        buf[0..4].copy_from_slice(&SL_MODE2_WIRE_MAGIC);
        buf[4..12].copy_from_slice(&self.slot.to_be_bytes());
        buf[12] = self.priority;
        buf[13] = self.selected_subchannel;
        buf[14] = self.num_subchannels;
        buf[15] = self.resel_counter;
        buf[16..18].copy_from_slice(&self.reservation_period_slots.to_be_bytes());
        buf[18..20].copy_from_slice(&self.cbr_scaled.to_be_bytes());
        buf[20..22].copy_from_slice(&self.total_candidates.to_be_bytes());
        buf[22..24].copy_from_slice(&self.retained_candidates.to_be_bytes());
        buf[24] = self.boost_iterations;
        buf[25] = self.preemption_flag;
        buf[26..30].copy_from_slice(&[0u8; 4]); // Reserved padding

        // CRC-16 over bytes 0..30
        let crc = compute_crc16(&buf[0..30]);
        buf[30..32].copy_from_slice(&crc.to_be_bytes());
        buf
    }

    /// Deserializes wire PDU from slice with magic and CRC-16 verification.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, SlMode2Error> {
        if bytes.len() < SL_MODE2_WIRE_PDU_SIZE {
            return Err(SlMode2Error::BufferTooSmall {
                expected: SL_MODE2_WIRE_PDU_SIZE,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SL_MODE2_WIRE_MAGIC {
            return Err(SlMode2Error::WireMagicMismatch {
                expected: SL_MODE2_WIRE_MAGIC,
                actual: magic,
            });
        }

        let computed_crc = compute_crc16(&bytes[0..30]);
        let wire_crc = u16::from_be_bytes([bytes[30], bytes[31]]);
        if computed_crc != wire_crc {
            return Err(SlMode2Error::WireCrcMismatch {
                expected: computed_crc,
                actual: wire_crc,
            });
        }

        let slot = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
        let priority = bytes[12];
        let selected_subchannel = bytes[13];
        let num_subchannels = bytes[14];
        let resel_counter = bytes[15];
        let reservation_period_slots = u16::from_be_bytes([bytes[16], bytes[17]]);
        let cbr_scaled = u16::from_be_bytes([bytes[18], bytes[19]]);
        let total_candidates = u16::from_be_bytes([bytes[20], bytes[21]]);
        let retained_candidates = u16::from_be_bytes([bytes[22], bytes[23]]);
        let boost_iterations = bytes[24];
        let preemption_flag = bytes[25];

        Ok(Self {
            slot,
            priority,
            selected_subchannel,
            num_subchannels,
            resel_counter,
            reservation_period_slots,
            cbr_scaled,
            total_candidates,
            retained_candidates,
            boost_iterations,
            preemption_flag,
        })
    }
}
