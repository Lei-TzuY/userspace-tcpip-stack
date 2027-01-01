//! Integration tests for 3GPP Rel-18/19 Sidelink Mode 2 Sensing, Partial Sensing,
//! and Autonomous Resource Selection Engine.
//!
//! Validates:
//! - Full Sensing candidate selection within PDB window
//! - Half-duplex slot exclusion
//! - SL-RSRP exclusion with periodic reservation extrapolation (j * P_rsvp)
//! - Automated 3 dB threshold boosting when candidate pool is starved
//! - Rel-17/Rel-18 Partial Sensing (periodic + contiguous windows)
//! - Pre-emption by higher-priority transmissions (TS 38.214 §8.1.4.2)
//! - Resource re-evaluation and invalidation
//! - Reselection counter decrement and probabilistic resource keep
//! - Channel Busy Ratio (CBR) sliding window calculation
//! - Binary wire PDU framing (32-byte) and CRC-16 CCITT integrity
//! - Error handling and parameter boundary conditions

use toy_tcpip::nr_sidelink_mode2_sensing::*;

#[test]
fn test_default_initialization_and_configuration() {
    let pool_config = SidelinkPoolConfig::default();
    assert_eq!(pool_config.num_subchannels, 10);
    assert_eq!(pool_config.subchannel_size_prb, 15);
    assert_eq!(pool_config.t_proc_0, 1);
    assert_eq!(pool_config.t_proc_1, 2);
    assert_eq!(pool_config.t_3, 2);
    assert!((pool_config.min_candidate_ratio - DEFAULT_MIN_CANDIDATE_RATIO).abs() < 1e-6);

    let engine = NrSidelinkMode2Engine::new(
        pool_config,
        100,
        SensingMode::Full {
            window_slots: DEFAULT_SENSING_WINDOW_SLOTS,
        },
    )
    .expect("Engine creation should succeed");

    assert_eq!(engine.current_slot(), 100);
    assert_eq!(engine.stats().total_selection_requests, 0);
    assert_eq!(engine.stats().successful_selections, 0);
}

#[test]
fn test_invalid_configurations() {
    // 0 subchannels
    let mut cfg = SidelinkPoolConfig::default();
    cfg.num_subchannels = 0;
    // Zero subchannels error
    assert!(
        NrSidelinkMode2Engine::new(cfg.clone(), 0, SensingMode::Full { window_slots: 100 })
            .is_err()
    );

    // > MAX_SL_SUBCHANNELS (27)
    let mut cfg = SidelinkPoolConfig::default();
    cfg.num_subchannels = 28;
    assert!(NrSidelinkMode2Engine::new(cfg, 0, SensingMode::Full { window_slots: 100 }).is_err());

    // Invalid min_candidate_ratio
    let mut cfg = SidelinkPoolConfig::default();
    cfg.min_candidate_ratio = 0.0;
    assert!(
        NrSidelinkMode2Engine::new(cfg.clone(), 0, SensingMode::Full { window_slots: 100 })
            .is_err()
    );
    cfg.min_candidate_ratio = 1.5;
    assert!(NrSidelinkMode2Engine::new(cfg, 0, SensingMode::Full { window_slots: 100 }).is_err());
}

#[test]
fn test_slot_advancement_and_time_reversal_rejection() {
    let mut engine = NrSidelinkMode2Engine::new(
        SidelinkPoolConfig::default(),
        50,
        SensingMode::Full { window_slots: 1000 },
    )
    .unwrap();

    assert!(engine.advance_slot(120).is_ok());
    assert_eq!(engine.current_slot(), 120);

    // Backward time jump rejected
    let err = engine.advance_slot(119).unwrap_err();
    match err {
        SlMode2Error::TransmissionSlotInPast {
            requested_slot,
            current_slot,
        } => {
            assert_eq!(requested_slot, 119);
            assert_eq!(current_slot, 120);
        }
        other => panic!("Unexpected error: {other:?}"),
    }
}

#[test]
fn test_basic_candidate_selection_single_transmission() {
    let mut engine = NrSidelinkMode2Engine::new(
        SidelinkPoolConfig::default(),
        1000,
        SensingMode::Full { window_slots: 1000 },
    )
    .unwrap();

    let req = SelectionRequest {
        priority: 3,
        pdb_slots: 20,
        required_subchannels: 2,
        num_transmissions: 1,
        reservation_period_slots: 0, // aperiodic
    };

    let grant = engine
        .select_resources(req.clone())
        .expect("Selection should succeed");

    // Window is [n + t_proc_1, n + pdb] = [1000 + 2, 1000 + 20] = [1002, 1020]
    assert!(grant.initial.slot >= 1002 && grant.initial.slot <= 1020);
    assert!(grant.initial.start_subchannel + grant.initial.num_subchannels <= 10);
    assert_eq!(grant.initial.num_subchannels, 2);
    assert!(grant.retransmissions.is_empty());
    assert_eq!(grant.priority, 3);
    assert_eq!(grant.resel_counter, 1); // Aperiodic sets counter to 1
    assert_eq!(grant.selection_slot, 1000);

    assert_eq!(engine.stats().total_selection_requests, 1);
    assert_eq!(engine.stats().successful_selections, 1);
}

#[test]
fn test_retransmissions_selection() {
    let mut engine = NrSidelinkMode2Engine::new(
        SidelinkPoolConfig::default(),
        500,
        SensingMode::Full { window_slots: 1000 },
    )
    .unwrap();

    let req = SelectionRequest {
        priority: 1,
        pdb_slots: 30,
        required_subchannels: 3,
        num_transmissions: 3,          // 1 initial + 2 retransmissions
        reservation_period_slots: 100, // periodic
    };

    let grant = engine
        .select_resources(req)
        .expect("Selection should succeed");

    assert_eq!(grant.initial.num_subchannels, 3);
    assert_eq!(grant.retransmissions.len(), 2);

    let r1 = grant.retransmissions[0];
    let r2 = grant.retransmissions[1];

    // Strictly increasing slots: initial < r1 < r2
    assert!(r1.slot > grant.initial.slot);
    assert!(r2.slot > r1.slot);
    assert!(r2.slot <= 500 + 30);
    assert_eq!(r1.num_subchannels, 3);
    assert_eq!(r2.num_subchannels, 3);

    // Periodic traffic counter in [5, 15]
    assert!(grant.resel_counter >= 5 && grant.resel_counter <= 15);
}

#[test]
fn test_half_duplex_slot_exclusion() {
    let mut engine = NrSidelinkMode2Engine::new(
        SidelinkPoolConfig::default(),
        100,
        SensingMode::Full { window_slots: 1000 },
    )
    .unwrap();

    // Mark slot 103 and 104 as local transmission slots (UE is deaf/blind)
    engine.record_local_transmission(103);
    engine.record_local_transmission(104);

    let req = SelectionRequest {
        priority: 2,
        pdb_slots: 5, // Window [102 .. 105]
        required_subchannels: 1,
        num_transmissions: 1,
        reservation_period_slots: 0,
    };

    for _ in 0..10 {
        let grant = engine.select_resources(req.clone()).unwrap();
        // The grant slot must NOT be 103 or 104
        assert_ne!(grant.initial.slot, 103);
        assert_ne!(grant.initial.slot, 104);
        assert!(grant.initial.slot == 102 || grant.initial.slot == 105);
    }

    assert!(engine.stats().total_half_duplex_exclusions > 0);
}

#[test]
fn test_rsrp_exclusion_and_periodic_extrapolation() {
    let mut engine = NrSidelinkMode2Engine::new(
        SidelinkPoolConfig::default(),
        200,
        SensingMode::Full { window_slots: 1000 },
    )
    .unwrap();

    // Ingest an SCI 1-A reservation from UE 42 received at slot 100
    // Subchannels 0..3 reserved periodically every 20 slots with strong RSRP (-70 dBm)
    let sci = Sci1AReservation {
        sender_id: 42,
        priority: 1,
        rx_slot: 100,
        start_subchannel: 0,
        num_subchannels: 4,
        res_reservation_period_slots: 20,
        time_gap_retrans_1: 0,
        time_gap_retrans_2: 0,
        sl_rsrp_dbm: -70, // Exceeds default threshold
    };
    engine.ingest_sci_1a(sci).unwrap();

    // Future occasions: 120, 140, 160, 180, 200, 220, 240...
    // Let's select resources at current_slot 200 with PDB 25 -> Window [202 .. 225]
    // Slot 220 has periodic collision on subchannels 0..3
    let req = SelectionRequest {
        priority: 4,
        pdb_slots: 25,
        required_subchannels: 4,
        num_transmissions: 1,
        reservation_period_slots: 0,
    };

    // Any selection at slot 220 cannot start at subchannels overlapping 0..3
    for _ in 0..15 {
        let grant = engine.select_resources(req.clone()).unwrap();
        if grant.initial.slot == 220 {
            // Overlap check: candidate [start .. start+4) must not overlap [0 .. 4)
            assert!(grant.initial.start_subchannel >= 4);
        }
    }

    assert!(engine.stats().total_rsrp_exclusions > 0);
}

#[test]
fn test_rsrp_boost_under_heavy_reservation_starvation() {
    let mut config = SidelinkPoolConfig::default();
    config.num_subchannels = 3; // Small pool: 3 subchannels
    config.min_candidate_ratio = 0.50; // Require 50% candidates

    let mut engine =
        NrSidelinkMode2Engine::new(config, 100, SensingMode::Full { window_slots: 500 }).unwrap();

    // Ingest heavy reservations on all slots in selection window [102 .. 106]
    for slot in 102..=106 {
        engine
            .ingest_sci_1a(Sci1AReservation {
                sender_id: 100 + slot as u32,
                priority: 0,
                rx_slot: slot,
                start_subchannel: 0,
                num_subchannels: 3,
                res_reservation_period_slots: 0,
                time_gap_retrans_1: 0,
                time_gap_retrans_2: 0,
                sl_rsrp_dbm: -95, // Above base threshold ~ -112 dBm
            })
            .unwrap();
    }

    let req = SelectionRequest {
        priority: 2,
        pdb_slots: 6,
        required_subchannels: 2,
        num_transmissions: 1,
        reservation_period_slots: 0,
    };

    // With boosting, threshold is increased by 3 dB steps until enough candidates pass
    let grant = engine
        .select_resources(req)
        .expect("Selection should succeed via threshold boost");
    assert_eq!(grant.initial.num_subchannels, 2);
    assert!(engine.stats().threshold_boost_events > 0);
}

#[test]
fn test_rel17_18_partial_sensing_filtering() {
    let partial_cfg = PartialSensingConfig {
        periodic_step_slots: 100,
        periodic_sensing_slots: 5, // Only slots with slot % 100 < 5 are sensed
        contiguous_window_slots: 10, // Senses [current_slot - 10, current_slot]
    };

    let mut engine = NrSidelinkMode2Engine::new(
        SidelinkPoolConfig::default(),
        300,
        SensingMode::Partial(partial_cfg),
    )
    .unwrap();

    // Ingest SCI at slot 150 (not in partial sensing: 150 % 100 = 50 >= 5, and 150 < 300 - 10)
    let sci_ignored = Sci1AReservation {
        sender_id: 99,
        priority: 1,
        rx_slot: 150,
        start_subchannel: 0,
        num_subchannels: 5,
        res_reservation_period_slots: 50,
        time_gap_retrans_1: 0,
        time_gap_retrans_2: 0,
        sl_rsrp_dbm: -60,
    };
    engine.ingest_sci_1a(sci_ignored).unwrap();

    // Ingest SCI at slot 202 (202 % 100 = 2 < 5 -> in periodic sensing window)
    let sci_sensed = Sci1AReservation {
        sender_id: 88,
        priority: 1,
        rx_slot: 202,
        start_subchannel: 0,
        num_subchannels: 5,
        res_reservation_period_slots: 50,
        time_gap_retrans_1: 0,
        time_gap_retrans_2: 0,
        sl_rsrp_dbm: -60,
    };
    engine.ingest_sci_1a(sci_sensed).unwrap();

    // Ingest SCI at slot 295 (in contiguous sensing window [290, 300])
    let sci_contiguous = Sci1AReservation {
        sender_id: 77,
        priority: 1,
        rx_slot: 295,
        start_subchannel: 5,
        num_subchannels: 3,
        res_reservation_period_slots: 50,
        time_gap_retrans_1: 0,
        time_gap_retrans_2: 0,
        sl_rsrp_dbm: -60,
    };
    engine.ingest_sci_1a(sci_contiguous).unwrap();

    let req = SelectionRequest {
        priority: 4,
        pdb_slots: 20,
        required_subchannels: 2,
        num_transmissions: 1,
        reservation_period_slots: 0,
    };

    let grant = engine
        .select_resources(req)
        .expect("Partial sensing selection should succeed");
    assert!(grant.initial.slot >= 302);
}

#[test]
fn test_preemption_and_reevaluation() {
    let mut engine = NrSidelinkMode2Engine::new(
        SidelinkPoolConfig::default(),
        100,
        SensingMode::Full { window_slots: 1000 },
    )
    .unwrap();

    let req = SelectionRequest {
        priority: 5, // Lower priority
        pdb_slots: 20,
        required_subchannels: 4,
        num_transmissions: 1,
        reservation_period_slots: 0,
    };

    let grant = engine.select_resources(req).unwrap();
    let tx_slot = grant.initial.slot;
    let tx_subch = grant.initial.start_subchannel;

    // Immediately check preemption: should be Cleared
    let res = engine.check_preemption_and_reevaluation(&grant);
    assert_eq!(res, PreemptionResult::Cleared);

    // Advance slot to 105 (must be <= tx_slot - T_3)
    if tx_slot > 105 + 2 {
        engine.advance_slot(105).unwrap();

        // Ingest higher-priority reservation overlapping the grant
        let sci_preempt = Sci1AReservation {
            sender_id: 999,
            priority: 1,  // Higher priority than grant.priority (5)
            rx_slot: 104, // Received after grant selection slot 100
            start_subchannel: tx_subch,
            num_subchannels: 2,
            res_reservation_period_slots: 0,
            time_gap_retrans_1: 0,
            time_gap_retrans_2: 0,
            sl_rsrp_dbm: -80,
        };

        // We can artificially set rx_slot to a slot matching tx_slot
        let mut sci_conflict = sci_preempt;
        sci_conflict.rx_slot = 104;
        sci_conflict.res_reservation_period_slots = (tx_slot - 104) as u16;
        engine.ingest_sci_1a(sci_conflict).unwrap();

        let check_res = engine.check_preemption_and_reevaluation(&grant);
        match check_res {
            PreemptionResult::Preempted {
                higher_prio_sender,
                higher_prio,
                conflict_slot,
                conflict_subchannel,
            } => {
                assert_eq!(higher_prio_sender, 999);
                assert_eq!(higher_prio, 1);
                assert_eq!(conflict_slot, tx_slot);
                assert_eq!(conflict_subchannel, tx_subch);
            }
            other => panic!("Expected Preempted, got: {other:?}"),
        }
        assert_eq!(engine.stats().preemption_events, 1);
    }
}

#[test]
fn test_reevaluation_invalidation_by_same_or_lower_priority() {
    let mut engine = NrSidelinkMode2Engine::new(
        SidelinkPoolConfig::default(),
        100,
        SensingMode::Full { window_slots: 1000 },
    )
    .unwrap();

    let grant = SelectedGrant {
        initial: SingleGrant {
            slot: 110,
            start_subchannel: 2,
            num_subchannels: 4,
        },
        retransmissions: Vec::new(),
        priority: 2,
        resel_counter: 5,
        reservation_period_slots: 0,
        selection_slot: 100,
    };

    // Engine is at slot 102 (102 + 2 <= 110, so check runs)
    engine.advance_slot(102).unwrap();

    // Peer SCI with priority 3 (lower priority than grant.priority 2)
    // but strong RSRP (-70 dBm) on slot 110, subchannels 3..5 (overlaps 2..6)
    let sci_conflict = Sci1AReservation {
        sender_id: 888,
        priority: 3,
        rx_slot: 110,
        start_subchannel: 3,
        num_subchannels: 2,
        res_reservation_period_slots: 0,
        time_gap_retrans_1: 0,
        time_gap_retrans_2: 0,
        sl_rsrp_dbm: -70,
    };
    engine.ingest_sci_1a(sci_conflict).unwrap();

    let check_res = engine.check_preemption_and_reevaluation(&grant);
    match check_res {
        PreemptionResult::InvalidatedByReevaluation {
            conflict_slot,
            conflict_subchannel,
        } => {
            assert_eq!(conflict_slot, 110);
            assert_eq!(conflict_subchannel, 2);
        }
        other => panic!("Expected InvalidatedByReevaluation, got: {other:?}"),
    }
    assert_eq!(engine.stats().reevaluation_invalidations, 1);
}

#[test]
fn test_reselection_counter_and_probabilistic_keep() {
    let mut config = SidelinkPoolConfig::default();
    config.prob_resource_keep = 1.0; // Force keep

    let mut engine =
        NrSidelinkMode2Engine::new(config, 100, SensingMode::Full { window_slots: 1000 }).unwrap();

    let mut grant = SelectedGrant {
        initial: SingleGrant {
            slot: 110,
            start_subchannel: 0,
            num_subchannels: 2,
        },
        retransmissions: Vec::new(),
        priority: 2,
        resel_counter: 2,
        reservation_period_slots: 20,
        selection_slot: 100,
    };

    // Counter step 1: 2 -> 1, keep=false (not expired)
    assert!(!engine.handle_reselection_counter(&mut grant));
    assert_eq!(grant.resel_counter, 1);

    // Counter step 2: 1 -> 0, prob_keep is 1.0 -> refreshed to [5..15], returns false
    assert!(!engine.handle_reselection_counter(&mut grant));
    assert!(grant.resel_counter >= 5);
    assert_eq!(engine.stats().resource_keep_events, 1);

    // Now test force reselect with prob_resource_keep = 0.0
    let mut config_no_keep = SidelinkPoolConfig::default();
    config_no_keep.prob_resource_keep = 0.0;
    let mut engine_no_keep = NrSidelinkMode2Engine::new(
        config_no_keep,
        100,
        SensingMode::Full { window_slots: 1000 },
    )
    .unwrap();

    grant.resel_counter = 1;
    let trigger = engine_no_keep.handle_reselection_counter(&mut grant);
    assert!(trigger); // Must trigger reselection
    assert_eq!(grant.resel_counter, 0);
    assert_eq!(engine_no_keep.stats().reselection_trigger_events, 1);
}

#[test]
fn test_cbr_sliding_window_calculation() {
    let mut config = SidelinkPoolConfig::default();
    config.cbr_rssi_threshold_dbm = -80;

    let mut engine =
        NrSidelinkMode2Engine::new(config, 0, SensingMode::Full { window_slots: 500 }).unwrap();

    // Initial CBR with no measurements is 0.0
    assert_eq!(engine.calculate_cbr(), 0.0);

    // Record 10 slots of 4 subchannels each: 2 quiet (-90 dBm), 2 busy (-75 dBm)
    for slot in 0..10 {
        engine.record_subchannel_rssi(slot, vec![-90, -90, -75, -75]);
    }

    // 2 busy out of 4 -> 50% CBR
    let cbr = engine.calculate_cbr();
    assert!((cbr - 0.50).abs() < 1e-4);

    // Record 90 more slots all busy (-70 dBm) -> total 100 slots:
    // Slot 0..10: 20 busy / 40 total
    // Slot 10..100: 360 busy / 360 total
    // Overall: 380 busy / 400 total = 95%
    for slot in 10..100 {
        engine.record_subchannel_rssi(slot, vec![-70, -70, -70, -70]);
    }
    let cbr100 = engine.calculate_cbr();
    assert!((cbr100 - 0.95).abs() < 1e-4);
}

#[test]
fn test_wire_pdu_serialization_roundtrip_and_crc() {
    let pdu = NrSidelinkMode2WirePdu {
        slot: 123456789,
        priority: 2,
        selected_subchannel: 4,
        num_subchannels: 3,
        resel_counter: 8,
        reservation_period_slots: 100,
        cbr_scaled: 4560, // 45.60%
        total_candidates: 250,
        retained_candidates: 180,
        boost_iterations: 2,
        preemption_flag: 0,
    };

    let bytes = pdu.to_wire_bytes();
    assert_eq!(bytes.len(), SL_MODE2_WIRE_PDU_SIZE);
    assert_eq!(&bytes[0..4], &SL_MODE2_WIRE_MAGIC);

    // Roundtrip decoding
    let decoded = NrSidelinkMode2WirePdu::from_wire_bytes(&bytes).expect("Decoding must succeed");
    assert_eq!(decoded, pdu);

    // Corrupt one payload byte -> CRC mismatch
    let mut corrupted = bytes;
    corrupted[10] ^= 0x01;
    let err = NrSidelinkMode2WirePdu::from_wire_bytes(&corrupted).unwrap_err();
    match err {
        SlMode2Error::WireCrcMismatch { .. } => (),
        other => panic!("Expected WireCrcMismatch, got: {other:?}"),
    }

    // Corrupt magic header -> WireMagicMismatch
    let mut bad_magic = bytes;
    bad_magic[0] = 0xFF;
    let err = NrSidelinkMode2WirePdu::from_wire_bytes(&bad_magic).unwrap_err();
    match err {
        SlMode2Error::WireMagicMismatch { .. } => (),
        other => panic!("Expected WireMagicMismatch, got: {other:?}"),
    }

    // Truncated buffer -> BufferTooSmall
    let err = NrSidelinkMode2WirePdu::from_wire_bytes(&bytes[0..20]).unwrap_err();
    match err {
        SlMode2Error::BufferTooSmall { expected, actual } => {
            assert_eq!(expected, SL_MODE2_WIRE_PDU_SIZE);
            assert_eq!(actual, 20);
        }
        other => panic!("Expected BufferTooSmall, got: {other:?}"),
    }
}

#[test]
fn test_error_display_and_coverage() {
    let err1 = SlMode2Error::InvalidPriority(9);
    assert!(format!("{err1}").contains("Invalid priority 9"));

    let err2 = SlMode2Error::InvalidSubchannelRange {
        start: 5,
        count: 8,
        pool_size: 10,
    };
    assert!(format!("{err2}").contains("Invalid subchannel range [5..13)"));

    let err3 = SlMode2Error::InvalidPdb(0);
    assert!(format!("{err3}").contains("Invalid Packet Delay Budget 0"));

    let err4 = SlMode2Error::NoCandidateResourcesAvailable {
        requested: 3,
        remaining: 0,
    };
    assert!(format!("{err4}").contains("Insufficient candidate resources"));
}
