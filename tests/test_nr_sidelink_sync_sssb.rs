//! Integration tests for 3GPP Rel-18/19 Sidelink Synchronization (S-SSB) & Sync Protocol Engine.
//!
//! Validates:
//! - S-PSS and S-SSS sequence generation, length, BPSK values, and cross-correlation
//! - Sidelink Identity ($N_{\text{ID}}^{\text{SL}}$) decomposition, composition, and boundaries
//! - MasterInformationBlockSidelink (MIB-SL) bitfield packing and unpacking
//! - CRC-24C parity generation and corruption detection
//! - PSBCH scrambling with $c_{\text{init}} = N_{\text{ID}}^{\text{SL}}$ and transceiver burst encode/decode
//! - 8-tier synchronization source priority arbitration hierarchy (TS 38.213 §16.1)
//! - SL-RSRP hysteresis filtering and ping-pong prevention
//! - Heartbeat watchdog timeout and graceful fallback
//! - High-precision SidelinkClock advancement, DFN wrapping, and PI CFO servo
//! - SyncRef UE periodic S-SSB transmission scheduling
//! - 48-byte binary wire PDU framing, magic bytes, and CRC-16 CCITT integrity
//! - Error formatting and parameter validation

use toy_tcpip::nr_sidelink_sync_sssb::*;

#[test]
fn test_sl_id_decomposition_and_composition() {
    // Boundary values
    let test_ids = [0, 1, 2, 42, 100, 335, 336, 670, 671];
    for &id in &test_ids {
        let (n1, n2) = decompose_sl_id(id).expect("Valid ID should decompose");
        assert!(n1 <= 335);
        assert!(n2 <= 1);
        let recomposed = compose_sl_id(n1, n2).expect("Recomposition should succeed");
        assert_eq!(recomposed, id);
    }

    // Invalid ID > 671
    assert!(decompose_sl_id(672).is_err());
    assert!(compose_sl_id(336, 0).is_err());
    assert!(compose_sl_id(300, 2).is_err());
}

#[test]
fn test_s_pss_sequence_properties_and_correlation() {
    for n_id_2 in 0..=1 {
        let seq = generate_s_pss(n_id_2);
        assert_eq!(seq.len(), S_PSS_LENGTH);
        // All elements must be +/- 1 (BPSK)
        for &val in &seq {
            assert!(val == 1 || val == -1);
        }

        // Test correlation detection
        let mut float_symbols = [0.0f64; S_PSS_LENGTH];
        for (f, &s) in float_symbols.iter_mut().zip(seq.iter()) {
            *f = s as f64;
        }

        let (detected_n2, peak) = correlate_s_pss(&float_symbols);
        assert_eq!(detected_n2, n_id_2);
        assert!(
            (peak - 1.0).abs() < 1e-6,
            "Auto-correlation peak must be 1.0"
        );
    }
}

#[test]
fn test_s_sss_sequence_properties_and_correlation() {
    let test_n1_values = [0, 1, 42, 112, 200, 335];
    for &n_id_1 in &test_n1_values {
        let seq = generate_s_sss(n_id_1);
        assert_eq!(seq.len(), S_SSS_LENGTH);
        for &val in &seq {
            assert!(val == 1 || val == -1);
        }

        let mut float_symbols = [0.0f64; S_SSS_LENGTH];
        for (f, &s) in float_symbols.iter_mut().zip(seq.iter()) {
            *f = s as f64;
        }

        // Test S-SSS correlation with n_id_2 = 1
        let n_id_2 = 1u8;
        let (detected_full_id, peak) = correlate_s_sss(&float_symbols, n_id_2);
        let expected_full_id = 2 * n_id_1 + (n_id_2 as u16);
        assert_eq!(detected_full_id, expected_full_id);
        assert!(
            (peak - 1.0).abs() < 1e-6,
            "Auto-correlation peak must be 1.0"
        );
    }
}

#[test]
fn test_mib_sl_bitfield_packing_and_unpacking() {
    let original = MasterInformationBlockSidelink::new(
        0x0ABC, // TDD config (12 bits)
        512,    // DFN (10 bits)
        7,      // Subframe (4 bits)
        true,   // inCoverage (1 bit)
        2,      // Priority (3 bits)
    )
    .expect("Valid MIB-SL creation");

    let encoded = original.encode_bytes();
    assert_eq!(encoded.len(), 7);

    let decoded = MasterInformationBlockSidelink::decode_bytes(&encoded)
        .expect("Decoded MIB-SL should match");

    assert_eq!(decoded.sl_tdd_config, original.sl_tdd_config);
    assert_eq!(decoded.direct_frame_number, original.direct_frame_number);
    assert_eq!(
        decoded.direct_subframe_number,
        original.direct_subframe_number
    );
    assert_eq!(decoded.in_coverage, original.in_coverage);
    assert_eq!(decoded.sl_ssb_priority, original.sl_ssb_priority);
}

#[test]
fn test_mib_sl_invalid_parameters() {
    // Invalid TDD Config (> 4095)
    assert!(MasterInformationBlockSidelink::new(0x1000, 100, 0, false, 3).is_err());

    // Invalid DFN (>= 1024)
    assert!(MasterInformationBlockSidelink::new(0x0123, 1024, 0, false, 3).is_err());

    // Invalid Subframe (>= 10)
    assert!(MasterInformationBlockSidelink::new(0x0123, 100, 10, false, 3).is_err());

    // Invalid Priority (> 7)
    assert!(MasterInformationBlockSidelink::new(0x0123, 100, 0, false, 8).is_err());
}

#[test]
fn test_crc24c_calculation_and_error_detection() {
    let data1 = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE];
    let crc1 = compute_crc24c(&data1);
    assert!(crc1 <= CRC24C_MASK);

    let data2 = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDF]; // 1 bit flip
    let crc2 = compute_crc24c(&data2);
    assert_ne!(crc1, crc2, "CRC-24C must detect single bit difference");
}

#[test]
fn test_psbch_burst_roundtrip_and_scrambling() {
    let sl_id = 120;
    let mib = MasterInformationBlockSidelink::new(0x0555, 123, 4, true, 1).unwrap();

    let burst =
        SssbTransmissionBurst::new(sl_id, mib, 23.0).expect("S-SSB burst creation should succeed");

    assert_eq!(burst.sl_id, sl_id);
    assert_eq!(burst.psbch_coded_bytes.len(), 10);

    // Decode with matching sl_id
    let decoded_mib = SssbTransmissionBurst::decode_psbch(&burst.psbch_coded_bytes, sl_id)
        .expect("PSBCH decoding with correct sl_id must succeed");
    assert_eq!(decoded_mib.sl_tdd_config, mib.sl_tdd_config);
    assert_eq!(decoded_mib.direct_frame_number, mib.direct_frame_number);
    assert_eq!(
        decoded_mib.direct_subframe_number,
        mib.direct_subframe_number
    );
    assert_eq!(decoded_mib.in_coverage, mib.in_coverage);
    assert_eq!(decoded_mib.sl_ssb_priority, mib.sl_ssb_priority);

    // Decoding with mismatched sl_id should fail CRC check due to descrambling corruption
    let wrong_sl_id = 121;
    let err =
        SssbTransmissionBurst::decode_psbch(&burst.psbch_coded_bytes, wrong_sl_id).unwrap_err();
    match err {
        SlSssbError::Crc24cMismatch { .. } => {}
        other => panic!("Expected CRC mismatch, got: {other:?}"),
    }
}

#[test]
fn test_sync_priority_tier_hierarchy() {
    // Validate strict ordering (P1_Gnss > P2_GNodeB > P3_SyncRefGnss > ... > P8_Autonomous)
    assert!(SyncPriorityTier::P1_Gnss.is_superior_to(SyncPriorityTier::P2_GNodeB));
    assert!(SyncPriorityTier::P2_GNodeB.is_superior_to(SyncPriorityTier::P3_SyncRefGnss));
    assert!(SyncPriorityTier::P3_SyncRefGnss.is_superior_to(SyncPriorityTier::P4_SyncRefGnb));
    assert!(
        SyncPriorityTier::P4_SyncRefGnb.is_superior_to(SyncPriorityTier::P5_MultiHopSyncRefGnss)
    );
    assert!(
        SyncPriorityTier::P5_MultiHopSyncRefGnss
            .is_superior_to(SyncPriorityTier::P6_MultiHopSyncRefGnb)
    );
    assert!(
        SyncPriorityTier::P6_MultiHopSyncRefGnb.is_superior_to(SyncPriorityTier::P7_GnssHistory)
    );
    assert!(SyncPriorityTier::P7_GnssHistory.is_superior_to(SyncPriorityTier::P8_Autonomous));

    // Verify source type mapping
    assert_eq!(
        SyncSourceType::Gnss.priority_tier(),
        SyncPriorityTier::P1_Gnss
    );
    assert_eq!(
        SyncSourceType::GNodeB {
            pci: 1,
            in_coverage: true
        }
        .priority_tier(),
        SyncPriorityTier::P2_GNodeB
    );
    assert_eq!(
        SyncSourceType::SyncRefGnss { sl_id: 10, hops: 1 }.priority_tier(),
        SyncPriorityTier::P3_SyncRefGnss
    );
    assert_eq!(
        SyncSourceType::SyncRefGnb { sl_id: 20, hops: 1 }.priority_tier(),
        SyncPriorityTier::P4_SyncRefGnb
    );
    assert_eq!(
        SyncSourceType::SyncRefGnss { sl_id: 10, hops: 2 }.priority_tier(),
        SyncPriorityTier::P5_MultiHopSyncRefGnss
    );
    assert_eq!(
        SyncSourceType::SyncRefGnb { sl_id: 20, hops: 3 }.priority_tier(),
        SyncPriorityTier::P6_MultiHopSyncRefGnb
    );
    assert_eq!(
        SyncSourceType::GnssHistory {
            elapsed_since_loss_ms: 100
        }
        .priority_tier(),
        SyncPriorityTier::P7_GnssHistory
    );
    assert_eq!(
        SyncSourceType::Autonomous.priority_tier(),
        SyncPriorityTier::P8_Autonomous
    );
}

#[test]
fn test_sync_engine_priority_preemption() {
    let mut config = SssbConfig::default();
    config.reselection_hysteresis_db = 3.0;

    let mut engine = NrSidelinkSyncEngine::new(config).unwrap();

    // 1. Receive P4 source (SyncRef gNB, hop 1) with strong RSRP (-60 dBm)
    let mib1 = MasterInformationBlockSidelink::new(0x0111, 100, 0, true, 2).unwrap();
    let burst1 = SssbTransmissionBurst::new(10, mib1, 23.0).unwrap();
    engine
        .process_rx_sssb_burst(
            10,
            &burst1.psbch_coded_bytes,
            SyncSourceType::SyncRefGnb { sl_id: 10, hops: 1 },
            -60.0,
            50.0,
        )
        .unwrap();

    let active = engine.active_source().expect("Should have active source");
    assert_eq!(active.priority_tier(), SyncPriorityTier::P4_SyncRefGnb);
    assert_eq!(engine.clock().dfn, 100);

    // 2. Receive P1 source (Direct GNSS) with lower RSRP (-90 dBm)
    // Higher priority tier (P1 > P4) must immediately preempt lower tier regardless of RSRP
    let mib_gnss = MasterInformationBlockSidelink::new(0x0222, 200, 0, false, 1).unwrap();
    let burst_gnss = SssbTransmissionBurst::new(1, mib_gnss, 23.0).unwrap();
    engine
        .process_rx_sssb_burst(
            1,
            &burst_gnss.psbch_coded_bytes,
            SyncSourceType::Gnss,
            -90.0,
            0.0,
        )
        .unwrap();

    let active = engine.active_source().expect("Should switch to GNSS");
    assert_eq!(active.priority_tier(), SyncPriorityTier::P1_Gnss);
    assert_eq!(engine.clock().dfn, 200);
}

#[test]
fn test_sync_engine_reselection_hysteresis() {
    let mut config = SssbConfig::default();
    config.reselection_hysteresis_db = 4.0; // 4 dB hysteresis

    let mut engine = NrSidelinkSyncEngine::new(config).unwrap();

    // Source A (P3 SyncRef GNSS, -70 dBm)
    let mib_a = MasterInformationBlockSidelink::new(0x0100, 50, 0, false, 2).unwrap();
    let burst_a = SssbTransmissionBurst::new(100, mib_a, 23.0).unwrap();
    engine
        .process_rx_sssb_burst(
            100,
            &burst_a.psbch_coded_bytes,
            SyncSourceType::SyncRefGnss {
                sl_id: 100,
                hops: 1,
            },
            -70.0,
            10.0,
        )
        .unwrap();

    assert_eq!(engine.active_source().unwrap().sl_id, 100);

    // Source B in same tier (P3 SyncRef GNSS) with -68 dBm (+2 dB better, less than 4 dB hysteresis)
    let mib_b = MasterInformationBlockSidelink::new(0x0200, 60, 0, false, 2).unwrap();
    let burst_b = SssbTransmissionBurst::new(200, mib_b, 23.0).unwrap();
    engine
        .process_rx_sssb_burst(
            200,
            &burst_b.psbch_coded_bytes,
            SyncSourceType::SyncRefGnss {
                sl_id: 200,
                hops: 1,
            },
            -68.0,
            15.0,
        )
        .unwrap();

    // Should stay on Source A due to hysteresis
    assert_eq!(engine.active_source().unwrap().sl_id, 100);

    // Source B improves to -64 dBm (+6 dB better, exceeds 4 dB hysteresis)
    // Send multiple frames to allow EMA filtered SL-RSRP to converge
    for _ in 0..10 {
        engine
            .process_rx_sssb_burst(
                200,
                &burst_b.psbch_coded_bytes,
                SyncSourceType::SyncRefGnss {
                    sl_id: 200,
                    hops: 1,
                },
                -64.0,
                15.0,
            )
            .unwrap();
    }

    // Now should switch to Source B
    assert_eq!(engine.active_source().unwrap().sl_id, 200);
}

#[test]
fn test_sync_engine_watchdog_timeout_and_fallback() {
    let mut config = SssbConfig::default();
    config.sync_loss_timeout_ms = 100; // 100 ms timeout

    let mut engine = NrSidelinkSyncEngine::new(config).unwrap();

    // Register active source
    let mib = MasterInformationBlockSidelink::new(0x0111, 10, 0, true, 2).unwrap();
    let burst = SssbTransmissionBurst::new(50, mib, 23.0).unwrap();
    engine
        .process_rx_sssb_burst(
            50,
            &burst.psbch_coded_bytes,
            SyncSourceType::SyncRefGnb { sl_id: 50, hops: 1 },
            -65.0,
            0.0,
        )
        .unwrap();

    assert!(engine.active_source().is_some());

    // Advance clock past 100 ms (at mu=1, 0.5 ms per slot -> 220 slots = 110 ms)
    for _ in 0..220 {
        engine.advance_slot();
    }

    // Source should be dropped due to timeout
    assert!(engine.active_source().is_none());
    assert_eq!(engine.stats().sync_loss_timeouts, 1);
}

#[test]
fn test_sidelink_clock_advancement_and_dfn_wrap() {
    let mut clock = SidelinkClock::new(1).unwrap(); // mu=1 (2 slots/subframe)
    assert_eq!(clock.slots_per_subframe, 2);

    // Advance 20 slots (10 subframes = 1 full frame = 1 DFN)
    for _ in 0..20 {
        clock.advance_slot();
    }
    assert_eq!(clock.dfn, 1);
    assert_eq!(clock.subframe, 0);
    assert_eq!(clock.slot, 0);

    // Set DFN to 1023 and advance 20 slots to verify wrap-around to 0
    clock.dfn = 1023;
    for _ in 0..20 {
        clock.advance_slot();
    }
    assert_eq!(clock.dfn, 0);
}

#[test]
fn test_cfo_servo_tracking() {
    let mut clock = SidelinkClock::new(0).unwrap();
    assert_eq!(clock.cfo_hz, 0.0);

    // Apply repeated CFO observations of 100 Hz
    for _ in 0..10 {
        clock.adjust_cfo(100.0);
    }
    assert!((clock.cfo_hz - 100.0).abs() < 1.0);
    assert!(clock.timing_drift_ppm > 0.0);
}

#[test]
fn test_syncref_transmission_burst_scheduling() {
    let mut config = SssbConfig::default();
    config.syncref_ue_capable = true;
    config.sssb_periodicity_ms = 160; // 16 frames
    config.local_sl_id = 99;

    let mut engine = NrSidelinkSyncEngine::new(config).unwrap();

    // At slot 0 (DFN 0, SF 0, Slot 0), S-SSB transmission should trigger
    let burst_opt = engine.advance_slot();
    assert!(burst_opt.is_some());
    let burst = burst_opt.unwrap();
    assert_eq!(burst.sl_id, 99);
    assert_eq!(engine.stats().sssb_frames_transmitted, 1);
}

#[test]
fn test_wire_pdu_serialization_roundtrip_and_crc() {
    let pdu = NrSidelinkSssbWirePdu {
        in_coverage: true,
        is_syncref: true,
        dfn: 777,
        subframe: 5,
        slot: 1,
        numerology_mu: 1,
        sl_id: 345,
        priority_tier: SyncPriorityTier::P3_SyncRefGnss,
        hops: 1,
        rsrp_tenth_dbm: -755, // -75.5 dBm
        cfo_hz: 125,
        mib_raw: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77],
    };

    let serialized = pdu.serialize();
    assert_eq!(serialized.len(), SL_SSSB_WIRE_PDU_SIZE);

    let deserialized =
        NrSidelinkSssbWirePdu::deserialize(&serialized).expect("Deserialization should succeed");

    assert_eq!(deserialized.in_coverage, pdu.in_coverage);
    assert_eq!(deserialized.is_syncref, pdu.is_syncref);
    assert_eq!(deserialized.dfn, pdu.dfn);
    assert_eq!(deserialized.subframe, pdu.subframe);
    assert_eq!(deserialized.slot, pdu.slot);
    assert_eq!(deserialized.numerology_mu, pdu.numerology_mu);
    assert_eq!(deserialized.sl_id, pdu.sl_id);
    assert_eq!(deserialized.priority_tier, pdu.priority_tier);
    assert_eq!(deserialized.hops, pdu.hops);
    assert_eq!(deserialized.rsrp_tenth_dbm, pdu.rsrp_tenth_dbm);
    assert_eq!(deserialized.cfo_hz, pdu.cfo_hz);
    assert_eq!(deserialized.mib_raw, pdu.mib_raw);

    // Corrupt magic bytes
    let mut bad_magic = serialized;
    bad_magic[0] = 0xFF;
    assert!(NrSidelinkSssbWirePdu::deserialize(&bad_magic).is_err());

    // Corrupt CRC
    let mut bad_crc = serialized;
    bad_crc[47] ^= 0x01;
    let err = NrSidelinkSssbWirePdu::deserialize(&bad_crc).unwrap_err();
    match err {
        SlSssbError::WireCrcMismatch { .. } => {}
        other => panic!("Expected WireCrcMismatch, got {other:?}"),
    }
}

#[test]
fn test_error_display_and_coverage() {
    let errs = [
        SlSssbError::InvalidSidelinkId(700),
        SlSssbError::InvalidDfn(1024),
        SlSssbError::InvalidSubframe(10),
        SlSssbError::InvalidPriority(8),
        SlSssbError::InvalidNumerology(4),
        SlSssbError::InvalidTddConfig(0x1FFF),
        SlSssbError::InvalidCorrelationThreshold("test".to_string()),
        SlSssbError::Crc24cMismatch {
            expected: 1,
            actual: 2,
        },
        SlSssbError::BufferTooSmall {
            expected: 48,
            actual: 30,
        },
        SlSssbError::WireMagicMismatch {
            expected: [1, 2, 3, 4],
            actual: [0, 0, 0, 0],
        },
        SlSssbError::WireCrcMismatch {
            expected: 10,
            actual: 20,
        },
        SlSssbError::NoActiveSyncSource,
        SlSssbError::CandidateNotFound("cand1".to_string()),
        SlSssbError::SyncSourceExpired {
            source_desc: "src".to_string(),
            elapsed_ms: 500,
        },
        SlSssbError::ClockDriftOutOfRange { drift_ppm: 50.0 },
        SlSssbError::InvalidConfiguration("config error".to_string()),
    ];

    for e in &errs {
        let msg = format!("{e}");
        assert!(!msg.is_empty());
    }
}
