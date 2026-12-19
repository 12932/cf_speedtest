use super::*;

const TEST_SERVER: &str = "https://speed.cloudflare.com";
const TEST_CIPHER: TlsCipher = TlsCipher::Chacha20Poly1305;

#[test]
fn test_reachability() {
    get_meta_info(TEST_SERVER, TEST_CIPHER)
        .expect("Couldn't reach Cloudflare, please check your internet connection");
}

#[test]
fn test_server_location_is_known() {
    let (_country, colo) = get_meta_info(TEST_SERVER, TEST_CIPHER).expect("Couldn't get meta info");

    let colo_info = locations::lookup_iata(&colo)
        .unwrap_or_else(|| panic!("Colo code '{}' not found in IATA_TO_CITY_COUNTRY", colo));

    locations::lookup_country(colo_info.1).unwrap_or_else(|| {
        panic!(
            "Country code '{}' not found in CCA2_TO_COUNTRY_NAME",
            colo_info.1
        )
    });
}

#[test]
fn test_location_tables_sorted_and_unique() {
    // Lookups use binary search, so each table must be strictly ascending by key
    for w in locations::IATA_TO_CITY_COUNTRY.windows(2) {
        assert!(
            w[0].0 < w[1].0,
            "IATA_TO_CITY_COUNTRY out of order or duplicate at '{}'",
            w[1].0
        );
    }
    for w in locations::CCA2_TO_COUNTRY_NAME.windows(2) {
        assert!(
            w[0].0 < w[1].0,
            "CCA2_TO_COUNTRY_NAME out of order or duplicate at '{}'",
            w[1].0
        );
    }
}

#[test]
fn test_location_lookups() {
    assert_eq!(locations::lookup_iata("PER"), Some(("Perth", "AU")));
    assert_eq!(locations::lookup_country("AU"), Some("Australia"));
    assert_eq!(locations::lookup_country("T1"), Some("Tor Network"));
    assert_eq!(locations::lookup_iata("ZZZ"), None);
    assert_eq!(locations::lookup_country("ZZ"), None);
    // every colo's country code must resolve to a name
    for (iata, (_, cc)) in locations::IATA_TO_CITY_COUNTRY {
        assert!(
            locations::lookup_country(cc).is_some(),
            "{iata} has unknown country '{cc}'"
        );
    }
}

#[test]
fn test_download() {
    const BYTES_TO_REQUEST: usize = 1024;
    let total_bytes_counter = Arc::new(AtomicUsize::new(0));
    let exit_signal = Arc::new(AtomicBool::new(false));

    let total_downloaded_bytes_counter = Arc::clone(&total_bytes_counter);
    let exit_signal_clone = Arc::clone(&exit_signal);

    let _handle = std::thread::spawn(move || {
        download_test(
            TEST_SERVER,
            TEST_CIPHER,
            BYTES_TO_REQUEST,
            &total_downloaded_bytes_counter,
            &exit_signal_clone,
        )
        .ok();
    });

    for _ in 0..10 {
        std::thread::sleep(std::time::Duration::from_millis(1000));
        if total_bytes_counter.load(Ordering::SeqCst) >= BYTES_TO_REQUEST {
            break;
        }
    }

    assert!(total_bytes_counter.load(Ordering::SeqCst) >= BYTES_TO_REQUEST);

    exit_signal.store(true, Ordering::SeqCst);
    let _ = _handle.join();
}

#[test]
fn test_upload() {
    const BYTES_TO_UPLOAD: usize = 1024;
    let upload_counter = Arc::new(AtomicUsize::new(0));
    let exit_signal = Arc::new(AtomicBool::new(false));

    let total_bytes_uploaded_counter = Arc::clone(&upload_counter);
    let exit_signal_clone = Arc::clone(&exit_signal);

    let _handle = std::thread::spawn(move || {
        upload_test(
            TEST_SERVER,
            TEST_CIPHER,
            BYTES_TO_UPLOAD,
            &total_bytes_uploaded_counter,
            &exit_signal_clone,
        )
        .ok();
    });

    for _ in 0..10 {
        std::thread::sleep(std::time::Duration::from_millis(1000));
        if upload_counter.load(Ordering::SeqCst) >= BYTES_TO_UPLOAD {
            break;
        }
    }

    assert!(upload_counter.load(Ordering::SeqCst) >= BYTES_TO_UPLOAD);

    exit_signal.store(true, Ordering::SeqCst);
    let _ = _handle.join();
}

#[test]
fn test_get_appropriate_byte_unit() {
    assert_eq!(
        get_appropriate_byte_unit(100),
        ("100.00  B".to_string(), "800.00  b".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1015),
        ("1015.00  B".to_string(), "8.12 kb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(2048),
        ("2.00 KB".to_string(), "16.00 kb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1048576),
        ("1.00 MB".to_string(), "8.00 mb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1073741824),
        ("1.00 GB".to_string(), "8.00 gb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1099511627776),
        ("1.00 TB".to_string(), "8.00 tb".to_string())
    );

    assert_eq!(
        get_appropriate_byte_unit(1023),
        ("1023.00  B".to_string(), "8.18 kb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1024),
        ("1.00 KB".to_string(), "8.00 kb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(12939428),
        ("12.34 MB".to_string(), "98.72 mb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(814811),
        ("795.71 KB".to_string(), "6.37 mb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1024 * 1024),
        ("1.00 MB".to_string(), "8.00 mb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1024 * 1024 * 1024),
        ("1.00 GB".to_string(), "8.00 gb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1024 * 1024 * 1024 * 1024),
        ("1.00 TB".to_string(), "8.00 tb".to_string())
    );
    assert_eq!(
        get_appropriate_byte_unit(1024 * 1024 * 1024 * 1024 * 1024),
        ("1024.00 TB".to_string(), "8.19 pb".to_string())
    );
}

#[test]
fn test_compute_jitter() {
    // [10, 12, 14, 11, 13] -> skip first -> [12, 14, 11, 13]
    // diffs: |14-12|=2, |11-14|=3, |13-11|=2 -> avg = 7/3 = 2.33ms
    let samples = vec![
        Duration::from_millis(10),
        Duration::from_millis(12),
        Duration::from_millis(14),
        Duration::from_millis(11),
        Duration::from_millis(13),
    ];
    let jitter = compute_jitter(&samples);
    // 7ms / 3 = 2.333ms
    assert!(jitter.as_micros() >= 2333 && jitter.as_micros() <= 2334);
}

#[test]
fn test_compute_jitter_too_few_samples() {
    // 2 or fewer samples -> ZERO
    assert_eq!(compute_jitter(&[]), Duration::ZERO);
    assert_eq!(compute_jitter(&[Duration::from_millis(10)]), Duration::ZERO);
    assert_eq!(
        compute_jitter(&[Duration::from_millis(10), Duration::from_millis(20)]),
        Duration::ZERO
    );
}

#[test]
fn test_compute_jitter_stable_connection() {
    // All samples identical after dropping first -> jitter is 0
    let samples = vec![
        Duration::from_millis(50),
        Duration::from_millis(10),
        Duration::from_millis(10),
        Duration::from_millis(10),
    ];
    assert_eq!(compute_jitter(&samples), Duration::ZERO);
}

#[test]
fn test_compute_statistics() {
    let mut data = vec![10, 20, 30, 40, 50];
    let (median, average, p90, p99, min, max) = compute_statistics(&mut data);
    assert_eq!(median, 30.0);
    assert_eq!(average, 30.0);
    assert_eq!(min, 10);
    assert_eq!(max, 50);
    assert_eq!(p90, 50);
    assert_eq!(p99, 50);
}

#[test]
fn test_compute_statistics_even_count() {
    let mut data = vec![10, 20, 30, 40];
    let (median, average, _, _, _, _) = compute_statistics(&mut data);
    assert_eq!(median, 25.0);
    assert_eq!(average, 25.0);
}

#[test]
fn test_compute_statistics_empty() {
    let mut data: Vec<usize> = vec![];
    let (median, average, p90, p99, min, max) = compute_statistics(&mut data);
    assert_eq!(median, 0.0);
    assert_eq!(average, 0.0);
    assert_eq!(p90, 0);
    assert_eq!(p99, 0);
    assert_eq!(min, 0);
    assert_eq!(max, 0);
}

#[test]
fn test_bps_to_mbps() {
    // 1,000,000 bytes/sec = 8 Mbps
    assert!((SpeedtestResult::bps_to_mbps(1_000_000) - 8.0).abs() < 0.001);
    // 0 bytes/sec = 0 Mbps
    assert_eq!(SpeedtestResult::bps_to_mbps(0), 0.0);
    // 125,000 bytes/sec = 1 Mbps
    assert!((SpeedtestResult::bps_to_mbps(125_000) - 1.0).abs() < 0.001);
}

fn make_test_speedtest_result() -> SpeedtestResult {
    SpeedtestResult {
        timestamp: "2026-04-10 15:30:00 AWST".to_string(),
        server_iata: "PER".to_string(),
        server_city: "Perth".to_string(),
        server_country: "Australia".to_string(),
        user_country: "Australia".to_string(),
        latency_ms: 12.34,
        jitter_ms: 1.56,
        download_median_bps: 10_000_000,
        download_avg_bps: 9_500_000,
        download_p90_bps: 11_000_000,
        upload_median_bps: 2_000_000,
        upload_avg_bps: 1_900_000,
        upload_p90_bps: 2_200_000,
        udp: None,
        protocol: "tcp",
    }
}

#[test]
fn test_build_speedtest_result() {
    let preamble = PreambleData {
        timestamp: "2026-04-10 15:30:00 AWST".to_string(),
        user_country_full: "Australia".to_string(),
        server_iata: "PER".to_string(),
        server_city: "Perth".to_string(),
        server_country: "Australia".to_string(),
        latency: Duration::from_millis(12),
        jitter: Duration::from_micros(1560),
        udp_ping: None,
    };

    let test_results = TestResults {
        down_measurements: vec![9_000_000, 10_000_000, 11_000_000],
        up_measurements: vec![1_800_000, 2_000_000, 2_200_000],
        download_completed: true,
        upload_completed: true,
    };

    let result = build_speedtest_result(&preamble, &test_results, None);

    assert_eq!(result.server_iata, "PER");
    assert_eq!(result.protocol, "tcp");
    assert_eq!(result.user_country, "Australia");
    assert!(result.latency_ms > 0.0);
    assert!(result.download_median_bps > 0);
    assert!(result.upload_median_bps > 0);
}

#[test]
fn test_json_output_is_valid() {
    let result = make_test_speedtest_result();

    // Capture the JSON output
    let mut json = String::new();
    json.push_str(&format!(
        r#"{{"version":"cf_speedtest {}","timestamp":"{}","server_iata":"{}","server_city":"{}","server_country":"{}","user_country":"{}","latency_ms":{:.2},"jitter_ms":{:.2},"download_median_bps":{},"download_avg_bps":{},"download_p90_bps":{},"upload_median_bps":{},"upload_avg_bps":{},"upload_p90_bps":{}}}"#,
        env!("CARGO_PKG_VERSION"),
        result.timestamp,
        result.server_iata,
        result.server_city,
        result.server_country,
        result.user_country,
        result.latency_ms,
        result.jitter_ms,
        result.download_median_bps,
        result.download_avg_bps,
        result.download_p90_bps,
        result.upload_median_bps,
        result.upload_avg_bps,
        result.upload_p90_bps,
    ));

    // Verify key fields are present and parseable
    assert!(json.contains("\"version\":\"cf_speedtest "));
    assert!(json.contains("\"timestamp\":\"2026-04-10 15:30:00 AWST\""));
    assert!(json.contains("\"server_iata\":\"PER\""));
    assert!(json.contains("\"latency_ms\":12.34"));
    assert!(json.contains("\"jitter_ms\":1.56"));
    assert!(json.contains("\"download_median_bps\":10000000"));
    assert!(json.contains("\"upload_median_bps\":2000000"));
}

#[test]
fn test_csv_output_has_correct_field_count() {
    let header = "version,timestamp,server_iata,server_city,server_country,user_country,latency_ms,jitter_ms,download_median_bps,download_avg_bps,download_p90_bps,download_median_mbps,download_avg_mbps,download_p90_mbps,upload_median_bps,upload_avg_bps,upload_p90_bps,upload_median_mbps,upload_avg_mbps,upload_p90_mbps";
    let header_count = header.split(',').count();
    assert_eq!(header_count, 20);

    let result = make_test_speedtest_result();
    let row = format!(
        "\"cf_speedtest {}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",{:.2},{:.2},{},{},{},{:.2},{:.2},{:.2},{},{},{},{:.2},{:.2},{:.2}",
        env!("CARGO_PKG_VERSION"),
        result.timestamp,
        result.server_iata,
        result.server_city,
        result.server_country,
        result.user_country,
        result.latency_ms,
        result.jitter_ms,
        result.download_median_bps,
        result.download_avg_bps,
        result.download_p90_bps,
        SpeedtestResult::bps_to_mbps(result.download_median_bps),
        SpeedtestResult::bps_to_mbps(result.download_avg_bps),
        SpeedtestResult::bps_to_mbps(result.download_p90_bps),
        result.upload_median_bps,
        result.upload_avg_bps,
        result.upload_p90_bps,
        SpeedtestResult::bps_to_mbps(result.upload_median_bps),
        SpeedtestResult::bps_to_mbps(result.upload_avg_bps),
        SpeedtestResult::bps_to_mbps(result.upload_p90_bps),
    );
    let row_count = row.split(',').count();
    assert_eq!(row_count, header_count);
}

#[test]
fn test_cipher_parsing() {
    assert_eq!(
        "chacha20".parse::<TlsCipher>().unwrap(),
        TlsCipher::Chacha20Poly1305
    );
    assert_eq!(
        "ChaCha20".parse::<TlsCipher>().unwrap(),
        TlsCipher::Chacha20Poly1305
    );
    assert_eq!("aes128".parse::<TlsCipher>().unwrap(), TlsCipher::Aes128Gcm);
    assert_eq!(
        "AES128GCM".parse::<TlsCipher>().unwrap(),
        TlsCipher::Aes128Gcm
    );
    assert!("aes256".parse::<TlsCipher>().is_err());
    assert!("".parse::<TlsCipher>().is_err());
}

#[test]
fn test_format_validation() {
    let mut args = UserArgs {
        download_threads: 8,
        upload_threads: 8,
        download_only: false,
        upload_only: false,
        bytes_to_download: 50 * 1024 * 1024,
        bytes_to_upload: 50 * 1024 * 1024,
        test_duration_seconds: 12,
        format: Some("json".to_string()),
        no_header: false,
        server: "https://speed.cloudflare.com".to_string(),
        cipher: "chacha20".to_string(),
        ..UserArgs::default()
    };
    assert!(args.validate().is_ok());

    let mut args_csv = UserArgs {
        format: Some("csv".to_string()),
        ..args.clone()
    };
    assert!(args_csv.validate().is_ok());

    let mut args_none = UserArgs {
        format: None,
        ..args.clone()
    };
    assert!(args_none.validate().is_ok());

    let mut args_bad = UserArgs {
        format: Some("xml".to_string()),
        ..args.clone()
    };
    assert!(args_bad.validate().is_err());
}

#[test]
fn test_format_case_insensitive() {
    let mut args = UserArgs {
        download_threads: 8,
        upload_threads: 8,
        download_only: false,
        upload_only: false,
        bytes_to_download: 50 * 1024 * 1024,
        bytes_to_upload: 50 * 1024 * 1024,
        test_duration_seconds: 12,
        format: Some("JSON".to_string()),
        no_header: false,
        server: "https://speed.cloudflare.com".to_string(),
        cipher: "chacha20".to_string(),
        ..UserArgs::default()
    };
    assert!(args.validate().is_ok());
    assert_eq!(args.format.as_deref(), Some("json"));

    let mut args_csv = UserArgs {
        format: Some("CsV".to_string()),
        ..args.clone()
    };
    assert!(args_csv.validate().is_ok());
    assert_eq!(args_csv.format.as_deref(), Some("csv"));
}

fn parse_run(args: &[&str]) -> UserArgs {
    match UserArgs::parse(args.iter().copied()).expect("should parse") {
        args::ParsedArgs::Run(a) => a,
        args::ParsedArgs::Help => panic!("unexpected help"),
    }
}

#[test]
fn test_args_defaults() {
    assert_eq!(parse_run(&[]), UserArgs::default());
    let d = UserArgs::default();
    assert_eq!(d.download_threads, 8);
    assert_eq!(d.upload_threads, 8);
    assert_eq!(d.bytes_to_download, 100 * 1024 * 1024);
    assert_eq!(d.bytes_to_upload, 50 * 1024 * 1024);
    assert_eq!(d.test_duration_seconds, 12);
    assert_eq!(d.server, "https://speedtest.obscenegaming.net");
    assert_eq!(d.cipher, "auto");
}

#[test]
fn test_args_every_flag() {
    let a = parse_run(&[
        "--download-threads",
        "3",
        "--upload-threads",
        "5",
        "-d",
        "-u",
        "--bytes-to-download",
        "1000",
        "--bytes-to-upload",
        "2000",
        "--test-duration-seconds",
        "7",
        "--format",
        "csv",
        "--no-header",
        "--server",
        "https://example.com",
        "--cipher",
        "aes128",
    ]);
    let expected = UserArgs {
        download_threads: 3,
        upload_threads: 5,
        download_only: true,
        upload_only: true,
        bytes_to_download: 1000,
        bytes_to_upload: 2000,
        test_duration_seconds: 7,
        format: Some("csv".to_string()),
        no_header: true,
        server: "https://example.com".to_string(),
        cipher: "aes128".to_string(),
        ..UserArgs::default()
    };
    assert_eq!(a, expected);
    let long = parse_run(&["--download-only", "--upload-only"]);
    assert!(long.download_only && long.upload_only);
}

#[test]
fn test_args_equals_form() {
    let a = parse_run(&[
        "--download-threads=4",
        "--server=https://a.b/c?x=1",
        "--format=json",
    ]);
    assert_eq!(a.download_threads, 4);
    assert_eq!(a.server, "https://a.b/c?x=1");
    assert_eq!(a.format.as_deref(), Some("json"));
}

#[test]
fn test_args_help() {
    for h in ["--help", "-h", "help"] {
        assert_eq!(UserArgs::parse([h]), Ok(args::ParsedArgs::Help));
    }
    assert!(args::help_text("cf_speedtest").starts_with("Usage: cf_speedtest "));
}

#[test]
fn test_args_errors() {
    assert_eq!(
        UserArgs::parse(["--bogus"]),
        Err("Unrecognized argument: --bogus".to_string())
    );
    assert_eq!(
        UserArgs::parse(["--download-threads"]),
        Err("No value provided for option '--download-threads'.".to_string())
    );
    assert_eq!(
        UserArgs::parse(["--download-threads", "abc"]),
        Err("Error parsing option '--download-threads' with value 'abc': invalid digit found in string".to_string())
    );
    assert!(UserArgs::parse(["--no-header=1"]).is_err());
    assert!(UserArgs::parse(["--upload-threads", "-1"]).is_err());
}

#[test]
fn test_args_udp_flags() {
    let d = UserArgs::default();
    assert!(!d.udp);
    assert_eq!(d.udp_server, "speedtest-udp.obscenegaming.net:443");
    assert_eq!(d.udp_streams, None);
    assert_eq!(d.udp_rate_mbps, None);

    let a = parse_run(&[
        "--udp",
        "--udp-server",
        "127.0.0.1:9443",
        "--udp-streams=2",
        "--udp-rate",
        "12.5",
    ]);
    assert!(a.udp);
    assert_eq!(a.udp_server, "127.0.0.1:9443");
    assert_eq!(a.udp_streams, Some(2));
    assert_eq!(a.udp_rate_mbps, Some(12.5));

    assert!(UserArgs::parse(["--udp=1"]).is_err());
    assert!(UserArgs::parse(["--udp-only"]).is_err());
    for bad in [
        &["--udp-streams", "0"][..],
        &["--udp-streams", "65"][..],
        &["--udp-rate", "0"][..],
        &["--udp-rate", "-3"][..],
        &["--udp-rate", "NaN"][..],
        &["--udp-server", "no-port.example.com"][..],
    ] {
        let mut a = parse_run(bad);
        assert!(a.validate().is_err(), "{bad:?} should fail validation");
    }
}

#[test]
fn test_udp_rate_defaults() {
    assert_eq!(udp_rate_bps(Some(10.0)), Some(10_000_000));
    assert_eq!(udp_rate_bps(None), None);
}

fn make_udp_report() -> udp::UdpReport {
    udp::UdpReport {
        ping: udp::PingResult {
            sent: 50,
            received: 48,
            server_received: Some(49),
            rtts: vec![Duration::from_millis(12); 48],
        },
        download: Some(udp::UdpThroughput {
            samples: vec![1_000_000, 1_000_000, 1_000_000],
            packets_sent: 1000,
            packets_received: 990,
            reordered: 0,
            sent_estimated: false,
        }),
        upload: None,
    }
}

#[test]
fn test_udp_preamble_uses_probes() {
    let mut preamble = PreambleData {
        timestamp: String::new(),
        user_country_full: String::new(),
        server_iata: String::new(),
        server_city: String::new(),
        server_country: String::new(),
        latency: Duration::ZERO,
        jitter: Duration::ZERO,
        udp_ping: None,
    };
    let report = make_udp_report();
    apply_udp_ping(&mut preamble, report.ping.clone());
    assert_eq!(preamble.latency, Duration::from_millis(12));
    assert_eq!(preamble.jitter, Duration::ZERO);
    assert!(preamble.udp_ping.is_some());

    // structured output takes latency and throughput from the UDP run
    let results = TestResults {
        down_measurements: report.download.as_ref().unwrap().samples.clone(),
        ..Default::default()
    };
    let r = build_speedtest_result(&preamble, &results, Some(&report));
    assert_eq!(r.latency_ms, 12.0);
    assert_eq!(r.protocol, "udp");
    assert_eq!(r.download_median_bps, 1_000_000);
    let u = r.udp.as_ref().unwrap();
    assert!((u.packet_loss_pct - 4.0).abs() < 1e-9);
    assert!((u.packet_loss_up_pct.unwrap() - 2.0).abs() < 1e-9);
    assert!((u.packet_loss_down_pct.unwrap() - 100.0 / 49.0).abs() < 1e-9);
    assert!((u.download_loss_pct.unwrap() - 1.0).abs() < 1e-9);
    assert!(u.upload_loss_pct.is_none());
}

#[test]
fn test_udp_json_and_csv() {
    let u = UdpExtras::from(&make_udp_report());
    let json = udp_json(&u);
    assert!(json.starts_with(",\n  \"packet_loss_pct\": 4.00"));
    assert!(json.contains("\"upload_loss_pct\": null"));

    // header and row add the same number of columns
    let csv = udp_csv(&u);
    assert_eq!(
        csv.matches(',').count(),
        UDP_CSV_HEADER.matches(',').count()
    );
    assert!(csv.starts_with(",4.00,"));
    assert!(
        csv.ends_with(','),
        "missing upload leaves an empty column: {csv}"
    );
}

fn step(target_mbps: u64, delivered_mbps: u64, loss_pct: f64) -> udp::SearchStep {
    udp::SearchStep {
        target_bps: target_mbps * 1_000_000,
        delivered_bps: delivered_mbps * 1_000_000,
        loss_pct,
        flows: 1,
        retry: udp::Retry::No,
    }
}

#[test]
fn test_udp_search_step_clean() {
    assert!(step(100, 99, 0.0).clean());
    assert!(!step(100, 99, 2.0).clean(), "too much loss");
    assert!(
        !step(100, 80, 0.0).clean(),
        "most of the target never arrived"
    );
}

#[test]
fn test_udp_rate_from_steps() {
    // the path topped out near 250: the first unclean step shows what it carried
    let steps = [
        step(10, 10, 0.0),
        step(20, 20, 0.0),
        step(40, 40, 0.0),
        step(80, 80, 0.0),
        step(160, 159, 0.1),
        step(320, 250, 22.0),
    ];
    assert_eq!(udp::rate_from_steps(&steps), 225_000_000);

    // never worse than the best clean target
    let steps = [step(160, 160, 0.0), step(320, 100, 60.0)];
    assert_eq!(udp::rate_from_steps(&steps), 160_000_000);

    // no limit found before the ceiling: use the last target
    let steps = [step(10, 10, 0.0), step(20, 20, 0.0)];
    assert_eq!(udp::rate_from_steps(&steps), 20_000_000);
}

#[test]
fn test_udp_flows_for() {
    assert_eq!(udp::flows_for(10_000_000, 40_000_000, None), 1);
    assert_eq!(udp::flows_for(40_000_000, 40_000_000, None), 1);
    assert_eq!(udp::flows_for(41_000_000, 40_000_000, None), 2);
    assert_eq!(udp::flows_for(20_000_000, 8_000_000, None), 3);
    assert_eq!(
        udp::flows_for(100_000_000_000, 40_000_000, None),
        udp::MAX_FLOWS
    );
    assert_eq!(udp::flows_for(1_000_000_000, 40_000_000, Some(3)), 3);
}

#[test]
fn test_localtime_civil_round_trip() {
    use crate::localtime::{civil_from_days, days_from_civil};
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(civil_from_days(-1), (1969, 12, 31));
    assert_eq!(days_from_civil(2000, 2, 29), 11_016);
    assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    assert_eq!(civil_from_days(24_855), (2038, 1, 19));
    assert_eq!(days_from_civil(1900, 3, 1), -25_508);
    // every day from 1600 to 2400
    for z in -135_140..157_000 {
        let (y, m, d) = civil_from_days(z);
        assert_eq!(days_from_civil(y, m, d), z, "{y}-{m}-{d}");
    }
}

#[test]
fn test_localtime_format() {
    use crate::localtime::format_timestamp;
    assert_eq!(format_timestamp(0, 0), "1970-01-01 00:00:00 +00:00");
    // 2026-12-19 10:33:23 at +11:00
    assert_eq!(
        format_timestamp(1_797_676_403, 39_600),
        "2026-12-19 10:33:23 +11:00"
    );
    assert_eq!(format_timestamp(-1, -12_600), "1969-12-31 23:59:59 -03:30");
    assert_eq!(
        format_timestamp(1_709_164_800 + 86_399, 20_700),
        "2024-02-29 23:59:59 +05:45"
    );
}

#[test]
fn test_localtime_now_is_sane() {
    let (local, offset) = crate::localtime::now();
    let utc = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // every zone in use today is a multiple of 15 minutes and within -12:00..=+14:00
    assert_eq!(offset % 900, 0, "offset {offset}");
    assert!(
        (-12 * 3600..=14 * 3600).contains(&offset),
        "offset {offset}"
    );
    assert!((local - offset - utc).abs() <= 2);
    let s = crate::localtime::now_string();
    assert_eq!(s.len(), "2026-12-19 10:33:23 +11:00".len(), "{s}");
    println!("now: {s}");
}

#[test]
fn test_cipher_auto_args() {
    let mut args = UserArgs::default();
    assert_eq!(args.cipher, "auto");
    assert_eq!(args.cipher(), None);
    assert!(args.validate().is_ok());
    let mut fixed = UserArgs {
        cipher: "chacha20".into(),
        ..Default::default()
    };
    assert!(fixed.validate().is_ok());
    assert_eq!(fixed.cipher(), Some(TlsCipher::Chacha20Poly1305));
    fixed.cipher = "AUTO".into();
    assert_eq!(fixed.cipher(), None);
    fixed.cipher = "rot13".into();
    assert!(fixed.validate().is_err());
}

#[test]
fn test_cipher_choose() {
    use crate::cipher_pick::choose;
    assert_eq!(choose(1.0, Some(2.0)), TlsCipher::Aes128Gcm);
    assert_eq!(choose(2.0, Some(1.0)), TlsCipher::Chacha20Poly1305);
    assert_eq!(choose(2.0, None), TlsCipher::Chacha20Poly1305);
}

#[test]
fn test_cipher_pick_fixed_and_download_only() {
    use crate::cipher_pick::{Reason, start};
    let p = start(Some(TlsCipher::Aes128Gcm), false).join().unwrap();
    assert_eq!((p.cipher, p.reason), (TlsCipher::Aes128Gcm, Reason::Fixed));
    let p = start(None, true).join().unwrap();
    assert_eq!(p.reason, Reason::DownloadOnly);
}

#[test]
fn test_cipher_pick_benchmark_is_quick() {
    let t = Instant::now();
    let p = crate::cipher_pick::start(None, false).join().unwrap();
    // 8 ms of work; generous headroom for a loaded debug-build test machine
    assert!(
        t.elapsed() < Duration::from_millis(200),
        "{:?}",
        t.elapsed()
    );
    assert!(matches!(
        p.reason,
        crate::cipher_pick::Reason::Measured { .. }
    ));
}

/// How stable the 8 ms decision is. Run with:
/// cargo test --release cipher_pick_stability -- --ignored --nocapture
#[test]
#[ignore]
fn cipher_pick_stability() {
    let mut aes_wins = 0;
    let (mut lo, mut hi) = (f64::MAX, 0f64);
    let runs = 200;
    let t = Instant::now();
    for _ in 0..runs {
        let p = crate::cipher_pick::start(None, false).join().unwrap();
        if p.cipher == TlsCipher::Aes128Gcm {
            aes_wins += 1;
        }
        if let crate::cipher_pick::Reason::Measured {
            chacha,
            aes: Some(aes),
        } = p.reason
        {
            lo = lo.min(aes / chacha);
            hi = hi.max(aes / chacha);
        }
    }
    println!(
        "AES picked {aes_wins}/{runs}; AES/ChaCha ratio {lo:.2}..{hi:.2}; {:.1} ms per pick",
        t.elapsed().as_secs_f64() * 1000.0 / runs as f64
    );
}

#[test]
fn test_udp_next_retry() {
    use udp::{Retry, next_retry};
    // the first unclean step always gets a re-check, so one burst of loss can't end the search
    assert_eq!(next_retry(0, false, true), Retry::SameFlows);
    assert_eq!(next_retry(0, true, true), Retry::MoreFlows);
    // after that, only while adding flows keeps helping
    assert_eq!(next_retry(1, true, true), Retry::MoreFlows);
    assert_eq!(next_retry(1, true, false), Retry::No);
    assert_eq!(next_retry(1, false, true), Retry::No);
    // and never more than three times per target
    assert_eq!(next_retry(3, true, true), Retry::No);
}

#[test]
fn test_trace_colo() {
    let body = b"fl=1f1\nh=speed.cloudflare.com\nip=203.0.113.1\nts=1.2\nvisit_scheme=https\ncolo=PER\nhttp=http/1.1\nloc=AU\n";
    assert_eq!(trace_colo(body).as_deref(), Some("PER"));
    assert_eq!(
        trace_colo(b"colo=SYD\r\nloc=AU\r\n").as_deref(),
        Some("SYD")
    );
    assert_eq!(trace_colo(b"fl=1\nloc=AU\n"), None);
    assert_eq!(trace_colo(b"colo=\n"), None);
}

#[test]
fn test_meta_and_latency_share_a_colo() {
    let mut client = HttpClient::new(TEST_SERVER, TEST_CIPHER).unwrap();
    let (_country, meta_colo) = get_meta_info_on(&mut client, TEST_SERVER).unwrap();
    let (_latency, _jitter, trace_colo) = get_latency_and_jitter(&mut client, TEST_SERVER).unwrap();
    assert_eq!(trace_colo.as_deref(), Some(meta_colo.as_str()));
}
