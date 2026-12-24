//! Paired-desktop metadata and confirmed pairing with opt-in replacement.
//! No credentials or network identity probes.
//! No multi-host layout is inferred.

use crate::{
    protocol::{self, BulkTransport},
    scanner,
    usb::Scanner,
    wifi::{self, PossessionSession},
};
use std::time::Duration;

const SESSION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
enum HostQuery {
    Length,
    Data,
}

impl HostQuery {
    fn payload(self) -> [u8; 16] {
        match self {
            Self::Length => *b"GET HOSTID LEN  ",
            Self::Data => *b"GET HOSTID DATA ",
        }
    }

    fn send_cdb(self) -> [u8; 6] {
        [0x1d, 0, 0, 0, 0x10, 0]
    }
}

/// The iX500 0U00 holds zero or one desktop. Keep all eight opaque ID bytes,
/// including the last two; a host ID is not a six-byte MAC address.
#[derive(Debug, PartialEq, Eq)]
pub struct HostTable {
    host_id: Option<[u8; 8]>,
}

pub fn parse_length(response: &[u8]) -> Result<usize, String> {
    if response.len() != 4 {
        return Err("unsupported GET HOSTID LEN response: expected exactly 4 bytes".into());
    }
    if response[2..] != [0, 0] {
        return Err("unsupported GET HOSTID LEN response: nonzero reserved bytes".into());
    }
    let length = usize::from(u16::from_be_bytes([response[0], response[1]]));
    match length {
        8 | 24 => Ok(length),
        _ => Err(format!(
            "unsupported host-table length {length}; iX500 0U00 supports only 8 or 24 bytes"
        )),
    }
}

pub fn parse_table(response: &[u8]) -> Result<HostTable, String> {
    if !matches!(response.len(), 8 | 24) {
        return Err("unsupported host-table response: expected exactly 8 or 24 bytes".into());
    }
    let count = response[0];
    if count > 1 {
        return Err("unsupported host-table count: iX500 0U00 supports at most one desktop".into());
    }
    if response.len() != 8 + 16 * usize::from(count) {
        return Err("unsupported host-table response: count and length disagree".into());
    }
    if response[1..8].iter().any(|byte| *byte != 0) {
        return Err("unsupported host-table response: nonzero header reserved bytes".into());
    }
    let host_id = if count == 0 {
        None
    } else {
        if response[16..24].iter().any(|byte| *byte != 0) {
            return Err("unsupported host-table response: nonzero entry reserved bytes".into());
        }
        let id: [u8; 8] = response[8..16].try_into().expect("table length checked");
        if id == [0; 8] {
            return Err("unsupported host-table response: zero host ID with count one".into());
        }
        Some(id)
    };
    Ok(HostTable { host_id })
}

pub fn format_table(table: &HostTable) -> String {
    let mut output = format!(
        "Paired desktop hosts: {}",
        usize::from(table.host_id.is_some())
    );
    if let Some(id) = table.host_id {
        output.push_str("\nhost-id ");
        for byte in id {
            use std::fmt::Write;
            write!(output, "{byte:02x}").expect("writing to String cannot fail");
        }
    }
    output
}

fn query<T: BulkTransport>(
    transport: &mut T,
    command: HostQuery,
    response_len: usize,
) -> Result<Vec<u8>, String> {
    // These are USB OUT transfers asking for metadata, not configuration writes.
    protocol::scsi_write(transport, &command.send_cdb(), &command.payload())?;
    protocol::scsi_read_sti(
        transport,
        &wifi::diagnostic_cdb(0x1c, response_len)?,
        response_len,
    )
}

fn read_table_in_session<T: BulkTransport>(transport: &mut T) -> Result<HostTable, String> {
    let length = parse_length(&query(transport, HostQuery::Length, 4)?)?;
    // Validate before requesting DATA or allocating its buffer: at most 24 bytes.
    parse_table(&query(transport, HostQuery::Data, length)?)
}

/// Identify the actual scanner before taking possession. Never accept a firmware
/// string supplied by the caller in place of INQUIRY and GET FIRMVERSION.
fn preflight<T: BulkTransport>(transport: &mut T) -> Result<(), String> {
    let identity = scanner::read_identity_from(transport)?;
    let firmware = scanner::read_firmware_record_from(transport)?;
    let marker = firmware.version_marker()?;
    if marker != identity.firmware {
        return Err(
            "INQUIRY firmware does not match GET FIRMVERSION; host-table session not started"
                .into(),
        );
    }
    if marker != "0U00" {
        return Err(
            "paired-host inspection supports iX500 firmware 0U00 only; session not started".into(),
        );
    }

    Ok(())
}

pub fn read_from<T: BulkTransport>(transport: &mut T) -> Result<HostTable, String> {
    preflight(transport)?;
    let mut session = PossessionSession::acquire(transport, SESSION_TIMEOUT)?;
    let result = read_table_in_session(transport);
    // PossessionSession has no Drop cleanup. Close our acquired read session on
    // both success and failure, once, without any configuration SET or retry.
    let cleanup = session.cancel(transport, SESSION_TIMEOUT);
    match (result, cleanup) {
        (Ok(table), Ok(())) => Ok(table),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(format!("host-table session cleanup failed: {error}")),
        (Err(error), Err(cleanup)) => Err(format!(
            "{error}; host-table session cleanup failed: {cleanup}"
        )),
    }
}

pub fn show() -> Result<(), String> {
    let mut scanner = Scanner::open()?;
    let table = read_from(&mut scanner)?;
    println!("{}", format_table(&table));
    Ok(())
}

/// Construction requires both a valid opaque ID and explicit confirmation.
#[derive(Debug)]
pub struct PairOptions {
    host_id: [u8; 8],
    replace_existing: bool,
}

impl PairOptions {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut host_id = None;
        let mut confirmed = false;
        let mut replace_existing = false;
        let mut index = 0;
        while index < args.len() {
            match args[index].as_str() {
                "--host-id" => {
                    if host_id.is_some() {
                        return Err("duplicate --host-id".into());
                    }
                    index += 1;
                    let value = args.get(index).ok_or("--host-id requires a value")?;
                    if value.len() != 16 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                        return Err("--host-id must be exactly 16 hexadecimal digits (8 opaque bytes, no separators)".into());
                    }
                    let mut id = [0; 8];
                    for (offset, byte) in id.iter_mut().enumerate() {
                        *byte = u8::from_str_radix(&value[2 * offset..2 * offset + 2], 16)
                            .expect("ASCII hex checked");
                    }
                    if id == [0; 8] {
                        return Err("--host-id must not be all zero".into());
                    }
                    host_id = Some(id);
                }
                "--confirm" => {
                    if confirmed {
                        return Err("duplicate --confirm".into());
                    }
                    confirmed = true;
                }
                "--replace-existing" => {
                    if replace_existing {
                        return Err("duplicate --replace-existing".into());
                    }
                    replace_existing = true;
                }
                // Never echo arbitrary arguments: they might contain a password.
                _ => return Err("unknown device hosts pair option; only --host-id HEX, --confirm and --replace-existing are accepted (no password options)".into()),
            }
            index += 1;
        }
        if !confirmed {
            return Err(
                "--confirm is required for persistent pairing or replacement; USB was not opened"
                    .into(),
            );
        }
        Ok(Self {
            host_id: host_id.ok_or("missing --host-id")?,
            replace_existing,
        })
    }
}

// Verified against NetworkSetup.swift and USBScanner.swift at the pinned commit.
const CLEAR_HOST_IDS: [u8; 16] = *b"CLR HOSTID ADATA";

fn register_payload(host_id: &[u8; 8]) -> [u8; 32] {
    let mut payload = [0; 32];
    payload[..16].copy_from_slice(b"REG HOSTID DATA ");
    payload[16..24].copy_from_slice(host_id);
    payload
}

fn write_host_command<T: BulkTransport>(transport: &mut T, payload: &[u8]) -> Result<(), String> {
    protocol::scsi_write(
        transport,
        &wifi::diagnostic_cdb(0x1d, payload.len())?,
        payload,
    )?;
    let response = protocol::scsi_read_sti(transport, &wifi::diagnostic_cdb(0x1c, 2)?, 2)?;
    if response.len() != 2 || response[0] & 0x7f != 0 || response[1] != 0 {
        return Err("host command was not acknowledged".into());
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum PairOutcome {
    Registered,
    Replaced,
    AlreadyRegistered,
}

const UNCERTAIN: &str = "host-table state is uncertain; no write was retried and no rollback/unpair was attempted. Use device hosts show to inspect before deciding what to do next";

fn pair_in_session<T: BulkTransport>(
    transport: &mut T,
    options: &PairOptions,
) -> Result<PairOutcome, String> {
    let before = read_table_in_session(transport)
        .map_err(|_| "cannot validate the existing host table; no CLR or REG was sent")?;
    let replacing = match before.host_id {
        Some(id) if id == options.host_id => return Ok(PairOutcome::AlreadyRegistered),
        Some(_) if !options.replace_existing => return Err("another desktop is already paired; refusing to replace it without --replace-existing and --confirm. No CLR or REG was sent (use device hosts show only if you intend to display its ID)".into()),
        Some(_) => true,
        None => false,
    };
    let uncertainty = if replacing {
        eprintln!("WARNING: replacing the existing desktop pairing; the previous desktop will lose paired access. A failure after clearing can leave the table empty.");
        format!("{UNCERTAIN}; the previous desktop pairing may have been removed")
    } else {
        UNCERTAIN.to_string()
    };

    // CLR is required even for an empty table. Eviction is permitted only by
    // the explicit replacement flag after validating the table under possession.
    write_host_command(transport, &CLEAR_HOST_IDS).map_err(|_| {
        format!("CLR HOSTID ADATA failed or was not acknowledged; REG was not sent; {uncertainty}")
    })?;
    write_host_command(transport, &register_payload(&options.host_id))
        .map_err(|_| format!("REG HOSTID DATA failed or was not acknowledged; {uncertainty}"))?;
    let after = read_table_in_session(transport)
        .map_err(|_| format!("pairing readback failed; {uncertainty}"))?;
    if after.host_id != Some(options.host_id) {
        return Err(format!(
            "pairing readback did not contain exactly the requested host ID; {uncertainty}"
        ));
    }
    Ok(if replacing {
        PairOutcome::Replaced
    } else {
        PairOutcome::Registered
    })
}

fn pair_from<T: BulkTransport>(
    transport: &mut T,
    options: &PairOptions,
) -> Result<PairOutcome, String> {
    preflight(transport).map_err(|_| "paired-host preflight failed: requires FUJITSU ScanSnap iX500 with matching INQUIRY / GET FIRMVERSION 0U00; no session started and no CLR or REG was sent")?;
    let mut session = PossessionSession::acquire(transport, SESSION_TIMEOUT).map_err(|_| {
        "scanner possession was not established; no host-table read, CLR, REG or END was sent"
    })?;
    let result = pair_in_session(transport, options);
    // Only the owner ends the session. No Drop cleanup or second END attempt.
    let cleanup = session.cancel(transport, SESSION_TIMEOUT);
    match (result, cleanup) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(_)) => Err("requested host ID was verified, but host-pairing session cleanup failed; session end is unconfirmed. No retry or rollback was attempted".into()),
        (Err(error), Err(_)) => Err(format!("{error}; host-pairing session cleanup also failed; session end is unconfirmed")),
    }
}

fn format_pair_result(outcome: PairOutcome, options: &PairOptions) -> String {
    match outcome {
        PairOutcome::AlreadyRegistered => {
            "Requested host ID is already registered; no host-table write was sent.".into()
        }
        PairOutcome::Replaced => format!(
            "Previous desktop pairing replaced; requested host ID registered and read back; setup session ended.\n{}",
            format_table(&HostTable {
                host_id: Some(options.host_id)
            })
        ),
        PairOutcome::Registered => format!(
            "Requested desktop host registered and read back; setup session ended.\n{}",
            format_table(&HostTable {
                host_id: Some(options.host_id)
            })
        ),
    }
}

pub fn pair(args: &[String]) -> Result<(), String> {
    let options = PairOptions::parse(args)?;
    let mut scanner = Scanner::open()?;
    let outcome = pair_from(&mut scanner, &options)?;
    println!("{}", format_pair_result(outcome, &options));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    // Every test drives only this mock; none opens USB or a network socket.
    #[derive(Default)]
    struct MockUsb {
        writes: Vec<Vec<u8>>,
        reads: VecDeque<Result<Vec<u8>, String>>,
        read_sizes: Vec<usize>,
        short_write: Option<usize>,
        failed_write: Option<usize>,
    }

    impl BulkTransport for MockUsb {
        fn write_bulk(&mut self, data: &[u8]) -> Result<usize, String> {
            self.writes.push(data.to_vec());
            if self.failed_write == Some(self.writes.len()) {
                return Err("USB timeout with private data that must not be echoed".into());
            }
            if self.short_write == Some(self.writes.len()) {
                return Ok(data.len() - 1);
            }
            Ok(data.len())
        }

        fn read_bulk(&mut self, out: &mut [u8]) -> Result<usize, String> {
            self.read_sizes.push(out.len());
            let response = self.reads.pop_front().expect("unexpected USB read")?;
            assert!(response.len() <= out.len(), "mock response exceeds request");
            out[..response.len()].copy_from_slice(&response);
            Ok(response.len())
        }
    }

    fn status(code: u8) -> Vec<u8> {
        let mut bytes = vec![0; 13];
        bytes[0] = 0x53;
        bytes[9] = code;
        bytes
    }

    fn frame(cdb: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 31];
        bytes[0] = 0x43;
        bytes[19..19 + cdb.len()].copy_from_slice(cdb);
        bytes
    }

    impl MockUsb {
        fn good(&mut self) {
            self.reads.push_back(Ok(status(0)));
        }

        fn input(&mut self, bytes: Vec<u8>) {
            self.reads.push_back(Ok(bytes));
            self.good();
        }

        fn diagnostic(&mut self, response: Vec<u8>) {
            self.good();
            self.input(response);
        }

        fn possession(&mut self, result: u8) {
            let mut response = vec![0; 20];
            response[0] = result;
            self.diagnostic(response);
        }

        fn preflight(
            &mut self,
            vendor: &[u8; 8],
            model: &[u8; 16],
            firmware: &[u8; 4],
            marker: &[u8; 4],
        ) {
            self.good(); // TEST UNIT READY preceding INQUIRY
            let mut inquiry = vec![0; 96];
            inquiry[8..16].copy_from_slice(vendor);
            inquiry[16..32].copy_from_slice(model);
            inquiry[32..36].copy_from_slice(firmware);
            self.input(inquiry);
            let mut record = vec![0; 80];
            record[..4].copy_from_slice(marker);
            self.diagnostic(record);
        }

        fn ready() -> Self {
            let mut mock = Self::default();
            mock.preflight(b"FUJITSU ", b"ScanSnap iX500  ", b"0U00", b"0U00");
            mock.possession(0);
            mock
        }

        fn assert_payloads(&self, expected: &[&[u8]]) {
            let payloads: Vec<_> = self
                .writes
                .iter()
                .filter(|bytes| bytes.len() != 31)
                .map(Vec::as_slice)
                .collect();
            assert_eq!(payloads, expected);
            // An allowlist, not just absence of particular forbidden commands:
            // no host clear/register, SETUP NET CMD, WLAN/IP/password or file reads.
            for payload in payloads {
                assert!([
                    b"GET FIRMVERSION ".as_slice(),
                    b"SETUP NET START ",
                    b"GET HOSTID LEN  ",
                    b"GET HOSTID DATA ",
                    b"SETUP NET END   ",
                ]
                .contains(&payload));
            }
        }
    }

    fn one_host(id: [u8; 8]) -> Vec<u8> {
        let mut bytes = vec![0; 24];
        bytes[0] = 1;
        bytes[8..16].copy_from_slice(&id);
        bytes
    }

    const ID: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    const FULL_SEQUENCE: &[&[u8]] = &[
        b"GET FIRMVERSION ",
        b"SETUP NET START ",
        b"GET HOSTID LEN  ",
        b"GET HOSTID DATA ",
        b"SETUP NET END   ",
    ];

    #[test]
    fn pure_builders_have_exact_ascii_payloads_and_send_length() {
        assert_eq!(HostQuery::Length.payload(), *b"GET HOSTID LEN  ");
        assert_eq!(HostQuery::Data.payload(), *b"GET HOSTID DATA ");
        for query in [HostQuery::Length, HostQuery::Data] {
            assert_eq!(query.send_cdb(), [0x1d, 0, 0, 0, 0x10, 0]);
        }
    }

    #[test]
    fn length_parser_is_big_endian_and_accepts_only_known_sizes() {
        assert_eq!(parse_length(&[0, 8, 0, 0]).unwrap(), 8);
        assert_eq!(parse_length(&[0, 24, 0, 0]).unwrap(), 24);
        for length in [0u16, 1, 7, 9, 16, 23, 25, 40, 504, 0x1800, u16::MAX] {
            let [hi, lo] = length.to_be_bytes();
            assert!(parse_length(&[hi, lo, 0, 0])
                .unwrap_err()
                .contains("unsupported"));
        }
    }

    #[test]
    fn length_parser_rejects_partial_extra_and_reserved_bytes() {
        for size in 0..8 {
            if size != 4 {
                assert!(parse_length(&vec![0; size]).is_err());
            }
        }
        for offset in 2..4 {
            for value in [1, 0x80, 0xff] {
                let mut bytes = [0, 24, 0, 0];
                bytes[offset] = value;
                assert!(parse_length(&bytes).unwrap_err().contains("reserved"));
            }
        }
    }

    #[test]
    fn empty_table_output_is_only_zero_count() {
        assert_eq!(
            format_table(&parse_table(&[0; 8]).unwrap()),
            "Paired desktop hosts: 0"
        );
    }

    #[test]
    fn output_preserves_full_opaque_id_in_lowercase_without_colons() {
        assert_eq!(
            format_table(&parse_table(&one_host(ID)).unwrap()),
            "Paired desktop hosts: 1\nhost-id 0123456789abcdef"
        );
        for id in [
            [0xff; 8],
            [0, 0, 0, 0, 0, 0, 1, 2],
            [1, 0, 0, 0, 0, 0, 0, 0],
        ] {
            let table = parse_table(&one_host(id)).unwrap();
            assert_eq!(table.host_id, Some(id));
            let output = format_table(&table);
            let line = output.lines().nth(1).unwrap();
            assert_eq!(line.len(), 24);
            assert!(!line.contains(':'));
        }
    }

    #[test]
    fn table_parser_rejects_unknown_sizes_counts_and_size_disagreement() {
        for size in 0..=64 {
            if size != 8 && size != 24 {
                assert!(parse_table(&vec![0; size]).is_err());
            }
        }
        for count in 2..=255 {
            let mut bytes = one_host(ID);
            bytes[0] = count;
            assert!(parse_table(&bytes).unwrap_err().contains("count"));
        }
        let mut empty = [0; 8];
        empty[0] = 1;
        assert!(parse_table(&empty).unwrap_err().contains("disagree"));
        let mut one = one_host(ID);
        one[0] = 0;
        assert!(parse_table(&one).unwrap_err().contains("disagree"));
    }

    #[test]
    fn table_parser_rejects_each_filler_field_and_zero_id_without_echoing_data() {
        for offset in (1..8).chain(16..24) {
            let mut bytes = one_host(ID);
            bytes[offset] = 0xa5;
            let error = parse_table(&bytes).unwrap_err();
            assert!(error.contains("reserved"));
            assert!(!error.contains("a5"));
            assert!(!error.contains("0123456789abcdef"));
        }
        for offset in 1..8 {
            let mut bytes = [0; 8];
            bytes[offset] = 1;
            assert!(parse_table(&bytes).is_err());
        }
        assert!(parse_table(&one_host([0; 8]))
            .unwrap_err()
            .contains("zero host ID"));
    }

    #[test]
    fn complete_reader_has_exact_frames_payloads_transfer_lengths_and_cleanup() {
        for table in [vec![0; 8], one_host(ID)] {
            let mut mock = MockUsb::ready();
            mock.diagnostic(vec![0, table.len() as u8, 0, 0]);
            mock.diagnostic(table.clone());
            mock.possession(0);
            assert_eq!(read_from(&mut mock).unwrap(), parse_table(&table).unwrap());
            mock.assert_payloads(FULL_SEQUENCE);
            assert!(mock.reads.is_empty());
            assert_eq!(
                mock.read_sizes,
                [
                    13,
                    96,
                    13,
                    13,
                    80,
                    13,
                    13,
                    20,
                    13,
                    13,
                    4,
                    13,
                    13,
                    table.len(),
                    13,
                    13,
                    20,
                    13
                ]
            );
            assert_eq!(
                mock.writes,
                [
                    frame(&[0, 0, 0, 0, 0, 0]),
                    frame(&[0x12, 0, 0, 0, 96, 0]),
                    frame(&[0x1d, 0, 0, 0, 16, 0]),
                    b"GET FIRMVERSION ".to_vec(),
                    frame(&[0x1c, 0, 0, 0, 80, 0]),
                    frame(&[0x1d, 0, 0, 0, 16, 0]),
                    b"SETUP NET START ".to_vec(),
                    frame(&[0x1c, 0, 0, 0, 20, 0]),
                    frame(&[0x1d, 0, 0, 0, 16, 0]),
                    b"GET HOSTID LEN  ".to_vec(),
                    frame(&[0x1c, 0, 0, 0, 4, 0]),
                    frame(&[0x1d, 0, 0, 0, 16, 0]),
                    b"GET HOSTID DATA ".to_vec(),
                    frame(&[0x1c, 0, 0, 0, table.len() as u8, 0]),
                    frame(&[0x1d, 0, 0, 0, 16, 0]),
                    b"SETUP NET END   ".to_vec(),
                    frame(&[0x1c, 0, 0, 0, 20, 0]),
                ]
            );
        }
    }

    #[test]
    fn wrong_vendor_or_model_is_rejected_before_any_diagnostic_payload() {
        for (vendor, model) in [
            (b"OTHER   ", b"ScanSnap iX500  "),
            (b"FUJITSU ", b"ScanSnap iX100  "),
        ] {
            let mut mock = MockUsb::default();
            mock.preflight(vendor, model, b"0U00", b"0U00");
            assert!(read_from(&mut mock)
                .unwrap_err()
                .contains("unexpected SCSI inquiry"));
            mock.assert_payloads(&[]);
            assert_eq!(mock.writes.len(), 2);
        }
    }

    #[test]
    fn firmware_mismatch_other_firmware_and_invalid_marker_never_take_possession() {
        for (firmware, marker) in [
            (b"0U00", b"0M00"),
            (b"0M00", b"0U00"),
            (b"0M00", b"0M00"),
            (b"0U00", &[0xff; 4]),
        ] {
            let mut mock = MockUsb::default();
            mock.preflight(b"FUJITSU ", b"ScanSnap iX500  ", firmware, marker);
            assert!(read_from(&mut mock).is_err());
            mock.assert_payloads(&[b"GET FIRMVERSION "]);
            assert!(mock.reads.is_empty());
        }
    }

    #[test]
    fn failed_possession_never_reads_table_or_ends_an_unacquired_session() {
        let mut mock = MockUsb::ready();
        mock.reads[7].as_mut().unwrap()[0] = 0x90;
        assert!(read_from(&mut mock)
            .unwrap_err()
            .contains("possession result"));
        mock.assert_payloads(&[b"GET FIRMVERSION ", b"SETUP NET START "]);
        assert!(mock.reads.is_empty());
    }

    #[test]
    fn ambiguous_possession_transport_failure_never_reads_or_retries_start() {
        let mut mock = MockUsb::ready();
        mock.reads[6] = Err("USB timeout".into());
        assert!(read_from(&mut mock).unwrap_err().contains("USB timeout"));
        mock.assert_payloads(&[b"GET FIRMVERSION ", b"SETUP NET START "]);
    }

    #[test]
    fn unknown_or_malformed_length_never_sends_data_request_and_still_ends() {
        for response in [
            vec![0, 40, 0, 0],
            vec![0xff; 4],
            vec![0, 24, 1, 0],
            vec![0, 24, 0, 1],
            vec![0, 24, 0],
            vec![],
        ] {
            let mut mock = MockUsb::ready();
            mock.diagnostic(response);
            mock.possession(0);
            assert!(read_from(&mut mock).is_err());
            mock.assert_payloads(&[
                b"GET FIRMVERSION ",
                b"SETUP NET START ",
                b"GET HOSTID LEN  ",
                b"SETUP NET END   ",
            ]);
            assert!(mock.reads.is_empty());
            assert!(!mock.read_sizes.contains(&24));
        }
    }

    #[test]
    fn short_table_is_not_filled_from_next_phase_or_retried() {
        for size in [0, 7, 8, 13, 16, 23] {
            let mut mock = MockUsb::ready();
            mock.diagnostic(vec![0, 24, 0, 0]);
            mock.diagnostic(one_host(ID)[..size].to_vec());
            mock.possession(0);
            assert!(read_from(&mut mock)
                .unwrap_err()
                .contains("short application data"));
            mock.assert_payloads(FULL_SEQUENCE);
            assert!(mock.reads.is_empty());
        }
    }

    #[test]
    fn malformed_table_never_retries_and_always_attempts_cleanup() {
        let mut fixtures = vec![one_host([0; 8])];
        for offset in [0, 1, 7, 16, 23] {
            let mut bytes = one_host(ID);
            bytes[offset] = 0xfe;
            fixtures.push(bytes);
        }
        for bytes in fixtures {
            let mut mock = MockUsb::ready();
            mock.diagnostic(vec![0, 24, 0, 0]);
            mock.diagnostic(bytes);
            mock.possession(0);
            assert!(read_from(&mut mock).unwrap_err().contains("unsupported"));
            mock.assert_payloads(FULL_SEQUENCE);
            assert!(mock.reads.is_empty());
        }
    }

    #[test]
    fn non_good_status_at_each_host_phase_stops_and_attempts_only_end() {
        // LEN send/status and LEN receive/status; DATA send/status and receive/status.
        for phase in 0..4 {
            for code in [2, 8, 0x18] {
                let mut mock = MockUsb::ready();
                if phase >= 2 {
                    mock.diagnostic(vec![0, 24, 0, 0]);
                }
                if phase % 2 == 1 {
                    mock.good();
                    mock.reads.push_back(Ok(if phase == 1 {
                        vec![0, 24, 0, 0]
                    } else {
                        one_host(ID)
                    }));
                }
                mock.reads.push_back(Ok(status(code)));
                if code == 2 {
                    mock.input(vec![0; 18]);
                }
                mock.possession(0);
                let error = read_from(&mut mock).unwrap_err();
                assert!(error.contains(if code == 2 {
                    "CHECK CONDITION"
                } else if code == 8 {
                    "BUSY"
                } else {
                    "0x18"
                }));
                let mut expected = vec![
                    b"GET FIRMVERSION ".as_slice(),
                    b"SETUP NET START ",
                    b"GET HOSTID LEN  ",
                ];
                if phase >= 2 {
                    expected.push(b"GET HOSTID DATA ");
                }
                expected.push(b"SETUP NET END   ");
                mock.assert_payloads(&expected);
                assert_eq!(
                    mock.writes
                        .iter()
                        .filter(|bytes| **bytes == frame(&[0x03, 0, 0, 0, 18, 0]))
                        .count(),
                    usize::from(code == 2)
                );
                assert!(mock.reads.is_empty());
            }
        }
    }

    #[test]
    fn status_only_table_reply_uses_existing_request_sense_and_does_not_retry() {
        for code in [0, 2, 8] {
            let mut mock = MockUsb::ready();
            mock.diagnostic(vec![0, 24, 0, 0]);
            mock.good();
            mock.reads.push_back(Ok(status(code))); // status instead of DATA
            if code == 2 {
                mock.input(vec![0; 18]);
            }
            mock.possession(0);
            let error = read_from(&mut mock).unwrap_err();
            assert!(error.contains(match code {
                0 => "application data is absent",
                2 => "CHECK CONDITION",
                _ => "BUSY",
            }));
            mock.assert_payloads(FULL_SEQUENCE);
            assert!(mock.reads.is_empty());
        }
    }

    #[test]
    fn corrupt_or_short_usb_status_is_rejected_without_retry() {
        for bytes in [vec![0; 12], vec![0; 13], {
            let mut bytes = status(0);
            bytes[10] = 1;
            bytes
        }] {
            let mut mock = MockUsb::ready();
            mock.good();
            mock.reads.push_back(Ok(vec![0, 24, 0, 0]));
            mock.reads.push_back(Ok(bytes));
            mock.possession(0);
            assert!(read_from(&mut mock).is_err());
            mock.assert_payloads(&[
                b"GET FIRMVERSION ",
                b"SETUP NET START ",
                b"GET HOSTID LEN  ",
                b"SETUP NET END   ",
            ]);
            assert!(mock.reads.is_empty());
        }
    }

    #[test]
    fn short_send_frame_does_not_send_query_payload_and_still_attempts_end() {
        let mut mock = MockUsb::ready();
        mock.short_write = Some(9); // first host query command frame
        mock.possession(0);
        assert!(read_from(&mut mock)
            .unwrap_err()
            .contains("short USB write"));
        mock.assert_payloads(&[
            b"GET FIRMVERSION ",
            b"SETUP NET START ",
            b"SETUP NET END   ",
        ]);
        assert!(mock.reads.is_empty());
    }

    #[test]
    fn transport_failure_in_table_read_is_not_retried() {
        let mut mock = MockUsb::ready();
        mock.diagnostic(vec![0, 24, 0, 0]);
        mock.good();
        mock.reads.push_back(Err("USB disconnected".into()));
        mock.possession(0);
        assert!(read_from(&mut mock)
            .unwrap_err()
            .contains("USB disconnected"));
        mock.assert_payloads(FULL_SEQUENCE);
        assert!(mock.reads.is_empty());
    }

    fn pair_args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    fn pair_options() -> PairOptions {
        PairOptions::parse(&pair_args(&["--host-id", "0123456789abcdef", "--confirm"])).unwrap()
    }

    fn replacement_options() -> PairOptions {
        PairOptions::parse(&pair_args(&[
            "--host-id",
            "0123456789abcdef",
            "--confirm",
            "--replace-existing",
        ]))
        .unwrap()
    }

    #[test]
    fn replacement_parser_is_explicit_and_requires_confirmation_before_usb() {
        assert!(!pair_options().replace_existing);
        assert!(replacement_options().replace_existing);
        let values = pair_args(&["--replace-existing", "--host-id", "0123456789abcdef"]);
        assert!(pair(&values).unwrap_err().contains("USB was not opened"));
        let duplicate = pair_args(&[
            "--replace-existing",
            "--host-id",
            "0123456789abcdef",
            "--confirm",
            "--replace-existing",
        ]);
        assert!(pair(&duplicate)
            .unwrap_err()
            .contains("duplicate --replace-existing"));
    }

    #[test]
    fn explicit_replacement_verifies_new_id_without_retrying_or_printing_old_id() {
        let options = replacement_options();
        for offset in 0..8 {
            let mut other = ID;
            other[offset] ^= 1;
            let mut mock = MockUsb::ready();
            queue_table(&mut mock, one_host(other));
            mock.diagnostic(vec![0x80, 0]);
            mock.diagnostic(vec![0, 0]);
            queue_table(&mut mock, one_host(ID));
            mock.possession(0);
            let outcome = pair_from(&mut mock, &options).unwrap();
            assert_eq!(outcome, PairOutcome::Replaced);
            let output = format_pair_result(outcome, &options);
            assert!(output.contains("Previous desktop pairing replaced"));
            assert!(output.contains("host-id 0123456789abcdef"));
            let old_id = format_table(&parse_table(&one_host(other)).unwrap());
            assert!(!output.contains(old_id.lines().nth(1).unwrap()));
            assert_pair_payloads(&mock, true, true, true);
        }
    }

    #[test]
    fn replacement_flag_with_same_id_is_still_a_no_write_success() {
        let mut mock = MockUsb::ready();
        queue_table(&mut mock, one_host(ID));
        mock.possession(0);
        assert_eq!(
            pair_from(&mut mock, &replacement_options()).unwrap(),
            PairOutcome::AlreadyRegistered
        );
        assert_pair_payloads(&mock, false, false, false);
    }

    #[test]
    fn replacement_flag_on_empty_table_is_normal_registration() {
        let mut mock = MockUsb::ready();
        queue_table(&mut mock, vec![0; 8]);
        mock.diagnostic(vec![0, 0]);
        mock.diagnostic(vec![0x80, 0]);
        queue_table(&mut mock, one_host(ID));
        mock.possession(0);
        assert_eq!(
            pair_from(&mut mock, &replacement_options()).unwrap(),
            PairOutcome::Registered
        );
        assert_pair_payloads(&mock, true, true, true);
    }

    #[test]
    fn failed_replacement_warns_previous_pairing_may_be_lost_and_never_retries() {
        for register in [false, true] {
            for response in [vec![1, 0], vec![0], vec![0, 1]] {
                let mut mock = MockUsb::ready();
                queue_table(&mut mock, one_host([0x42; 8]));
                if register {
                    mock.diagnostic(vec![0, 0]);
                }
                mock.diagnostic(response);
                mock.possession(0);
                let error = pair_from(&mut mock, &replacement_options()).unwrap_err();
                assert!(error.contains("previous desktop pairing may have been removed"));
                assert!(error.contains("no write was retried"));
                assert_pair_payloads(&mock, true, register, false);
            }
        }
    }

    #[test]
    fn replacement_readback_mismatch_is_not_success() {
        for table in [vec![0; 8], one_host([0x42; 8])] {
            let mut mock = MockUsb::ready();
            queue_table(&mut mock, one_host([0x42; 8]));
            mock.diagnostic(vec![0, 0]);
            mock.diagnostic(vec![0, 0]);
            queue_table(&mut mock, table);
            mock.possession(0);
            let error = pair_from(&mut mock, &replacement_options()).unwrap_err();
            assert!(error.contains("did not contain exactly the requested host ID"));
            assert!(error.contains("previous desktop pairing may have been removed"));
            assert_pair_payloads(&mock, true, true, true);
        }
    }

    #[test]
    fn replacement_does_not_bypass_firmware_or_table_validation() {
        let mut mock = MockUsb::default();
        mock.preflight(b"FUJITSU ", b"ScanSnap iX500  ", b"0M00", b"0M00");
        assert!(pair_from(&mut mock, &replacement_options())
            .unwrap_err()
            .contains("no session started"));
        mock.assert_payloads(&[b"GET FIRMVERSION "]);

        let mut mock = MockUsb::ready();
        queue_table(&mut mock, one_host([0; 8]));
        mock.possession(0);
        assert!(pair_from(&mut mock, &replacement_options())
            .unwrap_err()
            .contains("no CLR or REG was sent"));
        assert_pair_payloads(&mock, false, false, false);
    }

    fn queue_table(mock: &mut MockUsb, table: Vec<u8>) {
        mock.diagnostic(vec![0, table.len() as u8, 0, 0]);
        mock.diagnostic(table);
    }

    // Independent golden payload, including nonzero last two opaque ID bytes.
    fn expected_register() -> Vec<u8> {
        let mut bytes = b"REG HOSTID DATA ".to_vec();
        bytes.extend_from_slice(&ID);
        bytes.extend_from_slice(&[0; 8]);
        bytes
    }

    fn assert_pair_payloads(mock: &MockUsb, clear: bool, register: bool, readback: bool) {
        let registration = expected_register();
        let mut expected = vec![
            b"GET FIRMVERSION ".as_slice(),
            b"SETUP NET START ",
            b"GET HOSTID LEN  ",
            b"GET HOSTID DATA ",
        ];
        if clear {
            expected.push(b"CLR HOSTID ADATA");
        }
        if register {
            expected.push(&registration);
        }
        if readback {
            expected.extend([b"GET HOSTID LEN  ".as_slice(), b"GET HOSTID DATA "]);
        }
        expected.push(b"SETUP NET END   ");
        let actual: Vec<_> = mock
            .writes
            .iter()
            .filter(|bytes| bytes.len() != 31)
            .map(Vec::as_slice)
            .collect();
        assert_eq!(actual, expected);
        assert!(mock.reads.is_empty());
    }

    #[test]
    fn pair_parser_requires_explicit_confirmation_before_usb_open() {
        let values = pair_args(&["--host-id", "0123456789abcdef"]);
        assert!(PairOptions::parse(&values)
            .unwrap_err()
            .contains("--confirm is required"));
        // The CLI entry point also returns here, before Scanner::open.
        assert!(pair(&values).unwrap_err().contains("USB was not opened"));
    }

    #[test]
    fn pair_parser_preserves_all_eight_opaque_bytes_and_accepts_either_option_order() {
        for values in [
            pair_args(&["--host-id", "0123456789ABCDEF", "--confirm"]),
            pair_args(&["--confirm", "--host-id", "0123456789abcdef"]),
        ] {
            assert_eq!(PairOptions::parse(&values).unwrap().host_id, ID);
        }
        assert_eq!(
            PairOptions::parse(&pair_args(&["--confirm", "--host-id", "0000000000000001"]))
                .unwrap()
                .host_id,
            [0, 0, 0, 0, 0, 0, 0, 1]
        );
    }

    #[test]
    fn pair_parser_rejects_zero_wrong_length_nonhex_separators_and_unicode() {
        for value in [
            "",
            "0000000000000000",
            "0123456789abcde",
            "0123456789abcdef0",
            "0123456789abcdeg",
            "01:23:45:67:89:ab:cd:ef",
            "0x23456789abcdef",
            " 123456789abcdef",
            "é123456789abcde",
        ] {
            assert!(
                PairOptions::parse(&pair_args(&["--host-id", value, "--confirm"])).is_err(),
                "accepted {value:?}"
            );
        }
    }

    #[test]
    fn pair_parser_rejects_missing_duplicate_unknown_and_password_options_without_echo() {
        for values in [
            vec![],
            vec!["--confirm"],
            vec!["--host-id"],
            vec!["--host-id", "--confirm"],
            vec![
                "--host-id",
                "0123456789abcdef",
                "--host-id",
                "0123456789abcdef",
                "--confirm",
            ],
            vec!["--host-id", "0123456789abcdef", "--confirm", "--confirm"],
            vec![
                "--host-id",
                "0123456789abcdef",
                "--confirm",
                "--password",
                "private-sentinel",
            ],
            vec![
                "--host-id",
                "0123456789abcdef",
                "--confirm",
                "--ask-password",
            ],
            vec![
                "--host-id",
                "0123456789abcdef",
                "--confirm",
                "--debug-protocol",
            ],
            vec![
                "--host-id",
                "0123456789abcdef",
                "--confirm",
                "private-sentinel",
            ],
            vec!["--host-id=0123456789abcdef", "--confirm"],
        ] {
            let error = PairOptions::parse(&pair_args(&values)).unwrap_err();
            assert!(!error.contains("private-sentinel"));
            assert!(!error.contains("0123456789abcdef"));
        }
    }

    #[test]
    fn empty_table_pair_has_exact_frames_payloads_lengths_readback_and_end() {
        for clear_ack in [0, 0x80] {
            for reg_ack in [0, 0x80] {
                let mut mock = MockUsb::ready();
                queue_table(&mut mock, vec![0; 8]);
                mock.diagnostic(vec![clear_ack, 0]);
                mock.diagnostic(vec![reg_ack, 0]);
                queue_table(&mut mock, one_host(ID));
                mock.possession(0);
                assert_eq!(
                    pair_from(&mut mock, &pair_options()).unwrap(),
                    PairOutcome::Registered
                );
                assert_pair_payloads(&mock, true, true, true);

                let registration = expected_register();
                let steps = [
                    (b"GET FIRMVERSION ".as_slice(), 80),
                    (b"SETUP NET START ".as_slice(), 20),
                    (b"GET HOSTID LEN  ".as_slice(), 4),
                    (b"GET HOSTID DATA ".as_slice(), 8),
                    (b"CLR HOSTID ADATA".as_slice(), 2),
                    (registration.as_slice(), 2),
                    (b"GET HOSTID LEN  ".as_slice(), 4),
                    (b"GET HOSTID DATA ".as_slice(), 24),
                    (b"SETUP NET END   ".as_slice(), 20),
                ];
                let mut writes = vec![frame(&[0; 6]), frame(&[0x12, 0, 0, 0, 96, 0])];
                let mut reads = vec![13, 96, 13];
                for (payload, response_len) in steps {
                    writes.extend([
                        frame(&[0x1d, 0, 0, 0, payload.len() as u8, 0]),
                        payload.to_vec(),
                        frame(&[0x1c, 0, 0, 0, response_len, 0]),
                    ]);
                    reads.extend([13, response_len as usize, 13]);
                }
                assert_eq!(mock.writes, writes);
                assert_eq!(mock.read_sizes, reads);
            }
        }
    }

    #[test]
    fn already_registered_is_idempotent_without_clear_register_or_id_output() {
        let mut mock = MockUsb::ready();
        queue_table(&mut mock, one_host(ID));
        mock.possession(0);
        let options = pair_options();
        let outcome = pair_from(&mut mock, &options).unwrap();
        assert_eq!(outcome, PairOutcome::AlreadyRegistered);
        let output = format_pair_result(outcome, &options);
        assert!(output.contains("already registered"));
        assert!(!output.contains("0123456789abcdef"));
        mock.assert_payloads(FULL_SEQUENCE);
        assert!(mock.reads.is_empty());
    }

    #[test]
    fn different_existing_id_in_any_byte_refuses_without_clear_register_or_id_disclosure() {
        for offset in 0..8 {
            let mut other = ID;
            other[offset] ^= 1;
            let mut mock = MockUsb::ready();
            queue_table(&mut mock, one_host(other));
            mock.possession(0);
            let error = pair_from(&mut mock, &pair_options()).unwrap_err();
            assert!(error.contains("refusing to replace"));
            assert!(!error.contains("0123456789abcdef"));
            let stored_id: String = other.iter().map(|byte| format!("{byte:02x}")).collect();
            assert!(!error.contains(&stored_id));
            mock.assert_payloads(FULL_SEQUENCE);
            assert!(mock.reads.is_empty());
        }
    }

    #[test]
    fn pair_preflight_rejects_wrong_vendor_model_firmware_mismatch_and_unknown_marker() {
        for (vendor, model, firmware, marker) in [
            (b"OTHER   ", b"ScanSnap iX500  ", b"0U00", b"0U00"),
            (b"FUJITSU ", b"ScanSnap iX100  ", b"0U00", b"0U00"),
            (b"FUJITSU ", b"ScanSnap iX500  ", b"0M00", b"0M00"),
            (b"FUJITSU ", b"ScanSnap iX500  ", b"0U00", b"0M00"),
            (b"FUJITSU ", b"ScanSnap iX500  ", b"0M00", b"0U00"),
            (b"FUJITSU ", b"ScanSnap iX500  ", b"0U00", b"????"),
        ] {
            let mut mock = MockUsb::default();
            mock.preflight(vendor, model, firmware, marker);
            assert!(pair_from(&mut mock, &pair_options())
                .unwrap_err()
                .contains("no session started"));
            mock.assert_payloads(if vendor == b"FUJITSU " && model == b"ScanSnap iX500  " {
                &[b"GET FIRMVERSION "]
            } else {
                &[]
            });
        }
    }

    #[test]
    fn pair_failed_or_ambiguous_acquisition_does_not_read_write_or_end_unowned_session() {
        for ambiguous in [false, true] {
            let mut mock = MockUsb::ready();
            if ambiguous {
                mock.reads[6] = Err("private-sentinel".into());
            } else {
                mock.reads[7].as_mut().unwrap()[0] = 0x90;
            }
            let error = pair_from(&mut mock, &pair_options()).unwrap_err();
            assert!(error.contains("possession was not established"));
            assert!(!error.contains("private-sentinel"));
            mock.assert_payloads(&[b"GET FIRMVERSION ", b"SETUP NET START "]);
        }
    }

    #[test]
    fn malformed_existing_length_stops_before_data_or_clear() {
        for response in [vec![0, 40, 0, 0], vec![0, 8, 1, 0], vec![0, 8, 0], vec![]] {
            let mut mock = MockUsb::ready();
            mock.diagnostic(response);
            mock.possession(0);
            assert!(pair_from(&mut mock, &pair_options())
                .unwrap_err()
                .contains("no CLR or REG"));
            mock.assert_payloads(&[
                b"GET FIRMVERSION ",
                b"SETUP NET START ",
                b"GET HOSTID LEN  ",
                b"SETUP NET END   ",
            ]);
            assert!(mock.reads.is_empty());
        }
    }

    #[test]
    fn malformed_existing_table_stops_before_clear() {
        let mut fixtures = vec![vec![], vec![0; 7], one_host([0; 8])];
        for offset in [0, 1, 7, 16, 23] {
            let mut table = one_host(ID);
            table[offset] = 0xff;
            fixtures.push(table);
        }
        for table in fixtures {
            let mut mock = MockUsb::ready();
            mock.diagnostic(vec![0, 24, 0, 0]);
            mock.diagnostic(table);
            mock.possession(0);
            assert!(pair_from(&mut mock, &pair_options())
                .unwrap_err()
                .contains("no CLR or REG"));
            mock.assert_payloads(FULL_SEQUENCE);
            assert!(mock.reads.is_empty());
        }
    }

    #[test]
    fn failed_short_or_reserved_clear_and_register_acks_stop_without_retry() {
        for register in [false, true] {
            for response in [
                vec![],
                vec![0],
                vec![1, 0],
                vec![0xff, 0],
                vec![0, 1],
                vec![0x80, 1],
            ] {
                let mut mock = MockUsb::ready();
                queue_table(&mut mock, vec![0; 8]);
                if register {
                    mock.diagnostic(vec![0, 0]);
                }
                mock.diagnostic(response);
                mock.possession(0);
                let error = pair_from(&mut mock, &pair_options()).unwrap_err();
                assert!(error.contains(if register {
                    "REG HOSTID DATA failed"
                } else {
                    "CLR HOSTID ADATA failed"
                }));
                assert!(error.contains("state is uncertain"));
                assert_pair_payloads(&mock, true, register, false);
            }
        }
    }

    #[test]
    fn ambiguous_write_transport_short_transfer_or_non_good_status_only_attempts_end() {
        for register in [false, true] {
            for fault in 0..10 {
                let mut mock = MockUsb::ready();
                queue_table(&mut mock, vec![0; 8]);
                if register {
                    mock.diagnostic(vec![0, 0]);
                }
                let first_frame = if register { 18 } else { 15 };
                match fault {
                    0 => mock.short_write = Some(first_frame),
                    1 => mock.short_write = Some(first_frame + 1),
                    2 => mock.failed_write = Some(first_frame),
                    3 => mock.failed_write = Some(first_frame + 1),
                    4 => mock.reads.push_back(Err("private-sentinel".into())),
                    5 => mock.reads.push_back(Ok(status(8))),
                    6 => {
                        mock.good();
                        mock.reads.push_back(Err("private-sentinel".into()));
                    }
                    7 => {
                        mock.good();
                        mock.reads.push_back(Ok(vec![0, 0]));
                        mock.reads.push_back(Ok(status(8)));
                    }
                    8 => {
                        mock.good();
                        mock.short_write = Some(first_frame + 2);
                    }
                    _ => mock.reads.push_back(Ok(vec![0; 12])),
                }
                mock.possession(0);
                let error = pair_from(&mut mock, &pair_options()).unwrap_err();
                assert!(error.contains("state is uncertain"));
                assert!(!error.contains("private-sentinel"));
                assert!(!error.contains("private data"));
                assert_pair_payloads(
                    &mock,
                    register || !matches!(fault, 0 | 2),
                    register && !matches!(fault, 0 | 2),
                    false,
                );
            }
        }
    }

    #[test]
    fn readback_requires_exactly_one_matching_full_id_no_rollback() {
        let mut fixtures = vec![vec![0; 8], one_host([0; 8])];
        for offset in 0..8 {
            let mut other = ID;
            other[offset] ^= 1;
            fixtures.push(one_host(other));
        }
        for table in fixtures {
            let mut mock = MockUsb::ready();
            queue_table(&mut mock, vec![0; 8]);
            mock.diagnostic(vec![0, 0]);
            mock.diagnostic(vec![0, 0]);
            queue_table(&mut mock, table);
            mock.possession(0);
            let error = pair_from(&mut mock, &pair_options()).unwrap_err();
            assert!(error.contains("readback"));
            assert!(error.contains("state is uncertain"));
            assert!(!error.contains("0123456789abcdef"));
            assert_pair_payloads(&mock, true, true, true);
        }
    }

    #[test]
    fn readback_transport_failure_does_not_retry_register_or_read() {
        let mut mock = MockUsb::ready();
        queue_table(&mut mock, vec![0; 8]);
        mock.diagnostic(vec![0, 0]);
        mock.diagnostic(vec![0, 0]);
        mock.diagnostic(vec![0, 24, 0, 0]);
        mock.good();
        mock.reads.push_back(Err("private-sentinel".into()));
        mock.possession(0);
        let error = pair_from(&mut mock, &pair_options()).unwrap_err();
        assert!(error.contains("readback failed"));
        assert!(!error.contains("private-sentinel"));
        assert_pair_payloads(&mock, true, true, true);
    }

    #[test]
    fn pair_cleanup_failure_after_verified_readback_is_error_and_end_is_sent_once() {
        for failed_write in [false, true] {
            let mut mock = MockUsb::ready();
            queue_table(&mut mock, vec![0; 8]);
            mock.diagnostic(vec![0, 0]);
            if failed_write {
                mock.diagnostic(vec![0xff, 0]);
            } else {
                mock.diagnostic(vec![0, 0]);
                queue_table(&mut mock, one_host(ID));
            }
            mock.possession(0x90);
            let error = pair_from(&mut mock, &pair_options()).unwrap_err();
            assert!(error.contains("cleanup"));
            assert_eq!(error.contains("was verified"), !failed_write);
            assert!(!error.contains("0123456789abcdef"));
            assert_pair_payloads(&mock, true, true, !failed_write);
        }
    }

    #[test]
    fn pair_success_output_prints_only_explicitly_requested_id_not_raw_payloads() {
        let output = format_pair_result(PairOutcome::Registered, &pair_options());
        assert_eq!(output, "Requested desktop host registered and read back; setup session ended.\nPaired desktop hosts: 1\nhost-id 0123456789abcdef");
    }

    #[test]
    fn cleanup_failure_is_reported_once_and_does_not_return_table() {
        for malformed in [false, true] {
            let mut mock = MockUsb::ready();
            mock.diagnostic(vec![0, 24, 0, 0]);
            mock.diagnostic(one_host(if malformed { [0; 8] } else { ID }));
            mock.possession(0x90);
            let error = read_from(&mut mock).unwrap_err();
            assert!(error.contains("cleanup failed"));
            assert_eq!(error.contains("zero host ID"), malformed);
            mock.assert_payloads(FULL_SEQUENCE);
            assert!(mock.reads.is_empty());
        }
    }
}
