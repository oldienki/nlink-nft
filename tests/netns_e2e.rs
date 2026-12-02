//! Integration tests executed inside isolated rootless `unshare -Urn` network namespaces.

use nlink_nft::*;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::Command;
use std::time::Duration;

fn nft_list_table(family: &str, table: &str) -> String {
    let out = Command::new("nft")
        .args(["list", "table", family, table])
        .output()
        .expect("nft binary must be installed");
    assert!(
        out.status.success(),
        "nft list table failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
#[ignore = "requires netns"]
fn test_batch_create_ruleset_and_bridge_filter() {
    let st = Command::new("ip")
        .args(["link", "add", "name", "br-lan", "type", "bridge"])
        .status()
        .expect("iproute2 binary must be installed");
    assert!(st.success(), "failed to create dummy bridge br-lan");

    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();

    batch.add_table(Family::Inet, "dpi_test");
    batch.add_set(
        Family::Inet,
        "dpi_test",
        &SetSpec {
            name: "blocked_v4".into(),
            key: KeyType::Concat(vec![
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::InetProto,
            ]),
            size: 1024,
            dynamic: true,
            timeout: Some(Duration::from_secs(120)),
        },
    );
    batch.add_chain(
        Family::Inet,
        "dpi_test",
        &ChainSpec {
            name: "forward_dpi".into(),
            hook: Hook::Forward,
            priority: -10,
            policy_accept: true,
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_test",
        "forward_dpi",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchIifName {
                    name: "br-lan".into(),
                    invert: true,
                },
                Stmt::MatchOifName {
                    name: "br-lan".into(),
                    invert: true,
                },
                Stmt::Return,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_test",
        "forward_dpi",
        &RuleSpec {
            stmts: vec![
                Stmt::LookupSet {
                    fields: vec![
                        PacketField::Ipv4Src,
                        PacketField::L4SrcPort,
                        PacketField::Ipv4Dst,
                        PacketField::L4DstPort,
                        PacketField::L4Proto,
                    ],
                    set_name: "blocked_v4".into(),
                },
                Stmt::Drop,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_test",
        "forward_dpi",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchCtMark {
                    mask: 0x0f,
                    value: 0x01,
                },
                Stmt::Accept,
            ],
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_test",
        "forward_dpi",
        &RuleSpec {
            stmts: vec![
                Stmt::MatchL4ProtoSet(vec![6, 17]),
                Stmt::Queue {
                    num: 0,
                    total: 4,
                    bypass: true,
                    fanout: true,
                },
            ],
        },
    );
    batch.commit().expect("batch commit failed");

    let dump = nft_list_table("inet", "dpi_test");
    assert!(dump.contains("flags dynamic,timeout"), "dump:\n{dump}");
    assert!(dump.contains("timeout 2m"), "dump:\n{dump}");
    assert!(
        dump.contains(r#"iifname != "br-lan" oifname != "br-lan" return"#),
        "dump:\n{dump}"
    );
    assert!(dump.contains("@blocked_v4 drop"), "dump:\n{dump}");
    assert!(
        dump.contains("ct mark & 0x0000000f == 0x00000001 accept"),
        "dump:\n{dump}"
    );
    assert!(
        dump.contains("queue flags bypass,fanout to 0-3"),
        "dump:\n{dump}"
    );
}

#[test]
#[ignore = "requires netns"]
fn test_set_elem_concat_ttl_expiry() {
    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();
    batch.add_table(Family::Inet, "dpi_ttl");
    batch.add_set(
        Family::Inet,
        "dpi_ttl",
        &SetSpec {
            name: "blocked_v4".into(),
            key: KeyType::Concat(vec![
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::InetProto,
            ]),
            size: 128,
            dynamic: true,
            timeout: Some(Duration::from_secs(60)),
        },
    );
    batch.commit().expect("batch commit failed");

    let key = KeyValue::Concat(vec![
        KeyValue::Ipv4(Ipv4Addr::new(10, 0, 0, 2)),
        KeyValue::Port(41234),
        KeyValue::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
        KeyValue::Port(443),
        KeyValue::Proto(6),
    ]);

    let mut batch = sock.batch();
    batch.add_set_elem(
        Family::Inet,
        "dpi_ttl",
        "blocked_v4",
        &key,
        Some(Duration::from_millis(200)),
    );
    batch.commit().expect("failed to insert set element");

    let dump = nft_list_table("inet", "dpi_ttl");
    assert!(
        dump.contains("10.0.0.2 . 41234 . 1.1.1.1 . 443 . tcp"),
        "element missing after insert:\n{dump}"
    );

    std::thread::sleep(Duration::from_millis(250));
    let dump_after = nft_list_table("inet", "dpi_ttl");
    assert!(
        !dump_after.contains("10.0.0.2"),
        "element did not expire:\n{dump_after}"
    );
}

#[test]
#[ignore = "requires netns"]
fn test_real_udp_flow_drop_and_unban() {
    let rx = UdpSocket::bind("127.0.0.1:0").expect("failed to bind rx socket");
    rx.set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let dst = rx.local_addr().unwrap();

    let tx = UdpSocket::bind("127.0.0.1:0").expect("failed to bind tx socket");
    let src = tx.local_addr().unwrap();

    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();
    batch.add_table(Family::Inet, "dpi_e2e");
    batch.add_set(
        Family::Inet,
        "dpi_e2e",
        &SetSpec {
            name: "blocked_v4".into(),
            key: KeyType::Concat(vec![
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::Ipv4Addr,
                KeyType::InetService,
                KeyType::InetProto,
            ]),
            size: 128,
            dynamic: true,
            timeout: Some(Duration::from_secs(60)),
        },
    );
    batch.add_chain(
        Family::Inet,
        "dpi_e2e",
        &ChainSpec {
            name: "out_filter".into(),
            hook: Hook::Output,
            priority: 0,
            policy_accept: true,
        },
    );
    batch.add_rule(
        Family::Inet,
        "dpi_e2e",
        "out_filter",
        &RuleSpec {
            stmts: vec![
                Stmt::LookupSet {
                    fields: vec![
                        PacketField::Ipv4Src,
                        PacketField::L4SrcPort,
                        PacketField::Ipv4Dst,
                        PacketField::L4DstPort,
                        PacketField::L4Proto,
                    ],
                    set_name: "blocked_v4".into(),
                },
                Stmt::Drop,
            ],
        },
    );
    batch.commit().expect("batch commit failed");

    // 1. Traffic passes before adding the 5-tuple to the set
    tx.send_to(b"ping", dst).expect("initial send failed");
    let mut buf = [0u8; 16];
    assert_eq!(rx.recv(&mut buf).expect("initial recv failed"), 4);

    // 2. Insert 5-tuple into blocked_v4
    let key = KeyValue::Concat(vec![
        KeyValue::Ipv4(Ipv4Addr::LOCALHOST),
        KeyValue::Port(src.port()),
        KeyValue::Ipv4(Ipv4Addr::LOCALHOST),
        KeyValue::Port(dst.port()),
        KeyValue::Proto(17),
    ]);
    let mut batch = sock.batch();
    batch.add_set_elem(Family::Inet, "dpi_e2e", "blocked_v4", &key, None);
    batch.commit().expect("failed to ban tuple");

    // 3. Kernel drops subsequent packets on Output hook with EPERM
    let err = tx
        .send_to(b"blocked", dst)
        .expect_err("expected EPERM after tuple ban");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));

    // 4. Delete tuple from set -> traffic flows again
    let mut batch = sock.batch();
    batch.del_set_elem(Family::Inet, "dpi_e2e", "blocked_v4", &key);
    batch.commit().expect("failed to unban tuple");

    tx.send_to(b"pong", dst)
        .expect("send failed after tuple removal");
    assert_eq!(rx.recv(&mut buf).expect("recv failed after unban"), 4);
}

#[test]
#[ignore = "requires netns"]
fn test_batch_rollback_and_ext_ack() {
    let mut sock = NftSocket::open().expect("failed to open netfilter socket");
    let mut batch = sock.batch();
    batch.add_table(Family::Inet, "dpi_rollback");
    batch.add_chain(
        Family::Inet,
        "dpi_rollback",
        &ChainSpec {
            name: "c1".into(),
            hook: Hook::Output,
            priority: 0,
            policy_accept: true,
        },
    );
    // Reference a non-existent set to force a kernel error and batch rollback
    batch.add_rule(
        Family::Inet,
        "dpi_rollback",
        "c1",
        &RuleSpec {
            stmts: vec![
                Stmt::LookupSet {
                    fields: vec![PacketField::Ipv4Src],
                    set_name: "nonexistent_set".into(),
                },
                Stmt::Drop,
            ],
        },
    );

    let err = batch.commit().expect_err("expected batch to fail");
    match err {
        NftError::Kernel {
            errno,
            offset,
            ext_ack,
        } => {
            assert_eq!(errno, libc::ENOENT);
            assert!(offset.is_some(), "expected ext_ack attribute offset");
            assert!(!ext_ack.is_empty(), "expected non-empty ext_ack message");
        }
        other => panic!("unexpected error variant: {other:?}"),
    }

    // Verify atomic rollback: table `dpi_rollback` must not exist
    let out = Command::new("nft")
        .args(["list", "table", "inet", "dpi_rollback"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "table should have been rolled back on batch failure"
    );
}
