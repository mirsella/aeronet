#![expect(missing_docs, reason = "integration tests")]
use {
    aeronet_io::Session,
    aeronet_transport::{
        Transport, TransportConfig,
        lane::{LaneIndex, LaneKind},
        recv::recv_on,
        send::flush_on,
    },
    bevy_platform::time::Instant,
    core::time::Duration,
    octs::Bytes,
};

fn peer(now: Instant) -> Transport {
    let session = Session::new(now, 1024);
    let mut peer = Transport::new(
        &session,
        [LaneKind::ReliableUnordered],
        [LaneKind::ReliableUnordered],
        now,
    )
    .unwrap();
    peer.set_idle_keepalive(Some(Duration::from_millis(500)));
    peer
}

#[test]
fn idle_ticks_are_silent_and_keepalives_do_not_elicit_ack_loops() {
    let now = Instant::now();
    let mut a = peer(now);
    let mut b = peer(now);
    for millis in [0, 16, 33, 250, 499] {
        assert_eq!(
            flush_on(&mut a, now + Duration::from_millis(millis), 1024).count(),
            0
        );
    }
    let at = now + Duration::from_millis(500);
    let keepalive = flush_on(&mut a, at, 1024).next().unwrap();
    assert_eq!(a.num_unacked_packets(), 0);
    recv_on(&mut b, &TransportConfig::default(), at, &keepalive).unwrap();
    // B owes its own timed keepalive, but A must not respond to it.
    let reply = flush_on(&mut b, at, 1024).next().unwrap();
    recv_on(&mut a, &TransportConfig::default(), at, &reply).unwrap();
    assert_eq!(flush_on(&mut a, at, 1024).count(), 0);
    assert_eq!(flush_on(&mut b, at, 1024).count(), 0);
    assert_eq!(b.num_unacked_packets(), 0);
}

#[test]
fn data_and_ack_flush_immediately_and_lost_ack_retransmits_without_redelivery() {
    let now = Instant::now();
    let mut a = peer(now);
    let mut b = peer(now);
    let config = TransportConfig::default();
    a.send
        .push(
            LaneIndex::new(0),
            Bytes::from_static(b"last route and stop"),
            now,
        )
        .unwrap();
    let first = flush_on(&mut a, now, 1024).next().unwrap();
    recv_on(&mut b, &config, now, &first).unwrap();
    assert_eq!(b.recv.msgs.drain().count(), 1);
    assert_eq!(
        flush_on(&mut b, now, 1024).count(),
        1,
        "must not wait for the idle timer to ACK data"
    );
    // Deliberately lose the ACK; reliable state must remain and retry normally.
    let retry_at = now + Duration::from_secs(1);
    let retry = flush_on(&mut a, retry_at, 1024).next().unwrap();
    recv_on(&mut b, &config, retry_at, &retry).unwrap();
    assert_eq!(
        b.recv.msgs.drain().count(),
        0,
        "reliable duplicate delivered twice"
    );
    let ack = flush_on(&mut b, retry_at, 1024).next().unwrap();
    recv_on(&mut a, &config, retry_at, &ack).unwrap();
    assert_eq!(a.recv.acks.drain().count(), 1);
    assert_eq!(flush_on(&mut a, retry_at, 1024).count(), 0);
    assert_eq!(a.send.lanes()[0].num_queued_msgs(), 0);
}

#[test]
fn legacy_flush_policy_is_unchanged_until_explicitly_enabled() {
    let now = Instant::now();
    let mut peer = peer(now);
    peer.set_idle_keepalive(None);
    assert_eq!(flush_on(&mut peer, now, 1024).count(), 1);
    assert_eq!(flush_on(&mut peer, now, 1024).count(), 1);
}
