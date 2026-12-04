use super::*;
use std::collections::{BTreeMap, VecDeque};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wire::{Segment, CLOSE, PING, TERMINATE};

struct Pending {
    payload: Vec<u8>,
    sent: Option<tokio::time::Instant>,
}

fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

// Bounded selective-repeat sender. mKCP's wire protocol is not ikcp's ARQ format.
pub(super) async fn run(
    io: DuplexStream,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    conv: u16,
    settings: KcpSettings,
    mut input: mpsc::Receiver<Vec<Segment>>,
) {
    let (mut reader, mut writer) = tokio::io::split(io);
    let mut timer = tokio::time::interval(Duration::from_millis(settings.tti));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let start = tokio::time::Instant::now();
    let mut last_input = start;
    let mut last_ping = start - Duration::from_secs(3);
    let mut sending = BTreeMap::<u32, Pending>::new();
    let mut receiving = BTreeMap::<u32, Vec<u8>>::new();
    let mut acks = VecDeque::<(u32, u32)>::new();
    let mut next_send = 0u32;
    let mut next_recv = 0u32;
    let mut remote_window = 32u32;
    let mut read_buf = vec![0; settings.mtu - 24];
    let mut delivery = Vec::new();
    let mut delivered = 0usize;
    let mut local_closed = false;
    let mut peer_closed = false;
    let mut peer_terminated = false;
    let mut close_started = None;
    let mut terminating = None;
    let mut rto = Duration::from_millis(200);
    loop {
        tokio::select! {
            read = reader.read(&mut read_buf), if !local_closed && !peer_closed && sending.len() < WINDOW as usize => {
                if next_send == u32::MAX { break; }
                match read {
                    Ok(0) | Err(_) => { local_closed = true; }
                    Ok(n) => {
                        sending.insert(next_send, Pending { payload: read_buf[..n].to_vec(), sent: None });
                        next_send = next_send.wrapping_add(1);
                    }
                }
            }
            written = writer.write(&delivery[delivered..]), if delivered < delivery.len() => {
                match written {
                    Ok(0) | Err(_) => { local_closed = true; delivery.clear(); delivered = 0; }
                    Ok(n) => {
                        delivered += n;
                        if delivered == delivery.len() {
                            delivery.clear(); delivered = 0; next_recv = next_recv.wrapping_add(1);
                        }
                    }
                }
            }
            packet = input.recv() => {
                let Some(segments) = packet else { break };
                last_input = tokio::time::Instant::now();
                for segment in segments {
                    if segment.conv() != conv { continue; }
                    if segment.option() & CLOSE != 0 {
                        peer_closed = true;
                        local_closed = true;
                        close_started.get_or_insert(tokio::time::Instant::now());
                    }
                    match segment {
                        Segment::Data { number, timestamp, payload, .. } => {
                            if number.wrapping_sub(next_recv) < WINDOW {
                                if number != next_recv || delivery.is_empty() {
                                    receiving.entry(number).or_insert(payload);
                                }
                                if acks.len() < (WINDOW as usize * 2) { acks.push_back((number, timestamp)); }
                            } else if before(number, next_recv) && acks.len() < WINDOW as usize * 2 {
                                acks.push_back((number, timestamp));
                            }
                        }
                        Segment::Ack { receiving_window, receiving_next, timestamp, numbers, .. } => {
                            // Peer cumulative ACKs must never acknowledge data not yet queued locally.
                            if !before(next_send, receiving_next) {
                                sending.retain(|&number, _| !before(number, receiving_next));
                            }
                            if receiving_window.wrapping_sub(next_send) < 0x8000_0000
                                || next_send.wrapping_sub(receiving_window) < WINDOW {
                                remote_window = receiving_window;
                            }
                            let mut removed = false;
                            for number in numbers { removed |= sending.remove(&number).is_some(); }
                            let now = start.elapsed().as_millis() as u32;
                            let sample = now.wrapping_sub(timestamp);
                            if removed && sample < 10_000 {
                                rto = Duration::from_millis((u64::from(sample) * 2).clamp(100, 10_000));
                            }
                        }
                        Segment::Command { command, receiving_next, .. } => {
                            if !before(next_send, receiving_next) {
                                sending.retain(|&number, _| !before(number, receiving_next));
                            }
                            if command == TERMINATE {
                                let reply = Segment::Command { conv, option: 0, command: TERMINATE,
                                    sending_next: sending.keys().next().copied().unwrap_or(next_send),
                                    receiving_next: next_recv, peer_rto: rto.as_millis() as u32 };
                                let _ = socket.send_to(&reply.encode(), peer).await;
                                peer_closed = true;
                                // A terminating peer has sent all its data. Drain ordered bytes first.
                                peer_terminated = true;
                                terminating.get_or_insert(tokio::time::Instant::now());
                            }
                        }
                    }
                }
            }
            _ = timer.tick() => {
                let now = tokio::time::Instant::now();
                if now.duration_since(last_input) >= Duration::from_secs(30) { break; }
                if terminating.is_some_and(|since| now.duration_since(since) >= Duration::from_secs(8)) { break; }
                if local_closed {
                    let since = *close_started.get_or_insert(now);
                    if sending.is_empty() || now.duration_since(since) >= Duration::from_secs(15) {
                        terminating.get_or_insert(now);
                    }
                }
                let option = if local_closed { CLOSE } else { 0 };
                let timestamp = start.elapsed().as_millis() as u32;
                let una = sending.keys().next().copied().unwrap_or(next_send);
                // Advertise newly freed receive space even with no pending selective ACKs.
                let window = Segment::Ack { conv, option, receiving_window: next_recv.wrapping_add(WINDOW),
                    receiving_next: next_recv, timestamp, numbers: Vec::new() };
                if socket.send_to(&window.encode(), peer).await.is_err() { return; }
                while !acks.is_empty() {
                    let mut numbers = Vec::new();
                    let mut echo = 0;
                    for _ in 0..((settings.mtu - 23) / 4).min(128) {
                        let Some((number, ts)) = acks.pop_front() else { break };
                        numbers.push(number); echo = ts;
                    }
                    let ack = Segment::Ack { conv, option, receiving_window: next_recv.wrapping_add(WINDOW),
                        receiving_next: next_recv, timestamp: echo, numbers };
                    if socket.send_to(&ack.encode(), peer).await.is_err() { return; }
                }
                let mut budget = 16;
                for (&number, pending) in &mut sending {
                    if budget == 0 { break; }
                    if !before(number, remote_window) { continue; }
                    if pending.sent.is_none_or(|sent| now.duration_since(sent) >= rto) {
                        let data = Segment::Data { conv, option, timestamp, number, sending_next: una,
                            payload: pending.payload.clone() };
                        if socket.send_to(&data.encode(), peer).await.is_err() { return; }
                        pending.sent = Some(now); budget -= 1;
                    }
                }
                if now.duration_since(last_ping) >= Duration::from_secs(if terminating.is_some() { 1 } else { 3 }) {
                    let ping = Segment::Command { conv, option, command: if terminating.is_some() { TERMINATE } else { PING },
                        sending_next: una, receiving_next: next_recv, peer_rto: rto.as_millis() as u32 };
                    if socket.send_to(&ping.encode(), peer).await.is_err() { return; }
                    last_ping = now;
                }
            }
        }
        if peer_terminated && delivery.is_empty() && receiving.is_empty() {
            break;
        }
        if delivery.is_empty() {
            if let Some(data) = receiving.remove(&next_recv) {
                if data.is_empty() {
                    next_recv = next_recv.wrapping_add(1);
                } else {
                    delivery = data;
                    delivered = 0;
                }
            }
        }
    }
    let _ = writer.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::before;
    #[test]
    fn sequence_order_wraps() {
        assert!(before(u32::MAX, 0));
        assert!(!before(0, u32::MAX));
        assert!(!before(7, 7));
    }
}
