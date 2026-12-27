//! Messages over UDP. Some get lost, some arrive twice or in another order, and somebody else sends datagrams as well. The
//! reader takes every genuine message that arrives once, and nothing else.
//!
//! `cargo run --release --bin udp` runs both sides.

use std::{collections::BTreeMap, error::Error, net::UdpSocket, time::Duration};

use hapteron::{Asked, Event, Expect, Id, Invitation, Order, Reader, Signer, Source, Terms, numbers::*};
use hapteron_engine::clock;
use hapteron_samples::{new_key, place};

fn main() -> Result<(), Box<dyn Error>> {
    let (place, author, me) = (place("sample"), new_key(ML_DSA_65), new_key(ED25519));
    let (a, b) = (UdpSocket::bind("127.0.0.1:0")?, UdpSocket::bind("127.0.0.1:0")?);
    a.connect(b.local_addr()?)?;
    b.connect(a.local_addr()?)?;
    b.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut buffer = vec![0; 1 << 16];

    // The first two frames are longer than a packet on most networks (5 to 6 KB with ML-DSA-65 and X-Wing), but fit into
    // a datagram. A program for real networks sends them over TCP, or in pieces, and again if there is no answer.
    let offers = [(Id::Number(HMAC_SHA_256_128), Id::Number(X_WING))];
    let nonce = hapteron_awslc::random();
    let invitation = Invitation::new(&place.domain, &place.modules, Some(&me), clock() + 60, nonce, &offers)?;
    b.send(invitation.frame())?;
    let n = a.recv(&mut buffer)?;
    let answer = Asked::read(&place.domain, &buffer[..n])?.accept(&place.world())?;
    let terms = Terms { order: Order::Any, window: 0, ..Terms::until(clock() + 3600, hapteron_awslc::random()) };
    let (mut source, first) = Source::open(&place.domain, &author, &terms, Some(answer))?;
    println!("the reader asks with {n} bytes, the source answers with {}", first.len());
    a.send(&first)?;
    let n = b.recv(&mut buffer)?;
    let expect = Expect { me: Some(me.authority()), invitation: Some(&invitation), ..Expect::of(author.authority()) };
    let mut reader = Reader::open(&place.world(), &expect, &buffer[..n])?;

    let mut dice = 1u64;
    let mut roll = |sides: u64| {
        dice ^= dice << 13;
        dice ^= dice >> 7;
        dice ^= dice << 17;
        dice % sides
    };
    let (mut late, mut lost, mut twice, mut forged) = (Vec::new(), 0, 0, 0);
    let (mut got, mut refused) = (0, BTreeMap::new());
    const MESSAGES: u64 = 20_000;
    for i in 0..MESSAGES {
        let message = format!("message {i}");
        let mut frame = vec![0; message.len() + source.overhead()];
        source.data(message.as_bytes(), &mut frame)?;
        match roll(20) {
            0 => lost += 1,
            1 | 2 => late.push(frame.clone()),
            3 => {
                twice += 1;
                a.send(&frame)?;
                a.send(&frame)?;
            }
            4 => {
                forged += 1;
                let mut other = frame.clone();
                let at = roll(frame.len() as u64) as usize;
                other[at] ^= 1 << roll(8);
                a.send(&other)?;
                a.send(&frame)?;
            }
            _ => drop(a.send(&frame)?),
        }
        if late.len() > 5 || i == MESSAGES - 1 {
            late.drain(..).try_for_each(|f| a.send(&f).map(|_| ()))?;
        }
        if i % 50 == 49 {
            let mut end = i == MESSAGES - 1;
            b.set_nonblocking(true)?;
            while let Ok(n) = b.recv(&mut buffer).or_else(|e| {
                // At the end, wait a little longer.
                b.set_nonblocking(false)?;
                if std::mem::take(&mut end) { b.recv(&mut buffer) } else { Err(e) }
            }) {
                match reader.take(&place.world(), &mut buffer[..n]) {
                    Ok(Event::Message { position, content }) => {
                        assert_eq!(content, format!("message {position}").as_bytes());
                        got += 1;
                    }
                    Ok(_) => unreachable!("there are only messages"),
                    Err(e) => *refused.entry(e.to_string()).or_insert(0) += 1,
                }
            }
        }
    }
    println!("{MESSAGES} messages sent: {lost} were lost, {twice} arrived twice, {forged} came with a changed copy");
    println!("{got} messages accepted, each of them genuine and only once");
    refused.iter().for_each(|(why, n)| println!("{n:>6} datagrams refused: {why}"));
    assert_eq!((got, refused.values().sum::<u64>()), (MESSAGES - lost, twice + forged));
    Ok(())
}
