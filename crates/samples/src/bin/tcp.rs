//! A reader connects, asks for a stream, and gets a million encrypted messages. One signature on each side.
//!
//! `cargo run --release --bin tcp` runs both sides, and then the same without `hapteron` to compare.

use std::{
    error::Error,
    io::{BufReader, BufWriter, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Instant,
};

use hapteron::{Asked, Event, Expect, Id, Invitation, Reader, Signer, Source, Terms, numbers::*};
use hapteron_engine::clock;
use hapteron_samples::{new_key, place, read_frame};

const MESSAGES: u64 = 1_000_000;
const MESSAGE: [u8; 100] = [7; 100];

fn serve(listener: &TcpListener, author: &dyn Signer) -> Result<(), Box<dyn Error + Send + Sync>> {
    let place = place("sample");
    let (stream, _) = listener.accept()?;
    let (mut from, mut to) = (BufReader::new(&stream), BufWriter::with_capacity(1 << 16, &stream));

    let mut invitation = Vec::new();
    read_frame(&mut from, &mut invitation)?;
    let asked = Asked::read(&place.domain, &invitation)?;
    let answer = asked.accept(&place.world())?; // here a server looks whether `asked.reader` is welcome
    // The tags prove everything to this reader, so there is no need for checkpoints.
    let terms = Terms { window: 0, ..Terms::until(clock() + 3600, hapteron_awslc::random()) };
    let (mut source, first) = Source::open(&place.domain, author, &terms, Some(answer))?;
    to.write_all(&first)?;

    let mut frame = vec![0; MESSAGE.len() + source.overhead()];
    for _ in 0..MESSAGES {
        let n = source.data(&MESSAGE, &mut frame)?;
        to.write_all(&frame[..n])?;
    }
    let n = source.end(&mut frame)?;
    to.write_all(&frame[..n])?;
    Ok(to.flush()?)
}

fn read(address: &str, author: &[u8]) -> Result<u64, Box<dyn Error>> {
    let (place, me) = (place("sample"), new_key(ED25519));
    let mut stream = TcpStream::connect(address)?;
    let offers = [(Id::Number(AES_256_GCM), Id::Number(X_WING))];
    let nonce = hapteron_awslc::random();
    let invitation = Invitation::new(&place.domain, &place.modules, Some(&me), clock() + 60, nonce, &offers)?;
    stream.write_all(invitation.frame())?;

    let (mut from, mut frame) = (BufReader::with_capacity(1 << 16, stream), Vec::new());
    read_frame(&mut from, &mut frame)?;
    let expect = Expect { me: Some(me.authority()), invitation: Some(&invitation), ..Expect::of(author) };
    let mut reader = Reader::open(&place.world(), &expect, &frame)?;
    let (mut count, mut world) = (0, place.world());
    while !reader.ended() {
        if !read_frame(&mut from, &mut frame)? {
            return Err("the connection ended too early".into());
        }
        if let Event::Message { content, .. } = reader.take(&world, &mut frame)? {
            assert_eq!(content, MESSAGE);
            count += 1;
            if count % 1000 == 0 {
                world = place.world(); // look at the clock from time to time
            }
        }
    }
    Ok(count)
}

fn main() -> Result<(), Box<dyn Error>> {
    let author = new_key(ML_DSA_65);
    let name = author.authority().to_vec();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let start = Instant::now();
    let count = thread::scope(|s| {
        let server = s.spawn(|| serve(&listener, &author));
        let count = read(&address, &name);
        server.join().expect("no panic").map_err(|e| e.to_string())?;
        count
    })?;
    let with = start.elapsed().as_secs_f64();
    println!("{count} messages, encrypted and authenticated: {:.0} messages/s", count as f64 / with);

    let start = Instant::now();
    thread::scope(|s| {
        s.spawn(|| -> std::io::Result<()> {
            let mut to = BufWriter::with_capacity(1 << 16, listener.accept()?.0);
            (0..MESSAGES).try_for_each(|_| to.write_all(&[&[0; 4][..], &MESSAGE].concat()))
        });
        let mut from = BufReader::with_capacity(1 << 16, TcpStream::connect(&address)?);
        let mut buffer = [0; 104];
        (0..MESSAGES).try_for_each(|_| from.read_exact(&mut buffer))
    })?;
    println!("the same without any protection: {:.0} messages/s", MESSAGES as f64 / start.elapsed().as_secs_f64());
    Ok(())
}
