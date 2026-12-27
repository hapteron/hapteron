//! One side of a stream, for `bindings/interop.py`. The programs of all languages do the same. This one does not use the C
//! interface.

use std::{env, error::Error, io::stdin};

use hapteron::{Asked, Claim, Event, Expect, Id, Invitation, Order, Reader, Signer, Source, Terms, numbers::*};
use hapteron_engine::{Place, clock};
use hapteron_samples::{new_key, place};

const COUNT: usize = 100;

type Outcome = Result<(), Box<dyn Error>>;

fn say(b: &[u8]) {
    println!("{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
}

fn hear() -> Vec<u8> {
    let mut s = String::new();
    stdin().read_line(&mut s).expect("a line");
    let s = s.trim_end();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hexadecimal digits")).collect()
}

fn write(place: &Place, order: Order, seal: i32, window: u32) -> Outcome {
    let author = new_key(ML_DSA_65);
    let answer = Asked::read(&place.domain, &hear())?.accept(&place.world())?;
    let terms = Terms { order, window, label: b"peer", ..Terms::until(clock() + 600, hapteron_awslc::random()) };
    let (mut source, first) = Source::open(&place.domain, &author, &terms, Some(answer))?;
    say(author.authority());
    say(&first);
    let apart = order == Order::Any && seal == 0;
    let mut waiting: Vec<String> = Vec::new();
    let checkpoint = |source: &mut Source, waiting: &mut Vec<String>, last| -> Outcome {
        let batch = source.cut(last)?;
        say(&source.checkpoint(&batch, &author.prove(&batch.statement())?)?);
        for (i, m) in waiting.drain(..).enumerate() {
            let mut frame = vec![0; m.len() + batch.overhead()];
            let n = batch.data(batch.first() + i as u64, m.as_bytes(), &mut frame)?;
            say(&frame[..n]);
        }
        Ok(())
    };
    for i in 0..COUNT {
        if source.room() == Some(0) {
            checkpoint(&mut source, &mut waiting, false)?;
        }
        let message = format!("message {i}");
        if apart {
            source.add(message.as_bytes())?;
            waiting.push(message);
        } else {
            let mut frame = vec![0; message.len() + source.overhead()];
            source.data(message.as_bytes(), &mut frame)?;
            say(&frame);
        }
    }
    if window > 0 {
        return checkpoint(&mut source, &mut waiting, true);
    }
    let mut frame = vec![0; source.overhead()];
    source.end(&mut frame)?;
    say(&frame);
    Ok(())
}

fn read(place: &Place, order: Order, seal: i32, window: u32) -> Outcome {
    let me = new_key(ED25519);
    let offer = [(Id::Number(seal), Id::Number(X_WING))];
    let offers = if seal == 0 { &[][..] } else { &offer };
    let nonce = hapteron_awslc::random();
    let invitation = Invitation::new(&place.domain, &place.modules, Some(&me), clock() + 60, nonce, offers)?;
    say(invitation.frame());
    let author = hear();
    let expect = Expect { me: Some(me.authority()), invitation: Some(&invitation), window, ..Expect::of(&author) };
    let mut reader = Reader::open(&place.world(), &expect, &hear())?;
    let (mut count, mut kept, mut claims) = (0, Vec::new(), Vec::<Box<Claim>>::new());
    loop {
        let mut frame = hear();
        if frame.is_empty() {
            break;
        }
        let copy = frame.clone();
        match reader.take(&place.world(), &mut frame)? {
            Event::Message { position, content } | Event::Unproven { position, content } => {
                assert_eq!(content, format!("message {position}").as_bytes());
                count += 1;
                if position == 17 {
                    kept = copy;
                }
            }
            Event::Checkpoint(claim) => {
                let claim = [claim];
                reader.settle(&place.world(), &claim)?;
                claims.extend(claim);
            }
            Event::End => {}
        }
    }
    let label = String::from_utf8_lossy(reader.opening().label).into_owned();
    println!("{count} messages, {} proven, label {label}", reader.proven());
    let claim = claims.iter().find(|c| c.first() <= 17 && 17 < c.first() + c.count() as u64);
    say(&match (claim, order) {
        (None, _) => Vec::new(),
        (Some(c), Order::Any) => c.evidence_from(&kept)?,
        (Some(c), Order::Every) => c.evidence(17)?,
    });
    Ok(())
}

fn check(place: &Place) -> Outcome {
    let (author, evidence) = (hear(), hear());
    println!("position {}", place.world().check_evidence(&author, b"message 17", &evidence)?.position);
    Ok(())
}

fn main() -> Outcome {
    let a: Vec<String> = env::args().skip(1).collect();
    let place = place("peer");
    let number = |i: usize| a[i].parse::<i32>();
    let order = || Ok::<_, Box<dyn Error>>(if number(1)? == 0 { Order::Every } else { Order::Any });
    match &a[0][..] {
        "write" => write(&place, order()?, number(2)?, number(3)? as u32),
        "read" => read(&place, order()?, number(2)?, number(3)? as u32),
        _ => check(&place),
    }
}
