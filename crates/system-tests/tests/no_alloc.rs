//! Once a stream is running, a message costs no allocation, neither to send nor to read.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use hapteron::{numbers::*, *};
use hapteron_system_tests::{domain, key, terms};

struct Counting;

thread_local!(static COUNT: Cell<usize> = const { Cell::new(0) });

// SAFETY: everything is left to the allocator of the system.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNT.set(COUNT.get() + 1);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn count(f: impl FnOnce()) -> usize {
    let before = COUNT.get();
    f();
    COUNT.get() - before
}

#[test]
fn messages_are_free_of_allocations() {
    assert!(count(|| drop(std::hint::black_box(vec![1]))) > 0, "the counter works");
    for modules in [hapteron_awslc::modules(), hapteron_rustcrypto::modules()] {
        let (d, me) = (domain(&modules), key(ED25519));
        let w = World { modules: &modules, domain: &d, now: 0, memory: &Nothing };
        for seal in [None, Some(HMAC_SHA_256_128), Some(AES_256_GMAC), Some(AES_256_GCM), Some(CHACHA20_POLY1305)] {
            let offers = seal.map(|s| (Id::Number(s), Id::Number(ML_KEM_768)));
            for t in [terms(Order::Every, 64), terms(Order::Every, 0), terms(Order::Any, 0)] {
                if seal.is_none() && t.window == 0 {
                    continue;
                }
                let i = Invitation::new(&d, &modules, Some(&me), 9, [0; 32], offers.as_slice()).unwrap();
                let answer = Asked::read(&d, i.frame()).unwrap().accept(&w).unwrap();
                let (mut source, open) = Source::open(&d, &me, &t, Some(answer)).unwrap();
                let author = Author::Known(me.authority());
                let e = Expect { author, me: Some(me.authority()), invitation: Some(&i), window: 64 };
                let mut reader = Reader::open(&w, &e, &open).unwrap();
                let (message, mut frame) = ([5; 100], [0; 200]);
                for round in 0..4 {
                    let n = count(|| {
                        for _ in 0..64 {
                            let n = source.data(&message, &mut frame).unwrap();
                            assert!(reader.take(&w, &mut frame[..n]).is_ok());
                        }
                    });
                    assert!(round == 0 || n == 0, "{seal:?} {:?} {}: {n} allocations", t.order, t.window);
                    if t.window > 0 {
                        let batch = source.cut(false).unwrap();
                        let proof = me.prove(&batch.statement()).unwrap();
                        let mut f = source.checkpoint(&batch, &proof).unwrap();
                        let Ok(Event::Checkpoint(c)) = reader.take(&w, &mut f) else { panic!() };
                        reader.settle(&w, &[c]).unwrap();
                    }
                }
            }
        }
        // the fourth kind: each message shows its way to a checkpoint
        let (mut source, open) = Source::open(&d, &me, &terms(Order::Any, 64), None).unwrap();
        let e = Expect { author: Author::Known(me.authority()), me: None, invitation: None, window: 64 };
        let mut reader = Reader::open(&w, &e, &open).unwrap();
        for round in 0..3 {
            let n = count(|| (0..64).for_each(|_| assert!(source.add(&[5; 100]).is_ok())));
            assert!(round == 0 || n == 0);
            let batch = source.cut(false).unwrap();
            let proof = me.prove(&batch.statement()).unwrap();
            let mut f = source.checkpoint(&batch, &proof).unwrap();
            let Ok(Event::Checkpoint(c)) = reader.take(&w, &mut f) else { panic!() };
            reader.settle(&w, &[c]).unwrap();
            let mut frame = [0; 400];
            let n = count(|| {
                for p in batch.first()..batch.first() + 64 {
                    let n = batch.data(p, &[5; 100], &mut frame).unwrap();
                    assert!(reader.take(&w, &mut frame[..n]).is_ok());
                }
            });
            assert_eq!(n, 0);
        }
    }
}
