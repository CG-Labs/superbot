//! Many writers on their own connections to one file, as botd's workers and a separate
//! reader would be: sequences stay contiguous with no duplicates, one decision wins each
//! race and the log agrees with it, and a snapshot is one consistent cut.

use super::*;
use std::sync::{Arc, Barrier};
use std::thread;

const THREADS: usize = 8;

fn race<T: Send + 'static>(path: &Path, f: impl Fn(usize, &Connection) -> T + Send + Sync + 'static) -> Vec<T> {
    let barrier = Arc::new(Barrier::new(THREADS));
    let f = Arc::new(f);
    let handles: Vec<_> = (0..THREADS)
        .map(|i| {
            let (barrier, f, path) = (barrier.clone(), f.clone(), path.to_path_buf());
            thread::spawn(move || {
                let c = open(&path);
                barrier.wait();
                f(i, &c)
            })
        })
        .collect();
    handles.into_iter().map(|h| h.join().unwrap()).collect()
}

#[test]
fn concurrent_commands_get_contiguous_sequences_without_duplicates() {
    let (path, c) = fresh("concurrent");
    const EACH: usize = 25;
    let answers: Vec<Vec<Answer>> = race(&path, |i, c| {
        (0..EACH)
            .map(|j| {
                let body = save(&format!("cmd_t{i}_draft_{j:04}"), &format!("th_{i}"), j as u64, &format!("{i}/{j}"));
                submit(c, &alice(), &body, AT, |ctx| draft_save(ctx, &body)).unwrap()
            })
            .collect()
    });
    let mut seqs: Vec<u64> = answers.iter().flatten().map(|a| a.body["seq"].as_str().unwrap().parse().unwrap()).collect();
    assert!(answers.iter().flatten().all(|a| a.status == 200 && !a.replay));
    seqs.sort();
    assert_eq!(seqs, (1..=(THREADS * EACH) as u64).collect::<Vec<_>>(), "every sequence once, none skipped");

    let events = all_events(&c, &alice());
    assert_eq!(events.len(), THREADS * EACH);
    for (k, e) in events.iter().enumerate() {
        assert_eq!((e.seq, e.prev), (k as u64 + 1, k as u64));
        let a = answers.iter().flatten().find(|a| a.body["commandId"] == json!(e.command_id)).unwrap();
        assert_eq!(a.body["seq"], json!(e.seq.to_string()), "each receipt names its own commit");
        assert_eq!(a.committed[0].event, *e, "the stream sends what the log holds");
    }
    // Each thread's commands committed in the order it sent them.
    for (i, theirs) in answers.iter().enumerate() {
        let mine: Vec<u64> = theirs.iter().map(|a| a.body["seq"].as_str().unwrap().parse().unwrap()).collect();
        assert!(mine.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(draft(&c, &alice(), &format!("th_{i}")).0, EACH as u64);
    }
    assert_sound(&c, &alice());
}

#[test]
fn racing_saves_over_one_revision_have_exactly_one_winner() {
    let (path, c) = fresh("race-draft");
    let answers = race(&path, |i, c| {
        let body = save(&format!("cmd_dev{i}_draft_0001"), "th_2", 0, &format!("from device {i}"));
        submit(c, &alice(), &body, AT, |ctx| draft_save(ctx, &body)).unwrap()
    });
    let winners: Vec<&Answer> = answers.iter().filter(|a| a.status == 200).collect();
    assert_eq!(winners.len(), 1, "{answers:?}");
    let winner = winners[0];
    let winner_text = format!("from device {}", winner.body["commandId"].as_str().unwrap()[7..8].parse::<usize>().unwrap());
    assert_eq!(draft(&c, &alice(), "th_2"), (1, winner_text.clone()));
    for loser in answers.iter().filter(|a| a.status != 200) {
        assert_eq!(loser.status, 409);
        assert_eq!(loser.body["code"], "revision_conflict");
        assert_eq!(loser.body["draft"]["text"], json!(winner_text), "every loser sees the winner");
    }
    let events = all_events(&c, &alice());
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].command_id.as_deref(), winner.body["commandId"].as_str(), "the log agrees on the winner");
    assert_eq!(count(&c, "SELECT count(*) FROM protocol_receipts WHERE status = 409"), (THREADS - 1) as i64);
    assert_sound(&c, &alice());
}

#[test]
fn the_same_command_sent_at_once_from_every_thread_applies_once() {
    let (path, c) = fresh("race-retry");
    let answers = race(&path, |_, c| {
        let body = save("cmd_ios_draft_0001", "th_2", 0, "Book the venue");
        submit(c, &alice(), &body, AT, |ctx| draft_save(ctx, &body)).unwrap()
    });
    assert!(answers.iter().all(|a| a.status == 200 && a.body == answers[0].body), "{answers:?}");
    assert_eq!(answers.iter().filter(|a| !a.replay).count(), 1, "one ran; the rest replayed");
    assert_eq!(draft(&c, &alice(), "th_2"), (1, "Book the venue".into()));
    assert_eq!(all_events(&c, &alice()).len(), 1);
    assert_sound(&c, &alice());
}

#[test]
fn the_same_id_with_different_bodies_at_once_keeps_only_the_first() {
    let (path, c) = fresh("race-reuse");
    let answers = race(&path, |i, c| {
        let body = save("cmd_ios_draft_0001", "th_2", 0, &format!("body {i}"));
        submit(c, &alice(), &body, AT, |ctx| draft_save(ctx, &body)).unwrap()
    });
    let won: Vec<&Answer> = answers.iter().filter(|a| a.status == 200).collect();
    assert_eq!(won.len(), 1);
    assert!(answers.iter().filter(|a| a.status != 200).all(|a| a.status == 409 && a.body["code"] == "command_id_reused"));
    assert_eq!(draft(&c, &alice(), "th_2").0, 1);
    assert_eq!(all_events(&c, &alice()).len(), 1);
    assert_sound(&c, &alice());
}

#[test]
fn a_snapshot_is_one_consistent_cut_while_writers_commit() {
    let (path, c) = fresh("snapshot");
    let writer = {
        let path = path.clone();
        thread::spawn(move || {
            let c = open(&path);
            for j in 0..200u64 {
                let body = save(&format!("cmd_writer_draft_{j:04}"), "th_live", j, &j.to_string());
                submit(&c, &alice(), &body, AT, |ctx| draft_save(ctx, &body)).unwrap();
            }
        })
    };
    let reader = open(&path);
    let mut cuts = 0;
    while !writer.is_finished() || cuts == 0 {
        let (h, rev) = snapshot(&reader, &alice(), AT, |tx, _| Ok(draft(tx, &alice(), "th_live").0)).unwrap();
        // Every commit is one Draft revision, so the state read must match the head exactly.
        assert_eq!(rev, h.seq, "state and head from the same cut");
        let after = events_after(&reader, &alice(), &h.cursor, usize::MAX).unwrap().unwrap();
        assert!(after.events.iter().all(|e| e.seq > h.seq));
        if let Some(first) = after.events.first() {
            assert_eq!(first.prev, h.seq, "the stream resumes exactly after the snapshot");
        }
        cuts += 1;
    }
    writer.join().unwrap();
    assert!(cuts > 0);
    assert_eq!(head(&c, &alice(), AT).unwrap().seq, 200);
    assert_sound(&c, &alice());
}

#[test]
fn concurrent_fan_out_keeps_every_partition_contiguous() {
    let (path, c) = fresh("fan-out");
    // Alice and Bob each send into the shared thread while the other does.
    let answers = race(&path, |i, c| {
        let (me, other) = if i % 2 == 0 { (alice(), bob()) } else { (bob(), alice()) };
        let mut out = Vec::new();
        for j in 0..10u64 {
            let thread = format!("th_{i}");
            let body = send(&format!("cmd_t{i}_send_{j:04}"), &thread, j, "hi");
            out.push(submit(c, &me, &body, AT, |ctx| message_send(ctx, &body, &format!("msg_{i}_{j}"), std::slice::from_ref(&other))).unwrap());
        }
        out
    });
    assert!(answers.iter().flatten().all(|a| a.status == 200));
    for s in [alice(), bob()] {
        let events = all_events(&c, &s);
        assert_eq!(events.len(), THREADS * 10, "every message reaches both logs");
        for (k, e) in events.iter().enumerate() {
            assert_eq!((e.seq, e.prev), (k as u64 + 1, k as u64));
            assert_eq!(e.changes[0]["message"]["seq"], json!(e.seq.to_string()), "the message names its own sequence in this log");
        }
        assert_sound(&c, &s);
    }
}
