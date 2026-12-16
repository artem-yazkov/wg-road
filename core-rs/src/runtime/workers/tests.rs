//! Runtime worker guard tests.

use super::*;

#[test]
fn spawn_guarded_turns_panic_into_supervised_failure() {
    let stop = Arc::new(AtomicBool::new(false));
    let panicked = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(true));
    let handle = spawn_guarded(
        "wg-test-panic",
        stop.clone(),
        panicked.clone(),
        Some(ready.clone()),
        || {
            panic!("intentional test panic");
        },
    )
    .unwrap();
    handle.join().unwrap();
    assert!(panicked.load(Ordering::SeqCst));
    assert!(stop.load(Ordering::SeqCst));
    assert!(!ready.load(Ordering::SeqCst));
}

#[test]
fn spawn_guarded_normal_exit_does_not_mark_panic() {
    let stop = Arc::new(AtomicBool::new(false));
    let panicked = Arc::new(AtomicBool::new(false));
    let handle = spawn_guarded("wg-test-ok", stop.clone(), panicked.clone(), None, || {
        let _ = 1 + 1;
    })
    .unwrap();
    handle.join().unwrap();
    assert!(!panicked.load(Ordering::SeqCst));
    assert!(!stop.load(Ordering::SeqCst));
}
