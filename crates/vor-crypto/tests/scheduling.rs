use vor_core::UnixSeconds;
use vor_crypto::provider::JitterWindow;
#[test]
fn inclusive_jitter_bounds_replay_with_controlled_entropy() {
    for (minimum, maximum) in [(0, 0), (1, 1), (0, 29), (15, 30), (86_400, 2_678_400)] {
        let window = JitterWindow::between_seconds(minimum, maximum).unwrap();
        let first = vor_test_fixtures::provider(19, "jitter", &vor_test_fixtures::clock());
        let second = vor_test_fixtures::provider(19, "jitter", &vor_test_fixtures::clock());
        for _ in 0..128 {
            let sampled = window.sample(&first).unwrap();
            assert!((minimum..=maximum).contains(&sampled));
            assert_eq!(sampled, window.sample(&second).unwrap());
        }
    }
}
#[test]
fn invalid_and_overflowing_windows_fail_without_consuming_entropy() {
    assert!(JitterWindow::between_seconds(2, 1).is_err());
    assert!(JitterWindow::between_seconds(0, u64::MAX).is_err());
    let first = vor_test_fixtures::provider(19, "jitter", &vor_test_fixtures::clock());
    let second = vor_test_fixtures::provider(19, "jitter", &vor_test_fixtures::clock());
    let last = UnixSeconds::MAX.as_secs();
    let huge = JitterWindow::between_seconds(last, last).unwrap();
    assert_eq!(
        huge.due_at(&first, UnixSeconds::EPOCH).unwrap(),
        UnixSeconds::MAX
    );
    assert!(huge.due_at(&first, UnixSeconds::new(1).unwrap()).is_err());
    let window = JitterWindow::between_seconds(15, 30).unwrap();
    assert!(window
        .due_at(&first, UnixSeconds::new(last - 29).unwrap())
        .is_err());
    assert_eq!(
        window.sample(&first).unwrap(),
        window.sample(&second).unwrap()
    );
}
