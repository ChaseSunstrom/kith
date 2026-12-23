//! tokio, as kithd's crates use it (they name this crate `tokio` in their Cargo.toml): all of it
//! unchanged, but for [`spawn`] and [`task::spawn_blocking`].
//!
//! tokio compiles the whole life of a task (its poll, its end, its cancelling, its join handle)
//! anew for every future that is spawned, a kilobyte or more each time, and kithd spawns some
//! 230 different ones. Here a task is boxed first, so tokio sees one type of future for each type
//! of answer. It costs a spawn one more small allocation and a poll one indirect call. The task
//! itself runs, is aborted and is dropped as before.
//!
//! What spawns on a set or a runtime (`JoinSet::spawn`, `Handle::spawn`) is tokio's own.

pub use task::spawn;
pub use tokio::*;

/// [`tokio::task`], with this crate's `spawn` and `spawn_blocking`.
pub mod task {
    use std::future::Future;
    use std::pin::Pin;
    pub use tokio::task::*;

    /// [`tokio::spawn`] of the boxed future.
    #[track_caller]
    pub fn spawn<F>(future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let boxed: Pin<Box<dyn Future<Output = F::Output> + Send>> = Box::pin(future);
        tokio::spawn(boxed)
    }

    /// [`tokio::task::spawn_blocking`] of the boxed function.
    #[track_caller]
    pub fn spawn_blocking<F, R>(work: F) -> JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let boxed: Box<dyn FnOnce() -> R + Send> = Box::new(work);
        tokio::task::spawn_blocking(boxed)
    }
}

#[cfg(test)]
mod tests {
    use super::task;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Told(Arc<AtomicBool>);
    impl Drop for Told {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn a_task_answers_through_its_handle() {
        assert_eq!(super::spawn(async { 7 }).await.unwrap(), 7);
        assert_eq!(task::spawn_blocking(|| "said".to_string()).await.unwrap(), "said");
    }

    #[tokio::test]
    async fn an_aborted_task_drops_what_it_held() {
        let dropped = Arc::new(AtomicBool::new(false));
        let held = Told(dropped.clone());
        let running = super::spawn(async move {
            let _held = held;
            std::future::pending::<()>().await
        });
        super::task::yield_now().await;
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_panic_is_the_handles_error() {
        assert!(super::spawn(async { panic!("told") }).await.unwrap_err().is_panic());
        let blocking = task::spawn_blocking(|| -> u8 { panic!("told") });
        assert!(blocking.await.unwrap_err().is_panic());
    }

    /// The point of the crate: the size of what tokio is handed does not follow the task's.
    #[tokio::test]
    async fn a_large_task_is_spawned_by_its_pointer() {
        let large = [3u8; 100_000];
        let sum = super::spawn(async move {
            task::yield_now().await;
            large.iter().map(|&one| u64::from(one)).sum::<u64>()
        });
        assert_eq!(sum.await.unwrap(), 300_000);
    }
}
