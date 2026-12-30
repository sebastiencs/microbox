use std::cmp::Ordering;
use std::fmt;
use std::fs::{self, Permissions};
use std::hash::{Hash, Hasher};
use std::io::{self, ErrorKind};
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;

use tema_runner::{
    Dispatcher, Model, ModelAction, ModelFailure, ModelInstanceId, Redispatcher, RunnerState,
    io_uring::{
        model::IoUringAction,
        ring::{AcceptCompleted, RingId},
    },
};

use crate::supervisor::{SupervisorError, io_err};

/// Identifier for a [`UnixAcceptModel`] instance inside a `Runner<S>`.
pub struct UnixAcceptId<S: RunnerState>(u64, PhantomData<fn() -> S>);

impl<S: RunnerState> Copy for UnixAcceptId<S> {}

impl<S: RunnerState> Clone for UnixAcceptId<S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: RunnerState> fmt::Debug for UnixAcceptId<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UnixAcceptId").field(&self.0).finish()
    }
}

impl<S: RunnerState> PartialEq for UnixAcceptId<S> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<S: RunnerState> Eq for UnixAcceptId<S> {}

impl<S: RunnerState> PartialOrd for UnixAcceptId<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: RunnerState> Ord for UnixAcceptId<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}

impl<S: RunnerState> Hash for UnixAcceptId<S> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl<S: RunnerState> UnixAcceptId<S> {
    pub const fn new(raw: u64) -> Self {
        Self(raw, PhantomData)
    }
}

impl<S: RunnerState> ModelInstanceId for UnixAcceptId<S> {
    type Model = UnixAcceptModel<S>;

    fn into_raw(self) -> u64 {
        self.0
    }
}

/// Actions handled by [`UnixAcceptModel`].
pub enum UnixAcceptAction {
    Start,
    Stop,
    #[doc(hidden)]
    Accepted(io::Result<AcceptCompleted>),
}

impl ModelAction for UnixAcceptAction {}

/// `tema_runner::Model` that accepts connections on a `UnixListener` via `IoUringAction::Accept`
/// and forwards accepted streams to `dispatch_to`.
pub struct UnixAcceptModel<S: RunnerState> {
    id: UnixAcceptId<S>,
    listener: Arc<UnixListener>,
    dispatch_to: Redispatcher<(UnixAcceptId<S>, UnixStream)>,
    accept_id: Option<RingId>,
    stopped: bool,
}

impl<S: RunnerState> UnixAcceptModel<S> {
    pub fn new(
        id: UnixAcceptId<S>,
        listener: Arc<UnixListener>,
        dispatch_to: Redispatcher<(UnixAcceptId<S>, UnixStream)>,
    ) -> Self {
        Self {
            id,
            listener,
            dispatch_to,
            accept_id: None,
            stopped: false,
        }
    }

    fn arm_accept(&mut self, dispatcher: &mut Dispatcher<S>) {
        let ring_id = RingId::fresh();
        self.accept_id = Some(ring_id);
        dispatcher.dispatch(IoUringAction::Accept {
            id: Some(ring_id),
            fd: self.listener.as_raw_fd(),
            dispatch_to: Redispatcher::to_instance(self.id, UnixAcceptAction::Accepted),
        });
    }
}

fn set_cloexec(fd: RawFd) {
    // SAFETY: `fd` is a valid newly accepted file descriptor owned by this process.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

impl<S: RunnerState> Model for UnixAcceptModel<S> {
    type State = S;
    type Action = UnixAcceptAction;
    const START: Option<Self::Action> = Some(UnixAcceptAction::Start);
    const STOP: Option<Self::Action> = Some(UnixAcceptAction::Stop);

    fn process(
        &mut self,
        _state: &mut S,
        action: Self::Action,
        dispatcher: &mut Dispatcher<S>,
    ) -> Result<(), ModelFailure> {
        match action {
            UnixAcceptAction::Start => {
                if self.stopped || self.accept_id.is_some() {
                    return Ok(());
                }
                self.arm_accept(dispatcher);
            }
            UnixAcceptAction::Accepted(res) => {
                self.accept_id = None;
                if self.stopped {
                    if let Ok(completed) = res {
                        // SAFETY: `completed.new_client` is a freshly accepted fd not yet wrapped.
                        unsafe {
                            libc::close(completed.new_client);
                        }
                    }
                    return Ok(());
                }

                match res {
                    Ok(completed) => {
                        set_cloexec(completed.new_client);
                        // SAFETY: `completed.new_client` is a freshly accepted Unix socket fd.
                        let stream = unsafe { UnixStream::from_raw_fd(completed.new_client) };
                        dispatcher.redispatch_to(self.dispatch_to.clone(), (self.id, stream));
                        self.arm_accept(dispatcher);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::Interrupted
                                | ErrorKind::WouldBlock
                                | ErrorKind::ConnectionAborted
                                | ErrorKind::ConnectionReset
                        ) =>
                    {
                        self.arm_accept(dispatcher);
                    }
                    Err(_) => return Err(ModelFailure::StopModel),
                }
            }
            UnixAcceptAction::Stop => {
                self.stopped = true;
                if let Some(ring_id) = self.accept_id.take() {
                    dispatcher.dispatch(IoUringAction::Cancel { target: ring_id });
                }
            }
        }
        Ok(())
    }
}

/// Removes any stale socket at `path`, binds a `UnixListener`, and sets mode `0o600`.
pub fn bind_unix_listener_0600(path: &Path) -> Result<UnixListener, SupervisorError> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(io_err(format!("remove `{}`", path.display()), err)),
    }

    let listener =
        UnixListener::bind(path).map_err(|e| io_err(format!("bind `{}`", path.display()), e))?;

    if let Err(err) = fs::set_permissions(path, Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(path);
        return Err(io_err(format!("chmod `{}`", path.display()), err));
    }

    Ok(listener)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::{Read, Write};
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use tema_runner::{
        DefaultShutdown, Runner, ShutdownReason, io_uring::model::IoUringState,
    };

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicI32 = AtomicI32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "microbox-ring-accept-{prefix}-{}-{nanos}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct TestState;

    impl RunnerState for TestState {
        type Shutdown = DefaultShutdown;
    }

    enum SinkAction {
        Accepted((UnixAcceptId<TestState>, UnixStream)),
    }

    impl ModelAction for SinkAction {}

    struct SinkModel {
        expected_id: UnixAcceptId<TestState>,
        received_payload: Rc<RefCell<Option<Vec<u8>>>>,
    }

    impl Model for SinkModel {
        type State = TestState;
        type Action = SinkAction;

        fn process(
            &mut self,
            _state: &mut TestState,
            action: Self::Action,
            dispatcher: &mut Dispatcher<TestState>,
        ) -> Result<(), ModelFailure> {
            match action {
                SinkAction::Accepted((id, mut stream)) => {
                    assert_eq!(id, self.expected_id);
                    let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFD) };
                    assert!(flags >= 0, "fcntl F_GETFD failed");
                    assert_ne!(flags & libc::FD_CLOEXEC, 0, "accepted fd must have FD_CLOEXEC");

                    let mut buf = Vec::new();
                    stream.read_to_end(&mut buf).expect("read client payload");
                    *self.received_payload.borrow_mut() = Some(buf);

                    dispatcher.stop_model(id);
                    dispatcher.request_shutdown(ShutdownReason::Quit);
                }
            }
            Ok(())
        }
    }

    #[test]
    fn accept_model_delivers_client_and_stops_cleanly() {
        let dir = TempDir::new("accept");
        let sock_path = dir.path().join("test.sock");
        let listener = Arc::new(bind_unix_listener_0600(&sock_path).expect("bind unix listener"));
        let kept_listener = Arc::clone(&listener);

        let ring = IoUringState::<TestState>::try_new().expect("create io_uring ring");
        let accept_id = UnixAcceptId::<TestState>::new(1);
        let received_payload = Rc::new(RefCell::new(None));

        let mut runner = Runner::with_state(TestState);
        runner.add_model(Box::new(ring));
        runner.add_model(Box::new(SinkModel {
            expected_id: accept_id,
            received_payload: Rc::clone(&received_payload),
        }));

        let accept_model = UnixAcceptModel::new(
            accept_id,
            listener,
            Redispatcher::to::<SinkModel>(SinkAction::Accepted),
        );
        let mut dispatcher = Dispatcher::default();
        dispatcher.start_model(accept_id, accept_model);

        let connect_path = sock_path.clone();
        let client_thread = std::thread::spawn(move || {
            let mut client = UnixStream::connect(&connect_path).expect("connect to unix socket");
            client.write_all(b"hello-ring").expect("write payload");
        });

        let start = Instant::now();
        let outcome = runner.run(dispatcher);
        drop(kept_listener);
        assert_eq!(outcome.code, 0);
        assert!(start.elapsed() < Duration::from_secs(2));
        client_thread.join().expect("client thread join");

        assert_eq!(
            received_payload.borrow().as_deref(),
            Some(b"hello-ring".as_slice())
        );
    }
}
