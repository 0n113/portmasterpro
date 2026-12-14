use std::io;
use std::process::{Command, Output};
use std::sync::Mutex;

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Pause(u64),
    Disable,
    Resume,
}

// Der Dienst prüft jede Anfrage. Weder Zugangsdaten speichern noch Fehlertexte weitergeben.
pub(crate) fn request(action: Action) -> bool {
    static PENDING: Mutex<()> = Mutex::new(());
    request_with(&PENDING, action, Command::output)
}

fn request_with(
    pending: &Mutex<()>,
    action: Action,
    run: impl FnOnce(&mut Command) -> io::Result<Output>,
) -> bool {
    // Kein zweiter Dialog oder aufgeschobener Befehl bei einem Doppelklick.
    let _guard = match pending.try_lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };
    let mut command = Command::new("/usr/bin/gdbus");
    command.env_clear();
    command.args([
        "call",
        "--system",
        "--interactive",
        "--timeout",
        "100",
        "--dest",
        "org.lukisaos.Firewall",
        "--object-path",
        "/org/lukisaos/Firewall",
        "--method",
    ]);
    match action {
        Action::Pause(seconds) => {
            let duration = match seconds {
                300 => "uint32 300",
                900 => "uint32 900",
                3600 => "uint32 3600",
                _ => return false,
            };
            command.args(["org.lukisaos.Firewall.Pause", duration]);
        }
        Action::Disable => {
            command.arg("org.lukisaos.Firewall.Disable");
        }
        Action::Resume => {
            command.arg("org.lukisaos.Firewall.Resume");
        }
    }
    matches!(run(&mut command), Ok(out) if out.status.success()
        && (out.stdout == b"()\n" || out.stdout == b"()"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    fn reply(code: i32, stdout: &[u8]) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.to_vec(),
            stderr: vec![],
        }
    }

    fn check_call(action: Action, expected: &[&str]) {
        assert!(request_with(&Mutex::new(()), action, |cmd| {
            assert_eq!(cmd.get_program(), "/usr/bin/gdbus");
            let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
            assert_eq!(
                &args[..10],
                [
                    "call",
                    "--system",
                    "--interactive",
                    "--timeout",
                    "100",
                    "--dest",
                    "org.lukisaos.Firewall",
                    "--object-path",
                    "/org/lukisaos/Firewall",
                    "--method",
                ]
            );
            assert_eq!(&args[10..], expected);
            Ok(reply(0, b"()\n"))
        }));
    }

    #[test]
    fn only_tray_durations_go_to_the_system_bus() {
        for seconds in [300, 900, 3600] {
            check_call(
                Action::Pause(seconds),
                &["org.lukisaos.Firewall.Pause", &format!("uint32 {seconds}")],
            );
        }
        for seconds in [0, 60, 301, 3601, u64::MAX] {
            assert!(!request_with(&Mutex::new(()), Action::Pause(seconds), |_| {
                panic!("unexpected bus call")
            }));
        }
    }

    #[test]
    fn disable_and_resume_have_no_arguments() {
        check_call(Action::Disable, &["org.lukisaos.Firewall.Disable"]);
        check_call(Action::Resume, &["org.lukisaos.Firewall.Resume"]);
    }

    #[test]
    fn failure_or_unexpected_reply_is_not_success() {
        let lock = Mutex::new(());
        for action in [Action::Pause(300), Action::Disable, Action::Resume] {
            assert!(!request_with(&lock, action, |_| Ok(reply(1, b"()\n"))));
            assert!(!request_with(&lock, action, |_| Ok(reply(0, b"(false,)\n"))));
            assert!(!request_with(&lock, action, |_| Ok(reply(0, b""))));
            for error in [io::ErrorKind::NotFound, io::ErrorKind::TimedOut] {
                assert!(!request_with(&lock, action, |_| Err(error.into())));
            }
        }
    }

    #[test]
    fn overlapping_request_is_not_queued() {
        let lock = Mutex::new(());
        assert!(request_with(&lock, Action::Pause(300), |_| {
            assert!(!request_with(&lock, Action::Disable, |_| panic!()));
            Ok(reply(0, b"()"))
        }));
        assert!(request_with(&lock, Action::Resume, |_| Ok(reply(0, b"()"))));
    }
}
