use std::io;
use std::process::{Command, Output};

// The system service authorizes every request. Do not retain credentials or
// forward the bus error text to the UI.
pub(crate) fn request(seconds: u64) -> bool {
    request_with(seconds, Command::output)
}

fn request_with(seconds: u64, run: impl FnOnce(&mut Command) -> io::Result<Output>) -> bool {
    let duration = match seconds {
        300 => "uint32 300",
        900 => "uint32 900",
        3600 => "uint32 3600",
        _ => return false,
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
        "org.lukisaos.Firewall.Pause",
        duration,
    ]);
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

    #[test]
    fn only_tray_durations_go_to_the_system_bus() {
        for seconds in [300, 900, 3600] {
            assert!(request_with(seconds, |cmd| {
                assert_eq!(cmd.get_program(), "/usr/bin/gdbus");
                let args: Vec<_> = cmd.get_args().map(|arg| arg.to_str().unwrap()).collect();
                assert_eq!(
                    args,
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
                        "org.lukisaos.Firewall.Pause",
                        &format!("uint32 {seconds}"),
                    ]
                );
                Ok(reply(0, b"()\n"))
            }));
        }
        for seconds in [0, 60, 301, 3601, u64::MAX] {
            assert!(!request_with(seconds, |_| panic!("unexpected bus call")));
        }
    }

    #[test]
    fn failure_or_unexpected_reply_is_not_success() {
        assert!(!request_with(300, |_| Ok(reply(1, b"()\n"))));
        assert!(!request_with(300, |_| Ok(reply(0, b"(false,)\n"))));
        assert!(!request_with(300, |_| Ok(reply(0, b""))));
        assert!(!request_with(300, |_| Err(io::ErrorKind::NotFound.into())));
    }
}
