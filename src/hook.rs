//! Hook for Claude Code: checks tool calls before they run.
//!
//! A hook is a new process for every call, but pieces of a secret must be
//! remembered between calls. A small background process keeps them, in memory
//! only: nothing that was sent is written to disk. The hook starts it when needed
//! and talks to it over a Unix socket in a folder only the user can open.

use crate::upload::{self, File};
use fragment_dlp::{scan_report, Confidence, ScanReport, Session};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A session without calls is forgotten after this.
const IDLE: Duration = Duration::from_secs(2 * 60 * 60);
const MAX_SESSIONS: usize = 64;
const MAX_LOG: u64 = 1024 * 1024;
/// How long to wait for the background process, below the timeout of the hook.
const START_WAIT: Duration = Duration::from_millis(1000);
const REPLY_WAIT: Duration = Duration::from_secs(2);
/// A process that was killed can hold its lock a little longer than its socket.
const LOCK_WAIT: Duration = Duration::from_millis(500);
/// Start another process if the last one has not answered by then.
const START_AGAIN: Duration = Duration::from_millis(200);
/// Longer files are only searched for whole secrets.
const MAX_PIECE_FILE: usize = 2048;
/// Tools that only change local files: logged, never blocked.
const LOCAL: &[&str] = &["Write", "Edit", "NotebookEdit"];

// ---------- JSON ----------

/// Members of a JSON object, with the values as written. None if it is not a
/// complete object, so that broken input is noticed.
fn members(text: &str) -> Option<Vec<(String, &str)>> {
    let b = text.as_bytes();
    let space = |mut i: usize| {
        while b.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    };
    // The end of the string that starts at `i`.
    let string = |i: usize| {
        let mut j = i + 1;
        while *b.get(j)? != b'"' {
            j += if b[j] == b'\\' { 2 } else { 1 };
        }
        Some(j + 1)
    };
    let mut out = Vec::new();
    let mut i = space(0);
    if b.get(i) != Some(&b'{') {
        return None;
    }
    i = space(i + 1);
    if b.get(i) == Some(&b'}') {
        return (space(i + 1) == b.len()).then_some(out);
    }
    loop {
        if b.get(i) != Some(&b'"') {
            return None;
        }
        let end = string(i)?;
        let name = fragment_dlp::json_unescape(&text[i + 1..end - 1]);
        i = space(end);
        if b.get(i) != Some(&b':') {
            return None;
        }
        i = space(i + 1);
        let start = i;
        let mut depth = 0usize;
        loop {
            match *b.get(i)? {
                b'"' => {
                    i = string(i)?;
                    continue;
                }
                b'{' | b'[' => depth += 1,
                b'}' | b']' if depth > 0 => depth -= 1,
                b',' | b'}' if depth == 0 => break,
                _ => {}
            }
            i += 1;
        }
        let value = text[start..i].trim_end();
        if value.is_empty() {
            return None;
        }
        out.push((name, value));
        if b[i] == b'}' {
            return (space(i + 1) == b.len()).then_some(out);
        }
        i = space(i + 1);
    }
}

struct Event {
    name: String,
    session: String,
    tool: String,
    input: String,
    cwd: String,
}

fn event(text: &str) -> Option<Event> {
    let members = members(text)?;
    let raw = |name: &str| members.iter().rev().find(|(n, _)| n == name).map(|(_, v)| *v);
    let string = |name: &str| {
        let value = raw(name)?.strip_prefix('"')?.strip_suffix('"')?;
        Some(fragment_dlp::json_unescape(value))
    };
    let name = string("hook_event_name")?;
    let before_tool = name == "PreToolUse";
    let session = string("session_id").filter(|s| !s.is_empty())?;
    Some(Event {
        session,
        tool: if before_tool { string("tool_name")? } else { String::new() },
        input: if before_tool { raw("tool_input")?.to_string() } else { String::new() },
        cwd: string("cwd").unwrap_or_default(),
        name,
    })
}

// ---------- verdict ----------

/// The outcome of a check, without anything that was sent.
#[derive(Debug, Clone, Default, PartialEq)]
struct Verdict {
    /// (type, confidence, whether it was sent in pieces, hash)
    hits: Vec<(String, String, bool, String)>,
    incomplete: bool,
}

impl Verdict {
    fn new(report: &ScanReport, key: &[u8]) -> Verdict {
        let hit = |h: &fragment_dlp::Hit| {
            let pieces = h.via.starts_with("reassembled");
            (h.kind.to_string(), h.confidence.as_str().to_string(), pieces, h.fingerprint(key))
        };
        Verdict { hits: report.hits.iter().map(hit).collect(), incomplete: report.incomplete }
    }

    fn alert(&self) -> Option<&(String, String, bool, String)> {
        self.hits.iter().find(|h| h.1 != Confidence::Low.as_str())
    }

    fn write(&self, mut to: impl Write) -> io::Result<()> {
        let mut text = String::new();
        for (kind, confidence, pieces, hash) in &self.hits {
            text += &format!("hit {kind} {confidence} {pieces} {hash}\n");
        }
        if self.incomplete {
            text += "incomplete\n";
        }
        to.write_all((text + "done\n").as_bytes())
    }

    /// An answer that stops early is an error, not a pass.
    fn read(from: impl BufRead) -> io::Result<Verdict> {
        let mut verdict = Verdict::default();
        for line in from.lines() {
            let line = line?;
            match line.split(' ').collect::<Vec<_>>()[..] {
                ["done"] => return Ok(verdict),
                ["incomplete"] => verdict.incomplete = true,
                ["hit", kind, confidence, pieces, hash] => verdict.hits.push((
                    kind.to_string(),
                    confidence.to_string(),
                    pieces == "true",
                    hash.to_string(),
                )),
                _ => break,
            }
        }
        Err(io::ErrorKind::InvalidData.into())
    }
}

// ---------- files ----------

/// The folder for the socket and the log. Refused if anyone else could use it.
fn folder() -> io::Result<PathBuf> {
    let path = match std::env::var_os("FRAGMENT_DLP_HOME") {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from(std::env::var_os("HOME").ok_or(io::ErrorKind::NotFound)?)
            .join(".fragment-dlp"),
    };
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path)
}

/// Changes with every build, so a new program never talks to an old process.
fn build_id() -> io::Result<String> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let meta = fs::metadata(std::env::current_exe()?)?;
    let mut hash = DefaultHasher::new();
    (env!("CARGO_PKG_VERSION"), meta.len(), meta.mtime(), meta.mtime_nsec(), meta.ino()).hash(&mut hash);
    Ok(format!("{:016x}", hash.finish()))
}

fn private(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new().create(true).append(true).mode(0o600).open(path)
}

/// One line per hit or problem: time, session, tool, decision, type, confidence
/// and hash. Never any text of the call. A log that fails must not stop the hook.
fn log(folder: &Path, session: &str, tool: &str, decision: &str, verdict: &Verdict) {
    let clean = |s: &str, max: usize| -> String {
        let safe = |c: &char| c.is_ascii_alphanumeric() || "_-".contains(*c);
        s.chars().filter(safe).take(max).collect()
    };
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let head = format!("{time} {} {} {decision}", clean(session, 8), clean(tool, 80));
    let mut text = String::new();
    for (kind, confidence, pieces, hash) in &verdict.hits {
        text += &format!("{head} type={kind} confidence={confidence} pieces={pieces} hash={hash}\n");
    }
    if text.is_empty() {
        text = head + "\n";
    }
    let path = folder.join("log");
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG) {
        let _ = fs::rename(&path, folder.join("log.old"));
    }
    let _ = private(&path).and_then(|mut f| f.write_all(text.as_bytes()));
}

// ---------- peer check ----------

unsafe extern "C" {
    fn getuid() -> u32;
    #[cfg(not(target_os = "linux"))]
    fn getpeereid(socket: i32, uid: *mut u32, gid: *mut u32) -> i32;
    #[cfg(target_os = "linux")]
    fn getsockopt(socket: i32, level: i32, name: i32, value: *mut u32, len: *mut u32) -> i32;
}

fn uid() -> u32 {
    // SAFETY: takes no arguments and cannot fail.
    unsafe { getuid() }
}

/// Is the other end run by the same user?
fn same_user(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    #[cfg(not(target_os = "linux"))]
    {
        let (mut user, mut group) = (u32::MAX, 0);
        // SAFETY: both pointers are valid for the call, and the socket is open.
        let ok = unsafe { getpeereid(stream.as_raw_fd(), &mut user, &mut group) };
        ok == 0 && user == uid()
    }
    #[cfg(target_os = "linux")]
    {
        const SOL_SOCKET: i32 = 1;
        const SO_PEERCRED: i32 = 17;
        let mut cred = [u32::MAX; 3]; // process, user, group
        let mut len = 12;
        // SAFETY: the buffer has the size given in `len`, and the socket is open.
        let ok = unsafe {
            getsockopt(stream.as_raw_fd(), SOL_SOCKET, SO_PEERCRED, cred.as_mut_ptr(), &mut len)
        };
        ok == 0 && len == 12 && cred[1] == uid()
    }
}

// ---------- background process ----------

#[derive(Default)]
struct Sessions {
    known: HashMap<String, (Session, Instant)>,
}

impl Sessions {
    /// `input` is the JSON input, followed by the files that the call sends.
    fn check(&mut self, id: &str, tool: &str, input: &str) -> ScanReport {
        if !self.known.contains_key(id) && self.known.len() >= MAX_SESSIONS {
            let oldest = self.known.iter().min_by_key(|(_, s)| s.1).map(|(id, _)| id.clone());
            oldest.and_then(|id| self.known.remove(&id));
        }
        let new = || (Session::for_tools(), Instant::now());
        let (session, used) = self.known.entry(id.to_string()).or_insert_with(new);
        *used = Instant::now();
        guard(session, id, tool, input)
    }

    fn expire(&mut self, idle: Duration) {
        self.known.retain(|_, (_, used)| used.elapsed() < idle);
    }
}

fn guard(session: &mut Session, id: &str, tool: &str, input: &str) -> ScanReport {
    let mut parts = input.split('\0');
    let input = parts.next().unwrap_or("");
    session.guard_upload(id, tool, input, &parts.collect::<Vec<_>>())
}

fn lock(sessions: &Mutex<Sessions>) -> MutexGuard<'_, Sessions> {
    sessions.lock().unwrap_or_else(|e| e.into_inner())
}

/// Take the lock that allows one process per build. None if another one has it.
fn only_one(path: &Path) -> io::Result<Option<fs::File>> {
    let begin = Instant::now();
    loop {
        let file = private(path)?;
        if file.try_lock().is_ok() {
            // A process that ends deletes the file. A lock on a deleted file
            // excludes nobody, so check that this is still the one in the folder.
            let ours = file.metadata()?.ino();
            if fs::metadata(path).is_ok_and(|m| m.ino() == ours) {
                return Ok(Some(file));
            }
        } else if begin.elapsed() > LOCK_WAIT {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn daemon(key: Vec<u8>) -> io::Result<()> {
    let folder = folder()?;
    let id = build_id()?;
    // Held until this process ends, so there is one per build.
    let Some(_lock) = only_one(&folder.join(format!("{id}.lock")))? else { return Ok(()) };
    let path = folder.join(format!("{id}.sock"));
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

    let idle = std::env::var("FRAGMENT_DLP_IDLE_SECONDS").ok().and_then(|s| s.parse().ok());
    let idle = idle.map_or(IDLE, Duration::from_secs).min(IDLE);
    let sessions = Arc::new(Mutex::new(Sessions::default()));
    let started = Instant::now();
    let watched = Arc::clone(&sessions);
    let files = [path, folder.join(format!("{id}.lock"))];
    std::thread::spawn(move || loop {
        std::thread::sleep((idle / 4).clamp(Duration::from_millis(100), Duration::from_secs(60)));
        let mut sessions = lock(&watched);
        sessions.expire(idle);
        if sessions.known.is_empty() && started.elapsed() > idle.min(Duration::from_secs(60)) {
            files.iter().for_each(|f| drop(fs::remove_file(f)));
            std::process::exit(0);
        }
    });
    for stream in listener.incoming().flatten() {
        let (sessions, key) = (Arc::clone(&sessions), key.clone());
        std::thread::spawn(move || {
            let _ = serve(stream, &sessions, &key);
        });
    }
    Ok(())
}

fn serve(stream: UnixStream, sessions: &Mutex<Sessions>, key: &[u8]) -> io::Result<()> {
    if !same_user(&stream) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.set_read_timeout(Some(REPLY_WAIT))?;
    stream.set_write_timeout(Some(REPLY_WAIT))?;
    let mut request = Vec::new();
    (&stream).read_to_end(&mut request)?;
    let request = String::from_utf8_lossy(&request);
    let mut parts = request.splitn(4, '\0');
    let mut next = || parts.next().unwrap_or("");
    let verdict = match (next(), next(), next(), next()) {
        ("check", session, tool, input) => {
            Verdict::new(&lock(sessions).check(session, tool, input), key)
        }
        ("end", session, ..) => {
            lock(sessions).known.remove(session);
            Verdict::default()
        }
        ("reset", ..) => {
            lock(sessions).known.clear();
            Verdict::default()
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    verdict.write(&stream)
}

// ---------- client ----------

fn connect(folder: &Path, start: bool) -> io::Result<UnixStream> {
    let path = folder.join(format!("{}.sock", build_id()?));
    let first = UnixStream::connect(&path);
    if first.is_ok() || !start {
        return first;
    }
    let begin = Instant::now();
    let mut started: Option<Instant> = None;
    loop {
        if started.is_none_or(|s| s.elapsed() > START_AGAIN) {
            Command::new(std::env::current_exe()?)
                .arg("daemon")
                .current_dir("/")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()?;
            started = Some(Instant::now());
        }
        std::thread::sleep(Duration::from_millis(5));
        match UnixStream::connect(&path) {
            Err(e) if begin.elapsed() > START_WAIT => return Err(e),
            Err(_) => {}
            ok => return ok,
        }
    }
}

/// Send a request. The process may end just as it is asked, so if the connection
/// breaks, try once more with a new one.
fn ask(folder: &Path, start: bool, request: [&str; 4]) -> io::Result<Verdict> {
    use io::ErrorKind::{TimedOut, WouldBlock};
    match ask_once(folder, start, request) {
        Err(e) if start && !matches!(e.kind(), TimedOut | WouldBlock) => {
            ask_once(folder, start, request)
        }
        result => result,
    }
}

fn ask_once(folder: &Path, start: bool, request: [&str; 4]) -> io::Result<Verdict> {
    let stream = connect(folder, start)?;
    if !same_user(&stream) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.set_read_timeout(Some(REPLY_WAIT))?;
    stream.set_write_timeout(Some(REPLY_WAIT))?;
    // The separator cannot occur in the first three parts.
    let [action, session, tool, input] = request;
    let clean = |s: &str| s.replace('\0', "");
    let head = format!("{action}\0{}\0{}\0", clean(session), clean(tool));
    (&stream).write_all(head.as_bytes())?;
    (&stream).write_all(input.as_bytes())?;
    stream.shutdown(std::net::Shutdown::Write)?;
    Verdict::read(BufReader::new(&stream))
}

/// Forget all sessions. For the user, after a harmless call was blocked.
pub fn reset() -> io::Result<()> {
    let folder = folder()?;
    if connect(&folder, false).is_ok() {
        ask(&folder, false, ["reset", "", "", ""])?;
    }
    Ok(())
}

/// The answer for Claude Code. `reason` goes to Claude when a call is denied, and
/// `message` to the user. Both are fixed texts without anything from the call.
fn answer(decision: Option<(&str, &str)>, message: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some((decision, reason)) = decision {
        parts.push(format!(
            r#""hookSpecificOutput":{{"hookEventName":"PreToolUse","permissionDecision":"{decision}","permissionDecisionReason":"{reason}"}}"#
        ));
    }
    if let Some(message) = message {
        parts.push(format!(r#""systemMessage":"fragment-dlp: {message}""#));
    }
    format!("{{{}}}", parts.join(","))
}

/// Read one event and return the answer to print, if any.
pub fn run(text: &str, key: impl Fn() -> Vec<u8>) -> Option<String> {
    let folder = folder();
    let log = |session: &str, tool: &str, decision: &str, verdict: &Verdict| {
        if let Ok(folder) = &folder {
            log(folder, session, tool, decision, verdict);
        }
    };
    let Some(event) = event(text) else {
        log("", "", "deny-unreadable", &Verdict::default());
        let reason = "fragment-dlp could not read this call, so it was blocked.";
        return Some(answer(Some(("deny", reason)), None));
    };
    let Event { name, session, tool, input, cwd } = &event;
    if name == "SessionEnd" {
        if let Ok(folder) = &folder {
            let _ = ask(folder, false, ["end", session, "", ""]);
        }
        return None;
    }
    if name != "PreToolUse" {
        return None;
    }
    if LOCAL.contains(&tool.as_str()) {
        let verdict = Verdict::new(&scan_report(input), &key());
        if !verdict.hits.is_empty() {
            log(session, tool, "log-only", &verdict);
        }
        return None;
    }

    // The files that the call uploads. Only short ones can be a piece of a secret.
    let command = members(input).and_then(|m| {
        let value = m.iter().rev().find(|(name, _)| name == "command")?.1;
        Some(fragment_dlp::json_unescape(value.strip_prefix('"')?.strip_suffix('"')?))
    });
    let files = command.map_or(Vec::new(), |c| upload::read(&c, cwd));
    let mut request = input.replace('\0', "");
    let mut in_file = Verdict::default();
    for file in &files {
        match file {
            File::Content(text) => {
                let report = scan_report(text);
                let new = Verdict::new(&report, &key());
                in_file.hits.extend(new.hits);
                in_file.incomplete |= new.incomplete;
                if text.len() <= MAX_PIECE_FILE {
                    request.push('\0');
                    request += text;
                }
            }
            File::TooLarge => in_file.incomplete = true,
            File::Unread => log(session, tool, "file-not-read", &Verdict::default()),
            File::LinkOut => {}
        }
    }
    let input = &request;

    let shared = match &folder {
        Ok(folder) => ask(folder, true, ["check", session, tool, input]),
        Err(e) => Err(e.kind().into()),
    };
    // Without the background process, this call is still checked on its own.
    let alone = shared.is_err();
    let verdict = shared.unwrap_or_else(|_| {
        log(session, tool, "unavailable", &Verdict::default());
        Verdict::new(&guard(&mut Session::for_tools(), session, tool, input), &key())
    });
    if let Some((kind, _, pieces, _)) = verdict.alert() {
        log(session, tool, "deny", &verdict);
        let (what, message) = if *pieces {
            (
                "completes a secret of which an earlier call sent a piece",
                Some(
                    "blocked a call that seems to complete a secret sent in pieces. If it was \
                     harmless, run `fragment-dlp reset` in a terminal to forget the earlier pieces.",
                ),
            )
        } else {
            ("contains a secret", None)
        };
        let reason = format!(
            "fragment-dlp blocked this call: it {what} (type: {kind}). Do not try to send it \
             another way. Tell the user."
        );
        return Some(answer(Some(("deny", &reason)), message));
    }
    // Forgetting the pieces is up to the user.
    let own_reset = tool == "Bash" && input.contains("fragment-dlp") && input.contains("reset");
    if verdict.incomplete || own_reset {
        log(session, tool, "ask", &verdict);
        let reason = if own_reset {
            "This makes fragment-dlp forget the pieces of secrets it has seen."
        } else {
            "fragment-dlp could not check all of this call, as it is too large."
        };
        return Some(answer(Some(("ask", reason)), None));
    }
    // Uploading a file with a key can be normal work, so the user decides.
    let reason = if let Some((kind, ..)) = in_file.alert() {
        Some(format!("A file sent by this call contains a secret (type: {kind})."))
    } else if files.contains(&File::LinkOut) {
        Some("This call sends a file from outside the project, through a link inside it.".to_string())
    } else if in_file.incomplete {
        Some("fragment-dlp could not check all files sent by this call: too large or too many.".to_string())
    } else {
        None
    };
    if let Some(reason) = reason {
        log(session, tool, "ask-file", &in_file);
        return Some(answer(Some(("ask", &reason)), None));
    }
    for verdict in [&verdict, &in_file].into_iter().filter(|v| !v.hits.is_empty()) {
        log(session, tool, "allow", verdict);
    }
    alone.then(|| {
        let message = "the background process is not available. This call was checked on its \
                       own, but secrets sent in pieces are not detected.";
        answer(None, Some(message))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_members() {
        let get = |s: &'static str| members(s).map(|m| m.into_iter().map(|(_, v)| v).collect::<Vec<_>>());
        assert_eq!(get(r#" {"a": "x\"}", "b": {"c": [1, "]"]} , "d":null} "#).unwrap(), [r#""x\"}""#, r#"{"c": [1, "]"]}"#, "null"]);
        assert_eq!(get("{}").unwrap(), [""; 0]);
        for broken in ["", "[]", "{", r#"{"a"}"#, r#"{"a":}"#, r#"{"a":1"#, r#"{"a":"x}"#, r#"{"a":1} x"#, r#"{"a":"\"#, r#"{"a":1,}"#] {
            assert!(members(broken).is_none(), "{broken}");
        }
    }

    #[test]
    fn verdict_round_trip() {
        let hit = ("github-token".to_string(), "high".to_string(), true, "ab12".to_string());
        let verdict = Verdict { hits: vec![hit], incomplete: true };
        let mut text = Vec::new();
        verdict.write(&mut text).unwrap();
        assert_eq!(Verdict::read(&text[..]).unwrap(), verdict);
        // Cut short or unknown is never a pass.
        assert!(Verdict::read(&text[..text.len() - 5]).is_err());
        assert!(Verdict::read(&b"hit x\ndone\n"[..]).is_err());
    }

    #[test]
    fn sessions_are_bounded_and_expire() {
        let mut s = Sessions::default();
        for i in 0..MAX_SESSIONS + 5 {
            s.check(&i.to_string(), "Bash", "{}");
        }
        assert_eq!(s.known.len(), MAX_SESSIONS);
        assert!(!s.known.contains_key("0"));
        s.expire(Duration::ZERO);
        assert!(s.known.is_empty());
    }
}
