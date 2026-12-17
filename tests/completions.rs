//! `--shell-completions <shell>`: the scripts that complete the options of the
//! client with tab.
//!
//! The scripts for zsh and bash are run by those shells, where the machine has
//! them, in a terminal of the test's own (made by `python3`) and with a home
//! of the test's own: a line is typed, tab is pressed, and `api` is a function
//! that writes down what it was given. fish is not run here: its script is
//! held to the options of `--help` alone.
//!
//! Run with: `cargo test --test completions`

use assert_cmd::Command;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

fn api(args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::cargo_bin("api").unwrap().args(args).output().unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    (output.status.code(), text(output.stdout), text(output.stderr))
}

fn script(shell: &str) -> String {
    let (code, script, said) = api(&["--shell-completions", shell]);
    assert_eq!((code, said.as_str()), (Some(0), ""), "{}", shell);
    script
}

/// Every option `--help` lists, as it is written there.
fn options_of_help() -> Vec<String> {
    let help = api(&["--help"]).1;
    let options = help.split("\nOptions:\n").nth(1).expect("the help lists options");
    let names = options
        .lines()
        .filter(|line| line.trim_start().starts_with('-'))
        .flat_map(|line| line.trim_start().split("  ").next().unwrap().split([' ', ',']).filter(|word| word.starts_with('-')))
        .map(str::to_string)
        .collect::<Vec<_>>();
    assert!(names.len() > 40, "{:?}", names);
    names
}

#[test]
fn each_script_offers_the_options_of_the_help_and_no_hidden_one() {
    let (zsh, bash, fish) = (script("zsh"), script("bash"), script("FISH"));
    let offered = bash.lines().find_map(|line| line.trim().strip_prefix("_api_words '-")).expect("bash offers the options");
    let offered: Vec<String> = format!("-{}", offered.trim_end_matches('\'')).split(' ').map(str::to_string).collect();
    let options = options_of_help();
    assert_eq!(offered, options);
    for option in &options {
        let in_zsh = [format!("){}[", option), format!("){}+[", option), format!("'*{}+[", option), format!("'*{}[", option)];
        assert!(zsh.lines().any(|line| !line.contains("'!") && in_zsh.iter().any(|spec| line.contains(spec))), "zsh: {}", option);
        let in_fish = match option.strip_prefix("--") {
            Some(long) => format!(" -l {} ", long),
            None => format!(" -s {} ", &option[1..]),
        };
        assert!(fish.lines().any(|line| line.starts_with("complete -c api") && line.contains(&in_fish)), "fish: {}", option);
    }
    for hidden in ["all", "1p", "base-uri"] {
        assert!(!offered.contains(&format!("--{}", hidden)));
        assert!(zsh.lines().filter(|line| line.contains(&format!(")--{}[", hidden))).all(|line| line.contains("'!")), "{}", hidden);
        assert!(!fish.contains(&format!(" -l {} ", hidden)), "{}", hidden);
    }
}

#[test]
fn it_prints_a_script_and_stands_alone() {
    let cases: [(&[&str], &str); 5] = [
        (&["--shell-completions", "tcsh"], "error: unknown shell `tcsh` (one of zsh, bash, fish)\n"),
        (&["--shell-completions"], "error: --shell-completions needs a value\n"),
        (
            &["--shell-completions", "zsh", "GET", "/people"],
            "error: --shell-completions zsh prints a script and GET /people is a request: give one of the two\n",
        ),
        (
            &["--shell-completions", "zsh", "--format", "seed.api"],
            "error: --shell-completions zsh prints a script and --format seed.api prints a document: give one of the two\n",
        ),
        (
            &["--shell-completions", "zsh", "--install-editor", "vim"],
            "error: the argument '--shell-completions <SHELL>' cannot be used with '--install-editor <EDITOR>'\n",
        ),
    ];
    for (args, said) in cases {
        assert_eq!(api(args), (Some(1), String::new(), said.to_string()), "{:?}", args);
    }
}

/// Types lines at a shell, presses tab where they say so and then enter, and
/// prints what `api` was run with and what stood on the screen, as JSON.
#[cfg(unix)]
const TYPED: &str = r##"
import fcntl, json, os, pty, select, struct, sys, termios
shell, load, cwd, out, *lines = sys.argv[1:]
zsh = shell.endswith('zsh')
pid, fd = pty.fork()
if pid == 0:
    os.chdir(cwd)
    env = {'HOME': cwd, 'TERM': 'dumb', 'PATH': os.environ['PATH'], 'LC_ALL': 'C'}
    os.execve(shell, [shell] + (['-f', '-i'] if zsh else ['--norc', '--noprofile', '-i']), env)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 100, 200, 0, 0))
shown = ''
def until(done):
    # what the shell prints, up to what `done` looks for, or ten seconds
    global shown
    for _ in range(100):
        if done(): return
        if select.select([fd], [], [], 0.1)[0]:
            try: shown += os.read(fd, 65536).decode('utf-8', 'replace')
            except OSError: return
def quiet(seconds):
    global shown
    while select.select([fd], [], [], seconds)[0]:
        try: shown += os.read(fd, 65536).decode('utf-8', 'replace')
        except OSError: return
def run(line):
    os.write(fd, line.encode())
    quiet(0.4)
quiet(0.5)
for line in load.split('\n') + ['api() { printf "%s\\n" "$@" > "' + out + '"; }']:
    run(line + '\n')
ready = out + '.ready'
run('echo > "' + ready + '"\n')
until(lambda: os.path.exists(ready))
told = []
for line in lines:
    if os.path.exists(out): os.remove(out)
    shown = ''
    run(line)
    listed = shown
    os.write(fd, b'\n')
    until(lambda: os.path.exists(out) and os.path.getsize(out))
    quiet(0.1)
    told.append([open(out).read().split('\n')[:-1] if os.path.exists(out) else None, listed])
os.kill(pid, 9)
print(json.dumps(told))
"##;

/// What `api` is run with, and what tab showed, for each line typed at
/// `shell` after `load`.
#[cfg(unix)]
fn typed(shell: &Path, load: &str, dir: &Path, lines: &[&str]) -> Vec<(Vec<String>, String)> {
    let out = tempdir().unwrap();
    let output = std::process::Command::new("python3")
        .args(["-I", "-c", TYPED])
        .args([shell, Path::new(load), dir, &out.path().join("ran")])
        .args(lines)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

#[cfg(unix)]
fn on_the_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join(name)).find(|file| file.is_file())
}

#[test]
#[cfg(unix)]
fn tab_completes_options_values_files_and_methods_in_zsh_and_bash() {
    if on_the_path("python3").is_none() {
        eprintln!("skipped: no python3 on the PATH");
        return;
    }
    let dir = tempdir().unwrap();
    for file in ["seed.api", "my seed.api", "params.json", "notes.txt"] {
        fs::write(dir.path().join(file), "").unwrap();
    }
    fs::create_dir(dir.path().join("shared")).unwrap();
    let scripts = tempdir().unwrap();
    let file = |name: &str, shell: &str| {
        let path = scripts.path().join(name);
        fs::write(&path, script(shell)).unwrap();
        path
    };
    let (bash, zsh) = (file("api.bash", "bash"), file("_api", "zsh"));

    let cases: [(&str, &[&str]); 18] = [
        ("api --inst\t", &["--install-editor"]),
        ("api --base-ur\t", &["--base-url"]),
        ("api GET /x --no-s\t", &["GET", "/x", "--no-stream"]),
        ("api -- --inst\t", &["--", "--inst"]),
        ("api --install-editor nv\t", &["--install-editor", "nvim"]),
        ("api --shell-completions z\t", &["--shell-completions", "zsh"]),
        ("api --format se\t", &["--format", "seed.api"]),
        ("api PA\t", &["PATCH"]),
        ("api se\t", &["seed.api"]),
        ("api my\t", &["my seed.api"]),
        // the options in front of what is run, with and without a value
        ("api -s se\t", &["-s", "seed.api"]),
        ("api -b https://x.y se\t", &["-b", "https://x.y", "seed.api"]),
        ("api -sk K se\t", &["-sk", "K", "seed.api"]),
        // behind `-m` may stand the parameters, or what is run
        ("api -sm par\t", &["-sm", "params.json"]),
        ("api -sm se\t", &["-sm", "seed.api"]),
        ("api -m params.json se\t", &["-m", "params.json", "seed.api"]),
        // nothing to offer: an alias, and a URI
        ("api -c se\t", &["-c", "se"]),
        ("api GET se\t", &["GET", "se"]),
    ];
    let mut lines: Vec<&str> = cases.iter().map(|(line, _)| *line).collect();
    lines.extend(["api --i\t\t", "api \t\t"]);

    // bash as macOS has it (3.2) beside the one on the PATH, and zsh with the
    // script sourced and with it found by `compinit`, as Homebrew installs it.
    let mut shells = Vec::new();
    for shell in [Some(PathBuf::from("/bin/bash")).filter(|bash| bash.is_file()), on_the_path("bash")].into_iter().flatten() {
        shells.push((shell, format!("source '{}'", bash.display())));
    }
    if let Some(shell) = on_the_path("zsh") {
        let compinit = "autoload -Uz compinit; compinit -D -u";
        shells.push((shell.clone(), format!("{}\nsource '{}'", compinit, zsh.display())));
        shells.push((shell, format!("fpath=('{}' $fpath)\n{}", scripts.path().display(), compinit)));
    }
    // Side by side: each waits for its shell to fall silent after every tab.
    let told: Vec<_> = std::thread::scope(|scope| {
        let runs: Vec<_> =
            shells.iter().map(|(shell, load)| scope.spawn(|| typed(shell, load, dir.path(), &lines))).collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    });
    for ((shell, load), told) in shells.iter().zip(told) {
        for ((line, ran), (told, _)) in cases.iter().zip(&told) {
            assert_eq!(told, ran, "{:?} in {} after {}", line, shell.display(), load);
        }
        let options = &told[cases.len()].1;
        for option in ["--imports", "--include-nulls", "--install-editor"] {
            assert!(options.contains(option), "{} in {}: {}", option, shell.display(), options);
        }
        let first = &told[cases.len() + 1].1;
        for word in ["GET", "OPTIONS", "seed.api", "shared/"] {
            assert!(first.contains(word), "{} in {}: {}", word, shell.display(), first);
        }
        assert!(!first.contains("notes.txt") && !first.contains("params.json"), "{}: {}", shell.display(), first);
    }
}
