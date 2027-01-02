use super::{watch, windows, Session, Stream};
use super::failure::report as failures;
use crate::core::config::{self, CleanupMode, Config, IdlePolicy, ReadMode, Recursion};
use crate::core::i18n::Language;
use crate::core::passwords::PasswordList;
use crate::core::{passwords, resources};
use crate::io::cancellation::is_cancellation;
use crate::watch_store::watch_path_key as path_key;
use crate::pipeline::{
    ArchiveResult, Cancellation, Engine, Event, FailureKind, InputError,
    CandidateSet, InputErrorKind, Mode, Observer, Outcome, Request, TaskId, TaskStatus,
};
use serde::Serialize;
use json::{Inputs, Items, Summary};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

mod live;
mod json;
pub(super) mod reporting;

pub(super) struct Host {
    scheduler: OnceLock<Arc<crate::pipeline::Scheduler>>,
    engine: OnceLock<Arc<Engine>>,
    passwords: Arc<Mutex<Option<Arc<passwords::BuiltinStore>>>>,
    idle: Mutex<IdlePolicy>,
    pub(super) watch: Arc<watch::Watch>,
    sources: Mutex<VecDeque<Arc<SourceObservers>>>,
}

struct SourceObservers {
    paths: Vec<PathBuf>,
    password_path: PathBuf,
    observers: Vec<watch::ConfigSubscription>,
    changed: Arc<AtomicU64>,
    checked: AtomicU64,
}

impl SourceObservers {
    fn alive(&self) -> bool {
        !self.observers.is_empty() && self.observers.iter().all(watch::ConfigSubscription::alive)
    }

    fn current(&self) -> bool {
        if !self.alive() {
            return false;
        }
        let generation = self.changed.load(Ordering::Acquire);
        if generation > self.checked.load(Ordering::Acquire) {
            if !watch::observes_files(&self.paths, &self.password_path, &self.observers) {
                return false;
            }
            self.checked.fetch_max(generation, Ordering::Release);
        }
        true
    }
}

impl Host {
    pub(super) fn new() -> Self {
        Self::with_wake(|| {})
    }

    pub(super) fn with_wake(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            scheduler: OnceLock::new(),
            engine: OnceLock::new(),
            passwords: Arc::default(),
            idle: Mutex::default(),
            watch: Arc::new(watch::Watch::new(Arc::new(wake))),
            sources: Mutex::default(),
        }
    }

    pub(super) fn scheduler(&self) -> &Arc<crate::pipeline::Scheduler> {
        self.scheduler.get_or_init(crate::pipeline::Scheduler::new)
    }

    pub(super) fn idle_policy(&self) -> IdlePolicy {
        *self.idle.lock().unwrap()
    }

    pub(super) fn configure_idle(&self, settings: &Config) {
        super::diagnostics::retention(settings.watch.event_log_retention_days);
        *self.idle.lock().unwrap() = settings.performance.idle;
    }

    pub(super) fn clear_idle_caches(&self) {
        // Keep the current configuration hot. Older CLI working directories
        // need no native subscriptions once the request burst has ended.
        let retired = {
            let mut sources = self.sources.lock().unwrap();
            (sources.len() > 1).then(|| sources.split_off(1))
        };
        // The last subscription joins its observer outside the registry lock.
        drop(retired);
        if let Some(store) = self.passwords.lock().unwrap().as_ref() {
            store.release_missing_snapshot();
        }
        if let Some(engine) = self.engine.get() {
            engine.clear_idle_caches();
        } else if let Some(scheduler) = self.scheduler.get() {
            scheduler.clear_idle_pool();
        }
    }

    fn engine(&self, cwd: &Path) -> io::Result<Arc<Engine>> {
        if let Some(engine) = self.engine.get() {
            return Ok(Arc::clone(engine));
        }
        let worker = resources::worker_path(cwd)?;
        Ok(Arc::clone(
            self.engine.get_or_init(|| Arc::new(Engine::with_scheduler(worker, Arc::clone(self.scheduler())))),
        ))
    }

    fn password_source(&self, cwd: &Path) -> io::Result<(Arc<passwords::BuiltinStore>, Arc<passwords::PasswordSnapshot>)> {
        let store = passwords::BuiltinStore::shared(cwd)?;
        {
            let mut held = self.passwords.lock().unwrap();
            if held.as_ref().is_none_or(|previous| !Arc::ptr_eq(previous, &store)) {
                // A notification may have arrived before this source was held.
                store.invalidate();
                *held = Some(Arc::clone(&store));
            }
        }
        let source = self.sources.lock().unwrap().iter()
            .find(|source| source.password_path == store.path()).cloned();
        let snapshot = if source.as_ref().is_some_and(|source| source.current()) {
            store.observed_snapshot()
        } else {
            store.snapshot_for_request()
        };
        Ok((store, snapshot))
    }

    fn generation(&self, cwd: &Path, config_sources: config::ConfigSources, mode: ReadMode) -> config::ConfigRead {
        let Ok(data) = resources::writable_data_dir(cwd) else {
            return config::read_generation(cwd, config_sources, mode);
        };
        let paths = config::watch_paths(cwd, &config_sources);
        let password_path = data.join(passwords::FILENAME);
        let matches = |source: &Arc<SourceObservers>| source.paths == paths && source.password_path == password_path;
        let previous = {
            let mut sources = self.sources.lock().unwrap();
            sources.iter().position(&matches).and_then(|index| sources.remove(index)).inspect(|source| {
                sources.push_front(Arc::clone(source));
            })
        };
        if previous.as_ref().is_some_and(|source| source.current()) {
            // Keep the subscription alive through the read, even if another
            // request evicts or replaces the cache entry concurrently.
            let mode = if matches!(mode, ReadMode::CheckStamp) { ReadMode::Observe } else { mode };
            return config::read_generation(cwd, config_sources, mode);
        }
        let passwords = Arc::clone(&self.passwords);
        let changed = Arc::new(AtomicU64::new(0));
        let notified = Arc::clone(&changed);
        let notify_path = password_path.clone();
        let observers = watch::observe_files(&paths, &password_path, move |config, changed_passwords| {
            if config {
                config::invalidate_sources();
                notified.fetch_add(1, Ordering::Release);
            }
            if changed_passwords {
                if let Some(store) = passwords.lock().unwrap().as_ref().filter(|store| store.path() == notify_path) {
                    store.invalidate();
                }
            }
        });
        let Ok(observers) = observers else {
            return config::read_generation(cwd, config_sources, mode);
        };
        if let Some(store) = self.passwords.lock().unwrap().as_ref().filter(|store| store.path() == password_path) {
            store.invalidate();
        }
        // A cold or re-armed observer cannot account for edits before it
        // started. Read once through it before allowing notification-only hits.
        let read = config::read_generation(cwd, config_sources, mode);
        let source = Arc::new(SourceObservers {
            paths, password_path, observers, changed, checked: AtomicU64::new(0),
        });
        let retired = {
            let mut sources = self.sources.lock().unwrap();
            let current = sources.iter().position(|entry| entry.paths == source.paths && entry.password_path == source.password_path);
            if current.is_some_and(|index| previous.as_ref().is_none_or(|old| !Arc::ptr_eq(old, &sources[index]))) {
                None // Another reader already published a live group.
            } else {
                let retired = current.and_then(|index| sources.remove(index));
                let evicted = if sources.len() == config::CONFIG_CACHE_LIMIT { sources.pop_back() } else { None };
                sources.push_front(source);
                retired.or(evicted)
            }
        };
        // Dropping the last subscription joins the native observer, so let it
        // retire after releasing the registry lock.
        drop(retired);
        read
    }
}

#[derive(Default)]
struct Options {
    command: &'static str,
    action: &'static str,
    paths: Vec<String>,
    new_password: Option<String>,
    password_scopes: Vec<String>,
    json: bool,
    verbose: bool,
    help: bool,
    pause: Option<bool>,
    deep: bool,
    recursive: bool,
    flatten: Option<bool>,
    depth: Option<Recursion>,
    cleanup: Option<CleanupMode>,
    output: Option<String>,
    password_file: Option<String>,
    passwords: Vec<Arc<str>>,
    prompt_passwords: bool,
    no_tray: bool,
    rule_stdin: bool,
}

const COMMANDS: &[(&str, &str)] = &[
    ("extract", "e"),
    ("watch", "w"),
    ("scan", "s"),
    ("password", "pw"),
    ("config", "cfg"),
    ("daemon", "d"),
    ("doctor", "doc"),
    ("version", "ver"),
];

fn subcommands(command: &str) -> &'static [(&'static str, &'static str, &'static str)] {
    match command {
        "watch" => &[
            ("enable", "ea", "cli.watch.enable"), ("disable", "da", "cli.watch.disable"),
            ("add", "", "cli.watch.add"), ("remove", "rm", "cli.watch.remove"),
            ("list", "ls", "cli.watch.list"), ("reload", "rl", "cli.watch.reload"),
            ("relog", "rlg", "cli.watch.relog"), ("status", "st", "cli.watch.status"),
        ],
        "daemon" => &[
            ("start", "", "cli.daemon.start"), ("stop", "", "cli.daemon.stop"),
            ("startup", "", "cli.daemon.startup"),
        ],
        "config" => &[
            ("show", "s", "cli.config.show_help"), ("validate", "v", "cli.config.validate_help"),
            ("edit", "e", "cli.config.edit_help"),
        ],
        "password" => &[
            ("show", "s", "cli.password.show"), ("add", "", "cli.password.add"),
            ("edit", "e", "cli.password.edit"),
        ],
        _ => &[],
    }
}

fn accepted_names(specs: impl Iterator<Item = (&'static str, &'static str)>) -> String {
    specs.flat_map(|(name, alias)| [name, alias])
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

// One declaration drives option names, arity, parser scope and help.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptionId {
    Help, Json, Verbose, NoPause, Pause, Recursive, Deep, Password, PasswordScope, PasswordFile,
    AskPassword, Recur, Cleanup, Output, Flatten, NoFlatten,
    NoTray, RuleStdin,
}

#[derive(Clone, Copy)]
enum OptionScope {
    Any, Json, Common, ArchiveOrAdd, Passwords, Extract, ExtractOrAdd,
    DaemonStart, Validate, PasswordAdd,
}

impl OptionScope {
    fn accepts(self, command: &str, action: &str) -> bool {
        let archives = matches!(command, "extract" | "scan");
        let add = command == "watch" && action == "add";
        match self {
            Self::Any => true,
            Self::Json => !command.is_empty() && command != "version",
            Self::Common => archives || command == "watch" || (command == "daemon" && matches!(action, "start" | "startup")),
            Self::ArchiveOrAdd => archives || add,
            Self::Passwords => archives || (command == "password" && action == "show"),
            Self::PasswordAdd => command == "password" && action == "add",
            Self::Extract => command == "extract",
            Self::ExtractOrAdd => command == "extract" || add,
            Self::DaemonStart => command == "daemon" && action == "start",
            Self::Validate => command == "config" && action == "validate",
        }
    }
}

struct OptionSpec {
    id: OptionId,
    name: &'static str,
    metavar: &'static str,
    scope: OptionScope,
    help: &'static str,
    watch_help: &'static str,
    watch_order: usize,
}

impl OptionSpec {
    fn takes_value(&self) -> bool { !self.metavar.is_empty() }

    fn accepts_separate_value(&self, value: &str) -> bool {
        // Text and paths are literal. Only the constrained options distinguish
        // a following flag from their own value.
        !matches!(self.id, OptionId::Recur | OptionId::Cleanup) || !looks_like_option(value)
    }
}

const OPTION_SPECS: &[OptionSpec] = &[
    OptionSpec { id: OptionId::Help, name: "-h", metavar: "", scope: OptionScope::Any, help: "cli.help", watch_help: "cli.help", watch_order: 0 },
    OptionSpec { id: OptionId::Json, name: "-j", metavar: "", scope: OptionScope::Json, help: "cli.json", watch_help: "cli.json", watch_order: 1 },
    OptionSpec { id: OptionId::Verbose, name: "-v", metavar: "", scope: OptionScope::Common, help: "cli.verbose", watch_help: "cli.verbose", watch_order: 2 },
    OptionSpec { id: OptionId::NoPause, name: "-npa", metavar: "", scope: OptionScope::Common, help: "cli.no_pause", watch_help: "cli.no_pause", watch_order: 3 },
    OptionSpec { id: OptionId::Pause, name: "-pa", metavar: "", scope: OptionScope::Common, help: "cli.pause", watch_help: "cli.pause", watch_order: 4 },
    OptionSpec { id: OptionId::Recursive, name: "-R", metavar: "", scope: OptionScope::ArchiveOrAdd, help: "cli.recursive_scan", watch_help: "cli.recursive_scan", watch_order: 8 },
    OptionSpec { id: OptionId::Deep, name: "-d", metavar: "", scope: OptionScope::ArchiveOrAdd, help: "cli.deep_detect", watch_help: "cli.watch.deep_detect", watch_order: 9 },
    OptionSpec { id: OptionId::Password, name: "-p", metavar: "PASSWORD", scope: OptionScope::Passwords, help: "cli.password", watch_help: "cli.password", watch_order: 7 },
    OptionSpec { id: OptionId::PasswordScope, name: "-p", metavar: "PATH", scope: OptionScope::PasswordAdd, help: "cli.password.scope", watch_help: "", watch_order: 0 },
    OptionSpec { id: OptionId::PasswordFile, name: "-P", metavar: "PASSWORD_FILE", scope: OptionScope::Passwords, help: "cli.password_file", watch_help: "cli.password_file", watch_order: 8 },
    OptionSpec { id: OptionId::AskPassword, name: "-a", metavar: "", scope: OptionScope::Passwords, help: "cli.prompt_passwords", watch_help: "cli.prompt_passwords", watch_order: 9 },
    OptionSpec { id: OptionId::Recur, name: "-r", metavar: "RECURSIVE_EXTRACT", scope: OptionScope::Extract, help: "cli.recursive_extract", watch_help: "cli.recursive_extract", watch_order: 11 },
    OptionSpec { id: OptionId::Cleanup, name: "-c", metavar: "ARCHIVE_CLEANUP_MODE", scope: OptionScope::Extract, help: "cli.archive_cleanup_mode", watch_help: "cli.archive_cleanup_mode", watch_order: 12 },
    OptionSpec { id: OptionId::Output, name: "-o", metavar: "OUTPUT_DIR", scope: OptionScope::ExtractOrAdd, help: "cli.output_dir", watch_help: "cli.watch.output_dir", watch_order: 6 },
    OptionSpec { id: OptionId::Flatten, name: "-f", metavar: "", scope: OptionScope::Extract, help: "cli.flatten", watch_help: "cli.flatten", watch_order: 14 },
    OptionSpec { id: OptionId::NoFlatten, name: "-nf", metavar: "", scope: OptionScope::Extract, help: "cli.no_flatten", watch_help: "cli.no_flatten", watch_order: 15 },
    OptionSpec { id: OptionId::NoTray, name: "-nt", metavar: "", scope: OptionScope::DaemonStart, help: "cli.daemon.no_tray", watch_help: "cli.daemon.no_tray", watch_order: 18 },
    OptionSpec { id: OptionId::RuleStdin, name: "-srs", metavar: "", scope: OptionScope::Validate, help: "", watch_help: "", watch_order: 20 },
];

fn option_spec(flag: &str, scope: ParserScope<'_>) -> Option<&'static OptionSpec> {
    OPTION_SPECS.iter().find(|spec| spec.name == flag && spec.scope.accepts(scope.command, scope.action))
}

fn short_option(letter: u8, scope: ParserScope<'_>) -> Option<&'static OptionSpec> {
    // Both forms of -p take a separate argument.
    OPTION_SPECS.iter().find(|spec| {
        let bytes = spec.name.as_bytes();
        bytes.len() == 2 && bytes[0] == b'-' && bytes[1] == letter
            && spec.scope.accepts(scope.command, scope.action)
            && !matches!(spec.id, OptionId::Password | OptionId::PasswordScope)
    })
}

impl Options {
    fn parse(argv: Vec<String>, load_language: &dyn Fn() -> Language) -> io::Result<Self> {
        let root = ParserScope { command: "", action: "", load_language };
        let mut args = VecDeque::from(argv);
        let mut unrecognized = Vec::new();
        let command = loop {
            let Some(arg) = args.pop_front() else {
                if !unrecognized.is_empty() { return Err(root.unrecognized(&unrecognized)); }
                return Ok(Self { help: true, ..Self::default() });
            };
            if arg == "--" && args.is_empty() {
                continue;
            }
            if arg == "--" || !looks_like_option(&arg) { break arg; }
            if let Some(tail) = arg.strip_prefix("-h") {
                if !tail.is_empty() {
                    return Err(root.explicit_argument("-h", tail.strip_prefix('=').unwrap_or(tail)));
                }
                return Ok(Self { help: true, ..Self::default() });
            }
            unrecognized.push(arg);
        };
        let command = COMMANDS
            .iter()
            .find(|(name, alias)| command == *name || command == *alias)
            .map(|(name, _)| *name)
            .ok_or_else(|| root.invalid_choice("command", &command, &accepted_names(COMMANDS.iter().copied())))?;
        let actions = subcommands(command);
        let mut options = Self {
            command,
            ..Self::default()
        };
        let mut positional = false;
        let mut paths_closed = false;
        let mut parent_pause = None;
        // An explicit help request takes precedence over earlier unknown arguments.
        'argv: while let Some(arg) = args.pop_front() {
            let scope = root.with(command, options.action);
            if arg == "--" && !positional {
                // Only a command with positional operands consumes the
                // separator. A subcommand selector instead sees it as a value.
                let action_missing = !actions.is_empty() && options.action.is_empty();
                let has_operands = match (command, options.action) {
                    ("extract" | "scan", _) | ("watch", "add" | "remove") | ("password", "add") => true,
                    ("daemon", "startup") => options.paths.is_empty() || args.is_empty(),
                    _ => false,
                };
                positional = true;
                if (has_operands && !paths_closed) || (action_missing && args.is_empty()) {
                    continue;
                }
            }
            if positional || !looks_like_option(&arg) {
                if !actions.is_empty() && options.action.is_empty() {
                    // The action can override its parent's pause setting.
                    parent_pause = options.pause.take();
                    positional = false;
                    options.action = actions
                        .iter()
                        .find(|(name, alias, _)| arg == *name || (!alias.is_empty() && arg == *alias))
                        .map(|&(name, _, _)| name)
                        .ok_or_else(|| scope.invalid_choice(
                            &format!("{command}_action"),
                            &arg,
                            &accepted_names(actions.iter().map(|&(name, alias, _)| (name, alias))),
                        ))?;
                } else {
                    if command == "password" && options.action == "add" {
                        if paths_closed || options.new_password.is_some() {
                            return Err(scope.error("cli.password.add_arity", &[]));
                        }
                        options.new_password = Some(arg);
                        continue;
                    }
                    if paths_closed {
                        unrecognized.push(arg);
                        continue;
                    }
                    if !matches!(command, "extract" | "scan")
                        && !matches!((command, options.action), ("watch", "add" | "remove") | ("daemon", "startup"))
                    {
                        unrecognized.push(arg);
                        continue;
                    }
                    if command == "daemon" && options.action == "startup" {
                        if options.paths.is_empty() && !matches!(arg.as_str(), "enable" | "disable" | "status") {
                            return Err(scope.invalid_choice("action", &arg, "enable, disable, status"));
                        }
                        if !options.paths.is_empty() {
                            unrecognized.push(arg);
                            continue;
                        }
                    }
                    options.paths.push(arg);
                }
                continue;
            }
            paths_closed |= !options.paths.is_empty() || options.new_password.is_some();
            // Whole options (-pa, -nf, -p, ...) win over short clusters. Walk
            // a cluster by borrowing its suffix, never queuing or rescanning it.
            let (name, inline) = arg.split_once('=').map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
            let (mut spec, mut rest) = if let Some(spec) = option_spec(name, scope) {
                if let Some(value) = inline {
                    if !spec.takes_value() || matches!(spec.id, OptionId::Password | OptionId::PasswordScope) {
                        return Err(scope.explicit_argument(name, value));
                    }
                }
                (spec, inline)
            } else if let Some(spec) = short_option(arg.as_bytes()[1], scope) {
                (spec, arg.get(2..).filter(|tail| !tail.is_empty()))
            } else {
                unrecognized.push(arg);
                continue;
            };
            loop {
                // Help still checks the spelling of the rest of its cluster.
                if !options.help {
                    let value = if spec.takes_value() {
                        let Some(value) = rest.take().map(str::to_owned).or_else(|| {
                            args.pop_front().filter(|value| spec.accepts_separate_value(value))
                        }) else {
                            options.help = true;
                            break 'argv;
                        };
                        value
                    } else {
                        String::new()
                    };
                    options.apply(spec, value, scope)?;
                }
                if spec.takes_value() { break; }
                let Some(tail) = rest else { break; };
                spec = short_option(tail.as_bytes()[0], scope)
                    .ok_or_else(|| scope.explicit_argument(spec.name, tail))?;
                rest = (tail.len() > 1).then(|| &tail[1..]);
            }
            if options.help { break; }
        }
        if options.help {
            return Ok(options);
        }
        if !unrecognized.is_empty() {
            return Err(root.unrecognized(&unrecognized));
        }
        options.help = match (command, options.action) {
            ("extract" | "scan", "") | ("watch", "add" | "remove") | ("daemon", "startup") => options.paths.is_empty(),
            ("password", "add") => options.new_password.is_none(),
            (_, "") => !actions.is_empty(),
            _ => false,
        };
        options.pause = options.pause.or(parent_pause);
        Ok(options)
    }

    fn apply(&mut self, spec: &OptionSpec, value: String, scope: ParserScope<'_>) -> io::Result<()> {
        let flag = spec.name;
        match spec.id {
            OptionId::Help => self.help = true,
            OptionId::Json => self.json = true,
            OptionId::Verbose => self.verbose = true,
            OptionId::Pause | OptionId::NoPause => {
                let pause = spec.id == OptionId::Pause;
                if self.pause == Some(!pause) {
                    return Err(scope.conflict(flag, if pause { "-npa" } else { "-pa" }));
                }
                self.pause = Some(pause);
            }
            OptionId::Recursive => self.recursive = true,
            OptionId::Deep => self.deep = true,
            OptionId::Flatten | OptionId::NoFlatten => {
                let flatten = spec.id == OptionId::Flatten;
                if self.flatten == Some(!flatten) {
                    return Err(scope.conflict(flag, if flatten { "-nf" } else { "-f" }));
                }
                self.flatten = Some(flatten);
            }
            OptionId::Recur => {
                self.depth = Some(Recursion::parse(&value)
                    .map_err(|_| scope.argument_error(flag, "cli.parser.invalid_recursion", &[]))?);
            }
            OptionId::Cleanup => {
                let value = value.trim().to_ascii_lowercase();
                self.cleanup = Some(CleanupMode::parse(&value)
                    .map_err(|_| scope.argument_error(flag, "cli.parser.invalid_cleanup_mode", &[]))?);
            }
            OptionId::Output => {
                // Extract treats an empty destination as absent; watch must
                // retain explicit presence for its single-root validation.
                self.output = Some(value).filter(|value| self.command != "extract" || !value.is_empty());
            }
            OptionId::PasswordScope => self.password_scopes.push(value),
            OptionId::Password => self.passwords.push(value.into()),
            OptionId::PasswordFile => self.password_file = Some(value).filter(|value| !value.is_empty()),
            OptionId::AskPassword => self.prompt_passwords = true,
            OptionId::NoTray => self.no_tray = true,
            OptionId::RuleStdin => self.rule_stdin = true,
        }
        Ok(())
    }
}

fn looks_like_option(arg: &str) -> bool {
    let Some(value) = arg.strip_prefix('-') else {
        return false;
    };
    // argparse's negative-number regex uses $, which also matches before one
    // final newline. Normalize only this lexical check, never the actual value.
    let value = value.strip_suffix('\n').filter(|value| !value.is_empty()).unwrap_or(value);
    // Numeric negative values can be passed as separate arguments, including passwords.
    !value.is_empty()
        && !arg.contains(' ')
        && !value.chars().all(|character| config::decimal_digit(character).is_some())
        && !value.split_once('.').is_some_and(|(integer, fraction)| {
            !fraction.is_empty()
                && integer
                    .chars()
                    .chain(fraction.chars())
                    .all(|character| config::decimal_digit(character).is_some())
        })
}

#[derive(Clone, Copy)]
struct ParserScope<'a> {
    command: &'a str,
    action: &'a str,
    load_language: &'a dyn Fn() -> Language,
}

impl<'a> ParserScope<'a> {
    fn with<'b>(self, command: &'b str, action: &'b str) -> ParserScope<'b> where 'a: 'b {
        ParserScope { command, action, load_language: self.load_language }
    }

    fn unrecognized(self, arguments: &[String]) -> io::Error {
        self.error("cli.parser.unrecognized_arguments", &[("arguments", &arguments.join(" "))])
    }

    fn error(self, key: &str, params: &[(&str, &str)]) -> io::Error {
        let language = (self.load_language)();
        self.render_error(language, &language.translate(key, params))
    }

    fn argument_error(self, flag: &str, key: &str, params: &[(&str, &str)]) -> io::Error {
        let language = (self.load_language)();
        let message = language.translate(key, params);
        self.render_error(language, &language.translate("cli.parser.argument_error", &[("flag", flag), ("message", &message)]))
    }

    fn conflict(self, flag: &str, other: &str) -> io::Error {
        self.argument_error(flag, "cli.parser.conflicting_argument", &[("other", other)])
    }

    fn explicit_argument(self, flag: &str, value: &str) -> io::Error {
        self.argument_error(flag, "cli.parser.explicit_argument", &[("value", &password_repr(value))])
    }

    fn invalid_choice(self, name: &str, value: &str, choices: &str) -> io::Error {
        self.argument_error(name, "cli.parser.invalid_choice", &[("value", &password_repr(value)), ("choices", choices)])
    }

    fn render_error(self, language: Language, message: &str) -> io::Error {
        // Keep command and action spellings in parser diagnostics.
        let mut program = String::from("sunpack");
        for value in [self.command, self.action] {
            if !value.is_empty() {
                program.push(' ');
                program.push_str(value);
            }
        }
        invalid(language.translate("cli.parser.error", &[("program", &program), ("message", message)]))
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn line(session: &dyn Session, stream: Stream, text: &str) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(text.len() + 1);
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(b'\n');
    session.write(stream, &bytes)
}

fn help(options: &Options, language: Language, session: &dyn Session) -> io::Result<()> {
    // Match main's registered argparse actions, including their order/metavars.
    // All current labels and descriptions fit its 120-column help layout.
    let mut positional = Vec::new();
    let mut specs: Vec<_> = OPTION_SPECS.iter()
        .filter(|spec| spec.scope.accepts(options.command, options.action) && !spec.help.is_empty())
        .collect();
    if options.command == "watch" {
        specs.sort_by_key(|spec| spec.watch_order);
    }
    let optional: Vec<_> = specs.into_iter().map(|spec| {
        let label = if spec.takes_value() { format!("{} {}", spec.name, spec.metavar) } else { spec.name.to_owned() };
        let key = if options.command == "watch" { spec.watch_help } else { spec.help };
        (label, key.to_owned())
    }).collect();
    match options.command {
        "" => {
            for (command, alias) in COMMANDS {
                positional.push((format!("{command} ({alias})"), format!("cli.{command}.help")));
            }
        }
        "scan" | "extract" => positional.push(("paths".into(), format!("cli.{}.paths", options.command))),
        command if options.action.is_empty() => {
            for &(action, alias, help) in subcommands(command) {
                let label = if alias.is_empty() { action.to_owned() } else { format!("{action} ({alias})") };
                positional.push((label, help.to_owned()));
            }
        }
        "watch" if matches!(options.action, "add" | "remove") => {
            positional.push(("paths".into(), "cli.watch.paths".into()));
        }
        "daemon" if options.action == "startup" => {
            positional.push(("action".into(), "cli.daemon.startup_action".into()));
        }
        "password" if options.action == "add" => {
            positional.push(("password".into(), "cli.password.value".into()));
        }
        _ => {}
    }
    let width = positional.iter().chain(&optional)
        .map(|(option, _)| option.chars().count()).max().unwrap_or(0) + 2;
    let mut help = String::new();
    use std::fmt::Write;
    for (heading, entries) in [("cli.positional_arguments", positional), ("cli.options", optional)] {
        if entries.is_empty() { continue; }
        if !help.is_empty() { help.push('\n'); }
        writeln!(help, "{}:", language.text(heading)).unwrap();
        for (option, description) in entries {
            writeln!(help, "  {option:<width$}{}", language.text(&description)).unwrap();
        }
    }
    session.write(Stream::Out, help.as_bytes())
}

struct CommandResult {
    command: &'static str,
    inputs: Inputs,
    summary: Summary,
    errors: Vec<String>,
    items: Items,
    logs: Vec<String>,
}

impl CommandResult {
    fn new(command: &'static str) -> Self {
        Self {
            command, inputs: Inputs::Empty {}, summary: Summary::Empty {},
            errors: Vec::new(), items: Items::Empty, logs: Vec::new(),
        }
    }

    fn emit_errors(&self, session: &dyn Session) -> io::Result<()> {
        for error in &self.errors {
            line(session, Stream::Err, error)?;
        }
        Ok(())
    }
}

struct SessionWriter<'a>(&'a dyn Session);
impl Write for SessionWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(Stream::Out, data)?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_json(session: &dyn Session, value: &impl Serialize) -> io::Result<()> {
    let mut writer = BufWriter::with_capacity(16 * 1024, SessionWriter(session));
    serde_json::to_writer_pretty(&mut writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn trim_password_retry_recovery(paths: &[PathBuf], checkpoints: &mut Vec<crate::pipeline::InputCheckpoint>,
    generated: &mut Vec<crate::pipeline::GeneratedSource>) {
    if checkpoints.is_empty() && generated.is_empty() {
        *checkpoints = Vec::new();
        *generated = Vec::new();
        return;
    }
    let mut candidates: HashSet<_> = paths.iter().map(path_key).collect();
    // Preserve all logical siblings of the failed physical carrier and its
    // source receipts, not unrelated successful ancestors or descendants.
    let mut carriers = HashSet::new();
    for checkpoint in checkpoints.iter() {
        let carrier = path_key(checkpoint.carrier());
        if !carriers.contains(&carrier) && (candidates.contains(&carrier)
            || checkpoint.source_paths().any(|path| candidates.contains(&path_key(path))))
        {
            carriers.insert(carrier);
        }
    }
    checkpoints.retain(|checkpoint| carriers.contains(&path_key(checkpoint.carrier())));
    if !generated.is_empty() {
        candidates.extend(checkpoints.iter().flat_map(|checkpoint| checkpoint.source_paths()).map(path_key));
        generated.retain(|source| candidates.contains(&path_key(source.path())));
    }
    // The prompt can remain open indefinitely: release discarded inline slots,
    // not only the layouts formerly owned by those slots.
    if checkpoints.capacity() > checkpoints.len().saturating_mul(4) { checkpoints.shrink_to_fit(); }
    if generated.capacity() > generated.len().saturating_mul(4) { generated.shrink_to_fit(); }
}

pub(super) async fn run(
    host: &Host,
    cwd: &Path,
    args: Vec<String>,
    owned_session: Arc<dyn Session>,
    cancel: Cancellation,
) -> io::Result<i32> {
    let session = owned_session.as_ref();
    if args.first().is_some_and(|arg| arg == "--cancel-watch-batch") {
        let [_, id] = args.as_slice() else { return Ok(2); };
        return Ok(i32::from(!host.watch.cancel_batch_async(id).await));
    }
    let mut options = match Options::parse(args, &|| config::load_language(cwd)) {
        Ok(options) => options,
        Err(error) => {
            line(session, Stream::Err, &error.to_string())?;
            return Ok(2);
        }
    };
    crate::pipeline::Stage::Work.enter(&Cancellation::default()).await?;
    if options.help {
        let language = config::load_language(cwd);
        session.set_language(language);
        help(&options, language, session)?;
        return Ok(0);
    }
    if options.json && options.prompt_passwords {
        let language = config::load_language(cwd);
        let mut result = CommandResult::new(options.command);
        result
            .errors
            .push(language.text("cli.json_password_prompt_unavailable").into());
        write_json(session, &result)?;
        return Ok(2);
    }
    let mode = match (options.command, options.action) {
        ("config", "show") => ReadMode::Inspect,
        ("doctor", _) | ("config", "validate") => ReadMode::Refresh,
        _ => ReadMode::CheckStamp,
    };
    let needs_config = !matches!((options.command, options.action),
        ("version", _) | ("config", "edit") | ("password", "add" | "edit"));
    let generation = (needs_config && !options.rule_stdin)
        .then(|| host.generation(cwd, config::resolve_sources(cwd), mode));
    let language = generation.as_ref().map_or_else(|| config::load_language(cwd), config::ConfigRead::language);
    session.set_language(language);
    let execution = match options.command {
        "scan" | "extract" => match generation.unwrap().normalized(true) {
            Ok(config) => {
                host.configure_idle(&config);
                archives(host, cwd, &mut options, Arc::clone(&owned_session), language, &cancel, config).await
            }
            Err(error) => Err(error),
        },
        "password" if options.action == "add" => {
            append_password(cwd, options.new_password.as_deref().unwrap(), &options.password_scopes, language)
        }
        "password" if options.action == "edit" => passwords::editable_path(cwd).and_then(|path| edit_file("password", path)),
        "password" => match generation.unwrap().normalized(true) {
            Ok(config) => show_passwords(host, cwd, &mut options, session, language, config).await,
            Err(error) => Err(error),
        },
        "config" if options.action == "edit" => config::editable_path(cwd).and_then(|path| edit_file("config", path)),
        "config" if options.rule_stdin => validate_scan_rule(session).await,
        "config" => show_config(generation.unwrap().into_inspection(), &options, session, language),
        "version" => show_version(session),
        "doctor" => doctor(cwd, generation.unwrap().into_inspection(),
            session, options.json, language),
        "watch" => watch_command(host, cwd, &mut options, session, language).await,
        "daemon" => daemon_command(host, cwd, &options, session, language).await,
        _ => unreachable!(),
    };
    crate::pipeline::Stage::Work.enter(&Cancellation::default()).await?;
    let (code, result) = match execution {
        Ok(value) => value,
        Err(error) if is_cancellation(&error) => {
            interrupted(&options, session, language, None, Vec::new())?
        }
        Err(error) => {
            let mut result = CommandResult::new(options.command);
            let (code, message) = match options.command {
                "version" | "scan" | "extract" => (3, "cli.runtime_failure"),
                "watch" | "daemon" => (1, "cli.operation_failed"),
                _ => (2, "cli.operation_failed"),
            };
            result
                .errors
                .push(language.translate(message, &[("error", &error.to_string())]));
            (code, result)
        }
    };
    if options.json {
        write_json(session, &result)?;
    } else {
        result.emit_errors(session)?;
        for log in &result.logs {
            line(session, Stream::Out, log)?;
        }
        if options.pause == Some(true)
            && code != 130
            && (options.command != "extract" || code != 0)
        {
            session.pause_on_exit(language.text("cli.press_enter")).await?;
        }
    }
    Ok(code)
}

fn interrupted(
    options: &Options,
    session: &dyn Session,
    language: Language,
    inputs: Option<Arc<[PathBuf]>>,
    cleanup_errors: Vec<String>,
) -> io::Result<(i32, CommandResult)> {
    let clean = cleanup_errors.is_empty();
    line(session, Stream::Err, language.text("interrupt.finished"))?;
    let message = if clean {
        "interrupt.cleaned"
    } else {
        "interrupt.cleanup_failed"
    };
    line(session, Stream::Err, language.text(message))?;
    if options.json {
        for error in &cleanup_errors { line(session, Stream::Err, error)?; }
    }
    let mut result = CommandResult::new(options.command);
    if options.json {
        if let Some(paths) = inputs { result.inputs = Inputs::Paths { paths }; }
        result.summary = Summary::Interrupted { interrupted: true, cleanup_complete: clean };
    }
    result.errors = cleanup_errors;
    Ok((130, result))
}

pub(super) fn resolve(cwd: &Path, value: &str) -> io::Result<PathBuf> {
    let path = Path::new(value);
    if path.is_absolute() {
        return std::path::absolute(path);
    }
    // Resolve a drive-relative operand against the client, not the daemon.
    let mut components = path.components();
    let relative = match (components.next(), cwd.components().next()) {
        (Some(Component::Prefix(target)), Some(Component::Prefix(base)))
            if matches!((target.kind(), base.kind()),
                (Prefix::Disk(target), Prefix::Disk(base) | Prefix::VerbatimDisk(base))
                    if target.eq_ignore_ascii_case(&base)) => components.as_path(),
        _ => path,
    };
    std::path::absolute(cwd.join(relative))
}

fn take_targets(cwd: &Path, options: &mut Options) -> io::Result<Arc<[PathBuf]>> {
    std::mem::take(&mut options.paths).into_iter().map(|path| resolve(cwd, &path)).collect()
}

async fn prompt_passwords(session: &dyn Session, language: Language) -> io::Result<Vec<Arc<str>>> {
    session.awrite(Stream::Out, format!("{}\n", language.text("cli.password_prompt")).as_bytes()).await?;
    let mut passwords = Vec::new();
    while let Some(value) = session.aread_line(language.text("cli.password_input_prompt")).await? {
        let value = value.trim_end_matches(['\r', '\n']);
        if value.is_empty() {
            break;
        }
        passwords.push(Arc::from(value));
    }
    Ok(passwords)
}

async fn cli_passwords(
    cwd: &Path,
    options: &mut Options,
    session: &dyn Session,
    language: Language,
) -> io::Result<Vec<Arc<str>>> {
    crate::pipeline::Stage::Work.enter(&Cancellation::default()).await?;
    let mut result = std::mem::take(&mut options.passwords);
    if let Some(file) = &options.password_file {
        result = crate::password::lists::read_password_file(resolve(cwd, file)?, result)?;
    }
    if options.prompt_passwords {
        result.extend(prompt_passwords(session, language).await?);
    }
    if options.password_file.is_none() || options.prompt_passwords {
        crate::password::lists::dedupe(&mut result);
    }
    Ok(result)
}

fn cli_clipboard(settings: &Config) -> Vec<Arc<str>> {
    if settings.passwords.clipboard_passwords_enabled {
        passwords::clipboard_passwords(std::ptr::null_mut())
            .unwrap_or_default()
            .into_iter()
            .map(Arc::from)
            .collect()
    } else {
        Vec::new()
    }
}

async fn confirm(session: &dyn Session, language: Language, prompt: &str) -> io::Result<bool> {
    confirm_on(session, language, prompt, Stream::Out).await
}

async fn confirm_on(session: &dyn Session, language: Language, prompt: &str, stream: Stream) -> io::Result<bool> {
    loop {
        session.awrite(stream, prompt.as_bytes()).await?;
        let Some(answer) = session.aread_line("").await? else { return Ok(false); };
        match answer.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "n" | "no" | "" => return Ok(false),
            _ => session.awrite(stream, format!("{}\n", language.text("cli.answer_yes_no")).as_bytes()).await?,
        }
    }
}

pub(super) fn depth(value: Recursion) -> usize {
    match value {
        Recursion::Infinite | Recursion::Prompt => usize::MAX,
        Recursion::Fixed(rounds) => rounds.saturating_sub(1),
    }
}

// Preserve the position of the first receipt when a retry replaces it.
struct ReceiptOrder<K, V> {
    indices: HashMap<K, usize>,
    values: Vec<V>,
}

impl<K: Eq + std::hash::Hash, V> ReceiptOrder<K, V> {
    fn new() -> Self {
        Self { indices: HashMap::new(), values: Vec::new() }
    }

    fn insert(&mut self, key: K, value: V) {
        let index = *self.indices.entry(key).or_insert(self.values.len());
        if index == self.values.len() {
            self.values.push(value);
        } else {
            self.values[index] = value;
        }
    }

}

fn record_archive_failures(failed: &mut HashSet<String>, current: &[ArchiveResult]) -> Arc<[PathBuf]> {
    let unsuccessful = |archive: &ArchiveResult| !archive.partial && archive.failure.is_some();
    if !failed.is_empty() {
        for archive in current.iter().filter(|archive| !unsuccessful(archive)) {
            failed.remove(&path_key(&archive.path));
            if failed.is_empty() {
                break;
            }
        }
    }
    // A carrier can have both successful and failed segments in one round.
    // Clear old failures first so any current failure wins regardless of order.
    let mut retry = ReceiptOrder::new();
    for archive in current {
        let Some(failure) = archive.failure.as_ref() else { continue; };
        let blocked = failure.recovery.as_deref().map_or_else(
            || failure.is_password_retry() && failure.kind != FailureKind::MissingVolume,
            crate::pipeline::InputRecovery::has_password_blocker,
        );
        if !blocked && archive.partial { continue; }
        let key = path_key(&archive.path);
        if blocked { retry.insert(key.clone(), &archive.path); }
        if !archive.partial { failed.insert(key); }
    }
    crate::collections::trim_set(failed);
    retry.values.into_iter().filter(|path| path.exists()).cloned().collect()
}

fn password_failure(archive: &ArchiveResult) -> bool {
    archive
        .failure
        .as_ref()
        .is_some_and(|failure| failure.is_password_retry())
}

use super::failure::message as failure_message;

// JSON requests complete in one round. Keep the batch totals and the task's
// failure details disjoint so each recovery report is written exactly once.
#[derive(Default, Serialize)]
struct ExtractTotals<'a> {
    success_count: usize,
    failed_count: usize,
    input_error_count: usize,
    scan_error_count: usize,
    processed_count: usize,
    partial_success_count: usize,
    recovered_outputs: Vec<RecoveredOutput<'a>>,
    cleanup_results: &'a [crate::pipeline::CleanupResult],
    scan_failures: Vec<failures::Report<'a>>,
}

#[derive(Default, Serialize)]
struct ExtractTask<'a> {
    failures: Vec<failures::Report<'a>>,
    wrong_password_failure: bool,
}

#[derive(Serialize)]
struct RecoveredOutput<'a> {
    archive: &'a Path,
    out_dir: PathBuf,
    complete_files: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning_index: Option<usize>,
}

#[derive(Default)]
struct ArchiveSummary<'a> {
    totals: ExtractTotals<'a>,
    task: ExtractTask<'a>,
    nested: usize,
    depth: usize,
    partials: Vec<(&'a Path, u64, bool)>,
    errors: Vec<String>,
}

impl<'a> ArchiveSummary<'a> {
    fn collect(
        archives: impl IntoIterator<Item = &'a ArchiveResult>,
        errors: &'a [InputError],
        language: Language,
        json: bool,
    ) -> Self {
        let mut summary = Self::default();
        let task = &mut summary.task;
        let totals = &mut summary.totals;
        // Preserve the public order: scan and embedded errors, invalid inputs,
        // then carrier messages. Structured failures put invalid inputs last.
        for error in errors {
            match error.kind {
                InputErrorKind::FilesystemScan => {
                    totals.scan_error_count += 1;
                    if json { totals.scan_failures.push(failures::Report::filesystem_scan(error, language)); }
                }
                InputErrorKind::EmbeddedDiscovery => {
                    totals.failed_count += 1;
                    if json { task.failures.push(failures::Report::input_error(error, language)); }
                }
                _ => continue,
            }
            summary.errors.push(input_error_message(error, language, json));
        }
        let invalid_inputs = errors.iter().filter(|error| error.kind == InputErrorKind::InvalidInput);
        for error in invalid_inputs.clone() {
            totals.input_error_count += 1;
            summary.errors.push(input_error_message(error, language, json));
        }
        let groups = crate::pipeline::group_archives(archives, path_key);
        totals.processed_count = groups.len();
        for group in &groups {
            let entries = group.as_slice();
            if !json {
                let depth = entries[0].depth;
                summary.depth = summary.depth.max(depth);
                summary.nested += usize::from(depth > 1);
            }
            let failure = entries
                .iter()
                .find_map(|entry| (!entry.partial).then_some(entry.failure.as_ref()).flatten());
            if failure.is_none() && !entries.iter().any(|entry| entry.partial) {
                totals.success_count += 1;
                continue;
            }
            let mut warning_index = None;
            if json {
                task.wrong_password_failure |= entries.iter().any(|entry| password_failure(entry));
                if let Some(detail) = failures::archive_report(entries, language) {
                    if detail.partial_warning() { warning_index = Some(task.failures.len()); }
                    task.failures.push(detail);
                }
            }
            if let Some(failure) = failure {
                let invalid = failure.kind == FailureKind::InvalidInput;
                totals.input_error_count += usize::from(invalid);
                totals.failed_count += usize::from(!invalid);
                let message = failures::carrier_message(entries, language);
                let path = &entries[0].path;
                let task = if invalid || entries.iter().any(|entry| entry.depth > 1) {
                    path.as_os_str()
                } else { path.file_name().unwrap_or(path.as_os_str()) };
                let text = format!("{} [{message}]", task.to_string_lossy());
                summary.errors.push(if json {
                    text
                } else {
                    let key = if invalid {
                        "report.input_error"
                    } else {
                        "report.failed"
                    };
                    language.translate(key, &[("task", &text)])
                });
            } else {
                totals.partial_success_count += 1;
                let complete = entries
                    .iter()
                    .map(|entry| {
                        if entry.partial {
                            entry.recovered_complete_files
                        } else {
                            entry.files
                        }
                    })
                    .sum::<u64>();
                let path = &entries[0].path;
                if json {
                    totals.recovered_outputs.push(RecoveredOutput {
                        archive: path,
                        out_dir: crate::pipeline::common_ancestor(entries.iter().filter_map(|entry| entry.output.as_deref()))
                            .unwrap_or_default(),
                        complete_files: complete,
                        warning_index,
                    });
                } else {
                    summary.partials.push((path, complete, failures::has_recovery_warning(entries)));
                }
            }
        }
        if json {
            task.failures.extend(invalid_inputs.map(|error| failures::Report::input_error(error, language)));
        } else if totals.scan_error_count != 0 {
            summary.errors.push(language.text("report.scan_incomplete").into());
        }
        summary
    }
}

fn input_error_message(error: &InputError, language: Language, json: bool) -> String {
    let text = if error.kind == InputErrorKind::InvalidInput {
        failures::invalid_input_message(error, language)
    } else if let Some(operation) = &error.scan_operation {
        language.translate(
            &format!("filesystem_scan.{operation}"),
            &[
                ("path", &error.path.to_string_lossy()),
                ("error", &error.message),
            ],
        )
    } else if error.path.as_os_str().is_empty() {
        error.message.clone()
    } else {
        format!("{}: {}", error.path.display(), error.message)
    };
    match (json, &error.kind) {
        (false, InputErrorKind::FilesystemScan) => {
            language.translate("report.scan_error", &[("task", &text)])
        }
        (false, InputErrorKind::EmbeddedDiscovery) => {
            language.translate("report.failed", &[("task", &text)])
        }
        (false, InputErrorKind::InvalidInput) => {
            language.translate("report.input_error", &[("task", &text)])
        }
        _ => text,
    }
}

struct Progress {
    session: Arc<dyn Session>,
    watch: Arc<watch::Watch>,
    cancel: Cancellation,
    language: Language,
    display: Mutex<Display>,
    reporting: reporting::Reports,
    prompt: bool,
    visible: bool,
    verbose: bool,
}

// Preserve finally-style async teardown even when a worker future unwinds.
pub(super) async fn settle_unwind<T>(future: impl std::future::Future<Output = T>) -> std::thread::Result<T> {
    let mut future = Box::pin(future);
    std::future::poll_fn(|cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
            std::future::Future::poll(future.as_mut(), cx))) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(value)) => std::task::Poll::Ready(Ok(value)),
            Err(panic) => std::task::Poll::Ready(Err(panic)),
        }
    }).await
}

#[derive(Default)]
struct Display {
    panel: Option<live::Panel>,
    prompting: bool,
    deferred_scopes: Vec<(TaskId, bool)>,
    output_location: crate::pipeline::CommonAncestor,
}

impl Progress {
    fn clear_panel(&self) -> io::Result<()> {
        let mut display = self.display.lock().unwrap();
        if let Some(mut panel) = display.panel.take() {
            // The launcher can already have printed its interrupt message.
            // In that case the old cursor position no longer belongs to us.
            if !self.cancel.cancelled() {
                panel.clear(self.session.as_ref())?;
            }
        }
        Ok(())
    }

    fn flush_events(&self) {
        let mut display = self.display.lock().unwrap();
        self.apply_events(&mut display, true);
    }

    fn apply_events(&self, display: &mut Display, render: bool) {
        let events = self.reporting.take_events();
        if events.len() == 0 { return; }
        // Keep one task-tree model for both final reports and live rendering.
        // Noninteractive sessions only update the model; no terminal frame is made.
        let panel = display.panel.get_or_insert_with(|| live::Panel::new(self.verbose));
        let interactive = self.session.interactive();
        let prompting = display.prompting || !interactive;
        panel.begin_batch();
        for event in events {
            if self.cancel.cancelled() { break; }
            if !interactive {
                if let Event::ResourceWait { id, path, state } = &event {
                    if state.disk && !panel.disk_waiting(*id, state.disk_episode) {
                        let (_, hint) = live::wait_status(
                            crate::pipeline::ResourceWait { memory: false, ..*state }, self.language,
                        );
                        let filename = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy();
                        let _ = line(self.session.as_ref(), Stream::Err, &format!("{filename}: {hint}"));
                    }
                }
            }
            panel.update(self.session.as_ref(), self.language, event, prompting);
        }
        panel.end_batch(self.session.as_ref(), self.language, render && !prompting && !self.cancel.cancelled());
    }

    fn finish_scope<'a>(&self, id: TaskId, archives: impl IntoIterator<Item = &'a ArchiveResult>) -> io::Result<()> {
        let mut display = self.display.lock().unwrap();
        if self.cancel.cancelled() {
            return Ok(());
        }
        // Do not render the completion events only to immediately clear them.
        self.apply_events(&mut display, false);
        let prompting = display.prompting;
        let Some(panel) = &mut display.panel else { return Ok(()); };
        let mut archives = archives.into_iter().peekable();
        if archives.peek().is_none() {
            panel.remove(id);
        } else {
            // A directory kept for manual recovery is still a failed input.
            // Only accepted root inputs authorize the summary output.
            let accepted = archives.take_while(|archive| archive.depth == 1)
                .any(|archive| archive.failure.is_none() || archive.partial);
            if prompting {
                display.deferred_scopes.push((id, accepted));
                return Ok(());
            }
            panel.clear(self.session.as_ref())?;
            self.write_scope(&mut display, id, accepted)?;
        }
        if !prompting {
            if let Some(panel) = &mut display.panel { panel.redraw(self.session.as_ref(), self.language, true); }
        }
        Ok(())
    }

    fn write_scope(&self, display: &mut Display, id: TaskId, accepted: bool) -> io::Result<()> {
        let Display { panel, output_location, .. } = display;
        let Some(panel) = panel else { return Ok(()); };
        let mut writer = BufWriter::new(SessionWriter(self.session.as_ref()));
        panel.write_scope(id, self.session.unicode(), self.language, &mut writer)?;
        writer.flush()?;
        if accepted {
            if let Some(output) = panel.take_scope_output(id) { output_location.include(&output); }
        }
        panel.remove(id);
        Ok(())
    }

    fn resume_panel(&self, display: &mut Display) {
        display.prompting = false;
        let deferred = std::mem::take(&mut display.deferred_scopes);
        for (id, accepted) in deferred {
            let _ = self.write_scope(display, id, accepted);
        }
        if let Some(panel) = display.panel.as_mut().filter(|_| !self.cancel.cancelled()) {
            panel.redraw(self.session.as_ref(), self.language, true);
        }
    }
}

impl Observer for Progress {
    fn worker_updates(&self) -> crate::pipeline::WorkerUpdates {
        use crate::pipeline::WorkerUpdates;
        if !self.visible {
            WorkerUpdates::None
        } else {
            WorkerUpdates::All
        }
    }

    fn notify(&self, event: Event) {
        if self.visible && (self.verbose || !matches!(event, Event::Extracting { .. })) && !self.cancel.cancelled() {
            self.reporting.notify(event);
        }
    }

    async fn scope_finished<'a>(
        &self,
        id: TaskId,
        archives: impl Iterator<Item = &'a ArchiveResult> + Send,
    ) -> io::Result<()> {
        if self.visible {
            crate::pipeline::Stage::Work.enter(&Cancellation::default()).await?;
            self.finish_scope(id, archives)?;
        }
        Ok(())
    }

    async fn allow_recursive_async(&self, depth: usize, pending: usize) -> bool {
        if !self.prompt {
            return true;
        }
        let prompt = self.language.translate(
            "recursion.prompt",
            &[
                ("count", &pending.to_string()),
                ("round", &depth.saturating_sub(1).to_string()),
            ],
        );
        if crate::pipeline::Stage::Work.enter(&self.cancel).await.is_err() { return false; }
        {
            let mut display = self.display.lock().unwrap();
            if let Some(panel) = &mut display.panel {
                let _ = panel.clear(self.session.as_ref());
            }
            display.prompting = true;
        }
        let confirmed = confirm_on(self.session.as_ref(), self.language, &prompt,
            if self.visible { Stream::Out } else { Stream::Err }).await.unwrap_or(false);
        let _ = crate::pipeline::Stage::Work.enter(&Cancellation::default()).await;
        self.resume_panel(&mut self.display.lock().unwrap());
        confirmed
    }

    async fn register_output(&self, _archive: &ArchiveResult, output: &Path, exclusive: bool) -> io::Result<()> {
        self.watch.register_external_output(output, exclusive).await
    }

    async fn before_flatten(&self, plan: crate::postprocess::Flatten<'_>,
        _: Option<crate::pipeline::cleanup::CleanupReceipt<'_>>) -> io::Result<()> {
        self.watch.prepare_external_flatten(plan).await
    }

    async fn after_flatten(&self, id: TaskId, plan: crate::postprocess::Flatten<'_>) -> io::Result<()> {
        if plan.phase == crate::postprocess::FlattenPhase::Published {
            self.watch.finish_external_flatten(plan.root).await?;
        }
        if self.visible {
            // Order relocation with registration and Finished.
            self.reporting.notify(Event::OutputsRelocated {
                id, root: plan.root.to_owned(), old: plan.leaf.to_owned(), new: plan.payload().to_owned(),
            });
        }
        Ok(())
    }

    fn outputs_finished(&self, keys: impl FnOnce() -> Vec<Arc<str>>) -> io::Result<()> {
        self.watch.finish_external_outputs(keys())
    }
}

fn tree_edge(unicode: bool, last: bool) -> (&'static str, &'static str) {
    match (unicode, last) {
        (true, true) => ("└─ ", "   "),
        (true, false) => ("├─ ", "│  "),
        (false, true) => ("\\---", "    "),
        (false, false) => ("+---", "|   "),
    }
}

fn single_line(value: &str) -> Cow<'_, str> {
    if value.contains(['\r', '\n']) { value.replace(['\r', '\n'], " ").into() }
    else { value.into() }
}

fn task_status_key(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Skipped => "report.status.skipped",
        TaskStatus::Complete => "report.status.complete",
        TaskStatus::Partial => "report.status.partial",
        TaskStatus::Failed => "report.status.error",
    }
}

fn task_detail<'a>(
    status: TaskStatus, failure: Option<&'a crate::pipeline::Failure>,
    segment: bool, verbose: bool, language: Language,
) -> Option<Cow<'a, str>> {
    let failure = failure?;
    let discovery = match failure.context.as_deref() {
        Some(crate::pipeline::FailureContext::Discovery { discovery, path, .. }) => Some((*discovery, path.as_path())),
        _ => None,
    };
    if status != TaskStatus::Failed && !verbose { return None; }
    if segment && discovery.is_none() && failure.kind != crate::pipeline::FailureKind::FilesystemError && failure.is_password_retry() {
        return None;
    }
    let detail = failure_message(failure, language);
    Some(match discovery {
        Some((crate::pipeline::DiscoverySource::Embedded, path)) => format!("{}: {detail}", path.display()).into(),
        _ => detail,
    })
}

fn command_error(
    command: &'static str,
    code: i32,
    key: &str,
    error: io::Error,
    language: Language,
) -> (i32, CommandResult) {
    let mut result = CommandResult::new(command);
    result.errors.push(language.translate(key, &[("error", &error.to_string())]));
    (code, result)
}

fn archive_request_error(
    error: io::Error,
    inputs: Arc<[PathBuf]>,
    options: &Options,
    language: Language,
) -> io::Result<(i32, CommandResult)> {
    let command = options.command;
    if error.get_ref().is_some_and(|inner| inner.is::<crate::pipeline::StartupError>()) {
        return Ok(command_error(command, 1, "cli.persistent_request_failed", error, language));
    }
    let Some(conflict) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<crate::pipeline::BusyConflict>())
    else {
        return Err(error);
    };
    let (status, key) = if conflict.origin == crate::pipeline::Origin::Watch {
        ("watch_busy", "cli.watch_busy")
    } else {
        ("busy", "cli.archive_busy")
    };
    let mut result = CommandResult::new(command);
    if options.json {
        result.inputs = Inputs::Paths { paths: inputs };
        result.summary = Summary::Busy { status, conflicts: conflict.paths.clone() };
    }
    result.errors.push(language.text(key).into());
    Ok((1, result))
}

async fn archives(
    host: &Host,
    cwd: &Path,
    options: &mut Options,
    owned_session: Arc<dyn Session>,
    language: Language,
    cancel: &Cancellation,
    mut settings: Arc<Config>,
) -> io::Result<(i32, CommandResult)> {
    let session = owned_session.as_ref();
    let inputs = take_targets(cwd, options)?;
    let engine = match host.engine(cwd) {
        Ok(engine) => engine,
        Err(error) => return Ok(command_error(options.command, 1, "cli.persistent_request_failed", error, language)),
    };
    let reservation = match engine.reserve_foreground_async(&inputs, cancel).await {
        Ok(reservation) => Arc::new(reservation),
        Err(error) => return archive_request_error(error, inputs, options, language),
    };
    let foreground = windows::Foreground::enter_async(&engine, &host.watch, settings.runtime.process_mode).await;
    let execution = async {
    if let Some(depth) = options.depth {
        Arc::make_mut(&mut settings).recursive_extract = depth;
    }
    if let Some(cleanup) = options.cleanup {
        Arc::make_mut(&mut settings).post_extract.archive_cleanup_mode = cleanup;
    }
    if let Some(flatten) = options.flatten {
        Arc::make_mut(&mut settings).post_extract.flatten_single_directory = flatten;
    }
    let output = options.output.take().map(|value| resolve(cwd, &value)).transpose()?;
    let scan = options.command == "scan";
    let mut user = match cli_passwords(cwd, options, session, language).await {
        Ok(passwords) => passwords,
        Err(error) if is_cancellation(&error) => return Err(error),
        Err(error) => {
            let (code, mut result) = command_error(options.command, 2, "cli.operation_failed", error, language);
            if options.json {
                result.inputs = Inputs::Paths { paths: inputs };
            }
            return Ok((code, result));
        }
    };
    crate::pipeline::Stage::Work.enter(cancel).await?;
    let (store, mut builtin) = host.password_source(cwd)?;
    let clipboard = cli_clipboard(&settings);
    if cancel.cancelled() {
        return interrupted(options, session, language, Some(inputs), Vec::new());
    }
    let common_root = (!scan && (output.is_some() || options.verbose || options.json))
        .then(|| crate::pipeline::common_output_base(&inputs).unwrap_or_else(|| cwd.to_owned()));
    if !options.json {
        if !scan {
            let message = if inputs.len() == 1 {
                language.translate(
                    "cli.extract.single_target",
                    &[("path", &inputs[0].to_string_lossy())],
                )
            } else {
                language.translate(
                    "cli.extract.target_paths",
                    &[("count", &inputs.len().to_string())],
                )
            };
            line(session, Stream::Out, &message)?;
            if let Some(common_root) = common_root.as_ref().filter(|_| options.verbose) {
                if inputs.len() > 1 {
                    for path in inputs.iter() {
                        let detail = language.translate(
                            "cli.detail_item_path",
                            &[("path", &path.to_string_lossy())],
                        );
                        line(session, Stream::Out, &detail)?;
                    }
                }
                let detail = language.translate(
                    "cli.extract.common_root",
                    &[("root", &common_root.to_string_lossy())],
                );
                line(session, Stream::Out, &detail)?;
            }
        }
        if session.interactive() {
            line(session, Stream::Out, language.text("interrupt.hint"))?;
        }
    }
    let max_depth = depth(settings.recursive_extract);
    let mut candidate_paths = Arc::clone(&inputs);
    let mut failed_archives = HashSet::new();
    let mut had_input_error = false;
    let mut checkpoints = Vec::new();
    let mut generated_sources = Vec::new();
    loop {
        let began = Instant::now();
        let progress = Arc::new(Progress {
            session: Arc::clone(&owned_session),
            watch: Arc::clone(&host.watch),
            cancel: cancel.clone(),
            language,
            display: Mutex::default(),
            reporting: reporting::Reports::default(),
            prompt: settings.recursive_extract == Recursion::Prompt,
            visible: !options.json && !scan,
            verbose: options.verbose,
        });
        let mut request = Request::with_config(
            std::mem::take(&mut candidate_paths),
            if scan { Mode::Scan } else { Mode::Extract },
            Arc::clone(&settings),
            CandidateSet::from_sources(&user, &clipboard, Arc::clone(&builtin), None),
            cancel.clone(),
        );
        request.output_root = output.clone();
        request.output_base = common_root.clone();
        request.max_depth = max_depth;
        request.recursive = options.recursive;
        request.deep = options.deep;
        if !scan {
            request.password_store = Some(Arc::clone(&store));
        }
        request.checkpoints = std::mem::take(&mut checkpoints);
        request.generated_sources = std::mem::take(&mut generated_sources);
        let report_close = progress.visible.then(|| reporting::CloseOnDrop(&progress.reporting));
        let reporting = if progress.visible {
            let progress = Arc::clone(&progress);
            Some(engine.spawn_control(crate::pipeline::Origin::Foreground, &Cancellation::default(), async move {
                progress.reporting.serve_async(|| progress.flush_events()).await;
            })?)
        } else { None };
        let current = settle_unwind(engine.run_reserved_async(request, Arc::clone(&progress), Arc::clone(&reservation))).await;
        drop(report_close);
        if let Some(reporting) = reporting { reporting.wait().await; }
        let current = match current {
            Ok(current) => current,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        crate::pipeline::Stage::Work.enter(&Cancellation::default()).await?;
        let cleared = progress.clear_panel();
        let current = match current {
            Ok(outcome) => outcome,
            Err(error) => return archive_request_error(error, inputs, options, language),
        };
        cleared?;
        if cancel.cancelled() {
            let errors = current
                .cleanup_results
                .into_iter()
                .filter(|receipt| receipt.mode == "rollback")
                .map(|receipt| format!("{}: {}", receipt.path.display(), receipt.message))
                .collect();
            return interrupted(options, session, language, Some(inputs), errors);
        }
        if scan {
            return report_scan(current, inputs, options, session, language);
        }
        if options.json {
            let mut result = CommandResult::new(options.command);
            let mut cleanup = ReceiptOrder::new();
            for receipt in current.cleanup_results {
                cleanup.insert(path_key(&receipt.path), receipt);
            }
            result.inputs = Inputs::Extract(Box::new(json::ExtractInputs {
                paths: inputs, common_root, verbose: options.verbose, deep_detect: options.deep,
                config_overrides: json::Overrides {
                    recursive_extract: options.depth,
                    archive_cleanup_mode: options.cleanup.map(CleanupMode::option),
                    flatten_single_directory: options.flatten, output_dir: output,
                },
            }));
            let failed = !current.errors.is_empty()
                || current.archives.iter().any(|entry| !entry.partial && entry.failure.is_some());
            result.items = Items::Extract(Box::new(json::Extract {
                archives: current.archives, errors: current.errors, language, cleanup_results: cleanup.values,
                passwords: PasswordSources::new(user, clipboard, store.observed_snapshot()),
            }));
            return Ok((i32::from(failed), result));
        }
        let output_location = std::mem::take(&mut progress.display.lock().unwrap().output_location);
        report_extract_round(&current, output_location, began.elapsed().as_secs(), session, language)?;
        checkpoints = current.checkpoints;
        generated_sources = current.generated_sources;
        // Retry inputs are physical paths. Replace every segment for a path
        // together even when a formerly nested carrier is now a root.
        candidate_paths = record_archive_failures(&mut failed_archives, &current.archives);
        had_input_error |= !current.errors.is_empty();
        drop(current.archives);
        drop(current.errors);
        drop(current.cleanup_results);
        drop(progress);
        if candidate_paths.is_empty() {
            break;
        }
        trim_password_retry_recovery(&candidate_paths, &mut checkpoints, &mut generated_sources);
        let retry = confirm(
            session,
            language,
            language.text("cli.password_retry_prompt"),
        ).await?;
        if cancel.cancelled() {
            return interrupted(options, session, language, Some(inputs), Vec::new());
        }
        if !retry {
            break;
        }
        let additional = prompt_passwords(session, language).await?;
        if cancel.cancelled() {
            return interrupted(options, session, language, Some(inputs), Vec::new());
        }
        if additional.is_empty() {
            line(
                session,
                Stream::Out,
                language.text("cli.extract.retry_no_passwords"),
            )?;
            break;
        }
        user.extend(additional);
        crate::password::lists::dedupe(&mut user);
        builtin = store.observed_snapshot();
    }
    // Each round has already written its report. Only the latest status per
    // carrier and any request-level input failures affect the final exit code.
    let failed = had_input_error || !failed_archives.is_empty();
    Ok((i32::from(failed), CommandResult::new(options.command)))
    };
    let result = settle_unwind(execution).await;
    foreground.finish_async().await;
    match result { Ok(result) => result, Err(panic) => std::panic::resume_unwind(panic) }
}

fn report_extract_round(
    current: &Outcome, output_location: crate::pipeline::CommonAncestor, elapsed: u64,
    session: &dyn Session, language: Language,
) -> io::Result<()> {
    let counts = ArchiveSummary::collect(&current.archives, &current.errors, language, false);
    let totals = &counts.totals;
    line(session, Stream::Out, &format!("\n{}", "-".repeat(54)))?;
    let seconds = (elapsed % 60).to_string();
    let duration = if elapsed >= 60 {
        language.translate(
            "duration.minutes_seconds",
            &[
                ("minutes", &(elapsed / 60).to_string()),
                ("seconds", &seconds),
            ],
        )
    } else {
        language.translate("duration.seconds", &[("seconds", &seconds)])
    };
    line(
        session,
        Stream::Out,
        &language.translate("report.time", &[("duration", &duration)]),
    )?;
    line(
        session,
        Stream::Out,
        &language.translate(
            "report.counts",
            &[
                ("complete", &totals.success_count.to_string()),
                ("partial", &totals.partial_success_count.to_string()),
                ("failed", &totals.failed_count.to_string()),
                ("scan_errors", &totals.scan_error_count.to_string()),
                ("input_errors", &totals.input_error_count.to_string()),
            ],
        ),
    )?;
    if counts.nested != 0 {
        line(
            session,
            Stream::Out,
            &language.translate(
                "report.recursion",
                &[
                    ("levels", &counts.depth.to_string()),
                    ("count", &counts.nested.to_string()),
                ],
            ),
        )?;
    }
    use crate::pipeline::CommonAncestor;
    if !matches!(output_location, CommonAncestor::Empty) {
        let display = match &output_location {
            CommonAncestor::Shared(path) => path.to_string_lossy(),
            _ => Cow::Borrowed(language.text("report.multiple_locations")),
        };
        line(
            session,
            Stream::Out,
            &language.translate("report.output", &[("output", &display)]),
        )?;
    }
    for (path, complete, warning) in counts.partials {
        let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy();
        line(session, Stream::Out, &language.translate("report.partial",
            &[("archive", &name), ("complete_files", &complete.to_string())]))?;
        if warning {
            line(session, Stream::Out, &language.translate("report.partial_warning",
                &[("warning", language.text("failure.possible_missing_volume"))]))?;
        }
    }
    for error in &counts.errors { line(session, Stream::Err, error)?; }
    if totals.partial_success_count > 0 && counts.errors.is_empty() {
        line(
            session,
            Stream::Out,
            language.text("report.partial_complete"),
        )?;
    }
    let cleanup_failures = current.cleanup_results.len();
    if cleanup_failures > 0 {
        let message = language.translate(
            "cleanup.incomplete",
            &[("count", &cleanup_failures.to_string())],
        );
        line(
            session,
            Stream::Err,
            &language.translate("report.postprocess_warning", &[("message", &message)]),
        )?;
        for receipt in &current.cleanup_results {
            line(session, Stream::Err, &format!("  {}: {}", receipt.path.display(), receipt.message))?;
        }
    }
    line(session, Stream::Out, &"-".repeat(54))?;
    Ok(())
}

fn report_scan(
    outcome: Outcome,
    inputs: Arc<[PathBuf]>,
    options: &Options,
    session: &dyn Session,
    language: Language,
) -> io::Result<(i32, CommandResult)> {
    let scan_errors = outcome
        .errors
        .iter()
        .filter(|error| error.kind == InputErrorKind::FilesystemScan)
        .count();
    let input_errors = outcome
        .errors
        .iter()
        .filter(|error| error.kind == InputErrorKind::InvalidInput)
        .count();
    let mut result = CommandResult::new("scan");
    let mut failed = 0;
    let mut archive_input_errors = 0;
    let scan_failures = outcome.errors.iter().filter(|error| matches!(error.kind,
        InputErrorKind::FilesystemScan | InputErrorKind::EmbeddedDiscovery));
    for error in scan_failures {
        failed += usize::from(error.kind == InputErrorKind::EmbeddedDiscovery);
        let message = input_error_message(error, language, true);
        result.errors.push(if options.json { message } else {
            language.translate("report.scan_error", &[("task", &message)])
        });
    }
    if !options.json && scan_errors != 0 {
        result.errors.push(language.text("report.scan_incomplete").into());
    }
    result.errors.extend(outcome.errors.iter()
        .filter(|error| error.kind == InputErrorKind::InvalidInput)
        .map(|error| {
            let message = failures::invalid_input_message(error, language);
            if options.json { message } else { format!("{}: {message}", error.path.display()) }
        }));
    for task in &outcome.scan_failures {
        let entries = &outcome.archives[task.archives.clone()];
        let failure = task.preflight.as_deref()
            .or_else(|| entries.iter().find_map(|entry| entry.failure.as_ref()))
            .expect("failed scan task");
        let invalid = failure.kind == FailureKind::InvalidInput;
        failed += usize::from(!invalid);
        archive_input_errors += usize::from(invalid);
        if options.json {
            let message = if task.preflight.is_some() {
                failure_message(failure, language)
            } else {
                failures::scan_message(entries.iter(), language)
            };
            result.errors.push(format!("{} [{message}]", task.path.display()));
        } else if entries.is_empty() {
            result.errors.push(format!("{}: {}", task.path.display(), failure_message(failure, language)));
        }
    }
    let mut rows: Vec<_> = outcome.archives.iter().enumerate()
        .map(|(index, entry)| (path_key(&entry.path), index))
        .collect();
    rows.sort_unstable_by(|(ka, a), (kb, b)| {
        ka.cmp(kb).then_with(|| {
            let a = &outcome.archives[*a];
            let b = &outcome.archives[*b];
            a.offset.cmp(&b.offset).then_with(|| a.format.cmp(&b.format))
        })
    });
    let code = i32::from(!outcome.scan_failures.is_empty() || !result.errors.is_empty());
    if options.json {
        result.inputs = Inputs::Scan { paths: inputs, deep_detect: options.deep };
        result.summary = Summary::Scan {
            archive_count: rows.len(), failed_count: failed,
            scan_error_count: scan_errors, input_error_count: input_errors + archive_input_errors,
        };
        result.items = Items::Scan(Box::new(json::ScanReport {
            archives: outcome.archives, rows, language, verbose: options.verbose,
        }));
        return Ok((code, result));
    }
    let plain = crate::pipeline::ScanLayout::default();
    let mut start = 0;
    while start < rows.len() {
        let key = &rows[start].0;
        let end = start
            + rows[start..]
                .iter()
                .take_while(|(path, _)| path == key)
                .count();
        let group = &rows[start..end];
        line(session, Stream::Out, &outcome.archives[group[0].1].path.to_string_lossy())?;
        for (index, &(_, row)) in group.iter().enumerate() {
            let entry = &outcome.archives[row];
            let layout = entry.scan_layout.as_deref().unwrap_or(&plain);
            let embedded = layout.range;
            let show_password = entry.encrypted == Some(true)
                || entry.password.is_some()
                || password_failure(entry);
            let plan = entry.volume_attempts.as_deref();
            let (show_parts, completeness) = layout.volumes(entry);
            let multiple = group.len() > 1;
            let last = index + 1 == group.len();
            let (edge, continuation) = if multiple {
                tree_edge(session.unicode(), last)
            } else {
                ("", "")
            };
            let prefix = format!("{continuation}  ");
            let prefix = prefix.as_str();
            if multiple {
                let text = language
                    .translate("cli.scan.segment", &[("index", &(index + 1).to_string())]);
                let range = if embedded {
                    format!(": [{}, {})", entry.offset, end_offset(entry))
                } else {
                    String::new()
                };
                line(session, Stream::Out, &format!("{edge}{text}{range}"))?;
            } else if embedded {
                let text = language.translate(
                    "cli.scan.range",
                    &[
                        ("start", &entry.offset.to_string()),
                        ("end", &end_offset(entry)),
                    ],
                );
                line(session, Stream::Out, &format!("{prefix}{text}"))?;
            }
            if let Some(failure) = &entry.failure {
                if !(failure.kind == FailureKind::WrongPassword && entry.password.is_none())
                    && !(failure.kind == FailureKind::MissingVolume
                        && entry.volume_completeness == Some(crate::io::archive_state::VolumeCompleteness::Missing))
                {
                    let error = language.translate("cli.scan.error", &[
                        ("error", &failure_message(failure, language)),
                    ]);
                    let text = if embedded {
                        format!("{}: [{}, {}): {error}",
                            entry.path.display(), entry.offset, end_offset(entry))
                    } else {
                        format!("{}: {error}", entry.path.display())
                    };
                    line(session, Stream::Err, &text)?;
                }
            }
            if !entry.format.is_empty() {
                let format = language.translate("cli.scan.format", &[("format", &entry.format)]);
                line(session, Stream::Out, &format!("{prefix}{format}"))?;
            }
            if !layout.views.is_empty() {
                let views = layout.views.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
                let text = language.translate("cli.scan.views", &[("views", &views)]);
                line(session, Stream::Out, &format!("{prefix}{text}"))?;
            }
            if let Some(plan) = plan {
                report_volume_plan(plan, prefix, language, session)?;
            } else if show_parts {
                let parts = entry
                    .source_paths
                    .iter()
                    .map(|path| {
                        path.file_name()
                            .unwrap_or(path.as_os_str())
                            .to_string_lossy()
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                let text = language.translate("cli.scan.parts", &[("parts", &parts)]);
                line(session, Stream::Out, &format!("{prefix}{text}"))?;
            }
            if let Some(completeness) = completeness {
                let key = format!("cli.scan.volumes.{completeness}");
                let state = language.text(&key);
                let text = language.translate("cli.scan.volumes", &[("state", state)]);
                line(session, Stream::Out, &format!("{prefix}{text}"))?;
            }
            if show_password {
                let value = entry
                    .password
                    .as_deref()
                    .map(|password| if password.is_empty() { "''" } else { password })
                    .unwrap_or(language.text("cli.scan.password_unknown"));
                let text = language.translate("cli.scan.password", &[("password", value)]);
                line(session, Stream::Out, &format!("{prefix}{text}"))?;
            }
            if options.verbose {
                let source = match entry.discovery_source {
                    crate::pipeline::DiscoverySource::Relations => "relations",
                    crate::pipeline::DiscoverySource::Detection => "detection",
                    crate::pipeline::DiscoverySource::Embedded => "embedded",
                };
                let text = language.translate("cli.scan.source", &[("source", source)]);
                line(session, Stream::Out, &format!("{prefix}{text}"))?;
            }
        }
        start = end;
    }
    Ok((code, result))
}

fn report_volume_plan(
    plan: &crate::io::archive_state::VolumeAttemptPlan,
    prefix: &str,
    language: Language,
    session: &dyn Session,
) -> io::Result<()> {
    let mut positions = BTreeMap::<u32, (BTreeSet<usize>, usize)>::new();
    let mut minimum = usize::MAX;
    let mut maximum = 0;
    for layout in &plan.layouts {
        let Some(tail) = layout.slots.last() else {
            continue;
        };
        let count = if layout.minimum_slots == 0 {
            layout.slots.len()
        } else {
            layout.minimum_slots
        };
        minimum = minimum.min(count);
        maximum = maximum.max(layout.slots.len());
        for (index, slot) in layout.slots.iter().enumerate() {
            let (domains, required) = positions.entry(slot.number).or_default();
            domains.insert(slot.domain);
            *required += usize::from(index < count);
            if index + 1 >= count {
                domains.insert(tail.domain);
            }
        }
    }
    let mut groups = BTreeMap::<(BTreeSet<usize>, bool), Vec<u32>>::new();
    for (position, (domains, required)) in positions {
        let optional = required < plan.layouts.len();
        groups
            .entry((domains, optional))
            .or_default()
            .push(position);
    }
    let mut groups = groups.into_iter().collect::<Vec<_>>();
    groups.sort_unstable_by_key(|(_, positions)| positions[0]);
    for ((domains, optional), positions) in groups {
        let choices: BTreeSet<_> = domains
            .into_iter()
            .flat_map(|domain| plan.domains[domain].choices.iter().copied())
            .collect();
        if choices.len() <= 1 && !optional {
            continue;
        }
        let names = choices
            .into_iter()
            .map(|source| {
                let source = &plan.sources[source];
                let path = Path::new(&source.path);
                let mut name = path
                    .file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy()
                    .into_owned();
                if source.start != 0 || source.end.is_some() {
                    let end = source
                        .end
                        .map_or_else(|| "?".to_owned(), |end| end.to_string());
                    name.push_str(&format!("[{}, {end})", source.start));
                }
                name
            })
            .collect::<Vec<_>>()
            .join(", ");
        let positions = positions
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let key = if optional {
            "cli.scan.optional_volume_candidates"
        } else {
            "cli.scan.volume_candidates"
        };
        let text = language.translate(key, &[("positions", &positions), ("candidates", &names)]);
        line(session, Stream::Out, &format!("{prefix}{text}"))?;
    }
    if minimum < maximum {
        let text = language.translate(
            "cli.scan.volume_count",
            &[
                ("minimum", &minimum.to_string()),
                ("maximum", &maximum.to_string()),
            ],
        );
        line(session, Stream::Out, &format!("{prefix}{text}"))?;
    }
    Ok(())
}

fn end_offset(entry: &ArchiveResult) -> String {
    entry
        .end_offset
        .map_or_else(|| "?".to_owned(), |end| end.to_string())
}

#[derive(Serialize)]
struct PasswordItem<'a> {
    user_passwords: &'a [Arc<str>],
    recent_passwords: &'a [Arc<str>],
    clipboard_passwords: &'a [Arc<str>],
    builtin_passwords: PasswordList<'a>,
    combined_passwords: CombinedPasswords<'a>,
}

#[derive(Clone, Copy)]
struct CombinedPasswords<'a> {
    prefix: &'a [Arc<str>],
    builtin: PasswordList<'a>,
    overlaps: &'a [usize],
}

impl<'a> CombinedPasswords<'a> {
    fn len(self) -> usize {
        self.prefix.len() + self.builtin.len() - self.overlaps.len()
    }

    fn iter(self) -> impl Iterator<Item = &'a Arc<str>> {
        let mut overlaps = self.overlaps.iter().copied().peekable();
        self.prefix.iter().chain(self.builtin.iter().enumerate()
            .filter_map(move |(index, value)| overlaps.next_if_eq(&index).is_none().then_some(value)))
    }
}

impl Serialize for CombinedPasswords<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.prefix.is_empty() {
            return self.builtin.serialize(serializer);
        }
        serializer.collect_seq(self.iter())
    }
}

struct PasswordSources {
    user: Vec<Arc<str>>,
    clipboard: Vec<Arc<str>>,
    builtin: Arc<passwords::PasswordSnapshot>,
    prefix: Vec<Arc<str>>,
    overlaps: Vec<usize>,
}

impl PasswordSources {
    fn new(
        user: Vec<Arc<str>>, clipboard: Vec<Arc<str>>,
        builtin: Arc<passwords::PasswordSnapshot>,
    ) -> Self {
        let mut seen = HashSet::with_capacity(user.len() + clipboard.len());
        let prefix = user.iter().chain(&clipboard)
            .filter(|&value| seen.insert(value.as_ref())).cloned().collect();
        // Stored global passwords are already unique. Remember only the
        // positions hidden by the explicit prefix and borrow all other values.
        let mut overlaps = Vec::new();
        if !seen.is_empty() {
            for (index, value) in builtin.global().iter().enumerate() {
                if seen.remove(value.as_ref()) {
                    overlaps.push(index);
                    if seen.is_empty() { break; }
                }
            }
        }
        Self { user, clipboard, builtin, prefix, overlaps }
    }

    fn item(&self) -> PasswordItem<'_> {
        PasswordItem {
            user_passwords: &self.user,
            recent_passwords: self.builtin.recent_success(),
            clipboard_passwords: &self.clipboard,
            builtin_passwords: self.builtin.global(),
            combined_passwords: CombinedPasswords {
                prefix: &self.prefix, builtin: self.builtin.global(), overlaps: &self.overlaps,
            },
        }
    }
}

// The command displays Python-style list values, as main does. Escape only
// their textual representation; the candidates themselves remain unchanged.
fn password_repr(value: &str) -> String {
    let mut text = String::with_capacity(value.len() + 2);
    append_password_repr(&mut text, value);
    text
}

fn append_password_repr(text: &mut String, value: &str) {
    let quote = if value.contains('\'') && !value.contains('"') { '"' } else { '\'' };
    text.push(quote);
    for ch in value.chars() {
        match ch {
            '\\' => text.push_str("\\\\"),
            '\t' => text.push_str("\\t"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            c if c == quote => { text.push('\\'); text.push(c); }
            c if password_non_printable(c) => {
                use std::fmt::Write;
                let code = c as u32;
                if code <= 0xff { let _ = write!(text, "\\x{code:02x}"); }
                else if code <= 0xffff { let _ = write!(text, "\\u{code:04x}"); }
                else { let _ = write!(text, "\\U{code:08x}"); }
            }
            c => text.push(c),
        }
    }
    text.push(quote);
}

fn password_non_printable(value: char) -> bool {
    if value.is_ascii() {
        return value.is_ascii_control();
    }
    use regex_syntax::hir::{Class, ClassUnicode, HirKind};
    static NON_PRINTABLE: OnceLock<ClassUnicode> = OnceLock::new();
    let ranges = NON_PRINTABLE.get_or_init(|| {
        let hir = regex_syntax::Parser::new().parse(r"[\p{C}\p{Z}]").unwrap();
        let HirKind::Class(Class::Unicode(class)) = hir.into_kind() else { unreachable!() };
        class
    }).ranges();
    let index = ranges.partition_point(|range| range.end() < value);
    ranges.get(index).is_some_and(|range| range.start() <= value)
}

fn password_list_repr<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let mut text = String::from("[");
    for (index, value) in values.into_iter().enumerate() {
        if index != 0 { text.push_str(", "); }
        append_password_repr(&mut text, value);
    }
    text.push(']');
    text
}

fn edit_file(command: &'static str, path: PathBuf) -> io::Result<(i32, CommandResult)> {
    let path = std::path::absolute(path)?;
    windows::open_editor(&path)?;
    let mut result = CommandResult::new(command);
    result.inputs = Inputs::Action { action: "edit" };
    result.summary = Summary::Edit { path, opened: true };
    Ok((0, result))
}

fn append_password(
    cwd: &Path, value: &str, scopes: &[String], language: Language,
) -> io::Result<(i32, CommandResult)> {
    let scopes = scopes.iter().map(|scope| {
        if scope.is_empty() {
            return Err(invalid(language.text("cli.password.empty_scope")));
        }
        resolve(cwd, scope)
    }).collect::<io::Result<Vec<_>>>()?;
    let store = passwords::BuiltinStore::shared(cwd)?;
    let added = store.append_password(value, &scopes)?;
    let mut result = CommandResult::new("password");
    result.inputs = Inputs::Action { action: "add" };
    result.summary = Summary::Saved { added };
    result.logs.push(language.text(if added { "cli.password.added" } else { "cli.password.already_saved" }).into());
    Ok((0, result))
}

async fn show_passwords(
    host: &Host,
    cwd: &Path,
    options: &mut Options,
    session: &dyn Session,
    language: Language,
    settings: Arc<Config>,
) -> io::Result<(i32, CommandResult)> {
    let user = cli_passwords(cwd, options, session, language).await?;
    crate::pipeline::Stage::Work.enter(&Cancellation::default()).await?;
    let clipboard = cli_clipboard(&settings);
    let (_, snapshot) = host.password_source(cwd)?;
    let sources = PasswordSources::new(user, clipboard, snapshot);
    let item = sources.item();
    let mut result = CommandResult::new("password");
    if options.json {
        result.inputs = Inputs::Action { action: "show" };
        result.summary = Summary::Passwords {
            user_password_count: item.user_passwords.len(), recent_password_count: item.recent_passwords.len(),
            clipboard_password_count: item.clipboard_passwords.len(), builtin_password_count: item.builtin_passwords.len(),
            combined_password_count: item.combined_passwords.len(),
        };
        result.items = Items::Passwords(Box::new(sources));
        return Ok((0, result));
    }
    line(session, Stream::Out, language.text("cli.passwords.summary"))?;
    let show = |key, value: String| {
        line(session, Stream::Out, &language.translate(key, &[("value", &value)]))
    };
    for (key, values) in [
        ("cli.passwords.user_input", item.user_passwords),
        ("cli.passwords.recent", item.recent_passwords),
        ("cli.passwords.clipboard", item.clipboard_passwords),
    ] {
        show(key, password_list_repr(values.iter().map(Arc::as_ref)))?;
    }
    show("cli.passwords.builtin", password_list_repr(item.builtin_passwords.iter().map(Arc::as_ref)))?;
    show("cli.passwords.final_order", password_list_repr(item.combined_passwords.iter().map(Arc::as_ref)))?;
    Ok((0, result))
}

async fn validate_scan_rule(session: &dyn Session) -> io::Result<(i32, CommandResult)> {
    let mut input = String::new();
    while let Some(line) = session.aread_line("").await? {
        input.push_str(&line);
        if session.input_is_terminal() { break; }
    }
    crate::pipeline::Stage::Work.enter(&Cancellation::default()).await?;
    let mut rule: serde_json::Value = serde_json::from_str(&input)?;
    if let Some(object) = rule.as_object_mut() {
        object.insert("name".into(), "blacklist".into());
    }
    config::PathRule::parse(&rule)?.compile()?;
    let mut result = CommandResult::new("config");
    result.inputs = Inputs::Action { action: "validate" };
    result.summary = Summary::Rule { valid: true };
    Ok((0, result))
}

fn show_config(
    settings: io::Result<config::Inspection>,
    options: &Options,
    session: &dyn Session,
    language: Language,
) -> io::Result<(i32, CommandResult)> {
    let settings = settings?;
    let mut result = CommandResult::new("config");
    if options.action == "show" {
        let payload = settings.raw.expect("show reads raw config");
        if !options.json {
            write_json(session, &payload)?;
            return Ok((0, result));
        }
        result.items = Items::Config(payload);
    } else {
        let errors = settings.config().validate_scan_filters();
        result.errors.extend(errors.iter().map(|error| language.translate(
            "cli.config.validation_error", &[("error", error.as_str())],
        )));
        if options.json {
            result.items = Items::Validation(errors);
        } else if errors.is_empty() {
            line(session, Stream::Out, language.text("cli.config.valid_config"))?;
        }
    }
    let invalid = !result.errors.is_empty();
    if options.json {
        result.inputs = Inputs::Action { action: options.action };
        result.summary = Summary::Config { config_path: settings.path };
    }
    Ok((if invalid { 2 } else { 0 }, result))
}

fn show_version(session: &dyn Session) -> io::Result<(i32, CommandResult)> {
    let path = std::env::current_exe()?.with_file_name("VERSION.txt");
    let text = std::fs::read_to_string(path)?;
    let version = text
        .lines()
        .find_map(|line| line.strip_prefix("version="))
        .ok_or(io::ErrorKind::InvalidData)?;
    line(session, Stream::Out, version)?;
    Ok((0, CommandResult::new("version")))
}

fn doctor(
    cwd: &Path,
    settings: io::Result<config::Inspection>,
    session: &dyn Session,
    json_output: bool,
    language: Language,
) -> io::Result<(i32, CommandResult)> {
    let mut result = CommandResult::new("doctor");
    let detail_language = if json_output { Language::En } else { language };
    let checks = super::doctor::checks(cwd, settings, detail_language);
    let (mut ok, mut warnings, mut skipped, mut failed) = (0, 0, 0, 0);
    for check in &checks {
        match check.status {
            "ok" => ok += 1,
            "warn" => warnings += 1,
            "skip" => skipped += 1,
            "fail" => failed += 1,
            _ => unreachable!(),
        }
        if json_output {
            if check.status == "fail" { result.errors.push(check.detail.to_string()); }
        } else {
            let mut text = format!("[{}] {}", check.status.to_ascii_uppercase(), super::doctor::label(check.name, language));
            if let Some(path) = &check.path {
                text.push(' ');
                text.push_str(&path.to_string_lossy());
            }
            if !check.detail.is_empty() {
                text.push_str(": ");
                text.push_str(&check.detail);
            }
            line(session, if check.status == "fail" { Stream::Err } else { Stream::Out }, &text)?;
        }
    }
    if json_output {
        result.summary = Summary::Doctor { checks: checks.len(), ok, warnings, skipped, failed };
        result.items = Items::Checks(checks);
    } else {
        line(session, Stream::Out, &language.translate("cli.doctor.summary", &[
            ("ok", &ok.to_string()), ("warnings", &warnings.to_string()),
            ("skipped", &skipped.to_string()), ("failed", &failed.to_string()),
        ]))?;
    }
    Ok((i32::from(failed != 0), result))
}

async fn daemon_command(
    host: &Host,
    cwd: &Path,
    options: &Options,
    session: &dyn Session,
    language: Language,
) -> io::Result<(i32, CommandResult)> {
    let mut result = CommandResult::new("daemon");
    match options.action {
        "start" => {
            let (started, generation) = host.watch.start_async(cwd, host.engine(cwd)?, !options.no_tray).await?;
            result.inputs = Inputs::Action { action: options.action };
            result.summary = Summary::Started { running: true, started, generation };
        }
        // The launcher/pipe handles shutdown before dispatching CLI requests.
        "stop" => return Err(invalid("daemon stop requires the persistent control channel")),
        "startup" => {
            let action = &options.paths[0];
            if options.json {
                result.inputs = Inputs::Startup { action: options.action, startup_action: action.clone() };
            }
            result.summary = match action.as_str() {
                "enable" => Summary::Startup { enabled: true, command: windows::startup_enable()? },
                "disable" => Summary::Disabled { enabled: false, changed: windows::startup_disable()? },
                _ => {
                    let value = windows::startup_status()?;
                    if !options.json {
                        let message = if value.is_some() {
                            "cli.daemon.startup_enabled"
                        } else {
                            "cli.daemon.startup_disabled"
                        };
                        line(session, Stream::Out, language.text(message))?;
                    }
                    Summary::Startup { enabled: value.is_some(), command: value.unwrap_or_default() }
                }
            };
        }
        _ => unreachable!(),
    }
    Ok((0, result))
}

async fn watch_command(
    host: &Host,
    cwd: &Path,
    options: &mut Options,
    session: &dyn Session,
    language: Language,
) -> io::Result<(i32, CommandResult)> {
    let mut result = CommandResult::new("watch");
    let action = options.action;
    result.inputs = Inputs::Action { action };
    let mut code = 0;
    match action {
        "enable" | "disable" => {
            host.watch.set_enabled_async(cwd, host.engine(cwd)?, action == "enable").await?;
            if options.json {
                result.summary = Summary::Status { status: Box::new(host.watch.status(cwd)?), count: None };
            }
        }
        "reload" => result.summary = Summary::Reload(host.watch.reload_async().await),
        "add" | "remove" => {
            let paths = take_targets(cwd, options)?;
            let output = options.output.as_deref();
            if output.is_some() && paths.len() != 1 {
                result.errors.push(language.text("cli.watch.output_dir_single_path").into());
                code = 2;
            } else if action == "add" {
                let change = host.watch.add_async(cwd, &paths, output, options.deep, options.recursive).await?;
                let added = &change.paths;
                if added.added.is_empty() && added.updated.is_empty() && !added.rejected.is_empty() {
                    let paths = added.rejected.iter().map(|path| path.to_string_lossy()).collect::<Vec<_>>().join("\n");
                    result.errors.push(language.translate("cli.watch.add_all_rejected", &[("paths", &paths)]));
                    code = 1;
                }
                if options.json { result.summary = Summary::Added(Box::new(change)); }
            } else {
                let change = host.watch.remove_async(cwd, &paths).await?;
                if options.json { result.summary = Summary::Removed(Box::new(change)); }
            }
            if options.json {
                result.inputs = if action == "add" {
                    Inputs::Add {
                        action, paths, output_dir: options.output.take(),
                        deep_detect: options.deep, recursive: options.recursive,
                    }
                } else {
                    Inputs::Remove { action, paths }
                };
            }
        }
        "list" | "status" => {
            if options.json {
                let (path, roots) = watch::Watch::roots(cwd)?;
                result.summary = if action == "list" {
                    Summary::Roots { roots_path: path, count: roots.len() }
                } else {
                    Summary::Status { status: Box::new(host.watch.status(cwd)?), count: Some(roots.len()) }
                };
                result.items = Items::Roots(roots);
            } else if action == "status" {
                let message = format!("cli.watch.{}", host.watch.activity(cwd)?.phase);
                line(session, Stream::Out, language.text(&message))?;
            } else {
                let (_, roots) = watch::Watch::roots(cwd)?;
                for root in roots { line(session, Stream::Out, &root.to_string_lossy())?; }
            }
        }
        "relog" => {
            let rebuilt = host.watch.rebuild_log_async(cwd).await?;
            result.summary = Summary::Rebuild { rebuilt };
            let key = if rebuilt {
                "cli.watch.relog_done"
            } else {
                "cli.watch.relog_failed"
            };
            let message = language.text(key).to_owned();
            if rebuilt {
                result.logs.push(message);
            } else {
                result.errors.push(message);
                code = 1;
            }
        }
        _ => unreachable!(),
    }
    Ok((code, result))
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/cli/option_tests.rs"]
mod option_tests;

#[cfg(test)]
#[path = "../../tests/unit/runtime/cli/recursive_prompt_tests.rs"]
mod recursive_prompt_tests;
