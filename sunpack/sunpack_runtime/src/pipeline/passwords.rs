use super::{Failure, FailureKind, Mode};
use crate::core::passwords::{hash_passwords, password_source_signature, Bucket, PasswordSnapshot};
use crate::io::archive_state::{ArchiveInput, OpenMode};
use crate::io::cancellation::Cancellation;
use crate::io::reader::NativeArchiveSession;
use crate::password::{self, attempts::Key, context::PasswordContext, evidence::SurvivingCandidates};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::{Arc, OnceLock};

const BATCH_SIZE: usize = password::VERIFICATION_BATCH_SIZE;
pub(super) const SHARED_ZIP_HEADER: &str = "zipcrypto_shared_header_byte";
#[derive(Clone)]
pub(crate) struct CandidateSet {
    sources: Arc<CandidateSources>,
    inherited_scope: Option<Arc<Path>>,
}

struct CandidateSources {
    explicit: Box<[Arc<str>]>,
    // Joined once per request. Only the prefix is user-supplied.
    user_count: usize,
    snapshot: Arc<PasswordSnapshot>,
    explicit_signature: OnceLock<[u8; 32]>,
}

struct ScopedCandidates<'a> {
    buckets: Vec<&'a Bucket>,
    disabled: HashSet<&'a str>,
}

impl<'a> ScopedCandidates<'a> {
    fn new(buckets: Vec<&'a Bucket>) -> Self {
        let mut disabled = HashSet::new();
        // Resolve from the farthest scope to the nearest. Track only values
        // suppressed by a directory, even if the global dictionary is large.
        for bucket in buckets.iter().rev() {
            if !disabled.is_empty() {
                for value in bucket.values().iter() {
                    disabled.remove(value.as_ref());
                }
            }
            disabled.extend(bucket.disabled().iter().map(AsRef::as_ref));
        }
        Self { buckets, disabled }
    }

    fn allows(&self, value: &str) -> bool {
        self.disabled.is_empty() || !self.disabled.contains(value)
    }

    fn enabled(&self) -> impl Iterator<Item = &Arc<str>> {
        self.buckets.iter().flat_map(|bucket| bucket.values()).filter(|value| self.allows(value))
    }
}

impl CandidateSet {
    #[cfg(debug_assertions)]
    pub(super) fn resolution_password_rank(&self, password: Option<&str>) -> Option<usize> {
        let password = password?;
        self.sources.explicit.iter().position(|candidate| candidate.as_ref() == password)
    }

    pub(crate) fn for_watch(snapshot: Arc<PasswordSnapshot>, scope: &Path) -> Self {
        Self::from_sources(&[], &[], snapshot, Some(scope))
    }

    #[cfg(test)]
    pub(super) fn new(
        explicit: Arc<[Arc<str>]>,
        snapshot: Option<Arc<PasswordSnapshot>>,
        inherited_scope: Option<&Path>,
    ) -> Self {
        Self::from_sources(&explicit, &[], snapshot.unwrap_or_default(), inherited_scope)
    }

    pub(crate) fn from_sources(
        user: &[Arc<str>],
        clipboard: &[Arc<str>],
        snapshot: Arc<PasswordSnapshot>,
        inherited_scope: Option<&Path>,
    ) -> Self {
        Self {
            sources: Arc::new(CandidateSources {
                explicit: user.iter().chain(clipboard).cloned().collect(),
                user_count: user.len(),
                snapshot,
                explicit_signature: OnceLock::new(),
            }),
            inherited_scope: inherited_scope.map(Arc::from),
        }
    }

    pub(super) fn same_sources(&self, other: &Self) -> bool {
        self.inherited_scope == other.inherited_scope
            && Arc::ptr_eq(&self.sources.snapshot, &other.sources.snapshot)
            && self.sources.user_count == other.sources.user_count
            && self.sources.explicit == other.sources.explicit
    }

    // Only CLI batches with directory rules need to pin the original parent
    // of each archive. Watch already supplies its scope at request creation.
    pub(super) fn fixed_scope(&self) -> Option<Self> {
        (self.inherited_scope.is_some() || !self.sources.snapshot.has_scopes()).then(|| self.clone())
    }

    pub(super) fn with_scope(&self, scope: Option<&Path>) -> CandidateSet {
        CandidateSet {
            sources: Arc::clone(&self.sources),
            inherited_scope: self
                .inherited_scope
                .clone()
                .or_else(|| scope.map(Arc::from)),
        }
    }

    pub(super) fn signature(&self, path: &str) -> String {
        // Only password-failure receipts ask for this. Pin the explicit digest
        // once per request and share it with nested scopes; builtin snapshots
        // already cache each bucket, so rechecking N failures never rehashes P
        // password strings for every entry.
        let scope = self.scope(path);
        if self.sources.explicit.is_empty() {
            return self.sources.snapshot.scope_signature(scope);
        }
        let explicit = self.sources.explicit_signature.get_or_init(|| {
            let mut hash = crate::fast_hash_core::Hash128::new();
            // The same text supplied manually can resolve an ambiguous clipboard guess.
            hash.update(&(self.sources.user_count as u64).to_le_bytes());
            hash_passwords(&mut hash, self.sources.explicit.len(), self.sources.explicit.iter());
            hash.hex_digest()
        });
        password_source_signature(explicit, self.sources.snapshot.scope_hash(scope).hex_digest())
    }

    fn scope<'b>(&'b self, path: &'b str) -> &'b Path {
        self.inherited_scope
            .as_deref()
            .unwrap_or_else(|| Path::new(path).parent().unwrap_or_else(|| Path::new(path)))
    }

    fn scope_buckets(&self, path: &str) -> Vec<&Bucket> {
        self.sources.snapshot.scoped_buckets(self.scope(path)).collect()
    }

    fn supplied_password<'a>(&'a self, scope: &'a ScopedCandidates<'_>) -> Option<&'a Arc<str>> {
        // Clipboard and successful-password history are guesses. Only use
        // them on a path with evidence that can reject a wrong candidate.
        match &self.sources.explicit[..self.sources.user_count] {
            [password] => Some(password),
            [] => {
                let manual = self.sources.snapshot.manual().iter().filter(|value| scope.allows(value));
                let mut configured = scope.enabled().chain(manual).filter(|value| !value.is_empty());
                let first = configured.next()?;
                configured.all(|value| value == first).then_some(first)
            }
            _ => None,
        }
    }

    fn configured<'b>(
        &'b self,
        scoped: &'b ScopedCandidates<'_>,
    ) -> impl Iterator<Item = (&'b Arc<str>, bool)> + 'b {
        let prefix = scoped.enabled().chain(self.sources.explicit.iter()).map(|value| (value, true));
        let global = self.sources.snapshot.global().iter()
            .filter(|value| scoped.allows(value)).map(|value| (value, false));
        prefix.chain(global)
    }

    fn for_scope<'b>(
        &'b self,
        scoped: &'b ScopedCandidates<'_>,
    ) -> impl Iterator<Item = &'b Arc<str>> + 'b {
        let mut seen = HashSet::new();
        self.configured(scoped).filter_map(move |(value, track)| {
            // Only the earlier sources can duplicate a global entry.
            let unique = if track { seen.insert(value.as_ref()) } else { !seen.contains(value.as_ref()) };
            unique.then_some(value)
        })
    }

    pub(super) fn for_embedded(&self, path: &str) -> Vec<Arc<str>> {
        let scope = ScopedCandidates::new(self.scope_buckets(path));
        self.for_scope(&scope).cloned().collect()
    }

    pub(super) fn embedded_scope_passwords(&self) -> impl FnMut(&str) -> Arc<[Arc<str>]> + '_ {
        let mut by_scope = HashMap::new();
        move |path| {
            let buckets = self.scope_buckets(path);
            // The snapshot owns immutable buckets for this entire pass. The
            // ordered bucket identities also match descendants with the same
            // inherited buckets and paths with only global passwords.
            let key: Vec<_> = buckets.iter().map(|bucket| std::ptr::from_ref(*bucket).addr()).collect();
            Arc::clone(by_scope.entry(key).or_insert_with(|| {
                let scope = ScopedCandidates::new(buckets);
                self.for_scope(&scope).cloned().collect::<Vec<_>>().into()
            }))
        }
    }

    /// Relations uses the same generation-bound proofs, bounded batches and
    /// candidate parallelism as extraction. Only unresolved structure is read
    /// afterwards; ordinary single volumes do not need an ENDARC walk.
    pub(super) fn resolve_relation(
        &self,
        anchor: &crate::analysis_native::volume_anchor::VolumeAnchor,
        session: &NativeArchiveSession,
        cancellation: &Cancellation,
    ) -> io::Result<(
        crate::analysis_native::volume_anchor::VolumeAnchor,
        Option<Arc<str>>,
    )> {
        use crate::io::archive_state::{InputExtent, InputPart};
        let mut input = ArchiveInput::file(anchor.path.clone(), "rar".into(), String::new());
        let offset = anchor.structure_offset.unwrap_or(0);
        if offset != 0 || anchor.carrier_limit.is_some() || anchor.view.is_some() {
            input.mode = OpenMode::FileRange;
            input.parts = vec![InputPart::range(InputExtent { unconfirmed_volume: false,
                view: anchor.view.clone(),
                path: anchor.path.clone(),
                start: offset,
                end: anchor.carrier_limit,
            })]
            .into();
        }
        input.analysis.password_required = true;
        let mut key = None;
        let plan = match self.plan_inner(
            &mut input,
            None,
            cancellation,
            Mode::Scan,
            Some(std::slice::from_ref(session)),
            &mut password::context::Preparation::capturing_rar_key(&mut key),
            &mut None,
        )? {
            Ok(plan) => plan,
            Err(failure) => {
                let mut out = anchor.clone();
                out.wrong_password = failure.evidence.as_deref().is_some_and(|evidence| {
                    evidence.classification_evidence.as_deref()
                        == Some("password_candidates_all_rejected")
                });
                return Ok((out, None));
            }
        };
        let passwords = plan
            .verified_password
            .as_ref()
            .map(std::slice::from_ref)
            .unwrap_or_else(|| plan.candidates());
        let (out, matched) =
            crate::analysis_native::volume_anchor::resolve_encrypted_relation_anchor(
                anchor,
                &session.reader().clone().with_view(anchor.view.as_ref())?,
                passwords,
                anchor.view.is_some() || offset != 0 || anchor.carrier_limit.is_some(),
                key.as_ref(),
            )?;
        Ok((out, matched.map(|index| passwords[index].clone())))
    }

    pub(super) fn plan(
        &self,
        input: &mut ArchiveInput,
        known: Option<Arc<str>>,
        cancellation: &Cancellation,
        mode: Mode,
    ) -> io::Result<Result<PasswordPlan, Failure>> {
        let mut remaining = None;
        let result = self.plan_inner(
            input,
            known,
            cancellation,
            mode,
            None,
            &mut password::context::Preparation::default(),
            &mut remaining,
        )?;
        if remaining.is_some() {
            input.volume_attempts = remaining;
        }
        Ok(result)
    }

    fn plan_inner(
        &self,
        input: &mut ArchiveInput,
        known: Option<Arc<str>>,
        cancellation: &Cancellation,
        mode: Mode,
        sessions: Option<&[NativeArchiveSession]>,
        preparation: &mut password::context::Preparation<'_>,
        remaining: &mut Option<Arc<crate::io::archive_state::VolumeAttemptPlan>>,
    ) -> io::Result<Result<PasswordPlan, Failure>> {
        if input.volume_attempts.is_none() {
            if let Some(password) = &known {
                return Ok(Ok(PasswordPlan::verified(password.clone())));
            }
        }
        let stream = crate::formats::StreamFormat::from_name(&input.format_hint);
        if stream.is_some_and(|format| !format.can_require_password()) {
            return Ok(Ok(PasswordPlan::clear()));
        }
        let single_enc_can_defer = mode == Mode::Extract && stream.is_some_and(|format| format.can_require_password()) && input.volume_attempts.is_none();
        let needs_password = input.analysis.password_required || stream.is_some_and(|format| format.can_require_password());
        let scope = ScopedCandidates::new(self.scope_buckets(&input.entry_path));
        // With no candidates, let the ordinary worker open handle a password
        // request. An implicit empty password is unsafe for 7z Copy without
        // a digest, but remains a real candidate for formats such as ZIP.
        if known.is_none()
            && input.volume_attempts.is_none()
            && self.configured(&scope).next().is_none()
        {
            return Ok(if needs_password {
                Err(Failure::password())
            } else {
                Ok(PasswordPlan::empty_fallback(input.format_hint != "7z"))
            });
        }
        let borrowed = sessions.is_some();
        let opened;
        let sessions = match sessions {
            Some(sessions) => sessions,
            None if matches!(input.format_hint.as_str(), "zip" | "rar" | "7z" | "enc") => {
                opened = open_sessions(input)?;
                &opened
            }
            None => &[],
        };
        crate::relations::prepare_volume_candidates(input, sessions, preparation)?;
        let needs_password = input.analysis.password_required || input.format_hint == "enc";
        if input.volume_attempts.as_ref().is_some_and(|plan| plan.layouts.is_empty()) {
            return Ok(Err(Failure::new(
                FailureKind::MissingVolume,
                "no supplied volume candidate satisfies the archive evidence",
            )));
        }
        let mut fixed_plan = |password: Arc<str>,
                              preparation: &mut password::context::Preparation<'_>|
         -> io::Result<Result<PasswordPlan, Failure>> {
            let plan = PasswordPlan::verified(password.clone());
            if input.volume_attempts.is_some() {
                preparation.fix_password();
                let result = password::verify(
                    preparation,
                    input,
                    std::slice::from_ref(&password),
                    sessions,
                    None,
                )?;
                *remaining = result.volume_attempts;
                if remaining.as_ref().is_some_and(|p| p.layouts.is_empty())
                    || result.status == "no_match"
                {
                    return Ok(Err(Failure::new(
                        FailureKind::MissingVolume,
                        "no supplied volume candidate satisfies the confirmed password evidence",
                    )));
                }
            }
            Ok(Ok(plan))
        };
        if let Some(password) = known {
            return fixed_plan(password, preparation);
        }
        // An independently opened source vanishes with this plan. Memoize
        // only when another caller already owns the source or supplied it.
        let attempts = (borrowed || sessions.iter().any(NativeArchiveSession::shares_source))
            .then(|| Key::for_input(input, sessions))
            .flatten();
        if let Some(proof) = attempts.as_ref().and_then(|(key, cache)| cache.proof(key)) {
            match proof {
                None => return Ok(Ok(PasswordPlan::clear())),
                Some(password)
                    if (!needs_password && password.is_empty())
                        || self
                            .configured(&scope)
                            .any(|(candidate, _)| candidate == &password) =>
                {
                    return fixed_plan(password, preparation);
                }
                _ => {}
            }
        }
        let candidates = self
            .for_scope(&scope)
            .filter(|value| needs_password || !value.is_empty());
        let projected = input.volume_attempts.is_some();
        let mut batch = Vec::with_capacity(BATCH_SIZE + usize::from(projected));
        let mut pending = Vec::new();
        let mut evidence = None;
        let mut domains = password::evidence::CandidateDomains::default();
        let mut password_rejected = false;
        let mut uncertain_volumes = false;
        let mut deferred_from = None;
        let mut has_candidates = false;
        let mut candidates = candidates.inspect(|_| has_candidates = true);
        // Empty has first-candidate priority, not a separate verification phase.
        // Fill the same batch so the native verifier retains its parallel threshold.
        if !needs_password {
            let empty = Arc::from("");
            password_rejected = attempts
                .as_ref()
                .is_some_and(|(key, cache)| cache.rejected(key, &empty));
            if !password_rejected {
                batch.push(empty);
            }
        }
        loop {
            cancellation.check_io()?;
            // A full batch may also be the last. A single buffered candidate
            // distinguishes these cases without sending a larger KDF batch.
            let limit = BATCH_SIZE + usize::from(projected && pending.is_empty() && deferred_from.is_none());
            // Fill after skipping cached negatives; sparse survivors must still
            // reach the native parallel paths.
            if let Some((key, cache)) = attempts.as_ref() {
                cache.fill_available(key, &mut batch, &mut candidates, limit, cancellation)?;
            } else {
                batch.extend(candidates.by_ref().take(limit - batch.len()).cloned());
            }
            if batch.is_empty() {
                if !has_candidates && needs_password && input.volume_attempts.is_some()
                    && input.format_hint == "zip"
                {
                    let public = password::verify(preparation, input, &[], sessions, None)?;
                    *remaining = public.volume_attempts;
                    if remaining
                        .as_ref()
                        .is_some_and(|plan| plan.layouts.is_empty())
                    {
                        return Ok(Err(Failure::new(
                            FailureKind::MissingVolume,
                            "no supplied volume candidate satisfies the archive evidence",
                        )));
                    }
                }
                password_rejected |= has_candidates;
                break;
            }
            if deferred_from.is_some() {
                pending.append(&mut batch);
                continue;
            }
            if single_enc_can_defer && pending.is_empty() && batch.len() == 1 {
                // Real extraction can reuse this key for payload authentication.
                pending.append(&mut batch);
                break;
            }
            let next = (batch.len() > BATCH_SIZE).then(|| batch.pop().unwrap());
            #[cfg(test)]
            PLANNED_BATCHES.with(|capture| {
                if let Some(batches) = capture.borrow_mut().as_mut() {
                    batches.push(batch.clone());
                }
            });
            preparation.other_password_batches = !pending.is_empty() || next.is_some();
            let mut result = password::verify(preparation, input, &batch, sessions, None)?;
            if let Some(reduced) = result.volume_attempts.take() {
                let exhausted = reduced.layouts.is_empty();
                *remaining = Some(reduced);
                if exhausted {
                    return Ok(Err(Failure::new(
                        FailureKind::MissingVolume,
                        "no supplied volume candidate satisfies the archive evidence",
                    )));
                }
            }
            let offset = pending.len();
            let (tested, cache_rejections) = match result.status {
                "password_inconclusive" => {
                    // Never guess from an ordered list when every candidate
                    // decodes. A single explicit password takes precedence.
                    if let Some(password) = self.supplied_password(&scope).filter(|_| mode == Mode::Extract) {
                        pending.push(Arc::clone(password));
                        break;
                    }
                    let mut failure = Failure::new(FailureKind::PasswordInconclusive, result.message);
                    failure.password_retry = true;
                    return Ok(Err(failure));
                }
                "not_required" => {
                    if let Some((key, cache)) = attempts
                        .as_ref()
                        .filter(|_| input.volume_attempts.is_none())
                    {
                        cache.remember_proof(key.clone(), None);
                    }
                    return Ok(Ok(PasswordPlan::clear()));
                }
                "match" => {
                    let Some(index) = result.matched_index.filter(|&i| i < batch.len()) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid Rust password match",
                        ));
                    };
                    if !result.final_confirmation_required.unwrap_or(true) {
                        let password = Arc::clone(&batch[index]);
                        // A different candidate list can satisfy another tail of the same plan.
                        if let Some((key, cache)) = attempts
                            .as_ref()
                            .filter(|_| input.volume_attempts.is_none())
                        {
                            cache.remember_proof(key.clone(), Some(password.clone()));
                        }
                        return Ok(Ok(PasswordPlan::verified(password)));
                    }
                    evidence = match (evidence, result.match_evidence) {
                        (None, next) => next,
                        (old, next) if old == next => old,
                        _ => Some("mixed"),
                    };
                    (result.attempts.min(batch.len()), true)
                }
                "no_match" => {
                    password_rejected |= result.attempts != 0;
                    let uncertain =
                        result.match_evidence == Some("password_or_volume_inconclusive");
                    uncertain_volumes |= uncertain;
                    (result.attempts.min(batch.len()), !uncertain)
                }
                "damaged" | "needs_volume_or_tail_damaged" | "missing_volume"
                    if input.volume_attempts.is_none() =>
                {
                    let kind = if result.status == "missing_volume"
                        || input.execution_evidence().is_some()
                    {
                        FailureKind::MissingVolume
                    } else if result.message.starts_with("resource_unavailable:") {
                        FailureKind::ResourceUnavailable
                    } else if result
                        .read_fault
                        .as_ref()
                        .is_some_and(|fault| fault.is_io_error())
                    {
                        FailureKind::FilesystemError
                    } else {
                        FailureKind::Damaged
                    };
                    let mut failure = Failure::new(kind, result.message);
                    failure.evidence = Some(Box::new(super::FailureEvidence {
                        stage: Some("password_preflight".into()),
                        native_kind: Some(result.status.into()),
                        archive_read_fault: result.read_fault.as_deref().map(|fault| Arc::new(fault.into())),
                        ..Default::default()
                    }));
                    return Ok(Err(failure));
                }
                _ => {
                    // This is a preparation result, independent of the
                    // passwords in this batch. Forward the eligible suffix
                    // without retrying the same unavailable verifier.
                    deferred_from = Some(offset);
                    pending.append(&mut batch);
                    batch.extend(next);
                    continue;
                }
            };
            let cache = attempts.as_ref().filter(|_| cache_rejections);
            let scoped = std::mem::take(&mut result.scoped_rejections);
            if scoped.is_empty() && (tested == 0 || result.status == "no_match") {
                if tested != 0 {
                    if let Some((key, cache)) = cache {
                        cache.reject(key.clone(), &batch[..tested]);
                    }
                    batch.drain(..tested);
                }
                pending.append(&mut batch);
            } else {
                let mut rejected = Vec::new();
                let mut ordinals = (!scoped.is_empty()).then(|| [usize::MAX; BATCH_SIZE]);
                let viable = SurvivingCandidates::new(&result, batch.len());
                let mut survivors = viable.iter().peekable();
                for (index, value) in batch.drain(..).enumerate() {
                    if survivors.next_if_eq(&index).is_some() {
                        if let Some(ordinals) = &mut ordinals { ordinals[index] = pending.len() - offset; }
                        pending.push(value);
                    } else if cache.is_some() {
                        rejected.push(value);
                    }
                }
                if let Some((key, cache)) = cache.filter(|_| !rejected.is_empty()) {
                    cache.reject(key.clone(), &rejected);
                }
                if let Some(ordinals) = &ordinals {
                    domains.append_scoped(scoped, offset, ordinals);
                }
            }
            domains.append(result.password_domains, offset, pending.len() - offset);
            batch.extend(next);
        }
        if let Some(offset) = deferred_from {
            domains.append(Vec::new(), offset, pending.len() - offset);
        }
        if pending.is_empty() {
            if uncertain_volumes {
                let mut failure = Failure::new(
                    FailureKind::PasswordInconclusive,
                    "no password matched the supplied volume candidates",
                );
                failure.password_retry = true;
                failure.evidence = Some(Box::new(super::FailureEvidence {
                    classification_evidence: Some("password_or_volume_inconclusive".into()),
                    ..Default::default()
                }));
                return Ok(Err(failure));
            }
            if password_rejected && has_candidates {
                let mut failure = Failure::password();
                failure.evidence = Some(Box::new(super::FailureEvidence {
                    classification_evidence: Some("password_candidates_all_rejected".into()),
                    ..Default::default()
                }));
                return Ok(Err(failure));
            }
            if password_rejected || needs_password {
                return Ok(Err(Failure::password()));
            }
            pending.push(Arc::from(""));
        }
        if evidence.is_none() && pending.len() == 1 && pending[0].is_empty() {
            evidence = Some("empty_password_direct");
        }
        let mut layout_passwords = Default::default();
        let prepared = preparation.prepared_context();
        if let Some(PasswordContext::Evidence(context)) = prepared {
            if let Some((reduced, groups)) = domains.finish(context, pending.len())? {
                let exhausted = reduced.layouts.is_empty();
                *remaining = Some(Arc::new(reduced));
                if exhausted {
                    return Ok(Err(Failure::new(
                        FailureKind::MissingVolume,
                        "no supplied volume candidate satisfies the archive evidence",
                    )));
                }
                layout_passwords = groups;
            }
        } else if evidence == Some("zipcrypto_header_byte") && mode == Mode::Extract
            && !input.analysis.zip_spanned
            && matches!(prepared, Some(PasswordContext::Zip(_) | PasswordContext::ReducedZip(..)))
            && remaining.as_ref().or(input.volume_attempts.as_ref()).is_some_and(|plan|
                plan.requires_all_sources() && plan.tail_totals.is_empty())
        {
            // Every order uses the same password material. Still try every
            // admissible order before attributing a failure to the password.
            evidence = Some(SHARED_ZIP_HEADER);
        }
        let plan = PasswordPlan {
            layout_passwords,
            verified_password: None,
            candidates: (!pending.is_empty()).then(|| Arc::new(pending)),
            encrypted: needs_password.then_some(true),
            evidence,
        };
        Ok(Ok(plan))
    }
}

fn open_sessions(input: &ArchiveInput) -> io::Result<Vec<NativeArchiveSession>> {
    let head = input
        .parts
        .first()
        .map_or(&input.entry_path, |part| &part.extent.path);
    let session = NativeArchiveSession::new(head.clone())?;
    // A private head's attempt cache disappears at the end of planning.
    // Only a surviving owner can benefit from opening the other generations.
    if input.format_hint == "enc" || !session.shares_source() {
        return Ok(vec![session]);
    }
    Ok(member_sessions(input, session))
}

fn member_sessions(input: &ArchiveInput, head: NativeArchiveSession) -> Vec<NativeArchiveSession> {
    let mut sessions = Vec::new();
    let mut seen = HashSet::from([head.path()]);
    for path in input
        .physical_paths()
        .chain(std::iter::once(input.entry_path.as_str()))
    {
        if seen.insert(path) {
            if let Ok(session) = NativeArchiveSession::new(path.to_owned()) {
                sessions.push(session);
            }
        }
    }
    sessions.push(head);
    sessions
}

pub(super) struct PasswordPlan {
    pub layout_passwords: password::evidence::LayoutPasswords,
    pub verified_password: Option<Arc<str>>,
    pub candidates: Option<Arc<Vec<Arc<str>>>>,
    pub encrypted: Option<bool>,
    pub evidence: Option<&'static str>,
}

impl PasswordPlan {
    fn candidates(&self) -> &[Arc<str>] {
        self.candidates.as_deref().map_or(&[], Vec::as_slice)
    }

    fn empty_fallback(allow_empty: bool) -> Self {
        Self {
            layout_passwords: Default::default(),
            verified_password: None,
            candidates: allow_empty.then(|| Arc::new(vec![Arc::from("")])),
            encrypted: None,
            evidence: allow_empty.then_some("empty_password_direct"),
        }
    }

    fn clear() -> Self {
        Self {
            layout_passwords: Default::default(),
            verified_password: None,
            candidates: None,
            encrypted: Some(false),
            evidence: None,
        }
    }

    fn verified(password: Arc<str>) -> Self {
        Self {
            layout_passwords: Default::default(),
            verified_password: Some(password),
            candidates: None,
            encrypted: Some(true),
            evidence: None,
        }
    }

    pub(super) fn resolved_password(&self, index: Option<usize>) -> Option<Arc<str>> {
        let candidates = self.candidates();
        match index {
            Some(index) => candidates.get(index),
            None if candidates.len() <= 1 => self.verified_password.as_ref().or_else(|| candidates.first()),
            None => None,
        }.cloned()
    }
}

impl Failure {
    pub(super) fn password() -> Self {
        Self::new(
            FailureKind::WrongPassword,
            "Password not found in the password list",
        )
    }
}

#[cfg(test)]
thread_local! {
    static PLANNED_BATCHES: std::cell::RefCell<Option<Vec<Vec<Arc<str>>>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
#[path = "../../tests/unit/pipeline/passwords/tests.rs"]
mod tests;
