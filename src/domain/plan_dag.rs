use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use glob::Pattern;
use serde::{Deserialize, Serialize};

pub const PLAN_SCHEMA_VERSION: u32 = 1;

pub const VALID_CHECK_KINDS: &[&str] =
    &["command", "cast_ci", "artifact_present", "manual_approval"];

pub const VALID_ARTIFACT_KINDS: &[&str] = &[
    "plan_spec",
    "walkthrough",
    "screenshot",
    "log",
    "diff",
    "test_report",
    "attachment",
];

pub const VALID_TASK_KINDS: &[&str] = &["story", "task", "bug", "chore", "incident"];

pub const VALID_PRIORITIES: &[&str] = &["urgent", "high", "medium", "low", "none"];

fn default_true() -> bool {
    true
}

fn default_priority() -> String {
    "medium".to_string()
}

fn default_task_kind() -> String {
    "task".to_string()
}

/// Top-level plan document parsed from TOML or JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanDocument {
    pub schema_version: u32,
    #[serde(default)]
    pub project: Option<String>,
    pub plan: PlanSpec,
    #[serde(default)]
    pub milestones: Vec<MilestoneSpec>,
    #[serde(default)]
    pub epics: Vec<EpicSpec>,
    #[serde(default)]
    pub tasks: Vec<TaskSpec>,
}

/// Plan header containing identity, goal statement, spec markdown, and goal checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanSpec {
    pub slug: String,
    pub title: String,
    pub goal: String,
    #[serde(default)]
    pub spec_md: String,
    #[serde(default)]
    pub checks: Vec<CheckSpec>,
}

/// Verification check attached to a plan or task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckSpec {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub artifact_kind: Option<String>,
    #[serde(default)]
    pub cast_repo: Option<String>,
    #[serde(default)]
    pub cast_attr: Option<String>,
    #[serde(default = "default_true")]
    pub required: bool,
}

/// Delivery milestone specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MilestoneSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub target_date: Option<String>,
    #[serde(default)]
    pub bank_cache: Option<String>,
    #[serde(default)]
    pub bank_repo: Option<String>,
    #[serde(default)]
    pub bank_version: Option<String>,
}

/// Epic grouping tasks under a plan and optional milestone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpicSpec {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub milestone: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_priority")]
    pub priority: String,
}

/// Atomic work item specification with dependencies, targets, acceptance criteria, and checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSpec {
    pub id: String,
    #[serde(default)]
    pub epic: Option<String>,
    #[serde(default)]
    pub milestone: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_task_kind")]
    pub kind: String,
    #[serde(default = "default_priority")]
    pub priority: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub conflict_group: Option<String>,
    #[serde(default)]
    pub target_files: Vec<String>,
    #[serde(default)]
    pub acceptance: Vec<String>,
    #[serde(default)]
    pub estimate_points: Option<f64>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub checks: Vec<CheckSpec>,
}

/// Compilation options controlling overlap handling.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompileOptions {
    #[serde(default)]
    pub allow_overlap: bool,
}

/// Single execution wave containing tasks eligible to run in parallel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledWave {
    pub wave: usize,
    pub task_ids: Vec<String>,
}

/// Validated plan paired with wave schedule, critical path, and warnings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledPlan {
    pub doc: PlanDocument,
    pub waves: Vec<CompiledWave>,
    pub task_wave: BTreeMap<String, usize>,
    pub critical_path: Vec<String>,
    pub max_parallelism: usize,
    pub warnings: Vec<String>,
}

/// Validation outcome with structured errors, warnings, and schedule metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationReport {
    pub ok: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub waves: Vec<CompiledWave>,
    pub critical_path: Vec<String>,
    pub max_parallelism: usize,
}

/// Parses a plan document from TOML or JSON using an optional format hint or auto-detection.
pub fn parse_plan_document(raw: &str, format_hint: Option<&str>) -> Result<PlanDocument> {
    let is_json = match format_hint.map(|h| h.trim().to_ascii_lowercase()) {
        Some(ref h) if h.is_empty() => raw.trim_start().starts_with('{'),
        Some(ref h) if matches!(h.as_str(), "json" | ".json" | "application/json") => true,
        Some(ref h) if matches!(h.as_str(), "toml" | ".toml" | "application/toml") => false,
        Some(other) => bail!("unsupported plan format hint '{other}' (expected 'toml' or 'json')"),
        None => raw.trim_start().starts_with('{'),
    };

    if is_json {
        serde_json::from_str::<PlanDocument>(raw).context("failed to parse plan document as JSON")
    } else {
        toml::from_str::<PlanDocument>(raw).context("failed to parse plan document as TOML")
    }
}

/// Validates and compiles a plan document into deterministic waves and critical path.
pub fn compile_plan(
    doc: PlanDocument,
    opts: CompileOptions,
) -> std::result::Result<CompiledPlan, Vec<String>> {
    let outcome = analyze_plan(&doc, &opts);
    if outcome.errors.is_empty() {
        Ok(CompiledPlan {
            doc,
            waves: outcome.waves,
            task_wave: outcome.task_wave,
            critical_path: outcome.critical_path,
            max_parallelism: outcome.max_parallelism,
            warnings: outcome.warnings,
        })
    } else {
        Err(outcome.errors)
    }
}

/// Validates a plan document and returns a report containing errors, warnings, and schedule data.
pub fn validate_plan(doc: PlanDocument, opts: CompileOptions) -> ValidationReport {
    let outcome = analyze_plan(&doc, &opts);
    ValidationReport {
        ok: outcome.errors.is_empty(),
        errors: outcome.errors,
        warnings: outcome.warnings,
        waves: outcome.waves,
        critical_path: outcome.critical_path,
        max_parallelism: outcome.max_parallelism,
    }
}

struct AnalysisOutcome {
    errors: Vec<String>,
    warnings: Vec<String>,
    waves: Vec<CompiledWave>,
    task_wave: BTreeMap<String, usize>,
    critical_path: Vec<String>,
    max_parallelism: usize,
}

fn analyze_plan(doc: &PlanDocument, opts: &CompileOptions) -> AnalysisOutcome {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if doc.schema_version != PLAN_SCHEMA_VERSION {
        errors.push(format!(
            "unsupported schema_version {} (expected {})",
            doc.schema_version, PLAN_SCHEMA_VERSION
        ));
    }

    if !is_valid_slug(&doc.plan.slug) {
        errors.push(format!(
            "plan.slug '{}' must match [a-z0-9][a-z0-9-_]* with length 2..=64",
            doc.plan.slug
        ));
    }
    if doc.plan.title.trim().is_empty() {
        errors.push("plan.title must not be empty".to_string());
    }
    if doc.plan.goal.trim().is_empty() {
        errors.push("plan.goal must not be empty".to_string());
    }

    validate_checks(&doc.plan.checks, "plan", true, &mut errors);

    let mut milestone_ids = BTreeSet::new();
    for (idx, m) in doc.milestones.iter().enumerate() {
        if !is_valid_local_id(&m.id) {
            errors.push(format!("milestones[{idx}].id '{}' is not a valid id", m.id));
        } else if !milestone_ids.insert(m.id.as_str()) {
            errors.push(format!("duplicate milestone id '{}'", m.id));
        }
        if m.name.trim().is_empty() {
            errors.push(format!("milestone '{}' name must not be empty", m.id));
        }
    }

    let mut epic_ids = BTreeSet::new();
    for (idx, e) in doc.epics.iter().enumerate() {
        if !is_valid_local_id(&e.id) {
            errors.push(format!("epics[{idx}].id '{}' is not a valid id", e.id));
        } else if !epic_ids.insert(e.id.as_str()) {
            errors.push(format!("duplicate epic id '{}'", e.id));
        }
        if e.title.trim().is_empty() {
            errors.push(format!("epic '{}' title must not be empty", e.id));
        }
        if !VALID_PRIORITIES.contains(&e.priority.as_str()) {
            errors.push(format!(
                "epic '{}' has invalid priority '{}' (expected one of: {})",
                e.id,
                e.priority,
                VALID_PRIORITIES.join(", ")
            ));
        }
        if let Some(ref m_ref) = e.milestone
            && !milestone_ids.contains(m_ref.as_str())
        {
            errors.push(format!(
                "epic '{}' references unknown milestone '{}'",
                e.id, m_ref
            ));
        }
    }

    let mut task_map: BTreeMap<&str, &TaskSpec> = BTreeMap::new();
    for (idx, t) in doc.tasks.iter().enumerate() {
        if !is_valid_local_id(&t.id) {
            errors.push(format!("tasks[{idx}].id '{}' is not a valid id", t.id));
        } else if task_map.insert(t.id.as_str(), t).is_some() {
            errors.push(format!("duplicate task id '{}'", t.id));
        }
    }

    let mut local_deps: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut has_self_dep = false;

    for t in &doc.tasks {
        if t.title.trim().is_empty() {
            errors.push(format!("task '{}' title must not be empty", t.id));
        }
        if !VALID_TASK_KINDS.contains(&t.kind.as_str()) {
            errors.push(format!(
                "task '{}' has invalid kind '{}' (expected one of: {})",
                t.id,
                t.kind,
                VALID_TASK_KINDS.join(", ")
            ));
        }
        if !VALID_PRIORITIES.contains(&t.priority.as_str()) {
            errors.push(format!(
                "task '{}' has invalid priority '{}' (expected one of: {})",
                t.id,
                t.priority,
                VALID_PRIORITIES.join(", ")
            ));
        }
        if !t.acceptance.iter().any(|a| !a.trim().is_empty()) {
            errors.push(format!(
                "task '{}' must define at least one non-empty acceptance criterion",
                t.id
            ));
        }
        if let Some(ref e_ref) = t.epic
            && !epic_ids.contains(e_ref.as_str())
        {
            errors.push(format!(
                "task '{}' references unknown epic '{}'",
                t.id, e_ref
            ));
        }
        if let Some(ref m_ref) = t.milestone
            && !milestone_ids.contains(m_ref.as_str())
        {
            errors.push(format!(
                "task '{}' references unknown milestone '{}'",
                t.id, m_ref
            ));
        }

        validate_checks(&t.checks, &format!("task '{}'", t.id), false, &mut errors);

        let mut deps_for_task = BTreeSet::new();
        for dep in &t.depends_on {
            if dep == &t.id {
                errors.push(format!("task '{}' cannot depend on itself", t.id));
                has_self_dep = true;
            } else if task_map.contains_key(dep.as_str()) {
                deps_for_task.insert(dep.as_str());
            } else if !is_external_ticket_key(dep) {
                errors.push(format!(
                    "task '{}' depends_on unknown local task or invalid ticket key '{}'",
                    t.id, dep
                ));
            }
        }
        if is_valid_local_id(&t.id) {
            local_deps
                .entry(t.id.as_str())
                .or_default()
                .extend(deps_for_task);
        }
    }

    for deps in local_deps.values_mut() {
        deps.sort_unstable();
        deps.dedup();
    }

    let cycles = detect_cycles(&local_deps);
    for cycle in &cycles {
        errors.push(format!("dependency cycle detected: {}", cycle.join(" -> ")));
    }

    if has_self_dep || !cycles.is_empty() {
        return AnalysisOutcome {
            errors,
            warnings,
            waves: Vec::new(),
            task_wave: BTreeMap::new(),
            critical_path: Vec::new(),
            max_parallelism: 0,
        };
    }

    let (waves, task_wave) = compute_waves(&local_deps);
    let max_parallelism = waves.iter().map(|w| w.task_ids.len()).max().unwrap_or(0);
    let critical_path = compute_critical_path(&waves, &local_deps);

    let collision_sink = if opts.allow_overlap {
        &mut warnings
    } else {
        &mut errors
    };
    check_wave_collisions(&waves, &task_map, collision_sink);

    AnalysisOutcome {
        errors,
        warnings,
        waves,
        task_wave,
        critical_path,
        max_parallelism,
    }
}

fn validate_checks(
    checks: &[CheckSpec],
    scope: &str,
    require_at_least_one: bool,
    errors: &mut Vec<String>,
) {
    if require_at_least_one && !checks.iter().any(|c| c.required) {
        errors.push(format!("{scope} must define at least one required check"));
    }

    let mut seen_ids = BTreeSet::new();
    for (idx, c) in checks.iter().enumerate() {
        if !is_valid_local_id(&c.id) {
            errors.push(format!(
                "{scope} checks[{idx}].id '{}' is not a valid id",
                c.id
            ));
        } else if !seen_ids.insert(c.id.as_str()) {
            errors.push(format!("{scope} has duplicate check id '{}'", c.id));
        }

        if c.label.trim().is_empty() {
            errors.push(format!("{scope} check '{}' label must not be empty", c.id));
        }

        if !VALID_CHECK_KINDS.contains(&c.kind.as_str()) {
            errors.push(format!(
                "{scope} check '{}' has invalid kind '{}' (expected one of: {})",
                c.id,
                c.kind,
                VALID_CHECK_KINDS.join(", ")
            ));
            continue;
        }

        match c.kind.as_str() {
            "command" => {
                if !c
                    .command
                    .as_deref()
                    .is_some_and(|cmd| !cmd.trim().is_empty())
                {
                    errors.push(format!(
                        "{scope} command check '{}' requires a non-empty command",
                        c.id
                    ));
                }
            }
            "artifact_present" => {
                let valid = c
                    .artifact_kind
                    .as_deref()
                    .is_some_and(|k| VALID_ARTIFACT_KINDS.contains(&k));
                if !valid {
                    errors.push(format!(
                        "{scope} artifact_present check '{}' requires valid artifact_kind ({})",
                        c.id,
                        VALID_ARTIFACT_KINDS.join(", ")
                    ));
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Unvisited,
    Visiting,
    Visited,
}

fn detect_cycles(local_deps: &BTreeMap<&str, Vec<&str>>) -> Vec<Vec<String>> {
    let mut state: BTreeMap<&str, VisitState> = local_deps
        .keys()
        .map(|&k| (k, VisitState::Unvisited))
        .collect();
    let mut stack: Vec<&str> = Vec::new();
    let mut seen_signatures: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut cycles: Vec<Vec<String>> = Vec::new();

    for &node in local_deps.keys() {
        if state.get(node) == Some(&VisitState::Unvisited) {
            dfs_cycles(
                node,
                local_deps,
                &mut state,
                &mut stack,
                &mut seen_signatures,
                &mut cycles,
            );
        }
    }
    cycles
}

fn dfs_cycles<'a>(
    node: &'a str,
    local_deps: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, VisitState>,
    stack: &mut Vec<&'a str>,
    seen_signatures: &mut BTreeSet<Vec<String>>,
    cycles: &mut Vec<Vec<String>>,
) {
    state.insert(node, VisitState::Visiting);
    stack.push(node);

    if let Some(deps) = local_deps.get(node) {
        for &dep in deps {
            match state.get(dep).copied().unwrap_or(VisitState::Unvisited) {
                VisitState::Unvisited => {
                    dfs_cycles(dep, local_deps, state, stack, seen_signatures, cycles);
                }
                VisitState::Visiting => {
                    if let Some(pos) = stack.iter().position(|&id| id == dep) {
                        let ring: Vec<String> =
                            stack[pos..].iter().map(|s| (*s).to_string()).collect();
                        let sig = canonical_cycle_signature(&ring);
                        if seen_signatures.insert(sig) {
                            let mut path = ring;
                            path.push(dep.to_string());
                            cycles.push(path);
                        }
                    }
                }
                VisitState::Visited => {}
            }
        }
    }

    stack.pop();
    state.insert(node, VisitState::Visited);
}

fn canonical_cycle_signature(ring: &[String]) -> Vec<String> {
    if ring.is_empty() {
        return Vec::new();
    }
    let min_idx = ring
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| a.cmp(b))
        .map(|(i, _)| i)
        .unwrap_or(0);
    let mut rotated = Vec::with_capacity(ring.len());
    rotated.extend_from_slice(&ring[min_idx..]);
    rotated.extend_from_slice(&ring[..min_idx]);
    rotated
}

fn compute_waves(
    local_deps: &BTreeMap<&str, Vec<&str>>,
) -> (Vec<CompiledWave>, BTreeMap<String, usize>) {
    let mut memo: BTreeMap<&str, usize> = BTreeMap::new();
    for &id in local_deps.keys() {
        resolve_wave(id, local_deps, &mut memo);
    }

    let mut grouped: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut task_wave = BTreeMap::new();
    for (&id, &wave) in &memo {
        grouped.entry(wave).or_default().push(id.to_string());
        task_wave.insert(id.to_string(), wave);
    }

    let waves = grouped
        .into_iter()
        .map(|(wave, mut task_ids)| {
            task_ids.sort();
            CompiledWave { wave, task_ids }
        })
        .collect();

    (waves, task_wave)
}

fn resolve_wave<'a>(
    id: &'a str,
    local_deps: &BTreeMap<&'a str, Vec<&'a str>>,
    memo: &mut BTreeMap<&'a str, usize>,
) -> usize {
    if let Some(&w) = memo.get(id) {
        return w;
    }
    let wave = match local_deps.get(id) {
        Some(deps) if !deps.is_empty() => {
            1 + deps
                .iter()
                .map(|&d| resolve_wave(d, local_deps, memo))
                .max()
                .unwrap_or(0)
        }
        _ => 1,
    };
    memo.insert(id, wave);
    wave
}

fn compute_critical_path(
    waves: &[CompiledWave],
    local_deps: &BTreeMap<&str, Vec<&str>>,
) -> Vec<String> {
    let mut best_chain: BTreeMap<&str, Vec<String>> = BTreeMap::new();

    for wave in waves {
        for id in &wave.task_ids {
            let deps = local_deps
                .get(id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let mut chain = if deps.is_empty() {
                Vec::new()
            } else {
                deps.iter()
                    .filter_map(|&d| best_chain.get(d))
                    .min_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)))
                    .cloned()
                    .unwrap_or_default()
            };
            chain.push(id.clone());
            best_chain.insert(id.as_str(), chain);
        }
    }

    best_chain
        .into_values()
        .min_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)))
        .unwrap_or_default()
}

fn check_wave_collisions(
    waves: &[CompiledWave],
    task_map: &BTreeMap<&str, &TaskSpec>,
    sink: &mut Vec<String>,
) {
    for wave in waves {
        for i in 0..wave.task_ids.len() {
            let Some(&task_a) = task_map.get(wave.task_ids[i].as_str()) else {
                continue;
            };
            for j in (i + 1)..wave.task_ids.len() {
                let Some(&task_b) = task_map.get(wave.task_ids[j].as_str()) else {
                    continue;
                };

                if let (Some(ga), Some(gb)) = (
                    task_a
                        .conflict_group
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    task_b
                        .conflict_group
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                ) && ga == gb
                {
                    sink.push(format!(
                        "wave {}: tasks '{}' and '{}' share conflict_group '{}'",
                        wave.wave, task_a.id, task_b.id, ga
                    ));
                }

                for raw_a in &task_a.target_files {
                    let norm_a = normalize_target_path(raw_a);
                    if norm_a.is_empty() {
                        continue;
                    }
                    for raw_b in &task_b.target_files {
                        let norm_b = normalize_target_path(raw_b);
                        if norm_b.is_empty() {
                            continue;
                        }
                        if paths_overlap(&norm_a, &norm_b) {
                            sink.push(format!(
                                "wave {}: tasks '{}' and '{}' have overlapping target_files ('{}' vs '{}')",
                                wave.wave, task_a.id, task_b.id, raw_a, raw_b
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn is_valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

fn is_valid_local_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Checks whether a dependency reference matches a Desk ticket key (`^[A-Z][A-Z0-9]{1,9}-[0-9]+$`).
pub fn is_external_ticket_key(value: &str) -> bool {
    let Some((prefix, num)) = value.split_once('-') else {
        return false;
    };
    let p_bytes = prefix.as_bytes();
    if p_bytes.len() < 2 || p_bytes.len() > 10 {
        return false;
    }
    if !p_bytes[0].is_ascii_uppercase() {
        return false;
    }
    if !p_bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }
    !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
}

fn normalize_target_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut trimmed = replaced.as_str();
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else {
            break;
        }
    }
    let mut collapsed = String::with_capacity(trimmed.len());
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    collapsed.trim_end_matches('/').to_string()
}

fn has_glob_meta(path: &str) -> bool {
    path.contains('*') || path.contains('?') || path.contains('[')
}

fn is_dir_prefix(prefix: &str, path: &str) -> bool {
    path.len() > prefix.len() && path.starts_with(prefix) && path.as_bytes()[prefix.len()] == b'/'
}

fn paths_overlap(a: &str, b: &str) -> bool {
    if a == b || is_dir_prefix(a, b) || is_dir_prefix(b, a) {
        return true;
    }
    if has_glob_meta(a) && Pattern::new(a).is_ok_and(|pat| pat.matches(b)) {
        return true;
    }
    if has_glob_meta(b) && Pattern::new(b).is_ok_and(|pat| pat.matches(a)) {
        return true;
    }
    false
}

fn toml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Emits a valid, ready-to-edit `plan.toml` template for a project and goal.
pub fn sample_plan_toml(project_key: &str, slug: &str, title: &str, goal: &str) -> String {
    let project = toml_quote(project_key);
    let slug = toml_quote(slug);
    let title = toml_quote(title);
    let goal = toml_quote(goal);

    format!(
        r#"schema_version = 1
project = {project}

[plan]
slug = {slug}
title = {title}
goal = {goal}
spec_md = "Describe technical architecture, constraints, and non-goals here."

[[plan.checks]]
id = "tests"
kind = "command"
label = "Workspace tests pass"
command = "cargo test --workspace"
required = true

[[plan.checks]]
id = "walkthrough"
kind = "artifact_present"
artifact_kind = "walkthrough"
label = "Pinned walkthrough uploaded"
required = true

[[milestones]]
id = "m1"
name = "v0.1.0"
description = "Initial milestone delivery."
target_date = "2027-01-15"

[[epics]]
id = "e1"
title = "Core Implementation"
milestone = "m1"
description = "Primary implementation workstream."
priority = "high"

[[tasks]]
id = "t1"
epic = "e1"
milestone = "m1"
title = "Implement foundational module"
description = "Build core data structures and unit tests."
kind = "task"
priority = "high"
depends_on = []
target_files = ["src/core.rs"]
acceptance = ["Core module compiles", "Unit tests cover primary paths"]

[[tasks.checks]]
id = "unit"
kind = "command"
label = "Core unit tests"
command = "cargo test core"
required = true

[[tasks]]
id = "t2"
epic = "e1"
milestone = "m1"
title = "Integrate module into application"
description = "Wire core module into public entrypoints."
kind = "task"
priority = "medium"
depends_on = ["t1"]
target_files = ["src/main.rs"]
acceptance = ["Application integrates core module", "End-to-end checks pass"]
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_TOML: &str = r#"
schema_version = 1
project = "DESK"

[plan]
slug = "plan-engine"
title = "Deterministic Plan Engine"
goal = "Compile and execute plans across parallel waves."
spec_md = "Core design spec."

[[plan.checks]]
id = "workspace-tests"
kind = "command"
label = "Workspace tests pass"
command = "cargo test --workspace"
required = true

[[plan.checks]]
id = "walkthrough"
kind = "artifact_present"
artifact_kind = "walkthrough"
label = "Walkthrough uploaded"
required = false

[[milestones]]
id = "m1"
name = "v0.4.0"
target_date = "2027-01-15"

[[epics]]
id = "e1"
title = "Core Engine"
milestone = "m1"

[[tasks]]
id = "t1"
epic = "e1"
title = "Schema and migrations"
kind = "task"
priority = "high"
depends_on = ["DESK-12"]
target_files = ["desk/src/db/models.rs"]
acceptance = ["Migration applies cleanly"]

[[tasks]]
id = "t2"
epic = "e1"
title = "DAG compiler"
kind = "task"
priority = "high"
depends_on = []
target_files = ["desk/src/domain/plan_dag.rs"]
acceptance = ["Detects cycles", "Assigns waves"]

[[tasks.checks]]
id = "dag-unit"
kind = "command"
label = "DAG unit tests"
command = "cargo test plan_dag"
required = true

[[tasks]]
id = "t3"
epic = "e1"
title = "Plans server API"
kind = "story"
priority = "medium"
depends_on = ["t1", "t2"]
target_files = ["desk/src/server/plans.rs"]
acceptance = ["Validate and apply endpoints work"]

[[tasks]]
id = "t4"
epic = "e1"
title = "CLI integration"
kind = "task"
priority = "medium"
depends_on = ["t3"]
target_files = ["desk/src/client/plan.rs"]
acceptance = ["CLI validates and applies plan files"]
"#;

    #[test]
    fn parses_and_compiles_valid_toml() {
        let doc = parse_plan_document(VALID_TOML, None).expect("parse toml");
        let compiled = compile_plan(doc, CompileOptions::default()).expect("compile valid plan");

        assert!(compiled.warnings.is_empty());
        assert_eq!(compiled.max_parallelism, 2);
        assert_eq!(
            compiled.waves,
            vec![
                CompiledWave {
                    wave: 1,
                    task_ids: vec!["t1".into(), "t2".into()],
                },
                CompiledWave {
                    wave: 2,
                    task_ids: vec!["t3".into()],
                },
                CompiledWave {
                    wave: 3,
                    task_ids: vec!["t4".into()],
                },
            ]
        );
        assert_eq!(compiled.task_wave.get("t1"), Some(&1));
        assert_eq!(compiled.task_wave.get("t2"), Some(&1));
        assert_eq!(compiled.task_wave.get("t3"), Some(&2));
        assert_eq!(compiled.task_wave.get("t4"), Some(&3));
        assert_eq!(compiled.critical_path, vec!["t1", "t3", "t4"]);
    }

    #[test]
    fn parses_valid_json_with_auto_and_explicit_hint() {
        let json = r#"{
            "schema_version": 1,
            "project": "DESK",
            "plan": {
                "slug": "json_plan-1",
                "title": "JSON Plan",
                "goal": "Validate JSON parsing.",
                "checks": [
                    { "id": "ci", "kind": "cast_ci", "label": "Cast CI green", "cast_repo": "desk" }
                ]
            },
            "tasks": [
                {
                    "id": "a1",
                    "title": "First task",
                    "acceptance": ["Passes check"]
                }
            ]
        }"#;

        let auto = parse_plan_document(json, None).expect("auto json parse");
        let hinted = parse_plan_document(json, Some("json")).expect("hinted json parse");
        assert_eq!(auto.plan.slug, "json_plan-1");
        assert_eq!(hinted.tasks[0].kind, "task");
        assert_eq!(hinted.tasks[0].priority, "medium");
        assert!(hinted.plan.checks[0].required);

        let report = validate_plan(auto, CompileOptions::default());
        assert!(report.ok, "unexpected errors: {:?}", report.errors);
        assert_eq!(report.waves.len(), 1);
        assert_eq!(report.critical_path, vec!["a1"]);
    }

    #[test]
    fn sample_template_round_trips() {
        let rendered = sample_plan_toml(
            "DESK",
            "new-feature",
            "Implement \"Quoted\" Feature",
            "Ship deterministic feature with full test coverage.",
        );
        let parsed = parse_plan_document(&rendered, Some("toml")).expect("parse sample template");
        let compiled = compile_plan(parsed, CompileOptions::default()).expect("compile sample");
        assert_eq!(compiled.waves.len(), 2);
        assert_eq!(compiled.critical_path, vec!["t1", "t2"]);
    }

    #[test]
    fn rejects_missing_goal_checks_acceptance_and_bad_refs() {
        let mut doc = parse_plan_document(VALID_TOML, None).unwrap();
        doc.schema_version = 2;
        doc.plan.slug = "Bad Slug!".into();
        doc.plan.title = "  ".into();
        doc.plan.goal = "".into();
        doc.plan.checks[0].required = false;
        doc.plan.checks[1].artifact_kind = Some("invalid_kind".into());
        doc.tasks[0].acceptance.clear();
        doc.tasks[0].epic = Some("missing_epic".into());
        doc.tasks[0].milestone = Some("missing_m".into());
        doc.tasks[0].kind = "unknown".into();
        doc.tasks[0].priority = "super".into();
        doc.tasks[0].depends_on.push("nonexistent".into());

        let report = validate_plan(doc, CompileOptions::default());
        assert!(!report.ok);
        let joined = report.errors.join("\n");
        assert!(joined.contains("schema_version"), "{joined}");
        assert!(joined.contains("plan.slug"), "{joined}");
        assert!(joined.contains("plan.title"), "{joined}");
        assert!(joined.contains("plan.goal"), "{joined}");
        assert!(joined.contains("at least one required check"), "{joined}");
        assert!(joined.contains("artifact_kind"), "{joined}");
        assert!(joined.contains("acceptance"), "{joined}");
        assert!(joined.contains("unknown epic"), "{joined}");
        assert!(joined.contains("unknown milestone"), "{joined}");
        assert!(joined.contains("invalid kind"), "{joined}");
        assert!(joined.contains("invalid priority"), "{joined}");
        assert!(joined.contains("nonexistent"), "{joined}");
    }

    #[test]
    fn detects_dependency_cycles_with_exact_path() {
        let mut doc = parse_plan_document(VALID_TOML, None).unwrap();
        doc.tasks.truncate(3);
        doc.tasks[0].depends_on = vec!["t2".into()];
        doc.tasks[1].depends_on = vec!["t3".into()];
        doc.tasks[2].depends_on = vec!["t1".into()];

        let errs = compile_plan(doc, CompileOptions::default()).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("t1 -> t2 -> t3 -> t1")),
            "expected cycle path, got: {errs:?}"
        );
    }

    #[test]
    fn rejects_self_dependency() {
        let mut doc = parse_plan_document(VALID_TOML, None).unwrap();
        doc.tasks[1].depends_on = vec!["t2".into()];

        let errs = compile_plan(doc, CompileOptions::default()).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("task 't2' cannot depend on itself")),
            "got: {errs:?}"
        );
    }

    #[test]
    fn allows_external_ticket_keys_and_rejects_malformed_keys() {
        assert!(is_external_ticket_key("DESK-12"));
        assert!(is_external_ticket_key("A1-1"));
        assert!(is_external_ticket_key("ABCDEFGHIJ-999"));
        assert!(!is_external_ticket_key("A-1"));
        assert!(!is_external_ticket_key("desk-12"));
        assert!(!is_external_ticket_key("DESK-"));
        assert!(!is_external_ticket_key("DESK-12a"));
        assert!(!is_external_ticket_key("ABCDEFGHIJK-1"));

        let mut doc = parse_plan_document(VALID_TOML, None).unwrap();
        doc.tasks[1].depends_on = vec!["HALO-42".into()];
        let compiled = compile_plan(doc, CompileOptions::default()).expect("external key allowed");
        assert_eq!(compiled.task_wave.get("t2"), Some(&1));
    }

    #[test]
    fn detects_same_wave_file_and_conflict_group_collisions() {
        let mut doc = parse_plan_document(VALID_TOML, None).unwrap();
        doc.tasks[0].conflict_group = Some("db".into());
        doc.tasks[1].conflict_group = Some("db".into());
        doc.tasks[0].target_files = vec!["./desk/src/domain/".into()];
        doc.tasks[1].target_files = vec!["desk/src/domain/plan_dag.rs".into()];

        let errs = compile_plan(
            doc.clone(),
            CompileOptions {
                allow_overlap: false,
            },
        )
        .unwrap_err();
        let joined = errs.join("\n");
        assert!(joined.contains("conflict_group 'db'"), "{joined}");
        assert!(joined.contains("overlapping target_files"), "{joined}");

        let compiled = compile_plan(
            doc,
            CompileOptions {
                allow_overlap: true,
            },
        )
        .expect("allow_overlap warns");
        assert_eq!(compiled.warnings.len(), 2);
    }

    #[test]
    fn detects_glob_overlap_and_ignores_non_overlapping_siblings() {
        let mut doc = parse_plan_document(VALID_TOML, None).unwrap();
        doc.tasks[0].target_files = vec!["desk/src/domain/*.rs".into(), "src/app".into()];
        doc.tasks[1].target_files = vec![
            "desk/src/domain/plan_dag.rs".into(),
            "src/app2/mod.rs".into(),
        ];

        let errs = compile_plan(doc, CompileOptions::default()).unwrap_err();
        assert_eq!(errs.len(), 1, "expected only glob overlap, got: {errs:?}");
        assert!(errs[0].contains("desk/src/domain/*.rs"));
    }

    #[test]
    fn critical_path_breaks_ties_deterministically() {
        let mut doc = parse_plan_document(VALID_TOML, None).unwrap();
        doc.tasks = vec![
            TaskSpec {
                id: "b1".into(),
                epic: None,
                milestone: None,
                title: "B1".into(),
                description: String::new(),
                kind: "task".into(),
                priority: "medium".into(),
                depends_on: vec![],
                conflict_group: None,
                target_files: vec!["b1.rs".into()],
                acceptance: vec!["ok".into()],
                estimate_points: None,
                labels: vec![],
                checks: vec![],
            },
            TaskSpec {
                id: "b2".into(),
                epic: None,
                milestone: None,
                title: "B2".into(),
                description: String::new(),
                kind: "task".into(),
                priority: "medium".into(),
                depends_on: vec!["b1".into()],
                conflict_group: None,
                target_files: vec!["b2.rs".into()],
                acceptance: vec!["ok".into()],
                estimate_points: None,
                labels: vec![],
                checks: vec![],
            },
            TaskSpec {
                id: "a1".into(),
                epic: None,
                milestone: None,
                title: "A1".into(),
                description: String::new(),
                kind: "task".into(),
                priority: "medium".into(),
                depends_on: vec![],
                conflict_group: None,
                target_files: vec!["a1.rs".into()],
                acceptance: vec!["ok".into()],
                estimate_points: None,
                labels: vec![],
                checks: vec![],
            },
            TaskSpec {
                id: "a2".into(),
                epic: None,
                milestone: None,
                title: "A2".into(),
                description: String::new(),
                kind: "task".into(),
                priority: "medium".into(),
                depends_on: vec!["a1".into()],
                conflict_group: None,
                target_files: vec!["a2.rs".into()],
                acceptance: vec!["ok".into()],
                estimate_points: None,
                labels: vec![],
                checks: vec![],
            },
        ];

        let compiled = compile_plan(doc, CompileOptions::default()).expect("compile tie break");
        assert_eq!(compiled.waves[0].task_ids, vec!["a1", "b1"]);
        assert_eq!(compiled.waves[1].task_ids, vec!["a2", "b2"]);
        assert_eq!(compiled.critical_path, vec!["a1", "a2"]);
    }

    #[test]
    fn rejects_duplicate_ids_and_missing_command_and_allows_cross_wave_targets() {
        let mut doc = parse_plan_document(VALID_TOML, None).unwrap();
        doc.tasks[0].target_files = vec!["shared.rs".into()];
        doc.tasks[0].conflict_group = Some("shared".into());
        doc.tasks[2].target_files = vec!["shared.rs".into()];
        doc.tasks[2].conflict_group = Some("shared".into());

        let ok = compile_plan(doc.clone(), CompileOptions::default()).expect("cross-wave allowed");
        assert_eq!(ok.task_wave.get("t1"), Some(&1));
        assert_eq!(ok.task_wave.get("t3"), Some(&2));

        doc.milestones.push(doc.milestones[0].clone());
        doc.epics.push(doc.epics[0].clone());
        doc.tasks.push(doc.tasks[0].clone());
        doc.plan.checks.push(CheckSpec {
            id: "workspace-tests".into(),
            kind: "command".into(),
            label: "Duplicate check without command".into(),
            command: Some("   ".into()),
            artifact_kind: None,
            cast_repo: None,
            cast_attr: None,
            required: true,
        });

        let report = validate_plan(doc, CompileOptions::default());
        assert!(!report.ok);
        let joined = report.errors.join("\n");
        assert!(joined.contains("duplicate milestone id 'm1'"), "{joined}");
        assert!(joined.contains("duplicate epic id 'e1'"), "{joined}");
        assert!(joined.contains("duplicate task id 't1'"), "{joined}");
        assert!(
            joined.contains("duplicate check id 'workspace-tests'"),
            "{joined}"
        );
        assert!(joined.contains("requires a non-empty command"), "{joined}");
    }
}
