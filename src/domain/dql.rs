use anyhow::{Result, bail};
use chrono::{Duration, Utc};
use sqlx::{QueryBuilder, Sqlite};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ge,
    Le,
    Gt,
    Lt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SortField {
    Priority,
    Updated,
    Created,
    Due,
    Rank,
    Number,
    Wave,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortSpec {
    pub field: SortField,
    pub desc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Predicate {
        field: String,
        op: CmpOp,
        value: String,
    },
    FreeText(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedQuery {
    pub filter: Option<Expr>,
    pub sort: Vec<SortSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Word(String),
    Quoted(String),
}

fn tokenize(input: &str) -> Result<Vec<Token>> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                out.push(Token::LParen);
                i += 1;
            }
            ')' => {
                out.push(Token::RParen);
                i += 1;
            }
            '"' => {
                i += 1;
                let mut buf = String::new();
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        buf.push(chars[i + 1]);
                        i += 2;
                    } else if chars[i] == '"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        buf.push(chars[i]);
                        i += 1;
                    }
                }
                if !closed {
                    bail!("unterminated quoted string in DQL query");
                }
                out.push(Token::Quoted(buf));
            }
            _ => {
                let mut buf = String::new();
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && chars[i] != '('
                    && chars[i] != ')'
                {
                    if chars[i] == '"' {
                        i += 1;
                        let mut closed = false;
                        while i < chars.len() {
                            if chars[i] == '\\' && i + 1 < chars.len() {
                                buf.push(chars[i + 1]);
                                i += 2;
                            } else if chars[i] == '"' {
                                i += 1;
                                closed = true;
                                break;
                            } else {
                                buf.push(chars[i]);
                                i += 1;
                            }
                        }
                        if !closed {
                            bail!("unterminated quoted value in DQL query");
                        }
                    } else {
                        buf.push(chars[i]);
                        i += 1;
                    }
                }
                match buf.to_ascii_uppercase().as_str() {
                    "AND" => out.push(Token::And),
                    "OR" => out.push(Token::Or),
                    "NOT" => out.push(Token::Not),
                    _ => out.push(Token::Word(buf)),
                }
            }
        }
    }
    Ok(out)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    sort: Vec<SortSpec>,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn parse_or(&mut self) -> Result<Option<Expr>> {
        let mut terms = Vec::new();
        if let Some(first) = self.parse_and()? {
            terms.push(first);
        }
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            if let Some(rhs) = self.parse_and()? {
                terms.push(rhs);
            } else {
                bail!("expected expression after OR");
            }
        }
        Ok(match terms.len() {
            0 => None,
            1 => terms.into_iter().next(),
            _ => Some(Expr::Or(terms)),
        })
    }

    fn parse_and(&mut self) -> Result<Option<Expr>> {
        let mut terms = Vec::new();
        while let Some(tok) = self.peek() {
            if matches!(tok, Token::RParen | Token::Or) {
                break;
            }
            if matches!(tok, Token::And) {
                self.next();
                continue;
            }
            if let Some(term) = self.parse_unary()? {
                terms.push(term);
            }
        }
        Ok(match terms.len() {
            0 => None,
            1 => terms.into_iter().next(),
            _ => Some(Expr::And(terms)),
        })
    }

    fn parse_unary(&mut self) -> Result<Option<Expr>> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            let inner = self
                .parse_unary()?
                .ok_or_else(|| anyhow::anyhow!("expected expression after NOT"))?;
            return Ok(Some(Expr::Not(Box::new(inner))));
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            let inner = self.parse_or()?;
            if !matches!(self.next(), Some(Token::RParen)) {
                bail!("unclosed '(' in DQL query");
            }
            return Ok(inner);
        }
        match self.next() {
            Some(Token::Quoted(s)) => Ok(Some(Expr::FreeText(s))),
            Some(Token::Word(w)) => {
                if let Some(rest) = w.strip_prefix('-')
                    && !rest.is_empty()
                {
                    let inner = self.parse_atom(rest)?;
                    return Ok(inner.map(|e| Expr::Not(Box::new(e))));
                }
                self.parse_atom(&w)
            }
            Some(other) => bail!("unexpected token {other:?} in DQL query"),
            None => Ok(None),
        }
    }

    fn parse_atom(&mut self, word: &str) -> Result<Option<Expr>> {
        if let Some(spec) = word.strip_prefix("sort:") {
            for part in spec.split(',').filter(|s| !s.is_empty()) {
                let (desc, name) = if let Some(stripped) = part.strip_prefix('-') {
                    (true, stripped)
                } else {
                    (false, part.strip_prefix('+').unwrap_or(part))
                };
                let field = match name.to_ascii_lowercase().as_str() {
                    "priority" => SortField::Priority,
                    "updated" => SortField::Updated,
                    "created" => SortField::Created,
                    "due" => SortField::Due,
                    "rank" => SortField::Rank,
                    "number" => SortField::Number,
                    "wave" => SortField::Wave,
                    other => bail!("unknown sort field {other:?}"),
                };
                self.sort.push(SortSpec { field, desc });
            }
            return Ok(None);
        }

        for (sep, op) in [
            (">=", CmpOp::Ge),
            ("<=", CmpOp::Le),
            (">", CmpOp::Gt),
            ("<", CmpOp::Lt),
            (":", CmpOp::Eq),
        ] {
            if let Some((field, val)) = word.split_once(sep)
                && !field.is_empty()
                && !val.is_empty()
                && field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
            {
                return Ok(Some(Expr::Predicate {
                    field: field.to_ascii_lowercase(),
                    op,
                    value: val.to_owned(),
                }));
            }
        }
        Ok(Some(Expr::FreeText(word.to_owned())))
    }
}

/// Parses a Desk Query Language (DQL) string into an AST and sort clauses.
pub fn parse_dql(input: &str) -> Result<ParsedQuery> {
    let tokens = tokenize(input)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        sort: Vec::new(),
    };
    let filter = parser.parse_or()?;
    if parser.pos < parser.tokens.len() {
        bail!("unexpected trailing token in DQL query");
    }
    Ok(ParsedQuery {
        filter,
        sort: parser.sort,
    })
}

fn priority_rank(name: &str) -> Result<i64> {
    match name.to_ascii_lowercase().as_str() {
        "urgent" => Ok(4),
        "high" => Ok(3),
        "medium" => Ok(2),
        "low" => Ok(1),
        "none" => Ok(0),
        other => bail!("unknown priority {other:?}"),
    }
}

fn parse_relative_or_iso_time(val: &str) -> Result<String> {
    if let Some(rest) = val.strip_prefix('-')
        && rest.len() >= 2
    {
        let (num_str, unit) = rest.split_at(rest.len() - 1);
        if let Ok(n) = num_str.parse::<i64>() {
            let delta = match unit {
                "d" | "D" => Duration::days(n),
                "h" | "H" => Duration::hours(n),
                "w" | "W" => Duration::weeks(n),
                "m" | "M" => Duration::minutes(n),
                _ => bail!("unsupported relative time unit {unit:?}"),
            };
            return Ok((Utc::now() - delta).to_rfc3339());
        }
    }
    Ok(val.to_owned())
}

fn sql_cmp(op: &CmpOp) -> &'static str {
    match op {
        CmpOp::Eq => "=",
        CmpOp::Ge => ">=",
        CmpOp::Le => "<=",
        CmpOp::Gt => ">",
        CmpOp::Lt => "<",
    }
}

/// Appends a compiled, parameterized SQLite WHERE expression for `expr`.
pub fn push_expr_sql<'a>(
    qb: &mut QueryBuilder<'a, Sqlite>,
    expr: &'a Expr,
    me: &'a str,
) -> Result<()> {
    match expr {
        Expr::And(items) => {
            qb.push("(");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    qb.push(" AND ");
                }
                push_expr_sql(qb, item, me)?;
            }
            qb.push(")");
        }
        Expr::Or(items) => {
            qb.push("(");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    qb.push(" OR ");
                }
                push_expr_sql(qb, item, me)?;
            }
            qb.push(")");
        }
        Expr::Not(inner) => {
            qb.push("(NOT ");
            push_expr_sql(qb, inner, me)?;
            qb.push(")");
        }
        Expr::FreeText(text) => {
            let cleaned: String = text
                .chars()
                .map(|c| {
                    if c.is_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        ' '
                    }
                })
                .collect();
            let trimmed = cleaned.trim().to_owned();
            if trimmed.is_empty() {
                qb.push("1=1");
            } else {
                let fts_term = format!("\"{}\"*", trimmed.replace('"', ""));
                let like_term = format!("%{trimmed}%");
                qb.push("(t.id IN (SELECT ticket_id FROM tickets_fts WHERE tickets_fts MATCH ");
                qb.push_bind(fts_term);
                qb.push(") OR t.key_text LIKE ");
                qb.push_bind(like_term);
                qb.push(")");
            }
        }
        Expr::Predicate { field, op, value } => {
            push_predicate_sql(qb, field, op, value, me)?;
        }
    }
    Ok(())
}

fn push_predicate_sql<'a>(
    qb: &mut QueryBuilder<'a, Sqlite>,
    field: &str,
    op: &CmpOp,
    value: &str,
    me: &'a str,
) -> Result<()> {
    let vals: Vec<&str> = value.split(',').filter(|s| !s.is_empty()).collect();
    match field {
        "project" | "proj" => {
            qb.push("(");
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    qb.push(" OR ");
                }
                qb.push("upper(t.project_key) = ");
                qb.push_bind(v.to_ascii_uppercase());
            }
            qb.push(")");
        }
        "status" | "category" => {
            qb.push("(");
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    qb.push(" OR ");
                }
                let lower = v.to_ascii_lowercase();
                if lower == "open" {
                    qb.push("ws.category NOT IN ('completed', 'canceled')");
                } else if lower == "closed" {
                    qb.push("ws.category IN ('completed', 'canceled')");
                } else {
                    qb.push("(lower(ws.category) = ");
                    qb.push_bind(lower.clone());
                    qb.push(" OR lower(ws.slug) = ");
                    qb.push_bind(lower);
                    qb.push(")");
                }
            }
            qb.push(")");
        }
        "state" => {
            qb.push("(");
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    qb.push(" OR ");
                }
                let lower = v.to_ascii_lowercase();
                qb.push("(lower(ws.name) = ");
                qb.push_bind(lower.clone());
                qb.push(" OR lower(ws.slug) = ");
                qb.push_bind(lower);
                qb.push(")");
            }
            qb.push(")");
        }
        "kind" | "type" => {
            qb.push("(");
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    qb.push(" OR ");
                }
                qb.push("lower(t.kind) = ");
                qb.push_bind(v.to_ascii_lowercase());
            }
            qb.push(")");
        }
        "priority" | "prio" => {
            let case_expr = "CASE t.priority WHEN 'urgent' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";
            if *op == CmpOp::Eq && vals.len() > 1 {
                qb.push("(");
                for (i, v) in vals.iter().enumerate() {
                    if i > 0 {
                        qb.push(" OR ");
                    }
                    let rank = priority_rank(v)?;
                    qb.push(case_expr);
                    qb.push(" = ");
                    qb.push_bind(rank);
                }
                qb.push(")");
            } else {
                let rank = priority_rank(value)?;
                qb.push("(");
                qb.push(case_expr);
                qb.push(" ");
                qb.push(sql_cmp(op));
                qb.push(" ");
                qb.push_bind(rank);
                qb.push(")");
            }
        }
        "assignee" => {
            qb.push("(");
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    qb.push(" OR ");
                }
                if v.eq_ignore_ascii_case("none")
                    || v.eq_ignore_ascii_case("unassigned")
                    || v.eq_ignore_ascii_case("empty")
                {
                    qb.push("t.assignee IS NULL");
                } else if v.eq_ignore_ascii_case("not-empty") {
                    qb.push("t.assignee IS NOT NULL");
                } else {
                    let target = if *v == "@me" {
                        me.to_owned()
                    } else {
                        (*v).to_owned()
                    };
                    qb.push("t.assignee = ");
                    qb.push_bind(target);
                }
            }
            qb.push(")");
        }
        "reporter" => {
            let target = if value == "@me" {
                me.to_owned()
            } else {
                value.to_owned()
            };
            qb.push("t.reporter = ");
            qb.push_bind(target);
        }
        "label" => {
            qb.push("(");
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    qb.push(" OR ");
                }
                qb.push("EXISTS (SELECT 1 FROM ticket_labels tl JOIN labels l ON l.id = tl.label_id WHERE tl.ticket_id = t.id AND lower(l.name) = ");
                qb.push_bind(v.to_ascii_lowercase());
                qb.push(")");
            }
            qb.push(")");
        }
        "cycle" | "sprint" => {
            match value.to_ascii_lowercase().as_str() {
                "active" | "current" => {
                    qb.push("EXISTS (SELECT 1 FROM cycles c WHERE c.id = t.cycle_id AND c.status = 'active')");
                }
                "none" | "backlog" => {
                    qb.push("t.cycle_id IS NULL");
                }
                other => {
                    qb.push("EXISTS (SELECT 1 FROM cycles c WHERE c.id = t.cycle_id AND (lower(c.name) = ");
                    qb.push_bind(other.to_owned());
                    qb.push(" OR CAST(c.number AS TEXT) = ");
                    qb.push_bind(other.to_owned());
                    qb.push(" OR c.id = ");
                    qb.push_bind(value.to_owned());
                    qb.push("))");
                }
            }
        }
        "milestone" | "release" => {
            if value.eq_ignore_ascii_case("none") {
                qb.push("t.milestone_id IS NULL");
            } else {
                qb.push("EXISTS (SELECT 1 FROM milestones m WHERE m.id = t.milestone_id AND (lower(m.name) = ");
                qb.push_bind(value.to_ascii_lowercase());
                qb.push(" OR m.id = ");
                qb.push_bind(value.to_owned());
                qb.push("))");
            }
        }
        "parent" => {
            if value.eq_ignore_ascii_case("none") {
                qb.push("t.parent_id IS NULL");
            } else {
                qb.push("EXISTS (SELECT 1 FROM tickets p WHERE p.id = t.parent_id AND (upper(p.key_text) = ");
                qb.push_bind(value.to_ascii_uppercase());
                qb.push(" OR p.id = ");
                qb.push_bind(value.to_owned());
                qb.push("))");
            }
        }
        "has" => match value.to_ascii_lowercase().as_str() {
            "subtasks" => {
                qb.push("EXISTS (SELECT 1 FROM tickets ch WHERE ch.parent_id = t.id)");
            }
            "attachments" => {
                qb.push("EXISTS (SELECT 1 FROM attachments a WHERE a.ticket_id = t.id)");
            }
            "comments" => {
                qb.push("EXISTS (SELECT 1 FROM comments cm WHERE cm.ticket_id = t.id)");
            }
            "due" => {
                qb.push("t.due_at IS NOT NULL");
            }
            "veco" | "veco-patch" | "git" => {
                qb.push("EXISTS (SELECT 1 FROM dev_links dl WHERE dl.ticket_id = t.id AND dl.provider IN ('veco', 'git'))");
            }
            "cast" | "ci" => {
                qb.push("EXISTS (SELECT 1 FROM dev_links dl WHERE dl.ticket_id = t.id AND dl.provider = 'cast')");
            }
            "links" => {
                qb.push("EXISTS (SELECT 1 FROM ticket_links tk WHERE tk.source_ticket_id = t.id OR tk.target_ticket_id = t.id)");
            }
            other => bail!("unknown has:{other} predicate"),
        },
        "updated" => {
            let ts = parse_relative_or_iso_time(value)?;
            qb.push("t.updated_at ");
            qb.push(sql_cmp(op));
            qb.push(" ");
            qb.push_bind(ts);
        }
        "created" => {
            let ts = parse_relative_or_iso_time(value)?;
            qb.push("t.created_at ");
            qb.push(sql_cmp(op));
            qb.push(" ");
            qb.push_bind(ts);
        }
        "due" => {
            if value.eq_ignore_ascii_case("empty") || value.eq_ignore_ascii_case("none") {
                qb.push("t.due_at IS NULL");
            } else if value.eq_ignore_ascii_case("not-empty") {
                qb.push("t.due_at IS NOT NULL");
            } else {
                let ts = parse_relative_or_iso_time(value)?;
                qb.push("t.due_at IS NOT NULL AND t.due_at ");
                qb.push(sql_cmp(op));
                qb.push(" ");
                qb.push_bind(ts);
            }
        }
        "estimate" => {
            if value.eq_ignore_ascii_case("empty") || value.eq_ignore_ascii_case("none") {
                qb.push("t.estimate_points IS NULL");
            } else if value.eq_ignore_ascii_case("not-empty") {
                qb.push("t.estimate_points IS NOT NULL");
            } else {
                let num: f64 = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid estimate number {value:?}"))?;
                qb.push("t.estimate_points IS NOT NULL AND t.estimate_points ");
                qb.push(sql_cmp(op));
                qb.push(" ");
                qb.push_bind(num);
            }
        }
        "component" | "comp" => {
            qb.push("(");
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    qb.push(" OR ");
                }
                qb.push("EXISTS (SELECT 1 FROM ticket_components tc JOIN components c ON c.id = tc.component_id WHERE tc.ticket_id = t.id AND lower(c.name) = ");
                qb.push_bind(v.to_ascii_lowercase());
                qb.push(")");
            }
            qb.push(")");
        }
        "watcher" => {
            let target = if value == "@me" {
                me.to_owned()
            } else {
                value.to_owned()
            };
            qb.push("EXISTS (SELECT 1 FROM watchers w WHERE w.ticket_id = t.id AND w.user_sub = ");
            qb.push_bind(target);
            qb.push(")");
        }
        "resolution" => {
            if value.eq_ignore_ascii_case("empty") || value.eq_ignore_ascii_case("none") {
                qb.push("t.resolution IS NULL");
            } else if value.eq_ignore_ascii_case("not-empty") {
                qb.push("t.resolution IS NOT NULL");
            } else {
                qb.push("lower(COALESCE(t.resolution, '')) = ");
                qb.push_bind(value.to_ascii_lowercase());
            }
        }
        "security" => {
            qb.push("lower(t.security_level) = ");
            qb.push_bind(value.to_ascii_lowercase());
        }
        "was-state" | "was_state" => {
            let lower = value.to_ascii_lowercase();
            qb.push("EXISTS (SELECT 1 FROM state_transitions_log stl WHERE stl.ticket_id = t.id AND (lower(stl.from_slug) = ");
            qb.push_bind(lower.clone());
            qb.push(" OR lower(stl.to_slug) = ");
            qb.push_bind(lower.clone());
            qb.push(" OR lower(stl.from_category) = ");
            qb.push_bind(lower.clone());
            qb.push(" OR lower(stl.to_category) = ");
            qb.push_bind(lower);
            qb.push("))");
        }
        "changed-after" | "changed_after" => {
            let ts = parse_relative_or_iso_time(value)?;
            qb.push("EXISTS (SELECT 1 FROM state_transitions_log stl WHERE stl.ticket_id = t.id AND stl.transitioned_at >= ");
            qb.push_bind(ts);
            qb.push(")");
        }
        "changed-by" | "changed_by" => {
            let target = if value == "@me" {
                me.to_owned()
            } else {
                value.to_owned()
            };
            qb.push("EXISTS (SELECT 1 FROM state_transitions_log stl WHERE stl.ticket_id = t.id AND stl.actor = ");
            qb.push_bind(target);
            qb.push(")");
        }
        "plan" => {
            if value.eq_ignore_ascii_case("none") || value.eq_ignore_ascii_case("empty") {
                qb.push("t.plan_id IS NULL");
            } else {
                qb.push("(EXISTS (SELECT 1 FROM tickets pl WHERE pl.id = t.plan_id AND (upper(pl.key_text) = ");
                qb.push_bind(value.to_ascii_uppercase());
                qb.push(" OR lower(COALESCE(pl.plan_slug, '')) = ");
                qb.push_bind(value.to_ascii_lowercase());
                qb.push(" OR pl.id = ");
                qb.push_bind(value.to_owned());
                qb.push(")) OR (t.kind = 'plan' AND (upper(t.key_text) = ");
                qb.push_bind(value.to_ascii_uppercase());
                qb.push(" OR lower(COALESCE(t.plan_slug, '')) = ");
                qb.push_bind(value.to_ascii_lowercase());
                qb.push(")))");
            }
        }
        "wave" => {
            let num: i64 = value
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid wave number {value:?}"))?;
            qb.push("t.wave_index IS NOT NULL AND t.wave_index ");
            qb.push(sql_cmp(op));
            qb.push(" ");
            qb.push_bind(num);
        }
        "claimed-by" | "claimed_by" => {
            let now = Utc::now().to_rfc3339();
            if value.eq_ignore_ascii_case("none") || value.eq_ignore_ascii_case("empty") {
                qb.push("(t.claim_expires_at IS NULL OR t.claim_expires_at <= ");
                qb.push_bind(now);
                qb.push(")");
            } else {
                let target = if value == "@me" {
                    me.to_owned()
                } else {
                    value.to_owned()
                };
                qb.push("(t.claim_expires_at IS NOT NULL AND t.claim_expires_at > ");
                qb.push_bind(now);
                qb.push(" AND (t.claimed_by = ");
                qb.push_bind(target.clone());
                qb.push(" OR lower(COALESCE(t.claim_agent_id, '')) = ");
                qb.push_bind(target.to_ascii_lowercase());
                qb.push("))");
            }
        }
        "is" => {
            let now = Utc::now().to_rfc3339();
            match value.to_ascii_lowercase().as_str() {
                "claimed" => {
                    qb.push("(t.claim_expires_at IS NOT NULL AND t.claim_expires_at > ");
                    qb.push_bind(now);
                    qb.push(")");
                }
                "blocked" => {
                    qb.push("(ws.category NOT IN ('completed', 'canceled') AND EXISTS (SELECT 1 FROM ticket_links tl JOIN tickets bt ON bt.id = tl.source_ticket_id JOIN workflow_states bws ON bws.id = bt.state_id WHERE tl.target_ticket_id = t.id AND tl.kind = 'blocks' AND bt.archived_at IS NULL AND bws.category NOT IN ('completed', 'canceled')))");
                }
                "ready" => {
                    qb.push("(ws.category IN ('backlog', 'unstarted') AND t.kind NOT IN ('plan', 'epic') AND (t.claim_expires_at IS NULL OR t.claim_expires_at <= ");
                    qb.push_bind(now);
                    qb.push(") AND NOT EXISTS (SELECT 1 FROM ticket_links tl JOIN tickets bt ON bt.id = tl.source_ticket_id JOIN workflow_states bws ON bws.id = bt.state_id WHERE tl.target_ticket_id = t.id AND tl.kind = 'blocks' AND bt.archived_at IS NULL AND bws.category NOT IN ('completed', 'canceled')))");
                }
                other => bail!("unknown is:{other} predicate"),
            }
        }
        other if other.starts_with("cf.") => {
            let slug = other.trim_start_matches("cf.").to_owned();
            if *op == CmpOp::Eq {
                qb.push("EXISTS (SELECT 1 FROM ticket_custom_values tcv JOIN custom_fields cf ON cf.id = tcv.field_id WHERE tcv.ticket_id = t.id AND cf.slug = ");
                qb.push_bind(slug);
                qb.push(" AND lower(trim(tcv.value_json, '\"')) = ");
                qb.push_bind(value.to_ascii_lowercase());
                qb.push(")");
            } else if let Ok(num) = value.parse::<f64>() {
                qb.push("EXISTS (SELECT 1 FROM ticket_custom_values tcv JOIN custom_fields cf ON cf.id = tcv.field_id WHERE tcv.ticket_id = t.id AND cf.slug = ");
                qb.push_bind(slug);
                qb.push(" AND CAST(tcv.value_json AS REAL) ");
                qb.push(sql_cmp(op));
                qb.push(" ");
                qb.push_bind(num);
                qb.push(")");
            } else {
                qb.push("EXISTS (SELECT 1 FROM ticket_custom_values tcv JOIN custom_fields cf ON cf.id = tcv.field_id WHERE tcv.ticket_id = t.id AND cf.slug = ");
                qb.push_bind(slug);
                qb.push(" AND trim(tcv.value_json, '\"') ");
                qb.push(sql_cmp(op));
                qb.push(" ");
                qb.push_bind(value.to_owned());
                qb.push(")");
            }
        }
        other => bail!("unknown DQL field {other:?}"),
    }
    Ok(())
}

/// Appends the ORDER BY clause for parsed DQL sort specs.
pub fn push_sort_sql(qb: &mut QueryBuilder<'_, Sqlite>, sorts: &[SortSpec]) {
    if sorts.is_empty() {
        qb.push(" ORDER BY ws.position ASC, t.board_rank ASC, t.number DESC");
        return;
    }
    qb.push(" ORDER BY ");
    for (idx, s) in sorts.iter().enumerate() {
        if idx > 0 {
            qb.push(", ");
        }
        let dir = if s.desc { "DESC" } else { "ASC" };
        match s.field {
            SortField::Priority => {
                qb.push("CASE t.priority WHEN 'urgent' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END ");
                qb.push(if s.desc { "ASC" } else { "DESC" });
            }
            SortField::Updated => {
                qb.push("t.updated_at ");
                qb.push(dir);
            }
            SortField::Created => {
                qb.push("t.created_at ");
                qb.push(dir);
            }
            SortField::Due => {
                qb.push("COALESCE(t.due_at, '9999-12-31') ");
                qb.push(dir);
            }
            SortField::Rank => {
                qb.push("t.board_rank ");
                qb.push(dir);
            }
            SortField::Number => {
                qb.push("t.number ");
                qb.push(dir);
            }
            SortField::Wave => {
                qb.push("COALESCE(t.wave_index, 999999) ");
                qb.push(dir);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_complex_dql_with_sort_and_negation() {
        let q = parse_dql(
            r#"project:HIVE priority>=high (assignee:@me OR assignee:none) -label:wontfix "memory leak" sort:priority,-updated"#,
        )
        .unwrap();
        assert!(q.filter.is_some());
        assert_eq!(q.sort.len(), 2);
        assert_eq!(q.sort[0].field, SortField::Priority);
        assert!(q.sort[1].desc);
    }

    #[test]
    fn rejects_unterminated_quote() {
        assert!(parse_dql(r#"project:HIVE "unclosed"#).is_err());
    }

    #[test]
    fn parses_plan_wave_and_frontier_predicates() {
        let q = parse_dql("plan:DESK-1 wave<=2 is:ready -is:claimed sort:wave,priority").unwrap();
        assert!(q.filter.is_some());
        assert_eq!(q.sort.len(), 2);
        assert_eq!(q.sort[0].field, SortField::Wave);
    }
}
